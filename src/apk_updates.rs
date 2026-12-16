//! Central APK releases for the DigiSales app (versionZwei): the in-app update
//! offer that used to come from each ERP's tp=app_release, now from here for
//! every company (old ERP and new ERP alike).
//!
//! Phone side (public, through POST {base}/updates, see ota.rs):
//!   tp=app_release  site, cp, version_code, abi, flavor  → app-update-distribution.md §4.3 reply
//!   GET {base}/apk/files/{id}.apk  the APK (exact bytes; size + sha256 checked on the phone,
//!                                  and Android refuses anything not signed with the app's key)
//!
//! Console side (admin JWT), mounted at {base}/apk:
//!   POST /tickets                 short upload ticket
//!   POST /upload                  one APK + its signed manifest (scripts/ota-sign.cjs apk)
//!   GET  /releases                every uploaded APK, newest first
//!   POST /releases/{id}/publish   targets (all or chosen companies), message, notes
//!   POST /releases/{id}/withdraw  reason required (kept in ota_events)
use std::{path::PathBuf, sync::Arc};

use axum::{
    Extension, Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Multipart, Path, State},
    http::{HeaderMap, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use tokio::{fs, io::{AsyncReadExt, AsyncWriteExt}};

use crate::authentication::guard::Claims;
use crate::ota::{log_event, norm_site, public_base, require_reason, trusted_keys};

const MAX_APK: usize = 250 * 1024 * 1024;
const PACKAGES: &[&str] = &["com.dairy"];
const ABIS: &[&str] = &["arm64-v8a", "armeabi-v7a", "universal"];
const FLAVORS: &[&str] = &["standard", "card"];

type Db = Arc<PgPool>;
type Error = (StatusCode, Json<Value>);

fn error(status: StatusCode, message: &str) -> Error {
    (status, Json(json!({ "error": message })))
}
fn internal(e: impl std::fmt::Display) -> Error {
    tracing::error!("[APK] {e}");
    error(StatusCode::INTERNAL_SERVER_ERROR, "APK storage is unavailable.")
}
fn storage() -> PathBuf {
    std::env::var("APK_RELEASES_DIR").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("data/apk-releases"))
}
fn secret() -> String {
    std::env::var("JWT_SECRET").unwrap_or_else(|_| "change_me".into())
}

pub fn apk_route(db: Db) -> Router {
    Router::new()
        .route("/tickets", post(ticket))
        .route("/releases", get(list_releases))
        .route("/releases/{id}/publish", post(publish))
        .route("/releases/{id}/withdraw", post(withdraw))
        .route("/releases/{id}/reports", get(release_reports))
        .route("/phones", get(phones))
        .route_layer(middleware::from_fn(crate::authentication::guard::require_auth))
        // Below: no admin JWT. Upload carries its own short ticket; files are public.
        .route("/upload", post(upload).layer(DefaultBodyLimit::max(MAX_APK + 1024 * 1024)))
        .route("/files/{file}", get(download))
        .with_state(db)
}

// ---------------------------------------------------------------------------
// Phone: tp=app_release
// ---------------------------------------------------------------------------

/// The newest published APK for this phone's flavor + ABI, targeted at site + cp,
/// newer than what it runs (app-update-distribution.md §4.2). Exact ABI beats universal on a tie.
///
/// `want_flavor` (Settings → App updates → Switch, never the routine check): the other
/// flavor (standard ↔ card) at the same or a newer version_code. Android installs an equal
/// versionCode over itself, so a switch needs no newer build; an older one is never offered.
pub async fn offer_release(db: &PgPool, headers: &HeaderMap, site: &str, cp: &str, version_code: i64, abi: &str, flavor: &str, want_flavor: &str) -> Result<Value, sqlx::Error> {
    let none = json!({ "success": true, "action": "none", "message": "", "min_supported_version_code": 0, "latest": null });
    let flavor = if flavor.is_empty() { "standard" } else { flavor };
    let switching = !want_flavor.is_empty() && want_flavor != flavor;
    if switching && !FLAVORS.contains(&want_flavor) {
        return Ok(json!({ "success": false, "message": format!("Unknown app version type {want_flavor}.") }));
    }
    let (flavor, min_code) = if switching { (want_flavor, version_code - 1) } else { (flavor, version_code) };
    let row = sqlx::query(
        "SELECT r.* FROM apk_releases r
         WHERE r.status = 'published' AND r.package_name = 'com.dairy' AND r.flavor = $1
           AND (r.abi = $2 OR r.abi = 'universal') AND r.version_code > $3
           AND (r.all_companies OR EXISTS (SELECT 1 FROM apk_release_targets t
                 WHERE t.release_id = r.id AND t.company_url = $4 AND lower(t.company_prefix) = lower($5)))
         ORDER BY r.version_code DESC, (r.abi = $2) DESC, r.published_at DESC LIMIT 1",
    )
    .bind(flavor).bind(abi).bind(min_code).bind(site).bind(cp.trim())
    .fetch_optional(db)
    .await?;
    let Some(r) = row else {
        if switching {
            let label = if want_flavor == "card" { "card" } else { "standard" };
            return Ok(json!({ "success": true, "action": "none", "min_supported_version_code": 0, "latest": null,
                "message": format!("No {label} version is published for this company at this version or newer.") }));
        }
        return Ok(none);
    };
    let id: i64 = r.get("id");
    let published: Option<chrono::DateTime<chrono::Utc>> = r.get("published_at");
    let abi: String = r.get("abi");
    Ok(json!({
        "success": true,
        "action": "optional",
        "message": r.get::<String, _>("message"),
        "min_supported_version_code": 0,
        "latest": {
            "version_code": r.get::<i32, _>("version_code"),
            "version_name": r.get::<String, _>("version_name"),
            "abi": if abi == "universal" { Value::Null } else { json!(abi) },
            "flavor": r.get::<String, _>("flavor"),
            "url": format!("{}/apk/files/{}.apk", public_base(headers), id),
            "size_bytes": r.get::<i64, _>("size_bytes"),
            "sha256": r.get::<String, _>("sha256"),
            "notes": r.get::<String, _>("notes"),
            "published_at": published.map(|t| t.to_rfc3339()).unwrap_or_default(),
        }
    }))
}

/// Every update check that carries a device_id: remember what this phone runs now.
/// A higher version_code than last time is an APK install (logged as `installed`);
/// a different bundle_id is an OTA switch.
pub async fn touch_device(db: &PgPool, site: &str, cp: &str, f: &std::collections::HashMap<String, String>) {
    let get = |k: &str| f.get(k).map(|s| s.trim().to_string()).unwrap_or_default();
    let device = get("device_id");
    if device.is_empty() || device.len() > 120 {
        return;
    }
    let version_code = get("version_code").parse::<i32>().unwrap_or(0);
    let tp = get("tp");
    // app_bundle tells the bundle the phone runs; app_release doesn't, so keep the last one.
    let bundle = if tp == "app_bundle" { Some(get("bundle_id")) } else { None };
    // A phone sends several checks at once (APK, bundle, reports): one device at a
    // time, or each would see the old version and log the same install.
    let mut tx = match db.begin().await { Ok(t) => t, Err(e) => { tracing::error!("[APK] device tx: {e}"); return; } };
    if let Err(e) = sqlx::query("SELECT pg_advisory_xact_lock(hashtext('apk_device:' || $1))").bind(&device).execute(&mut *tx).await {
        tracing::error!("[APK] device lock: {e}"); return;
    }
    let res: Result<Option<(i32,)>, sqlx::Error> = sqlx::query_as("SELECT version_code FROM update_devices WHERE device_id = $1")
        .bind(&device).fetch_optional(&mut *tx).await;
    let previous = match res { Ok(p) => p.map(|(v,)| v), Err(e) => { tracing::error!("[APK] device lookup: {e}"); return; } };
    let upsert = sqlx::query(
        "INSERT INTO update_devices (device_id, company_url, company_prefix, app_id, flavor, abi, version_code, version_name,
             runtime, bundle_id, user_name, model, apk_changed_at, bundle_changed_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,COALESCE($10,''),$11,$12,NOW(),NOW())
         ON CONFLICT (device_id) DO UPDATE SET
             company_url = EXCLUDED.company_url, company_prefix = EXCLUDED.company_prefix,
             app_id = COALESCE(NULLIF(EXCLUDED.app_id, ''), update_devices.app_id),
             flavor = COALESCE(NULLIF(EXCLUDED.flavor, ''), update_devices.flavor),
             abi = COALESCE(NULLIF(EXCLUDED.abi, ''), update_devices.abi),
             apk_changed_at = CASE WHEN EXCLUDED.version_code <> update_devices.version_code THEN NOW() ELSE update_devices.apk_changed_at END,
             version_code = EXCLUDED.version_code,
             version_name = COALESCE(NULLIF(EXCLUDED.version_name, ''), update_devices.version_name),
             runtime = COALESCE(NULLIF(EXCLUDED.runtime, ''), update_devices.runtime),
             bundle_changed_at = CASE WHEN $10 IS NOT NULL AND $10 <> update_devices.bundle_id THEN NOW() ELSE update_devices.bundle_changed_at END,
             bundle_id = COALESCE($10, update_devices.bundle_id),
             user_name = COALESCE(NULLIF(EXCLUDED.user_name, ''), update_devices.user_name),
             model = COALESCE(NULLIF(EXCLUDED.model, ''), update_devices.model),
             last_seen = NOW()",
    )
    .bind(&device).bind(site).bind(cp).bind(get("app_id")).bind(get("flavor")).bind(get("abi")).bind(version_code)
    .bind(get("version_name")).bind(get("runtime")).bind(bundle).bind(get("user_name").chars().take(80).collect::<String>())
    .bind(get("model").chars().take(80).collect::<String>())
    .execute(&mut *tx).await;
    if let Err(e) = upsert { tracing::error!("[APK] device upsert: {e}"); return; }
    if let Some(prev) = previous {
        if version_code > prev && prev > 0 {
            if let Err(e) = log_installed(&mut tx, &device, prev, version_code, &get("flavor"), site, cp, None).await {
                tracing::error!("[APK] install log: {e}"); return;
            }
        }
    }
    if let Err(e) = tx.commit().await { tracing::error!("[APK] device commit: {e}"); }
}

const SEEN_MESSAGE: &str = "Seen on the new version at its next update check";

/// One `installed` row per phone + version + flavor. The phone's own report (its
/// message, e.g. "Updated from 30513") replaces the server's "seen" note; repeats are dropped.
/// Caller holds the device's advisory lock.
async fn log_installed(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, device: &str, from: i32, to: i32, flavor: &str, site: &str, cp: &str, phone_message: Option<&str>) -> Result<(), sqlx::Error> {
    let existing: Option<(i64, String)> = sqlx::query_as(
        "SELECT id, message FROM apk_reports WHERE device_id = $1 AND status = 'installed' AND to_version_code = $2 AND flavor = $3
         ORDER BY received_at ASC LIMIT 1",
    )
    .bind(device).bind(to).bind(flavor).fetch_optional(&mut **tx).await?;
    match existing {
        Some((id, message)) => {
            if let Some(m) = phone_message.filter(|m| !m.is_empty() && message == SEEN_MESSAGE) {
                sqlx::query("UPDATE apk_reports SET message = $2 WHERE id = $1").bind(id).bind(m).execute(&mut **tx).await?;
            }
        }
        None => {
            sqlx::query(
                "INSERT INTO apk_reports (device_id, status, message, from_version_code, to_version_code, flavor, company_url, company_prefix)
                 VALUES ($1,'installed',$2,$3,$4,$5,$6,$7)",
            )
            .bind(device).bind(phone_message.filter(|m| !m.is_empty()).unwrap_or(SEEN_MESSAGE)).bind(from).bind(to).bind(flavor).bind(site).bind(cp)
            .execute(&mut **tx).await?;
        }
    }
    Ok(())
}

/// tp=app_release_report: downloaded | install_started | installed | failed, from the phone.
pub async fn record_report(db: &PgPool, site: &str, cp: &str, f: &std::collections::HashMap<String, String>) -> Result<(), String> {
    let get = |k: &str| f.get(k).map(|s| s.trim().to_string()).unwrap_or_default();
    let status = get("status");
    if !["downloaded", "install_started", "installed", "failed"].contains(&status.as_str()) {
        return Err("Unknown status.".into());
    }
    let fail = |e: sqlx::Error| { tracing::error!("[APK] report: {e}"); "Update service error.".to_string() };
    let device = get("device_id");
    let message: String = get("message").chars().take(1000).collect();
    let to = get("target_version_code").parse::<i32>().unwrap_or(0);
    // The phone reports after the install, so its version_code is already the new one:
    // from_version_code (newer apps) says where it came from.
    let from = get("from_version_code").parse::<i32>().ok().filter(|v| *v > 0)
        .unwrap_or_else(|| get("version_code").parse::<i32>().unwrap_or(0));
    if status == "installed" && !device.is_empty() {
        let mut tx = db.begin().await.map_err(fail)?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('apk_device:' || $1))").bind(&device).execute(&mut *tx).await.map_err(fail)?;
        log_installed(&mut tx, &device, from, to, &get("flavor"), site, cp, Some(&message)).await.map_err(fail)?;
        return tx.commit().await.map_err(fail);
    }
    sqlx::query(
        "INSERT INTO apk_reports (device_id, status, message, from_version_code, to_version_code, flavor, company_url, company_prefix)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(&device).bind(&status).bind(&message).bind(from).bind(to)
    .bind(get("flavor")).bind(site).bind(cp)
    .execute(db).await
    .map(|_| ())
    .map_err(fail)
}

async fn download(Path(file): Path<String>) -> Result<Response, Error> {
    let Some(id) = file.strip_suffix(".apk").and_then(|s| s.parse::<i64>().ok()) else {
        return Err(error(StatusCode::NOT_FOUND, "APK not found."));
    };
    let path = storage().join(format!("{id}.apk"));
    let file = fs::File::open(&path).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound { error(StatusCode::NOT_FOUND, "APK not found.") } else { internal(e) }
    })?;
    let len = file.metadata().await.map_err(internal)?.len();
    let stream = futures_util::stream::try_unfold(file, |mut file| async move {
        let mut buffer = vec![0; 64 * 1024];
        let count = file.read(&mut buffer).await?;
        if count == 0 { Ok::<_, std::io::Error>(None) } else { buffer.truncate(count); Ok(Some((buffer, file))) }
    });
    // Exact bytes, no content-encoding: the phone compares size and sha256.
    Response::builder()
        .header("content-type", "application/vnd.android.package-archive")
        .header("content-length", len.to_string())
        .header("content-disposition", format!("attachment; filename=\"digisales-{id}.apk\""))
        .header("cache-control", "public, max-age=86400, immutable")
        .header("x-content-type-options", "nosniff")
        .body(Body::from_stream(stream))
        .map_err(internal)
}

// ---------------------------------------------------------------------------
// Upload: APK + signed manifest
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct UploadTicket {
    purpose: String,
    actor: String,
    exp: usize,
}

async fn ticket(Extension(claims): Extension<Claims>) -> Result<Response, Error> {
    let t = UploadTicket { purpose: "apk-upload".into(), actor: claims.email, exp: (chrono::Utc::now().timestamp() + 1800) as usize };
    let token = encode(&Header::default(), &t, &EncodingKey::from_secret(secret().as_bytes())).map_err(internal)?;
    Ok(([("cache-control", "private, no-store")], Json(json!({ "token": token }))).into_response())
}

#[derive(Deserialize, Clone)]
struct ApkManifest {
    package_name: String,
    version_code: i64,
    #[serde(default)]
    version_name: String,
    flavor: String,
    abi: String,
    #[serde(default)]
    runtime: String,
    sha256: String,
    size_bytes: i64,
    #[serde(default)]
    git_commit: String,
    #[serde(default)]
    built_at: String,
    #[serde(default)]
    key_id: String,
    #[serde(default)]
    signature: String,
}

/// Same message the build machine signs (scripts/ota-sign.cjs apkSigningMessage).
fn apk_signing_message(m: &ApkManifest) -> String {
    format!("dairy-apk-v1\n{}\n{}\n{}\n{}\n{}\n{}", m.package_name, m.version_code, m.flavor, m.abi, m.sha256.to_ascii_lowercase(), m.size_bytes)
}

fn signature_problem(m: &ApkManifest) -> Option<String> {
    let keys = trusted_keys();
    let Some(public) = keys.get(&m.key_id) else { return Some(format!("unknown key_id {}", m.key_id)) };
    let Ok(pk_bytes) = B64.decode(public) else { return Some("bad public key".into()) };
    let Ok(pk_arr) = <[u8; 32]>::try_from(pk_bytes.as_slice()) else { return Some("bad public key".into()) };
    let Ok(key) = VerifyingKey::from_bytes(&pk_arr) else { return Some("bad public key".into()) };
    let Ok(sig_bytes) = B64.decode(&m.signature) else { return Some("signature is not base64".into()) };
    let Ok(sig) = Signature::from_slice(&sig_bytes) else { return Some("signature is not 64 bytes".into()) };
    key.verify(apk_signing_message(m).as_bytes(), &sig).err().map(|_| "signature does not match the release key".into())
}

async fn upload(State(db): State<Db>, headers: HeaderMap, mut form: Multipart) -> Result<Response, Error> {
    let token = headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    let t = decode::<UploadTicket>(token, &DecodingKey::from_secret(secret().as_bytes()), &Validation::default())
        .map_err(|_| error(StatusCode::UNAUTHORIZED, "Upload permission expired. Please retry."))?
        .claims;
    if t.purpose != "apk-upload" {
        return Err(error(StatusCode::FORBIDDEN, "Invalid ticket purpose."));
    }
    fs::create_dir_all(storage()).await.map_err(internal)?;
    let staging = storage().join(format!(".upload-{}", uuid::Uuid::new_v4()));
    let mut manifest: Option<ApkManifest> = None;
    let mut apk: Option<(usize, String)> = None;
    let mut message = String::new();
    let mut notes = String::new();

    let result: Result<(), Error> = async {
        while let Some(mut field) = form.next_field().await.map_err(|_| error(StatusCode::BAD_REQUEST, "Invalid upload."))? {
            match field.name().unwrap_or("") {
                "apk" => {
                    if apk.is_some() { return Err(error(StatusCode::BAD_REQUEST, "One APK per upload.")); }
                    let mut file = fs::File::create(&staging).await.map_err(internal)?;
                    let (mut size, mut hash, mut head) = (0usize, Sha256::new(), Vec::<u8>::new());
                    while let Some(chunk) = field.chunk().await.map_err(|_| error(StatusCode::BAD_REQUEST, "Invalid upload."))? {
                        size += chunk.len();
                        if size > MAX_APK { return Err(error(StatusCode::PAYLOAD_TOO_LARGE, "APK exceeds 250 MB.")); }
                        head.extend(chunk.iter().take(4usize.saturating_sub(head.len())));
                        hash.update(&chunk);
                        file.write_all(&chunk).await.map_err(internal)?;
                    }
                    if head != b"PK\x03\x04" { return Err(error(StatusCode::BAD_REQUEST, "The file is not an APK.")); }
                    file.sync_all().await.map_err(internal)?;
                    apk = Some((size, format!("{:x}", hash.finalize())));
                }
                "manifest" => {
                    let text = field.text().await.map_err(|_| error(StatusCode::BAD_REQUEST, "Invalid manifest."))?;
                    manifest = Some(serde_json::from_str(&text).map_err(|_| error(StatusCode::BAD_REQUEST, "The manifest is not valid JSON."))?);
                }
                "message" => message = field.text().await.unwrap_or_default().trim().chars().take(240).collect(),
                "notes" => notes = field.text().await.unwrap_or_default().trim().chars().take(20000).collect(),
                _ => return Err(error(StatusCode::BAD_REQUEST, "Unknown upload field.")),
            }
        }
        Ok(())
    }
    .await;
    let fail = |msg: String| {
        let path = staging.clone();
        async move {
            let _ = fs::remove_file(&path).await;
            Err::<Response, Error>(error(StatusCode::BAD_REQUEST, &msg))
        }
    };
    if let Err(e) = result {
        let _ = fs::remove_file(&staging).await;
        return Err(e);
    }
    let Some((size, sha)) = apk else { return fail("Choose the .apk file.".into()).await };
    let Some(m) = manifest else { return fail("Add the APK's signed manifest (.apk.json from build-release.sh).".into()).await };
    if !PACKAGES.contains(&m.package_name.as_str()) {
        return fail(format!("{} is not a release package (dev builds are com.dairy.dev).", m.package_name)).await;
    }
    if !FLAVORS.contains(&m.flavor.as_str()) || !ABIS.contains(&m.abi.as_str()) {
        return fail(format!("Unknown flavor {} or ABI {}.", m.flavor, m.abi)).await;
    }
    if m.version_code <= 0 || m.version_code > i32::MAX as i64 { return fail("The manifest's version_code is not valid.".into()).await; }
    if m.sha256.to_ascii_lowercase() != sha || m.size_bytes != size as i64 {
        return fail("The manifest doesn't match this APK (size or sha256). Upload the .apk.json made with it.".into()).await;
    }
    if let Some(problem) = signature_problem(&m) {
        return fail(format!("The manifest's signature failed: {problem}.")).await;
    }

    let mut tx = db.begin().await.map_err(internal)?;
    let inserted = sqlx::query(
        "INSERT INTO apk_releases (package_name, version_code, version_name, flavor, abi, runtime, size_bytes, sha256,
            git_commit, built_at, key_id, signature, message, notes, uploaded_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING id",
    )
    .bind(&m.package_name).bind(m.version_code as i32).bind(&m.version_name).bind(&m.flavor).bind(&m.abi).bind(&m.runtime)
    .bind(size as i64).bind(&sha).bind(&m.git_commit).bind(&m.built_at).bind(&m.key_id).bind(&m.signature)
    .bind(&message).bind(&notes).bind(&t.actor)
    .fetch_one(&mut *tx)
    .await;
    let id: i64 = match inserted {
        Ok(row) => row.get("id"),
        Err(e) => {
            let _ = fs::remove_file(&staging).await;
            if let sqlx::Error::Database(d) = &e { if d.is_unique_violation() {
                return Err(error(StatusCode::CONFLICT, "This version is already uploaded for that flavor and ABI."));
            } }
            return Err(internal(e));
        }
    };
    log_event(&mut tx, "apk_upload", None, None, None, "", &t.actor, json!({
        "release_id": id, "version_code": m.version_code, "version_name": m.version_name,
        "flavor": m.flavor, "abi": m.abi, "size_bytes": size, "sha256": sha,
    })).await?;
    fs::rename(&staging, storage().join(format!("{id}.apk"))).await.map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    Ok((StatusCode::CREATED, Json(json!({ "data": { "id": id, "version_code": m.version_code, "flavor": m.flavor, "abi": m.abi } }))).into_response())
}

// ---------------------------------------------------------------------------
// Console
// ---------------------------------------------------------------------------

async fn list_releases(State(db): State<Db>) -> Result<Response, Error> {
    let rows = sqlx::query(
        r#"SELECT r.*,
            COALESCE((SELECT json_agg(json_build_object('company_url', t.company_url, 'company_prefix', t.company_prefix))
                      FROM apk_release_targets t WHERE t.release_id = r.id), '[]') AS targets,
            (SELECT COUNT(*) FROM update_devices d
              WHERE d.version_code >= r.version_code AND d.flavor = r.flavor AND (d.abi = r.abi OR r.abi = 'universal')
                AND (r.all_companies OR EXISTS (SELECT 1 FROM apk_release_targets t WHERE t.release_id = r.id
                     AND t.company_url = d.company_url AND lower(t.company_prefix) = lower(d.company_prefix)))) AS installed,
            (SELECT COUNT(*) FROM update_devices d
              WHERE d.version_code < r.version_code AND d.flavor = r.flavor AND (d.abi = r.abi OR r.abi = 'universal')
                AND d.last_seen > NOW() - INTERVAL '30 days'
                AND (r.all_companies OR EXISTS (SELECT 1 FROM apk_release_targets t WHERE t.release_id = r.id
                     AND t.company_url = d.company_url AND lower(t.company_prefix) = lower(d.company_prefix)))) AS waiting,
            (SELECT COUNT(DISTINCT device_id) FROM apk_reports x WHERE x.to_version_code = r.version_code AND x.flavor = r.flavor AND x.status = 'failed') AS failed
           FROM apk_releases r ORDER BY r.version_code DESC, r.flavor, r.abi LIMIT 300"#,
    )
    .fetch_all(db.as_ref())
    .await
    .map_err(internal)?;
    let data: Vec<Value> = rows.iter().map(|r| {
        let ts = |k: &str| r.get::<Option<chrono::DateTime<chrono::Utc>>, _>(k).map(|t| t.to_rfc3339());
        json!({
            "id": r.get::<i64, _>("id"),
            "package_name": r.get::<String, _>("package_name"),
            "version_code": r.get::<i32, _>("version_code"),
            "version_name": r.get::<String, _>("version_name"),
            "flavor": r.get::<String, _>("flavor"),
            "abi": r.get::<String, _>("abi"),
            "runtime": r.get::<String, _>("runtime"),
            "size_bytes": r.get::<i64, _>("size_bytes"),
            "sha256": r.get::<String, _>("sha256"),
            "git_commit": r.get::<String, _>("git_commit"),
            "built_at": r.get::<String, _>("built_at"),
            "message": r.get::<String, _>("message"),
            "notes": r.get::<String, _>("notes"),
            "status": r.get::<String, _>("status"),
            "all_companies": r.get::<bool, _>("all_companies"),
            "uploaded_by": r.get::<String, _>("uploaded_by"),
            "created_at": r.get::<chrono::DateTime<chrono::Utc>, _>("created_at").to_rfc3339(),
            "published_at": ts("published_at"),
            "published_by": r.get::<Option<String>, _>("published_by"),
            "withdrawn_at": ts("withdrawn_at"),
            "withdrawn_by": r.get::<Option<String>, _>("withdrawn_by"),
            "withdrawn_reason": r.get::<Option<String>, _>("withdrawn_reason"),
            "targets": r.get::<Value, _>("targets"),
            "counts": {
                "installed": r.get::<i64, _>("installed"),
                "waiting": r.get::<i64, _>("waiting"),
                "failed": r.get::<i64, _>("failed"),
            },
        })
    }).collect();
    Ok(Json(json!({ "data": data })).into_response())
}

#[derive(Deserialize)]
struct Target {
    company_url: String,
    company_prefix: String,
}

#[derive(Deserialize)]
struct PublishBody {
    #[serde(default)]
    all_companies: bool,
    #[serde(default)]
    targets: Vec<Target>,
    message: Option<String>,
    notes: Option<String>,
}

async fn publish(State(db): State<Db>, Extension(claims): Extension<Claims>, Path(id): Path<i64>, Json(body): Json<PublishBody>) -> Result<Response, Error> {
    if !body.all_companies && body.targets.is_empty() {
        return Err(error(StatusCode::BAD_REQUEST, "Pick the companies, or All companies."));
    }
    let mut tx = db.begin().await.map_err(internal)?;
    let updated = sqlx::query(
        "UPDATE apk_releases SET status = 'published', all_companies = $2,
            message = COALESCE($3, message), notes = COALESCE($4, notes),
            published_at = COALESCE(published_at, NOW()), published_by = $5,
            withdrawn_at = NULL, withdrawn_by = NULL, withdrawn_reason = NULL
         WHERE id = $1",
    )
    .bind(id).bind(body.all_companies).bind(&body.message).bind(&body.notes).bind(&claims.email)
    .execute(&mut *tx).await.map_err(internal)?;
    if updated.rows_affected() == 0 {
        return Err(error(StatusCode::NOT_FOUND, "APK release not found."));
    }
    sqlx::query("DELETE FROM apk_release_targets WHERE release_id = $1").bind(id).execute(&mut *tx).await.map_err(internal)?;
    if !body.all_companies {
        for t in &body.targets {
            sqlx::query("INSERT INTO apk_release_targets (release_id, company_url, company_prefix) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING")
                .bind(id).bind(norm_site(&t.company_url)).bind(t.company_prefix.trim())
                .execute(&mut *tx).await.map_err(internal)?;
        }
    }
    log_event(&mut tx, "apk_publish", None, None, None, "", &claims.email, json!({
        "release_id": id, "all_companies": body.all_companies,
        "targets": body.targets.iter().map(|t| json!({"company_url": norm_site(&t.company_url), "company_prefix": t.company_prefix})).collect::<Vec<_>>(),
    })).await?;
    tx.commit().await.map_err(internal)?;
    Ok(Json(json!({ "ok": true })).into_response())
}

#[derive(Deserialize)]
struct ReasonBody {
    reason: String,
}

async fn withdraw(State(db): State<Db>, Extension(claims): Extension<Claims>, Path(id): Path<i64>, Json(body): Json<ReasonBody>) -> Result<Response, Error> {
    let reason = require_reason(&body.reason)?;
    let mut tx = db.begin().await.map_err(internal)?;
    let updated = sqlx::query(
        "UPDATE apk_releases SET status = 'withdrawn', withdrawn_at = NOW(), withdrawn_by = $2, withdrawn_reason = $3 WHERE id = $1",
    )
    .bind(id).bind(&claims.email).bind(&reason)
    .execute(&mut *tx).await.map_err(internal)?;
    if updated.rows_affected() == 0 {
        return Err(error(StatusCode::NOT_FOUND, "APK release not found."));
    }
    log_event(&mut tx, "apk_withdraw", None, None, None, &reason, &claims.email, json!({ "release_id": id })).await?;
    tx.commit().await.map_err(internal)?;
    Ok(Json(json!({ "ok": true })).into_response())
}

/// What phones reported for this release's version (download, install, failures).
async fn release_reports(State(db): State<Db>, Path(id): Path<i64>) -> Result<Response, Error> {
    let rows = sqlx::query(
        // One `installed` row per phone (older data logged it once per concurrent check):
        // the phone's own message wins over the server's "seen" note, from = where it really started.
        "SELECT * FROM (
             SELECT x.*, d.user_name, d.model,
                    ROW_NUMBER() OVER w AS n,
                    MIN(NULLIF(x.from_version_code, x.to_version_code)) OVER (PARTITION BY x.device_id, x.status, x.to_version_code, x.flavor) AS first_from
               FROM apk_reports x
               JOIN apk_releases r ON r.id = $1 AND x.to_version_code = r.version_code AND (x.flavor = r.flavor OR x.flavor = '')
               LEFT JOIN update_devices d ON d.device_id = x.device_id
             WINDOW w AS (PARTITION BY x.device_id, x.status, x.to_version_code, x.flavor
                          ORDER BY (x.message = 'Seen on the new version at its next update check'), x.received_at ASC)
         ) q
         WHERE q.status <> 'installed' OR q.n = 1
         ORDER BY q.received_at DESC LIMIT 500",
    )
    .bind(id).fetch_all(db.as_ref()).await.map_err(internal)?;
    let data: Vec<Value> = rows.iter().map(|r| json!({
        "device_id": r.get::<String, _>("device_id"),
        "status": r.get::<String, _>("status"),
        "message": r.get::<String, _>("message"),
        "from_version_code": r.get::<Option<i32>, _>("first_from").unwrap_or_else(|| r.get::<i32, _>("from_version_code")),
        "to_version_code": r.get::<i32, _>("to_version_code"),
        "company_url": r.get::<String, _>("company_url"),
        "company_prefix": r.get::<String, _>("company_prefix"),
        "user_name": r.get::<Option<String>, _>("user_name"),
        "model": r.get::<Option<String>, _>("model"),
        "received_at": r.get::<chrono::DateTime<chrono::Utc>, _>("received_at").to_rfc3339(),
    })).collect();
    Ok(Json(json!({ "data": data })).into_response())
}

/// Every phone with what it runs and whether that is the newest offered to it
/// (APK for its company + flavor + ABI; JS bundle for its company + runtime).
async fn phones(State(db): State<Db>) -> Result<Response, Error> {
    let rows = sqlx::query(
        r#"SELECT d.*,
             (SELECT MAX(r.version_code) FROM apk_releases r
               WHERE r.status = 'published' AND r.flavor = d.flavor AND (r.abi = d.abi OR r.abi = 'universal')
                 AND (r.all_companies OR EXISTS (SELECT 1 FROM apk_release_targets t WHERE t.release_id = r.id
                      AND t.company_url = d.company_url AND lower(t.company_prefix) = lower(d.company_prefix)))) AS latest_apk,
             (SELECT b.bundle_id FROM ota_bundles b JOIN ota_bundle_runtimes rt ON rt.bundle_id = b.bundle_id AND rt.runtime = d.runtime
               WHERE b.status = 'published'
                 AND (b.all_companies OR EXISTS (SELECT 1 FROM ota_bundle_targets t WHERE t.bundle_id = b.bundle_id
                      AND t.company_url = d.company_url AND t.company_prefix = d.company_prefix))
               ORDER BY b.published_at DESC NULLS LAST LIMIT 1) AS latest_bundle,
             (SELECT y.status || ' · ' || y.bundle_id FROM ota_reports y WHERE y.device_id = d.device_id ORDER BY y.received_at DESC LIMIT 1) AS last_ota_report,
             (SELECT y.status || ' · ' || y.to_version_code FROM apk_reports y WHERE y.device_id = d.device_id ORDER BY y.received_at DESC LIMIT 1) AS last_apk_report
           FROM update_devices d ORDER BY d.last_seen DESC LIMIT 2000"#,
    )
    .fetch_all(db.as_ref()).await.map_err(internal)?;
    let data: Vec<Value> = rows.iter().map(|r| {
        let ts = |k: &str| r.get::<Option<chrono::DateTime<chrono::Utc>>, _>(k).map(|t| t.to_rfc3339());
        let version_code = r.get::<i32, _>("version_code");
        let latest_apk = r.get::<Option<i32>, _>("latest_apk");
        let bundle = r.get::<String, _>("bundle_id");
        let latest_bundle = r.get::<Option<String>, _>("latest_bundle");
        json!({
            "device_id": r.get::<String, _>("device_id"),
            "company_url": r.get::<String, _>("company_url"),
            "company_prefix": r.get::<String, _>("company_prefix"),
            "user_name": r.get::<String, _>("user_name"),
            "model": r.get::<String, _>("model"),
            "flavor": r.get::<String, _>("flavor"),
            "abi": r.get::<String, _>("abi"),
            "version_code": version_code,
            "version_name": r.get::<String, _>("version_name"),
            "runtime": r.get::<String, _>("runtime"),
            "bundle_id": bundle,
            "latest_apk": latest_apk,
            "latest_bundle": latest_bundle,
            // No published APK above it = up to date; same for bundles (none published for its runtime = up to date).
            "apk_up_to_date": latest_apk.map(|l| version_code >= l).unwrap_or(true),
            "bundle_up_to_date": latest_bundle.as_deref().map(|l| l == bundle).unwrap_or(true),
            "last_ota_report": r.get::<Option<String>, _>("last_ota_report"),
            "last_apk_report": r.get::<Option<String>, _>("last_apk_report"),
            "first_seen": r.get::<chrono::DateTime<chrono::Utc>, _>("first_seen").to_rfc3339(),
            "last_seen": r.get::<chrono::DateTime<chrono::Utc>, _>("last_seen").to_rfc3339(),
            "apk_changed_at": ts("apk_changed_at"),
            "bundle_changed_at": ts("bundle_changed_at"),
        })
    }).collect();
    Ok(Json(json!({ "data": data })).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_message_matches_the_build_script() {
        let m = ApkManifest {
            package_name: "com.dairy".into(), version_code: 999, version_name: "1.0.999".into(), flavor: "standard".into(),
            abi: "arm64-v8a".into(), runtime: String::new(),
            sha256: "083e98f8e27361360e05ce810f1a78875731379748b5536c6c807d700ae5ad5d".into(), size_bytes: 5000,
            git_commit: String::new(), built_at: String::new(), key_id: "4d98ebbc8eba".into(),
            signature: "vQSIltgLrYVXEcCpdsAKLb0JxeajCMEeObeAfsXDXuD2D2jlLSbCBUYnNOUpey/K0tM5r01fbX2nXa2YTfYKDg==".into(),
        };
        assert_eq!(signature_problem(&m), None);
        let tampered = ApkManifest { version_code: 1000, ..m };
        assert!(signature_problem(&tampered).is_some());
    }
}
