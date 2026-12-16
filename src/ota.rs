//! Central over-the-air (OTA) JS bundle updates for the DigiSales app
//! (app repo: docs/central-updates-service.md, docs/ota-js-bundle-updates.md).
//!
//! Phone side (public, no login, same JSON the ERP used to send):
//!   POST {base}/updates            multipart: tp=app_bundle | app_bundle_report | app_release (apk_updates.rs), site, cp, ...
//!   GET  {base}/ota/files/{id}.zip the bundle zip (exact bytes; size + sha256 + signature checked on the phone)
//!
//! Console side (admin JWT):
//!   POST /ota/tickets              short-lived upload ticket (the zip goes straight to this server)
//!   POST /ota/upload               zip + signed manifests (standard, card); signatures verified here
//!   GET  /ota/bundles              builds with per-status counts
//!   POST /ota/bundles/{id}/publish targets (all or chosen companies), mandatory, notes
//!   POST /ota/bundles/{id}/withdraw  reason required
//!   GET  /ota/bundles/{id}/reports what each phone did with it
//!   GET  /ota/devices              each phone: latest report, bundle, company
//!   GET  /ota/pins                 active + past rollbacks
//!   POST /ota/rollback             pin a bundle (or the built-in one) for a company or all; reason required
//!   POST /ota/pins/{id}/clear      back to "newest published"; reason required
//!   GET  /ota/runtimes             runtimes phones asked with in the last 30 days
//!   GET  /ota/events               audit log (who did what, why)
use std::{collections::HashMap, path::PathBuf, sync::Arc};

use axum::{
    Extension, Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Multipart, Path, Query, State},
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
use tokio::{fs, io::AsyncWriteExt};

use crate::authentication::guard::Claims;

const MAX_BUNDLE: usize = 100 * 1024 * 1024;
/// Trusted OTA release keys (key_id → raw 32-byte Ed25519 public key, base64).
/// Extra keys: OTA_PUBLIC_KEYS="id1:base64,id2:base64".
const DEFAULT_KEYS: &[(&str, &str)] = &[("4d98ebbc8eba", "u1R3Zq1VsRuKxwE62lwvI7xg+KkM5b9KhcVpFpit0SE=")];

type Db = Arc<PgPool>;
type Error = (StatusCode, Json<Value>);

fn error(status: StatusCode, message: &str) -> Error {
    (status, Json(json!({ "error": message })))
}
fn internal(e: impl std::fmt::Display) -> Error {
    tracing::error!("[OTA] {e}");
    error(StatusCode::INTERNAL_SERVER_ERROR, "OTA storage is unavailable.")
}
fn storage() -> PathBuf {
    std::env::var("OTA_STORAGE_DIR").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("data/ota-bundles"))
}
fn secret() -> String {
    std::env::var("JWT_SECRET").unwrap_or_else(|_| "change_me".into())
}

/// Company identity as phones send it: lower-case URL with one trailing '/'.
pub(crate) fn norm_site(site: &str) -> String {
    format!("{}/", site.trim().trim_end_matches('/').to_ascii_lowercase())
}

fn valid_bundle_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 80 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

// ---------------------------------------------------------------------------
// Routers
// ---------------------------------------------------------------------------

/// Public phone endpoint, mounted at {base}/updates.
pub fn updates_route(db: Db) -> Router {
    Router::new().route("/", post(phone_updates)).with_state(db)
}

/// Console + file routes, mounted at {base}/ota.
pub fn ota_route(db: Db) -> Router {
    Router::new()
        .route("/tickets", post(ticket))
        .route("/bundles", get(list_bundles))
        .route("/bundles/{id}/publish", post(publish))
        .route("/bundles/{id}/withdraw", post(withdraw))
        .route("/bundles/{id}/reports", get(bundle_reports))
        .route("/devices", get(devices))
        .route("/pins", get(pins))
        .route("/rollback", post(rollback))
        .route("/pins/{id}/clear", post(clear_pin))
        .route("/runtimes", get(runtimes))
        .route("/events", get(events))
        .route_layer(middleware::from_fn(crate::authentication::guard::require_auth))
        // Below: no admin JWT. Upload carries its own short ticket; files are public.
        .route("/upload", post(upload).layer(DefaultBodyLimit::max(MAX_BUNDLE + 1024 * 1024)))
        .route("/files/{file}", get(download))
        .with_state(db)
}

// ---------------------------------------------------------------------------
// Phone endpoint
// ---------------------------------------------------------------------------

async fn read_form(mut form: Multipart) -> Result<HashMap<String, String>, Error> {
    let mut out = HashMap::new();
    while let Some(field) = form.next_field().await.map_err(|_| error(StatusCode::BAD_REQUEST, "Invalid form."))? {
        let name = field.name().unwrap_or("").to_string();
        let text = field.text().await.map_err(|_| error(StatusCode::BAD_REQUEST, "Invalid form."))?;
        if name.len() <= 40 && text.len() <= 4000 {
            out.insert(name, text);
        }
    }
    Ok(out)
}

fn phone_reply(value: Value) -> Response {
    ([("cache-control", "no-store")], Json(value)).into_response()
}

/// Public URL of this server's {base}, for the zip links in replies.
pub(crate) fn public_base(headers: &HeaderMap) -> String {
    if let Ok(url) = std::env::var("OTA_PUBLIC_URL") {
        return url.trim_end_matches('/').to_string();
    }
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get("host"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let base = std::env::var("BASE_URL").unwrap_or_default();
    format!("https://{host}{}", base.trim_end_matches('/'))
}

async fn phone_updates(State(db): State<Db>, headers: HeaderMap, form: Multipart) -> Response {
    let f = match read_form(form).await {
        Ok(f) => f,
        Err(_) => return phone_reply(json!({ "success": false, "message": "Invalid form." })),
    };
    let get = |k: &str| f.get(k).map(|s| s.trim().to_string()).unwrap_or_default();
    let site = norm_site(&get("site"));
    let cp = get("cp");
    if get("site").is_empty() || cp.is_empty() {
        return phone_reply(json!({ "success": false, "message": "site and cp are required." }));
    }
    // Who is on which APK and bundle (console → Phones).
    crate::apk_updates::touch_device(&db, &site, &cp, &f).await;
    match get("tp").as_str() {
        "app_release_report" => match crate::apk_updates::record_report(&db, &site, &cp, &f).await {
            Ok(()) => phone_reply(json!({ "success": true })),
            Err(m) => phone_reply(json!({ "success": false, "message": m })),
        },
        "app_bundle" => match offer_bundle(&db, &headers, &site, &cp, &f).await {
            Ok(v) => phone_reply(v),
            Err(e) => {
                tracing::error!("[OTA] app_bundle failed: {e}");
                phone_reply(json!({ "success": false, "message": "Update service error." }))
            }
        },
        "app_bundle_report" => {
            let status = get("status");
            if !["downloaded", "healthy", "rolled_back", "failed"].contains(&status.as_str()) {
                return phone_reply(json!({ "success": false, "message": "Unknown status." }));
            }
            let res = sqlx::query(
                "INSERT INTO ota_reports (bundle_id, runtime, status, message, device_id, version_code, flavor, company_url, company_prefix)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
            )
            .bind(get("bundle_id")).bind(get("runtime")).bind(&status)
            .bind(get("message").chars().take(1000).collect::<String>())
            .bind(get("device_id")).bind(get("version_code")).bind(get("flavor"))
            .bind(&site).bind(&cp)
            .execute(db.as_ref())
            .await;
            match res {
                Ok(_) => phone_reply(json!({ "success": true })),
                Err(e) => {
                    tracing::error!("[OTA] report failed: {e}");
                    phone_reply(json!({ "success": false, "message": "Update service error." }))
                }
            }
        }
        // APK offers (apk_updates.rs): the same reply the ERP's tp=app_release gave.
        "app_release" => {
            let version_code = get("version_code").parse::<i64>().unwrap_or(0);
            match crate::apk_updates::offer_release(&db, &headers, &site, &cp, version_code, &get("abi"), &get("flavor"), &get("want_flavor")).await {
                Ok(v) => phone_reply(v),
                Err(e) => {
                    tracing::error!("[OTA] app_release failed: {e}");
                    phone_reply(json!({ "success": false, "message": "Update service error." }))
                }
            }
        }
        _ => phone_reply(json!({ "success": false, "message": "Unknown operation." })),
    }
}

/// tp=app_bundle: the selection rules of ota-js-bundle-updates.md §3.
async fn offer_bundle(db: &PgPool, headers: &HeaderMap, site: &str, cp: &str, f: &HashMap<String, String>) -> Result<Value, sqlx::Error> {
    let get = |k: &str| f.get(k).map(|s| s.trim().to_string()).unwrap_or_default();
    let runtime = get("runtime");
    let current = get("bundle_id");
    let none = json!({ "success": true, "action": "none", "message": "", "bundle": null });
    if runtime.is_empty() {
        return Ok(none);
    }
    // Remember what phones ask with (runtimes in the field).
    let _ = sqlx::query(
        "INSERT INTO ota_checks (company_url, company_prefix, runtime, flavor, version_code, app_id, current_bundle)
         VALUES ($1,$2,$3,$4,$5,$6,$7)
         ON CONFLICT (company_url, company_prefix, runtime, flavor, version_code, app_id, current_bundle)
         DO UPDATE SET checks = ota_checks.checks + 1, last_seen = NOW()",
    )
    .bind(site).bind(cp).bind(&runtime).bind(get("flavor")).bind(get("version_code")).bind(get("app_id")).bind(&current)
    .execute(db)
    .await;

    // 1. A pin for this company wins over a pin for everyone.
    let pin = sqlx::query(
        "SELECT p.bundle_id, p.built_in, p.mandatory FROM ota_pins p
         WHERE p.cleared_at IS NULL
           AND ((p.company_url = $1 AND p.company_prefix = $2) OR p.company_url IS NULL)
         ORDER BY (p.company_url IS NULL), p.set_at DESC LIMIT 1",
    )
    .bind(site).bind(cp)
    .fetch_optional(db)
    .await?;
    if let Some(pin) = pin {
        let built_in: bool = pin.get("built_in");
        let mandatory: bool = pin.get("mandatory");
        if built_in {
            return Ok(if current.is_empty() { none } else {
                json!({ "success": true, "action": "reset", "message": "", "bundle": null })
            });
        }
        if let Some(pinned) = pin.get::<Option<String>, _>("bundle_id") {
            // Only phones whose runtime the pinned bundle was built for; others fall through.
            if let Some(b) = bundle_for_runtime(db, headers, &pinned, &runtime, Some(mandatory)).await? {
                return Ok(if current == pinned { none } else {
                    json!({ "success": true, "action": "update", "message": "", "bundle": b })
                });
            }
        }
    }

    // 2. Newest published bundle for this runtime, targeted at this company.
    let newest = sqlx::query(
        "SELECT b.bundle_id FROM ota_bundles b
         JOIN ota_bundle_runtimes r ON r.bundle_id = b.bundle_id AND r.runtime = $1
         WHERE b.status = 'published'
           AND (b.all_companies OR EXISTS (SELECT 1 FROM ota_bundle_targets t
                 WHERE t.bundle_id = b.bundle_id AND t.company_url = $2 AND t.company_prefix = $3))
         ORDER BY b.published_at DESC NULLS LAST LIMIT 1",
    )
    .bind(&runtime).bind(site).bind(cp)
    .fetch_optional(db)
    .await?;
    if let Some(row) = newest {
        let id: String = row.get("bundle_id");
        if id == current {
            return Ok(none);
        }
        if let Some(b) = bundle_for_runtime(db, headers, &id, &runtime, None).await? {
            return Ok(json!({ "success": true, "action": "update", "message": "", "bundle": b }));
        }
    }

    // 3. Nothing to offer: a phone on a withdrawn bundle goes back to the built-in one.
    if !current.is_empty() {
        let withdrawn: Option<(String,)> = sqlx::query_as("SELECT status FROM ota_bundles WHERE bundle_id = $1")
            .bind(&current)
            .fetch_optional(db)
            .await?;
        if matches!(withdrawn, Some((ref s,)) if s == "withdrawn") {
            return Ok(json!({ "success": true, "action": "reset", "message": "", "bundle": null }));
        }
    }
    Ok(none)
}

async fn bundle_for_runtime(db: &PgPool, headers: &HeaderMap, id: &str, runtime: &str, mandatory: Option<bool>) -> Result<Option<Value>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT b.bundle_id, b.size_bytes, b.sha256, b.notes, b.mandatory, b.published_at, b.created_at,
                r.runtime, r.key_id, r.signature
         FROM ota_bundles b JOIN ota_bundle_runtimes r ON r.bundle_id = b.bundle_id
         WHERE b.bundle_id = $1 AND r.runtime = $2 AND b.status <> 'withdrawn' LIMIT 1",
    )
    .bind(id).bind(runtime)
    .fetch_optional(db)
    .await?;
    Ok(row.map(|r| {
        let published: Option<chrono::DateTime<chrono::Utc>> = r.get("published_at");
        let created: chrono::DateTime<chrono::Utc> = r.get("created_at");
        json!({
            "bundle_id": r.get::<String, _>("bundle_id"),
            "runtime": r.get::<String, _>("runtime"),
            "url": format!("{}/ota/files/{}.zip", public_base(headers), id),
            "size_bytes": r.get::<i64, _>("size_bytes"),
            "sha256": r.get::<String, _>("sha256"),
            "notes": r.get::<String, _>("notes"),
            "mandatory": mandatory.unwrap_or(r.get::<bool, _>("mandatory")),
            "published_at": published.unwrap_or(created).format("%Y-%m-%d %H:%M:%S").to_string(),
            "key_id": r.get::<String, _>("key_id"),
            "signature": r.get::<String, _>("signature"),
        })
    }))
}

async fn download(Path(file): Path<String>) -> Result<Response, Error> {
    let id = file.strip_suffix(".zip").unwrap_or("");
    if !valid_bundle_id(id) {
        return Err(error(StatusCode::NOT_FOUND, "Bundle not found."));
    }
    let path = storage().join(format!("{id}.zip"));
    let bytes = fs::read(&path).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound { error(StatusCode::NOT_FOUND, "Bundle not found.") } else { internal(e) }
    })?;
    // Exact bytes, no content-encoding: the phone compares size and sha256.
    Response::builder()
        .header("content-type", "application/zip")
        .header("content-length", bytes.len().to_string())
        .header("cache-control", "public, max-age=86400, immutable")
        .header("x-content-type-options", "nosniff")
        .body(Body::from(bytes))
        .map_err(internal)
}

// ---------------------------------------------------------------------------
// Upload (ticket + direct multipart)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct UploadTicket {
    purpose: String,
    actor: String,
    exp: usize,
}

async fn ticket(Extension(claims): Extension<Claims>) -> Result<Response, Error> {
    let t = UploadTicket { purpose: "ota-upload".into(), actor: claims.email, exp: (chrono::Utc::now().timestamp() + 900) as usize };
    let token = encode(&Header::default(), &t, &EncodingKey::from_secret(secret().as_bytes())).map_err(internal)?;
    Ok(([("cache-control", "private, no-store")], Json(json!({ "token": token }))).into_response())
}

pub(crate) fn trusted_keys() -> HashMap<String, String> {
    let mut keys: HashMap<String, String> = DEFAULT_KEYS.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    if let Ok(extra) = std::env::var("OTA_PUBLIC_KEYS") {
        for pair in extra.split(',') {
            if let Some((id, key)) = pair.split_once(':') {
                keys.insert(id.trim().to_string(), key.trim().to_string());
            }
        }
    }
    keys
}

/// Same message the build machine signs (scripts/ota-sign.cjs).
fn signature_problem(m: &Manifest) -> Option<String> {
    let keys = trusted_keys();
    let Some(public) = keys.get(&m.key_id) else { return Some(format!("unknown key_id {}", m.key_id)) };
    let Ok(pk_bytes) = B64.decode(public) else { return Some("bad public key".into()) };
    let Ok(pk_arr) = <[u8; 32]>::try_from(pk_bytes.as_slice()) else { return Some("bad public key".into()) };
    let Ok(key) = VerifyingKey::from_bytes(&pk_arr) else { return Some("bad public key".into()) };
    let Ok(sig_bytes) = B64.decode(&m.signature) else { return Some("signature is not base64".into()) };
    let Ok(sig) = Signature::from_slice(&sig_bytes) else { return Some("signature is not 64 bytes".into()) };
    let message = format!("dairy-ota-v1\n{}\n{}\n{}\n{}", m.bundle_id, m.runtime, m.sha256.to_ascii_lowercase(), m.size_bytes);
    key.verify(message.as_bytes(), &sig).err().map(|_| "signature does not match the release key".into())
}

#[derive(Deserialize, Clone)]
struct Manifest {
    bundle_id: String,
    flavor: String,
    runtime: String,
    sha256: String,
    size_bytes: i64,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    mandatory: bool,
    #[serde(default)]
    git_commit: String,
    #[serde(default)]
    built_at: String,
    #[serde(default)]
    key_id: String,
    #[serde(default)]
    signature: String,
}

async fn upload(State(db): State<Db>, headers: HeaderMap, mut form: Multipart) -> Result<Response, Error> {
    let token = headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    let t = decode::<UploadTicket>(token, &DecodingKey::from_secret(secret().as_bytes()), &Validation::default())
        .map_err(|_| error(StatusCode::UNAUTHORIZED, "Upload permission expired. Please retry."))?
        .claims;
    if t.purpose != "ota-upload" {
        return Err(error(StatusCode::FORBIDDEN, "Invalid ticket purpose."));
    }
    fs::create_dir_all(storage()).await.map_err(internal)?;
    let staging = storage().join(format!(".upload-{}", uuid::Uuid::new_v4()));
    let mut manifests: Vec<Manifest> = Vec::new();
    let mut zip: Option<(usize, String)> = None;

    let result: Result<(), Error> = async {
        while let Some(mut field) = form.next_field().await.map_err(|_| error(StatusCode::BAD_REQUEST, "Invalid upload."))? {
            match field.name().unwrap_or("") {
                "zip" => {
                    if zip.is_some() { return Err(error(StatusCode::BAD_REQUEST, "Only one bundle zip is allowed.")); }
                    let mut file = fs::File::create(&staging).await.map_err(internal)?;
                    let (mut size, mut hash, mut head) = (0usize, Sha256::new(), Vec::<u8>::new());
                    while let Some(chunk) = field.chunk().await.map_err(|_| error(StatusCode::BAD_REQUEST, "Invalid upload."))? {
                        size += chunk.len();
                        if size > MAX_BUNDLE { return Err(error(StatusCode::PAYLOAD_TOO_LARGE, "Bundle exceeds 100 MB.")); }
                        head.extend(chunk.iter().take(4usize.saturating_sub(head.len())));
                        hash.update(&chunk);
                        file.write_all(&chunk).await.map_err(internal)?;
                    }
                    if head != b"PK\x03\x04" { return Err(error(StatusCode::BAD_REQUEST, "The bundle is not a zip file.")); }
                    file.sync_all().await.map_err(internal)?;
                    zip = Some((size, format!("{:x}", hash.finalize())));
                }
                "manifest" => {
                    let text = field.text().await.map_err(|_| error(StatusCode::BAD_REQUEST, "Invalid manifest."))?;
                    let m: Manifest = serde_json::from_str(&text).map_err(|_| error(StatusCode::BAD_REQUEST, "A manifest is not valid JSON."))?;
                    manifests.push(m);
                }
                _ => return Err(error(StatusCode::BAD_REQUEST, "Unknown upload field.")),
            }
        }
        Ok(())
    }
    .await;
    if let Err(e) = result {
        let _ = fs::remove_file(&staging).await;
        return Err(e);
    }
    let staging_for_fail = staging.clone();
    let fail = move |msg: String| {
        let path = staging_for_fail.clone();
        async move {
            let _ = fs::remove_file(&path).await;
            Err::<Response, Error>(error(StatusCode::BAD_REQUEST, &msg))
        }
    };
    let Some((size, sha)) = zip else { return fail("Choose the bundle .zip.".into()).await };
    if manifests.is_empty() { return fail("Add the signed manifests (.standard.json and .card.json).".into()).await; }
    let id = manifests[0].bundle_id.clone();
    if !valid_bundle_id(&id) { return fail("The manifest's bundle_id is not valid.".into()).await; }
    if id.ends_with("-dirty") { return fail("This bundle was built with uncommitted changes (-dirty). Build from a commit.".into()).await; }
    let mut flavors = std::collections::HashSet::new();
    for m in &manifests {
        if m.bundle_id != id { return fail("The manifests belong to different bundles.".into()).await; }
        if !flavors.insert(m.flavor.clone()) { return fail(format!("Two manifests for the {} flavor.", m.flavor)).await; }
        if m.sha256.to_ascii_lowercase() != sha || m.size_bytes != size as i64 {
            return fail(format!("The {} manifest doesn't match this zip (size or sha256).", m.flavor)).await;
        }
        if m.runtime.is_empty() { return fail(format!("The {} manifest has no runtime.", m.flavor)).await; }
        if let Some(problem) = signature_problem(m) {
            return fail(format!("The {} manifest's signature failed: {problem}.", m.flavor)).await;
        }
    }
    let target = storage().join(format!("{id}.zip"));
    if target.exists() { return fail("This bundle is already uploaded.".into()).await; }

    let first = manifests[0].clone();
    let mut tx = db.begin().await.map_err(internal)?;
    let inserted = sqlx::query(
        "INSERT INTO ota_bundles (bundle_id, git_commit, notes, mandatory, size_bytes, sha256, uploaded_by, built_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(&id).bind(&first.git_commit).bind(&first.notes).bind(first.mandatory)
    .bind(size as i64).bind(&sha).bind(&t.actor).bind(&first.built_at)
    .execute(&mut *tx)
    .await;
    if let Err(e) = inserted {
        let _ = fs::remove_file(&staging).await;
        if let sqlx::Error::Database(d) = &e { if d.is_unique_violation() { return Err(error(StatusCode::CONFLICT, "This bundle is already uploaded.")); } }
        return Err(internal(e));
    }
    for m in &manifests {
        sqlx::query("INSERT INTO ota_bundle_runtimes (bundle_id, flavor, runtime, key_id, signature) VALUES ($1,$2,$3,$4,$5)")
            .bind(&id).bind(&m.flavor).bind(&m.runtime).bind(&m.key_id).bind(&m.signature)
            .execute(&mut *tx).await.map_err(internal)?;
    }
    log_event(&mut tx, "upload", Some(&id), None, None, "", &t.actor,
        json!({ "flavors": manifests.iter().map(|m| json!({"flavor": m.flavor, "runtime": m.runtime})).collect::<Vec<_>>(), "size_bytes": size, "sha256": sha })).await?;
    fs::rename(&staging, &target).await.map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    Ok((StatusCode::CREATED, Json(json!({ "data": { "bundle_id": id, "size_bytes": size, "sha256": sha } }))).into_response())
}

pub(crate) async fn log_event(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, action: &str, bundle: Option<&str>, url: Option<&str>, cp: Option<&str>,
    reason: &str, actor: &str, details: Value) -> Result<(), Error> {
    sqlx::query("INSERT INTO ota_events (action, bundle_id, company_url, company_prefix, reason, actor, details) VALUES ($1,$2,$3,$4,$5,$6,$7)")
        .bind(action).bind(bundle).bind(url).bind(cp).bind(reason).bind(actor).bind(details)
        .execute(&mut **tx).await.map_err(internal)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Console: builds
// ---------------------------------------------------------------------------

async fn list_bundles(State(db): State<Db>) -> Result<Response, Error> {
    let rows = sqlx::query(
        r#"SELECT b.*,
            COALESCE((SELECT json_agg(json_build_object('flavor', r.flavor, 'runtime', r.runtime) ORDER BY r.flavor)
                      FROM ota_bundle_runtimes r WHERE r.bundle_id = b.bundle_id), '[]') AS runtimes,
            COALESCE((SELECT json_agg(json_build_object('company_url', t.company_url, 'company_prefix', t.company_prefix))
                      FROM ota_bundle_targets t WHERE t.bundle_id = b.bundle_id), '[]') AS targets,
            (SELECT COUNT(DISTINCT device_id) FROM ota_reports x WHERE x.bundle_id = b.bundle_id AND x.status = 'downloaded') AS downloaded,
            (SELECT COUNT(DISTINCT device_id) FROM ota_reports x WHERE x.bundle_id = b.bundle_id AND x.status = 'healthy') AS healthy,
            (SELECT COUNT(DISTINCT device_id) FROM ota_reports x WHERE x.bundle_id = b.bundle_id AND x.status = 'rolled_back') AS rolled_back,
            (SELECT COUNT(DISTINCT device_id) FROM ota_reports x WHERE x.bundle_id = b.bundle_id AND x.status = 'failed') AS failed
           FROM ota_bundles b ORDER BY b.created_at DESC LIMIT 200"#,
    )
    .fetch_all(db.as_ref())
    .await
    .map_err(internal)?;
    let data: Vec<Value> = rows.iter().map(|r| {
        let ts = |k: &str| r.get::<Option<chrono::DateTime<chrono::Utc>>, _>(k).map(|t| t.to_rfc3339());
        json!({
            "bundle_id": r.get::<String, _>("bundle_id"),
            "git_commit": r.get::<String, _>("git_commit"),
            "notes": r.get::<String, _>("notes"),
            "mandatory": r.get::<bool, _>("mandatory"),
            "size_bytes": r.get::<i64, _>("size_bytes"),
            "sha256": r.get::<String, _>("sha256"),
            "status": r.get::<String, _>("status"),
            "all_companies": r.get::<bool, _>("all_companies"),
            "uploaded_by": r.get::<String, _>("uploaded_by"),
            "built_at": r.get::<String, _>("built_at"),
            "created_at": r.get::<chrono::DateTime<chrono::Utc>, _>("created_at").to_rfc3339(),
            "published_at": ts("published_at"),
            "published_by": r.get::<Option<String>, _>("published_by"),
            "withdrawn_at": ts("withdrawn_at"),
            "withdrawn_by": r.get::<Option<String>, _>("withdrawn_by"),
            "withdrawn_reason": r.get::<Option<String>, _>("withdrawn_reason"),
            "runtimes": r.get::<Value, _>("runtimes"),
            "targets": r.get::<Value, _>("targets"),
            "counts": {
                "downloaded": r.get::<i64, _>("downloaded"),
                "healthy": r.get::<i64, _>("healthy"),
                "rolled_back": r.get::<i64, _>("rolled_back"),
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
    mandatory: Option<bool>,
    notes: Option<String>,
}

async fn publish(State(db): State<Db>, Extension(claims): Extension<Claims>, Path(id): Path<String>, Json(body): Json<PublishBody>) -> Result<Response, Error> {
    if !body.all_companies && body.targets.is_empty() {
        return Err(error(StatusCode::BAD_REQUEST, "Pick the companies, or All companies."));
    }
    let mut tx = db.begin().await.map_err(internal)?;
    let updated = sqlx::query(
        "UPDATE ota_bundles SET status = 'published', all_companies = $2,
            mandatory = COALESCE($3, mandatory), notes = COALESCE($4, notes),
            published_at = COALESCE(published_at, NOW()), published_by = $5,
            withdrawn_at = NULL, withdrawn_by = NULL, withdrawn_reason = NULL
         WHERE bundle_id = $1",
    )
    .bind(&id).bind(body.all_companies).bind(body.mandatory).bind(&body.notes).bind(&claims.email)
    .execute(&mut *tx).await.map_err(internal)?;
    if updated.rows_affected() == 0 {
        return Err(error(StatusCode::NOT_FOUND, "Bundle not found."));
    }
    sqlx::query("DELETE FROM ota_bundle_targets WHERE bundle_id = $1").bind(&id).execute(&mut *tx).await.map_err(internal)?;
    if !body.all_companies {
        for t in &body.targets {
            sqlx::query("INSERT INTO ota_bundle_targets (bundle_id, company_url, company_prefix) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING")
                .bind(&id).bind(norm_site(&t.company_url)).bind(t.company_prefix.trim())
                .execute(&mut *tx).await.map_err(internal)?;
        }
    }
    log_event(&mut tx, "publish", Some(&id), None, None, "", &claims.email,
        json!({ "all_companies": body.all_companies, "targets": body.targets.iter().map(|t| json!({"company_url": norm_site(&t.company_url), "company_prefix": t.company_prefix})).collect::<Vec<_>>(), "mandatory": body.mandatory })).await?;
    tx.commit().await.map_err(internal)?;
    Ok(Json(json!({ "ok": true })).into_response())
}

#[derive(Deserialize)]
struct ReasonBody {
    reason: String,
}

pub(crate) fn require_reason(reason: &str) -> Result<String, Error> {
    let r = reason.trim();
    if r.chars().count() < 10 {
        return Err(error(StatusCode::BAD_REQUEST, "Give a reason of at least 10 characters (it is kept for accountability)."));
    }
    Ok(r.chars().take(1000).collect())
}

async fn withdraw(State(db): State<Db>, Extension(claims): Extension<Claims>, Path(id): Path<String>, Json(body): Json<ReasonBody>) -> Result<Response, Error> {
    let reason = require_reason(&body.reason)?;
    let mut tx = db.begin().await.map_err(internal)?;
    let updated = sqlx::query(
        "UPDATE ota_bundles SET status = 'withdrawn', withdrawn_at = NOW(), withdrawn_by = $2, withdrawn_reason = $3 WHERE bundle_id = $1",
    )
    .bind(&id).bind(&claims.email).bind(&reason)
    .execute(&mut *tx).await.map_err(internal)?;
    if updated.rows_affected() == 0 {
        return Err(error(StatusCode::NOT_FOUND, "Bundle not found."));
    }
    log_event(&mut tx, "withdraw", Some(&id), None, None, &reason, &claims.email, json!({})).await?;
    tx.commit().await.map_err(internal)?;
    Ok(Json(json!({ "ok": true })).into_response())
}

#[derive(Deserialize)]
struct ListQuery {
    search: Option<String>,
    limit: Option<i64>,
}

async fn bundle_reports(State(db): State<Db>, Path(id): Path<String>) -> Result<Response, Error> {
    let rows = sqlx::query(
        "SELECT device_id, status, message, version_code, flavor, runtime, company_url, company_prefix, received_at
         FROM ota_reports WHERE bundle_id = $1 ORDER BY received_at DESC LIMIT 500",
    )
    .bind(&id)
    .fetch_all(db.as_ref()).await.map_err(internal)?;
    Ok(Json(json!({ "data": rows.iter().map(report_json).collect::<Vec<_>>() })).into_response())
}

fn report_json(r: &sqlx::postgres::PgRow) -> Value {
    json!({
        "device_id": r.get::<String, _>("device_id"),
        "status": r.get::<String, _>("status"),
        "message": r.get::<String, _>("message"),
        "version_code": r.get::<String, _>("version_code"),
        "flavor": r.get::<String, _>("flavor"),
        "runtime": r.get::<String, _>("runtime"),
        "company_url": r.get::<String, _>("company_url"),
        "company_prefix": r.get::<String, _>("company_prefix"),
        "received_at": r.get::<chrono::DateTime<chrono::Utc>, _>("received_at").to_rfc3339(),
    })
}

/// Each phone (device_id) with its latest report: what it has downloaded / is running.
async fn devices(State(db): State<Db>, Query(q): Query<ListQuery>) -> Result<Response, Error> {
    let like = format!("%{}%", q.search.unwrap_or_default().trim());
    let rows = sqlx::query(
        r#"SELECT DISTINCT ON (device_id) device_id, bundle_id, status, message, version_code, flavor, runtime,
                  company_url, company_prefix, received_at,
                  (SELECT COUNT(*) FROM ota_reports y WHERE y.device_id = x.device_id) AS reports,
                  (SELECT y.bundle_id FROM ota_reports y WHERE y.device_id = x.device_id AND y.status = 'healthy'
                    ORDER BY y.received_at DESC LIMIT 1) AS running
           FROM ota_reports x
           WHERE device_id <> '' AND ($1 = '%%' OR device_id ILIKE $1 OR company_url ILIKE $1 OR bundle_id ILIKE $1)
           ORDER BY device_id, received_at DESC"#,
    )
    .bind(&like)
    .fetch_all(db.as_ref()).await.map_err(internal)?;
    let mut data: Vec<Value> = rows.iter().map(|r| {
        let mut v = report_json(r);
        v["bundle_id"] = json!(r.get::<String, _>("bundle_id"));
        v["running"] = json!(r.get::<Option<String>, _>("running"));
        v["reports"] = json!(r.get::<i64, _>("reports"));
        v
    }).collect();
    data.sort_by(|a, b| b["received_at"].as_str().cmp(&a["received_at"].as_str()));
    data.truncate(q.limit.unwrap_or(500).clamp(1, 2000) as usize);
    Ok(Json(json!({ "data": data })).into_response())
}

// ---------------------------------------------------------------------------
// Console: rollbacks (pins), runtimes, audit log
// ---------------------------------------------------------------------------

async fn pins(State(db): State<Db>) -> Result<Response, Error> {
    let rows = sqlx::query(
        "SELECT id, company_url, company_prefix, bundle_id, built_in, mandatory, reason, set_by, set_at, cleared_at, cleared_by, cleared_reason
         FROM ota_pins ORDER BY (cleared_at IS NULL) DESC, set_at DESC LIMIT 300",
    )
    .fetch_all(db.as_ref()).await.map_err(internal)?;
    let data: Vec<Value> = rows.iter().map(|r| json!({
        "id": r.get::<i64, _>("id"),
        "company_url": r.get::<Option<String>, _>("company_url"),
        "company_prefix": r.get::<Option<String>, _>("company_prefix"),
        "bundle_id": r.get::<Option<String>, _>("bundle_id"),
        "built_in": r.get::<bool, _>("built_in"),
        "mandatory": r.get::<bool, _>("mandatory"),
        "reason": r.get::<String, _>("reason"),
        "set_by": r.get::<String, _>("set_by"),
        "set_at": r.get::<chrono::DateTime<chrono::Utc>, _>("set_at").to_rfc3339(),
        "cleared_at": r.get::<Option<chrono::DateTime<chrono::Utc>>, _>("cleared_at").map(|t| t.to_rfc3339()),
        "cleared_by": r.get::<Option<String>, _>("cleared_by"),
        "cleared_reason": r.get::<Option<String>, _>("cleared_reason"),
        "active": r.get::<Option<chrono::DateTime<chrono::Utc>>, _>("cleared_at").is_none(),
    })).collect();
    Ok(Json(json!({ "data": data })).into_response())
}

#[derive(Deserialize)]
struct RollbackBody {
    /// Absent = every company.
    company_url: Option<String>,
    company_prefix: Option<String>,
    /// Absent / null = the APK's built-in bundle.
    bundle_id: Option<String>,
    #[serde(default)]
    mandatory: bool,
    reason: String,
}

async fn rollback(State(db): State<Db>, Extension(claims): Extension<Claims>, Json(body): Json<RollbackBody>) -> Result<Response, Error> {
    let reason = require_reason(&body.reason)?;
    let url = body.company_url.as_deref().filter(|s| !s.trim().is_empty()).map(norm_site);
    let cp = if url.is_some() { Some(body.company_prefix.clone().unwrap_or_else(|| "0_".into()).trim().to_string()) } else { None };
    let bundle = body.bundle_id.as_deref().filter(|s| !s.trim().is_empty()).map(|s| s.trim().to_string());
    let mut tx = db.begin().await.map_err(internal)?;
    if let Some(b) = &bundle {
        let status: Option<(String,)> = sqlx::query_as("SELECT status FROM ota_bundles WHERE bundle_id = $1").bind(b).fetch_optional(&mut *tx).await.map_err(internal)?;
        match status {
            None => return Err(error(StatusCode::NOT_FOUND, "Bundle not found.")),
            Some((s,)) if s == "withdrawn" => return Err(error(StatusCode::BAD_REQUEST, "That bundle is withdrawn; publish it again first or pick another.")),
            _ => {}
        }
    }
    // One active pin per scope: the new one replaces the old.
    sqlx::query(
        "UPDATE ota_pins SET cleared_at = NOW(), cleared_by = $3, cleared_reason = 'Replaced by a new rollback'
         WHERE cleared_at IS NULL AND company_url IS NOT DISTINCT FROM $1 AND company_prefix IS NOT DISTINCT FROM $2",
    )
    .bind(&url).bind(&cp).bind(&claims.email)
    .execute(&mut *tx).await.map_err(internal)?;
    let id: (i64,) = sqlx::query_as(
        "INSERT INTO ota_pins (company_url, company_prefix, bundle_id, built_in, mandatory, reason, set_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id",
    )
    .bind(&url).bind(&cp).bind(&bundle).bind(bundle.is_none()).bind(body.mandatory).bind(&reason).bind(&claims.email)
    .fetch_one(&mut *tx).await.map_err(internal)?;
    log_event(&mut tx, "rollback", bundle.as_deref(), url.as_deref(), cp.as_deref(), &reason, &claims.email,
        json!({ "pin_id": id.0, "built_in": bundle.is_none(), "mandatory": body.mandatory })).await?;
    tx.commit().await.map_err(internal)?;
    Ok(Json(json!({ "ok": true, "pin_id": id.0 })).into_response())
}

async fn clear_pin(State(db): State<Db>, Extension(claims): Extension<Claims>, Path(id): Path<i64>, Json(body): Json<ReasonBody>) -> Result<Response, Error> {
    let reason = require_reason(&body.reason)?;
    let mut tx = db.begin().await.map_err(internal)?;
    let row = sqlx::query(
        "UPDATE ota_pins SET cleared_at = NOW(), cleared_by = $2, cleared_reason = $3
         WHERE id = $1 AND cleared_at IS NULL RETURNING bundle_id, company_url, company_prefix",
    )
    .bind(id).bind(&claims.email).bind(&reason)
    .fetch_optional(&mut *tx).await.map_err(internal)?;
    let Some(row) = row else { return Err(error(StatusCode::NOT_FOUND, "No active rollback with that id.")) };
    let bundle: Option<String> = row.get("bundle_id");
    let url: Option<String> = row.get("company_url");
    let cp: Option<String> = row.get("company_prefix");
    log_event(&mut tx, "clear_pin", bundle.as_deref(), url.as_deref(), cp.as_deref(), &reason, &claims.email, json!({ "pin_id": id })).await?;
    tx.commit().await.map_err(internal)?;
    Ok(Json(json!({ "ok": true })).into_response())
}

async fn runtimes(State(db): State<Db>) -> Result<Response, Error> {
    let rows = sqlx::query(
        "SELECT runtime, flavor, MAX(version_code) AS version_code, COUNT(DISTINCT (company_url, company_prefix)) AS companies,
                SUM(checks)::BIGINT AS checks, MAX(last_seen) AS last_seen
         FROM ota_checks WHERE last_seen > NOW() - INTERVAL '30 days'
         GROUP BY runtime, flavor ORDER BY MAX(last_seen) DESC",
    )
    .fetch_all(db.as_ref()).await.map_err(internal)?;
    let data: Vec<Value> = rows.iter().map(|r| json!({
        "runtime": r.get::<String, _>("runtime"),
        "flavor": r.get::<String, _>("flavor"),
        "version_code": r.get::<Option<String>, _>("version_code"),
        "companies": r.get::<i64, _>("companies"),
        "checks": r.get::<i64, _>("checks"),
        "last_seen": r.get::<Option<chrono::DateTime<chrono::Utc>>, _>("last_seen").map(|t| t.to_rfc3339()),
    })).collect();
    Ok(Json(json!({ "data": data })).into_response())
}

async fn events(State(db): State<Db>, Query(q): Query<ListQuery>) -> Result<Response, Error> {
    let rows = sqlx::query(
        "SELECT id, action, bundle_id, company_url, company_prefix, reason, actor, details, at FROM ota_events ORDER BY at DESC LIMIT $1",
    )
    .bind(q.limit.unwrap_or(300).clamp(1, 2000))
    .fetch_all(db.as_ref()).await.map_err(internal)?;
    let data: Vec<Value> = rows.iter().map(|r| json!({
        "id": r.get::<i64, _>("id"),
        "action": r.get::<String, _>("action"),
        "bundle_id": r.get::<Option<String>, _>("bundle_id"),
        "company_url": r.get::<Option<String>, _>("company_url"),
        "company_prefix": r.get::<Option<String>, _>("company_prefix"),
        "reason": r.get::<String, _>("reason"),
        "actor": r.get::<String, _>("actor"),
        "details": r.get::<Value, _>("details"),
        "at": r.get::<chrono::DateTime<chrono::Utc>, _>("at").to_rfc3339(),
    })).collect();
    Ok(Json(json!({ "data": data })).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_the_real_signed_manifest() {
        // releases/ota/20261204-0819-376161a.standard.json from the app repo.
        let m = Manifest {
            bundle_id: "20261204-0819-376161a".into(),
            flavor: "standard".into(),
            runtime: "496031feed950a39".into(),
            sha256: "a71820775339b0145db6bffc2ec64d977c9b782b9c08c3be49a8269a11740aaa".into(),
            size_bytes: 4821006,
            notes: String::new(),
            mandatory: false,
            git_commit: "376161a".into(),
            built_at: String::new(),
            key_id: "4d98ebbc8eba".into(),
            signature: "5hPfP7xSAC6zyx7Vsj1LM39HMtdS5yJcUFVmG4L1s4foptprb0m1I7g0QjrTs5278XEtCxWVXXY0oH7EPbdnAQ==".into(),
        };
        assert_eq!(signature_problem(&m), None);
        let mut tampered = m.clone();
        tampered.size_bytes += 1;
        assert!(signature_problem(&tampered).is_some());
    }

    #[test]
    fn normalises_sites() {
        assert_eq!(norm_site("https://Kirima.digerp.com"), "https://kirima.digerp.com/");
        assert_eq!(norm_site(" https://x.com// "), "https://x.com/");
    }
}
