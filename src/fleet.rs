//! Fleet report and backups (console → Fleet).
//!
//! Report: which phones run the V1 app (main, app 3.x) or the V2 app
//! (versionZwei, app 1.x), the sites/companies they use, the ERP backend,
//! versions, Android / models / ABIs, daily activity and quiet phones, from the
//! telemetry pings (app_pings) and the update checks (update_devices).
//!
//! Backups: the configurator's own database, every table in `public`, written
//! as NDJSON to BACKUP_DIR (default data/backups) nightly at ~02:00 EAT and on
//! demand. Nightly files are kept 14 days, manual ones 30 days.
//!
//! Admin JWT, mounted at {base}/fleet:
//!   GET  /report?days=30           the whole report as JSON
//!   GET  /phones.csv?days=30       one line per phone (latest ping)
//!   GET  /backups                  backups, newest first
//!   POST /backups                  back up now
//!   POST /backups/{id}/ticket      short download ticket
//! Public with a ticket:
//!   GET  /backups/{id}/file?ticket=…
use std::{path::PathBuf, sync::Arc};

use axum::{
    Extension, Json, Router,
    body::Body,
    extract::{Path, Query, State},
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use futures_util::TryStreamExt;
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use tokio::{fs, io::{AsyncReadExt, AsyncWriteExt}};

use crate::authentication::guard::Claims;

type Db = Arc<PgPool>;
type Error = (StatusCode, Json<Value>);

fn error(status: StatusCode, message: &str) -> Error {
    (status, Json(json!({ "error": message })))
}
fn internal(e: impl std::fmt::Display) -> Error {
    tracing::error!("[FLEET] {e}");
    error(StatusCode::INTERNAL_SERVER_ERROR, "The fleet report is unavailable.")
}
fn backup_dir() -> PathBuf {
    std::env::var("BACKUP_DIR").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("data/backups"))
}
fn secret() -> String {
    std::env::var("JWT_SECRET").unwrap_or_else(|_| "change_me".into())
}

pub fn fleet_route(db: Db) -> Router {
    Router::new()
        .route("/report", get(report))
        .route("/phones.csv", get(phones_csv))
        .route("/backups", get(list_backups).post(backup_now))
        .route("/backups/{id}/ticket", post(download_ticket))
        .route_layer(middleware::from_fn(crate::authentication::guard::require_auth))
        .route("/backups/{id}/file", get(download))
        .with_state(db)
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

/// V1 / V2 for a ping: what the app says, else app 3.x and up is main (V1).
const LINE: &str = r#"COALESCE(p.app_line, CASE WHEN split_part(p.app_version, '.', 1) ~ '^[0-9]+$'
     AND split_part(p.app_version, '.', 1)::int >= 3 THEN 'v1' ELSE 'v2' END)"#;

#[derive(Deserialize)]
struct DaysQuery {
    days: Option<i64>,
}

/// Each phone's latest ping in the window, with its line.
fn latest_cte(days: i64) -> String {
    format!(
        r#"WITH latest AS (
             SELECT DISTINCT ON (p.device_id) p.*, {LINE} AS line
             FROM app_pings p
             WHERE p.pinged_at > NOW() - INTERVAL '{days} days' AND p.device_id <> ''
             ORDER BY p.device_id, p.pinged_at DESC
           )"#
    )
}

async fn json_rows(db: &PgPool, sql: &str) -> Result<Value, Error> {
    let row = sqlx::query(&format!("SELECT COALESCE(json_agg(t), '[]'::json) AS v FROM ({sql}) t"))
        .fetch_one(db).await.map_err(internal)?;
    Ok(row.get::<Value, _>("v"))
}

async fn report(State(db): State<Db>, Query(q): Query<DaysQuery>) -> Result<Response, Error> {
    let days = q.days.unwrap_or(30).clamp(1, 365);
    let cte = latest_cte(days);
    let db = db.as_ref();

    let totals = json_rows(db, &format!(r#"{cte}
        SELECT COUNT(*) AS phones,
               COUNT(*) FILTER (WHERE pinged_at > NOW() - INTERVAL '24 hours') AS active_24h,
               COUNT(*) FILTER (WHERE pinged_at > NOW() - INTERVAL '7 days') AS active_7d,
               COUNT(*) FILTER (WHERE pinged_at <= NOW() - INTERVAL '7 days') AS quiet_7d,
               COUNT(*) FILTER (WHERE line = 'v1') AS v1,
               COUNT(*) FILTER (WHERE line = 'v2') AS v2,
               COUNT(DISTINCT (company_url, company_prefix)) AS companies,
               COUNT(DISTINCT lower(trim(trailing '/' from company_url))) AS sites,
               COUNT(DISTINCT (company_url, company_prefix, user_id)) AS users,
               (SELECT COUNT(*) FROM app_pings WHERE pinged_at > NOW() - INTERVAL '{days} days') AS pings
        FROM latest"#)).await?;

    let lines = json_rows(db, &format!(r#"{cte}
        SELECT line, COUNT(*) AS phones,
               COUNT(*) FILTER (WHERE pinged_at > NOW() - INTERVAL '7 days') AS active_7d,
               COUNT(DISTINCT (company_url, company_prefix)) AS companies,
               (SELECT json_agg(v ORDER BY v.phones DESC) FROM (
                  SELECT app_version, COUNT(*) AS phones FROM latest l2 WHERE l2.line = latest.line GROUP BY app_version) v) AS versions
        FROM latest GROUP BY line ORDER BY line"#)).await?;

    let sites = json_rows(db, &format!(r#"{cte}
        SELECT l.company_url, l.company_prefix,
               COALESCE(NULLIF(MAX(c.branch_), ''), MAX(l.company_name)) AS company_name,
               MAX(c.site_name) AS site_name,
               MAX(c.backend) AS backend_setting,
               COUNT(*) AS phones,
               COUNT(*) FILTER (WHERE l.line = 'v1') AS v1,
               COUNT(*) FILTER (WHERE l.line = 'v2') AS v2,
               COUNT(*) FILTER (WHERE l.backend = 'legacy') AS on_old_erp,
               COUNT(*) FILTER (WHERE l.backend = 'v2') AS on_new_erp,
               COUNT(*) FILTER (WHERE l.pinged_at > NOW() - INTERVAL '24 hours') AS active_24h,
               COUNT(*) FILTER (WHERE l.pinged_at <= NOW() - INTERVAL '7 days') AS quiet_7d,
               COUNT(DISTINCT l.user_id) AS users,
               array_agg(DISTINCT l.app_version) AS app_versions,
               MAX(l.pinged_at) AS last_seen
        FROM latest l
        LEFT JOIN companies c ON lower(trim(trailing '/' from c.company_url)) = lower(trim(trailing '/' from l.company_url))
                             AND c.company_prefix = l.company_prefix
        GROUP BY l.company_url, l.company_prefix
        ORDER BY COUNT(*) DESC"#)).await?;

    // Registered companies no phone has used in the window.
    let silent_companies = json_rows(db, &format!(r#"{cte}
        SELECT c.site_name, c.branch_ AS company_name, c.company_url, c.company_prefix, c.backend AS backend_setting
        FROM companies c
        WHERE NOT EXISTS (SELECT 1 FROM latest l
                          WHERE lower(trim(trailing '/' from l.company_url)) = lower(trim(trailing '/' from c.company_url))
                            AND l.company_prefix = c.company_prefix)
        ORDER BY c.site_name, c.company_prefix"#)).await?;

    let daily = json_rows(db, &format!(r#"
        SELECT to_char(date_trunc('day', p.pinged_at AT TIME ZONE 'Africa/Nairobi'), 'YYYY-MM-DD') AS day,
               COUNT(DISTINCT p.device_id) FILTER (WHERE {LINE} = 'v1') AS v1,
               COUNT(DISTINCT p.device_id) FILTER (WHERE {LINE} = 'v2') AS v2,
               COUNT(*) AS pings
        FROM app_pings p
        WHERE p.pinged_at > NOW() - INTERVAL '{days} days'
        GROUP BY 1 ORDER BY 1"#)).await?;

    let android = json_rows(db, &format!(r#"{cte}
        SELECT android_version, COUNT(*) AS phones FROM latest GROUP BY 1 ORDER BY 2 DESC"#)).await?;
    let models = json_rows(db, &format!(r#"{cte}
        SELECT trim(brand || ' ' || model) AS model, COUNT(*) AS phones FROM latest GROUP BY 1 ORDER BY 2 DESC LIMIT 15"#)).await?;
    let abis = json_rows(db, &format!(r#"{cte}
        SELECT abi, COUNT(*) AS phones FROM latest GROUP BY 1 ORDER BY 2 DESC"#)).await?;

    let quiet = json_rows(db, &format!(r#"{cte}
        SELECT device_id, company_url, company_prefix, company_name, user_id, line, app_version,
               trim(brand || ' ' || model) AS model, pinged_at AS last_seen
        FROM latest WHERE pinged_at <= NOW() - INTERVAL '7 days'
        ORDER BY pinged_at ASC LIMIT 200"#)).await?;

    // Updates (update_devices may be empty until phones send device ids).
    let updates = json_rows(db, r#"
        SELECT COUNT(*) AS phones,
               COUNT(*) FILTER (WHERE d.last_seen > NOW() - INTERVAL '7 days') AS active_7d,
               (SELECT MAX(version_code) FROM apk_releases WHERE status = 'published') AS newest_apk,
               COUNT(*) FILTER (WHERE d.version_code >= COALESCE((SELECT MAX(version_code) FROM apk_releases r
                   WHERE r.status = 'published' AND r.flavor = d.flavor), 0)) AS on_newest_apk,
               COUNT(*) FILTER (WHERE d.bundle_id <> '') AS on_ota_build
        FROM update_devices d"#).await?;

    let backups = json_rows(db, "SELECT id, file_name, size_bytes, status, trigger, started_at, finished_at FROM config_backups ORDER BY started_at DESC LIMIT 1").await?;

    Ok(Json(json!({
        "data": {
            "generated_at": chrono::Utc::now().to_rfc3339(),
            "days": days,
            "totals": totals.get(0).cloned().unwrap_or(Value::Null),
            "lines": lines,
            "sites": sites,
            "silent_companies": silent_companies,
            "daily": daily,
            "android": android,
            "models": models,
            "abis": abis,
            "quiet": quiet,
            "updates": updates.get(0).cloned().unwrap_or(Value::Null),
            "last_backup": backups.get(0).cloned().unwrap_or(Value::Null),
        }
    })).into_response())
}

async fn phones_csv(State(db): State<Db>, Query(q): Query<DaysQuery>) -> Result<Response, Error> {
    let days = q.days.unwrap_or(30).clamp(1, 365);
    let rows = sqlx::query(&format!(r#"{}
        SELECT device_id, line, app_version, COALESCE(version_code, '') AS version_code, COALESCE(flavor, '') AS flavor,
               COALESCE(backend, '') AS backend, COALESCE(bundle_id, '') AS bundle_id, company_url, company_prefix, company_name,
               user_id, brand, model, android_version, abi, ip_address, lat, lon, pinged_at
        FROM latest ORDER BY company_url, company_prefix, pinged_at DESC"#, latest_cte(days)))
        .fetch_all(db.as_ref()).await.map_err(internal)?;
    let cell = |s: String| format!("\"{}\"", s.replace('"', "\"\""));
    let mut out = String::from("device_id,app_line,app_version,version_code,flavor,backend,ota_bundle,company_url,company_prefix,company_name,user,brand,model,android,abi,ip,lat,lon,last_seen\n");
    for r in rows {
        let f = |k: &str| r.try_get::<String, _>(k).unwrap_or_default();
        let num = |k: &str| r.try_get::<Option<f64>, _>(k).ok().flatten().map(|v| v.to_string()).unwrap_or_default();
        let line = [
            f("device_id"), f("line"), f("app_version"), f("version_code"), f("flavor"), f("backend"), f("bundle_id"),
            f("company_url"), f("company_prefix"), f("company_name"), f("user_id"), f("brand"), f("model"),
            f("android_version"), f("abi"), f("ip_address"), num("lat"), num("lon"),
            r.get::<chrono::DateTime<chrono::Utc>, _>("pinged_at").to_rfc3339(),
        ].into_iter().map(cell).collect::<Vec<_>>().join(",");
        out.push_str(&line);
        out.push('\n');
    }
    Ok((
        [("content-type", "text/csv; charset=utf-8"), ("content-disposition", "attachment; filename=\"fleet-phones.csv\""), ("cache-control", "no-store")],
        out,
    ).into_response())
}

// ---------------------------------------------------------------------------
// Backups
// ---------------------------------------------------------------------------

/// Writes every table in `public` as NDJSON: a header line, then per table a
/// {"table": …, "columns": […]} line followed by one {"t": table, "r": row} line per row.
pub async fn run_backup(db: &PgPool, trigger: &str, actor: &str) -> Result<i64, String> {
    fs::create_dir_all(backup_dir()).await.map_err(|e| e.to_string())?;
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let file_name = format!("configurator-{stamp}-{trigger}.ndjson");
    let id: i64 = sqlx::query("INSERT INTO config_backups (file_name, trigger, actor) VALUES ($1,$2,$3) RETURNING id")
        .bind(&file_name).bind(trigger).bind(actor)
        .fetch_one(db).await.map_err(|e| e.to_string())?
        .get("id");

    let result: Result<(u64, String, Value), String> = async {
        let path = backup_dir().join(&file_name);
        let mut file = fs::File::create(&path).await.map_err(|e| e.to_string())?;
        let mut hash = Sha256::new();
        let mut size = 0u64;
        let mut counts = serde_json::Map::new();
        let header = json!({ "backup": "configurator", "format": 1, "created_at": chrono::Utc::now().to_rfc3339(), "trigger": trigger }).to_string() + "\n";
        for chunk in [header] {
            hash.update(chunk.as_bytes()); size += chunk.len() as u64;
            file.write_all(chunk.as_bytes()).await.map_err(|e| e.to_string())?;
        }
        let tables: Vec<(String,)> = sqlx::query_as(
            "SELECT table_name::text FROM information_schema.tables
             WHERE table_schema = 'public' AND table_type = 'BASE TABLE' AND table_name <> 'config_backups' ORDER BY 1",
        ).fetch_all(db).await.map_err(|e| e.to_string())?;
        for (table,) in tables {
            let quoted = format!("\"{}\"", table.replace('"', "\"\""));
            let columns: Vec<(String,)> = sqlx::query_as(
                "SELECT column_name::text FROM information_schema.columns WHERE table_schema = 'public' AND table_name = $1 ORDER BY ordinal_position",
            ).bind(&table).fetch_all(db).await.map_err(|e| e.to_string())?;
            let head = json!({ "table": table, "columns": columns.iter().map(|c| &c.0).collect::<Vec<_>>() }).to_string() + "\n";
            hash.update(head.as_bytes()); size += head.len() as u64;
            file.write_all(head.as_bytes()).await.map_err(|e| e.to_string())?;
            let sql = format!("SELECT row_to_json(x)::text AS r FROM {quoted} x");
            let mut stream = sqlx::query(&sql).fetch(db);
            let mut n = 0u64;
            while let Some(row) = stream.try_next().await.map_err(|e| e.to_string())? {
                let r: String = row.get("r");
                let line = format!("{{\"t\":{},\"r\":{}}}\n", serde_json::to_string(&table).unwrap_or_default(), r);
                hash.update(line.as_bytes()); size += line.len() as u64;
                file.write_all(line.as_bytes()).await.map_err(|e| e.to_string())?;
                n += 1;
            }
            counts.insert(table, json!(n));
        }
        file.sync_all().await.map_err(|e| e.to_string())?;
        Ok((size, format!("{:x}", hash.finalize()), Value::Object(counts)))
    }.await;

    match result {
        Ok((size, sha, tables)) => {
            let _ = sqlx::query("UPDATE config_backups SET status = 'done', size_bytes = $2, sha256 = $3, tables = $4, finished_at = NOW() WHERE id = $1")
                .bind(id).bind(size as i64).bind(&sha).bind(&tables).execute(db).await;
            prune_backups(db).await;
            Ok(id)
        }
        Err(e) => {
            tracing::error!("[BACKUP] {file_name} failed: {e}");
            let _ = sqlx::query("UPDATE config_backups SET status = 'failed', message = $2, finished_at = NOW() WHERE id = $1")
                .bind(id).bind(&e).execute(db).await;
            let _ = fs::remove_file(backup_dir().join(&file_name)).await;
            Err(e)
        }
    }
}

/// Nightly files: 14 days. Manual files: 30 days.
async fn prune_backups(db: &PgPool) {
    let old: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id, file_name FROM config_backups
         WHERE (trigger = 'nightly' AND started_at < NOW() - INTERVAL '14 days')
            OR (trigger <> 'nightly' AND started_at < NOW() - INTERVAL '30 days')",
    ).fetch_all(db).await.unwrap_or_default();
    for (id, name) in old {
        let _ = fs::remove_file(backup_dir().join(&name)).await;
        let _ = sqlx::query("DELETE FROM config_backups WHERE id = $1").bind(id).execute(db).await;
    }
}

/// Nightly backup at ~02:00 EAT (23:00 UTC): checks every 15 minutes, once per day.
pub fn start_nightly_backups(db: Db) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(15 * 60)).await;
            let now = chrono::Utc::now();
            if now.format("%H").to_string() != "23" {
                continue;
            }
            let done: Option<(i64,)> = sqlx::query_as(
                "SELECT id FROM config_backups WHERE trigger = 'nightly' AND started_at > NOW() - INTERVAL '20 hours' LIMIT 1",
            ).fetch_optional(db.as_ref()).await.unwrap_or(None);
            if done.is_none() {
                match run_backup(db.as_ref(), "nightly", "scheduler").await {
                    Ok(id) => tracing::info!("[BACKUP] nightly backup {id} done"),
                    Err(e) => tracing::error!("[BACKUP] nightly backup failed: {e}"),
                }
            }
        }
    });
}

async fn list_backups(State(db): State<Db>) -> Result<Response, Error> {
    let data = json_rows(db.as_ref(),
        "SELECT id, file_name, size_bytes, sha256, tables, trigger, actor, status, message, started_at, finished_at
         FROM config_backups ORDER BY started_at DESC LIMIT 100").await?;
    Ok(Json(json!({ "data": data, "folder": backup_dir().to_string_lossy() })).into_response())
}

async fn backup_now(State(db): State<Db>, Extension(claims): Extension<Claims>) -> Result<Response, Error> {
    let running: Option<(i64,)> = sqlx::query_as("SELECT id FROM config_backups WHERE status = 'running' AND started_at > NOW() - INTERVAL '1 hour' LIMIT 1")
        .fetch_optional(db.as_ref()).await.map_err(internal)?;
    if running.is_some() {
        return Err(error(StatusCode::CONFLICT, "A backup is already running."));
    }
    match run_backup(db.as_ref(), "manual", &claims.email).await {
        Ok(id) => Ok(Json(json!({ "data": { "id": id } })).into_response()),
        Err(e) => Err(error(StatusCode::INTERNAL_SERVER_ERROR, &format!("Backup failed: {e}"))),
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct DownloadTicket {
    purpose: String,
    id: i64,
    exp: usize,
}

async fn download_ticket(Path(id): Path<i64>) -> Result<Response, Error> {
    let t = DownloadTicket { purpose: "backup-download".into(), id, exp: (chrono::Utc::now().timestamp() + 120) as usize };
    let token = encode(&Header::default(), &t, &EncodingKey::from_secret(secret().as_bytes())).map_err(internal)?;
    Ok(([("cache-control", "private, no-store")], Json(json!({ "ticket": token }))).into_response())
}

#[derive(Deserialize)]
struct TicketQuery {
    ticket: String,
}

async fn download(State(db): State<Db>, Path(id): Path<i64>, Query(q): Query<TicketQuery>) -> Result<Response, Error> {
    let t = decode::<DownloadTicket>(&q.ticket, &DecodingKey::from_secret(secret().as_bytes()), &Validation::default())
        .map_err(|_| error(StatusCode::UNAUTHORIZED, "Download link expired. Please retry."))?.claims;
    if t.purpose != "backup-download" || t.id != id {
        return Err(error(StatusCode::FORBIDDEN, "Invalid download link."));
    }
    let row: Option<(String,)> = sqlx::query_as("SELECT file_name FROM config_backups WHERE id = $1 AND status = 'done'")
        .bind(id).fetch_optional(db.as_ref()).await.map_err(internal)?;
    let Some((name,)) = row else { return Err(error(StatusCode::NOT_FOUND, "Backup not found.")) };
    let file = fs::File::open(backup_dir().join(&name)).await.map_err(|_| error(StatusCode::NOT_FOUND, "Backup file is missing."))?;
    let len = file.metadata().await.map_err(internal)?.len();
    let stream = futures_util::stream::try_unfold(file, |mut file| async move {
        let mut buffer = vec![0; 64 * 1024];
        let count = file.read(&mut buffer).await?;
        if count == 0 { Ok::<_, std::io::Error>(None) } else { buffer.truncate(count); Ok(Some((buffer, file))) }
    });
    Response::builder()
        .header("content-type", "application/x-ndjson")
        .header("content-length", len.to_string())
        .header("content-disposition", format!("attachment; filename=\"{name}\""))
        .header("cache-control", "private, no-store")
        .body(Body::from_stream(stream))
        .map_err(internal)
}
