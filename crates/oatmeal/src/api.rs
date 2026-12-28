use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use crate::apk;
use axum::extract::{ConnectInfo, Extension, Path, Request, State};
use axum::http::header::{
    ACCEPT_RANGES, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG,
    IF_NONE_MATCH, RANGE, USER_AGENT,
};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use oatmeal_core::auth::{authenticate, Actor};
use oatmeal_core::cache_key::{
    compute_cache_key, normalize_digest, validate_manifest, CompileManifest,
};
use oatmeal_core::profile::{normalize_profile, ProfileKind};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::audit::{write_audit, AuditEntry};
use crate::cas::Cas;
use crate::db;
use crate::error::ApiError;
use crate::runtime_install::{self, InstallError};
use crate::state::AppState;

const LOGO_PNG: &[u8] = include_bytes!("../../../assets/logo.png");
const LOGO_SVG: &[u8] = include_bytes!("../../../assets/logo.svg");

#[derive(Debug, Clone)]
pub struct RequestId(pub String);

pub fn public_url(state: &AppState, path: &str) -> String {
    let base = state.cfg.public_base_path.trim_end_matches('/');
    format!("{base}{path}")
}

fn choose_request_id(state: &AppState, headers: &axum::http::HeaderMap) -> String {
    if let Some(v) = headers.get(&state.cfg.request_id_header) {
        if let Ok(s) = v.to_str() {
            if !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            {
                return s.to_string();
            }
        }
    }
    Uuid::now_v7().to_string()
}

fn sample_ok(rate: f64, req_id: &str) -> bool {
    if rate >= 1.0 {
        return true;
    }
    if rate <= 0.0 {
        return false;
    }
    let mut h = Sha256::new();
    h.update(req_id.as_bytes());
    let d = h.finalize();
    let v = u64::from_be_bytes(d[..8].try_into().unwrap());
    (v as f64 / u64::MAX as f64) < rate
}

pub async fn request_context(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let req_id = choose_request_id(&state, req.headers());
    req.extensions_mut().insert(RequestId(req_id.clone()));
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let start = Instant::now();
    let mut resp = next.run(req).await;
    if let Ok(name) = HeaderName::from_bytes(state.cfg.request_id_header.as_bytes()) {
        if let Ok(val) = HeaderValue::from_str(&req_id) {
            resp.headers_mut().insert(name, val);
        }
    }
    let status = resp.status().as_u16();
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
    state.metrics.inc("http.requests");
    state.metrics.observe_request_ms(duration_ms);
    if status >= 500 {
        state.metrics.inc("http.errors");
    }
    let sampled = sample_ok(state.cfg.log_sample_info, &req_id);
    if sampled {
        tracing::info!(
            event = "http.request",
            request_id = %req_id,
            method = %method,
            path = %path,
            status = status,
            duration_ms = duration_ms,
            "http request"
        );
    } else {
        tracing::debug!(
            event = "http.request",
            request_id = %req_id,
            method = %method,
            path = %path,
            status = status,
            duration_ms = duration_ms,
            "http request (sampled out at info)"
        );
    }
    resp
}

fn client_ip(state: &AppState, peer: SocketAddr, headers: &axum::http::HeaderMap) -> String {
    let x_real_ip = headers.get("x-real-ip").and_then(|v| v.to_str().ok());
    let xff = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok());
    state
        .trusted_proxies
        .resolve(peer.ip(), x_real_ip, xff)
        .to_string()
}

fn user_agent(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(512).collect())
}

async fn require_actor(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    req_id: &str,
    source_ip: &str,
    ua: Option<&str>,
) -> Result<Actor, ApiError> {
    let token = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(t) = token {
        if let Some(actor) = authenticate(&state.tokens, t) {
            return Ok(actor.clone());
        }
    }
    let reason = if token.is_some() {
        "invalid_token"
    } else {
        "missing_token"
    };
    let entry = AuditEntry {
        request_id: Some(req_id.to_string()),
        actor: "anonymous".into(),
        action: "auth.failure".into(),
        resource_type: "api".into(),
        resource_id: None,
        outcome: "denied".into(),
        source_ip: Some(source_ip.to_string()),
        user_agent: ua.map(str::to_string),
        details: json!({"reason": reason}),
    };
    state.metrics.inc("http.auth_failures");
    if let Err(e) = write_audit(&state.pool, state.cfg.audit_max_detail_bytes, entry).await {
        tracing::error!(error = %e, request_id = req_id, "audit write failed");
        state.metrics.inc("audit.write_failures");
    }
    Err(ApiError::unauthorized("missing or invalid bearer token"))
}

async fn audit_pool(
    state: &AppState,
    req_id: &str,
    actor: &str,
    action: &str,
    resource_type: &str,
    resource_id: Option<&str>,
    outcome: &str,
    source_ip: &str,
    ua: Option<&str>,
    details: Value,
) -> Result<(), ApiError> {
    let entry = AuditEntry {
        request_id: Some(req_id.to_string()),
        actor: actor.to_string(),
        action: action.to_string(),
        resource_type: resource_type.to_string(),
        resource_id: resource_id.map(str::to_string),
        outcome: outcome.to_string(),
        source_ip: Some(source_ip.to_string()),
        user_agent: ua.map(str::to_string),
        details,
    };
    match write_audit(&state.pool, state.cfg.audit_max_detail_bytes, entry).await {
        Ok(()) => Ok(()),
        Err(e) => {
            tracing::error!(error = %e, request_id = req_id, action, "audit write failed");
            state.metrics.inc("audit.write_failures");
            if state.cfg.audit_required {
                return Err(ApiError::internal("audit write failed"));
            }
            Ok(())
        }
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn asset_response(
    body: &'static [u8],
    content_type: &'static str,
    cache: &'static str,
) -> Response {
    let mut resp = body.into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static(cache));
    resp
}

pub async fn root_page(State(state): State<Arc<AppState>>) -> Response {
    let base = html_escape(state.cfg.public_base_path.trim_end_matches('/'));
    let version = html_escape(crate::VERSION);
    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>oatmeal — ART AOT compile service</title>
<link rel="icon" type="image/png" href="{base}/assets/logo.png">
<style>
  :root {{ color-scheme: light; }}
  body {{
    margin: 0; min-height: 100vh; display: grid; place-items: center;
    background: #fff7e6; color: #33261f;
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
  }}
  main {{
    text-align: center; padding: 2rem 1.5rem;
  }}
  .logo {{
    image-rendering: pixelated; width: 192px; height: 192px;
    filter: drop-shadow(0 6px 0 rgba(51, 38, 31, 0.12));
  }}
  h1 {{ margin: 0.5rem 0 0.25rem; font-size: 2.2rem; letter-spacing: 0.04em; }}
  .tagline {{ margin: 0 0 1.25rem; color: #6b5142; }}
  .links {{ margin: 0 0 1.25rem; }}
  a {{ color: #2e6888; text-decoration-thickness: 2px; text-underline-offset: 3px; }}
  .version {{ margin: 0; font-size: 0.78rem; color: #9a7d65; }}
</style>
</head>
<body>
<main>
  <img class="logo" src="{base}/assets/logo.png" alt="Pixel-art bowl of oat porridge with steam" width="192" height="192">
  <h1>oatmeal</h1>
  <p class="tagline">ART AOT compile service for ATL WebOS</p>
  <p class="links"><a href="{base}/health/live">health</a> · <a href="https://github.com/Lauri-Nomme/oatmeal">source</a></p>
  <p class="version">version {version}</p>
</main>
</body>
</html>
"#
    );
    let mut resp = html.into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp
}

pub async fn logo_png() -> Response {
    asset_response(LOGO_PNG, "image/png", "public, max-age=86400")
}

pub async fn logo_svg() -> Response {
    asset_response(LOGO_SVG, "image/svg+xml", "public, max-age=86400")
}

pub async fn health_live() -> impl IntoResponse {
    Json(json!({"status": "ok", "version": crate::VERSION}))
}

pub async fn health_ready(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let mut checks = serde_json::Map::new();
    let mut ok = true;
    match db::check_ready(&state.pool, &state.cfg).await {
        Ok(()) => {
            checks.insert("database".into(), json!({"ok": true}));
        }
        Err(e) => {
            ok = false;
            checks.insert("database".into(), json!({"ok": false, "error": e}));
        }
    }
    match state.cas.probe().await {
        Ok(()) => {
            checks.insert("cas".into(), json!({"ok": true}));
        }
        Err(e) => {
            ok = false;
            checks.insert("cas".into(), json!({"ok": false, "error": e}));
        }
    }
    match sqlx::query_scalar::<_, i64>("SELECT count(*) FROM runtimes WHERE status='active'")
        .fetch_one(&state.pool)
        .await
    {
        Ok(n) if n > 0 => {
            checks.insert("runtimes".into(), json!({"ok": true, "active": n}));
        }
        Ok(n) => {
            ok = false;
            checks.insert(
                "runtimes".into(),
                json!({"ok": false, "error": format!("no active runtimes ({n})")}),
            );
        }
        Err(e) => {
            ok = false;
            checks.insert(
                "runtimes".into(),
                json!({"ok": false, "error": e.to_string()}),
            );
        }
    }
    checks.insert("metrics".into(), state.metrics.health_json(&state.cfg));
    if state.cfg.roles.worker {
        let mut worker_ok = true;
        let mut detail = serde_json::Map::new();
        let qemu_ok = state.cfg.qemu_arm.exists();
        detail.insert(
            "qemu_arm".into(),
            json!({"ok": qemu_ok, "path": state.cfg.qemu_arm.to_string_lossy()}),
        );
        worker_ok &= qemu_ok;
        if state.cfg.sandbox_mode == oatmeal_core::config::SandboxMode::Bwrap {
            let bwrap_ok = state.cfg.sandbox_bwrap_bin.exists();
            detail.insert(
                "bwrap".into(),
                json!({"ok": bwrap_ok, "path": state.cfg.sandbox_bwrap_bin.to_string_lossy()}),
            );
            worker_ok &= bwrap_ok;
        }
        let work_ok = state.cfg.work_dir.exists() && state.cfg.runtimes_dir.exists();
        detail.insert("paths".into(), json!({"ok": work_ok}));
        worker_ok &= work_ok;
        detail.insert("ok".into(), json!(worker_ok));
        if !worker_ok {
            ok = false;
        }
        checks.insert("worker".into(), Value::Object(detail));
    }
    let status = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let body = Json(json!({
        "status": if ok { "ready" } else { "not_ready" },
        "version": crate::VERSION,
        "checks": checks
    }));
    (status, body)
}

pub async fn capabilities(
    State(state): State<Arc<AppState>>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let ip = client_ip(&state, peer, &headers);
    let ua = user_agent(&headers);
    let _actor = require_actor(&state, &headers, &req_id, &ip, ua.as_deref()).await?;
    let rows = sqlx::query_as::<_, (String, String, String, String, String, String, Vec<String>, String)>(
        "SELECT fingerprint, image, abi, instruction_set, instruction_features, prep_stamp, filters, class_loader_context
         FROM runtimes WHERE status='active' ORDER BY fingerprint",
    )
    .fetch_all(&state.pool)
    .await?;
    let runtimes: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "fingerprint": format!("sha256:{}", r.0),
                "image": r.1,
                "abi": r.2,
                "instruction_set": r.3,
                "instruction_features": r.4,
                "prep_stamp": r.5,
                "filters": r.6,
                "class_loader_context": r.7,
            })
        })
        .collect();
    let signing = match &state.signing {
        Some(s) => json!({
            "enabled": true,
            "algorithm": "ed25519",
            "key_id": s.key_id,
            "public_key": s.public_key,
        }),
        None => json!({"enabled": false}),
    };
    Ok(Json(json!({
        "schema": "atl-aot/1",
        "version": crate::VERSION,
        "signing": signing,
        "runtimes": runtimes,
        "limits": {
            "blob_max_bytes": state.cfg.blob_max_bytes,
            "profile_max_bytes": state.cfg.profile_max_bytes,
            "artifact_max_bytes": state.cfg.artifact_max_bytes,
        },
        "public_base_path": state.cfg.public_base_path,
    })))
}

fn validate_digest_path(sha: &str) -> Result<String, ApiError> {
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::bad_request(
            "sha256 path must be 64 hex characters",
        ));
    }
    Ok(sha.to_ascii_lowercase())
}

pub async fn blob_head(
    State(state): State<Arc<AppState>>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Path(sha): Path<String>,
) -> Result<Response, ApiError> {
    let ip = client_ip(&state, peer, &headers);
    let ua = user_agent(&headers);
    let _actor = require_actor(&state, &headers, &req_id, &ip, ua.as_deref()).await?;
    let sha = validate_digest_path(&sha)?;
    let row: Option<(i64,)> =
        sqlx::query_as("SELECT size FROM blobs WHERE sha256=$1 AND state='committed'")
            .bind(&sha)
            .fetch_optional(&state.pool)
            .await?;
    match row {
        Some((size,)) => {
            let mut resp = StatusCode::NO_CONTENT.into_response();
            resp.headers_mut().insert(
                CONTENT_LENGTH,
                HeaderValue::from_str(&size.to_string())
                    .unwrap_or_else(|_| HeaderValue::from_static("0")),
            );
            resp.headers_mut().insert(
                axum::http::header::ETAG,
                HeaderValue::from_str(&format!("\"{sha}\""))
                    .unwrap_or_else(|_| HeaderValue::from_static("\"\"")),
            );
            Ok(resp)
        }
        None => Err(ApiError::not_found("blob not found")),
    }
}

pub async fn blob_put(
    State(state): State<Arc<AppState>>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(sha): Path<String>,
    req: Request,
) -> Result<Response, ApiError> {
    let headers_snapshot = req.headers().clone();
    let ip = client_ip(&state, peer, &headers_snapshot);
    let ua = user_agent(&headers_snapshot);
    let actor = require_actor(&state, &headers_snapshot, &req_id, &ip, ua.as_deref()).await?;
    let sha = validate_digest_path(&sha)?;

    // Validate headers/body; pass metadata through extension-free explicit wrapper by reusing a
    // local helper with actor/request info.
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    let content_length = match headers.get(CONTENT_LENGTH) {
        Some(v) => {
            let s = v
                .to_str()
                .map_err(|_| ApiError::bad_request("invalid Content-Length"))?;
            Some(
                s.parse::<u64>()
                    .map_err(|_| ApiError::bad_request("invalid Content-Length"))?,
            )
        }
        None => None,
    };
    if let Some(len) = content_length {
        if len > state.cfg.blob_max_bytes {
            state.metrics.inc("blobs.upload_rejected");
            let _ = audit_pool(
                &state,
                &req_id,
                &actor.name,
                "blob.put",
                "blob",
                Some(&sha),
                "error",
                &ip,
                ua.as_deref(),
                json!({"reason": "too_large", "size": len}),
            )
            .await;
            return Err(ApiError::too_large(format!(
                "blob exceeds max {}",
                state.cfg.blob_max_bytes
            )));
        }
    }
    let media_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(128).collect::<String>())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "application/octet-stream".into());
    let _permit = match state.upload_slots.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            let _ = audit_pool(
                &state,
                &req_id,
                &actor.name,
                "blob.put",
                "blob",
                Some(&sha),
                "error",
                &ip,
                ua.as_deref(),
                json!({"reason": "too_many_uploads"}),
            )
            .await;
            return Err(ApiError::too_many(
                state.cfg.retry_after_seconds,
                "too many concurrent uploads",
            ));
        }
    };

    let (staging_name, mut file) = state.cas.new_staging_file("upload").await?;
    let staging_path = state.cas.staging_path(&staging_name).await;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let max = state.cfg.blob_max_bytes;
    let mut stream = body.into_data_stream();
    let read_result: Result<(), ApiError> = async {
        while let Some(chunk) = stream.next().await {
            let bytes =
                chunk.map_err(|e| ApiError::bad_request(format!("body read error: {e}")))?;
            total += bytes.len() as u64;
            if total > max {
                return Err(ApiError::too_large(format!("blob exceeds max {}", max)));
            }
            hasher.update(&bytes);
            file.write_all(&bytes)
                .await
                .map_err(|e| ApiError::internal(format!("write staging: {e}")))?;
        }
        state
            .cas
            .finish_file(file)
            .await
            .map_err(|e| ApiError::internal(format!("finish staging: {e}")))?;
        Ok(())
    }
    .await;
    if let Err(e) = read_result {
        let _ = tokio::fs::remove_file(&staging_path).await;
        let _ = audit_pool(
            &state,
            &req_id,
            &actor.name,
            "blob.put",
            "blob",
            Some(&sha),
            "error",
            &ip,
            ua.as_deref(),
            json!({"reason": e.code}),
        )
        .await;
        return Err(e);
    }
    if let Some(cl) = content_length {
        if total != cl {
            let _ = tokio::fs::remove_file(&staging_path).await;
            let _ = audit_pool(
                &state,
                &req_id,
                &actor.name,
                "blob.put",
                "blob",
                Some(&sha),
                "error",
                &ip,
                ua.as_deref(),
                json!({"reason": "length_mismatch"}),
            )
            .await;
            return Err(ApiError::bad_request(
                "body size does not match Content-Length",
            ));
        }
    }
    let actual = hex::encode(hasher.finalize());
    if actual != sha {
        let _ = tokio::fs::remove_file(&staging_path).await;
        state.metrics.inc("blobs.upload_rejected");
        let _ = audit_pool(
            &state,
            &req_id,
            &actor.name,
            "blob.put",
            "blob",
            Some(&sha),
            "error",
            &ip,
            ua.as_deref(),
            json!({"reason": "checksum_mismatch", "actual": actual}),
        )
        .await;
        return Err(ApiError::unprocessable(
            "checksum_mismatch",
            "uploaded bytes do not match sha256 path",
        ));
    }
    if let Err(e) = state.cas.publish_blob(&staging_name, &sha).await {
        let _ = tokio::fs::remove_file(&staging_path).await;
        return Err(e.into());
    }

    state.metrics.inc("blobs.uploads");
    state.metrics.add("blobs.upload_bytes", total);
    let mut tx = state.pool.begin().await?;
    let existing: Option<(i64, String)> =
        sqlx::query_as("SELECT size, state FROM blobs WHERE sha256=$1 FOR UPDATE")
            .bind(&sha)
            .fetch_optional(&mut *tx)
            .await?;
    let (status, duplicate) = if let Some((sz, st)) = existing {
        if st != "committed" {
            return Err(ApiError::conflict(format!("blob is in state {st}")));
        }
        if sz < 0 || sz as u64 != total {
            return Err(ApiError::conflict("existing blob has different size"));
        }
        (StatusCode::NO_CONTENT, true)
    } else {
        sqlx::query(
            "INSERT INTO blobs (sha256, size, media_type, state, storage_key, committed_at, last_access_at, created_by, request_id)
             VALUES ($1,$2,$3,'committed',$4,clock_timestamp(),clock_timestamp(),$5,$6)",
        )
        .bind(&sha)
        .bind(total as i64)
        .bind(&media_type)
        .bind(Cas::blob_key(&sha))
        .bind(&actor.name)
        .bind(&req_id)
        .execute(&mut *tx)
        .await?;
        (StatusCode::CREATED, false)
    };
    let audit = AuditEntry {
        request_id: Some(req_id.clone()),
        actor: actor.name.clone(),
        action: "blob.put".into(),
        resource_type: "blob".into(),
        resource_id: Some(sha.clone()),
        outcome: "ok".into(),
        source_ip: Some(ip.clone()),
        user_agent: ua.clone(),
        details: json!({"size": total, "media_type": media_type, "duplicate": duplicate}),
    };
    if let Err(e) = write_audit(&mut *tx, state.cfg.audit_max_detail_bytes, audit).await {
        tracing::error!(error = %e, "audit insert failed in blob.put transaction");
        if state.cfg.audit_required {
            return Err(ApiError::internal("audit write failed"));
        }
    }
    tx.commit().await?;

    let mut resp = status.into_response();
    resp.headers_mut().insert(
        axum::http::header::ETAG,
        HeaderValue::from_str(&format!("\"{sha}\""))
            .unwrap_or_else(|_| HeaderValue::from_static("\"\"")),
    );
    resp.headers_mut().insert(
        HeaderName::from_static("x-content-sha256"),
        HeaderValue::from_str(&sha).unwrap_or_else(|_| HeaderValue::from_static("")),
    );
    Ok(resp)
}

fn expected_dex_path(state: &AppState, appid: &str) -> String {
    format!(
        "{}/{}/app.apk",
        state
            .cfg
            .app_logical_root
            .to_string_lossy()
            .trim_end_matches('/'),
        appid
    )
}

fn artifact_response_json(
    state: &AppState,
    key: &str,
    bundle_sha: &str,
    size: i64,
    files: &Value,
    signature: Option<&str>,
) -> Value {
    let sig_value =
        signature.map(|s| serde_json::from_str::<Value>(s).unwrap_or_else(|_| json!(s)));
    json!({
        "status": "cached",
        "key": key,
        "artifact": public_url(state, &format!("/v1/artifacts/{key}")),
        "artifact_sha256": format!("sha256:{bundle_sha}"),
        "size": size,
        "files": files,
        "signature": sig_value,
    })
}

async fn job_json(
    pool: &sqlx::PgPool,
    state: &AppState,
    id: Uuid,
    actor: &Actor,
) -> Result<Value, ApiError> {
    let row: Option<(String, String, i32, i32, bool, Option<String>, Option<String>, String, DateTime<Utc>, Option<DateTime<Utc>>, Option<DateTime<Utc>>, Option<String>)> = sqlx::query_as(
        "SELECT state, cache_key, attempts, max_attempts, cancel_requested, error_code, error_message,
                requested_by, created_at, started_at, finished_at, result_artifact_key
         FROM compile_jobs WHERE id=$1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    let Some((
        state_s,
        key,
        attempts,
        max_attempts,
        cancel_requested,
        error_code,
        error_message,
        requested_by,
        created_at,
        started_at,
        finished_at,
        result_key,
    )) = row
    else {
        return Err(ApiError::not_found("job not found"));
    };
    if requested_by != actor.name && !actor.admin {
        return Err(ApiError::forbidden("job belongs to another actor"));
    }
    let mut out = json!({
        "id": id,
        "status": state_s,
        "key": key,
        "attempts": attempts,
        "max_attempts": max_attempts,
        "cancel_requested": cancel_requested,
        "created_at": created_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "poll": public_url(state, &format!("/v1/jobs/{id}")),
    });
    if let Some(code) = error_code {
        out["error"] = json!({"code": code, "detail": error_message});
    }
    if let Some(rk) = result_key {
        out["artifact"] = json!(public_url(state, &format!("/v1/artifacts/{rk}")));
        out["key"] = json!(rk);
    }
    let _ = state;
    Ok(out)
}

async fn actor_ctx(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    req_id: &str,
    ip: &str,
    ua: Option<&str>,
) -> Result<Actor, ApiError> {
    require_actor(state, headers, req_id, ip, ua).await
}

pub async fn compile(
    State(state): State<Arc<AppState>>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Result<Response, ApiError> {
    let headers = req.headers().clone();
    let ip = client_ip(&state, peer, &headers);
    let ua = user_agent(&headers);
    let actor = actor_ctx(&state, &headers, &req_id, &ip, ua.as_deref()).await?;
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(k) = &idempotency_key {
        if k.len() > 200 {
            return Err(ApiError::bad_request("Idempotency-Key too long"));
        }
    }
    let body = axum::body::to_bytes(req.into_body(), 1024 * 1024)
        .await
        .map_err(|_| ApiError::too_large("manifest body too large"))?;
    let manifest: CompileManifest = serde_json::from_slice(&body).map_err(|e| {
        ApiError::unprocessable("invalid_manifest", format!("invalid manifest JSON: {e}"))
    })?;

    let fp = normalize_digest(&manifest.runtime.fingerprint).ok_or_else(|| {
        ApiError::unprocessable("invalid_manifest", "runtime.fingerprint must be sha256 hex")
    })?;
    let runtime_row: Option<(String, String, String, String, String, String, Vec<String>, String)> = sqlx::query_as(
        "SELECT fingerprint, image, abi, instruction_set, instruction_features, prep_stamp, filters, class_loader_context
         FROM runtimes WHERE fingerprint=$1 AND status='active'",
    )
    .bind(&fp)
    .fetch_optional(&state.pool)
    .await?;
    let Some((rfp, image, abi, iset, ifeat, prep_stamp, filters, clc)) = runtime_row else {
        let supported: Vec<String> = sqlx::query_scalar(
            "SELECT fingerprint FROM runtimes WHERE status='active' ORDER BY fingerprint",
        )
        .fetch_all(&state.pool)
        .await?;
        let detail = format!(
            "unsupported runtime fingerprint; supported: {}",
            supported.join(",")
        );
        return Err(ApiError::conflict(detail));
    };
    // Reconstruct the runtime record needs hashes; fetch full record via helper.
    let runtime_rec = crate::runtime::fetch_runtime(&state.pool, &rfp)
        .await?
        .ok_or_else(|| ApiError::conflict("runtime fingerprint is not active"))?;
    let _ = (image, abi, iset, ifeat, prep_stamp, filters, clc);

    let dex_path = expected_dex_path(&state, &manifest.app.appid);
    let normalized = validate_manifest(&manifest, &runtime_rec, &dex_path)
        .map_err(|e| ApiError::unprocessable("invalid_manifest", e.to_string()))?;

    let apk_sha = normalized.app.apk_sha256.clone();
    let profile_sha = normalized.profile.sha256.clone();
    let apk_row: Option<(i64, String)> =
        sqlx::query_as("SELECT size, state FROM blobs WHERE sha256=$1")
            .bind(&apk_sha)
            .fetch_optional(&state.pool)
            .await?;
    let profile_row: Option<(i64, String)> =
        sqlx::query_as("SELECT size, state FROM blobs WHERE sha256=$1")
            .bind(&profile_sha)
            .fetch_optional(&state.pool)
            .await?;
    match (&apk_row, &profile_row) {
        (Some((_, s1)), Some((ps, s2))) if s1 == "committed" && s2 == "committed" => {
            if *ps < 0 || (*ps as u64) > state.cfg.profile_max_bytes {
                return Err(ApiError::unprocessable(
                    "profile_too_large",
                    "profile exceeds configured limit",
                ));
            }
        }
        _ => {
            return Err(ApiError::unprocessable(
                "blob_not_found",
                "referenced APK or profile blob is not present/committed",
            ));
        }
    }
    let apk_bytes = state.cas.read_blob(&apk_sha).await.map_err(|e| {
        tracing::error!(error = %e, "cas read apk failed");
        ApiError::internal("blob storage read failed")
    })?;
    if apk_bytes.len() as u64 > state.cfg.blob_max_bytes {
        return Err(ApiError::unprocessable(
            "invalid_apk",
            "APK exceeds configured limit",
        ));
    }
    let crc_map = apk::dex_crc_map(&apk_bytes)
        .map_err(|e| ApiError::unprocessable("invalid_apk", e.to_string()))?;
    let manifest_map: std::collections::BTreeMap<String, u32> = normalized
        .app
        .dex_crc32
        .iter()
        .map(|d| (d.entry.clone(), d.crc32))
        .collect();
    if manifest_map != crc_map {
        return Err(ApiError::unprocessable(
            "dex_crc_mismatch",
            "manifest dex_crc32 entries do not match the uploaded APK",
        ));
    }
    let profile_bytes = state.cas.read_blob(&profile_sha).await.map_err(|e| {
        tracing::error!(error = %e, "cas read profile failed");
        ApiError::internal("blob storage read failed")
    })?;
    let kind = match normalized.profile.kind.as_str() {
        "baseline" => ProfileKind::Baseline,
        _ => ProfileKind::Profile,
    };
    normalize_profile(&profile_bytes, &crc_map, kind, state.cfg.profile_max_bytes)
        .map_err(|e| ApiError::unprocessable("invalid_profile", e.to_string()))?;

    let key = compute_cache_key(&normalized, &runtime_rec);

    // Cache hit?
    let cached: Option<(String, i64, Value, Option<String>)> = sqlx::query_as(
        "SELECT bundle_sha256, bundle_size, files, signature FROM artifacts WHERE cache_key=$1 AND state='committed'",
    )
    .bind(&key)
    .fetch_optional(&state.pool)
    .await?;
    if let Some((bundle_sha, size, files, signature)) = cached {
        if !state.cfg.artifact_signing_enabled || signature.is_some() {
            sqlx::query("UPDATE artifacts SET last_access_at=clock_timestamp() WHERE cache_key=$1")
                .bind(&key)
                .execute(&state.pool)
                .await?;
            state.metrics.inc("jobs.cache_hits");
            audit_pool(
                &state,
                &req_id,
                &actor.name,
                "compile.cache_hit",
                "artifact",
                Some(&key),
                "ok",
                &ip,
                ua.as_deref(),
                json!({"appid": normalized.app.appid}),
            )
            .await?;
            let body = artifact_response_json(
                &state,
                &key,
                &bundle_sha,
                size,
                &files,
                signature.as_deref(),
            );
            return Ok((StatusCode::OK, Json(body)).into_response());
        }
        tracing::info!(key = %key, "existing artifact is unsigned while signing is enabled; recompiling");
    }

    // Existing active job for this key.
    let active: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT id, state FROM compile_jobs WHERE cache_key=$1 AND state IN ('queued','leased','running') LIMIT 1",
    )
    .bind(&key)
    .fetch_optional(&state.pool)
    .await?;
    if let Some((job_id, job_state)) = active {
        return Ok((
            StatusCode::ACCEPTED,
            Json(json!({
                "status": job_state,
                "key": key,
                "job": job_id,
                "poll": public_url(&state, &format!("/v1/jobs/{job_id}")),
            })),
        )
            .into_response());
    }

    if let Some(idem) = &idempotency_key {
        let existing: Option<(Uuid, String, Option<String>)> = sqlx::query_as(
            "SELECT id, state, result_artifact_key FROM compile_jobs WHERE idempotency_actor=$1 AND idempotency_key=$2",
        )
        .bind(&actor.name)
        .bind(idem)
        .fetch_optional(&state.pool)
        .await?;
        if let Some((job_id, job_state, result_key)) = existing {
            if job_state == "succeeded" {
                if let Some(rk) = result_key {
                    let row: Option<(String, i64, Value, Option<String>)> = sqlx::query_as(
                        "SELECT bundle_sha256, bundle_size, files, signature FROM artifacts WHERE cache_key=$1 AND state='committed'",
                    )
                    .bind(&rk)
                    .fetch_optional(&state.pool)
                    .await?;
                    if let Some((bundle_sha, size, files, signature)) = row {
                        if state.cfg.artifact_signing_enabled && signature.is_none() {
                            return Err(ApiError::conflict(
                                "existing artifact is unsigned; resubmit without the old Idempotency-Key",
                            ));
                        }
                        let body = artifact_response_json(
                            &state,
                            &rk,
                            &bundle_sha,
                            size,
                            &files,
                            signature.as_deref(),
                        );
                        return Ok((StatusCode::OK, Json(body)).into_response());
                    }
                }
            }
            if matches!(job_state.as_str(), "queued" | "leased" | "running") {
                return Ok((
                    StatusCode::ACCEPTED,
                    Json(json!({
                        "status": job_state,
                        "key": key,
                        "job": job_id,
                        "poll": public_url(&state, &format!("/v1/jobs/{job_id}")),
                    })),
                )
                    .into_response());
            }
            return Err(ApiError::conflict(format!(
                "Idempotency-Key already used by {job_state} job {job_id}"
            )));
        }
    }

    let active_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM compile_jobs WHERE state IN ('queued','leased','running')",
    )
    .fetch_one(&state.pool)
    .await?;
    if active_count as usize >= state.cfg.queue_max_depth {
        let _ = audit_pool(
            &state,
            &req_id,
            &actor.name,
            "compile.submit",
            "compile_job",
            None,
            "denied",
            &ip,
            ua.as_deref(),
            json!({"reason": "queue_full", "active": active_count}),
        )
        .await;
        return Err(ApiError::too_many(
            state.cfg.retry_after_seconds,
            "compile queue is full",
        ));
    }

    let job_id = Uuid::now_v7();
    let manifest_value =
        serde_json::to_value(&normalized).map_err(|e| ApiError::internal(e.to_string()))?;
    let mut tx = state.pool.begin().await?;
    let insert = sqlx::query(
        "INSERT INTO compile_jobs (id, cache_key, runtime_fingerprint, appid, dex_path, apk_sha256, profile_sha256,
                                   compiler_filter, manifest, idempotency_actor, idempotency_key, state,
                                   max_attempts, requested_by, request_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'queued',$12,$13,$14)",
    )
    .bind(job_id)
    .bind(&key)
    .bind(&runtime_rec.fingerprint)
    .bind(&normalized.app.appid)
    .bind(&normalized.app.dex_path)
    .bind(&apk_sha)
    .bind(&profile_sha)
    .bind(&normalized.compiler.filter)
    .bind(&manifest_value)
    .bind(idempotency_key.as_deref().map(|_| actor.name.as_str()))
    .bind(idempotency_key.as_deref())
    .bind(state.cfg.job_max_attempts as i32)
    .bind(&actor.name)
    .bind(&req_id)
    .execute(&mut *tx)
    .await;
    if let Err(e) = insert {
        if let sqlx::Error::Database(db) = &e {
            if db.code().as_deref() == Some("23505") {
                drop(tx);
                let active: Option<(Uuid, String)> = sqlx::query_as(
                    "SELECT id, state FROM compile_jobs WHERE cache_key=$1 AND state IN ('queued','leased','running') LIMIT 1",
                )
                .bind(&key)
                .fetch_optional(&state.pool)
                .await?;
                if let Some((jid, jstate)) = active {
                    return Ok((StatusCode::ACCEPTED, Json(json!({
                        "status": jstate, "key": key, "job": jid, "poll": public_url(&state, &format!("/v1/jobs/{jid}")),
                    }))).into_response());
                }
                return Err(ApiError::conflict(
                    "concurrent compile submission conflict; retry",
                ));
            }
        }
        return Err(e.into());
    }
    let audit = AuditEntry {
        request_id: Some(req_id.clone()),
        actor: actor.name.clone(),
        action: "compile.submit".into(),
        resource_type: "compile_job".into(),
        resource_id: Some(job_id.to_string()),
        outcome: "ok".into(),
        source_ip: Some(ip.clone()),
        user_agent: ua.clone(),
        details: json!({"key": key, "appid": normalized.app.appid, "runtime": runtime_rec.fingerprint, "filter": normalized.compiler.filter}),
    };
    if let Err(e) = write_audit(&mut *tx, state.cfg.audit_max_detail_bytes, audit).await {
        tracing::error!(error = %e, "audit insert failed in compile.submit");
        if state.cfg.audit_required {
            return Err(ApiError::internal("audit write failed"));
        }
    }
    tx.commit().await?;
    let _ = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(&state.cfg.db_listen_channel)
        .bind(job_id.to_string())
        .execute(&state.pool)
        .await;
    state.metrics.inc("jobs.submitted");
    state.metrics.inc("jobs.cache_misses");
    tracing::info!(job_id = %job_id, key = %key, "compile job queued");
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "status": "queued",
            "key": key,
            "job": job_id,
            "poll": public_url(&state, &format!("/v1/jobs/{job_id}")),
        })),
    )
        .into_response())
}

pub async fn job_get(
    State(state): State<Arc<AppState>>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let ip = client_ip(&state, peer, &headers);
    let ua = user_agent(&headers);
    let actor = actor_ctx(&state, &headers, &req_id, &ip, ua.as_deref()).await?;
    let id: Uuid = id
        .parse()
        .map_err(|_| ApiError::bad_request("invalid job id"))?;
    Ok(Json(job_json(&state.pool, &state, id, &actor).await?))
}

pub async fn job_delete(
    State(state): State<Arc<AppState>>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    let ip = client_ip(&state, peer, &headers);
    let ua = user_agent(&headers);
    let actor = actor_ctx(&state, &headers, &req_id, &ip, ua.as_deref()).await?;
    let id: Uuid = id
        .parse()
        .map_err(|_| ApiError::bad_request("invalid job id"))?;
    let mut tx = state.pool.begin().await?;
    let row: Option<(String, bool, String)> = sqlx::query_as(
        "SELECT state, cancel_requested, requested_by FROM compile_jobs WHERE id=$1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((state_s, already, requested_by)) = row else {
        return Err(ApiError::not_found("job not found"));
    };
    if requested_by != actor.name && !actor.admin {
        return Err(ApiError::forbidden("job belongs to another actor"));
    }
    if matches!(state_s.as_str(), "succeeded" | "failed" | "canceled") {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "job_finished",
            "Conflict",
            format!("job already {state_s}"),
        ));
    }
    if already {
        return Err(ApiError::conflict("cancel already requested"));
    }
    if state_s == "queued" {
        sqlx::query(
            "UPDATE compile_jobs SET cancel_requested=true, state='canceled', finished_at=clock_timestamp(),
                    updated_at=clock_timestamp() WHERE id=$1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query("UPDATE compile_jobs SET cancel_requested=true, updated_at=clock_timestamp() WHERE id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    let audit = AuditEntry {
        request_id: Some(req_id.clone()),
        actor: actor.name.clone(),
        action: "compile.cancel".into(),
        resource_type: "compile_job".into(),
        resource_id: Some(id.to_string()),
        outcome: "ok".into(),
        source_ip: Some(ip.clone()),
        user_agent: ua.clone(),
        details: json!({"previous_state": state_s}),
    };
    if let Err(e) = write_audit(&mut *tx, state.cfg.audit_max_detail_bytes, audit).await {
        tracing::error!(error = %e, "audit insert failed in job.cancel");
        if state.cfg.audit_required {
            return Err(ApiError::internal("audit write failed"));
        }
    }
    tx.commit().await?;
    let _ = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(&state.cfg.db_listen_channel)
        .bind(id.to_string())
        .execute(&state.pool)
        .await;
    let body = job_json(&state.pool, &state, id, &actor).await?;
    Ok((StatusCode::ACCEPTED, Json(body)).into_response())
}

fn validate_key_path(key: &str) -> Result<String, ApiError> {
    if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::bad_request("cache key must be 64 hex characters"));
    }
    Ok(key.to_ascii_lowercase())
}

pub async fn artifact_get(
    State(state): State<Arc<AppState>>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(key): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    let ip = client_ip(&state, peer, &headers);
    let ua = user_agent(&headers);
    let actor = actor_ctx(&state, &headers, &req_id, &ip, ua.as_deref()).await?;
    let key = validate_key_path(&key)?;
    let row: Option<(String, i64, Value, Option<String>)> = sqlx::query_as(
        "SELECT bundle_sha256, bundle_size, files, signature FROM artifacts WHERE cache_key=$1 AND state='committed'",
    )
    .bind(&key)
    .fetch_optional(&state.pool)
    .await?;
    let Some((bundle_sha, _bundle_size, files, signature)) = row else {
        let _ = audit_pool(
            &state,
            &req_id,
            &actor.name,
            "artifact.get",
            "artifact",
            Some(&key),
            "denied",
            &ip,
            ua.as_deref(),
            json!({"reason": "not_found"}),
        )
        .await;
        return Err(ApiError::not_found("artifact not found"));
    };
    if state.cfg.artifact_signing_enabled && signature.is_none() {
        let _ = audit_pool(
            &state,
            &req_id,
            &actor.name,
            "artifact.get",
            "artifact",
            Some(&key),
            "denied",
            &ip,
            ua.as_deref(),
            json!({"reason": "unsigned_artifact"}),
        )
        .await;
        return Err(ApiError::not_found("artifact not found"));
    }
    let path = state.cas.artifact_path(&key);
    let data = match tokio::fs::read(&path).await {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(error = %e, "artifact file missing from CAS");
            return Err(ApiError::internal("artifact storage missing"));
        }
    };
    let etag = format!("\"{bundle_sha}\"");
    if let Some(inm) = headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()) {
        if inm.split(',').any(|t| t.trim() == etag || t.trim() == "*") {
            sqlx::query("UPDATE artifacts SET last_access_at=clock_timestamp() WHERE cache_key=$1")
                .bind(&key)
                .execute(&state.pool)
                .await?;
            let _ = audit_pool(
                &state,
                &req_id,
                &actor.name,
                "artifact.get",
                "artifact",
                Some(&key),
                "ok",
                &ip,
                ua.as_deref(),
                json!({"not_modified": true}),
            )
            .await;
            let mut resp = StatusCode::NOT_MODIFIED.into_response();
            resp.headers_mut().insert(
                ETAG,
                HeaderValue::from_str(&etag).unwrap_or_else(|_| HeaderValue::from_static("\"\"")),
            );
            return Ok(resp);
        }
    }
    sqlx::query("UPDATE artifacts SET last_access_at=clock_timestamp() WHERE cache_key=$1")
        .bind(&key)
        .execute(&state.pool)
        .await?;
    audit_pool(
        &state,
        &req_id,
        &actor.name,
        "artifact.get",
        "artifact",
        Some(&key),
        "ok",
        &ip,
        ua.as_deref(),
        json!({"size": data.len()}),
    )
    .await?;
    let total = data.len() as u64;
    let mut status = StatusCode::OK;
    let mut body = data;
    let mut range_header: Option<String> = None;
    if let Some(range_val) = headers.get(RANGE).and_then(|v| v.to_str().ok()) {
        if let Some(spec) = range_val.strip_prefix("bytes=") {
            if !spec.contains(',') {
                let (start_s, end_s) = spec.split_once('-').unwrap_or((spec, ""));
                let parsed = if start_s.is_empty() {
                    end_s.parse::<u64>().ok().map(|n| {
                        let len = n.min(total);
                        (total - len, total.saturating_sub(1))
                    })
                } else {
                    let start = start_s.parse::<u64>().ok();
                    let end = if end_s.is_empty() {
                        Some(total.saturating_sub(1))
                    } else {
                        end_s
                            .parse::<u64>()
                            .ok()
                            .map(|e| e.min(total.saturating_sub(1)))
                    };
                    start.zip(end)
                };
                match parsed {
                    Some((s, e)) if s < total && s <= e => {
                        status = StatusCode::PARTIAL_CONTENT;
                        body = body[s as usize..=e as usize].to_vec();
                        range_header = Some(format!("bytes {s}-{e}/{total}"));
                    }
                    _ => {
                        let mut resp = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                        resp.headers_mut().insert(
                            CONTENT_RANGE,
                            HeaderValue::from_str(&format!("bytes */{total}"))
                                .unwrap_or_else(|_| HeaderValue::from_static("bytes */0")),
                        );
                        return Ok(resp);
                    }
                }
            }
        }
    }
    let resp_len = body.len() as u64;
    let mut resp = (status, body).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/zstd"));
    resp.headers_mut().insert(
        ETAG,
        HeaderValue::from_str(&etag).unwrap_or_else(|_| HeaderValue::from_static("\"\"")),
    );
    resp.headers_mut()
        .insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    resp.headers_mut().insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(&resp_len.to_string())
            .unwrap_or_else(|_| HeaderValue::from_static("0")),
    );
    if let Some(rh) = range_header {
        resp.headers_mut().insert(
            CONTENT_RANGE,
            HeaderValue::from_str(&rh).unwrap_or_else(|_| HeaderValue::from_static("")),
        );
    }
    resp.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_str(&state.cfg.artifact_cache_control)
            .unwrap_or_else(|_| HeaderValue::from_static("private, max-age=0")),
    );
    state.metrics.inc("artifacts.downloads");
    state.metrics.add("artifacts.download_bytes", resp_len);
    let _ = files;
    Ok(resp)
}

pub async fn blob_get(
    State(state): State<Arc<AppState>>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(sha): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    let ip = client_ip(&state, peer, &headers);
    let ua = user_agent(&headers);
    let actor = actor_ctx(&state, &headers, &req_id, &ip, ua.as_deref()).await?;
    if !actor.admin {
        let _ = audit_pool(
            &state,
            &req_id,
            &actor.name,
            "blob.get",
            "blob",
            Some(&sha),
            "denied",
            &ip,
            ua.as_deref(),
            json!({"reason": "admin_required"}),
        )
        .await;
        return Err(ApiError::forbidden("admin token required"));
    }
    let sha = validate_digest_path(&sha)?;
    let row: Option<(i64, String)> =
        sqlx::query_as("SELECT size, media_type FROM blobs WHERE sha256=$1 AND state='committed'")
            .bind(&sha)
            .fetch_optional(&state.pool)
            .await?;
    let Some((size, media_type)) = row else {
        return Err(ApiError::not_found("blob not found"));
    };
    let data = state.cas.read_blob(&sha).await.map_err(|e| {
        tracing::error!(error = %e, "cas read blob failed");
        ApiError::internal("blob storage read failed")
    })?;
    if data.len() as i64 != size {
        return Err(ApiError::internal("blob size mismatch"));
    }
    audit_pool(
        &state,
        &req_id,
        &actor.name,
        "blob.get",
        "blob",
        Some(&sha),
        "ok",
        &ip,
        ua.as_deref(),
        json!({"size": size}),
    )
    .await?;
    let mut resp = (StatusCode::OK, data).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_str(&media_type)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    Ok(resp)
}

pub async fn job_attempts_get(
    State(state): State<Arc<AppState>>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let ip = client_ip(&state, peer, &headers);
    let ua = user_agent(&headers);
    let actor = actor_ctx(&state, &headers, &req_id, &ip, ua.as_deref()).await?;
    let id: Uuid = id
        .parse()
        .map_err(|_| ApiError::bad_request("invalid job id"))?;
    let owner: Option<(String,)> =
        sqlx::query_as("SELECT requested_by FROM compile_jobs WHERE id=$1")
            .bind(id)
            .fetch_optional(&state.pool)
            .await?;
    let Some((requested_by,)) = owner else {
        return Err(ApiError::not_found("job not found"));
    };
    if requested_by != actor.name && !actor.admin {
        return Err(ApiError::forbidden("job belongs to another actor"));
    }
    use sqlx::Row;
    let rows = sqlx::query(
        "SELECT attempt, worker_id, state, error_code, error_message, exit_code, signal,
                started_at, finished_at, wall_ms, cpu_user_ms, cpu_sys_ms, max_rss_kb,
                stdout_bytes, stderr_bytes, stdout, stderr, stdout_truncated, stderr_truncated
         FROM job_attempts WHERE job_id=$1 ORDER BY attempt ASC",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?;
    let attempts: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let started: DateTime<Utc> = r.get("started_at");
            let finished: DateTime<Utc> = r.get("finished_at");
            json!({
                "attempt": r.get::<i32, _>("attempt"),
                "worker_id": r.get::<String, _>("worker_id"),
                "state": r.get::<String, _>("state"),
                "error_code": r.get::<Option<String>, _>("error_code"),
                "error_message": r.get::<Option<String>, _>("error_message"),
                "exit_code": r.get::<Option<i32>, _>("exit_code"),
                "signal": r.get::<Option<i32>, _>("signal"),
                "started_at": started,
                "finished_at": finished,
                "wall_ms": r.get::<i64, _>("wall_ms"),
                "cpu_user_ms": r.get::<i64, _>("cpu_user_ms"),
                "cpu_sys_ms": r.get::<i64, _>("cpu_sys_ms"),
                "max_rss_kb": r.get::<i64, _>("max_rss_kb"),
                "stdout_bytes": r.get::<i64, _>("stdout_bytes"),
                "stderr_bytes": r.get::<i64, _>("stderr_bytes"),
                "stdout": r.get::<String, _>("stdout"),
                "stderr": r.get::<String, _>("stderr"),
                "stdout_truncated": r.get::<bool, _>("stdout_truncated"),
                "stderr_truncated": r.get::<bool, _>("stderr_truncated"),
            })
        })
        .collect();
    Ok(Json(json!({"job_id": id, "attempts": attempts})))
}

pub async fn runtime_ipk_install(
    State(state): State<Arc<AppState>>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Result<Response, ApiError> {
    let headers_snapshot = req.headers().clone();
    let ip = client_ip(&state, peer, &headers_snapshot);
    let ua = user_agent(&headers_snapshot);
    let actor = actor_ctx(&state, &headers_snapshot, &req_id, &ip, ua.as_deref()).await?;
    if !actor.admin {
        let _ = audit_pool(
            &state,
            &req_id,
            &actor.name,
            "runtime.install",
            "runtime",
            None,
            "denied",
            &ip,
            ua.as_deref(),
            json!({"reason": "admin_required"}),
        )
        .await;
        return Err(ApiError::forbidden("admin token required"));
    }
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    let content_length = match headers.get(CONTENT_LENGTH) {
        Some(v) => {
            let s = v
                .to_str()
                .map_err(|_| ApiError::bad_request("invalid Content-Length"))?;
            Some(
                s.parse::<u64>()
                    .map_err(|_| ApiError::bad_request("invalid Content-Length"))?,
            )
        }
        None => None,
    };
    let max = state.cfg.runtime_ipk_max_bytes;
    if let Some(len) = content_length {
        if len > max {
            let _ = audit_pool(
                &state,
                &req_id,
                &actor.name,
                "runtime.install",
                "runtime",
                None,
                "error",
                &ip,
                ua.as_deref(),
                json!({"reason": "too_large", "size": len}),
            )
            .await;
            return Err(ApiError::too_large(format!(
                "runtime IPK exceeds max {max}"
            )));
        }
    }
    let _permit = match state.upload_slots.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            let _ = audit_pool(
                &state,
                &req_id,
                &actor.name,
                "runtime.install",
                "runtime",
                None,
                "error",
                &ip,
                ua.as_deref(),
                json!({"reason": "too_many_uploads"}),
            )
            .await;
            return Err(ApiError::too_many(
                state.cfg.retry_after_seconds,
                "too many concurrent uploads",
            ));
        }
    };

    let staging_dir = state.cfg.runtime_store_dir.join("staging");
    tokio::fs::create_dir_all(&staging_dir)
        .await
        .map_err(|e| ApiError::internal(format!("create runtime staging dir: {e}")))?;
    let upload_path = staging_dir.join(format!("upload-{}.ipk", Uuid::now_v7().simple()));
    let mut file = tokio::fs::File::create(&upload_path)
        .await
        .map_err(|e| ApiError::internal(format!("create runtime upload file: {e}")))?;
    let mut total: u64 = 0;
    let mut stream = body.into_data_stream();
    let read_result: Result<(), ApiError> = async {
        while let Some(chunk) = stream.next().await {
            let bytes =
                chunk.map_err(|e| ApiError::bad_request(format!("body read error: {e}")))?;
            total += bytes.len() as u64;
            if total > max {
                return Err(ApiError::too_large(format!(
                    "runtime IPK exceeds max {max}"
                )));
            }
            file.write_all(&bytes)
                .await
                .map_err(|e| ApiError::internal(format!("write runtime upload: {e}")))?;
        }
        file.sync_all()
            .await
            .map_err(|e| ApiError::internal(format!("sync runtime upload: {e}")))?;
        Ok(())
    }
    .await;
    if let Err(e) = read_result {
        let _ = tokio::fs::remove_file(&upload_path).await;
        let _ = audit_pool(
            &state,
            &req_id,
            &actor.name,
            "runtime.install",
            "runtime",
            None,
            "error",
            &ip,
            ua.as_deref(),
            json!({"reason": e.code, "bytes": total}),
        )
        .await;
        return Err(e);
    }
    if let Some(cl) = content_length {
        if total != cl {
            let _ = tokio::fs::remove_file(&upload_path).await;
            let _ = audit_pool(
                &state,
                &req_id,
                &actor.name,
                "runtime.install",
                "runtime",
                None,
                "error",
                &ip,
                ua.as_deref(),
                json!({"reason": "length_mismatch", "bytes": total}),
            )
            .await;
            return Err(ApiError::bad_request(
                "body size does not match Content-Length",
            ));
        }
    }

    let result = runtime_install::install_ipk_file(&state.pool, &state.cfg, &upload_path).await;
    let _ = tokio::fs::remove_file(&upload_path).await;
    match result {
        Ok(installed) => {
            if installed.created {
                state.metrics.inc("runtime.installs");
            } else {
                state.metrics.inc("runtime.install_duplicates");
            }
            let rt = &installed.runtime;
            audit_pool(
                &state,
                &req_id,
                &actor.name,
                "runtime.install",
                "runtime",
                Some(&rt.fingerprint),
                "ok",
                &ip,
                ua.as_deref(),
                json!({
                    "image": rt.image,
                    "prep_stamp": rt.prep_stamp,
                    "created": installed.created,
                    "ipk_bytes": total,
                }),
            )
            .await?;
            let status = if installed.created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            };
            let body = json!({
                "status": if installed.created { "added" } else { "already_supported" },
                "runtime": {
                    "fingerprint": format!("sha256:{}", rt.fingerprint),
                    "image": rt.image,
                    "abi": rt.abi,
                    "instruction_set": rt.instruction_set,
                    "instruction_features": rt.instruction_features,
                    "prep_stamp": rt.prep_stamp,
                    "filters": rt.filters,
                    "class_loader_context": rt.class_loader_context,
                }
            });
            Ok((status, Json(body)).into_response())
        }
        Err(e) => {
            let (err, reason) = match e {
                InstallError::Invalid(msg) => (
                    ApiError::unprocessable("invalid_runtime_ipk", msg),
                    "invalid_runtime_ipk",
                ),
                InstallError::TooLarge(msg) => (ApiError::too_large(msg), "too_large"),
                InstallError::Internal(e) => {
                    tracing::error!(error = %e, request_id = %req_id, "runtime install failed");
                    (ApiError::internal("runtime install failed"), "internal")
                }
            };
            state.metrics.inc("runtime.install_failures");
            let _ = audit_pool(
                &state,
                &req_id,
                &actor.name,
                "runtime.install",
                "runtime",
                None,
                "error",
                &ip,
                ua.as_deref(),
                json!({"reason": reason, "ipk_bytes": total}),
            )
            .await;
            Err(err)
        }
    }
}

pub fn router(state: Arc<AppState>) -> Router {
    let mut router = Router::new()
        .route("/health/live", get(health_live))
        .route("/health/ready", get(health_ready));
    if state.cfg.roles.api {
        router = router
            .route("/", get(root_page))
            .route("/assets/logo.png", get(logo_png))
            .route("/assets/logo.svg", get(logo_svg))
            .route("/v1/capabilities", get(capabilities))
            .route(
                "/v1/blobs/{sha256}",
                put(blob_put).head(blob_head).get(blob_get),
            )
            .route("/v1/compile", axum::routing::post(compile))
            .route("/v1/jobs/{id}", get(job_get).delete(job_delete))
            .route("/v1/jobs/{id}/attempts", get(job_attempts_get))
            .route("/v1/artifacts/{key}", get(artifact_get))
            .route(
                "/v1/admin/runtimes/ipk",
                axum::routing::post(runtime_ipk_install),
            )
            .layer(middleware::from_fn_with_state(
                state.clone(),
                request_context,
            ));
    }
    router.with_state(state)
}
