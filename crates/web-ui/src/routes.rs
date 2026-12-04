//! Axum REST, static asset, and SSE router backed by `Arc<dyn ControlPlane>`.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode, Uri};
use axum::middleware;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post, put};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::stream;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::broadcast;

use agy_proxy_core::{
    AccountHomeInspection, AccountId, AccountPatch, AccountSummary, AccountTestRequest,
    AccountTestResult, ActiveSessionSummary, AuthStatus, AuthorizationUrlKind, ControlPlane,
    DEFAULT_ACCOUNT_TEST_PROMPT, DaemonSettings, DaemonSettingsPatch, DoctorReport,
    FailoverEventRecord, LoginFlowState, MAX_ACCOUNT_TEST_PROMPT_BYTES, ModelGroupOverride,
    PoolOverview, StartLoginRequest, TurnOutcomeClassification, UiEvent,
    parse_google_oauth_authorization_url, validate_google_https_url,
    validate_oauth_submission_input,
};

use crate::FrontendAssets;
use crate::error::ApiError;
use crate::security::{SecurityConfig, is_api_path, security_middleware};

#[derive(Clone)]
struct AppState {
    control_plane: Arc<dyn ControlPlane>,
}

/// Builds the complete Web UI + REST/SSE Axum [`Router`] protected by [`security_middleware`].
pub fn build_router(control_plane: Arc<dyn ControlPlane>, security: SecurityConfig) -> Router {
    let state = AppState { control_plane };

    Router::new()
        .route("/", get(serve_index))
        .route("/assets/{*path}", get(serve_asset))
        .route("/api/overview", get(get_overview))
        .route("/api/accounts", get(list_accounts))
        .route("/api/accounts/{id}/home", get(inspect_account_home))
        .route("/api/accounts/login/start", post(start_login))
        .route("/api/accounts/login/{flow_id}", get(get_login_flow))
        .route("/api/accounts/login/{flow_id}/submit", post(submit_login))
        .route("/api/accounts/login/{flow_id}/cancel", post(cancel_login))
        .route("/api/accounts/{id}/refresh-auth", post(refresh_auth))
        .route("/api/accounts/{id}/refresh-quota", post(refresh_quota))
        .route("/api/accounts/{id}/refresh-models", post(refresh_models))
        .route("/api/accounts/{id}/test", post(test_account))
        .route("/api/accounts/{id}/clear-cooldown", post(clear_cooldown))
        .route("/api/accounts/refresh-all", post(refresh_all_quota))
        .route("/api/accounts/priority", put(reorder_accounts))
        .route(
            "/api/accounts/{id}",
            patch(update_account).delete(delete_account),
        )
        .route(
            "/api/model-group-overrides",
            get(list_model_group_overrides).put(set_model_group_overrides),
        )
        .route("/api/settings", get(get_settings).patch(update_settings))
        .route("/api/sessions", get(list_sessions))
        .route("/api/failover-events", get(list_failover_events))
        .route("/api/events", get(stream_events))
        .route("/api/doctor", get(get_doctor))
        .route("/api/doctor/repair-links", post(repair_doctor_links))
        .fallback(handle_not_found)
        .method_not_allowed_fallback(handle_method_not_allowed)
        .layer(middleware::from_fn_with_state(
            security,
            security_middleware,
        ))
        .with_state(state)
}

#[derive(Serialize)]
struct OkResponse {
    ok: bool,
}

#[derive(Deserialize)]
struct SubmitLoginPayload {
    code_or_url: String,
}

#[derive(Deserialize)]
struct ReorderAccountsPayload {
    ordered_ids: Vec<AccountId>,
}

#[derive(Deserialize)]
struct DeleteAccountPayload {
    force_drain: Option<bool>,
}

#[derive(Deserialize)]
struct TestAccountPayload {
    #[serde(default)]
    model_id: Option<String>,
    #[serde(default)]
    prompt: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OverridesPayload {
    Wrapped {
        overrides: Vec<ModelGroupOverrideInput>,
    },
    Direct(Vec<ModelGroupOverrideInput>),
}

#[derive(Deserialize)]
struct ModelGroupOverrideInput {
    model_pattern: String,
    group_name: String,
    #[serde(default)]
    updated_at: Option<DateTime<Utc>>,
}

async fn serve_index() -> Response {
    match FrontendAssets::get("index.html") {
        Some(asset) => build_static_response("index.html", asset.data.into_owned(), "no-cache"),
        None => ApiError::not_found("frontend index.html asset is missing").into_response(),
    }
}

async fn serve_asset(Path(raw_path): Path<String>) -> Response {
    let trimmed = raw_path.trim_start_matches('/');
    if !is_safe_asset_path(trimmed) {
        return ApiError::forbidden("invalid static asset path").into_response();
    }

    match FrontendAssets::get(trimmed) {
        Some(asset) => build_static_response(trimmed, asset.data.into_owned(), "no-cache"),
        None => ApiError::not_found("static asset not found").into_response(),
    }
}

fn is_safe_asset_path(path: &str) -> bool {
    if path.is_empty() || path.contains('\\') || path.contains('\0') {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2f") || lower.contains("%5c") {
        return false;
    }
    for segment in lower.split('/') {
        if matches!(
            segment,
            "" | "." | ".." | "%2e" | "%2e%2e" | ".%2e" | "%2e."
        ) {
            return false;
        }
    }
    true
}

fn build_static_response(
    asset_path: &str,
    bytes: Vec<u8>,
    cache_control: &'static str,
) -> Response {
    let mime = mime_guess::from_path(asset_path).first_or_octet_stream();
    let content_type = match (mime.type_().as_str(), mime.subtype().as_str()) {
        ("text", "html") => "text/html; charset=utf-8".to_owned(),
        ("text", "css") => "text/css; charset=utf-8".to_owned(),
        ("text", "javascript") | ("application", "javascript") => {
            "application/javascript; charset=utf-8".to_owned()
        }
        ("image", "svg+xml") => "image/svg+xml; charset=utf-8".to_owned(),
        _ => mime.essence_str().to_owned(),
    };

    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(header_val) = HeaderValue::from_str(&content_type) {
        resp.headers_mut().insert(CONTENT_TYPE, header_val);
    }
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static(cache_control));
    resp
}

async fn handle_not_found(uri: Uri) -> Response {
    let message = if is_api_path(uri.path()) {
        "API endpoint not found"
    } else {
        "resource not found"
    };
    ApiError::not_found(message).into_response()
}

async fn handle_method_not_allowed() -> Response {
    ApiError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "HTTP method not allowed for this endpoint",
    )
    .into_response()
}

async fn get_overview(State(state): State<AppState>) -> Result<Json<PoolOverview>, ApiError> {
    let mut overview = state.control_plane.overview().await?;
    sanitize_overview(&mut overview);
    Ok(Json(overview))
}

async fn list_accounts(
    State(state): State<AppState>,
) -> Result<Json<Vec<AccountSummary>>, ApiError> {
    let mut accounts = state.control_plane.list_accounts().await?;
    for summary in &mut accounts {
        sanitize_account_summary(summary);
    }
    Ok(Json(accounts))
}

async fn inspect_account_home(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<AccountHomeInspection>, ApiError> {
    let account_id = parse_account_id(&id)?;
    let inspection = state
        .control_plane
        .inspect_account_home(&account_id)
        .await?;
    Ok(Json(inspection))
}

async fn start_login(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<LoginFlowState>, ApiError> {
    let mut req: StartLoginRequest = parse_json_body(&body)?;
    req.label = req.label.trim().to_owned();
    if req.label.is_empty() {
        return Err(ApiError::invalid_input("account label cannot be empty"));
    }
    req.email_hint = normalize_optional_string(req.email_hint);
    req.notes = normalize_optional_string(req.notes);
    req.tier = normalize_optional_string(req.tier);

    let flow = state.control_plane.start_login(req).await?;
    Ok(Json(sanitize_login_flow_with_url(flow)))
}

async fn get_login_flow(
    State(state): State<AppState>,
    Path(flow_id): Path<String>,
) -> Result<Json<LoginFlowState>, ApiError> {
    let flow_id = validate_path_token(&flow_id, "flow_id")?;
    let flow = state.control_plane.get_login_flow(flow_id).await?;
    Ok(Json(sanitize_login_flow_with_url(flow)))
}

async fn submit_login(
    State(state): State<AppState>,
    Path(flow_id): Path<String>,
    body: Bytes,
) -> Result<Json<LoginFlowState>, ApiError> {
    let flow_id = validate_path_token(&flow_id, "flow_id")?;
    let payload: SubmitLoginPayload = parse_json_body(&body)?;
    let validated = validate_oauth_submission_input(&payload.code_or_url)?;
    let flow = state
        .control_plane
        .submit_login(flow_id, &validated)
        .await?;
    Ok(Json(sanitize_login_flow_without_url(flow)))
}

async fn cancel_login(
    State(state): State<AppState>,
    Path(flow_id): Path<String>,
) -> Result<Json<LoginFlowState>, ApiError> {
    let flow_id = validate_path_token(&flow_id, "flow_id")?;
    let flow = state.control_plane.cancel_login(flow_id).await?;
    Ok(Json(sanitize_login_flow_without_url(flow)))
}

async fn refresh_auth(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<LoginFlowState>, ApiError> {
    let account_id = parse_account_id(&id)?;
    let flow = state.control_plane.refresh_auth(&account_id).await?;
    Ok(Json(sanitize_login_flow_with_url(flow)))
}

async fn refresh_quota(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<OkResponse>, ApiError> {
    let account_id = parse_account_id(&id)?;
    state.control_plane.refresh_quota(Some(&account_id)).await?;
    Ok(Json(OkResponse { ok: true }))
}

async fn refresh_models(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<OkResponse>, ApiError> {
    let account_id = parse_account_id(&id)?;
    state.control_plane.refresh_models(&account_id).await?;
    Ok(Json(OkResponse { ok: true }))
}

async fn test_account(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<AccountTestResult>, ApiError> {
    let account_id = parse_account_id(&id)?;
    let payload: TestAccountPayload = if body.is_empty() {
        TestAccountPayload {
            model_id: None,
            prompt: None,
        }
    } else {
        parse_json_body(&body)?
    };

    let model_id = normalize_optional_string(payload.model_id);
    let prompt = payload
        .prompt
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_ACCOUNT_TEST_PROMPT.to_owned());

    if prompt.len() > MAX_ACCOUNT_TEST_PROMPT_BYTES {
        return Err(ApiError::invalid_input(format!(
            "prompt exceeds maximum size of {MAX_ACCOUNT_TEST_PROMPT_BYTES} bytes"
        )));
    }

    let mut result = state
        .control_plane
        .test_account(&account_id, AccountTestRequest { model_id, prompt })
        .await?;
    sanitize_account_test_result(&mut result);
    Ok(Json(result))
}

async fn clear_cooldown(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<OkResponse>, ApiError> {
    let account_id = parse_account_id(&id)?;
    state.control_plane.clear_cooldown(&account_id).await?;
    Ok(Json(OkResponse { ok: true }))
}

async fn refresh_all_quota(State(state): State<AppState>) -> Result<Json<OkResponse>, ApiError> {
    state.control_plane.refresh_quota(None).await?;
    Ok(Json(OkResponse { ok: true }))
}

async fn reorder_accounts(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<OkResponse>, ApiError> {
    let payload: ReorderAccountsPayload = parse_json_body(&body)?;
    let mut seen = HashSet::with_capacity(payload.ordered_ids.len());
    for id in &payload.ordered_ids {
        if id.as_str().trim().is_empty() {
            return Err(ApiError::invalid_input(
                "ordered_ids cannot contain empty account IDs",
            ));
        }
        if !seen.insert(id.clone()) {
            return Err(ApiError::invalid_input(format!(
                "duplicate account ID '{}' in ordered_ids",
                id
            )));
        }
    }
    state
        .control_plane
        .reorder_accounts(&payload.ordered_ids)
        .await?;
    Ok(Json(OkResponse { ok: true }))
}

async fn update_account(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<OkResponse>, ApiError> {
    let account_id = parse_account_id(&id)?;
    let patch_val: Value = parse_json_body(&body)?;
    let patch = parse_account_patch(patch_val)?;
    state
        .control_plane
        .update_account(&account_id, patch)
        .await?;
    Ok(Json(OkResponse { ok: true }))
}

async fn delete_account(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Result<Json<OkResponse>, ApiError> {
    let account_id = parse_account_id(&id)?;
    let query_force = match query.get("force_drain") {
        Some(raw) => Some(parse_bool_query(raw, "force_drain")?),
        None => None,
    };
    let body_force = if body.is_empty() {
        None
    } else {
        let parsed: DeleteAccountPayload = parse_json_body(&body)?;
        parsed.force_drain
    };
    let force_drain = body_force.or(query_force).unwrap_or(false);
    state
        .control_plane
        .delete_account(&account_id, force_drain)
        .await?;
    Ok(Json(OkResponse { ok: true }))
}

async fn list_model_group_overrides(
    State(state): State<AppState>,
) -> Result<Json<Vec<ModelGroupOverride>>, ApiError> {
    let overrides = state.control_plane.list_model_group_overrides().await?;
    Ok(Json(overrides))
}

async fn set_model_group_overrides(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<Vec<ModelGroupOverride>>, ApiError> {
    let payload: OverridesPayload = parse_json_body(&body)?;
    let inputs = match payload {
        OverridesPayload::Wrapped { overrides } => overrides,
        OverridesPayload::Direct(overrides) => overrides,
    };

    let now = Utc::now();
    let mut seen_patterns = HashSet::with_capacity(inputs.len());
    let mut normalized = Vec::with_capacity(inputs.len());
    for item in inputs {
        let model_pattern = item.model_pattern.trim().to_owned();
        let group_name = item.group_name.trim().to_owned();
        if model_pattern.is_empty() || group_name.is_empty() {
            return Err(ApiError::invalid_input(
                "model_pattern and group_name cannot be empty",
            ));
        }
        if !seen_patterns.insert(model_pattern.clone()) {
            return Err(ApiError::invalid_input(format!(
                "duplicate model_pattern '{}'",
                model_pattern
            )));
        }
        normalized.push(ModelGroupOverride {
            model_pattern,
            group_name,
            updated_at: item.updated_at.unwrap_or(now),
        });
    }

    state
        .control_plane
        .set_model_group_overrides(normalized)
        .await?;
    let current = state.control_plane.list_model_group_overrides().await?;
    Ok(Json(current))
}

async fn get_settings(State(state): State<AppState>) -> Result<Json<DaemonSettings>, ApiError> {
    let settings = state.control_plane.get_settings().await?;
    Ok(Json(settings))
}

async fn update_settings(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<DaemonSettings>, ApiError> {
    let raw: Value = parse_json_body(&body)?;
    let patch = parse_settings_patch(raw)?;
    let updated = state.control_plane.update_settings(patch).await?;
    Ok(Json(updated))
}

async fn list_sessions(
    State(state): State<AppState>,
) -> Result<Json<Vec<ActiveSessionSummary>>, ApiError> {
    let sessions = state.control_plane.list_sessions().await?;
    Ok(Json(sessions))
}

async fn list_failover_events(
    State(state): State<AppState>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Vec<FailoverEventRecord>>, ApiError> {
    let limit = match query.get("limit") {
        Some(raw) => {
            let parsed: usize = raw
                .trim()
                .parse()
                .map_err(|_| ApiError::invalid_input("invalid 'limit' query parameter"))?;
            parsed.clamp(1, 500)
        }
        None => 50,
    };
    let events = state.control_plane.list_failover_events(limit).await?;
    Ok(Json(events))
}

async fn stream_events(
    State(state): State<AppState>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    let rx = state.control_plane.subscribe_events();
    let event_stream = stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(event) => {
                    let event_name = ui_event_name(&event);
                    match serde_json::to_string(&event) {
                        Ok(data) => {
                            let sse_event = Event::default().event(event_name).data(data);
                            return Some((Ok::<Event, Infallible>(sse_event), rx));
                        }
                        Err(err) => {
                            tracing::error!(error = %err, "failed to serialize UiEvent for SSE");
                            continue;
                        }
                    }
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::warn!(skipped, "web-ui SSE client lagged; emitting resync event");
                    let resync_json = serde_json::json!({
                        "event": "resync",
                        "data": { "skipped": skipped }
                    });
                    let sse_event = Event::default()
                        .event("resync")
                        .data(resync_json.to_string());
                    return Some((Ok::<Event, Infallible>(sse_event), rx));
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });

    Sse::new(event_stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    )
}

async fn get_doctor(State(state): State<AppState>) -> Result<Json<DoctorReport>, ApiError> {
    let report = state.control_plane.doctor(false).await?;
    Ok(Json(report))
}

async fn repair_doctor_links(
    State(state): State<AppState>,
) -> Result<Json<DoctorReport>, ApiError> {
    let report = state.control_plane.doctor(true).await?;
    Ok(Json(report))
}

fn parse_json_body<T: DeserializeOwned>(bytes: &Bytes) -> Result<T, ApiError> {
    if bytes.is_empty() {
        return Err(ApiError::invalid_input("request body is required"));
    }
    serde_json::from_slice::<T>(bytes)
        .map_err(|_| ApiError::invalid_input("malformed JSON request payload"))
}

fn parse_account_id(raw: &str) -> Result<AccountId, ApiError> {
    let valid = validate_path_token(raw, "account_id")?;
    Ok(AccountId::from(valid))
}

fn validate_path_token<'a>(raw: &'a str, label: &str) -> Result<&'a str, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return Err(ApiError::invalid_input(format!("invalid {label}")));
    }
    Ok(trimmed)
}

fn parse_bool_query(raw: &str, name: &str) -> Result<bool, ApiError> {
    match raw.trim() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(ApiError::invalid_input(format!(
            "invalid boolean query parameter '{name}'"
        ))),
    }
}

fn normalize_optional_string(value: Option<String>) -> Option<String> {
    value.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

fn parse_double_option_string(
    map: &Map<String, Value>,
    field: &str,
) -> Result<Option<Option<String>>, ApiError> {
    let Some(val) = map.get(field) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(Some(None));
    }
    let s = val.as_str().ok_or_else(|| {
        ApiError::invalid_input(format!("field '{field}' must be string or null"))
    })?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        Ok(Some(None))
    } else {
        Ok(Some(Some(trimmed.to_owned())))
    }
}

fn parse_double_option_path(
    map: &Map<String, Value>,
    field: &str,
) -> Result<Option<Option<PathBuf>>, ApiError> {
    match parse_double_option_string(map, field)? {
        None => Ok(None),
        Some(None) => Ok(Some(None)),
        Some(Some(s)) => Ok(Some(Some(PathBuf::from(s)))),
    }
}

fn parse_optional_field<T: DeserializeOwned>(
    map: &Map<String, Value>,
    field: &str,
) -> Result<Option<T>, ApiError> {
    let Some(val) = map.get(field) else {
        return Ok(None);
    };
    if val.is_null() {
        return Err(ApiError::invalid_input(format!(
            "field '{field}' cannot be null"
        )));
    }
    serde_json::from_value::<T>(val.clone())
        .map(Some)
        .map_err(|_| ApiError::invalid_input(format!("invalid value for field '{field}'")))
}

fn parse_account_patch(value: Value) -> Result<AccountPatch, ApiError> {
    let map = value
        .as_object()
        .ok_or_else(|| ApiError::invalid_input("account patch payload must be a JSON object"))?;

    let label = match parse_optional_field::<String>(map, "label")? {
        Some(raw) => {
            let trimmed = raw.trim().to_owned();
            if trimmed.is_empty() {
                return Err(ApiError::invalid_input("account label cannot be empty"));
            }
            Some(trimmed)
        }
        None => None,
    };

    Ok(AccountPatch {
        label,
        email_hint: parse_double_option_string(map, "email_hint")?,
        notes: parse_double_option_string(map, "notes")?,
        tier: parse_double_option_string(map, "tier")?,
        enabled: parse_optional_field(map, "enabled")?,
        priority_rank: parse_optional_field(map, "priority_rank")?,
    })
}

fn parse_settings_patch(value: Value) -> Result<DaemonSettingsPatch, ApiError> {
    let map = value
        .as_object()
        .ok_or_else(|| ApiError::invalid_input("settings patch payload must be a JSON object"))?;

    let canonical_shared_root = match parse_optional_field::<String>(map, "canonical_shared_root")?
    {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ApiError::invalid_input(
                    "canonical_shared_root cannot be empty",
                ));
            }
            Some(PathBuf::from(trimmed))
        }
        None => None,
    };

    let max_concurrent_probes = parse_optional_field::<usize>(map, "max_concurrent_probes")?;
    if max_concurrent_probes == Some(0) {
        return Err(ApiError::invalid_input(
            "max_concurrent_probes must be at least 1",
        ));
    }

    let max_failovers_per_turn = parse_optional_field::<usize>(map, "max_failovers_per_turn")?;
    if max_failovers_per_turn == Some(0) {
        return Err(ApiError::invalid_input(
            "max_failovers_per_turn must be at least 1",
        ));
    }

    let hot_tier_size = parse_optional_field::<usize>(map, "hot_tier_size")?;
    if hot_tier_size == Some(0) {
        return Err(ApiError::invalid_input("hot_tier_size must be at least 1"));
    }

    let proactive_switch_threshold =
        parse_optional_field::<f64>(map, "proactive_switch_threshold")?;
    if let Some(threshold) = proactive_switch_threshold
        && (!threshold.is_finite() || !(0.0..=1.0).contains(&threshold))
    {
        return Err(ApiError::invalid_input(
            "proactive_switch_threshold must be between 0.0 and 1.0",
        ));
    }

    let custom_models = match parse_optional_field::<Vec<String>>(map, "custom_models")? {
        Some(items) => {
            let mut seen = HashSet::new();
            let mut cleaned = Vec::with_capacity(items.len());
            for item in items {
                let trimmed = item.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if seen.insert(trimmed.to_owned()) {
                    cleaned.push(trimmed.to_owned());
                }
            }
            Some(cleaned)
        }
        None => None,
    };

    let web_ui_host = match parse_optional_field::<String>(map, "web_ui_host")? {
        Some(raw) => {
            let parsed =
                agy_proxy_core::WebUiBindMode::parse(&raw).map_err(ApiError::invalid_input)?;
            Some(parsed.as_canonical_str())
        }
        None => None,
    };

    Ok(DaemonSettingsPatch {
        agy_binary_path: parse_double_option_path(map, "agy_binary_path")?,
        canonical_shared_root,
        t3_profile_dir: parse_double_option_path(map, "t3_profile_dir")?,
        web_ui_host,
        web_ui_port: parse_optional_field(map, "web_ui_port")?,
        max_concurrent_probes,
        max_concurrent_sessions_per_account: parse_optional_field(
            map,
            "max_concurrent_sessions_per_account",
        )?,
        proactive_switch_threshold,
        idle_evict_secs: parse_optional_field(map, "idle_evict_secs")?,
        max_failovers_per_turn,
        hot_tier_size,
        custom_models,
    })
}

fn is_valid_authorization_url(url: &str) -> bool {
    parse_google_oauth_authorization_url(url, AuthorizationUrlKind::Code).is_ok()
        || parse_google_oauth_authorization_url(url, AuthorizationUrlKind::Loopback).is_ok()
}

fn sanitize_login_flow_with_url(mut flow: LoginFlowState) -> LoginFlowState {
    if let Some(ref url) = flow.authorization_url
        && !is_valid_authorization_url(url)
    {
        tracing::warn!(
            flow_id = %flow.flow_id,
            "redacting invalid OAuth authorization URL returned by control plane"
        );
        flow.authorization_url = None;
    }
    flow
}

fn sanitize_login_flow_without_url(mut flow: LoginFlowState) -> LoginFlowState {
    flow.authorization_url = None;
    flow
}

fn sanitize_account_summary(summary: &mut AccountSummary) {
    if let AuthStatus::ValidationRequired(ref mut url) = summary.record.auth_status
        && !url.is_empty()
        && validate_google_https_url(url).is_none()
    {
        tracing::warn!(
            account_id = %summary.record.id,
            "redacting invalid Google validation URL in account summary"
        );
        *url = String::new();
    }
}

fn sanitize_account_test_result(result: &mut AccountTestResult) {
    if let Some(ref url) = result.validation_url
        && validate_google_https_url(url).is_none()
    {
        tracing::warn!(
            account_id = %result.account_id,
            "redacting invalid Google validation URL in account test result"
        );
        result.validation_url = None;
    }
    if let Some(TurnOutcomeClassification::ValidationRequired {
        validation_url: Some(ref url),
    }) = result.classification
        && validate_google_https_url(url).is_none()
    {
        tracing::warn!(
            account_id = %result.account_id,
            "redacting invalid Google validation URL in account test classification"
        );
        if let Some(TurnOutcomeClassification::ValidationRequired { validation_url }) =
            result.classification.as_mut()
        {
            *validation_url = None;
        }
    }
}

fn sanitize_overview(overview: &mut PoolOverview) {
    if let Some(ref mut url) = overview.web_ui_url
        && let Some((base, _)) = url.split_once('#')
    {
        *url = base.to_owned();
    }
}

fn ui_event_name(event: &UiEvent) -> &'static str {
    match event {
        UiEvent::OverviewUpdated(_) => "overview_updated",
        UiEvent::AccountUpdated { .. } => "account_updated",
        UiEvent::AccountDeleted { .. } => "account_deleted",
        UiEvent::QuotaRefreshed { .. } => "quota_refreshed",
        UiEvent::LoginFlowUpdated { .. } => "login_flow_updated",
        UiEvent::SessionUpdated { .. } => "session_updated",
        UiEvent::FailoverRecorded(_) => "failover_recorded",
        UiEvent::SettingsUpdated => "settings_updated",
        UiEvent::DoctorCompleted => "doctor_completed",
    }
}
