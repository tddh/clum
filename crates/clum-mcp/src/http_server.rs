use std::sync::Arc;

use axum::{
    extract::State,
    http::{HeaderMap, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    Router,
};
use rmcp::{
    model::*,
    service::RequestContext,
    transport::streamable_http_server::{
        session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
    },
    RoleServer, ServerHandler,
};

use crate::api_keys::ApiKeyStore;
use crate::tools::{self, ToolContext};

pub type DownloadTokenMap =
    Arc<tokio::sync::RwLock<std::collections::HashMap<String, std::time::Instant>>>;

#[derive(Clone)]
struct AuthState {
    store: Arc<ApiKeyStore>,
    download_tokens: DownloadTokenMap,
    bridge_store: Arc<crate::bridge_store::BridgeStore>,
    policy: Arc<crate::policy::PolicyStore>,
    router: Arc<crate::router::HostRouter>,
    /// `Some` when OAuth is enabled. API keys are tried first (a local DB
    /// lookup, no network); an OAuth token is validated in-process against the
    /// cached JWKS.
    oauth: Option<Arc<oauth_resource_server::OAuthValidator>>,
    /// Whether API keys are accepted. Only meaningful when OAuth is enabled:
    /// with OAuth off this is always true, so `accept_static_bearer: false` in a
    /// disabled `oauth:` block cannot lock out every key.
    accept_api_keys: bool,
    /// For recording an IdP-side rename. The WHO column resolves labels at read
    /// time, so without a chain entry the old attribution of historical events
    /// would be unrecoverable.
    audit_db: Arc<crate::audit::AuditDb>,
}

impl AuthState {
    /// True when this server requires a credential. OAuth being enabled counts
    /// even with an empty `api_keys` table — otherwise an OAuth-only deployment
    /// would treat a missing identity as bootstrap superadmin.
    async fn auth_enabled(&self) -> bool {
        self.oauth.is_some() || !self.store.is_empty().await
    }
}

/// Build the selector input for a `/recordings/<host>/...` request.
async fn recording_host_resource(auth: &AuthState, host: &str) -> crate::policy::HostResource {
    let mut resource = crate::policy::HostResource {
        name: host.to_string(),
        ..crate::policy::HostResource::default()
    };
    if let Some(meta) = auth
        .bridge_store
        .get_all_host_meta()
        .await
        .into_iter()
        .find(|meta| meta.hostname == host)
    {
        resource.group = Some(meta.group).filter(|group| !group.is_empty());
        resource.labels = meta.labels;
        return resource;
    }
    if let Some(host) = auth.router.get(host) {
        resource.group = Some(host.group.clone()).filter(|group| !group.is_empty());
        resource.labels = host.labels.clone();
    }
    resource
}

/// Caller identity derived from the request's own credential. Inserted into
/// request extensions by the auth middleware and read per-request in
/// call_tool — never shared between concurrent requests.
#[derive(Clone)]
struct AuthIdentity {
    name: String,
    group: Option<String>,
    /// How this request authenticated. Carried through to the policy layer so
    /// an OAuth subject can never inherit the API-key legacy superadmin
    /// fallback.
    kind: crate::policy::PrincipalKind,
}

/// Deploy artifacts downloadable with a bridge token / download token.
/// Everything bootstrap-related lives under `/releases/` (install.sh, ca.crt,
/// bridge binaries — see deploy/install.sh). All other paths (e.g.
/// `/recordings`, `/admin/*`) require an API key.
fn is_download_path(path: &str) -> bool {
    path.starts_with("/releases/")
}

/// True when `addr` is a loopback peer: any 127.0.0.0/8 address, IPv6 `::1`,
/// or an IPv4-mapped IPv6 loopback (`::ffff:127.0.0.1` — how a loopback IPv4
/// peer is often reported on a dual-stack listener).
pub(crate) fn is_loopback_socket(addr: &std::net::SocketAddr) -> bool {
    match addr.ip() {
        std::net::IpAddr::V4(ip) => ip.is_loopback(),
        std::net::IpAddr::V6(ip) => {
            ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Emitted at most once per process for each bootstrap-mode decision, so an
/// unauthenticated remote cannot spam the logs by probing a fresh server.
static BOOTSTRAP_LOOPBACK_WARNED: std::sync::Once = std::sync::Once::new();
static BOOTSTRAP_NON_LOOPBACK_WARNED: std::sync::Once = std::sync::Once::new();

/// Gate for bridge tokens and download tokens: only `/releases/*` is in
/// scope. Denials are logged so probing attempts show up in server logs.
async fn authorize_download_path(
    path: &str,
    token_kind: &str,
    next: Next,
    request: Request<axum::body::Body>,
) -> Result<Response, StatusCode> {
    if is_download_path(path) {
        return Ok(next.run(request).await);
    }
    tracing::warn!(
        token = token_kind,
        path = %path,
        "non-API-key token attempted access outside /releases/ — denied"
    );
    Err(StatusCode::FORBIDDEN)
}

#[derive(Clone)]
pub struct ClumServer {
    ctx: Arc<ToolContext>,
    key_store: Arc<ApiKeyStore>,
    /// `Some` when OAuth is enabled: a tool call without an identity must be
    /// refused even if no API key exists yet (OAuth-only deployment).
    oauth_enabled: bool,
}

impl ServerHandler for ClumServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions(crate::schema::instructions())
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ListToolsResult, rmcp::ErrorData>> + Send + '_
    {
        let tools = crate::schema::tools_as_rmcp();
        std::future::ready(Ok(ListToolsResult {
            tools,
            ..Default::default()
        }))
    }

    fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<CallToolResponse, rmcp::ErrorData>> + Send + '_
    {
        // Per-request context clone: identity fields are isolated from other
        // concurrent requests; shared resources (Arc) clone cheaply.
        let ctx = self.ctx.as_ref().clone();
        let identity = context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<AuthIdentity>().cloned());
        let tool_name = request.name.to_string();
        let args = request
            .arguments
            .map(serde_json::Value::Object)
            .unwrap_or(serde_json::Value::Object(Default::default()));
        let peer = context.peer.clone();
        let progress_token = context.meta.get_progress_token();
        let key_store = Arc::clone(&self.key_store);
        let oauth_enabled = self.oauth_enabled;
        // Approval inputs, read before `context` is moved into the async block.
        // Capabilities come from this request's _meta (2026-07-28) with a
        // legacy-handshake fallback; a client that declared nothing gets the
        // fail-closed path, never a popup into the void.
        let approval_request = crate::approval::ApprovalRequest {
            client_supports_form: context
                .client_capabilities()
                .and_then(|c| c.elicitation)
                .and_then(|e| e.form)
                .is_some(),
            input: match (&request.request_state, &request.input_responses) {
                (Some(state), Some(responses)) => Some((
                    state.clone(),
                    serde_json::to_value(responses).unwrap_or(serde_json::Value::Null),
                )),
                _ => None,
            },
        };

        async move {
            match identity {
                Some(id) => {
                    *ctx.agent_name.lock().unwrap_or_else(|e| e.into_inner()) = id.name.clone();
                    *ctx.caller_group.lock().unwrap_or_else(|e| e.into_inner()) = id.group.clone();
                    *ctx.principal_kind.lock().unwrap_or_else(|e| e.into_inner()) = id.kind;
                    *ctx.principal_name.lock().unwrap_or_else(|e| e.into_inner()) = Some(id.name);
                }
                None => {
                    // Fail closed: with auth enabled, every tool call must
                    // carry an identity derived from its own credential. A
                    // missing identity would otherwise run as superadmin.
                    // OAuth counts as "auth enabled" even with zero API keys.
                    if oauth_enabled || !key_store.is_empty().await {
                        tracing::error!(
                            "call_tool without caller identity while auth is enabled — rejecting"
                        );
                        return Err(rmcp::ErrorData::internal_error(
                            "missing caller identity",
                            None,
                        ));
                    }
                }
            }
            *ctx.approval_request
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = approval_request;
            let mut reporter = crate::progress::ProgressReporter::new_peer(progress_token, peer);
            match tools::execute_tool(&ctx, &tool_name, args, &mut reporter).await {
                Ok(mut result) => {
                    // Approval popup request → MRTR InputRequiredResult. The
                    // marker is internal; it must never leak as plain JSON.
                    if let Some(marker) = result.get(crate::approval::APPROVAL_MARKER).cloned() {
                        let message = marker["message"].as_str().unwrap_or("").to_string();
                        let state = marker["request_state"].as_str().unwrap_or("").to_string();
                        let elicit = rmcp::model::ElicitRequest::new(
                            rmcp::model::ElicitRequestParams::FormElicitationParams {
                                meta: None,
                                message,
                                requested_schema: rmcp::model::ElicitationSchema::new(
                                    Default::default(),
                                ),
                            },
                        );
                        let mut input_requests = rmcp::model::InputRequests::new();
                        input_requests.insert(
                            crate::approval::APPROVAL_KEY.to_string(),
                            rmcp::model::InputRequest::Elicitation(elicit),
                        );
                        return Ok(CallToolResponse::InputRequired(
                            rmcp::model::InputRequiredResult::new(
                                Some(input_requests),
                                Some(state),
                            ),
                        ));
                    }
                    crate::error::enrich_error(&mut result);
                    let is_error = result.get("ok").and_then(|v| v.as_bool()) == Some(false);
                    let text = result.to_string();
                    let mut call_result = CallToolResult::success(vec![ContentBlock::text(text)]);
                    if is_error {
                        call_result.is_error = Some(true);
                    }
                    Ok(CallToolResponse::Complete(call_result))
                }
                Err(e) => {
                    if e.to_string().starts_with("unknown tool") {
                        Err(rmcp::ErrorData::invalid_params(format!("{e:#}"), None))
                    } else {
                        let result = crate::error::error_result(&e);
                        let call_result =
                            CallToolResult::error(vec![ContentBlock::text(result.to_string())]);
                        Ok(CallToolResponse::Complete(call_result))
                    }
                }
            }
        }
    }
}

/// Refusal carrying the RFC 6750 challenge. With OAuth enabled the challenge
/// names the metadata document, which is how an MCP client discovers where to
/// authenticate; a bare `StatusCode` would drop it and break that discovery.
fn oauth_refusal(
    oauth: Option<&Arc<oauth_resource_server::OAuthValidator>>,
    rejection: &oauth_resource_server::TokenRejection,
) -> Response {
    let refusal = oauth_resource_server::refusal(rejection, oauth.map(Arc::as_ref));
    let status = StatusCode::from_u16(refusal.status).unwrap_or(StatusCode::UNAUTHORIZED);
    let mut response = Response::new(axum::body::Body::empty());
    *response.status_mut() = status;
    if let Some(challenge) = refusal.www_authenticate {
        if let Ok(value) = axum::http::HeaderValue::from_str(&challenge) {
            response
                .headers_mut()
                .insert(axum::http::header::WWW_AUTHENTICATE, value);
        }
    }
    response
}

async fn auth_middleware(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    // Bootstrap only when NO credential mechanism is configured. With OAuth on,
    // an empty key table is a normal OAuth-only deployment, not a bootstrap.
    if !auth.auth_enabled().await {
        // Bootstrap mode: no API keys configured yet (fresh deployment,
        // `agent add` never run). Loopback callers keep the historic free
        // superadmin pass; every other peer must present a real credential
        // and falls through to the token checks below.
        let remote = request
            .extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|ci| ci.0);
        if let Some(addr) = remote.filter(is_loopback_socket) {
            BOOTSTRAP_LOOPBACK_WARNED.call_once(|| {
                tracing::warn!(
                    %addr,
                    "[BOOTSTRAP] no API keys configured — loopback connections act as superadmin; non-loopback requests are rejected until 'clum-mcp agent add <name> --admin' is run"
                );
            });
            return next.run(request).await;
        }
        BOOTSTRAP_NON_LOOPBACK_WARNED.call_once(|| {
            tracing::warn!(
                remote = ?remote,
                path = %request.uri().path(),
                "[BOOTSTRAP] no API keys configured — non-loopback request must present a credential; falling through to token validation"
            );
        });
        // No free pass: bridge/download tokens still authorize /releases/*
        // so a first-time deployment can bootstrap.
    }

    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));

    let is_mcp = request.uri().path().starts_with("/mcp");

    match token {
        Some(t) => {
            if auth.accept_api_keys {
                if let Some(identity) = auth.store.validate(t).await {
                    // Direct HTTP recording downloads now use the same
                    // `recording:read` capability + selector as MCP. The first
                    // path segment is the host whose selector must match.
                    if request.uri().path().starts_with("/recordings") {
                        let host = request
                            .uri()
                            .path()
                            .trim_start_matches("/recordings")
                            .trim_start_matches('/')
                            .split('/')
                            .next()
                            .unwrap_or("");
                        if host.is_empty() {
                            return StatusCode::FORBIDDEN.into_response();
                        }
                        let resource = recording_host_resource(&auth, host).await;
                        let decision = auth.policy.check(
                            &identity.name,
                            identity.group.as_deref(),
                            crate::capability::Capability::RecordingRead,
                            Some(&resource),
                        );
                        if !decision.allowed {
                            tracing::warn!(
                                agent = %identity.name,
                                group = %identity.group.as_deref().unwrap_or(""),
                                path = %request.uri().path(),
                                "recording download denied by capability"
                            );
                            return StatusCode::FORBIDDEN.into_response();
                        }
                    }
                    // Bind the identity to THIS request only — call_tool reads it
                    // back from the request extensions, so concurrent requests
                    // from different agents can never overwrite each other.
                    request.extensions_mut().insert(AuthIdentity {
                        name: identity.name,
                        group: identity.group,
                        kind: crate::policy::PrincipalKind::ApiKey,
                    });
                    return next.run(request).await;
                }
            }

            // OAuth: validated in-process against the cached JWKS. The subject
            // (`sub`) is the authorization key — signed and stable — while
            // `principal` is a display name chosen by config.
            // Kept so a non-MCP path can still answer with the real OAuth
            // refusal after the bridge/download token checks fail, instead of
            // flattening every failure into one 401.
            let mut oauth_rejection: Option<oauth_resource_server::TokenRejection> = None;
            if let Some(oauth) = &auth.oauth {
                match oauth.validate(t).await {
                    Ok(token) => {
                        let Some(subject) = token.subject.clone().filter(|s| !s.is_empty()) else {
                            tracing::warn!("OAuth token carries no usable 'sub' — rejecting");
                            return oauth_refusal(
                                Some(oauth),
                                &oauth_resource_server::TokenRejection::Invalid(
                                    oauth_resource_server::InvalidToken::new(
                                        oauth_resource_server::InvalidTokenKind::MissingClaim,
                                        "token has no sub",
                                    ),
                                ),
                            );
                        };
                        // Record the label BEFORE any authorization decision:
                        // an operator must be able to look up who a refused
                        // subject is, which is exactly when the label is needed.
                        // Best-effort — bookkeeping must not fail a valid token.
                        if let Some(label) = token.principal.as_deref() {
                            match auth.policy.note_display_name(
                                crate::policy::PrincipalKind::OAuth,
                                &subject,
                                label,
                            ) {
                                // Only on an actual change, so this does not log
                                // per request. Keeps historical WHO attribution
                                // recoverable after the IdP renames an account.
                                Ok(Some(previous)) => {
                                    auth.audit_db
                                        .log(clum_core::types::AuditEvent {
                                            event_id: uuid::Uuid::new_v4(),
                                            timestamp: chrono::Utc::now(),
                                            agent_name: subject.clone(),
                                            host_name: String::new(),
                                            session_name: String::new(),
                                            pane_id: None,
                                            operation_id: None,
                                            action: clum_core::types::AuditAction::ConfigReload,
                                            detail: format!(
                                                "auth=oauth display-name changed from={} to={label}",
                                                previous.as_deref().unwrap_or("(none)")
                                            ),
                                            redacted: false,
                                            output_summary: None,
                                            success: true,
                                            duration_ms: 0,
                                            error_message: None,
                                        })
                                        .await;
                                }
                                Ok(None) => {}
                                Err(e) => tracing::debug!(
                                    error = %e,
                                    "could not record OAuth display name"
                                ),
                            }
                        }
                        if request.uri().path().starts_with("/recordings") {
                            let host = request
                                .uri()
                                .path()
                                .trim_start_matches("/recordings")
                                .trim_start_matches('/')
                                .split('/')
                                .next()
                                .unwrap_or("");
                            if host.is_empty() {
                                return StatusCode::FORBIDDEN.into_response();
                            }
                            let resource = recording_host_resource(&auth, host).await;
                            let decision = auth.policy.check_as(
                                crate::policy::PrincipalKind::OAuth,
                                &subject,
                                None,
                                crate::capability::Capability::RecordingRead,
                                Some(&resource),
                            );
                            if !decision.allowed {
                                tracing::warn!(
                                    principal = %subject,
                                    path = %request.uri().path(),
                                    "recording download denied by capability (oauth)"
                                );
                                return StatusCode::FORBIDDEN.into_response();
                            }
                        }
                        request.extensions_mut().insert(AuthIdentity {
                            name: subject,
                            // An OAuth subject has no clum group; its powers come
                            // only from explicit role bindings.
                            group: None,
                            kind: crate::policy::PrincipalKind::OAuth,
                        });
                        return next.run(request).await;
                    }
                    Err(rejection) => {
                        // `Missing` is every client's first request; log it quietly.
                        match &rejection {
                            oauth_resource_server::TokenRejection::Missing => {}
                            other => tracing::warn!(
                                reason = %other,
                                path = %request.uri().path(),
                                "OAuth bearer auth rejected"
                            ),
                        }
                        if is_mcp {
                            return oauth_refusal(Some(oauth), &rejection);
                        }
                        oauth_rejection = Some(rejection);
                    }
                }
            }

            if !is_mcp {
                let path = request.uri().path().to_string();
                if t.starts_with("dl_") {
                    use sha2::{Digest, Sha256};
                    let hash = hex::encode(Sha256::digest(t.as_bytes()));
                    let valid = {
                        let tokens = auth.download_tokens.read().await;
                        tokens
                            .get(&hash)
                            .is_some_and(|expires| *expires > std::time::Instant::now())
                    };
                    if valid {
                        return match authorize_download_path(&path, "download token", next, request)
                            .await
                        {
                            Ok(response) => response,
                            Err(status) => status.into_response(),
                        };
                    }
                }
                if auth.bridge_store.validate_token(t).await {
                    return match authorize_download_path(&path, "bridge token", next, request).await
                    {
                        Ok(response) => response,
                        Err(status) => status.into_response(),
                    };
                }
            }
            // A valid-but-underprivileged token must stay 403
            // `insufficient_scope` on every path: answering 401 would tell the
            // client to re-authenticate, which cannot fix a missing scope.
            if let Some(rejection) = oauth_rejection {
                return oauth_refusal(auth.oauth.as_ref(), &rejection);
            }
            oauth_refusal(
                auth.oauth.as_ref(),
                &oauth_resource_server::TokenRejection::Invalid(
                    oauth_resource_server::InvalidToken::new(
                        // `Other`, not `BadSignature`: nothing here verified a
                        // signature, and the kind is a metrics label.
                        oauth_resource_server::InvalidTokenKind::Other,
                        "credential matched no API key, bridge token or download token",
                    ),
                ),
            )
        }
        None => oauth_refusal(
            auth.oauth.as_ref(),
            &oauth_resource_server::TokenRejection::Missing,
        ),
    }
}

/// Non-MCP route surface: deployment artifacts under /releases/, recording
/// browsing, and download-token issuance. Extracted so tests exercise the
/// exact production routes. Auth is applied by the caller as a layer.
fn build_download_routes(
    mut app: Router,
    static_dir: Option<std::path::PathBuf>,
    download_tokens: DownloadTokenMap,
    token_ttl_hours: u64,
    keyring: Arc<crate::recording_keyring::RecordingKeyring>,
) -> Router {
    if let Some(dir) = static_dir {
        let dir = Arc::new(dir);
        // Scope each route to its own subdir: serve_static's canonicalize
        // containment check then blocks cross-subdir traversal
        // (e.g. /releases/../recordings/...).
        let releases_dir = Arc::new(dir.join("releases"));
        let recordings_dir = Arc::new(dir.join("recordings"));
        app = app
            .route(
                "/releases/{*path}",
                axum::routing::get(
                    move |axum::extract::Path(path): axum::extract::Path<String>| {
                        let dir = Arc::clone(&releases_dir);
                        async move { serve_static(dir, &path).await }
                    },
                ),
            )
            .route(
                "/recordings/{*path}",
                axum::routing::get(
                    move |axum::extract::Path(path): axum::extract::Path<String>| {
                        let dir = Arc::clone(&recordings_dir);
                        let kr = Arc::clone(&keyring);
                        async move { serve_recording(dir, kr, &path).await }
                    },
                ),
            );
    }

    let admin_tokens = Arc::clone(&download_tokens);
    app.route(
        "/admin/download-token",
        axum::routing::post(move || {
            let tokens = Arc::clone(&admin_tokens);
            async move {
                use sha2::{Digest, Sha256};
                let mut bytes = [0u8; 16];
                getrandom::getrandom(&mut bytes).map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("CSPRNG failed: {e}"),
                    )
                })?;
                let token = format!("dl_{}", hex::encode(bytes));
                let hash = hex::encode(Sha256::digest(token.as_bytes()));
                let ttl_secs = token_ttl_hours * 3600;
                let expires = std::time::Instant::now() + std::time::Duration::from_secs(ttl_secs);
                tokens.write().await.insert(hash, expires);
                Ok::<_, (StatusCode, String)>(axum::Json(
                    serde_json::json!({"token": token, "expires_in_secs": ttl_secs}),
                ))
            }
        }),
    )
}

#[allow(clippy::too_many_arguments)]
pub async fn run_http_server(
    ctx: Arc<ToolContext>,
    listen_addr: &str,
    key_store: Arc<ApiKeyStore>,
    bridge_store: Arc<crate::bridge_store::BridgeStore>,
    static_dir: Option<std::path::PathBuf>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    token_ttl_hours: u64,
    oauth_settings: &crate::oauth::OAuthSettings,
) -> anyhow::Result<()> {
    let config = StreamableHttpServerConfig::default()
        .with_json_response(true)
        .disable_allowed_hosts();

    // Build the validator before anything is served: an invalid OAuth config
    // must fail startup, never degrade to a quietly key-only endpoint.
    let oauth = oauth_settings.build()?;
    let oauth_enabled = oauth.is_some();
    if let Some(validator) = &oauth {
        // Library task: loads keys now, re-reads hourly, refetches unknown kids.
        validator.spawn_background_refresh();
        // Operator-configurable extra cadence for noticing withdrawn keys.
        crate::oauth::spawn_refresh_loop(Arc::clone(validator), oauth_settings.refresh_interval());
    }

    let key_store_for_auth = Arc::clone(&key_store);
    if !oauth_enabled && key_store_for_auth.is_empty().await {
        tracing::warn!(
            "[BOOTSTRAP] no API keys configured — loopback connections act as superadmin; non-loopback requests are rejected until 'clum-mcp agent add <name> --admin' is run"
        );
    }
    let keyring_for_routes = Arc::clone(&ctx.recording_keyring);

    // rmcp closes a session after `keep_alive` of inactivity, and its 300s default
    // means idle MCP clients are shed — and reconnect — every 5 minutes. The 15s
    // SSE keep-alive ping lives in a separate layer and does not reset this timer,
    // so raise the idle TTL to 1 hour.
    let mut session_manager = LocalSessionManager::default();
    session_manager.session_config.keep_alive = Some(std::time::Duration::from_secs(3600));

    let audit_for_auth = Arc::clone(&ctx.audit_db);
    let policy_for_auth = Arc::clone(&ctx.policy);
    let router_for_auth = Arc::clone(&ctx.router);
    let service = StreamableHttpService::new(
        move || {
            Ok(ClumServer {
                ctx: Arc::clone(&ctx),
                key_store: Arc::clone(&key_store),
                oauth_enabled,
            })
        },
        Arc::new(session_manager),
        config,
    );

    let download_tokens: DownloadTokenMap =
        Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));

    let app = Router::new().nest_service("/mcp", service);
    let app = build_download_routes(
        app,
        static_dir,
        Arc::clone(&download_tokens),
        token_ttl_hours,
        keyring_for_routes,
    );

    let auth_state = AuthState {
        store: key_store_for_auth,
        download_tokens,
        bridge_store,
        policy: policy_for_auth,
        router: router_for_auth,
        oauth: oauth.clone(),
        // `accept_static_bearer` is an OAuth-migration switch: with OAuth off it
        // must not apply, or a disabled block would silently reject every key
        // while `auth_enabled()` still reports "no auth" and lets loopback
        // through as bootstrap superadmin.
        accept_api_keys: !oauth_enabled || oauth_settings.accept_static_bearer,
        audit_db: audit_for_auth,
    };
    let app = app.layer(middleware::from_fn_with_state(auth_state, auth_middleware));
    // RFC 9728 protected-resource metadata MUST be reachable without a
    // credential: it is how a client discovers where to authenticate. Merged
    // after the auth layer so the layer does not cover it. Skipped when OAuth is
    // off — `metadata_router(None)` only registers 404 catch-alls, which would
    // change the fallback status of unrelated paths.
    let app = if oauth_enabled {
        app.merge(oauth_resource_server::axum::metadata_router(oauth))
    } else {
        app
    };

    let Some(cert) = tls_cert else {
        anyhow::bail!(
            "HTTP server requires TLS: set --server-cert/--server-key (or server_cert/server_key in config) — refusing to serve plaintext HTTP"
        );
    };
    let Some(key) = tls_key else {
        anyhow::bail!(
            "HTTP server requires TLS: set --server-cert/--server-key (or server_cert/server_key in config) — refusing to serve plaintext HTTP"
        );
    };

    let rustls_config = axum_server::tls_rustls::RustlsConfig::from_pem_file(
        std::path::PathBuf::from(&cert),
        std::path::PathBuf::from(&key),
    )
    .await?;
    let addr: std::net::SocketAddr = listen_addr.parse()?;
    tracing::info!("clum-mcp HTTPS server listening on {listen_addr}");
    axum_server::bind_rustls(addr, rustls_config)
        .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .await?;
    Ok(())
}

async fn serve_recording(
    dir: Arc<std::path::PathBuf>,
    keyring: Arc<crate::recording_keyring::RecordingKeyring>,
    path: &str,
) -> Result<axum::response::Response, StatusCode> {
    if path.split('/').any(|c| c == "..") {
        return Err(StatusCode::FORBIDDEN);
    }
    let requested = dir.join(path);
    let canonical_dir = dir.canonicalize().map_err(|_| StatusCode::NOT_FOUND)?;
    let canonical_path = match requested.canonicalize() {
        Ok(p) if p.starts_with(&canonical_dir) => p,
        _ => return Err(StatusCode::NOT_FOUND),
    };
    let raw = tokio::fs::read(&canonical_path)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let plain = keyring.decrypt_or_passthrough(&raw).map_err(|e| {
        tracing::warn!(path = %canonical_path.display(), "recording decrypt failed: {e}");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(axum::response::Response::builder()
        .header("content-type", "application/octet-stream")
        .body(axum::body::Body::from(plain))
        .unwrap())
}

async fn serve_static(
    dir: Arc<std::path::PathBuf>,
    path: &str,
) -> Result<axum::response::Response, StatusCode> {
    // Defense in depth: reject any ".." path component outright. The
    // per-subdir canonicalize containment check below is the primary guard.
    if path.split('/').any(|c| c == "..") {
        return Err(StatusCode::FORBIDDEN);
    }
    let requested = dir.join(path);
    let canonical_dir = dir
        .canonicalize()
        // Base dir not provisioned (e.g. no releases/ yet) — nothing to serve.
        .map_err(|_| StatusCode::NOT_FOUND)?;
    match requested.canonicalize() {
        Ok(canonical_path) if canonical_path.starts_with(&canonical_dir) => {
            match tokio::fs::read(&canonical_path).await {
                Ok(data) => {
                    let content_type = if path.ends_with(".sh") {
                        "text/x-shellscript"
                    } else if path.ends_with(".crt") || path.ends_with(".pem") {
                        "application/x-pem-file"
                    } else {
                        "application/octet-stream"
                    };
                    Ok(axum::response::Response::builder()
                        .header("content-type", content_type)
                        .body(axum::body::Body::from(data))
                        .unwrap())
                }
                Err(_) => Err(StatusCode::NOT_FOUND),
            }
        }
        _ => {
            // canonicalize failed — either the file doesn't exist or it's
            // a path traversal attempt. Check the parent directory to
            // distinguish: if parent is inside the static dir, return 404
            // (missing file); otherwise 403 (forbidden traversal).
            if let Some(parent) = requested.parent() {
                if let Ok(p) = parent.canonicalize() {
                    if p.starts_with(&canonical_dir) || p == canonical_dir {
                        return Err(StatusCode::NOT_FOUND);
                    }
                }
            }
            Err(StatusCode::FORBIDDEN)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use tower::ServiceExt;

    struct TestEnv {
        app: Router,
        api_key: String,
        grouped_api_key: String,
        bridge_token: String,
        download_token: String,
        policy: Arc<crate::policy::PolicyStore>,
        audit_db: Arc<crate::audit::AuditDb>,
        _tmp: tempfile::TempDir,
    }

    async fn setup() -> TestEnv {
        setup_with_key(true).await
    }

    async fn setup_with_key(with_api_key: bool) -> TestEnv {
        setup_full(with_api_key, None, true).await
    }

    /// Build the production route surface with an optional OAuth validator.
    /// `accept_api_keys=false` models an OAuth-only deployment.
    async fn setup_full(
        with_api_key: bool,
        oauth: Option<Arc<oauth_resource_server::OAuthValidator>>,
        accept_api_keys: bool,
    ) -> TestEnv {
        let tmp = tempfile::tempdir().unwrap();

        let static_dir = tmp.path().join("static");
        std::fs::create_dir_all(static_dir.join("releases")).unwrap();
        std::fs::create_dir_all(static_dir.join("recordings")).unwrap();
        std::fs::write(
            static_dir.join("releases/rmux-bridge-linux-x86_64"),
            b"binary",
        )
        .unwrap();
        std::fs::write(static_dir.join("recordings/tf01.cast"), b"cast").unwrap();

        let key_store = ApiKeyStore::open(&tmp.path().join("keys.db")).unwrap();
        let api_key = if with_api_key {
            key_store.add("admin", None).await.unwrap()
        } else {
            String::new()
        };

        let bridge_store = Arc::new(
            crate::bridge_store::BridgeStore::open(&tmp.path().join("bridges.db")).unwrap(),
        );
        let grouped_api_key = if with_api_key {
            key_store.add("grouped", Some("dev")).await.unwrap()
        } else {
            String::new()
        };
        let bridge_token = crate::bridge_store::generate_bridge_token().unwrap();
        bridge_store
            .add("testhost", &bridge_token, &[], Some("dev"))
            .await
            .unwrap();

        let download_token = "dl_testtoken".to_string();
        let download_tokens: DownloadTokenMap =
            Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));
        {
            use sha2::{Digest, Sha256};
            let hash = hex::encode(Sha256::digest(download_token.as_bytes()));
            download_tokens.write().await.insert(
                hash,
                std::time::Instant::now() + std::time::Duration::from_secs(3600),
            );
        }

        let keyring = Arc::new(
            crate::recording_keyring::RecordingKeyring::load_or_create(
                &tmp.path().join("rec-keys"),
            )
            .unwrap(),
        );
        // Stand-in for the MCP endpoint: axum's fallback for an unregistered
        // path bypasses route layers, so the auth middleware needs a route here
        // to be exercised on `/mcp` at all.
        let app = build_download_routes(
            Router::new().route("/mcp", axum::routing::any(|| async { StatusCode::OK })),
            Some(static_dir),
            Arc::clone(&download_tokens),
            1,
            keyring,
        );
        let hosts_path = tmp.path().join("hosts.yaml");
        std::fs::write(&hosts_path, "hosts: []\n").unwrap();
        let router =
            Arc::new(crate::router::HostRouter::from_file(&hosts_path).expect("load empty hosts"));
        let policy = crate::policy::PolicyStore::open(&tmp.path().join("keys.db"))
            .expect("open policy store");
        let audit_db = Arc::new(crate::audit::AuditDb::open_in_memory().expect("audit db"));
        let auth_state = AuthState {
            store: key_store,
            download_tokens,
            bridge_store,
            policy: Arc::clone(&policy),
            router,
            oauth: oauth.clone(),
            accept_api_keys,
            audit_db: Arc::clone(&audit_db),
        };
        let app = app.layer(middleware::from_fn_with_state(auth_state, auth_middleware));
        // Metadata must be reachable without a credential, exactly as in prod.
        // Only merged when OAuth is on: `metadata_router(None)` registers 404
        // catch-alls that would change the fallback status of unrelated paths.
        let app = if oauth.is_some() {
            app.merge(oauth_resource_server::axum::metadata_router(oauth))
        } else {
            app
        };

        TestEnv {
            app,
            api_key,
            grouped_api_key,
            bridge_token,
            download_token,
            policy: Arc::clone(&policy),
            audit_db,
            _tmp: tmp,
        }
    }

    /// Full response, so a test can assert on the `WWW-Authenticate` challenge.
    async fn response_for(env: &TestEnv, method: &str, uri: &str, token: Option<&str>) -> Response {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(t) = token {
            builder = builder.header("authorization", format!("Bearer {t}"));
        }
        env.app
            .clone()
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn request(env: &TestEnv, method: &str, uri: &str, token: Option<&str>) -> StatusCode {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(t) = token {
            builder = builder.header("authorization", format!("Bearer {t}"));
        }
        let resp = env
            .app
            .clone()
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        resp.status()
    }

    async fn request_from(
        env: &TestEnv,
        method: &str,
        uri: &str,
        token: Option<&str>,
        remote: std::net::SocketAddr,
    ) -> StatusCode {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(t) = token {
            builder = builder.header("authorization", format!("Bearer {t}"));
        }
        let mut req = builder.body(Body::empty()).unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(remote));
        env.app.clone().oneshot(req).await.unwrap().status()
    }

    #[test]
    fn download_path_whitelist() {
        assert!(is_download_path("/releases/install.sh"));
        assert!(is_download_path("/releases/ca.crt"));
        assert!(is_download_path("/releases/rmux-bridge-linux-x86_64"));
        assert!(!is_download_path("/install.sh"));
        assert!(!is_download_path("/ca.crt"));
        assert!(!is_download_path("/recordings/tf01.cast"));
        assert!(!is_download_path("/admin/download-token"));
        assert!(!is_download_path("/mcp"));
        assert!(!is_download_path("/releases"));
        assert!(!is_download_path("/"));
    }

    #[tokio::test]
    async fn bridge_token_scoped_to_releases() {
        let env = setup().await;
        assert_eq!(
            request(
                &env,
                "GET",
                "/releases/rmux-bridge-linux-x86_64",
                Some(&env.bridge_token)
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            request(
                &env,
                "POST",
                "/admin/download-token",
                Some(&env.bridge_token)
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            request(
                &env,
                "GET",
                "/recordings/tf01.cast",
                Some(&env.bridge_token)
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            request(&env, "GET", "/install.sh", Some(&env.bridge_token)).await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn recording_download_uses_capability_and_selector() {
        let env = setup().await;

        // Same group (dev): the legacy-group role has recording:read.
        let allowed = request(
            &env,
            "GET",
            "/recordings/testhost/2026-01-01/x.cast",
            Some(&env.grouped_api_key),
        )
        .await;
        assert_ne!(
            allowed,
            StatusCode::FORBIDDEN,
            "same-group recording must pass the capability check"
        );

        // Unknown/other host: selector does not match.
        let denied = request(
            &env,
            "GET",
            "/recordings/otherhost/2026-01-01/x.cast",
            Some(&env.grouped_api_key),
        )
        .await;
        assert_eq!(denied, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn download_token_scoped_to_releases() {
        let env = setup().await;
        assert_eq!(
            request(
                &env,
                "GET",
                "/releases/rmux-bridge-linux-x86_64",
                Some(&env.download_token)
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            request(
                &env,
                "POST",
                "/admin/download-token",
                Some(&env.download_token)
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            request(
                &env,
                "GET",
                "/recordings/tf01.cast",
                Some(&env.download_token)
            )
            .await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn api_key_access_unaffected() {
        let env = setup().await;
        assert_eq!(
            request(&env, "POST", "/admin/download-token", Some(&env.api_key)).await,
            StatusCode::OK
        );
        assert_eq!(
            request(&env, "GET", "/recordings/tf01.cast", Some(&env.api_key)).await,
            StatusCode::OK
        );
        assert_eq!(
            request(
                &env,
                "GET",
                "/releases/rmux-bridge-linux-x86_64",
                Some(&env.api_key)
            )
            .await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn traversal_probe_releases_to_recordings() {
        let env = setup().await;
        let raw = request(
            &env,
            "GET",
            "/releases/../recordings/tf01.cast",
            Some(&env.bridge_token),
        )
        .await;
        let encoded = request(
            &env,
            "GET",
            "/releases/%2e%2e/recordings/tf01.cast",
            Some(&env.bridge_token),
        )
        .await;
        assert!(
            matches!(raw, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
            "raw .. traversal returned {raw}"
        );
        assert!(
            matches!(encoded, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
            "encoded .. traversal returned {encoded}"
        );
    }

    #[tokio::test]
    async fn missing_or_invalid_token_rejected() {
        let env = setup().await;
        assert_eq!(
            request(&env, "GET", "/releases/rmux-bridge-linux-x86_64", None).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request(
                &env,
                "GET",
                "/releases/rmux-bridge-linux-x86_64",
                Some("bogus")
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn loopback_detection() {
        let lo = |s: &str| -> std::net::SocketAddr { s.parse().unwrap() };
        assert!(is_loopback_socket(&lo("127.0.0.1:5555")));
        assert!(is_loopback_socket(&lo("127.255.1.9:1")));
        assert!(is_loopback_socket(&lo("[::1]:5555")));
        assert!(is_loopback_socket(&lo("[::ffff:127.0.0.1]:5555")));
        assert!(!is_loopback_socket(&lo("10.0.0.1:5555")));
        assert!(!is_loopback_socket(&lo("192.168.1.20:443")));
        assert!(!is_loopback_socket(&lo("8.8.8.8:53")));
        assert!(!is_loopback_socket(&lo("[::ffff:10.0.0.1]:5555")));
        assert!(!is_loopback_socket(&lo("[2001:db8::1]:443")));
    }

    #[tokio::test]
    async fn bootstrap_loopback_keeps_superadmin() {
        let env = setup_with_key(false).await;
        let lo: std::net::SocketAddr = "127.0.0.1:5555".parse().unwrap();
        assert_eq!(
            request_from(&env, "POST", "/admin/download-token", None, lo).await,
            StatusCode::OK
        );
        assert_eq!(
            request_from(&env, "GET", "/recordings/tf01.cast", None, lo).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn bootstrap_non_loopback_requires_credential() {
        let env = setup_with_key(false).await;
        let wan: std::net::SocketAddr = "10.0.0.1:5555".parse().unwrap();
        assert_eq!(
            request_from(&env, "GET", "/releases/rmux-bridge-linux-x86_64", None, wan).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request_from(&env, "POST", "/admin/download-token", None, wan).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request_from(&env, "GET", "/recordings/tf01.cast", None, wan).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn bootstrap_non_loopback_bridge_token_still_downloads() {
        let env = setup_with_key(false).await;
        let wan: std::net::SocketAddr = "10.0.0.1:5555".parse().unwrap();
        assert_eq!(
            request_from(
                &env,
                "GET",
                "/releases/rmux-bridge-linux-x86_64",
                Some(&env.bridge_token),
                wan
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            request_from(
                &env,
                "GET",
                "/recordings/tf01.cast",
                Some(&env.bridge_token),
                wan
            )
            .await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn bootstrap_non_loopback_download_token_still_downloads() {
        let env = setup_with_key(false).await;
        let wan: std::net::SocketAddr = "8.8.4.4:5555".parse().unwrap();
        assert_eq!(
            request_from(
                &env,
                "GET",
                "/releases/rmux-bridge-linux-x86_64",
                Some(&env.download_token),
                wan
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            request_from(
                &env,
                "POST",
                "/admin/download-token",
                Some(&env.download_token),
                wan
            )
            .await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn axum_server_injects_connect_info() {
        async fn probe(
            axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
        ) -> String {
            addr.ip().to_string()
        }

        let app = Router::new().route("/probe", axum::routing::get(probe));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum_server::from_tcp(listener)
                .unwrap()
                .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
                .await;
        });

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /probe HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let raw = String::from_utf8_lossy(&buf);
        assert!(
            raw.contains("127.0.0.1"),
            "axum_server did not inject ConnectInfo: {raw}"
        );
    }

    // ── OAuth alongside API keys ──────────────────────────────────────────
    //
    // These use the library's fake authority: real RS256 signatures over a real
    // JWKS endpoint, so a passing test means the whole verification path works,
    // not that a mock said yes.

    use oauth_resource_server::testing::TestAuthority;

    /// Validator wired to a live fake authority, plus the authority itself.
    async fn oauth_env(
        with_api_key: bool,
        accept_api_keys: bool,
        adjust: impl FnOnce(&mut oauth_resource_server::OAuthConfig),
    ) -> (TestEnv, TestAuthority) {
        let authority = TestAuthority::start().await;
        let resolved = authority.config(adjust);
        let validator = Arc::new(oauth_resource_server::OAuthValidator::new(&resolved).unwrap());
        validator.refresh_now().await.expect("load signing keys");
        let env = setup_full(with_api_key, Some(validator), accept_api_keys).await;
        (env, authority)
    }

    #[tokio::test]
    async fn oauth_token_is_accepted_and_api_key_still_works() {
        let (env, authority) = oauth_env(true, true, |_| {}).await;
        let token = authority.token().sign();
        // A valid OAuth token reaches the route (404 here: /mcp is not mounted
        // in this harness — anything but 401/403 means auth passed).
        let status = request(&env, "GET", "/releases/install.sh", Some(&token)).await;
        assert_ne!(status, StatusCode::UNAUTHORIZED, "oauth token rejected");
        assert_ne!(status, StatusCode::FORBIDDEN);
        // The existing API key is unaffected.
        assert_eq!(
            request(
                &env,
                "GET",
                "/releases/rmux-bridge-linux-x86_64",
                Some(&env.api_key)
            )
            .await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn expired_oauth_token_is_rejected_with_challenge() {
        let (env, authority) = oauth_env(true, true, |_| {}).await;
        let token = authority.token().expired().sign();
        let resp = response_for(&env, "GET", "/releases/x", Some(&token)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let challenge = resp
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(
            challenge.contains("resource_metadata="),
            "401 must point at the metadata document: {challenge}"
        );
    }

    #[tokio::test]
    async fn wrong_audience_is_rejected() {
        let (env, authority) = oauth_env(true, true, |_| {}).await;
        let token = authority
            .token()
            .audiences(["https://other-api.example.test/"])
            .sign();
        assert_eq!(
            request(&env, "GET", "/releases/x", Some(&token)).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn wrong_issuer_is_rejected() {
        let (env, authority) = oauth_env(true, true, |_| {}).await;
        let token = authority
            .token()
            .claim("iss", "https://not-the-issuer.example.test/")
            .sign();
        assert_eq!(
            request(&env, "GET", "/releases/x", Some(&token)).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn missing_scope_is_403_insufficient_scope() {
        let (env, authority) = oauth_env(true, true, |_| {}).await;
        let token = authority.token().scopes(["something:else"]).sign();
        // The MCP endpoint is where the OAuth refusal is returned verbatim;
        // non-MCP paths fall through to the bridge/download token checks.
        let resp = response_for(&env, "POST", "/mcp", Some(&token)).await;
        // The library maps a valid-but-underprivileged token to 403.
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let challenge = resp
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(challenge.contains("insufficient_scope"), "{challenge}");
    }

    #[tokio::test]
    async fn token_age_window_is_enforced_and_configurable() {
        // IdP issues an hour-long token; clum accepts only 5 minutes of age.
        let (env, authority) = oauth_env(true, true, |c| c.max_token_age_secs = Some(300)).await;
        let fresh = authority.token().sign();
        assert_ne!(
            request(&env, "GET", "/releases/x", Some(&fresh)).await,
            StatusCode::UNAUTHORIZED
        );
        // Same signature, same unexpired `exp` — only `iat` is older.
        let stale = authority.token().issued_ago(600).sign();
        assert_eq!(
            request(&env, "GET", "/releases/x", Some(&stale)).await,
            StatusCode::UNAUTHORIZED,
            "a token older than max_token_age_secs must be refused"
        );
    }

    #[tokio::test]
    async fn token_without_age_bound_follows_idp_lifetime() {
        let (env, authority) = oauth_env(true, true, |c| c.max_token_age_secs = None).await;
        let old_but_unexpired = authority.token().issued_ago(600).sign();
        assert_ne!(
            request(&env, "GET", "/releases/x", Some(&old_but_unexpired)).await,
            StatusCode::UNAUTHORIZED,
            "with no age bound the IdP lifetime alone decides"
        );
    }

    #[tokio::test]
    async fn hmac_signed_token_is_refused() {
        let (env, authority) = oauth_env(true, true, |_| {}).await;
        // A token signed with a shared secret must never be accepted by a
        // resource server; the library refuses HS256 outright.
        let claims = serde_json::json!({
            "iss": authority.issuer(),
            "aud": TestAuthority::AUDIENCE,
            "sub": "attacker",
            "scope": TestAuthority::SCOPE,
            "exp": oauth_resource_server::testing::now() + 3600,
        });
        let header = base64_url(br#"{"alg":"HS256","typ":"at+jwt"}"#);
        let payload = base64_url(serde_json::to_string(&claims).unwrap().as_bytes());
        let forged = format!("{header}.{payload}.c2ln");
        assert_eq!(
            request(&env, "GET", "/releases/x", Some(&forged)).await,
            StatusCode::UNAUTHORIZED
        );
    }

    /// Minimal base64url (no padding) — enough for a forged-token fixture,
    /// without adding a dependency for one test.
    fn base64_url(bytes: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
            let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(ALPHABET[(triple >> 18) as usize & 63] as char);
            out.push(ALPHABET[(triple >> 12) as usize & 63] as char);
            if chunk.len() > 1 {
                out.push(ALPHABET[(triple >> 6) as usize & 63] as char);
            }
            if chunk.len() > 2 {
                out.push(ALPHABET[triple as usize & 63] as char);
            }
        }
        out
    }

    #[tokio::test]
    async fn metadata_document_is_public() {
        let (env, _authority) = oauth_env(true, true, |_| {}).await;
        // No credential at all: discovery must still work, or a client can
        // never learn where to authenticate.
        let resp = response_for(&env, "GET", "/.well-known/oauth-protected-resource", None).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn missing_credential_gets_discovery_challenge() {
        let (env, _authority) = oauth_env(true, true, |_| {}).await;
        let resp = response_for(&env, "GET", "/releases/x", None).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let challenge = resp
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(challenge.contains("resource_metadata="), "{challenge}");
    }

    #[tokio::test]
    async fn oauth_only_deployment_rejects_api_keys() {
        let (env, authority) = oauth_env(true, false, |_| {}).await;
        // accept_static_bearer=false: the key is ignored even though it exists.
        assert_eq!(
            request(
                &env,
                "GET",
                "/releases/rmux-bridge-linux-x86_64",
                Some(&env.api_key)
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
        let token = authority.token().sign();
        assert_ne!(
            request(&env, "GET", "/releases/x", Some(&token)).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn oauth_only_deployment_is_not_bootstrap() {
        // Zero API keys + OAuth on must NOT give loopback a free superadmin
        // pass: that shim is for a fresh key-only deployment.
        let (env, _authority) = oauth_env(false, true, |_| {}).await;
        let status = request_from(
            &env,
            "GET",
            "/releases/rmux-bridge-linux-x86_64",
            None,
            "127.0.0.1:5555".parse().unwrap(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "OAuth-enabled server must not treat an empty key table as bootstrap"
        );
    }

    #[tokio::test]
    async fn key_only_deployment_keeps_bootstrap_loopback() {
        // Regression guard: without OAuth the historic bootstrap still works.
        let env = setup_with_key(false).await;
        let status = request_from(
            &env,
            "GET",
            "/releases/rmux-bridge-linux-x86_64",
            None,
            "127.0.0.1:5555".parse().unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn oauth_subject_needs_a_role_binding_for_recordings() {
        let (env, authority) = oauth_env(true, true, |_| {}).await;
        let token = authority.token().subject("idp-user-1").sign();
        // `testhost` is in group dev; an unbound OAuth subject must be denied
        // even though the token itself is perfectly valid.
        assert_eq!(
            request(&env, "GET", "/recordings/testhost/tf01.cast", Some(&token)).await,
            StatusCode::FORBIDDEN
        );
        // An admin API key passes the capability check (the fixture file need
        // not exist — only the authorization outcome is under test here).
        assert_ne!(
            request(
                &env,
                "GET",
                "/recordings/testhost/tf01.cast",
                Some(&env.api_key)
            )
            .await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn unbound_oauth_subject_may_still_fetch_bootstrap_artifacts() {
        // Documents a deliberate boundary: /releases/ carries the bridge binary
        // and CA cert needed to bootstrap a host, so any valid credential may
        // fetch it — including an OAuth subject with no role binding. "Denied
        // until bound" applies to operations on hosts, not to these artifacts.
        let (env, authority) = oauth_env(true, true, |_| {}).await;
        let token = authority.token().subject("idp-unbound").sign();
        assert_ne!(
            request(
                &env,
                "GET",
                "/releases/rmux-bridge-linux-x86_64",
                Some(&token)
            )
            .await,
            StatusCode::FORBIDDEN
        );
        // The same subject is still denied on host-scoped surfaces.
        assert_eq!(
            request(&env, "GET", "/recordings/testhost/tf01.cast", Some(&token)).await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn idp_rename_is_recorded_so_old_attribution_stays_recoverable() {
        // The WHO column resolves labels at read time, so after a rename the
        // historical rows show the new label. The chain must carry the change,
        // otherwise the old attribution is lost (an OAuth `sub` is opaque).
        let (env, authority) = oauth_env(true, true, |_| {}).await;
        for label in ["before@example.test", "after@example.test"] {
            let token = authority
                .token()
                .subject("idp-renamed")
                .claim("preferred_username", label)
                .sign();
            let _ = request(&env, "GET", "/recordings/testhost/x.cast", Some(&token)).await;
        }
        // Repeating the same label must not log again.
        let token = authority
            .token()
            .subject("idp-renamed")
            .claim("preferred_username", "after@example.test")
            .sign();
        let _ = request(&env, "GET", "/recordings/testhost/x.cast", Some(&token)).await;

        let json = env
            .audit_db
            .query(
                crate::audit::query::QueryParams {
                    host: None,
                    action: None,
                    agent: Some("idp-renamed".into()),
                    since: None,
                    until: None,
                    success: None,
                    limit: None,
                    host_names: None,
                },
                crate::audit::query::OutputFormat::Json,
            )
            .await
            .unwrap();
        assert!(
            json.contains("from=(none) to=before@example.test"),
            "{json}"
        );
        assert!(
            json.contains("from=before@example.test to=after@example.test"),
            "{json}"
        );
        assert_eq!(
            json.matches("display-name changed").count(),
            2,
            "only actual changes may be logged: {json}"
        );
        assert!(env.audit_db.verify_chain().await.unwrap().ok);
    }

    // ── Regression guards for the review findings ─────────────────────────

    #[tokio::test]
    async fn disabled_oauth_block_cannot_reject_api_keys() {
        // `accept_static_bearer: false` inside a DISABLED oauth block must not
        // lock out keys: the switch only applies to an OAuth migration.
        let settings = crate::oauth::OAuthSettings {
            enabled: false,
            accept_static_bearer: false,
            ..crate::oauth::OAuthSettings::default()
        };
        assert!(settings.build().unwrap().is_none());
        // Mirror the production wiring: accept_api_keys is forced true when
        // OAuth is off.
        let oauth = settings.build().unwrap();
        let accept = oauth.is_none() || settings.accept_static_bearer;
        assert!(accept, "disabled OAuth must keep accepting API keys");

        let env = setup_full(true, oauth, accept).await;
        assert_eq!(
            request(
                &env,
                "GET",
                "/releases/rmux-bridge-linux-x86_64",
                Some(&env.api_key)
            )
            .await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn disabled_oauth_with_no_keys_keeps_bootstrap_loopback() {
        // The contradictory state the review found: OAuth off +
        // accept_static_bearer=false + empty key table must still behave like a
        // plain fresh deployment, not "no auth but keys rejected".
        let env = setup_full(false, None, true).await;
        assert_eq!(
            request_from(
                &env,
                "GET",
                "/releases/rmux-bridge-linux-x86_64",
                None,
                "127.0.0.1:5555".parse().unwrap(),
            )
            .await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn insufficient_scope_stays_403_on_non_mcp_paths() {
        let (env, authority) = oauth_env(true, true, |_| {}).await;
        let token = authority.token().scopes(["something:else"]).sign();
        // A valid signature with a missing scope is 403 everywhere, not just on
        // /mcp: a 401 would tell the client to re-login, which cannot help.
        let resp = response_for(&env, "GET", "/recordings/testhost/x.cast", Some(&token)).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let challenge = resp
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(challenge.contains("insufficient_scope"), "{challenge}");
    }

    #[tokio::test]
    async fn expired_token_stays_401_on_non_mcp_paths() {
        let (env, authority) = oauth_env(true, true, |_| {}).await;
        let token = authority.token().expired().sign();
        let resp = response_for(&env, "GET", "/releases/x", Some(&token)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let challenge = resp
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(challenge.contains("invalid_token"), "{challenge}");
    }

    #[tokio::test]
    async fn bridge_token_still_scoped_when_oauth_enabled() {
        // The OAuth fallthrough must not widen bridge/download token scope.
        let (env, _authority) = oauth_env(true, true, |_| {}).await;
        assert_eq!(
            request(
                &env,
                "GET",
                "/releases/rmux-bridge-linux-x86_64",
                Some(&env.bridge_token)
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            request(
                &env,
                "GET",
                "/recordings/tf01.cast",
                Some(&env.bridge_token)
            )
            .await,
            StatusCode::FORBIDDEN
        );
        // An unregistered path: with OAuth on, the metadata router's catch-all
        // makes axum answer 404 rather than reaching the auth layer's 403.
        // Either way it is not served — assert the security property, not the
        // exact status of a route that does not exist.
        let status = request(&env, "GET", "/install.sh", Some(&env.bridge_token)).await;
        assert!(
            status == StatusCode::FORBIDDEN || status == StatusCode::NOT_FOUND,
            "bridge token must not reach an unrelated path, got {status}"
        );
    }

    // ── Readable identity: an OAuth `sub` is opaque, operators need a name ──

    #[tokio::test]
    async fn oauth_display_name_is_recorded_and_resolvable() {
        let (env, authority) = oauth_env(true, true, |_| {}).await;
        let token = authority
            .token()
            .subject("idp-sub-named")
            .claim("preferred_username", "alice@example.test")
            .sign();
        // Any authenticated request records the label, even one the policy then
        // refuses — that is what lets an operator find the sub to bind.
        let _ = request(&env, "GET", "/recordings/testhost/x.cast", Some(&token)).await;

        let rows = env.policy.list_principals().unwrap();
        let row = rows
            .iter()
            .find(|p| p.name == "idp-sub-named")
            .expect("subject recorded");
        assert_eq!(row.display_name.as_deref(), Some("alice@example.test"));
        assert_eq!(row.kind, "oauth");
        assert_eq!(
            env.policy
                .resolve_display_name(None, "alice@example.test")
                .unwrap(),
            "idp-sub-named"
        );
    }

    #[tokio::test]
    async fn recording_a_label_grants_no_access() {
        let (env, authority) = oauth_env(true, true, |_| {}).await;
        let token = authority
            .token()
            .subject("idp-sub-label-only")
            .claim("preferred_username", "bob@example.test")
            .sign();
        // The label is bookkeeping; an unbound subject must still be refused.
        assert_eq!(
            request(&env, "GET", "/recordings/testhost/x.cast", Some(&token)).await,
            StatusCode::FORBIDDEN
        );
        assert!(
            !env.policy
                .check_as(
                    crate::policy::PrincipalKind::OAuth,
                    "idp-sub-label-only",
                    None,
                    crate::capability::Capability::RecordingRead,
                    None,
                )
                .allowed
        );
    }
}
