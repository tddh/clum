use std::sync::Arc;

use axum::{
    extract::State,
    http::{HeaderMap, Request, StatusCode},
    middleware::{self, Next},
    response::Response,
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

/// Caller identity derived from the request's own API key. Inserted into
/// request extensions by the auth middleware and read per-request in
/// call_tool — never shared between concurrent requests.
#[derive(Clone)]
struct AuthIdentity {
    name: String,
    group: Option<String>,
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

        async move {
            match identity {
                Some(id) => {
                    *ctx.agent_name.lock().unwrap_or_else(|e| e.into_inner()) = id.name.clone();
                    *ctx.caller_group.lock().unwrap_or_else(|e| e.into_inner()) = id.group.clone();
                    *ctx.principal_name.lock().unwrap_or_else(|e| e.into_inner()) = Some(id.name);
                }
                None => {
                    // Fail closed: with auth enabled, every tool call must
                    // carry an identity derived from its own API key. A
                    // missing identity would otherwise run as superadmin.
                    if !key_store.is_empty().await {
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
            let mut reporter = crate::progress::ProgressReporter::new_peer(progress_token, peer);
            match tools::execute_tool(&ctx, &tool_name, args, &mut reporter).await {
                Ok(mut result) => {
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

async fn auth_middleware(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    if auth.store.is_empty().await {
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
            return Ok(next.run(request).await);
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
                        return Err(StatusCode::FORBIDDEN);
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
                        return Err(StatusCode::FORBIDDEN);
                    }
                }
                // Bind the identity to THIS request only — call_tool reads it
                // back from the request extensions, so concurrent requests
                // from different agents can never overwrite each other.
                request.extensions_mut().insert(AuthIdentity {
                    name: identity.name,
                    group: identity.group,
                });
                return Ok(next.run(request).await);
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
                        return authorize_download_path(&path, "download token", next, request)
                            .await;
                    }
                }
                if auth.bridge_store.validate_token(t).await {
                    return authorize_download_path(&path, "bridge token", next, request).await;
                }
            }
            Err(StatusCode::UNAUTHORIZED)
        }
        _ => Err(StatusCode::UNAUTHORIZED),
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
) -> anyhow::Result<()> {
    let config = StreamableHttpServerConfig::default()
        .with_json_response(true)
        .disable_allowed_hosts();

    let key_store_for_auth = Arc::clone(&key_store);
    if key_store_for_auth.is_empty().await {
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

    let policy_for_auth = Arc::clone(&ctx.policy);
    let router_for_auth = Arc::clone(&ctx.router);
    let service = StreamableHttpService::new(
        move || {
            Ok(ClumServer {
                ctx: Arc::clone(&ctx),
                key_store: Arc::clone(&key_store),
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
    };
    let app = app.layer(middleware::from_fn_with_state(auth_state, auth_middleware));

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
        _tmp: tempfile::TempDir,
    }

    async fn setup() -> TestEnv {
        setup_with_key(true).await
    }

    async fn setup_with_key(with_api_key: bool) -> TestEnv {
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
        let app = build_download_routes(
            Router::new(),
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
        let auth_state = AuthState {
            store: key_store,
            download_tokens,
            bridge_store,
            policy,
            router,
        };
        let app = app.layer(middleware::from_fn_with_state(auth_state, auth_middleware));

        TestEnv {
            app,
            api_key,
            grouped_api_key,
            bridge_token,
            download_token,
            _tmp: tmp,
        }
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
}
