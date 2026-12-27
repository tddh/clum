use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};

use crate::registry::{BridgeConn, BridgeRegistry};
use clum_core::quic::{read_frame, write_frame, CcKind};
use clum_core::COPY_BUF_SIZE;

/// Maximum size of a single recording file accepted via Push path.
/// Rejecting oversized recordings prevents OOM from a compromised bridge.
/// Mirrors the limit enforced in Pull path (recording_sync.rs).
const MAX_PUSH_RECORDING_SIZE: u64 = 256 * 1024 * 1024; // 256 MB

pub struct QuicServerConfig {
    pub listen_addr: String,
    pub cert_path: String,
    pub key_path: String,
    /// SHA-256(token) hex → hostname
    pub bridge_token_hashes: HashMap<String, String>,
    /// Tokens supplied via config file / CLI flags only (not in the DB).
    /// Preserved across background DB refreshes.
    pub static_token_hashes: HashMap<String, String>,
    pub recordings_dir: std::path::PathBuf,
    pub recording_keyring: Arc<crate::recording_keyring::RecordingKeyring>,
    pub api_key_store: Option<Arc<crate::api_keys::ApiKeyStore>>,
    pub db_path: std::path::PathBuf,
    pub router: Arc<crate::router::HostRouter>,
    pub ca_cert_path: Option<String>,
    pub audit_db: Arc<crate::audit::AuditDb>,
    pub policy: Arc<crate::policy::PolicyStore>,
    /// Shared registration/metadata store. Reused instead of opening a new
    /// SQLite connection (and re-running DDL) per relay connection.
    pub bridge_store: Arc<crate::bridge_store::BridgeStore>,
    /// True when OAuth is enabled on the HTTP surface. The CLI relay itself
    /// stays API-key-only (a long-lived byte stream cannot re-authenticate when
    /// a short-lived JWT expires), but an OAuth-enabled server must not treat an
    /// empty key table as a bootstrap free pass.
    pub oauth_enabled: bool,
}

pub(crate) async fn refresh_bridge_state(
    token_map: &tokio::sync::RwLock<HashMap<String, String>>,
    host_groups: &tokio::sync::RwLock<HashMap<String, String>>,
    db_path: &std::path::Path,
    static_tokens: &HashMap<String, String>,
) {
    let Ok(store) = crate::bridge_store::BridgeStore::open(db_path) else {
        return;
    };
    match store.token_map().await {
        Ok(mut db_hashes) => {
            // DB is authoritative for DB-managed tokens; static file/CLI tokens
            // are re-added so refresh never wipes them. An empty DB result is
            // still written through, so revoking the last bridge actually
            // evicts its in-memory token.
            db_hashes.extend(static_tokens.iter().map(|(k, v)| (k.clone(), v.clone())));
            *token_map.write().await = db_hashes;
        }
        Err(e) => {
            tracing::error!("token_map refresh failed; keeping previous in-memory tokens: {e}");
            // Keep the old map to avoid evicting all bridges on a transient DB error.
        }
    }
    let meta = store.get_all_host_meta().await;
    let mut groups = host_groups.write().await;
    groups.clear();
    for m in meta {
        if !m.group.is_empty() {
            groups.insert(m.hostname, m.group);
        }
    }
}

pub async fn run_quic_server(
    config: QuicServerConfig,
    registry: Arc<BridgeRegistry>,
) -> anyhow::Result<()> {
    let tls_config = Arc::new(load_server_tls(&config.cert_path, &config.key_path)?);

    let cc_env = CcKind::from_env("CLUM_CC");

    let build_server_config = |cc: CcKind| -> Arc<quinn::ServerConfig> {
        let mut transport = clum_core::quic::build_transport_config(
            std::time::Duration::from_secs(120),
            clum_core::quic::DEFAULT_KEEPALIVE,
            cc,
        )
        .expect("build transport config");
        transport.max_concurrent_bidi_streams(256u32.into());
        let mut server_config = quinn::ServerConfig::with_crypto(tls_config.clone());
        server_config.transport = Arc::new(transport);
        Arc::new(server_config)
    };
    let bbr_server_config = build_server_config(CcKind::Bbr);
    let cubic_server_config = build_server_config(CcKind::Cubic);

    let addr: SocketAddr = config
        .listen_addr
        .parse()
        .context("invalid QUIC listen addr")?;
    let socket = clum_core::quic::build_udp_socket(addr)?;
    let runtime = quinn::default_runtime().context("no async runtime found")?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(bbr_server_config.as_ref().clone()),
        socket,
        runtime,
    )?;
    tracing::info!("QUIC server listening on udp/{addr} (ALPN: clum)");

    let token_map: Arc<tokio::sync::RwLock<HashMap<String, String>>> =
        Arc::new(tokio::sync::RwLock::new(config.bridge_token_hashes));
    let api_key_store = config.api_key_store.clone();
    let last_agents: Arc<tokio::sync::RwLock<HashMap<String, String>>> =
        Arc::new(tokio::sync::RwLock::new(HashMap::new()));
    // hostname → registered group (from bridge registration DB)
    let host_groups: Arc<tokio::sync::RwLock<HashMap<String, String>>> =
        Arc::new(tokio::sync::RwLock::new(HashMap::new()));

    // Background token + group refresh from DB every 30s
    let refresh_map = Arc::clone(&token_map);
    let refresh_groups = Arc::clone(&host_groups);
    let refresh_db = config.db_path.clone();
    let refresh_static = config.static_token_hashes.clone();
    tokio::spawn(async move {
        refresh_bridge_state(&refresh_map, &refresh_groups, &refresh_db, &refresh_static).await;
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            interval.tick().await;
            refresh_bridge_state(&refresh_map, &refresh_groups, &refresh_db, &refresh_static).await;
        }
    });

    while let Some(incoming) = endpoint.accept().await {
        let remote = incoming.remote_address();
        let cc = cc_env.resolve(Some(remote));
        let cfg = match cc {
            CcKind::Bbr => bbr_server_config.clone(),
            _ => cubic_server_config.clone(),
        };
        let connecting = match incoming.accept_with(cfg) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("accept failed from {remote}: {e}");
                continue;
            }
        };
        let registry = Arc::clone(&registry);
        let token_map = Arc::clone(&token_map);
        let rec_dir = config.recordings_dir.clone();
        let store = api_key_store.clone();
        let agents = Arc::clone(&last_agents);
        let router = Arc::clone(&config.router);
        let ca_cert = config.ca_cert_path.clone();
        let audit = Arc::clone(&config.audit_db);
        let groups = Arc::clone(&host_groups);
        let policy = Arc::clone(&config.policy);
        let bridge_store = Arc::clone(&config.bridge_store);
        let keyring = Arc::clone(&config.recording_keyring);
        let oauth_enabled = config.oauth_enabled;
        tokio::spawn(async move {
            if let Err(e) = handle_connection(
                connecting,
                registry,
                token_map,
                rec_dir,
                store,
                agents,
                router,
                ca_cert,
                audit,
                groups,
                keyring,
                policy,
                bridge_store,
                oauth_enabled,
            )
            .await
            {
                tracing::debug!("QUIC connection handler ended: {e}");
            }
        });
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    connecting: quinn::Connecting,
    registry: Arc<BridgeRegistry>,
    token_map: Arc<tokio::sync::RwLock<HashMap<String, String>>>,
    recordings_dir: std::path::PathBuf,
    api_key_store: Option<Arc<crate::api_keys::ApiKeyStore>>,
    last_agents: Arc<tokio::sync::RwLock<HashMap<String, String>>>,
    router: Arc<crate::router::HostRouter>,
    ca_cert_path: Option<String>,
    audit_db: Arc<crate::audit::AuditDb>,
    host_groups: Arc<tokio::sync::RwLock<HashMap<String, String>>>,
    keyring: Arc<crate::recording_keyring::RecordingKeyring>,
    policy: Arc<crate::policy::PolicyStore>,
    bridge_store: Arc<crate::bridge_store::BridgeStore>,
    oauth_enabled: bool,
) -> anyhow::Result<()> {
    let conn = connecting.await?;
    let remote_addr = conn.remote_address();

    let (mut send, mut recv) = conn.accept_bi().await?;

    let first_msg = read_frame(&mut recv).await?;
    let msg: serde_json::Value = serde_json::from_slice(&first_msg)?;

    match msg.get("type").and_then(|v| v.as_str()) {
        Some("bridge_register") => {
            handle_bridge_registration(
                conn,
                remote_addr,
                send,
                recv,
                msg,
                registry,
                token_map,
                recordings_dir,
                last_agents,
                keyring,
            )
            .await
        }
        Some("agent_connect") => {
            handle_agent_connection(
                conn,
                remote_addr,
                send,
                recv,
                msg,
                registry,
                api_key_store,
                last_agents,
                router,
                ca_cert_path,
                audit_db,
                host_groups,
                policy,
                bridge_store,
                oauth_enabled,
            )
            .await
        }
        _ => {
            write_frame(
                &mut send,
                &serde_json::json!({"type": "error", "ok": false, "error": "unknown message type"}),
            )
            .await?;
            conn.close(quinn::VarInt::from_u32(0), b"protocol error");
            anyhow::bail!("unexpected first message from {remote_addr}");
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_bridge_registration(
    conn: quinn::Connection,
    remote_addr: std::net::SocketAddr,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    reg: serde_json::Value,
    registry: Arc<BridgeRegistry>,
    token_map: Arc<tokio::sync::RwLock<HashMap<String, String>>>,
    recordings_dir: std::path::PathBuf,
    last_agents: Arc<tokio::sync::RwLock<HashMap<String, String>>>,
    keyring: Arc<crate::recording_keyring::RecordingKeyring>,
) -> anyhow::Result<()> {
    let token = reg
        .get("token")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let token_hash = hex::encode(Sha256::digest(token.as_bytes()));

    let hostname = match token_map.read().await.get(&token_hash) {
        Some(h) => h.clone(),
        None => {
            tracing::warn!(%remote_addr, "registration rejected: unknown token");
            write_frame(
                &mut send,
                &serde_json::json!({
                    "type": "register_ack",
                    "ok": false,
                    "error": "invalid token"
                }),
            )
            .await?;
            conn.close(quinn::VarInt::from_u32(0), b"auth failed");
            anyhow::bail!("auth failed from {remote_addr}");
        }
    };

    let version = reg
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let machine_id = reg
        .get("machine_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let os_info = reg
        .get("os_info")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let capabilities: Vec<String> = reg
        .get("capabilities")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    write_frame(
        &mut send,
        &serde_json::json!({
            "type": "register_ack",
            "ok": true,
            "hostname": hostname,
            "recording_pubkey": keyring.current().public_b64(),
            "recording_key_id": keyring.current().key_id(),
        }),
    )
    .await?;

    let bridge_conn = BridgeConn {
        conn: conn.clone(),
        hostname: hostname.clone(),
        tags: Vec::new(),
        labels: HashMap::new(),
        capabilities,
        version,
        machine_id,
        os_info,
        registered_at: std::time::Instant::now(),
        last_heartbeat: tokio::sync::RwLock::new(std::time::Instant::now()),
        control_send: tokio::sync::Mutex::new(send),
    };

    if let Err(e) = registry.register(bridge_conn).await {
        conn.close(quinn::VarInt::from_u32(0), b"duplicate");
        anyhow::bail!("registration failed for {hostname}: {e}");
    }

    tracing::info!(%hostname, %remote_addr, "bridge registration complete, entering heartbeat loop");

    // Control stream reader: handle pings from Bridge
    let ctrl_hostname = hostname.clone();
    let ctrl_registry = Arc::clone(&registry);
    tokio::spawn(async move {
        while let Ok(data) = read_frame(&mut recv).await {
            let msg: serde_json::Value = match serde_json::from_slice(&data) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if msg.get("type").and_then(|v| v.as_str()) == Some("ping") {
                ctrl_registry.update_heartbeat(&ctrl_hostname).await;
            }
        }
    });

    // Accept Bridge-initiated streams (recording pushes)
    loop {
        match conn.accept_bi().await {
            Ok((push_send, push_recv)) => {
                let dir = recordings_dir.clone();
                let host = hostname.clone();
                let agents = Arc::clone(&last_agents);
                tokio::spawn(async move {
                    if let Err(e) =
                        handle_push_stream(push_send, push_recv, &dir, &host, &agents).await
                    {
                        tracing::debug!("push stream from {host} ended: {e}");
                    }
                });
            }
            Err(quinn::ConnectionError::ApplicationClosed { .. }) => break,
            Err(quinn::ConnectionError::LocallyClosed) => break,
            Err(e) => {
                tracing::warn!(%hostname, error = %e, "bridge connection closed with error");
                break;
            }
        }
    }

    registry.unregister(&hostname, &conn).await;
    tracing::info!(%hostname, reason = ?conn.close_reason(), "bridge disconnected");
    Ok(())
}

async fn handle_push_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    recordings_dir: &std::path::Path,
    hostname: &str,
    last_agents: &tokio::sync::RwLock<HashMap<String, String>>,
) -> anyhow::Result<()> {
    let header_data = read_frame(&mut recv).await?;
    let header: serde_json::Value = serde_json::from_slice(&header_data)?;

    if header.get("type").and_then(|v| v.as_str()) != Some("recording_push") {
        anyhow::bail!("unexpected push type");
    }

    let raw_filename = header
        .get("filename")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown.cast");
    let size = header.get("size").and_then(|v| v.as_u64()).unwrap_or(0);

    // Reject oversized recordings to prevent OOM (mirrors Pull path limit)
    if size > MAX_PUSH_RECORDING_SIZE {
        anyhow::bail!(
            "recording too large: {} bytes (max {})",
            size,
            MAX_PUSH_RECORDING_SIZE
        );
    }
    let size = size as usize;

    // Reject path traversal in filename
    if raw_filename.contains("..") || raw_filename.contains('/') || raw_filename.contains('\\') {
        anyhow::bail!("unsafe recording filename: {raw_filename}");
    }

    let agent = last_agents
        .read()
        .await
        .get(hostname)
        .cloned()
        .unwrap_or_else(|| "unknown".to_string());

    // Reject path traversal in agent name as well
    if agent.contains("..") || agent.contains('/') || agent.contains('\\') {
        anyhow::bail!("unsafe agent name in recording push: {agent}");
    }

    let safe_filename = format!("{agent}_{raw_filename}");

    // Use date-based layout ({host}/{date}/{file}) so Push files are
    // discoverable by list_local_recordings and subject to cleanup policies.
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let host_dir = recordings_dir.join(hostname).join(&today);
    tokio::fs::create_dir_all(&host_dir).await?;
    let file_path = host_dir.join(&safe_filename);

    let mut file_data = vec![0u8; size];
    recv.read_exact(&mut file_data).await?;
    {
        use tokio::io::AsyncWriteExt;
        let mut f = tokio::fs::File::create(&file_path).await?;
        f.write_all(&file_data).await?;
        f.sync_all().await?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ =
            tokio::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o600)).await;
    }

    tracing::info!(%hostname, %safe_filename, %agent, size, "recording received");

    let ack = serde_json::json!({"type": "recording_ack", "ok": true});
    let ack_data = serde_json::to_vec(&ack)?;
    let len = (ack_data.len() as u32).to_le_bytes();
    send.write_all(&len).await?;
    send.write_all(&ack_data).await?;

    Ok(())
}

/// 发送 agent_connect 拒绝 ack 后优雅结束连接。
///
/// 只写帧就返回会让 `conn` 立刻 drop，QUIC 以 APPLICATION_CLOSE(0) 结束；
/// 客户端还在等 ack 时只看到 "closed by peer: 0"，拿不到 `host not found`
/// 这类拒绝原因。先 `finish()` 发送方向，等对端读到 ack 后关闭连接（带超时兜底）。
async fn reject_agent_connection(
    conn: &quinn::Connection,
    send: &mut quinn::SendStream,
    error: &str,
) -> anyhow::Result<()> {
    write_frame(
        send,
        &serde_json::json!({"type": "agent_ack", "ok": false, "error": error}),
    )
    .await?;
    send.finish()?;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), conn.closed()).await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_agent_connection(
    conn: quinn::Connection,
    remote_addr: std::net::SocketAddr,
    mut send: quinn::SendStream,
    _recv: quinn::RecvStream,
    msg: serde_json::Value,
    registry: Arc<BridgeRegistry>,
    api_key_store: Option<Arc<crate::api_keys::ApiKeyStore>>,
    last_agents: Arc<tokio::sync::RwLock<HashMap<String, String>>>,
    router: Arc<crate::router::HostRouter>,
    ca_cert_path: Option<String>,
    audit_db: Arc<crate::audit::AuditDb>,
    host_groups: Arc<tokio::sync::RwLock<HashMap<String, String>>>,
    policy: Arc<crate::policy::PolicyStore>,
    bridge_store: Arc<crate::bridge_store::BridgeStore>,
    oauth_enabled: bool,
) -> anyhow::Result<()> {
    // Validate API key if auth is enabled
    let mut agent_name = "unknown".to_string();
    let mut caller_group: Option<String> = None;
    let mut authenticated = false;
    let store_empty = match &api_key_store {
        Some(store) => store.is_empty().await,
        None => true,
    };
    // OAuth being enabled means the server requires credentials even with an
    // empty key table; the bootstrap shim below must not apply then.
    if store_empty && oauth_enabled {
        reject_agent_connection(
            &conn,
            &mut send,
            "this server authenticates via OAuth on the MCP endpoint; the CLI relay requires an API key — create one with 'clum-mcp agent add <name>' on the server host",
        )
        .await?;
        anyhow::bail!("agent relay refused: OAuth-enabled server has no API keys ({remote_addr})");
    }
    if !store_empty {
        let store = api_key_store
            .as_ref()
            .expect("store known to be Some when store_empty is false");
        let key = msg.get("api_key").and_then(|v| v.as_str()).unwrap_or("");
        match store.validate(key).await {
            Some(identity) => {
                agent_name = identity.name;
                caller_group = identity.group;
                authenticated = true;
            }
            None => {
                reject_agent_connection(&conn, &mut send, "invalid api key").await?;
                anyhow::bail!("agent auth failed from {remote_addr}");
            }
        }
    } else if !crate::http_server::is_loopback_socket(&remote_addr) {
        // Bootstrap mode: no API keys configured. Only loopback callers may
        // act as superadmin; any other peer is refused until an admin key
        // exists (mirrors the HTTP auth middleware).
        reject_agent_connection(
            &conn,
            &mut send,
            "bootstrap mode: server has no API keys — non-loopback clients are rejected until 'clum-mcp agent add' is run on the server host",
        )
        .await?;
        anyhow::bail!("agent_connect rejected in bootstrap mode (no API keys) from {remote_addr}");
    } else {
        tracing::warn!(
            %remote_addr,
            "[BOOTSTRAP] no API keys configured — loopback agent connection granted superadmin access"
        );
    }

    let host = msg
        .get("host")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    if host.is_empty() {
        reject_agent_connection(&conn, &mut send, "missing host").await?;
        anyhow::bail!("agent_connect without host from {remote_addr}");
    }

    let purpose = msg
        .get("purpose")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");

    // Destination metadata is needed by selectors regardless of the caller's
    // group. The runtime registration DB is authoritative; hosts.yaml is a
    // fallback.
    let registered_group = host_groups.read().await.get(&host).cloned();
    let host_group = registered_group
        .filter(|group| !group.is_empty())
        .or_else(|| {
            router
                .get(&host)
                .map(|h| h.group.clone())
                .filter(|group| !group.is_empty())
        });

    // Capability check at connection establishment (authorization-design.md
    // §6.2). The relay is a byte stream and cannot be adjudicated per command;
    // this closes the "CLI bypasses the policy layer" hole. Bootstrap loopback
    // (no API keys configured) keeps its pre-P0 superadmin behaviour.
    if authenticated {
        let Some(capabilities) = purpose_capabilities(purpose) else {
            let error = format!("unsupported relay purpose '{purpose}'");
            reject_agent_connection(&conn, &mut send, &error).await?;
            anyhow::bail!("agent relay with unsupported purpose '{purpose}' from {remote_addr}");
        };

        let mut labels = bridge_store
            .get_all_host_meta()
            .await
            .into_iter()
            .find(|meta| meta.hostname == host)
            .map(|meta| meta.labels)
            .unwrap_or_default();
        if labels.is_empty() {
            // Mirror tools::resolve_call_host_resources: hosts.yaml labels are
            // authoritative when the registration DB has none.
            if let Some(configured) = router.get(&host) {
                labels = configured.labels.clone();
            }
        }
        let resource = crate::policy::HostResource {
            name: host.clone(),
            group: host_group.clone(),
            labels,
        };

        for capability in capabilities {
            let decision = policy.check(
                &agent_name,
                caller_group.as_deref(),
                *capability,
                Some(&resource),
            );
            // The relay is a byte stream with no human in the loop: a grant
            // that requires approval cannot be satisfied here, so fail closed
            // instead of silently bypassing the approval requirement.
            if !decision.allowed || decision.require_approval {
                let error = if decision.require_approval {
                    format!(
                        "forbidden: purpose '{purpose}' requires capability '{}' which is configured to require human approval; use the MCP tools instead of the CLI relay",
                        capability.as_str()
                    )
                } else {
                    format!(
                        "forbidden: purpose '{purpose}' requires capability '{}'; host '{host}' is not in your group or role selector",
                        capability.as_str()
                    )
                };
                reject_agent_connection(&conn, &mut send, &error).await?;
                anyhow::bail!(
                    "agent relay denied: principal={agent_name} purpose={purpose} capability={} host={host} approval={} from {remote_addr}",
                    capability.as_str(),
                    decision.require_approval
                );
            }
        }
    }

    // enrolled：只确认主机在册，具体连接每条流现取（bridge 重启后注册连接会换）；
    // direct：建立专属连接，整个 relay 会话复用。
    let direct_conn: Option<quinn::Connection> = if registry.get(&host).await.is_some() {
        None
    } else if let Some(h) = router.get(&host) {
        let addr = h
            .bridge_addr
            .as_deref()
            .with_context(|| format!("host '{host}': bridge_addr not configured"))?;
        let token = h
            .bridge_token
            .as_deref()
            .with_context(|| format!("host '{host}': bridge_token not configured"))?;
        let (direct_conn, _auth_send, _auth_recv) =
            crate::transport::connect_to_bridge_quic(addr, token, ca_cert_path.as_deref())
                .await
                .with_context(|| format!("direct connect to {}:{} failed", host, addr))?;
        Some(direct_conn)
    } else {
        let error = format!("host not found: {host}");
        reject_agent_connection(&conn, &mut send, &error).await?;
        anyhow::bail!("agent requested unknown host '{host}' from {remote_addr}");
    };

    write_frame(
        &mut send,
        &serde_json::json!({"type": "agent_ack", "ok": true, "host": host}),
    )
    .await?;
    last_agents
        .write()
        .await
        .insert(host.clone(), agent_name.clone());
    tracing::info!(%host, %remote_addr, %agent_name, "agent connected, starting relay");

    audit_db
        .log(clum_core::types::AuditEvent {
            event_id: uuid::Uuid::new_v4(),
            timestamp: chrono::Utc::now(),
            agent_name: agent_name.clone(),
            host_name: host.clone(),
            session_name: String::new(),
            pane_id: None,
            operation_id: None,
            action: clum_core::types::AuditAction::AgentRelay,
            detail: format!("purpose={purpose} addr={remote_addr}"),
            redacted: false,
            output_summary: None,
            success: true,
            duration_ms: 0,
            error_message: None,
        })
        .await;

    // Relay loop: for each stream CLI opens, open corresponding stream to Bridge and relay.
    // enrolled 模式每条流现取注册连接：bridge 重启后旧连接作废，
    // 绑定快照会让 CLI 隧道永远打在死连接上（表现为 forward 连着但访问不了）。
    loop {
        let bc = match &direct_conn {
            Some(c) => c.clone(),
            None => match registry.get(&host).await {
                Some(b) if b.conn.close_reason().is_none() => b.conn.clone(),
                // bridge 暂时离线：关掉这条 CLI 连接，让 CLI 走重连，而不是挂在死连接上。
                _ => {
                    conn.close(quinn::VarInt::from_u32(0), b"bridge offline");
                    break;
                }
            },
        };
        tokio::select! {
            accepted = conn.accept_bi() => match accepted {
                Ok((cli_send, cli_recv)) => {
                    tokio::spawn(async move {
                        if let Err(e) = relay_stream(cli_send, cli_recv, &bc).await {
                            tracing::debug!("relay stream ended: {e}");
                        }
                    });
                }
                Err(quinn::ConnectionError::ApplicationClosed { .. }) => break,
                Err(quinn::ConnectionError::LocallyClosed) => break,
                Err(_) => break,
            },
            // 在途流也要感知 bridge 连接死亡：关掉 CLI 连接触发其重连。
            _ = bc.closed(), if direct_conn.is_none() => {
                tracing::info!(%host, "bridge connection lost, closing agent relay");
                conn.close(quinn::VarInt::from_u32(0), b"bridge connection lost");
                break;
            }
        }
    }

    tracing::info!(%host, %remote_addr, "agent disconnected");
    Ok(())
}

/// Capabilities required to open a CLI relay for one purpose. A byte-stream
/// relay cannot be adjudicated per command, so the decision is made once at
/// connection establishment.
fn purpose_capabilities(purpose: &str) -> Option<&'static [crate::capability::Capability]> {
    use crate::capability::Capability::*;
    match purpose {
        "term" => Some(&[SessionAttach, TerminalInput, SessionRead]),
        "forward" => Some(&[ForwardCreate]),
        "push" => Some(&[FileWrite]),
        "pull" => Some(&[FileRead]),
        "list" => Some(&[HostRead]),
        "replay" => Some(&[RecordingRead]),
        _ => None,
    }
}

async fn relay_stream(
    cli_send: quinn::SendStream,
    cli_recv: quinn::RecvStream,
    bridge_conn: &quinn::Connection,
) -> anyhow::Result<()> {
    let (bridge_send, bridge_recv) = bridge_conn.open_bi().await?;

    let mut cli_recv = cli_recv;
    let mut bridge_send = bridge_send;
    let mut bridge_recv = bridge_recv;
    let mut cli_send = cli_send;

    let c2b = async {
        let mut buf = vec![0u8; COPY_BUF_SIZE];
        while let Ok(Some(n)) = cli_recv.read(&mut buf).await {
            if bridge_send.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = bridge_send.finish();
    };

    let b2c = async {
        let mut buf = vec![0u8; COPY_BUF_SIZE];
        while let Ok(Some(n)) = bridge_recv.read(&mut buf).await {
            if cli_send.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = cli_send.finish();
    };

    // 一个方向结束（如 push/pull 请求写完后的半关）不能立刻拆流：
    // 另一方向可能还有响应要送。等它自然结束；仅当 bridge 连接已死
    // （重启/断网，读方向永远不会结束）时强制收尾，避免流泄漏。
    let dead = bridge_conn.closed();
    tokio::pin!(dead);
    tokio::pin!(c2b);
    tokio::pin!(b2c);
    tokio::select! {
        _ = &mut c2b => {
            tokio::select! {
                _ = &mut b2c => {},
                _ = &mut dead => {},
            }
        }
        _ = &mut b2c => {
            tokio::select! {
                _ = &mut c2b => {},
                _ = &mut dead => {},
            }
        }
    }
    Ok(())
}

fn load_server_tls(
    cert_path: &str,
    key_path: &str,
) -> anyhow::Result<quinn::crypto::rustls::QuicServerConfig> {
    let cert_pem = std::fs::read(cert_path).with_context(|| format!("read cert: {cert_path}"))?;
    let key_pem = std::fs::read(key_path).with_context(|| format!("read key: {key_path}"))?;

    let certs: Vec<_> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .context("parse cert PEM")?;
    if certs.is_empty() {
        anyhow::bail!("no certificates in {cert_path}");
    }

    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|e| anyhow::anyhow!("no private key found in {key_path}: {e}"))?;

    let mut rustls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| anyhow::anyhow!("build TLS config: {e}"))?;
    rustls_config.alpn_protocols = vec![b"clum".to_vec()];

    quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(rustls_config))
        .map_err(|e| anyhow::anyhow!("QUIC crypto config: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::Capability;

    #[test]
    fn purpose_capabilities_maps_every_relay_purpose() {
        assert_eq!(
            purpose_capabilities("term"),
            Some(
                &[
                    Capability::SessionAttach,
                    Capability::TerminalInput,
                    Capability::SessionRead
                ][..]
            )
        );
        assert_eq!(
            purpose_capabilities("forward"),
            Some(&[Capability::ForwardCreate][..])
        );
        assert_eq!(
            purpose_capabilities("push"),
            Some(&[Capability::FileWrite][..])
        );
        assert_eq!(
            purpose_capabilities("pull"),
            Some(&[Capability::FileRead][..])
        );
        assert_eq!(
            purpose_capabilities("list"),
            Some(&[Capability::HostRead][..])
        );
        assert_eq!(
            purpose_capabilities("replay"),
            Some(&[Capability::RecordingRead][..])
        );
        assert_eq!(
            purpose_capabilities("unknown"),
            None,
            "unknown purposes must fail closed"
        );
    }

    #[tokio::test]
    async fn refresh_empties_token_map_when_db_has_no_bridges() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("bridge.db");
        drop(crate::bridge_store::BridgeStore::open(&db_path).unwrap());

        let token_map = tokio::sync::RwLock::new(HashMap::from([(
            "stale-hash".to_string(),
            "revoked-host".to_string(),
        )]));
        let host_groups = tokio::sync::RwLock::new(HashMap::new());
        refresh_bridge_state(&token_map, &host_groups, &db_path, &HashMap::new()).await;

        assert!(
            token_map.read().await.is_empty(),
            "empty DB must clear the in-memory token map so revocations take effect"
        );
    }

    /// `BridgeStore::open` fails here, so `refresh_bridge_state` early-returns
    /// at its `let Ok(store) = ... else { return }` guard and the map is kept.
    /// The separate `token_map() -> Err` arm is covered by
    /// `refresh_keeps_token_map_when_token_map_errors` below.
    #[tokio::test]
    async fn refresh_keeps_token_map_when_store_unopenable() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("no-such-dir").join("bridge.db");

        let token_map = tokio::sync::RwLock::new(HashMap::from([(
            "existing-hash".to_string(),
            "host".to_string(),
        )]));
        let host_groups = tokio::sync::RwLock::new(HashMap::new());
        refresh_bridge_state(&token_map, &host_groups, &db_path, &HashMap::new()).await;

        assert_eq!(
            token_map
                .read()
                .await
                .get("existing-hash")
                .map(String::as_str),
            Some("host"),
            "a DB read failure must keep the previous in-memory tokens"
        );
    }

    #[tokio::test]
    async fn reject_agent_connection_delivers_ack_before_closing() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
        let server_config =
            quinn::ServerConfig::with_single_cert(vec![cert.cert.der().clone()], key).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let server =
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(
            quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
        );

        let outgoing = client.connect(addr, "localhost").unwrap();
        let incoming = server.accept().await.unwrap();
        let server_conn = incoming.await.unwrap();
        let client_conn = outgoing.await.unwrap();

        let server_task = tokio::spawn(async move {
            let (mut send, _recv) = server_conn.accept_bi().await.unwrap();
            reject_agent_connection(&server_conn, &mut send, "host not found: nope")
                .await
                .unwrap();
            drop(server_conn);
        });

        let (mut client_send, mut recv) = client_conn.open_bi().await.unwrap();
        // QUIC 流在写入首字节前不会通知对端；先写 agent_connect 请求让
        // 服务端 accept_bi 返回，再读取拒绝 ack。
        write_frame(
            &mut client_send,
            &serde_json::json!({"type": "agent_connect", "host": "nope"}),
        )
        .await
        .unwrap();
        let raw = read_frame(&mut recv).await.unwrap();
        let ack: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(ack["type"], serde_json::json!("agent_ack"));
        assert_eq!(ack["ok"], serde_json::json!(false));
        assert_eq!(ack["error"], serde_json::json!("host not found: nope"));

        client_conn.close(quinn::VarInt::from_u32(0), b"done");
        tokio::time::timeout(std::time::Duration::from_secs(3), server_task)
            .await
            .unwrap()
            .unwrap();
    }

    /// A real SQLite file whose `bridges` table exists with an incompatible
    /// schema: `BridgeStore::open` succeeds (its `CREATE TABLE IF NOT EXISTS`
    /// is a no-op and its `ALTER TABLE`s are best-effort), but `token_map()`
    /// fails on the absent columns. This exercises the `Err => keep old map`
    /// arm, not the open-failure guard — asserted by the explicit open below.
    #[tokio::test]
    async fn refresh_keeps_token_map_when_token_map_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("bridge.db");
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch("CREATE TABLE bridges (id INTEGER);")
                .unwrap();
        }
        crate::bridge_store::BridgeStore::open(&db_path)
            .expect("open must succeed on an existing incompatible bridges table");

        let token_map = tokio::sync::RwLock::new(HashMap::from([(
            "kept-hash".to_string(),
            "kept-host".to_string(),
        )]));
        let host_groups = tokio::sync::RwLock::new(HashMap::new());
        refresh_bridge_state(&token_map, &host_groups, &db_path, &HashMap::new()).await;

        assert_eq!(
            token_map.read().await.get("kept-hash").map(String::as_str),
            Some("kept-host"),
            "a token_map() read error must keep the previous in-memory tokens"
        );
    }
}
