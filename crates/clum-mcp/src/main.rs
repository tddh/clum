#![recursion_limit = "512"]
mod api_keys;
mod approval;
mod audit;
mod audit_cli;
mod bridge_store;
mod capability;
mod error;
mod files;
mod forward;
mod handler;
mod http_server;
mod oauth;
mod policy;
mod policy_cli;
mod progress;
mod quic_server;
mod recording_keyring;
mod recording_sync;
mod registry;
mod router;
mod schema;
mod server_config;
mod stream;
mod token_rotation;
mod tools;
mod transport;

use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;

#[derive(Parser)]
#[command(
    name = "clum-mcp",
    version,
    about,
    after_help = "Subcommands (parsed before clap): audit | agent | role | policy | bridge"
)]
struct Cli {
    #[arg(long, default_value = "stdio")]
    mode: String,

    #[arg(long)]
    listen: Option<String>,

    #[arg(long, value_delimiter = ',')]
    api_keys: Vec<String>,

    #[arg(long)]
    hosts_file: Option<PathBuf>,

    /// 命令规则文件路径（默认 config/command-rules.toml）
    #[arg(long)]
    command_rules: Option<PathBuf>,

    /// 命令知识库覆盖文件路径（默认 config/command-kb.toml）
    #[arg(long)]
    command_kb: Option<PathBuf>,

    #[arg(long, env = "CLUM_CA_CERT")]
    ca_cert: Option<String>,

    #[arg(long)]
    audit_db: Option<PathBuf>,

    #[arg(long)]
    audit_retention_days: Option<u32>,

    #[arg(long)]
    audit_max_size_mb: Option<u64>,

    #[arg(long)]
    audit_cleanup_interval_secs: Option<u64>,

    #[arg(long)]
    audit_sync_interval_secs: Option<u64>,

    #[arg(long)]
    recordings_dir: Option<PathBuf>,

    #[arg(long)]
    recordings_retention_days: Option<u32>,

    #[arg(long)]
    recordings_max_size_mb: Option<u64>,

    #[arg(long)]
    server_cert: Option<String>,

    #[arg(long)]
    server_key: Option<String>,

    #[arg(long = "bridge", value_name = "HOSTNAME=TOKEN")]
    bridge_tokens: Vec<String>,

    #[arg(long)]
    config: Option<PathBuf>,

    #[arg(long)]
    static_dir: Option<PathBuf>,

    /// Log level: trace/debug/info/warn/error (also via RUST_LOG env)
    #[arg(long, default_value = "info")]
    log_level: String,
}

/// 知识库 = 内嵌默认值 + 运行时覆盖文件（后者按同名整条覆盖，两种方向都可改）。
///
/// 覆盖文件**不存在不是错误**（内嵌默认值已可用）；但存在却解析失败必须启动失败——
/// 否则运维以为覆盖生效、实际在跑默认值，属于静默失效。
pub(crate) fn load_command_kb(
    path: &std::path::Path,
) -> anyhow::Result<clum_command_kb::KnowledgeBase> {
    let mut kb =
        clum_command_kb::KnowledgeBase::builtin().context("load builtin command knowledge base")?;
    match std::fs::read_to_string(path) {
        Ok(text) => kb
            .merge_overlay_str(&text)
            .map_err(|e| anyhow::anyhow!("parse {}: {e}", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::info!(
                "no command knowledge base override at {} — using built-in defaults",
                path.display()
            );
        }
        Err(e) => return Err(anyhow::anyhow!("read {}: {e}", path.display())),
    }
    Ok(kb)
}

fn load_rules(path: &std::path::Path) -> anyhow::Result<clum_command_kb::RuleSet> {
    match std::fs::read_to_string(path) {
        Ok(text) => clum_command_kb::RuleSet::from_toml_str(&text)
            .map_err(|e| anyhow::anyhow!("parse {}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::warn!(
                "command rules file {} not found — using empty rule set",
                path.display()
            );
            Ok(clum_command_kb::RuleSet::default())
        }
        Err(e) => Err(anyhow::anyhow!("read {}: {e}", path.display())),
    }
}

pub(crate) fn resolve_audit_db_path(custom: Option<PathBuf>) -> PathBuf {
    custom.unwrap_or_else(|| {
        let dir = dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".clum");
        std::fs::create_dir_all(&dir).ok();
        dir.join("audit.db")
    })
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 && args[1] == "audit" {
        return audit_cli::run_audit_command().await;
    }
    if args.len() > 1 && args[1] == "agent" {
        return run_agent_command(&args[2..]).await;
    }
    if args.len() > 1 && args[1] == "role" {
        return policy_cli::run_role_command(&args[2..]).await;
    }
    if args.len() > 1 && args[1] == "policy" {
        return policy_cli::run_policy_command(&args[2..]).await;
    }
    if args.len() > 1 && args[1] == "principal" {
        return policy_cli::run_principal_command(&args[2..]).await;
    }
    if args.len() > 1 && args[1] == "bridge" {
        return run_bridge_command(&args[2..]).await;
    }

    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();

    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&cli.log_level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let file_config = match &cli.config {
        Some(path) => {
            let config = server_config::ServerConfig::load(path)?;
            tracing::info!("loaded server config from {}", path.display());
            config
        }
        None => server_config::ServerConfig::default(),
    };

    // OAuth settings are read once here; changing them requires a restart.
    let oauth_settings = file_config.oauth.clone();

    // Approval settings: same read-once contract. Invalid values fail startup
    // rather than silently disabling the gate.
    file_config.approval.validate()?;
    let approval_gate = if file_config.approval.enabled {
        Some(Arc::new(approval::ApprovalGate::new(
            std::time::Duration::from_secs(file_config.approval.ttl_secs),
            std::time::Duration::from_secs(file_config.approval.cache_ttl_secs),
        )))
    } else {
        None
    };

    // Merge: CLI > config file > defaults
    // Resolve methods and token map first (they borrow file_config)
    let file_audit_db = file_config.resolve_audit_db();
    let file_recordings_dir = file_config.resolve_recordings_dir();
    let file_recording_keys_dir = file_config.resolve_recording_keys_dir();
    let file_static_dir = file_config.resolve_static_dir();
    let file_bridge_tokens = file_config.bridge_token_map();
    let token_ttl_hours = file_config.token_ttl_hours;

    let listen = cli.listen.or(Some(file_config.listen));
    let hosts_file = cli
        .hosts_file
        .or_else(|| file_config.hosts_file.as_ref().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("config/hosts.yaml"));
    let ca_cert = cli.ca_cert.or(file_config.ca_cert);
    let audit_retention_days = cli
        .audit_retention_days
        .unwrap_or(file_config.audit_retention_days);
    let audit_max_size_mb = cli
        .audit_max_size_mb
        .unwrap_or(file_config.audit_max_size_mb);
    // Guard against a zero period: `tokio::time::interval` panics on it.
    let cleanup_interval = cli
        .audit_cleanup_interval_secs
        .unwrap_or(file_config.audit_cleanup_interval_secs)
        .max(1);
    let sync_interval = cli
        .audit_sync_interval_secs
        .unwrap_or(file_config.audit_sync_interval_secs);
    let recordings_retention = cli
        .recordings_retention_days
        .unwrap_or(file_config.recordings_retention_days);
    let recordings_max_size = cli
        .recordings_max_size_mb
        .unwrap_or(file_config.recordings_max_size_mb);
    let static_dir = cli.static_dir.or(file_static_dir);
    let server_cert = cli.server_cert.or(file_config.server_cert);
    let server_key = cli.server_key.or(file_config.server_key);

    let router = Arc::new(
        router::HostRouter::from_file(&hosts_file).context("failed to load host registry")?,
    );
    tracing::info!("loaded {} hosts", router.len());

    let db_path = cli.audit_db.unwrap_or(file_audit_db);
    let audit_db = Arc::new(audit::AuditDb::open(&db_path)?);
    tracing::info!("audit database: {}", db_path.display());
    let policy = policy::PolicyStore::open(&db_path)?;
    tracing::info!(
        "authorization policy: {} (revision {})",
        db_path.display(),
        policy.snapshot().revision
    );

    let cleanup_db = audit_db.clone();
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(std::time::Duration::from_secs(cleanup_interval));
        loop {
            timer.tick().await;
            if let Err(e) = cleanup_db
                .cleanup(audit_retention_days, audit_max_size_mb)
                .await
            {
                tracing::error!("audit cleanup failed: {e}");
            }
        }
    });

    let bridge_registry = Arc::new(registry::BridgeRegistry::new());

    let recordings_dir = cli
        .recordings_dir
        .or(file_recordings_dir)
        .unwrap_or_else(recording_sync::default_recordings_dir);

    let recording_keyring = Arc::new(recording_keyring::RecordingKeyring::load_or_create(
        &file_recording_keys_dir,
    )?);

    let sync_config = recording_sync::RecordingSyncConfig {
        interval_secs: sync_interval,
        recordings_dir: recordings_dir.clone(),
        retention_days: recordings_retention,
        max_size_mb: recordings_max_size,
    };
    tokio::spawn(recording_sync::run_sync_loop(
        sync_config,
        Arc::clone(&router),
        Arc::clone(&bridge_registry),
        ca_cert.clone(),
    ));
    let bridge_store = Arc::new(bridge_store::BridgeStore::open(&db_path)?);

    let command_kb_path = cli
        .command_kb
        .clone()
        .or_else(|| file_config.command_kb_file.as_ref().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("config/command-kb.toml"));
    let command_kb = Arc::new(std::sync::RwLock::new(load_command_kb(&command_kb_path)?));
    let rules_path = cli
        .command_rules
        .clone()
        .or_else(|| file_config.command_rules_file.as_ref().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("config/command-rules.toml"));
    let rules = Arc::new(std::sync::RwLock::new(load_rules(&rules_path)?));

    // SIGHUP 与 reload_config 工具的重载行为一致：hosts / 命令知识库 / 命令规则一起
    // 重载，任一读取或解析失败保留旧值（绝不退化为空规则）。审计的 success 口径比
    // 工具路径更严格：三项全部成功才记 true。旧实现无论规则是否重载都写 success，
    // 文档又声称 HUP 会重载规则，两者叠加制造了「以为生效」的静默失效。
    #[cfg(unix)]
    {
        let sig_router = Arc::clone(&router);
        let sig_audit_db = Arc::clone(&audit_db);
        let sig_kb = Arc::clone(&command_kb);
        let sig_rules = Arc::clone(&rules);
        let sig_kb_path = command_kb_path.clone();
        let sig_rules_path = rules_path.clone();
        tokio::spawn(async move {
            let mut sig =
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!("SIGHUP handler not available: {e}");
                        return;
                    }
                };
            loop {
                sig.recv().await;

                let (kb_ok, kb_status) = match load_command_kb(&sig_kb_path) {
                    Ok(new_kb) => {
                        let n = new_kb.len();
                        *sig_kb.write().unwrap_or_else(|e| e.into_inner()) = new_kb;
                        (true, format!("kb reloaded {n}"))
                    }
                    Err(e) => (false, format!("kb unchanged: {e}")),
                };
                // 与 reload_config 工具同语义：读取/解析失败一律保留旧规则。
                // 不能用 load_rules —— 它对 NotFound 返回空规则集（启动期语义），
                // 热重载时会把「文件被删/改名」静默解释成「规则被清空」。
                let (rules_ok, rules_status) = match std::fs::read_to_string(&sig_rules_path)
                    .map_err(|e| e.to_string())
                    .and_then(|text| {
                        clum_command_kb::RuleSet::from_toml_str(&text).map_err(|e| e.to_string())
                    }) {
                    Ok(new_rules) => {
                        let n = new_rules.rule.len();
                        *sig_rules.write().unwrap_or_else(|e| e.into_inner()) = new_rules;
                        (true, format!("rules reloaded {n}"))
                    }
                    Err(e) => (false, format!("rules unchanged: {e}")),
                };
                let (hosts_ok, hosts_status) = match sig_router.reload() {
                    Ok(count) => (true, format!("hosts reloaded {count}")),
                    Err(e) => (false, format!("hosts unchanged: {e}")),
                };

                let ok = hosts_ok && kb_ok && rules_ok;
                tracing::info!("SIGHUP: {hosts_status}; {kb_status}; {rules_status}");
                sig_audit_db
                    .log(clum_core::types::AuditEvent {
                        event_id: uuid::Uuid::new_v4(),
                        timestamp: chrono::Utc::now(),
                        agent_name: "system".to_string(),
                        host_name: String::new(),
                        session_name: String::new(),
                        pane_id: None,
                        operation_id: None,
                        action: clum_core::types::AuditAction::ConfigReload,
                        detail: format!("SIGHUP: {hosts_status}; {kb_status}; {rules_status}"),
                        redacted: false,
                        output_summary: None,
                        success: ok,
                        duration_ms: 0,
                        error_message: if ok {
                            None
                        } else {
                            Some("reload incomplete".into())
                        },
                    })
                    .await;
            }
        });
    }

    let ctx = Arc::new(tools::ToolContext {
        router,
        ca_cert_path: ca_cert.clone(),
        audit_db: audit_db.clone(),
        agent_name: Arc::new(std::sync::Mutex::new("unknown".to_string())),
        caller_group: Arc::new(std::sync::Mutex::new(None)),
        current_op: Arc::new(std::sync::Mutex::new(None)),
        forward_manager: Arc::new(forward::ForwardManager::new()),
        stream_manager: Arc::new(stream::StreamManager::new()),
        recordings_dir,
        recording_keyring: Arc::clone(&recording_keyring),
        bridge_registry: Arc::clone(&bridge_registry),
        bridge_store: Arc::clone(&bridge_store),
        file_transfer: file_config.file_transfer.clone(),
        command_kb,
        command_kb_path,
        rules,
        rules_path,
        command_policy: Arc::new(std::sync::RwLock::new(file_config.command_policy)),
        policy: Arc::clone(&policy),
        principal_name: Arc::new(std::sync::Mutex::new(None)),
        principal_kind: Arc::new(std::sync::Mutex::new(crate::policy::PrincipalKind::ApiKey)),
        // stdio keeps None (no MRTR); the HTTP branch installs the gate below.
        approval: None,
        approval_request: Arc::new(std::sync::Mutex::new(approval::ApprovalRequest::default())),
    });

    match cli.mode.as_str() {
        "http" => {
            let Some(cert) = server_cert.clone() else {
                anyhow::bail!(
                    "http mode requires TLS: set --server-cert (or server_cert in config)"
                );
            };
            let Some(key) = server_key.clone() else {
                anyhow::bail!("http mode requires TLS: set --server-key (or server_key in config)");
            };

            let mut token_map = file_bridge_tokens;

            tracing::info!(
                "clum-mcp server starting (http mode on {})",
                listen.as_deref().unwrap_or("0.0.0.0:9788")
            );

            for entry in &cli.bridge_tokens {
                if let Some((hostname, token)) = entry.split_once('=') {
                    token_map.insert(hostname.to_string(), token.to_string());
                } else {
                    tracing::warn!("ignoring malformed --bridge entry: {entry}");
                }
            }

            use sha2::{Digest, Sha256};
            let mut hash_map: std::collections::HashMap<String, String> = token_map
                .iter()
                .map(|(hostname, token)| {
                    (
                        hex::encode(Sha256::digest(token.as_bytes())),
                        hostname.clone(),
                    )
                })
                .collect();

            // File/CLI tokens only — preserved across DB refreshes.
            let static_hashes = hash_map.clone();

            let db_hashes = match bridge_store.token_map().await {
                Ok(m) => m,
                Err(e) => {
                    tracing::error!("failed to load bridge tokens from db at startup: {e}");
                    std::collections::HashMap::new()
                }
            };
            hash_map.extend(db_hashes);

            tracing::info!("loaded {} bridge tokens", hash_map.len());

            let quic_config = quic_server::QuicServerConfig {
                listen_addr: listen.clone().unwrap_or_else(|| "0.0.0.0:9788".to_string()),
                cert_path: cert.clone(),
                key_path: key.clone(),
                bridge_token_hashes: hash_map,
                static_token_hashes: static_hashes,
                recordings_dir: ctx.recordings_dir.clone(),
                recording_keyring: Arc::clone(&recording_keyring),
                api_key_store: Some(api_keys::ApiKeyStore::open(&db_path)?),
                db_path: db_path.clone(),
                router: Arc::clone(&ctx.router),
                ca_cert_path: ctx.ca_cert_path.clone(),
                audit_db: Arc::clone(&audit_db),
                policy: Arc::clone(&policy),
                bridge_store: Arc::clone(&bridge_store),
                oauth_enabled: oauth_settings.enabled,
            };
            let reg = Arc::clone(&bridge_registry);
            tokio::spawn(async move {
                if let Err(e) = quic_server::run_quic_server(quic_config, reg).await {
                    tracing::error!("QUIC server failed: {e:#}");
                }
            });

            let rot_reg = Arc::clone(&bridge_registry);
            let rot_db = Arc::clone(&bridge_store);
            tokio::spawn(token_rotation::run_rotation_loop(rot_reg, rot_db, 24));

            let key_store = api_keys::ApiKeyStore::open(&db_path)?;
            let listen_str = listen.as_deref().unwrap_or("0.0.0.0:9788");
            // The popup path needs MRTR, which only the HTTP transport speaks.
            // Install the gate on a per-mode clone; stdio keeps `None`.
            let ctx = if let Some(gate) = approval_gate {
                let mut http_ctx = ctx.as_ref().clone();
                http_ctx.approval = Some(gate);
                Arc::new(http_ctx)
            } else {
                ctx
            };
            http_server::run_http_server(
                ctx,
                listen_str,
                key_store,
                Arc::clone(&bridge_store),
                static_dir,
                Some(cert),
                Some(key),
                token_ttl_hours,
                &oauth_settings,
            )
            .await
        }
        _ => {
            // stdio has no HTTP surface, so there is nowhere to serve the
            // metadata document or answer a 401 challenge. Say so rather than
            // silently discarding a config the operator believes is active.
            if oauth_settings.enabled {
                tracing::warn!(
                    "oauth.enabled=true is IGNORED in stdio mode: OAuth needs the HTTP surface \
                     (metadata document + WWW-Authenticate challenge). Run with --mode http, \
                     or set oauth.enabled=false to silence this warning."
                );
            }
            if file_config.approval.enabled {
                tracing::warn!(
                    "approval.enabled=true is IGNORED in stdio mode: the approval popup needs \
                     MRTR (InputRequiredResult), which only the HTTP transport speaks. `ask` \
                     verdicts keep their fail-closed denial here. Run with --mode http, or set \
                     approval.enabled=false to silence this warning."
                );
            }
            let tools_definition = schema::tools_definition();
            tracing::info!("clum-mcp server starting (stdio mode)");
            handler::run_mcp_stdio_loop(ctx, tools_definition).await
        }
    }
}

async fn run_agent_command(args: &[String]) -> anyhow::Result<()> {
    let db_path = resolve_audit_db_path(None);
    let store = api_keys::ApiKeyStore::open(&db_path)?;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    match args.first().map(|s| s.as_str()) {
        Some("add") => {
            let name = args.get(1).ok_or_else(|| {
                anyhow::anyhow!(
                    "usage: clum-mcp agent add <name> (--group <group> | --admin) [--display <label>]"
                )
            })?;
            let is_admin = args.iter().any(|a| a == "--admin");
            let group = args
                .iter()
                .position(|a| a == "--group")
                .and_then(|i| args.get(i + 1))
                .map(|s| s.as_str());
            if !is_admin && group.is_none() {
                anyhow::bail!(
                    "must specify --group <group> (restricted key) or --admin (superadmin key)"
                );
            }
            let group = if is_admin { None } else { group };
            // Validate the label BEFORE minting the key: the raw key is printed
            // once and never stored, so failing after `add` would leave a live
            // key nobody can ever use.
            let display = args
                .iter()
                .position(|a| a == "--display")
                .and_then(|i| args.get(i + 1))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            if args.iter().any(|a| a == "--display") && display.is_none() {
                anyhow::bail!("--display requires a non-empty label");
            }
            let key = store.add(name, group).await?;
            // Print the secret immediately: it is shown once and never stored,
            // so any later failure (e.g. writing the label) must not swallow it.
            println!("API Key: {key}");
            if let Some(g) = group {
                println!("Group: {g}");
            } else {
                println!("Group: (none — superadmin)");
            }
            println!("Please save this key. It will not be shown again.");
            // Convenience for `principal set-display --key`: the key name is
            // often a role ("ci", "omp-agent"), so record who owns it up front.
            if let Some(display) = display {
                let policy = crate::policy::PolicyStore::open(&db_path)?;
                policy.set_display_name(crate::policy::PrincipalKind::ApiKey, name, display)?;
                println!("Display name: {display}");
            }
        }
        Some("list") => {
            let keys = store.list().await;
            // Labels live in `principals`; show them here too so this listing
            // answers "whose key is this" without a second command.
            // Only api_key rows: the same name can also exist as an OAuth
            // subject, and its IdP label must not be shown as the key's.
            let labels: std::collections::HashMap<String, String> =
                crate::policy::PolicyStore::open(&db_path)
                    .and_then(|policy| policy.list_principals())
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|p| p.kind == crate::policy::PrincipalKind::ApiKey.as_str())
                    .filter_map(|p| p.display_name.map(|d| (p.name, d)))
                    .collect();
            println!(
                "{:<12} {:<20} {:<20} {:<12} {:<22} {:<22} STATUS",
                "NAME", "KEY PREFIX", "DISPLAY", "GROUP", "CREATED", "LAST USED"
            );
            for k in keys {
                let status = if k.revoked { "revoked" } else { "active" };
                println!(
                    "{:<12} {:<20} {:<20} {:<12} {:<22} {:<22} {}",
                    k.name,
                    k.key_prefix,
                    labels.get(&k.name).map(String::as_str).unwrap_or("-"),
                    k.group.as_deref().unwrap_or("(admin)"),
                    &k.created_at[..k.created_at.len().min(19)],
                    k.last_used_at
                        .as_deref()
                        .map(|s| &s[..s.len().min(19)])
                        .unwrap_or("-"),
                    status,
                );
            }
            println!("\nRoles and OAuth subjects: clum-mcp principal list");
        }
        Some("rotate") => {
            let name = args
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("usage: clum-mcp agent rotate <name>"))?;
            let key = store.rotate(name).await?;
            println!("New API Key: {key}");
            println!("Old key expires in 24h.");
        }
        Some("revoke") => {
            let name = args
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("usage: clum-mcp agent revoke <name>"))?;
            store.revoke(name).await?;
            println!("Agent '{name}' revoked.");
        }
        _ => {
            eprintln!("usage: clum-mcp agent <add|list|rotate|revoke> [name]");
            std::process::exit(1);
        }
    }
    Ok(())
}

async fn run_bridge_command(args: &[String]) -> anyhow::Result<()> {
    let db_path = resolve_audit_db_path(None);
    let store = bridge_store::BridgeStore::open(&db_path)?;

    match args.first().map(|s| s.as_str()) {
        Some("add") => {
            let hostname = args.get(1).ok_or_else(|| {
                anyhow::anyhow!(
                    "usage: clum-mcp bridge add <hostname> --tags infra,server [--group production] [--config path]"
                )
            })?;
            let tags: Vec<String> = args
                .iter()
                .position(|a| a == "--tags")
                .and_then(|i| args.get(i + 1))
                .map(|t| t.split(',').map(String::from).collect())
                .ok_or_else(|| anyhow::anyhow!("--tags is required"))?;
            let group = args
                .iter()
                .position(|a| a == "--group")
                .and_then(|i| args.get(i + 1))
                .map(|s| s.as_str());
            let config_path = args
                .iter()
                .position(|a| a == "--config")
                .and_then(|i| args.get(i + 1))
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/etc/clum/server-config.yaml"));
            let config = server_config::ServerConfig::load(&config_path)?;
            let server_addr = &config.server_addr;

            let token = bridge_store::generate_bridge_token()?;
            store.add(hostname, &token, &tags, group).await?;

            println!("Bridge: {hostname}");
            println!("Token:  {token}");
            println!();
            println!("Install command (on target machine):");
            println!("  curl -fsSLk -H \"Authorization: Bearer {token}\" https://{server_addr}/releases/install.sh | \\");
            println!("    BRIDGE_TOKEN={token} SERVER_ADDR={server_addr} sh");
        }
        Some("list") => {
            let bridges = store.list().await;
            println!("HOSTNAME     TOKEN PREFIX  TAGS             STATUS");
            for b in bridges {
                let status = if b.revoked { "revoked" } else { "active" };
                println!(
                    "{:<12} {:<13} {:<16} {}",
                    b.hostname,
                    b.token_prefix,
                    b.tags.join(","),
                    status,
                );
            }
        }
        Some("remove") => {
            let hostname = args
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("usage: clum-mcp bridge remove <hostname>"))?;
            store.remove(hostname).await?;
            println!("Bridge '{hostname}' revoked.");
        }
        Some("join") => {
            let hostname = args
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("usage: clum-mcp bridge join <hostname>"))?;
            let token = store.join(hostname).await?;
            println!("New join token for '{hostname}': {token}");
            println!("Update the bridge's token file or env, then restart it.");
        }
        _ => {
            eprintln!("usage: clum-mcp bridge <add|list|remove|join> [hostname]");
            std::process::exit(1);
        }
    }
    Ok(())
}
