use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// 命令规则引擎的运行策略。
///
/// - `permissive`（默认）：`approval.enabled=false` 时是 `allow` / `deny`
///   两态，所有 `ask` 一律放行；`approval.enabled=true` 时 `ask` 走 form
///   弹窗审批（客户端不支持则 fail-closed 拒绝）。破坏性命令由
///   `command-rules.toml` 的显式 `deny` 规则拦截。
/// - `strict`（legacy）：`approval.enabled=false` 时 `ask` 直接拒绝
///   （fail-closed）；`approval.enabled=true` 时同样走弹窗审批。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandPolicy {
    #[default]
    Permissive,
    Strict,
}

#[derive(Debug, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: String,

    /// External address for clients/bridges to connect (e.g. "clum.example.com:9788"). Required.
    pub server_addr: String,

    pub server_cert: Option<String>,
    pub server_key: Option<String>,
    pub ca_cert: Option<String>,
    pub hosts_file: Option<String>,
    pub audit_db: Option<String>,
    pub command_rules_file: Option<String>,
    pub command_kb_file: Option<String>,

    /// 命令裁决策略。`approval.enabled=false`（默认）时 permissive 只拦显式
    /// deny、strict 把 ask 视为拒绝；`approval.enabled=true` 时 ask 走 form
    /// 弹窗审批（见 `approval:` 段）。
    #[serde(default)]
    pub command_policy: CommandPolicy,
    pub static_dir: Option<String>,
    pub recordings_dir: Option<String>,
    pub recording_keys_dir: Option<String>,

    #[serde(default)]
    pub bridges: Vec<BridgeEntry>,

    #[serde(default = "default_token_ttl_hours")]
    pub token_ttl_hours: u64,

    #[serde(default = "default_audit_retention_days")]
    pub audit_retention_days: u32,

    #[serde(default = "default_audit_max_size_mb")]
    pub audit_max_size_mb: u64,

    #[serde(default = "default_audit_cleanup_interval_secs")]
    pub audit_cleanup_interval_secs: u64,

    #[serde(default = "default_audit_sync_interval_secs")]
    pub audit_sync_interval_secs: u64,

    #[serde(default = "default_recordings_retention_days")]
    pub recordings_retention_days: u32,

    #[serde(default = "default_recordings_max_size_mb")]
    pub recordings_max_size_mb: u64,

    #[serde(default)]
    pub file_transfer: FileTransferConfig,

    /// OAuth resource-server authentication. Absent or `enabled: false` keeps
    /// the server API-key-only. Read once at startup; changes need a restart.
    #[serde(default)]
    pub oauth: crate::oauth::OAuthSettings,

    /// Interactive form approval for `ask` verdicts. Absent or `enabled: false`
    /// keeps the historical behaviour exactly (permissive collapses ask to
    /// allow; strict denies ask). Read once at startup; changes need a restart.
    #[serde(default)]
    pub approval: ApprovalSettings,
}

/// Form-elicitation approval settings (`approval:` block).
#[derive(Debug, Clone, Deserialize)]
pub struct ApprovalSettings {
    /// Off by default: enabling changes what an `ask` verdict does, so it must
    /// be an explicit operator decision, never a side effect of upgrading.
    #[serde(default)]
    pub enabled: bool,
    /// How long a sealed approval request stays valid — the user's thinking
    /// time between the popup and the retry. Bounded so a stale approval
    /// cannot be replayed much later.
    #[serde(default = "default_approval_ttl_secs")]
    pub ttl_secs: u64,
    /// How long an accepted approval exempts the SAME call (exact fingerprint,
    /// same principal) from re-prompting. 0 = disabled (one-time approval, the
    /// historical behaviour). Bounded to one day so a single approval cannot
    /// grant a permanent exemption. In-memory: a restart clears the cache.
    #[serde(default)]
    pub cache_ttl_secs: u64,
}

fn default_approval_ttl_secs() -> u64 {
    300
}

impl Default for ApprovalSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            ttl_secs: default_approval_ttl_secs(),
            cache_ttl_secs: 0,
        }
    }
}

impl ApprovalSettings {
    /// Startup validation: a zero TTL would seal already-expired states.
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.enabled && self.ttl_secs == 0 {
            anyhow::bail!("approval.ttl_secs must be positive when approval is enabled");
        }
        if self.ttl_secs > 86_400 {
            anyhow::bail!("approval.ttl_secs must be at most 86400 (one day)");
        }
        if self.cache_ttl_secs > 86_400 {
            anyhow::bail!("approval.cache_ttl_secs must be at most 86400 (one day)");
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct FileTransferConfig {
    /// Upload bandwidth per stream in Mbps. 0 = unlimited.
    #[serde(default = "default_upload_bw")]
    pub upload_bandwidth_mbps: u64,
    /// Download bandwidth per stream in Mbps. 0 = unlimited.
    #[serde(default = "default_download_bw")]
    pub download_bandwidth_mbps: u64,
    /// Global upload bandwidth in Mbps across all streams. 0 = unlimited.
    #[serde(default)]
    pub global_upload_bandwidth_mbps: u64,
    /// Global download bandwidth in Mbps across all streams. 0 = unlimited.
    #[serde(default)]
    pub global_download_bandwidth_mbps: u64,
    /// Max concurrent file uploads per upload operation. 0 = unlimited.
    #[serde(default = "default_upload_concurrency")]
    pub max_upload_concurrency: usize,
}

impl Default for FileTransferConfig {
    fn default() -> Self {
        Self {
            upload_bandwidth_mbps: default_upload_bw(),
            download_bandwidth_mbps: default_download_bw(),
            global_upload_bandwidth_mbps: 0,
            global_download_bandwidth_mbps: 0,
            max_upload_concurrency: default_upload_concurrency(),
        }
    }
}

fn default_upload_concurrency() -> usize {
    16
}

fn default_upload_bw() -> u64 {
    0
}

fn default_download_bw() -> u64 {
    0
}

impl FileTransferConfig {
    pub fn upload_config(&self) -> clum_core::rate_limiter::BandwidthConfig {
        clum_core::rate_limiter::BandwidthConfig {
            per_stream: self.upload_bandwidth_mbps * 125_000,
            global: self.global_upload_bandwidth_mbps * 125_000,
        }
    }
    pub fn download_config(&self) -> clum_core::rate_limiter::BandwidthConfig {
        clum_core::rate_limiter::BandwidthConfig {
            per_stream: self.download_bandwidth_mbps * 125_000,
            global: self.global_download_bandwidth_mbps * 125_000,
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct BridgeEntry {
    pub hostname: String,
    pub token: String,
}

fn default_listen() -> String {
    "0.0.0.0:9788".to_string()
}

fn default_token_ttl_hours() -> u64 {
    24
}

fn default_audit_retention_days() -> u32 {
    90
}

fn default_audit_max_size_mb() -> u64 {
    500
}

fn default_audit_cleanup_interval_secs() -> u64 {
    600
}

fn default_audit_sync_interval_secs() -> u64 {
    300
}

fn default_recordings_retention_days() -> u32 {
    90
}

fn default_recordings_max_size_mb() -> u64 {
    5000
}

// Manual impl (not derived): a derived Default yields empty strings and zero
// durations, and a zero period panics in `tokio::time::interval`.
impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            server_addr: String::new(),
            server_cert: None,
            server_key: None,
            ca_cert: None,
            hosts_file: None,
            audit_db: None,
            command_rules_file: None,
            command_kb_file: None,
            command_policy: CommandPolicy::default(),
            static_dir: None,
            recordings_dir: None,
            recording_keys_dir: None,
            bridges: Vec::new(),
            token_ttl_hours: default_token_ttl_hours(),
            audit_retention_days: default_audit_retention_days(),
            audit_max_size_mb: default_audit_max_size_mb(),
            audit_cleanup_interval_secs: default_audit_cleanup_interval_secs(),
            audit_sync_interval_secs: default_audit_sync_interval_secs(),
            recordings_retention_days: default_recordings_retention_days(),
            recordings_max_size_mb: default_recordings_max_size_mb(),
            file_transfer: FileTransferConfig::default(),
            oauth: crate::oauth::OAuthSettings::default(),
            approval: ApprovalSettings::default(),
        }
    }
}

impl ServerConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("read config {}: {e}", path.display()))?;
        let config: ServerConfig = serde_norway::from_str(&content)
            .map_err(|e| anyhow::anyhow!("parse config {}: {e}", path.display()))?;
        Ok(config)
    }

    pub fn bridge_token_map(&self) -> HashMap<String, String> {
        self.bridges
            .iter()
            .map(|b| (b.hostname.clone(), b.token.clone()))
            .collect()
    }

    pub fn resolve_audit_db(&self) -> PathBuf {
        expand_opt_path(&self.audit_db).unwrap_or_else(|| {
            let dir = dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".clum");
            std::fs::create_dir_all(&dir).ok();
            dir.join("audit.db")
        })
    }

    pub fn resolve_recordings_dir(&self) -> Option<PathBuf> {
        expand_opt_path(&self.recordings_dir)
    }

    pub fn resolve_recording_keys_dir(&self) -> PathBuf {
        expand_opt_path(&self.recording_keys_dir).unwrap_or_else(|| {
            dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".clum/recording-keys")
        })
    }

    pub fn resolve_static_dir(&self) -> Option<PathBuf> {
        expand_opt_path(&self.static_dir)
    }
}

fn expand_opt_path(path: &Option<String>) -> Option<PathBuf> {
    path.as_ref().map(|p| {
        if let Some(rest) = p.strip_prefix("~/") {
            dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(rest)
        } else {
            PathBuf::from(p)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_file_transfer_is_unlimited() {
        let cfg = FileTransferConfig::default();
        let up = cfg.upload_config();
        let down = cfg.download_config();
        assert_eq!(up.per_stream, 0, "default upload should be unlimited");
        assert_eq!(down.per_stream, 0, "default download should be unlimited");
        assert_eq!(up.global, 0);
        assert_eq!(down.global, 0);
    }

    #[test]
    fn default_upload_concurrency_is_16() {
        assert_eq!(default_upload_concurrency(), 16);
        assert_eq!(FileTransferConfig::default().max_upload_concurrency, 16);
    }

    #[test]
    fn absent_file_transfer_block_falls_back_to_defaults() {
        let cfg: ServerConfig =
            serde_norway::from_str("server_addr: \"1.2.3.4:9788\"").expect("minimal config parses");
        assert_eq!(cfg.file_transfer.max_upload_concurrency, 16);
    }

    #[test]
    fn legacy_config_keys_are_ignored_not_rejected() {
        // Backward compatibility guard: configs written before the removal of
        // `max_download_concurrency` and the inline-bridge `tags`/`labels`
        // fields must keep parsing (serde silently ignores unknown keys).
        let legacy = r#"server_addr: "1.2.3.4:9788"
file_transfer:
  max_upload_concurrency: 4
  max_download_concurrency: 8
bridges:
  - hostname: legacy-host
    token: tok
    tags: [gpu]
    labels:
      dc: sh
"#;
        let cfg: ServerConfig = serde_norway::from_str(legacy).expect("legacy config still parses");
        assert_eq!(cfg.file_transfer.max_upload_concurrency, 4);
        assert_eq!(cfg.bridges.len(), 1);
        assert_eq!(cfg.bridges[0].hostname, "legacy-host");
        assert_eq!(
            cfg.bridge_token_map()
                .get("legacy-host")
                .map(String::as_str),
            Some("tok")
        );
    }
}
