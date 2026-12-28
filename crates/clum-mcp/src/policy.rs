//! Role-based authorization policy (P0 of clum-docs/authorization-design.md).
//!
//! Storage lives in the same SQLite file as the audit log. The in-memory
//! snapshot is rebuilt whenever the `policy_meta.revision` counter changes, so
//! `clum-mcp role …` changes take effect without restarting the server.
//!
//! Failure policy:
//! * a snapshot that fails to load keeps the previous snapshot (never degrade
//!   to allow-all);
//! * a principal that has never been materialised in `principals` falls back
//!   to the pre-P0 group rules, so existing keys keep working unchanged;
//! * once a principal exists, its bindings are authoritative — an empty set
//!   means deny (default deny).

use anyhow::{Context, Result};
use parking_lot::{Mutex, RwLock};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::capability::Capability;

/// Builtin roles are seeded on every open. Legacy roles are managed by the
/// migration and must not be edited from the CLI.
pub const LEGACY_SUPERADMIN_ROLE: &str = "legacy-superadmin";
pub const LEGACY_GROUP_PREFIX: &str = "legacy-group:";

const POLICY_SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS principals (
        id           TEXT PRIMARY KEY,
        kind         TEXT NOT NULL,
        name         TEXT NOT NULL UNIQUE,
        status       TEXT NOT NULL DEFAULT 'active',
        created_at   TEXT NOT NULL,
        -- Display-only label (IdP email / username). `name` stays the
        -- authorization key: a label can change, the signed `sub` cannot.
        display_name TEXT
    );

    CREATE TABLE IF NOT EXISTS roles (
        id         TEXT PRIMARY KEY,
        name       TEXT NOT NULL UNIQUE,
        builtin    INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS grants (
        id               TEXT PRIMARY KEY,
        role_id          TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
        resource_type    TEXT NOT NULL,
        selector_json    TEXT NOT NULL,
        actions_json     TEXT NOT NULL,
        require_approval INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_grants_role ON grants(role_id);

    CREATE TABLE IF NOT EXISTS bindings (
        principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
        role_id      TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
        PRIMARY KEY (principal_id, role_id)
    );

    CREATE TABLE IF NOT EXISTS policy_meta (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
";

/// Resource selector. A grant matches when every configured dimension matches;
/// an empty selector never matches (use `{"all": true}` for a global grant).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Selector {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_group"
    )]
    pub group: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub labels: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub all: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Accept `{"group":"dev"}` as well as `{"group":["dev","staging"]}`.
fn deserialize_group<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }

    Option::<OneOrMany>::deserialize(deserializer).map(|value| {
        value.map(|value| match value {
            OneOrMany::One(group) => vec![group],
            OneOrMany::Many(groups) => groups,
        })
    })
}

impl Selector {
    pub fn global() -> Self {
        Self {
            all: true,
            ..Self::default()
        }
    }

    pub fn for_group(group: &str) -> Self {
        Self {
            group: Some(vec![group.to_string()]),
            ..Self::default()
        }
    }

    /// Match against a concrete host. `None` means the call has no host
    /// context (for example `host_list`): a host-scoped grant still matches,
    /// because the tool itself applies the group filter on its results. This
    /// preserves the pre-P0 behaviour for non-host tools.
    pub fn matches(&self, host: Option<&HostResource>) -> bool {
        if self.all {
            return true;
        }
        let has_dimension = self.group.is_some() || !self.labels.is_empty() || self.name.is_some();
        if !has_dimension {
            return false;
        }
        let Some(host) = host else {
            return true;
        };

        if let Some(groups) = &self.group {
            match &host.group {
                Some(group) if groups.iter().any(|candidate| candidate == group) => {}
                _ => return false,
            }
        }
        for (key, value) in &self.labels {
            if host.labels.get(key) != Some(value) {
                return false;
            }
        }
        if let Some(pattern) = &self.name {
            // A malformed pattern fails closed.
            let matches = glob::Pattern::new(pattern)
                .map(|pattern| pattern.matches(&host.name))
                .unwrap_or(false);
            if !matches {
                return false;
            }
        }

        self.group.is_some() || !self.labels.is_empty() || self.name.is_some()
    }

    pub fn describe(&self) -> String {
        if self.all {
            return "all".to_string();
        }
        let mut parts = Vec::new();
        if let Some(groups) = &self.group {
            parts.push(format!("group={}", groups.join(",")));
        }
        if !self.labels.is_empty() {
            let mut labels: Vec<String> = self
                .labels
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect();
            labels.sort();
            parts.push(format!("labels[{}]", labels.join(",")));
        }
        if let Some(name) = &self.name {
            parts.push(format!("name={name}"));
        }
        if parts.is_empty() {
            "empty".to_string()
        } else {
            parts.join(" ")
        }
    }
}

/// Concrete resource the authorization decision is evaluated against.
#[derive(Debug, Clone, Default)]
pub struct HostResource {
    pub name: String,
    pub group: Option<String>,
    pub labels: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct Grant {
    pub id: String,
    pub resource_type: String,
    pub selector: Selector,
    pub actions: Vec<String>,
    pub require_approval: bool,
}

#[derive(Debug, Clone)]
pub struct Role {
    pub id: String,
    pub name: String,
    pub builtin: bool,
    pub grants: Vec<Grant>,
}

/// How a principal proved its identity.
///
/// The legacy group / superadmin fallback is a compatibility shim for API keys
/// created before the role model existed: an unmaterialised name with no group
/// is treated as a superadmin key. That inference is only sound for API keys,
/// which this server minted itself and recorded in `api_keys`. An OAuth subject
/// is named by the identity provider, has no `api_keys` row, and must never
/// reach that fallback — otherwise any user the IdP can authenticate would
/// become a superadmin. OAuth principals are therefore default-deny until an
/// operator binds a role to them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PrincipalKind {
    /// A server-minted API key (the only kind today).
    #[default]
    ApiKey,
    /// An OAuth access token subject (`sub`). Never eligible for legacy fallback.
    OAuth,
}

impl PrincipalKind {
    /// Value stored in `principals.kind`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::OAuth => "oauth",
        }
    }

    /// True when an unmaterialised principal of this kind may fall back to the
    /// pre-P0 group rules. Only API keys may.
    pub fn allows_legacy_fallback(self) -> bool {
        matches!(self, Self::ApiKey)
    }
}

/// One row of `principal list`. `name` is the authorization key (an API key
/// name, or an IdP `sub`); `display_name` is a label for humans and may be absent
/// until the subject has made an authenticated call.
#[derive(Debug, Clone)]
pub struct PrincipalInfo {
    pub name: String,
    pub kind: String,
    pub display_name: Option<String>,
    pub created_at: String,
    pub roles: Vec<String>,
    /// API-key group (`api_keys.group_name`). `None` for OAuth subjects, whose
    /// powers come only from explicit bindings.
    pub group: Option<String>,
    /// `active` / `revoked` for API keys; `None` when the credential state is
    /// not tracked here (OAuth tokens expire on their own).
    pub status: Option<String>,
    /// True when the roles shown are the pre-P0 legacy fallback rather than an
    /// explicit binding — the key has not been materialised in `principals` yet.
    pub legacy_fallback: bool,
}

#[derive(Debug, Clone, Default)]
pub struct PolicySnapshot {
    pub revision: u64,
    pub roles: HashMap<String, Role>,
    /// Principal name → role names.
    pub bindings: HashMap<String, Vec<String>>,
    /// Principals that have been materialised. A name absent here still falls
    /// back to the legacy group rules — but only for [`PrincipalKind::ApiKey`].
    pub known_principals: HashSet<String>,
    /// Principal name → the kind recorded for it. `name` is UNIQUE across kinds,
    /// so a decision must confirm the caller authenticated as the kind that owns
    /// the row: the write-side guard alone would leave a row that predates it
    /// (or a hand-edited db) able to lend one kind's bindings to the other.
    pub principal_kinds: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct PolicyMatch {
    pub role: String,
    pub grant_id: String,
    pub selector: String,
    pub require_approval: bool,
}

#[derive(Debug, Clone)]
pub struct PolicyDecision {
    pub allowed: bool,
    pub require_approval: bool,
    pub capability: String,
    pub matched: Vec<PolicyMatch>,
    pub reason: String,
}

pub struct PolicyStore {
    db: Mutex<Connection>,
    snapshot: RwLock<Arc<PolicySnapshot>>,
    /// Unix millis of the last revision probe. Bounds the DB read rate to one
    /// per second even when a batch call checks many hosts.
    last_check_ms: AtomicU64,
}

impl PolicyStore {
    pub fn open(path: &Path) -> Result<Arc<Self>> {
        let conn = Connection::open(path)
            .with_context(|| format!("open policy db: {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Policy rows reveal the whole authorization graph; keep the DB
            // owner-only even when the CLI creates it under a permissive umask.
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(POLICY_SCHEMA)
            .context("create policy schema")?;
        // Display-only label for OAuth subjects, whose `name` is an opaque IdP
        // `sub`. Kept out of the audit hash chain (that covers audit_events, not
        // principals), so a plain ADD COLUMN is safe on an existing database.
        let _ = conn.execute_batch("ALTER TABLE principals ADD COLUMN display_name TEXT;");
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;

        seed_builtin_roles(&conn)?;
        migrate_legacy(&conn)?;

        let snapshot = load_snapshot(&conn).context("load policy snapshot")?;
        Ok(Arc::new(Self {
            db: Mutex::new(conn),
            snapshot: RwLock::new(Arc::new(snapshot)),
            last_check_ms: AtomicU64::new(0),
        }))
    }

    pub fn snapshot(&self) -> Arc<PolicySnapshot> {
        self.maybe_reload();
        self.snapshot.read().clone()
    }

    /// Reload the snapshot. On failure the previous snapshot is kept.
    pub fn reload(&self) -> Result<u64> {
        let conn = self.db.lock();
        let snapshot = load_snapshot(&conn)?;
        let revision = snapshot.revision;
        drop(conn);
        *self.snapshot.write() = Arc::new(snapshot);
        Ok(revision)
    }

    fn maybe_reload(&self) {
        // Policy changes are rare; probing the revision counter on every host
        // of a batch call would serialize all tool calls on the DB mutex.
        let now = unix_millis();
        let last = self.last_check_ms.load(Ordering::Relaxed);
        if now.saturating_sub(last) < 1000 {
            return;
        }
        if self
            .last_check_ms
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            // Another thread is already probing; use the current snapshot.
            return;
        }

        let db_revision = {
            let conn = self.db.lock();
            read_revision(&conn).unwrap_or(0)
        };
        let snapshot_revision = self.snapshot.read().revision;
        if db_revision != snapshot_revision {
            if let Err(error) = self.reload() {
                // Fail closed: keep serving the previous snapshot.
                tracing::error!("policy reload failed; keeping previous snapshot: {error:#}");
            }
        }
    }

    /// Evaluate one capability for an API-key principal.
    ///
    /// Unmaterialised names fall back to the pre-P0 group rules; see
    /// [`Self::check_as`] for why that is API-key-only.
    pub fn check(
        &self,
        principal: &str,
        group_hint: Option<&str>,
        capability: Capability,
        host: Option<&HostResource>,
    ) -> PolicyDecision {
        self.check_as(
            PrincipalKind::ApiKey,
            principal,
            group_hint,
            capability,
            host,
        )
    }

    /// Evaluate one capability, stating how the principal authenticated.
    ///
    /// Only [`PrincipalKind::ApiKey`] may reach the legacy group fallback. An
    /// OAuth subject with no role binding is denied, never treated as a
    /// superadmin.
    pub fn check_as(
        &self,
        kind: PrincipalKind,
        principal: &str,
        group_hint: Option<&str>,
        capability: Capability,
        host: Option<&HostResource>,
    ) -> PolicyDecision {
        let snapshot = self.snapshot();
        let cap = capability.as_str();

        if let Some(denial) = kind_mismatch_denial(&snapshot, kind, principal, cap) {
            return denial;
        }

        let role_names: Vec<String> = match snapshot.bindings.get(principal) {
            Some(roles) if !roles.is_empty() => roles.clone(),
            Some(_) => {
                // Materialised principal with no bindings: default deny.
                return PolicyDecision {
                    allowed: false,
                    require_approval: false,
                    capability: cap.to_string(),
                    matched: Vec::new(),
                    reason: format!("principal '{principal}' has no role bindings"),
                };
            }
            None if snapshot.known_principals.contains(principal) => {
                return PolicyDecision {
                    allowed: false,
                    require_approval: false,
                    capability: cap.to_string(),
                    matched: Vec::new(),
                    reason: format!("principal '{principal}' has no role bindings"),
                };
            }
            None if !kind.allows_legacy_fallback() => {
                return PolicyDecision {
                    allowed: false,
                    require_approval: false,
                    capability: cap.to_string(),
                    matched: Vec::new(),
                    reason: format!(
                        "{} principal '{principal}' has no role bindings; \
                         bind a role before it can act",
                        kind.as_str()
                    ),
                };
            }
            None => return legacy_fallback(principal, group_hint, capability, host),
        };

        let mut matched = Vec::new();
        for role_name in &role_names {
            let Some(role) = snapshot.roles.get(role_name) else {
                continue;
            };
            for grant in &role.grants {
                if !grant.actions.iter().any(|action| action == cap) {
                    continue;
                }
                if !grant.selector.matches(host) {
                    continue;
                }
                // A host-less global capability (reload_config) has no target
                // for a group selector to match; requiring `all` prevents a
                // "prod-scoped" grant from silently authorizing it everywhere.
                if host.is_none() && capability.is_global_only() && !grant.selector.all {
                    continue;
                }
                matched.push(PolicyMatch {
                    role: role.name.clone(),
                    grant_id: grant.id.clone(),
                    selector: grant.selector.describe(),
                    require_approval: grant.require_approval,
                });
            }
        }

        if matched.is_empty() {
            PolicyDecision {
                allowed: false,
                require_approval: false,
                capability: cap.to_string(),
                matched,
                reason: format!(
                    "no grant for '{cap}' on {} (roles: {})",
                    host.map(|h| h.name.as_str()).unwrap_or("(no host)"),
                    if role_names.is_empty() {
                        "none".to_string()
                    } else {
                        role_names.join(",")
                    }
                ),
            }
        } else {
            PolicyDecision {
                allowed: true,
                require_approval: matched.iter().any(|m| m.require_approval),
                capability: cap.to_string(),
                matched,
                reason: String::new(),
            }
        }
    }

    // ── management (server CLI) ─────────────────────────────────────

    pub fn grant(
        &self,
        role_name: &str,
        resource_type: &str,
        selector: &Selector,
        actions: &[Capability],
        require_approval: bool,
    ) -> Result<bool> {
        if actions.is_empty() {
            anyhow::bail!("--actions must list at least one capability");
        }
        if !matches!(
            resource_type,
            "host" | "global" | "command" | "file" | "session" | "recording" | "audit" | "policy"
        ) {
            anyhow::bail!("unknown resource type '{resource_type}'");
        }

        let selector_json = serde_json::to_string(selector)?;
        // 规范化：actions 去重 + 排序后序列化。upsert 匹配按「集合」而非传入顺序，
        // 否则同一组 capability 换个顺序就会插入重复 grant（历史缺陷：prod 写类
        // grant 因顺序不同产生两条，旧的带 require_approval 无法被覆盖）。
        let mut normalized: Vec<&str> = actions.iter().map(|c| c.as_str()).collect();
        normalized.sort_unstable();
        normalized.dedup();
        let actions_json = serde_json::to_string(&normalized)?;

        let conn = self.db.lock();
        let role_id = ensure_role(&conn, role_name, false)?;
        let builtin: bool = conn.query_row(
            "SELECT builtin FROM roles WHERE id = ?1",
            params![role_id],
            |row| row.get::<_, i64>(0),
        )? != 0;
        if builtin
            && (role_name.starts_with(LEGACY_GROUP_PREFIX) || role_name == LEGACY_SUPERADMIN_ROLE)
        {
            anyhow::bail!(
                "'{role_name}' is managed by the legacy migration and cannot be edited; bind keys to a normal role instead"
            );
        }

        // 按 role+resource+selector 取候选，在 Rust 侧按「规范化集合」比较 actions，
        // 兼容库里历史未排序的 actions_json（顺序不同但集合相同 → 命中同一条）。
        let mut stmt = conn.prepare(
            "SELECT id, actions_json FROM grants
             WHERE role_id = ?1 AND resource_type = ?2 AND selector_json = ?3",
        )?;
        let candidates = stmt
            .query_map(params![role_id, resource_type, selector_json], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        drop(stmt);
        let existing: Option<String> = candidates
            .into_iter()
            .find(|(_, stored)| {
                serde_json::from_str::<Vec<String>>(stored)
                    .map(|mut v| {
                        v.sort_unstable();
                        v.dedup();
                        v.iter().map(|s| s.as_str()).collect::<Vec<_>>() == normalized
                    })
                    .unwrap_or(false)
            })
            .map(|(id, _)| id);

        let created = match existing {
            Some(id) if id.starts_with("builtin:") => {
                anyhow::bail!(
                    "grant '{id}' is builtin and cannot be edited; grant the capability on another role and bind the key to it"
                );
            }
            Some(id) => {
                // 同时把 actions_json 收敛为规范化形式，逐步消除历史顺序差异。
                conn.execute(
                    "UPDATE grants SET require_approval = ?1, actions_json = ?2 WHERE id = ?3",
                    params![i64::from(require_approval), actions_json, id],
                )?;
                false
            }
            None => {
                conn.execute(
                    "INSERT INTO grants
                     (id, role_id, resource_type, selector_json, actions_json, require_approval)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        uuid::Uuid::new_v4().to_string(),
                        role_id,
                        resource_type,
                        selector_json,
                        actions_json,
                        i64::from(require_approval)
                    ],
                )?;
                true
            }
        };

        bump_revision(&conn)?;
        drop(conn);
        self.reload()?;
        Ok(created)
    }

    /// 删除一条 grant（按 id）。内置 grant（`builtin:*`）不可删。
    /// 返回是否确实删除（id 不存在返回 false）。写审计与热加载由调用方负责。
    pub fn revoke_grant(&self, grant_id: &str) -> Result<bool> {
        if grant_id.starts_with("builtin:") {
            anyhow::bail!("grant '{grant_id}' is builtin and cannot be revoked");
        }
        let conn = self.db.lock();
        let removed = conn.execute("DELETE FROM grants WHERE id = ?1", params![grant_id])?;
        if removed > 0 {
            bump_revision(&conn)?;
        }
        drop(conn);
        self.reload()?;
        Ok(removed > 0)
    }

    pub fn bind(&self, principal_name: &str, role_name: &str) -> Result<bool> {
        self.bind_as(PrincipalKind::ApiKey, principal_name, role_name)
    }

    /// Bind a role to a principal of the given kind.
    ///
    /// An API key must already exist (`agent add`). An OAuth subject is
    /// materialised on demand: the IdP owns the identity, so there is nothing
    /// for this server to create beforehand — but until a role is bound it is
    /// denied, never treated as a legacy superadmin.
    pub fn bind_as(
        &self,
        kind: PrincipalKind,
        principal_name: &str,
        role_name: &str,
    ) -> Result<bool> {
        let conn = self.db.lock();
        let principal_id = match kind {
            PrincipalKind::ApiKey => ensure_principal(&conn, principal_name)?.ok_or_else(|| {
                anyhow::anyhow!(
                    "unknown key '{principal_name}': create it with `clum-mcp agent add` first"
                )
            })?,
            PrincipalKind::OAuth => insert_principal_of_kind(&conn, principal_name, kind)?
                .ok_or_else(|| anyhow::anyhow!("could not materialise OAuth subject"))?,
        };
        let role_id: Option<String> = conn
            .query_row(
                "SELECT id FROM roles WHERE name = ?1",
                params![role_name],
                |row| row.get(0),
            )
            .optional()?;
        let role_id = role_id
            .ok_or_else(|| anyhow::anyhow!("unknown role '{role_name}' (grant to it first)"))?;

        let changed = conn.execute(
            "INSERT OR IGNORE INTO bindings (principal_id, role_id) VALUES (?1, ?2)",
            params![principal_id, role_id],
        )?;
        bump_revision(&conn)?;
        drop(conn);
        self.reload()?;
        Ok(changed > 0)
    }

    /// Record the human-readable label an IdP reported for this subject.
    ///
    /// Display only — authorization always keys on `name` (the signed, stable
    /// `sub`). A label may change when the person's email or username changes,
    /// so it must never become the identity key. Creates the principal row when
    /// the subject has authenticated but has no role binding yet, which is what
    /// makes `principal list` useful before any grant exists.
    ///
    /// OAuth only: the IdP owns the label and re-reports it on every request.
    /// An operator-set label goes through [`Self::set_display_name`] instead,
    /// which this path must never overwrite.
    /// Returns the previous label when it actually changed, so the caller can
    /// record the change in the audit chain.
    ///
    /// The WHO column of `audit query` resolves labels from `principals` at read
    /// time, so a renamed account makes historical rows show the *current*
    /// label. `agent_name` (the stable key) is chain evidence, but an OAuth `sub`
    /// is opaque — without a recorded rename the old attribution is unrecoverable.
    /// An operator's `set-display` already logs; an IdP-side rename must too.
    pub fn note_display_name(
        &self,
        kind: PrincipalKind,
        principal_name: &str,
        display_name: &str,
    ) -> Result<Option<Option<String>>> {
        if display_name.is_empty() || display_name == principal_name {
            return Ok(None);
        }
        let conn = self.db.lock();
        let id = match insert_principal_of_kind(&conn, principal_name, kind)? {
            Some(id) => id,
            None => return Ok(None),
        };
        // Only write when it actually changed: this runs on every request, and
        // bumping the revision each time would force a snapshot reload per call.
        let current: Option<String> = conn
            .query_row(
                "SELECT display_name FROM principals WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        if current.as_deref() == Some(display_name) {
            return Ok(None);
        }
        conn.execute(
            "UPDATE principals SET display_name = ?1 WHERE id = ?2",
            params![display_name, id],
        )?;
        bump_revision(&conn)?;
        drop(conn);
        self.reload()?;
        Ok(Some(current))
    }

    /// Set an operator-chosen label, for either kind of principal.
    ///
    /// Separate from [`Self::note_display_name`] on purpose: that one records
    /// what the IdP reports and runs on every authenticated request, so it must
    /// stay idempotent and must never be the path an operator's label goes
    /// through — the next request would overwrite it. An API key must already
    /// exist (`agent add`); an OAuth subject is materialised on demand, exactly
    /// as `bind_as` does, so a label can be set before the person's first login.
    ///
    /// Display only: authorization keeps keying on `name`.
    pub fn set_display_name(
        &self,
        kind: PrincipalKind,
        principal_name: &str,
        display_name: &str,
    ) -> Result<()> {
        let display_name = display_name.trim();
        if display_name.is_empty() {
            anyhow::bail!("display name must not be empty");
        }
        let conn = self.db.lock();
        let id = match kind {
            PrincipalKind::ApiKey => ensure_principal(&conn, principal_name)?.ok_or_else(|| {
                anyhow::anyhow!(
                    "unknown key '{principal_name}': create it with `clum-mcp agent add` first"
                )
            })?,
            PrincipalKind::OAuth => insert_principal_of_kind(&conn, principal_name, kind)?
                .ok_or_else(|| anyhow::anyhow!("could not materialise OAuth subject"))?,
        };
        conn.execute(
            "UPDATE principals SET display_name = ?1 WHERE id = ?2",
            params![display_name, id],
        )?;
        bump_revision(&conn)?;
        drop(conn);
        self.reload()?;
        Ok(())
    }

    /// Resolve a display label back to the principal it belongs to.
    ///
    /// Errors on ambiguity rather than guessing: two IdP accounts can share a
    /// label (e.g. the same email in different realms), and binding the wrong
    /// one would grant access to the wrong person.
    ///
    /// `kind` narrows the search. Labels are not unique across kinds — an
    /// operator may label a key with the same string an IdP reports. Resolving
    /// without it would hand an API key name to `bind-oauth`, which then fails
    /// on the kind collision and tells the operator to rename the key, when the
    /// real mistake was using a label that belongs to the other kind.
    /// `None` searches both kinds (operator lookups).
    pub fn resolve_display_name(
        &self,
        kind: Option<PrincipalKind>,
        display_name: &str,
    ) -> Result<String> {
        let conn = self.db.lock();
        let (sql, bind_kind) = match kind {
            Some(kind) => (
                "SELECT name FROM principals WHERE display_name = ?1 AND kind = ?2 ORDER BY name",
                Some(kind.as_str().to_string()),
            ),
            None => (
                "SELECT name FROM principals WHERE display_name = ?1 ORDER BY name",
                None,
            ),
        };
        let mut stmt = conn.prepare(sql)?;
        let names: Vec<String> = match &bind_kind {
            Some(kind) => stmt
                .query_map(params![display_name, kind], |row| row.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?,
            None => stmt
                .query_map(params![display_name], |row| row.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?,
        };
        let of_kind = kind.map(|k| format!("{} ", k.as_str())).unwrap_or_default();
        match names.len() {
            0 => anyhow::bail!(
                "no {of_kind}principal has display name '{display_name}' — an OAuth label is \
                 recorded on its first authenticated call, an API key label is set with \
                 `principal set-display`; see `clum-mcp principal list`"
            ),
            1 => Ok(names.into_iter().next().expect("len checked")),
            _ => anyhow::bail!(
                "display name '{display_name}' matches {} {of_kind}subjects ({}); bind by --subject",
                names.len(),
                names.join(", ")
            ),
        }
    }

    /// Every principal with its label, credential state and effective roles —
    /// the single place to answer "who is this, and what may it do".
    ///
    /// Includes API keys that were never materialised in `principals`: they are
    /// still usable through the legacy fallback, so hiding them would make the
    /// listing lie about who has access. Their roles are marked as fallback.
    /// Human-readable label for one principal (OAuth email / operator-set
    /// label). `None` when unknown or unset — callers fall back to the raw
    /// name. Cheap single-row lookup for display paths (approval prompt).
    pub fn display_label(&self, principal_name: &str) -> Option<String> {
        let conn = self.db.lock();
        conn.query_row(
            "SELECT display_name FROM principals WHERE name = ?1",
            params![principal_name],
            |row| row.get::<_, Option<String>>(0),
        )
        .ok()
        .flatten()
        .filter(|label| !label.is_empty() && label != principal_name)
    }

    pub fn list_principals(&self) -> Result<Vec<PrincipalInfo>> {
        let snapshot = self.snapshot();
        let conn = self.db.lock();
        let mut stmt = conn.prepare(
            "SELECT name, kind, display_name, created_at FROM principals ORDER BY kind, name",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok(PrincipalInfo {
                    name: row.get(0)?,
                    kind: row.get(1)?,
                    display_name: row.get(2)?,
                    created_at: row.get(3)?,
                    roles: Vec::new(),
                    group: None,
                    status: None,
                    legacy_fallback: false,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        drop(stmt);

        // Credential state lives in `api_keys`; join it in rather than making
        // the operator cross-reference two listings.
        let keys = api_key_states(&conn)?;
        let mut out: Vec<PrincipalInfo> = rows
            .into_iter()
            .map(|mut p| {
                p.roles = snapshot.bindings.get(&p.name).cloned().unwrap_or_default();
                // Only an API key row may supply credential state. A name can
                // exist in both tables (an IdP subject named like a key), and
                // borrowing the key's group would misreport the OAuth subject.
                if p.kind == PrincipalKind::ApiKey.as_str() {
                    if let Some(key) = keys.get(&p.name) {
                        p.group = key.group.clone();
                        p.status = Some(key.status());
                    }
                }
                p
            })
            .collect();

        let known: HashSet<String> = out.iter().map(|p| p.name.clone()).collect();
        for (name, key) in &keys {
            if known.contains(name) {
                continue;
            }
            // Same derivation as `migrate_legacy`, so the listing shows the
            // role the key would get on its next materialisation.
            let role = match &key.group {
                Some(group) => format!("{LEGACY_GROUP_PREFIX}{group}"),
                None => LEGACY_SUPERADMIN_ROLE.to_string(),
            };
            out.push(PrincipalInfo {
                name: name.clone(),
                kind: PrincipalKind::ApiKey.as_str().to_string(),
                display_name: None,
                created_at: key.created_at.clone(),
                roles: vec![role],
                group: key.group.clone(),
                status: Some(key.status()),
                legacy_fallback: true,
            });
        }
        out.sort_by(|a, b| (&a.kind, &a.name).cmp(&(&b.kind, &b.name)));
        Ok(out)
    }

    /// Remove an API key's role binding.
    pub fn unbind(&self, principal_name: &str, role_name: &str) -> Result<bool> {
        self.unbind_as(PrincipalKind::ApiKey, principal_name, role_name)
    }

    /// Remove a role binding, stating which kind of principal it belongs to.
    ///
    /// Kind-checked like `bind_as`: the name may belong to the other kind, and
    /// unbinding it here would silently revoke that principal's access while
    /// reporting success on an operation aimed at something else.
    pub fn unbind_as(
        &self,
        kind: PrincipalKind,
        principal_name: &str,
        role_name: &str,
    ) -> Result<bool> {
        let conn = self.db.lock();
        let principal_id: Option<String> = conn
            .query_row(
                "SELECT id, kind FROM principals WHERE name = ?1",
                params![principal_name],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?
            .map(|(id, existing)| {
                refuse_kind_collision(principal_name, kind, &existing).map(|_| id)
            })
            .transpose()?;
        let Some(principal_id) = principal_id else {
            return Ok(false);
        };
        let role_id: Option<String> = conn
            .query_row(
                "SELECT id FROM roles WHERE name = ?1",
                params![role_name],
                |row| row.get(0),
            )
            .optional()?;
        let Some(role_id) = role_id else {
            return Ok(false);
        };
        let changed = conn.execute(
            "DELETE FROM bindings WHERE principal_id = ?1 AND role_id = ?2",
            params![principal_id, role_id],
        )?;
        bump_revision(&conn)?;
        drop(conn);
        self.reload()?;
        Ok(changed > 0)
    }

    pub fn list_roles(&self) -> Vec<Role> {
        let mut roles: Vec<Role> = self.snapshot().roles.values().cloned().collect();
        roles.sort_by(|a, b| a.name.cmp(&b.name));
        roles
    }

    pub fn list_bindings(&self) -> Vec<(String, String)> {
        let snapshot = self.snapshot();
        let mut bindings: Vec<(String, String)> = snapshot
            .bindings
            .iter()
            .flat_map(|(principal, roles)| {
                roles
                    .iter()
                    .map(move |role| (principal.clone(), role.clone()))
            })
            .collect();
        bindings.sort();
        bindings
    }

    /// True when a grant with `selector.all` authorizes the capability.
    /// Host-less tools use this to avoid restricting superadmin/admin to the
    /// currently registered host set (recordings may outlive host entries).
    ///
    /// The "no group means legacy superadmin" inference is API-key-only; an
    /// OAuth subject needs an explicit `all` grant.
    pub fn allows_all_as(
        &self,
        kind: PrincipalKind,
        principal: &str,
        group_hint: Option<&str>,
        capability: Capability,
    ) -> bool {
        let snapshot = self.snapshot();
        let cap = capability.as_str();
        if kind_mismatch_denial(&snapshot, kind, principal, cap).is_some() {
            return false;
        }
        let role_names: Vec<String> = match snapshot.bindings.get(principal) {
            Some(roles) if !roles.is_empty() => roles.clone(),
            Some(_) => return false,
            None if snapshot.known_principals.contains(principal) => return false,
            None if !kind.allows_legacy_fallback() => return false,
            // Legacy superadmin (no group) is unrestricted.
            None => return group_hint.is_none(),
        };
        role_names.iter().any(|role_name| {
            snapshot.roles.get(role_name).is_some_and(|role| {
                role.grants
                    .iter()
                    .any(|grant| grant.selector.all && grant.actions.iter().any(|a| a == cap))
            })
        })
    }

    /// Group of an API key, for `policy explain` and legacy fallback display.
    pub fn principal_group(&self, name: &str) -> Option<String> {
        let conn = self.db.lock();
        if !table_exists(&conn, "api_keys").ok()? {
            return None;
        }
        let group: Option<Option<String>> = conn
            .query_row(
                "SELECT group_name FROM api_keys WHERE name = ?1
                 ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params![name],
                |row| row.get(0),
            )
            .optional()
            .ok()?;
        group.flatten()
    }
}

/// Deny when the row for `principal` belongs to a different kind than the
/// caller authenticated as.
///
/// Defence in depth. `bind_as` / `unbind_as` / `insert_principal_of_kind` all
/// refuse to create such a row, but a row that predates those guards (or a
/// hand-edited database) would otherwise let one kind wield the other's
/// bindings — verified: an OAuth caller named like a superadmin key gained
/// `command:exec`. Fail closed rather than trust the write path alone.
fn kind_mismatch_denial(
    snapshot: &PolicySnapshot,
    kind: PrincipalKind,
    principal: &str,
    cap: &str,
) -> Option<PolicyDecision> {
    let recorded = snapshot.principal_kinds.get(principal)?;
    if recorded == kind.as_str() {
        return None;
    }
    tracing::error!(
        principal,
        recorded_kind = recorded.as_str(),
        caller_kind = kind.as_str(),
        "principal kind mismatch — denying; the policy database has a row owned by \
         another credential kind"
    );
    Some(PolicyDecision {
        allowed: false,
        require_approval: false,
        capability: cap.to_string(),
        matched: Vec::new(),
        reason: format!(
            "principal '{principal}' is recorded as {recorded}, but this call authenticated as {}",
            kind.as_str()
        ),
    })
}

/// Pre-P0 rules for a principal that has not been materialised yet.
fn legacy_fallback(
    principal: &str,
    group_hint: Option<&str>,
    capability: Capability,
    host: Option<&HostResource>,
) -> PolicyDecision {
    let cap = capability.as_str();
    match group_hint {
        Some(group) => {
            let allowed = crate::capability::legacy_group_actions().contains(&capability)
                && host.is_none_or(|host| host.group.as_deref() == Some(group));
            PolicyDecision {
                allowed,
                require_approval: false,
                capability: cap.to_string(),
                matched: if allowed {
                    vec![PolicyMatch {
                        role: format!("{LEGACY_GROUP_PREFIX}{group}"),
                        grant_id: "(legacy fallback)".to_string(),
                        selector: format!("group={group}"),
                        require_approval: false,
                    }]
                } else {
                    Vec::new()
                },
                reason: if allowed {
                    format!("legacy fallback: principal '{principal}' is in group '{group}'")
                } else {
                    format!(
                        "'{cap}' is not available to group-scoped legacy key '{principal}' (group {group})"
                    )
                },
            }
        }
        None => {
            let allowed = crate::capability::legacy_superadmin_actions().contains(&capability);
            PolicyDecision {
                allowed,
                require_approval: false,
                capability: cap.to_string(),
                matched: if allowed {
                    vec![PolicyMatch {
                        role: LEGACY_SUPERADMIN_ROLE.to_string(),
                        grant_id: "(legacy fallback)".to_string(),
                        selector: "all".to_string(),
                        require_approval: false,
                    }]
                } else {
                    Vec::new()
                },
                reason: if allowed {
                    format!("legacy fallback: '{principal}' is a superadmin key")
                } else {
                    format!("'{cap}' is not available to legacy superadmin key '{principal}'")
                },
            }
        }
    }
}

fn ensure_role(conn: &Connection, name: &str, builtin: bool) -> Result<String> {
    if let Some(id) = conn
        .query_row(
            "SELECT id FROM roles WHERE name = ?1",
            params![name],
            |row| row.get::<_, String>(0),
        )
        .optional()?
    {
        return Ok(id);
    }
    let id = uuid::Uuid::new_v4().to_string();
    conn.execute(
        "INSERT INTO roles (id, name, builtin, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![
            id,
            name,
            i64::from(builtin),
            chrono::Utc::now().to_rfc3339()
        ],
    )?;
    Ok(id)
}

/// Materialise a principal from `api_keys`. Returns `None` when the key does
/// not exist (or the table has not been created yet).
fn ensure_principal(conn: &Connection, name: &str) -> Result<Option<String>> {
    if let Some((id, kind)) = conn
        .query_row(
            "SELECT id, kind FROM principals WHERE name = ?1",
            params![name],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?
    {
        // Checked here too: this early return is the path most callers take, so
        // guarding only the INSERT would leave the collision reachable.
        refuse_kind_collision(name, PrincipalKind::ApiKey, &kind)?;
        return Ok(Some(id));
    }
    if !table_exists(conn, "api_keys")? {
        return Ok(None);
    }
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM api_keys WHERE name = ?1)",
        params![name],
        |row| row.get::<_, i64>(0),
    )? != 0;
    if !exists {
        return Ok(None);
    }
    insert_principal(conn, name)
}

fn insert_principal(conn: &Connection, name: &str) -> Result<Option<String>> {
    insert_principal_of_kind(conn, name, PrincipalKind::ApiKey)
}

fn insert_principal_of_kind(
    conn: &Connection,
    name: &str,
    kind: PrincipalKind,
) -> Result<Option<String>> {
    let id = uuid::Uuid::new_v4().to_string();
    let changed = conn.execute(
        "INSERT OR IGNORE INTO principals (id, kind, name, status, created_at)
         VALUES (?1, ?2, ?3, 'active', ?4)",
        params![id, kind.as_str(), name, chrono::Utc::now().to_rfc3339()],
    )?;
    if changed == 0 {
        let (existing_id, existing_kind): (String, String) = conn.query_row(
            "SELECT id, kind FROM principals WHERE name = ?1",
            params![name],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        refuse_kind_collision(name, kind, &existing_kind)?;
        return Ok(Some(existing_id));
    }
    Ok(Some(id))
}

/// Credential state of an API key, as shown alongside its principal row.
struct KeyState {
    group: Option<String>,
    revoked: bool,
    created_at: String,
}

impl KeyState {
    fn status(&self) -> String {
        if self.revoked { "revoked" } else { "active" }.to_string()
    }
}

/// Latest credential state per API key name. `rotate` keeps old rows around, so
/// the newest row is the one in use — the same "later rows win" rule
/// `migrate_legacy` applies.
fn api_key_states(conn: &Connection) -> Result<HashMap<String, KeyState>> {
    let mut states = HashMap::new();
    if !table_exists(conn, "api_keys")? {
        return Ok(states);
    }
    let mut stmt = conn.prepare(
        "SELECT name, group_name, revoked_at, created_at FROM api_keys
         ORDER BY created_at ASC, rowid ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            KeyState {
                group: row.get::<_, Option<String>>(1)?.filter(|g| !g.is_empty()),
                revoked: row.get::<_, Option<String>>(2)?.is_some(),
                created_at: row.get(3)?,
            },
        ))
    })?;
    for row in rows {
        let (name, state) = row?;
        states.insert(name, state);
    }
    Ok(states)
}

/// `principals.name` is UNIQUE across kinds, and the policy snapshot indexes
/// bindings by name alone. An operation aimed at one kind must therefore never
/// touch a name owned by the other: an IdP that names subjects after usernames
/// could mint `sub: "root"` and inherit the API key's bindings, and
/// `role unbind --key <name>` could silently revoke an OAuth subject's access.
fn refuse_kind_collision(name: &str, want: PrincipalKind, existing: &str) -> Result<()> {
    if existing != want.as_str() {
        let remedy = match want {
            PrincipalKind::ApiKey => "use `role …-oauth` for an OAuth subject",
            PrincipalKind::OAuth => "use `role bind --key` / `agent …` for an API key",
        };
        anyhow::bail!(
            "principal '{name}' is a {existing} principal, not {} — they would share role \
             bindings; {remedy}. See `clum-mcp principal list`",
            want.as_str()
        );
    }
    Ok(())
}

/// Seed the three documented builtin roles. `admin` carries a global grant;
/// `operator` / `readonly` start empty and are scoped by the administrator
/// with `role grant`.
fn seed_builtin_roles(conn: &Connection) -> Result<()> {
    let admin_id = ensure_role(conn, "admin", true)?;
    ensure_role(conn, "operator", true)?;
    ensure_role(conn, "readonly", true)?;

    let actions = serde_json::to_string(
        &crate::capability::admin_actions()
            .iter()
            .map(|capability| capability.as_str())
            .collect::<Vec<_>>(),
    )?;
    let selector = serde_json::to_string(&Selector::global())?;
    conn.execute(
        "INSERT INTO grants
         (id, role_id, resource_type, selector_json, actions_json, require_approval)
         VALUES ('builtin:admin', ?1, 'global', ?2, ?3, 0)
         ON CONFLICT(id) DO UPDATE SET
             resource_type = excluded.resource_type,
             selector_json = excluded.selector_json,
             actions_json = excluded.actions_json",
        params![admin_id, selector, actions],
    )?;
    Ok(())
}

/// Migrate existing API keys:
/// * every distinct key name gets a `principals` row;
/// * a newly materialised key is bound to `legacy-group:<group>` (or
///   `legacy-superadmin` when it has no group);
/// * already-materialised principals are left untouched, so an explicit
///   unbind is never silently restored on restart.
fn migrate_legacy(conn: &Connection) -> Result<()> {
    if !table_exists(conn, "api_keys")? {
        return Ok(());
    }

    let mut stmt =
        conn.prepare("SELECT name, group_name FROM api_keys ORDER BY created_at ASC, rowid ASC")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
    })?;

    // Later rows win: `rotate` keeps old rows around, and the newest key is
    // the one that is actually in use.
    let mut latest: HashMap<String, Option<String>> = HashMap::new();
    for row in rows {
        let (name, group) = row?;
        latest.insert(name, group);
    }
    drop(stmt);

    for (name, group) in latest {
        // Only newly materialised principals get a legacy binding.
        if conn
            .query_row(
                "SELECT 1 FROM principals WHERE name = ?1",
                params![name],
                |_| Ok(()),
            )
            .optional()?
            .is_some()
        {
            continue;
        }
        let Some(principal_id) = insert_principal(conn, &name)? else {
            continue;
        };

        let role_name = match group {
            Some(group) if !group.is_empty() => {
                ensure_legacy_group_role(conn, &group)?;
                format!("{LEGACY_GROUP_PREFIX}{group}")
            }
            _ => {
                ensure_legacy_superadmin_role(conn)?;
                LEGACY_SUPERADMIN_ROLE.to_string()
            }
        };

        let role_id = ensure_role(conn, &role_name, true)?;
        conn.execute(
            "INSERT OR IGNORE INTO bindings (principal_id, role_id) VALUES (?1, ?2)",
            params![principal_id, role_id],
        )?;
    }

    Ok(())
}

fn ensure_legacy_group_role(conn: &Connection, group: &str) -> Result<()> {
    let role_name = format!("{LEGACY_GROUP_PREFIX}{group}");
    let role_id = ensure_role(conn, &role_name, true)?;
    let actions = serde_json::to_string(
        &crate::capability::legacy_group_actions()
            .iter()
            .map(|capability| capability.as_str())
            .collect::<Vec<_>>(),
    )?;
    let selector = serde_json::to_string(&Selector::for_group(group))?;
    conn.execute(
        "INSERT INTO grants
         (id, role_id, resource_type, selector_json, actions_json, require_approval)
         VALUES (?1, ?2, 'host', ?3, ?4, 0)
         ON CONFLICT(id) DO UPDATE SET
             resource_type = excluded.resource_type,
             selector_json = excluded.selector_json,
             actions_json = excluded.actions_json",
        params![
            format!("builtin:legacy-group:{group}"),
            role_id,
            selector,
            actions
        ],
    )?;
    Ok(())
}

fn ensure_legacy_superadmin_role(conn: &Connection) -> Result<()> {
    let role_id = ensure_role(conn, LEGACY_SUPERADMIN_ROLE, true)?;
    let actions = serde_json::to_string(
        &crate::capability::legacy_superadmin_actions()
            .iter()
            .map(|capability| capability.as_str())
            .collect::<Vec<_>>(),
    )?;
    let selector = serde_json::to_string(&Selector::global())?;
    conn.execute(
        "INSERT INTO grants
         (id, role_id, resource_type, selector_json, actions_json, require_approval)
         VALUES ('builtin:legacy-superadmin', ?1, 'global', ?2, ?3, 0)
         ON CONFLICT(id) DO UPDATE SET
             resource_type = excluded.resource_type,
             selector_json = excluded.selector_json,
             actions_json = excluded.actions_json",
        params![role_id, selector, actions],
    )?;
    Ok(())
}

fn load_snapshot(conn: &Connection) -> Result<PolicySnapshot> {
    let revision = read_revision(conn)?;

    let mut roles: HashMap<String, Role> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT id, name, builtin FROM roles ORDER BY name ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok(Role {
                id: row.get(0)?,
                name: row.get(1)?,
                builtin: row.get::<_, i64>(2)? != 0,
                grants: Vec::new(),
            })
        })?;
        for role in rows {
            let role = role?;
            roles.insert(role.name.clone(), role);
        }
    }

    {
        let mut stmt = conn.prepare(
            "SELECT id, role_id, resource_type, selector_json, actions_json, require_approval
             FROM grants ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, i64>(5)? != 0,
            ))
        })?;
        for row in rows {
            let (id, role_id, resource_type, selector_json, actions_json, require_approval) = row?;
            let selector: Selector = serde_json::from_str(&selector_json)
                .with_context(|| format!("parse selector of grant {id}: {selector_json}"))?;
            let actions: Vec<String> = serde_json::from_str(&actions_json)
                .with_context(|| format!("parse actions of grant {id}: {actions_json}"))?;
            for action in &actions {
                if Capability::parse(action).is_none() {
                    anyhow::bail!("grant {id} references unknown capability '{action}'");
                }
            }
            let Some(role) = roles.values_mut().find(|role| role.id == role_id) else {
                continue;
            };
            role.grants.push(Grant {
                id,
                resource_type,
                selector,
                actions,
                require_approval,
            });
        }
    }

    let mut bindings: HashMap<String, Vec<String>> = HashMap::new();
    let mut known_principals = HashSet::new();
    let mut principal_kinds: HashMap<String, String> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT name, kind FROM principals")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (name, kind) = row?;
            known_principals.insert(name.clone());
            principal_kinds.insert(name, kind);
        }
    }
    {
        let mut stmt = conn.prepare(
            "SELECT p.name, r.name
             FROM bindings b
             JOIN principals p ON p.id = b.principal_id
             JOIN roles r ON r.id = b.role_id
             ORDER BY p.name ASC, r.name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (principal, role) = row?;
            bindings.entry(principal).or_default().push(role);
        }
    }

    Ok(PolicySnapshot {
        revision,
        roles,
        bindings,
        known_principals,
        principal_kinds,
    })
}

fn read_revision(conn: &Connection) -> Result<u64> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM policy_meta WHERE key = 'revision'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    Ok(raw.and_then(|value| value.parse().ok()).unwrap_or(0))
}

fn bump_revision(conn: &Connection) -> Result<()> {
    conn.execute(
        "INSERT INTO policy_meta (key, value) VALUES ('revision', '1')
         ON CONFLICT(key) DO UPDATE SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT)",
        [],
    )?;
    Ok(())
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        params![name],
        |row| row.get::<_, i64>(0),
    )? > 0)
}

fn unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(name: &str, group: Option<&str>) -> HostResource {
        HostResource {
            name: name.to_string(),
            group: group.map(str::to_string),
            labels: HashMap::new(),
        }
    }

    fn open_store(keys: &[(&str, Option<&str>)]) -> Arc<PolicyStore> {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE api_keys (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, key_hash TEXT NOT NULL,
                key_prefix TEXT NOT NULL, created_at TEXT NOT NULL,
                expires_at TEXT, revoked_at TEXT, last_used_at TEXT, group_name TEXT
            );",
        )
        .unwrap();
        for (index, (name, group)) in keys.iter().enumerate() {
            conn.execute(
                "INSERT INTO api_keys (id, name, key_hash, key_prefix, created_at, group_name)
                 VALUES (?1, ?2, 'h', 'p', ?3, ?4)",
                params![
                    format!("id{index}"),
                    name,
                    format!("2026-01-01T00:00:{index:02}Z"),
                    group
                ],
            )
            .unwrap();
        }
        conn.execute_batch(POLICY_SCHEMA).unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        seed_builtin_roles(&conn).unwrap();
        migrate_legacy(&conn).unwrap();
        let snapshot = load_snapshot(&conn).unwrap();
        Arc::new(PolicyStore {
            db: Mutex::new(conn),
            snapshot: RwLock::new(Arc::new(snapshot)),
            last_check_ms: AtomicU64::new(0),
        })
    }

    #[test]
    fn legacy_group_key_keeps_old_behaviour() {
        let store = open_store(&[("agent-dev", Some("dev"))]);
        let dev = host("devhost", Some("dev"));
        let prod = host("prodhost", Some("prod"));

        assert!(
            store
                .check(
                    "agent-dev",
                    Some("dev"),
                    Capability::CommandExec,
                    Some(&dev)
                )
                .allowed
        );
        assert!(
            !store
                .check(
                    "agent-dev",
                    Some("dev"),
                    Capability::CommandExec,
                    Some(&prod)
                )
                .allowed
        );
        assert!(
            !store
                .check("agent-dev", Some("dev"), Capability::ConfigReload, None)
                .allowed
        );
        assert!(
            !store
                .check("agent-dev", Some("dev"), Capability::HostAdmin, Some(&dev))
                .allowed
        );
        // No host context keeps the pre-P0 "tool applies its own group filter"
        // behaviour.
        assert!(
            store
                .check("agent-dev", Some("dev"), Capability::HostRead, None)
                .allowed
        );
    }

    #[test]
    fn legacy_superadmin_keeps_old_behaviour() {
        let store = open_store(&[("root", None)]);
        let prod = host("prodhost", Some("prod"));
        assert!(
            store
                .check("root", None, Capability::CommandExec, Some(&prod))
                .allowed
        );
        assert!(
            store
                .check("root", None, Capability::ConfigReload, None)
                .allowed
        );
        assert!(
            !store
                .check("root", None, Capability::PolicyWrite, None)
                .allowed
        );
    }

    #[test]
    fn allows_all_matches_global_grants_only() {
        let store = open_store(&[("root", None), ("agent-dev", Some("dev"))]);
        assert!(store.allows_all_as(PrincipalKind::ApiKey, "root", None, Capability::CommandExec));
        assert!(!store.allows_all_as(
            PrincipalKind::ApiKey,
            "agent-dev",
            Some("dev"),
            Capability::CommandExec
        ));
    }

    #[test]
    fn unbound_principal_is_denied_after_explicit_bind() {
        let store = open_store(&[("agent-dev", Some("dev"))]);
        let dev = host("devhost", Some("dev"));
        assert!(
            store
                .check(
                    "agent-dev",
                    Some("dev"),
                    Capability::CommandExec,
                    Some(&dev)
                )
                .allowed
        );

        // Explicitly bind to an empty role, then unbind: the principal stays
        // materialised, so it must not fall back to legacy allow.
        store
            .grant(
                "empty",
                "host",
                &Selector::for_group("dev"),
                &[Capability::HostRead],
                false,
            )
            .unwrap();
        store.bind("agent-dev", "empty").unwrap();
        store
            .unbind("agent-dev", &format!("{LEGACY_GROUP_PREFIX}dev"))
            .unwrap();
        let decision = store.check(
            "agent-dev",
            Some("dev"),
            Capability::CommandExec,
            Some(&dev),
        );
        assert!(
            !decision.allowed,
            "explicitly unbound principal must be denied"
        );

        // Unbinding the last role leaves an empty binding set: deny all.
        store.unbind("agent-dev", "empty").unwrap();
        assert!(
            !store
                .check("agent-dev", Some("dev"), Capability::HostRead, Some(&dev))
                .allowed
        );
    }

    #[test]
    fn grant_upsert_is_order_insensitive() {
        let store = open_store(&[("agent-x", Some("dev"))]);
        let sel = Selector::for_group("prod");
        // 先以顺序 A 建带 require_approval 的 grant
        let created = store
            .grant(
                "operator",
                "host",
                &sel,
                &[Capability::CommandExec, Capability::FileWrite],
                true,
            )
            .unwrap();
        assert!(created);
        // 再以顺序 B（反序）grant 不带 require_approval —— 必须命中同一条并更新，
        // 而非插入重复 grant（历史缺陷：顺序不同产生两条，旧的审批标记无法覆盖）。
        let created = store
            .grant(
                "operator",
                "host",
                &sel,
                &[Capability::FileWrite, Capability::CommandExec],
                false,
            )
            .unwrap();
        assert!(!created, "反序应更新而非新增");
        let role = store
            .list_roles()
            .into_iter()
            .find(|r| r.name == "operator")
            .unwrap();
        let prod_grants: Vec<_> = role
            .grants
            .iter()
            .filter(|g| g.selector.describe() == "group=prod")
            .collect();
        assert_eq!(prod_grants.len(), 1, "不得产生重复 grant");
        assert!(!prod_grants[0].require_approval, "审批标记应被覆盖为 false");
    }

    #[test]
    fn revoke_grant_removes_custom_and_rejects_builtin() {
        let store = open_store(&[("agent-x", Some("dev"))]);
        store
            .grant(
                "operator",
                "host",
                &Selector::for_group("prod"),
                &[Capability::CommandExec],
                true,
            )
            .unwrap();
        store.bind("agent-x", "operator").unwrap();
        store
            .unbind("agent-x", &format!("{LEGACY_GROUP_PREFIX}dev"))
            .unwrap();
        let prod = host("prodhost", Some("prod"));
        assert!(
            store
                .check("agent-x", Some("dev"), Capability::CommandExec, Some(&prod))
                .allowed
        );
        let grant_id = store
            .list_roles()
            .into_iter()
            .find(|r| r.name == "operator")
            .unwrap()
            .grants[0]
            .id
            .clone();
        // 删除后权限消失
        assert!(store.revoke_grant(&grant_id).unwrap());
        assert!(
            !store
                .check("agent-x", Some("dev"), Capability::CommandExec, Some(&prod))
                .allowed
        );
        // 再删返回 false
        assert!(!store.revoke_grant(&grant_id).unwrap());
        // builtin grant 拒绝删除
        assert!(store.revoke_grant("builtin:admin").is_err());
    }

    #[test]
    fn grant_selector_and_require_approval() {
        let store = open_store(&[("agent-x", Some("dev"))]);
        store
            .grant(
                "operator",
                "host",
                &Selector::for_group("prod"),
                &[Capability::CommandExec],
                true,
            )
            .unwrap();
        store.bind("agent-x", "operator").unwrap();
        store
            .unbind("agent-x", &format!("{LEGACY_GROUP_PREFIX}dev"))
            .unwrap();

        let prod = host("prodhost", Some("prod"));
        let dev = host("devhost", Some("dev"));
        let decision = store.check("agent-x", Some("dev"), Capability::CommandExec, Some(&prod));
        assert!(decision.allowed);
        assert!(decision.require_approval);
        assert!(
            !store
                .check("agent-x", Some("dev"), Capability::CommandExec, Some(&dev))
                .allowed
        );
        assert!(
            !store
                .check("agent-x", Some("dev"), Capability::HostRead, Some(&prod))
                .allowed
        );
    }

    #[test]
    fn selector_matching() {
        let mut labels = HashMap::new();
        labels.insert("env".to_string(), "prod".to_string());
        let selector = Selector {
            group: Some(vec!["dev".to_string(), "staging".to_string()]),
            labels,
            name: Some("web-*".to_string()),
            all: false,
        };

        let mut matching = host("web-01", Some("staging"));
        matching
            .labels
            .insert("env".to_string(), "prod".to_string());
        assert!(selector.matches(Some(&matching)));

        assert!(!selector.matches(Some(&host("db-01", Some("staging")))));
        assert!(!selector.matches(Some(&host("web-01", Some("prod")))));
        assert!(!Selector::default().matches(None));
        assert!(Selector::global().matches(Some(&host("x", None))));
    }

    #[test]
    fn command_read_is_distinct_from_command_exec() {
        let store = open_store(&[("agent-x", Some("dev"))]);
        store
            .grant(
                "operator",
                "host",
                &Selector::for_group("dev"),
                &[Capability::CommandRead],
                false,
            )
            .unwrap();
        store.bind("agent-x", "operator").unwrap();
        store
            .unbind("agent-x", &format!("{LEGACY_GROUP_PREFIX}dev"))
            .unwrap();

        let host = host("devhost", Some("dev"));
        assert!(
            store
                .check("agent-x", Some("dev"), Capability::CommandRead, Some(&host))
                .allowed
        );
        assert!(
            !store
                .check("agent-x", Some("dev"), Capability::CommandExec, Some(&host))
                .allowed
        );
    }

    #[test]
    fn group_scoped_grant_cannot_authorize_global_capability() {
        let store = open_store(&[("agent-x", Some("dev"))]);
        store
            .grant(
                "operator",
                "host",
                &Selector::for_group("dev"),
                &[Capability::ConfigReload],
                false,
            )
            .unwrap();
        store.bind("agent-x", "operator").unwrap();
        store
            .unbind("agent-x", &format!("{LEGACY_GROUP_PREFIX}dev"))
            .unwrap();

        // reload_config has no host context: a group-scoped grant must not
        // authorize it (only an explicit --all grant may).
        assert!(
            !store
                .check("agent-x", Some("dev"), Capability::ConfigReload, None)
                .allowed
        );

        // A global grant does.
        store
            .grant(
                "operator",
                "global",
                &Selector::global(),
                &[Capability::ConfigReload],
                false,
            )
            .unwrap();
        assert!(
            store
                .check("agent-x", Some("dev"), Capability::ConfigReload, None)
                .allowed
        );
    }

    #[test]
    fn reload_failure_keeps_previous_snapshot() {
        let store = open_store(&[("agent-dev", Some("dev"))]);
        {
            let conn = store.db.lock();
            conn.execute(
                "INSERT INTO grants (id, role_id, resource_type, selector_json, actions_json)
                 SELECT 'broken', id, 'host', '{}', '[\"not:a:capability\"]'
                 FROM roles WHERE name = 'operator'",
                [],
            )
            .unwrap();
            bump_revision(&conn).unwrap();
        }
        // maybe_reload fails, but the old snapshot keeps answering.
        let decision = store.check(
            "agent-dev",
            Some("dev"),
            Capability::CommandExec,
            Some(&host("devhost", Some("dev"))),
        );
        assert!(decision.allowed);
    }

    // ── OAuth principals never inherit the API-key legacy fallback ────────
    //
    // The pre-P0 shim treats an unmaterialised name with no group as a
    // superadmin key. That is only sound for keys this server minted. An OAuth
    // `sub` is named by the IdP and has no `api_keys` row, so reaching the shim
    // would make every authenticated IdP user a superadmin.

    #[test]
    fn oauth_subject_without_binding_is_denied_not_superadmin() {
        let store = open_store(&[("root", None)]);
        let prod = host("prodhost", Some("prod"));

        // Same inputs an ungrouped API key would present — and that key IS a
        // superadmin. The kind is the only difference.
        assert!(
            store
                .check("root", None, Capability::CommandExec, Some(&prod))
                .allowed
        );
        for capability in [
            Capability::CommandExec,
            Capability::HostRead,
            Capability::FileWrite,
            Capability::ConfigReload,
        ] {
            let decision = store.check_as(
                PrincipalKind::OAuth,
                "idp-subject-1",
                None,
                capability,
                Some(&prod),
            );
            assert!(!decision.allowed, "{capability} must be denied");
            assert!(!decision.require_approval);
            assert!(decision.matched.is_empty());
            assert!(
                decision.reason.contains("oauth"),
                "reason should name the principal kind: {}",
                decision.reason
            );
        }
    }

    #[test]
    fn oauth_subject_denied_without_host_context_too() {
        let store = open_store(&[("root", None)]);
        // Host-less tools take the `allows_all` path; it must not infer
        // superadmin from "no group" for an OAuth subject either.
        assert!(store.allows_all_as(PrincipalKind::ApiKey, "root", None, Capability::CommandExec));
        assert!(!store.allows_all_as(
            PrincipalKind::OAuth,
            "idp-subject-1",
            None,
            Capability::CommandExec
        ));
        assert!(
            !store
                .check_as(
                    PrincipalKind::OAuth,
                    "idp-subject-1",
                    None,
                    Capability::RecordingRead,
                    None,
                )
                .allowed
        );
    }

    #[test]
    fn oauth_subject_with_group_hint_still_denied() {
        let store = open_store(&[("agent-dev", Some("dev"))]);
        let dev = host("devhost", Some("dev"));
        // A group hint must not grant the legacy group powers to an OAuth
        // subject: only an explicit binding may.
        assert!(
            store
                .check(
                    "agent-dev",
                    Some("dev"),
                    Capability::CommandExec,
                    Some(&dev)
                )
                .allowed
        );
        assert!(
            !store
                .check_as(
                    PrincipalKind::OAuth,
                    "idp-subject-1",
                    Some("dev"),
                    Capability::CommandExec,
                    Some(&dev),
                )
                .allowed
        );
    }

    #[test]
    fn oauth_subject_with_explicit_binding_is_allowed() {
        let store = open_store(&[("root", None)]);
        let dev = host("devhost", Some("dev"));
        let prod = host("prodhost", Some("prod"));

        // Materialise the OAuth subject and bind a scoped role, exactly as the
        // operator CLI will do once the OAuth auth path lands.
        {
            let conn = store.db.lock();
            conn.execute(
                "INSERT INTO principals (id, kind, name, status, created_at)
                 VALUES ('p-oauth', 'oauth', 'idp-subject-1', 'active', '2026-01-01T00:00:00Z')",
                [],
            )
            .unwrap();
        }
        store
            .grant(
                "oauth-operator",
                "host",
                &Selector::for_group("dev"),
                &[Capability::HostRead, Capability::CommandExec],
                false,
            )
            .unwrap();
        {
            let conn = store.db.lock();
            let role_id: String = conn
                .query_row(
                    "SELECT id FROM roles WHERE name = 'oauth-operator'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            conn.execute(
                "INSERT INTO bindings (principal_id, role_id) VALUES ('p-oauth', ?1)",
                params![role_id],
            )
            .unwrap();
            bump_revision(&conn).unwrap();
        }
        store.reload().unwrap();

        assert!(
            store
                .check_as(
                    PrincipalKind::OAuth,
                    "idp-subject-1",
                    None,
                    Capability::CommandExec,
                    Some(&dev),
                )
                .allowed
        );
        // The binding is scoped: another group stays denied.
        assert!(
            !store
                .check_as(
                    PrincipalKind::OAuth,
                    "idp-subject-1",
                    None,
                    Capability::CommandExec,
                    Some(&prod),
                )
                .allowed
        );
        // And it grants nothing beyond its actions.
        assert!(
            !store
                .check_as(
                    PrincipalKind::OAuth,
                    "idp-subject-1",
                    None,
                    Capability::ConfigReload,
                    None,
                )
                .allowed
        );
    }

    #[test]
    fn materialised_oauth_subject_without_bindings_is_denied() {
        let store = open_store(&[("root", None)]);
        {
            let conn = store.db.lock();
            conn.execute(
                "INSERT INTO principals (id, kind, name, status, created_at)
                 VALUES ('p-oauth', 'oauth', 'idp-subject-1', 'active', '2026-01-01T00:00:00Z')",
                [],
            )
            .unwrap();
            bump_revision(&conn).unwrap();
        }
        store.reload().unwrap();
        let decision = store.check_as(
            PrincipalKind::OAuth,
            "idp-subject-1",
            None,
            Capability::CommandExec,
            Some(&host("devhost", Some("dev"))),
        );
        assert!(!decision.allowed);
        assert!(decision.reason.contains("no role bindings"));
    }

    #[test]
    fn api_key_default_check_matches_explicit_api_key_kind() {
        let store = open_store(&[("root", None), ("agent-dev", Some("dev"))]);
        let dev = host("devhost", Some("dev"));
        let prod = host("prodhost", Some("prod"));
        // `check` is the API-key shorthand; it must stay byte-for-byte
        // equivalent to passing the kind explicitly.
        for (principal, group) in [("root", None), ("agent-dev", Some("dev"))] {
            for capability in [
                Capability::CommandExec,
                Capability::HostRead,
                Capability::ConfigReload,
                Capability::PolicyWrite,
            ] {
                for resource in [None, Some(&dev), Some(&prod)] {
                    assert_eq!(
                        store.check(principal, group, capability, resource).allowed,
                        store
                            .check_as(
                                PrincipalKind::ApiKey,
                                principal,
                                group,
                                capability,
                                resource,
                            )
                            .allowed,
                        "{principal} {capability} {resource:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn principal_kind_legacy_fallback_is_api_key_only() {
        assert!(PrincipalKind::ApiKey.allows_legacy_fallback());
        assert!(!PrincipalKind::OAuth.allows_legacy_fallback());
        assert_eq!(PrincipalKind::ApiKey.as_str(), "api_key");
        assert_eq!(PrincipalKind::OAuth.as_str(), "oauth");
        assert_eq!(PrincipalKind::default(), PrincipalKind::ApiKey);
    }

    #[test]
    fn bind_as_materialises_oauth_subject_on_demand() {
        let store = open_store(&[("root", None)]);
        let dev = host("devhost", Some("dev"));
        store
            .grant(
                "oauth-op",
                "host",
                &Selector::for_group("dev"),
                &[Capability::CommandExec],
                false,
            )
            .unwrap();
        // No `api_keys` row exists for this subject — binding must still work,
        // because the IdP owns the identity.
        assert!(store
            .bind_as(PrincipalKind::OAuth, "idp-sub-9", "oauth-op")
            .unwrap());
        assert!(
            store
                .check_as(
                    PrincipalKind::OAuth,
                    "idp-sub-9",
                    None,
                    Capability::CommandExec,
                    Some(&dev)
                )
                .allowed
        );
        // Recorded with the right kind, so a later audit/explain can tell.
        let kind: String = store
            .db
            .lock()
            .query_row(
                "SELECT kind FROM principals WHERE name = 'idp-sub-9'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(kind, "oauth");
    }

    #[test]
    fn bind_as_api_key_still_requires_existing_key() {
        let store = open_store(&[("root", None)]);
        store
            .grant(
                "some-role",
                "host",
                &Selector::global(),
                &[Capability::HostRead],
                false,
            )
            .unwrap();
        let err = store
            .bind_as(PrincipalKind::ApiKey, "never-created", "some-role")
            .unwrap_err()
            .to_string();
        assert!(err.contains("agent add"), "{err}");
    }

    #[test]
    fn unbind_removes_oauth_powers_without_legacy_resurrection() {
        let store = open_store(&[("root", None)]);
        let dev = host("devhost", Some("dev"));
        store
            .grant(
                "oauth-op",
                "host",
                &Selector::for_group("dev"),
                &[Capability::CommandExec],
                false,
            )
            .unwrap();
        store
            .bind_as(PrincipalKind::OAuth, "idp-sub-9", "oauth-op")
            .unwrap();
        store
            .unbind_as(PrincipalKind::OAuth, "idp-sub-9", "oauth-op")
            .unwrap();
        // Materialised with no bindings: denied, and it must NOT fall back.
        assert!(
            !store
                .check_as(
                    PrincipalKind::OAuth,
                    "idp-sub-9",
                    None,
                    Capability::CommandExec,
                    Some(&dev)
                )
                .allowed
        );
    }

    // ── Display names: readable labels without weakening the identity key ──

    #[test]
    fn display_name_is_recorded_without_granting_anything() {
        let store = open_store(&[("root", None)]);
        store
            .note_display_name(PrincipalKind::OAuth, "idp-sub-x", "alice@example.com")
            .unwrap();
        // The label creates the principal row so it can be listed, but a
        // materialised principal with no bindings must still be denied.
        let dev = host("devhost", Some("dev"));
        assert!(
            !store
                .check_as(
                    PrincipalKind::OAuth,
                    "idp-sub-x",
                    None,
                    Capability::CommandExec,
                    Some(&dev)
                )
                .allowed
        );
        let rows = store.list_principals().unwrap();
        let row = rows.iter().find(|p| p.name == "idp-sub-x").expect("listed");
        assert_eq!(row.display_name.as_deref(), Some("alice@example.com"));
        assert_eq!(row.kind, "oauth");
        assert!(row.roles.is_empty());
    }

    #[test]
    fn resolve_display_name_maps_back_to_subject() {
        let store = open_store(&[("root", None)]);
        store
            .note_display_name(PrincipalKind::OAuth, "idp-sub-x", "alice@example.com")
            .unwrap();
        assert_eq!(
            store
                .resolve_display_name(None, "alice@example.com")
                .unwrap(),
            "idp-sub-x"
        );
        // Unknown label must not silently bind something.
        assert!(store
            .resolve_display_name(None, "nobody@example.com")
            .is_err());
    }

    #[test]
    fn ambiguous_display_name_is_rejected_not_guessed() {
        let store = open_store(&[("root", None)]);
        // Two IdP accounts can share a label (same email in different realms).
        store
            .note_display_name(PrincipalKind::OAuth, "sub-a", "shared@example.com")
            .unwrap();
        store
            .note_display_name(PrincipalKind::OAuth, "sub-b", "shared@example.com")
            .unwrap();
        let err = store
            .resolve_display_name(None, "shared@example.com")
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("matches 2 subjects"), "{msg}");
        assert!(msg.contains("--subject"), "{msg}");
    }

    #[test]
    fn changing_display_name_does_not_move_the_binding() {
        let store = open_store(&[("root", None)]);
        let dev = host("devhost", Some("dev"));
        store
            .grant(
                "oauth-op",
                "host",
                &Selector::for_group("dev"),
                &[Capability::CommandExec],
                false,
            )
            .unwrap();
        store
            .bind_as(PrincipalKind::OAuth, "idp-sub-x", "oauth-op")
            .unwrap();
        store
            .note_display_name(PrincipalKind::OAuth, "idp-sub-x", "alice@old.example")
            .unwrap();
        // Renaming the account must not create a second identity nor lose power.
        store
            .note_display_name(PrincipalKind::OAuth, "idp-sub-x", "alice@new.example")
            .unwrap();
        assert!(
            store
                .check_as(
                    PrincipalKind::OAuth,
                    "idp-sub-x",
                    None,
                    Capability::CommandExec,
                    Some(&dev)
                )
                .allowed
        );
        assert_eq!(
            store
                .resolve_display_name(None, "alice@new.example")
                .unwrap(),
            "idp-sub-x"
        );
        assert!(store
            .resolve_display_name(None, "alice@old.example")
            .is_err());
        assert_eq!(
            store
                .list_principals()
                .unwrap()
                .iter()
                .filter(|p| p.name == "idp-sub-x")
                .count(),
            1
        );
    }

    #[test]
    fn note_display_name_is_idempotent_and_keeps_revision_stable() {
        let store = open_store(&[("root", None)]);
        store
            .note_display_name(PrincipalKind::OAuth, "idp-sub-x", "alice@example.com")
            .unwrap();
        let rev = store.snapshot().revision;
        // Called on every request: a repeat must not bump the revision, or every
        // call would force a snapshot reload.
        store
            .note_display_name(PrincipalKind::OAuth, "idp-sub-x", "alice@example.com")
            .unwrap();
        assert_eq!(store.snapshot().revision, rev);
    }

    #[test]
    fn empty_or_sub_equal_label_is_not_stored() {
        let store = open_store(&[("root", None)]);
        store
            .note_display_name(PrincipalKind::OAuth, "idp-sub-x", "")
            .unwrap();
        store
            .note_display_name(PrincipalKind::OAuth, "idp-sub-x", "idp-sub-x")
            .unwrap();
        // Nothing to show: no row should have been created just for a label.
        assert!(!store
            .list_principals()
            .unwrap()
            .iter()
            .any(|p| p.name == "idp-sub-x"));
    }

    #[test]
    fn repeated_logins_never_duplicate_the_principal() {
        let store = open_store(&[("root", None)]);
        // Every authenticated request calls this, so a user logging in many
        // times (or just making many calls) must stay one row.
        for _ in 0..25 {
            store
                .note_display_name(PrincipalKind::OAuth, "idp-sub-repeat", "carol@example.com")
                .unwrap();
        }
        let rows = store.list_principals().unwrap();
        assert_eq!(
            rows.iter().filter(|p| p.name == "idp-sub-repeat").count(),
            1,
            "repeated logins created duplicate principals"
        );
        // Bindings must not multiply either.
        store
            .grant(
                "oauth-op",
                "host",
                &Selector::global(),
                &[Capability::HostRead],
                false,
            )
            .unwrap();
        for _ in 0..5 {
            store
                .bind_as(PrincipalKind::OAuth, "idp-sub-repeat", "oauth-op")
                .unwrap();
        }
        let row = rows
            .iter()
            .find(|p| p.name == "idp-sub-repeat")
            .expect("present");
        assert_eq!(row.roles.len(), 0); // snapshot taken before the bind
        let fresh = store
            .list_principals()
            .unwrap()
            .into_iter()
            .find(|p| p.name == "idp-sub-repeat")
            .expect("present");
        assert_eq!(fresh.roles, vec!["oauth-op".to_string()]);
    }

    #[test]
    fn same_label_from_two_subjects_stays_two_principals() {
        let store = open_store(&[("root", None)]);
        // Different people must not collapse into one row just because the IdP
        // reports the same label for them.
        store
            .note_display_name(PrincipalKind::OAuth, "sub-1", "same@example.com")
            .unwrap();
        store
            .note_display_name(PrincipalKind::OAuth, "sub-2", "same@example.com")
            .unwrap();
        let rows = store.list_principals().unwrap();
        assert_eq!(
            rows.iter()
                .filter(|p| p.display_name.as_deref() == Some("same@example.com"))
                .count(),
            2
        );
    }

    #[test]
    fn listing_shows_key_group_and_status_next_to_the_roles() {
        let store = open_store(&[("root", None), ("ci", Some("dev"))]);
        let rows = store.list_principals().unwrap();
        let ci = rows.iter().find(|p| p.name == "ci").expect("present");
        assert_eq!(ci.group.as_deref(), Some("dev"));
        assert_eq!(ci.status.as_deref(), Some("active"));
        assert_eq!(ci.roles, vec!["legacy-group:dev".to_string()]);
        let root = rows.iter().find(|p| p.name == "root").expect("present");
        assert_eq!(root.group, None);
        assert_eq!(root.roles, vec![LEGACY_SUPERADMIN_ROLE.to_string()]);
    }

    #[test]
    fn revoked_key_is_listed_as_revoked_not_hidden() {
        let store = open_store(&[("old-ci", Some("dev"))]);
        {
            let conn = store.db.lock();
            conn.execute(
                "UPDATE api_keys SET revoked_at = '2026-12-01T00:00:00Z' WHERE name = 'old-ci'",
                [],
            )
            .unwrap();
        }
        let row = store
            .list_principals()
            .unwrap()
            .into_iter()
            .find(|p| p.name == "old-ci")
            .expect("present");
        assert_eq!(row.status.as_deref(), Some("revoked"));
    }

    #[test]
    fn unmaterialised_key_is_listed_with_a_fallback_marker() {
        let store = open_store(&[("root", None)]);
        // A key added after the last open() is usable through the legacy
        // fallback; omitting it would make the listing understate who has access.
        {
            let conn = store.db.lock();
            conn.execute(
                "INSERT INTO api_keys (id, name, key_hash, key_prefix, created_at, group_name)
                 VALUES ('id-new', 'newcomer', 'h', 'p', '2026-02-01T00:00:00Z', 'staging')",
                [],
            )
            .unwrap();
        }
        let row = store
            .list_principals()
            .unwrap()
            .into_iter()
            .find(|p| p.name == "newcomer")
            .expect("listed even before materialisation");
        assert!(row.legacy_fallback);
        assert_eq!(row.roles, vec!["legacy-group:staging".to_string()]);
        assert_eq!(row.group.as_deref(), Some("staging"));
    }

    #[test]
    fn oauth_subject_never_borrows_a_same_named_keys_group() {
        // Both tables can hold the same name (an IdP that names subjects after
        // usernames). Joining api_keys by name alone would report the key's
        // group and status as if they belonged to the OAuth subject.
        let store = open_store(&[("root", None)]);
        store
            .bind_as(PrincipalKind::OAuth, "alice", "admin")
            .unwrap();
        {
            let conn = store.db.lock();
            conn.execute(
                "INSERT INTO api_keys (id, name, key_hash, key_prefix, created_at, group_name, revoked_at)
                 VALUES ('id-alice', 'alice', 'h', 'p', '2026-01-02T00:00:00Z', 'dev', '2026-12-01T00:00:00Z')",
                [],
            )
            .unwrap();
        }
        let row = store
            .list_principals()
            .unwrap()
            .into_iter()
            .find(|p| p.name == "alice" && p.kind == "oauth")
            .expect("present");
        assert_eq!(row.group, None);
        assert_eq!(row.status, None);
    }

    #[test]
    fn oauth_subject_has_no_key_group_or_status() {
        let store = open_store(&[("root", None)]);
        store
            .bind_as(PrincipalKind::OAuth, "idp-sub-list", "admin")
            .unwrap();
        let row = store
            .list_principals()
            .unwrap()
            .into_iter()
            .find(|p| p.name == "idp-sub-list")
            .expect("present");
        assert_eq!(row.group, None);
        assert_eq!(row.status, None);
        assert!(!row.legacy_fallback);
    }

    #[test]
    fn label_change_reports_the_previous_value_once() {
        // The caller logs the rename so historical WHO attribution stays
        // recoverable; it must fire only on an actual change, not per request.
        let store = open_store(&[("root", None)]);
        assert_eq!(
            store
                .note_display_name(PrincipalKind::OAuth, "sub-x", "old@example.com")
                .unwrap(),
            Some(None) // first sighting: no previous label
        );
        assert_eq!(
            store
                .note_display_name(PrincipalKind::OAuth, "sub-x", "old@example.com")
                .unwrap(),
            None // unchanged
        );
        assert_eq!(
            store
                .note_display_name(PrincipalKind::OAuth, "sub-x", "new@example.com")
                .unwrap(),
            Some(Some("old@example.com".to_string()))
        );
        assert_eq!(
            store
                .note_display_name(PrincipalKind::OAuth, "sub-x", "new@example.com")
                .unwrap(),
            None
        );
    }

    #[test]
    fn runtime_denies_a_cross_kind_row_even_if_one_already_exists() {
        // The write-side guards cannot repair a row that predates them (or a
        // hand-edited db). Without a runtime check an OAuth caller named like a
        // superadmin key wields that key's grants.
        let store = open_store(&[("root", None)]);
        // `root` stays an api_key row holding legacy-superadmin. The attacker is
        // an OAuth caller whose IdP happened to mint sub="root".
        for cap in [
            Capability::CommandExec,
            Capability::HostRead,
            Capability::PolicyWrite,
        ] {
            let d = store.check_as(PrincipalKind::OAuth, "root", None, cap, None);
            assert!(!d.allowed, "{cap:?} must be denied: {}", d.reason);
            assert!(d.reason.contains("recorded as api_key"), "{}", d.reason);
            assert!(!store.allows_all_as(PrincipalKind::OAuth, "root", None, cap));
        }
        // The genuine key is unaffected.
        assert!(
            store
                .check_as(
                    PrincipalKind::ApiKey,
                    "root",
                    None,
                    Capability::CommandExec,
                    None
                )
                .allowed
        );
    }

    #[test]
    fn matching_kind_is_unaffected_by_the_runtime_check() {
        let store = open_store(&[("root", None), ("ci", Some("dev"))]);
        store
            .bind_as(PrincipalKind::OAuth, "idp-sub-ok", "admin")
            .unwrap();
        assert!(
            store
                .check_as(
                    PrincipalKind::OAuth,
                    "idp-sub-ok",
                    None,
                    Capability::HostRead,
                    None
                )
                .allowed
        );
        assert!(
            store
                .check_as(
                    PrincipalKind::ApiKey,
                    "ci",
                    Some("dev"),
                    Capability::HostRead,
                    Some(&host("devhost", Some("dev")))
                )
                .allowed
        );
        // An unmaterialised key must still reach the legacy fallback.
        assert!(store.allows_all_as(
            PrincipalKind::ApiKey,
            "never-materialised",
            None,
            Capability::CommandExec
        ));
    }

    #[test]
    fn unbind_key_cannot_revoke_an_oauth_subjects_role() {
        // `role unbind --key alice` used to silently strip the IdP subject's
        // binding and report success on a key operation.
        let store = open_store(&[("root", None)]);
        store
            .bind_as(PrincipalKind::OAuth, "alice", "admin")
            .unwrap();
        let err = store.unbind("alice", "admin").unwrap_err();
        assert!(err.to_string().contains("is a oauth principal"), "{err}");
        // The subject keeps its role.
        assert!(store.allows_all_as(PrincipalKind::OAuth, "alice", None, Capability::HostRead));
        // The proper entry point works.
        assert!(store
            .unbind_as(PrincipalKind::OAuth, "alice", "admin")
            .unwrap());
        assert!(!store.allows_all_as(PrincipalKind::OAuth, "alice", None, Capability::HostRead));
    }

    #[test]
    fn unbind_oauth_cannot_revoke_an_api_keys_role() {
        let store = open_store(&[("ci", Some("dev"))]);
        let err = store
            .unbind_as(PrincipalKind::OAuth, "ci", "legacy-group:dev")
            .unwrap_err();
        assert!(err.to_string().contains("is a api_key principal"), "{err}");
        let roles = store
            .list_principals()
            .unwrap()
            .into_iter()
            .find(|p| p.name == "ci")
            .expect("present")
            .roles;
        assert_eq!(roles, vec!["legacy-group:dev".to_string()]);
    }

    #[test]
    fn label_resolution_can_be_restricted_to_one_kind() {
        // A label an operator gave a key must not be handed to `bind-oauth`:
        // the kind collision would then blame the key's name instead of the
        // real mistake (using the other kind's label).
        let store = open_store(&[("ci", Some("dev"))]);
        store
            .set_display_name(PrincipalKind::ApiKey, "ci", "shared@example.com")
            .unwrap();
        assert_eq!(
            store
                .resolve_display_name(Some(PrincipalKind::ApiKey), "shared@example.com")
                .unwrap(),
            "ci"
        );
        let err = store
            .resolve_display_name(Some(PrincipalKind::OAuth), "shared@example.com")
            .unwrap_err();
        assert!(err.to_string().contains("no oauth principal"), "{err}");
        // Unrestricted resolution still sees it (used by operator lookups).
        assert_eq!(
            store
                .resolve_display_name(None, "shared@example.com")
                .unwrap(),
            "ci"
        );
    }

    #[test]
    fn same_label_across_kinds_is_ambiguous_even_when_restricted() {
        let store = open_store(&[("ci", Some("dev"))]);
        store
            .set_display_name(PrincipalKind::ApiKey, "ci", "dup@example.com")
            .unwrap();
        for sub in ["sub-a", "sub-b"] {
            store
                .set_display_name(PrincipalKind::OAuth, sub, "dup@example.com")
                .unwrap();
        }
        // Restricted to OAuth there are still two: must refuse, never guess.
        let err = store
            .resolve_display_name(Some(PrincipalKind::OAuth), "dup@example.com")
            .unwrap_err();
        assert!(
            err.to_string().contains("matches 2 oauth subjects"),
            "{err}"
        );
    }

    #[test]
    fn api_key_can_be_labelled_and_resolved_like_an_oauth_subject() {
        let store = open_store(&[("omp-agent", Some("dev"))]);
        store
            .set_display_name(PrincipalKind::ApiKey, "omp-agent", "张三（运维）")
            .unwrap();
        let row = store
            .list_principals()
            .unwrap()
            .into_iter()
            .find(|p| p.name == "omp-agent")
            .expect("present");
        assert_eq!(row.display_name.as_deref(), Some("张三（运维）"));
        assert_eq!(
            store.resolve_display_name(None, "张三（运维）").unwrap(),
            "omp-agent"
        );
    }

    #[test]
    fn labelling_a_key_never_changes_its_authorization() {
        let store = open_store(&[("ci", Some("dev"))]);
        let host = HostResource {
            name: "tf001".into(),
            group: Some("prod".into()),
            ..HostResource::default()
        };
        let before = store.check("ci", Some("dev"), Capability::CommandExec, Some(&host));
        store
            .set_display_name(PrincipalKind::ApiKey, "ci", "发布机器人")
            .unwrap();
        let after = store.check("ci", Some("dev"), Capability::CommandExec, Some(&host));
        assert_eq!(before.allowed, after.allowed);
        assert_eq!(before.reason, after.reason);
    }

    #[test]
    fn labelling_an_unknown_key_is_refused() {
        let store = open_store(&[("root", None)]);
        let err = store
            .set_display_name(PrincipalKind::ApiKey, "never-created", "谁")
            .unwrap_err();
        assert!(err.to_string().contains("agent add"), "{err}");
    }

    #[test]
    fn blank_display_name_is_refused() {
        let store = open_store(&[("root", None)]);
        for blank in ["", "   "] {
            assert!(store
                .set_display_name(PrincipalKind::ApiKey, "root", blank)
                .is_err());
        }
    }

    #[test]
    fn oauth_label_may_be_set_before_the_first_login() {
        let store = open_store(&[("root", None)]);
        // The IdP owns the identity, so there is nothing to create beforehand.
        store
            .set_display_name(
                PrincipalKind::OAuth,
                "sub-not-seen-yet",
                "alice@example.com",
            )
            .unwrap();
        assert_eq!(
            store
                .resolve_display_name(None, "alice@example.com")
                .unwrap(),
            "sub-not-seen-yet"
        );
        // Still default-deny: a label grants nothing.
        assert!(
            !store
                .check_as(
                    PrincipalKind::OAuth,
                    "sub-not-seen-yet",
                    None,
                    Capability::HostRead,
                    None
                )
                .allowed
        );
    }

    #[test]
    fn oauth_subject_cannot_take_over_an_api_key_name() {
        let store = open_store(&[("root", None)]);
        // An IdP that names subjects after usernames could mint sub="root".
        // Reusing the row would hand it the key's legacy-superadmin binding.
        let err = store
            .bind_as(PrincipalKind::OAuth, "root", "admin")
            .unwrap_err();
        assert!(err.to_string().contains("is a api_key principal"), "{err}");
        assert!(store
            .set_display_name(PrincipalKind::OAuth, "root", "attacker@example.com")
            .is_err());
        // The key's own binding is untouched.
        let roles = store
            .list_principals()
            .unwrap()
            .into_iter()
            .find(|p| p.name == "root")
            .expect("present")
            .roles;
        assert_eq!(roles, vec![LEGACY_SUPERADMIN_ROLE.to_string()]);
    }

    #[test]
    fn api_key_cannot_take_over_an_oauth_subject_name() {
        // `alice` exists only as an IdP subject; the api_keys row is unrelated.
        let store = open_store(&[("root", None)]);
        store
            .bind_as(PrincipalKind::OAuth, "alice", "admin")
            .expect("oauth subject materialised first");
        {
            let conn = store.db.lock();
            conn.execute(
                "INSERT INTO api_keys (id, name, key_hash, key_prefix, created_at, group_name)
                 VALUES ('id-alice', 'alice', 'h', 'p', '2026-01-02T00:00:00Z', NULL)",
                [],
            )
            .unwrap();
        }
        // The reverse direction must be refused too, or `role bind --key alice`
        // would attach API-key semantics to the IdP's subject.
        let err = store.bind("alice", "readonly").unwrap_err();
        assert!(err.to_string().contains("is a oauth principal"), "{err}");
    }
}
