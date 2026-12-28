//! Server-side policy management CLI (authorization-design.md §8).
//!
//! These commands run on the server host. They are intentionally not exposed
//! as MCP tools: an agent can only change policy if a human runs this CLI.
//! Every mutation is written to the audit hash chain as `ConfigReload`.
//!
//! 信任边界是「server 本机 shell 访问」，这是刻意设计而非过渡状态：Agent 无法
//! 自改授权策略。人工审批是既定路线图（必然要做），重建时审批入口同样放在人侧
//! 通道，不改变本 CLI 的信任边界；历史设计见 authorization-design.md §6.1。

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};

use crate::audit;
use crate::capability::{capability_for_tool, Capability};
use crate::policy::{HostResource, PolicyStore, Selector};
use crate::resolve_audit_db_path;

#[derive(Parser)]
struct RoleCli {
    #[arg(long, global = true)]
    db: Option<PathBuf>,

    #[command(subcommand)]
    command: RoleCommand,
}

#[derive(Subcommand)]
enum RoleCommand {
    /// List roles, their grants, and all principal bindings.
    List,
    /// Add (or update) a grant on a role. Creates the role if it does not exist.
    Grant {
        role: String,
        #[arg(long, default_value = "host")]
        resource: String,
        /// Comma-separated host groups.
        #[arg(long, value_delimiter = ',')]
        group: Vec<String>,
        /// Comma-separated `key=value` labels.
        #[arg(long, value_delimiter = ',')]
        labels: Vec<String>,
        /// Hostname glob, e.g. 'tf*'.
        #[arg(long)]
        name: Option<String>,
        /// Match every host (global grant).
        #[arg(long)]
        all: bool,
        /// Comma-separated capability verbs, e.g. command:exec,file:read.
        #[arg(long, value_delimiter = ',')]
        actions: Vec<String>,
        /// Tighten matching calls from allow to ask. With approval.enabled=true
        /// the ask goes to a form popup (Submit to execute); with approval off,
        /// permissive executes and strict blocks. Never loosens a deny.
        #[arg(long)]
        require_approval: bool,
    },
    /// Remove a grant by its id (as shown by `clum-mcp role list`).
    /// Builtin grants cannot be revoked.
    RevokeGrant {
        /// The grant id (UUID, or `builtin:*` which is rejected).
        #[arg(long)]
        id: String,
    },
    /// Bind an API key to a role.
    Bind {
        #[arg(long = "key")]
        key: String,
        #[arg(long)]
        role: String,
    },
    /// Bind an OAuth subject (the token's `sub`) to a role.
    ///
    /// An OAuth subject has no powers until bound: it never inherits the
    /// API-key legacy superadmin fallback. The subject is created here on
    /// demand, since the identity provider owns it.
    BindOauth {
        /// The token's `sub` claim — stable and signed. Not the display name.
        #[arg(long = "subject", conflicts_with = "user")]
        subject: Option<String>,
        /// Bind by the IdP-reported label (email / username) instead of `sub`.
        /// Recorded on the subject's first authenticated call; see
        /// `clum-mcp principal list`. Ambiguous labels are rejected.
        #[arg(long = "user", conflicts_with = "subject")]
        user: Option<String>,
        #[arg(long)]
        role: String,
    },
    /// Remove a role binding from an API key.
    Unbind {
        #[arg(long = "key")]
        key: String,
        #[arg(long)]
        role: String,
    },
    /// Remove a role binding from an OAuth subject.
    ///
    /// Without a binding an OAuth subject is denied, so this is how its access
    /// is revoked. `--subject` takes the token's `sub`; `--user` takes the
    /// IdP-reported label (ambiguous labels are rejected).
    UnbindOauth {
        #[arg(long = "subject", conflicts_with = "user")]
        subject: Option<String>,
        #[arg(long = "user", conflicts_with = "subject")]
        user: Option<String>,
        #[arg(long)]
        role: String,
    },
}

pub async fn run_role_command(args: &[String]) -> Result<()> {
    let cli = RoleCli::parse_from(
        std::iter::once("clum-mcp role".to_string()).chain(args.iter().cloned()),
    );
    let (db_path, policy) = open_policy(cli.db)?;

    match cli.command {
        RoleCommand::List => print_roles(&policy),
        RoleCommand::Grant {
            role,
            resource,
            group,
            labels,
            name,
            all,
            actions,
            require_approval,
        } => {
            if actions.is_empty() {
                anyhow::bail!("--actions is required");
            }
            let mut parsed = Vec::new();
            for action in &actions {
                let Some(capability) = Capability::parse(action) else {
                    anyhow::bail!(
                        "unknown capability '{action}'; valid values: {}",
                        Capability::ALL
                            .iter()
                            .map(|capability| capability.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    );
                };
                if !parsed.contains(&capability) {
                    parsed.push(capability);
                }
            }

            let mut label_map = std::collections::HashMap::new();
            for label in &labels {
                let Some((key, value)) = label.split_once('=') else {
                    anyhow::bail!("--labels expects key=value, got '{label}'");
                };
                label_map.insert(key.to_string(), value.to_string());
            }
            if !all && group.is_empty() && label_map.is_empty() && name.is_none() {
                anyhow::bail!("a grant needs a selector: --group, --labels, --name, or --all");
            }
            let selector = Selector {
                group: if group.is_empty() {
                    None
                } else {
                    Some(group.clone())
                },
                labels: label_map,
                name,
                all,
            };

            let role_existed = policy
                .list_roles()
                .iter()
                .any(|candidate| candidate.name == role);
            let created = policy.grant(&role, &resource, &selector, &parsed, require_approval)?;

            let detail = format!(
                "policy: role grant role={role} resource={resource} selector={} actions={} require_approval={require_approval} {}",
                selector.describe(),
                parsed
                    .iter()
                    .map(|capability| capability.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
                if created { "created" } else { "updated" }
            );
            log_change(&db_path, detail).await?;

            if !role_existed {
                println!("Created role '{role}'.");
            }
            println!(
                "{} grant on role '{role}': {} {}",
                if created { "Added" } else { "Updated" },
                selector.describe(),
                if require_approval {
                    "(requires approval)"
                } else {
                    ""
                }
            );
        }
        RoleCommand::RevokeGrant { id } => {
            let removed = policy.revoke_grant(&id)?;
            let detail = format!("policy: role revoke-grant id={id} removed={removed}");
            log_change(&db_path, detail).await?;
            if removed {
                println!("Revoked grant '{id}'.");
            } else {
                println!("No such grant: '{id}'.");
            }
        }
        RoleCommand::Bind { key, role } => {
            let changed = policy.bind(&key, &role)?;
            let detail = format!("policy: role bind key={key} role={role}");
            log_change(&db_path, detail).await?;
            println!(
                "{} '{key}' → '{role}'",
                if changed { "Bound" } else { "Already bound:" }
            );
        }
        RoleCommand::BindOauth {
            subject,
            user,
            role,
        } => {
            // Resolve to `sub` before binding: the label is mutable, the subject
            // is what authorization keys on.
            let subject = match (subject, user) {
                (Some(s), _) => s,
                (None, Some(u)) => {
                    policy.resolve_display_name(Some(crate::policy::PrincipalKind::OAuth), &u)?
                }
                (None, None) => anyhow::bail!("specify --subject <sub> or --user <label>"),
            };
            let changed = policy.bind_as(crate::policy::PrincipalKind::OAuth, &subject, &role)?;
            let detail = format!("policy: role bind-oauth subject={subject} role={role}");
            log_change(&db_path, detail).await?;
            println!(
                "{} oauth subject '{subject}' → '{role}'",
                if changed { "Bound" } else { "Already bound:" }
            );
        }
        RoleCommand::Unbind { key, role } => {
            let changed = policy.unbind(&key, &role)?;
            let detail = format!("policy: role unbind key={key} role={role}");
            log_change(&db_path, detail).await?;
            println!(
                "{} '{key}' ✕ '{role}'",
                if changed {
                    "Unbound"
                } else {
                    "No such binding:"
                }
            );
        }
        RoleCommand::UnbindOauth {
            subject,
            user,
            role,
        } => {
            let subject = match (subject, user) {
                (Some(s), _) => s,
                (None, Some(u)) => {
                    policy.resolve_display_name(Some(crate::policy::PrincipalKind::OAuth), &u)?
                }
                (None, None) => anyhow::bail!("specify --subject <sub> or --user <label>"),
            };
            let changed = policy.unbind_as(crate::policy::PrincipalKind::OAuth, &subject, &role)?;
            let detail = format!("policy: role unbind-oauth subject={subject} role={role}");
            log_change(&db_path, detail).await?;
            println!(
                "{} oauth subject '{subject}' ✕ '{role}'",
                if changed {
                    "Unbound"
                } else {
                    "No such binding:"
                }
            );
        }
    }
    Ok(())
}

fn print_roles(policy: &PolicyStore) {
    for role in policy.list_roles() {
        println!(
            "{} [{}]",
            role.name,
            if role.builtin { "builtin" } else { "custom" }
        );
        if role.grants.is_empty() {
            println!("  (no grants)");
        }
        for grant in &role.grants {
            let mut actions = grant.actions.clone();
            actions.sort();
            println!(
                "  {}  resource={} selector={} actions={}{}",
                grant.id,
                grant.resource_type,
                grant.selector.describe(),
                actions.join(","),
                if grant.require_approval {
                    " require_approval"
                } else {
                    ""
                }
            );
        }
    }

    let bindings = policy.list_bindings();
    // An OAuth `sub` is opaque; show the IdP label next to it so an operator can
    // tell who a binding belongs to without decoding a token.
    let labels: std::collections::HashMap<String, String> = policy
        .list_principals()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|p| p.display_name.map(|d| (p.name, d)))
        .collect();
    println!("\nbindings:");
    if bindings.is_empty() {
        println!("  (none)");
    }
    for (principal, role) in bindings {
        match labels.get(&principal) {
            Some(label) => println!("  {label} ({principal}) → {role}"),
            None => println!("  {principal} → {role}"),
        }
    }
}

#[derive(Parser)]
struct PolicyCli {
    #[arg(long, global = true)]
    db: Option<PathBuf>,

    /// hosts.yaml used to resolve `--host` when the bridge DB has no metadata.
    #[arg(long, global = true, default_value = "config/hosts.yaml")]
    hosts_file: PathBuf,

    #[command(subcommand)]
    command: PolicyCommand,
}

#[derive(Subcommand)]
enum PolicyCommand {
    /// Explain the authorization decision for one key/tool/host.
    Explain {
        #[arg(long = "key")]
        key: String,
        /// Tool name (68-tool surface) or a raw capability verb.
        #[arg(long)]
        tool: String,
        #[arg(long)]
        host: Option<String>,
        /// Treat --key as an OAuth subject (`sub`) instead of an API key name.
        /// OAuth subjects never inherit the legacy group/superadmin fallback.
        #[arg(long)]
        oauth: bool,
    },
}

pub async fn run_policy_command(args: &[String]) -> Result<()> {
    let cli = PolicyCli::parse_from(
        std::iter::once("clum-mcp policy".to_string()).chain(args.iter().cloned()),
    );
    let (db_path, policy) = open_policy(cli.db)?;

    match cli.command {
        PolicyCommand::Explain {
            key,
            tool,
            host,
            oauth,
        } => {
            let kind = if oauth {
                crate::policy::PrincipalKind::OAuth
            } else {
                crate::policy::PrincipalKind::ApiKey
            };
            let capability = capability_for_tool(&tool)
                .or_else(|| Capability::parse(&tool))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "unknown tool or capability '{tool}'; pass one of the 68 tool names or a capability verb"
                    )
                })?;

            let host_resource = match &host {
                Some(host) => Some(resolve_host(&db_path, &cli.hosts_file, host).await),
                None => None,
            };
            // An OAuth subject has no clum group; a group hint would only
            // matter to the legacy fallback, which OAuth never reaches.
            let group_hint = if oauth {
                None
            } else {
                policy.principal_group(&key)
            };
            let decision = policy.check_as(
                kind,
                &key,
                group_hint.as_deref(),
                capability,
                host_resource.as_ref(),
            );

            println!("principal:  {key}");
            println!("kind:       {}", kind.as_str());
            if let Some(group) = &group_hint {
                println!("key group:  {group}");
            }
            println!("capability: {}", decision.capability);
            match &host_resource {
                Some(resource) => println!(
                    "host:       {} (group={}, labels={:?})",
                    resource.name,
                    resource.group.as_deref().unwrap_or("(none)"),
                    resource.labels
                ),
                None => println!("host:       (none)"),
            }
            println!(
                "decision:   {}",
                if decision.allowed { "ALLOW" } else { "DENY" }
            );
            if crate::capability::exec_tool_capabilities(&tool).is_some() {
                let read_only = policy.check_as(
                    kind,
                    &key,
                    group_hint.as_deref(),
                    crate::capability::Capability::CommandRead,
                    host_resource.as_ref(),
                );
                let mode = if decision.allowed {
                    "full"
                } else if read_only.allowed {
                    "read-only"
                } else {
                    "denied"
                };
                println!("exec mode:  {mode}");
            }
            println!("approval:   {}", decision.require_approval);
            if !decision.allowed {
                println!("reason:     {}", decision.reason);
            }
            for matched in &decision.matched {
                println!(
                    "match:      role={} grant={} selector={}{}",
                    matched.role,
                    matched.grant_id,
                    matched.selector,
                    if matched.require_approval {
                        " require_approval"
                    } else {
                        ""
                    }
                );
            }
        }
    }
    Ok(())
}

fn open_policy(db: Option<PathBuf>) -> Result<(PathBuf, std::sync::Arc<PolicyStore>)> {
    let db_path = db.unwrap_or_else(|| resolve_audit_db_path(None));
    let policy = PolicyStore::open(&db_path)?;
    Ok((db_path, policy))
}

async fn resolve_host(db_path: &Path, hosts_file: &Path, host: &str) -> HostResource {
    let mut resource = HostResource {
        name: host.to_string(),
        ..HostResource::default()
    };

    if let Ok(store) = crate::bridge_store::BridgeStore::open(db_path) {
        if let Some(meta) = store
            .get_all_host_meta()
            .await
            .into_iter()
            .find(|meta| meta.hostname == host)
        {
            resource.group = Some(meta.group).filter(|group| !group.is_empty());
            resource.labels = meta.labels;
            return resource;
        }
    }

    if let Ok(router) = crate::router::HostRouter::from_file(hosts_file) {
        if let Some(config) = router.get(host) {
            resource.group = Some(config.group.clone()).filter(|group| !group.is_empty());
            resource.labels = config.labels.clone();
        }
    }
    resource
}

async fn log_change(db_path: &Path, detail: String) -> Result<()> {
    let db = audit::AuditDb::open(db_path)?;
    db.log(clum_core::types::AuditEvent {
        event_id: uuid::Uuid::new_v4(),
        timestamp: chrono::Utc::now(),
        agent_name: "cli".to_string(),
        host_name: String::new(),
        session_name: String::new(),
        pane_id: None,
        operation_id: None,
        action: clum_core::types::AuditAction::ConfigReload,
        detail,
        redacted: false,
        output_summary: None,
        success: true,
        duration_ms: 0,
        error_message: None,
    })
    .await;
    Ok(())
}

#[derive(Parser)]
struct PrincipalCli {
    #[arg(long, global = true)]
    db: Option<PathBuf>,
    #[command(subcommand)]
    command: PrincipalCommand,
}

#[derive(Subcommand)]
enum PrincipalCommand {
    /// List every known principal: API keys and OAuth subjects, with the
    /// IdP-reported label and current role bindings.
    ///
    /// An OAuth subject's label appears after its first authenticated call —
    /// this server does not pull the IdP user directory.
    List,
    /// Set a human-readable label for a principal (display and lookup only).
    ///
    /// An API key name is chosen by whoever runs `agent add` and is often a
    /// role rather than a person ("ci", "omp-agent"); this records who it
    /// actually belongs to. Authorization keeps keying on the name.
    ///
    /// For an OAuth subject the IdP re-reports its own label on every request
    /// and will overwrite this one — set labels on API keys, bind OAuth
    /// subjects by `--user` instead.
    SetDisplay {
        /// API key name (as shown by `clum-mcp agent list`).
        #[arg(long = "key", conflicts_with = "subject")]
        key: Option<String>,
        /// OAuth subject (`sub`).
        #[arg(long = "subject", conflicts_with = "key")]
        subject: Option<String>,
        /// The label, e.g. "张三（运维）".
        #[arg(long)]
        display: String,
    },
}

pub async fn run_principal_command(args: &[String]) -> Result<()> {
    let cli = PrincipalCli::parse_from(
        std::iter::once("clum-mcp principal".to_string()).chain(args.iter().cloned()),
    );
    let (db_path, policy) = open_policy(cli.db)?;
    match cli.command {
        PrincipalCommand::List => {
            let rows = policy.list_principals()?;
            println!(
                "{:<8} {:<26} {:<24} {:<8} {:<8} {:<20} ROLES",
                "KIND", "NAME (authorization key)", "DISPLAY", "GROUP", "STATUS", "CREATED"
            );
            if rows.is_empty() {
                println!("(none)");
            }
            for p in rows {
                let roles = if p.roles.is_empty() {
                    "(no bindings — denied)".to_string()
                } else if p.legacy_fallback {
                    format!("{} (fallback)", p.roles.join(","))
                } else {
                    p.roles.join(",")
                };
                println!(
                    "{:<8} {:<26} {:<24} {:<8} {:<8} {:<20} {}",
                    p.kind,
                    p.name,
                    p.display_name.as_deref().unwrap_or("-"),
                    p.group.as_deref().unwrap_or("-"),
                    p.status.as_deref().unwrap_or("-"),
                    &p.created_at[..p.created_at.len().min(19)],
                    roles
                );
            }
        }
        PrincipalCommand::SetDisplay {
            key,
            subject,
            display,
        } => {
            let (kind, name) = match (key, subject) {
                (Some(k), None) => (crate::policy::PrincipalKind::ApiKey, k),
                (None, Some(s)) => (crate::policy::PrincipalKind::OAuth, s),
                _ => anyhow::bail!("specify exactly one of --key or --subject"),
            };
            policy.set_display_name(kind, &name, &display)?;
            log_change(
                &db_path,
                format!(
                    "principal set-display {} name={name} display={display}",
                    kind.as_str()
                ),
            )
            .await?;
            println!("{name} → {display}");
            if kind == crate::policy::PrincipalKind::OAuth {
                // Say so rather than let the operator believe it stuck: the IdP
                // re-reports its own label on every authenticated request.
                println!(
                    "note: the IdP re-reports this subject's label on its next request \
                     and will overwrite it; change it at the IdP instead"
                );
            }
        }
    }
    Ok(())
}
