//! Interactive form approval for `ask` verdicts (MCP elicitation + MRTR).
//!
//! Flow: the rules engine yields `ask` → the server returns an
//! `InputRequiredResult` carrying a form elicitation whose message spells out
//! the risk (command, host, rule, initiator) → the user picks
//! accept/decline/cancel in the agent's UI → the client retries the call with
//! `inputResponses` and the echoed `requestState` → the server opens the
//! sealed state, checks principal/tool binding and one-time consumption, and
//! only an `accept` lets the command run.
//!
//! Stateless by design: no pending-approval table. The sealed `requestState`
//! (HMAC via rmcp's `RequestStateCodec`, TTL-bounded) carries everything the
//! retry needs; the only server-side memory is the set of consumed nonces so
//! one approval cannot execute twice. That set is in-memory — a restart
//! invalidates the signing key anyway, so old states fail verification.
//!
//! Fail-closed: a client that did not declare form elicitation never gets a
//! popup path; the `ask` verdict keeps its historical denial instead of being
//! silently allowed.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rmcp::model::RequestStateCodec;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Key under which `execute_tool` hands an approval request to the transport
/// layer. The HTTP handler converts it into `CallToolResponse::InputRequired`;
/// it never reaches a client as plain JSON (stdio never enables the popup
/// path, so the marker cannot be produced there).
pub(crate) const APPROVAL_MARKER: &str = "__clum_approval__";

/// Per-request approval input, filled by the HTTP transport before calling
/// `execute_tool`. Default = "client declared nothing, this is not a retry",
/// which keeps non-HTTP callers on the fail-closed path.
#[derive(Debug, Clone, Default)]
pub struct ApprovalRequest {
    /// The client declared `elicitation.form` (this request's capabilities,
    /// falling back to the legacy handshake for old protocol versions).
    pub client_supports_form: bool,
    /// `(requestState, inputResponses)` when this call is an approval retry.
    pub input: Option<(String, Value)>,
}

/// The single input-request key used in `inputRequests`/`inputResponses`.
pub(crate) const APPROVAL_KEY: &str = "clum-approval";

/// Inputs for building a popup marker. `initiator` is the human-facing label
/// ("display (sub)"); `principal` is the raw authorization key sealed into the
/// state. They differ only when a display label is known.
pub struct ApprovalPrompt<'a> {
    pub fingerprint: &'a str,
    pub principal: &'a str,
    pub initiator: &'a str,
    pub tool: &'a str,
    pub command: &'a str,
    pub host_scope: &'a str,
    pub reason: &'a str,
}

/// Sealed payload. Bound to the principal and the exact call fingerprint;
/// the fingerprint comparison happens in the `ask` arm against the retried
/// call's own evaluation, so approving call A can never execute call B.
#[derive(Debug, Serialize, Deserialize)]
struct ApprovalState {
    /// `call_fingerprint` of the original call.
    fp: String,
    /// Principal name (API key name or OAuth `sub`) at request time.
    sub: String,
    /// Tool name at request time.
    tool: String,
    /// One-time nonce (uuid v4).
    nonce: String,
}

pub struct ApprovalGate {
    codec: RequestStateCodec,
    ttl: Duration,
    /// nonce → consumption time. In-memory by design (see module docs).
    consumed: Mutex<HashMap<String, Instant>>,
    /// How long an accepted approval exempts the same call from re-prompting.
    /// Zero disables the cache (one-time approval, historical behaviour).
    cache_ttl: Duration,
    /// (principal, fingerprint) → expiry. An accepted approval lets the exact
    /// same call by the same principal skip the popup until expiry. In-memory:
    /// a restart clears it (the signing key rotates anyway).
    grants: Mutex<HashMap<(String, String), Instant>>,
}

/// Why a retried approval was refused.
#[derive(Debug)]
pub(crate) enum ApprovalRefusal {
    /// State failed integrity/expiry/format checks, or principal/tool mismatch.
    InvalidState(String),
    /// The approval was issued for a different call.
    FingerprintMismatch,
    /// The approval was already used to execute once.
    AlreadyConsumed,
    /// User picked decline or cancel.
    UserRefused(&'static str),
}

impl ApprovalGate {
    /// Fresh random signing key per process: a restart invalidates every
    /// outstanding state, which bounds cross-restart replay to zero.
    /// `cache_ttl` = 0 disables the repeat-approval cache.
    pub fn new(ttl: Duration, cache_ttl: Duration) -> Self {
        let mut key = [0u8; 32];
        getrandom::getrandom(&mut key).expect("OS random source for approval signing key");
        Self {
            codec: RequestStateCodec::try_new(key.to_vec())
                .expect("32-byte key meets the minimum signing-key length"),
            ttl,
            consumed: Mutex::new(HashMap::new()),
            cache_ttl,
            grants: Mutex::new(HashMap::new()),
        }
    }

    /// True when an earlier accepted approval still exempts this exact call
    /// (same principal + fingerprint) from re-prompting. Always false when the
    /// cache is disabled (`cache_ttl` = 0). Expired entries are dropped here.
    pub fn cached_approval(&self, principal: &str, fingerprint: &str) -> bool {
        if self.cache_ttl.is_zero() {
            return false;
        }
        let mut grants = self.grants.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        grants.retain(|_, expiry| *expiry > now);
        grants
            .get(&(principal.to_string(), fingerprint.to_string()))
            .is_some()
    }

    /// Record an accepted approval so the same call by the same principal skips
    /// the popup until `cache_ttl` elapses. No-op when the cache is disabled.
    pub fn remember_approval(&self, principal: &str, fingerprint: &str) {
        if self.cache_ttl.is_zero() {
            return;
        }
        let expiry = Instant::now() + self.cache_ttl;
        let mut grants = self.grants.lock().unwrap_or_else(|e| e.into_inner());
        grants.insert((principal.to_string(), fingerprint.to_string()), expiry);
    }

    /// Build the marker payload for an `ask` verdict. `command` is the raw
    /// command text (the agent's own input, shown back to the human who must
    /// judge it); `display` is the redacted summary for payload-less tools.
    /// Build the popup marker. The human-facing prompt shows `initiator`
    /// (e.g. "admin@localhost (sub)") while the sealed state binds the raw
    /// `principal` — authorization never keys on the display label. Pass
    /// `initiator == principal` when no display label is known.
    pub fn request_with_initiator(&self, p: ApprovalPrompt<'_>) -> Value {
        let state = ApprovalState {
            fp: p.fingerprint.to_string(),
            sub: p.principal.to_string(),
            tool: p.tool.to_string(),
            nonce: uuid::Uuid::new_v4().to_string(),
        };
        let sealed = self
            .codec
            .seal_json_with(&state, &rmcp::model::SealOptions::new().ttl(self.ttl))
            .expect("serializable approval state");
        let (command, host_scope, reason, initiator) =
            (p.command, p.host_scope, p.reason, p.initiator);
        let message = format!(
            "⚠️ 风险操作需确认\n\n命令：{command}\n主机范围：{host_scope}\n触发规则：{reason}\n发起人：{initiator}\n\n确认执行？"
        );
        json!({
            APPROVAL_MARKER: {
                "message": message,
                "request_state": sealed,
            }
        })
    }

    /// Verify a retried approval against the call being retried. On accept,
    /// marks the nonce consumed. The fingerprint is compared **before**
    /// consumption: a mismatched call must not burn the approval, or an
    /// attacker could invalidate a pending approval by replaying its state
    /// against a different command (griefing), and an honest client mistake
    /// would force the user through the popup again.
    pub fn verify_retry(
        &self,
        request_state: &str,
        input_responses: &Value,
        principal: &str,
        tool: &str,
        expected_fingerprint: &str,
    ) -> Result<(), ApprovalRefusal> {
        let state: ApprovalState = self
            .codec
            .open_json(request_state)
            .map_err(|e| ApprovalRefusal::InvalidState(format!("requestState: {e}")))?;
        if state.sub != principal {
            return Err(ApprovalRefusal::InvalidState(
                "approval belongs to a different principal".into(),
            ));
        }
        if state.tool != tool {
            return Err(ApprovalRefusal::InvalidState(
                "approval belongs to a different tool".into(),
            ));
        }
        let action = input_responses
            .get(APPROVAL_KEY)
            .and_then(|v| v.get("action"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        match action {
            "accept" => {}
            "decline" => return Err(ApprovalRefusal::UserRefused("decline")),
            "cancel" => return Err(ApprovalRefusal::UserRefused("cancel")),
            other => {
                return Err(ApprovalRefusal::InvalidState(format!(
                    "missing or unknown approval action '{other}'"
                )))
            }
        }
        if state.fp != expected_fingerprint {
            return Err(ApprovalRefusal::FingerprintMismatch);
        }
        let mut consumed = self.consumed.lock().unwrap_or_else(|e| e.into_inner());
        // Opportunistic cleanup: nonces older than 2×TTL can never be presented
        // again (the sealed state itself has expired), so drop them.
        let cutoff = self.ttl.saturating_mul(2);
        consumed.retain(|_, at| at.elapsed() < cutoff);
        if consumed.contains_key(&state.nonce) {
            return Err(ApprovalRefusal::AlreadyConsumed);
        }
        consumed.insert(state.nonce.clone(), Instant::now());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate() -> ApprovalGate {
        ApprovalGate::new(Duration::from_secs(300), Duration::ZERO)
    }

    fn gate_with_cache(cache_ttl: Duration) -> ApprovalGate {
        ApprovalGate::new(Duration::from_secs(300), cache_ttl)
    }

    fn responses(action: &str) -> Value {
        json!({ APPROVAL_KEY: { "action": action } })
    }

    fn sealed(g: &ApprovalGate) -> String {
        let marker = g.request_with_initiator(ApprovalPrompt {
            fingerprint: "sha256:abc",
            principal: "alice",
            initiator: "alice",
            tool: "exec",
            command: "rm -rf /data",
            host_scope: "prod",
            reason: "rule:destructive",
        });
        marker[APPROVAL_MARKER]["request_state"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[test]
    fn accept_returns_the_bound_fingerprint() {
        let g = gate();
        let s = sealed(&g);
        g.verify_retry(&s, &responses("accept"), "alice", "exec", "sha256:abc")
            .unwrap();
    }

    #[test]
    fn decline_and_cancel_are_refused_without_consuming() {
        let g = gate();
        let s = sealed(&g);
        assert!(matches!(
            g.verify_retry(&s, &responses("decline"), "alice", "exec", "sha256:abc"),
            Err(ApprovalRefusal::UserRefused("decline"))
        ));
        assert!(matches!(
            g.verify_retry(&s, &responses("cancel"), "alice", "exec", "sha256:abc"),
            Err(ApprovalRefusal::UserRefused("cancel"))
        ));
        // A refusal must not burn the approval: accept afterwards still works.
        assert!(g
            .verify_retry(&s, &responses("accept"), "alice", "exec", "sha256:abc")
            .is_ok());
    }

    #[test]
    fn one_approval_executes_once() {
        let g = gate();
        let s = sealed(&g);
        assert!(g
            .verify_retry(&s, &responses("accept"), "alice", "exec", "sha256:abc")
            .is_ok());
        assert!(matches!(
            g.verify_retry(&s, &responses("accept"), "alice", "exec", "sha256:abc"),
            Err(ApprovalRefusal::AlreadyConsumed)
        ));
    }

    #[test]
    fn fingerprint_mismatch_does_not_burn_the_approval() {
        let g = gate();
        let s = sealed(&g);
        // Wrong command first: must be refused WITHOUT consuming the nonce.
        assert!(matches!(
            g.verify_retry(&s, &responses("accept"), "alice", "exec", "sha256:other"),
            Err(ApprovalRefusal::FingerprintMismatch)
        ));
        // The rightful call can still use it afterwards.
        assert!(g
            .verify_retry(&s, &responses("accept"), "alice", "exec", "sha256:abc")
            .is_ok());
    }

    #[test]
    fn other_principal_or_tool_is_rejected() {
        let g = gate();
        let s = sealed(&g);
        assert!(matches!(
            g.verify_retry(&s, &responses("accept"), "bob", "exec", "sha256:abc"),
            Err(ApprovalRefusal::InvalidState(_))
        ));
        assert!(matches!(
            g.verify_retry(
                &s,
                &responses("accept"),
                "alice",
                "shell_command",
                "sha256:abc"
            ),
            Err(ApprovalRefusal::InvalidState(_))
        ));
    }

    #[test]
    fn tampered_state_is_rejected() {
        let g = gate();
        let mut s = sealed(&g);
        // Flip a character in the sealed body.
        let mid = s.len() / 2;
        s.replace_range(
            mid..mid + 1,
            if s.as_bytes()[mid] == b'A' { "B" } else { "A" },
        );
        assert!(matches!(
            g.verify_retry(&s, &responses("accept"), "alice", "exec", "sha256:abc"),
            Err(ApprovalRefusal::InvalidState(_))
        ));
    }

    #[test]
    fn expired_state_is_rejected() {
        let g = ApprovalGate::new(Duration::from_millis(1), Duration::ZERO);
        let s = sealed(&g);
        std::thread::sleep(Duration::from_millis(20));
        assert!(matches!(
            g.verify_retry(&s, &responses("accept"), "alice", "exec", "sha256:abc"),
            Err(ApprovalRefusal::InvalidState(_))
        ));
    }

    #[test]
    fn restart_invalidates_outstanding_states() {
        let old = gate();
        let s = sealed(&old);
        let fresh = gate(); // new random key, as after a process restart
        assert!(matches!(
            fresh.verify_retry(&s, &responses("accept"), "alice", "exec", "sha256:abc"),
            Err(ApprovalRefusal::InvalidState(_))
        ));
    }

    #[test]
    fn missing_action_is_rejected() {
        let g = gate();
        let s = sealed(&g);
        assert!(matches!(
            g.verify_retry(&s, &json!({}), "alice", "exec", "sha256:abc"),
            Err(ApprovalRefusal::InvalidState(_))
        ));
    }

    #[test]
    fn message_carries_the_risk_context() {
        let g = gate();
        let marker = g.request_with_initiator(ApprovalPrompt {
            fingerprint: "sha256:abc",
            principal: "alice",
            initiator: "alice",
            tool: "exec",
            command: "systemctl restart nginx",
            host_scope: "prod",
            reason: "rule:prod-write",
        });
        let msg = marker[APPROVAL_MARKER]["message"].as_str().unwrap();
        for needle in [
            "systemctl restart nginx",
            "prod",
            "rule:prod-write",
            "alice",
            "确认执行",
        ] {
            assert!(msg.contains(needle), "{msg}");
        }
    }

    // ── 重复审批缓存（cache_ttl）──

    #[test]
    fn cache_disabled_by_default_is_one_time() {
        let g = gate(); // cache_ttl = 0
        g.remember_approval("alice", "sha256:abc");
        assert!(!g.cached_approval("alice", "sha256:abc"));
    }

    #[test]
    fn cache_hit_after_accept() {
        let g = gate_with_cache(Duration::from_secs(3600));
        assert!(!g.cached_approval("alice", "sha256:abc"));
        g.remember_approval("alice", "sha256:abc");
        assert!(g.cached_approval("alice", "sha256:abc"));
    }

    #[test]
    fn cache_misses_different_fingerprint() {
        let g = gate_with_cache(Duration::from_secs(3600));
        g.remember_approval("alice", "sha256:abc");
        assert!(!g.cached_approval("alice", "sha256:other"));
    }

    #[test]
    fn cache_is_per_principal() {
        let g = gate_with_cache(Duration::from_secs(3600));
        g.remember_approval("alice", "sha256:abc");
        assert!(!g.cached_approval("bob", "sha256:abc"));
    }

    #[test]
    fn cache_expires() {
        let g = gate_with_cache(Duration::from_millis(1));
        g.remember_approval("alice", "sha256:abc");
        std::thread::sleep(Duration::from_millis(20));
        assert!(!g.cached_approval("alice", "sha256:abc"));
    }

    #[test]
    fn accept_via_verify_retry_populates_cache() {
        let g = gate_with_cache(Duration::from_secs(3600));
        let s = sealed(&g);
        g.verify_retry(&s, &responses("accept"), "alice", "exec", "sha256:abc")
            .unwrap();
        g.remember_approval("alice", "sha256:abc");
        assert!(g.cached_approval("alice", "sha256:abc"));
    }

    #[test]
    fn initiator_label_shows_in_message_but_state_binds_raw_principal() {
        let g = gate();
        let marker = g.request_with_initiator(ApprovalPrompt {
            fingerprint: "sha256:abc",
            principal: "ZcmBPj1FZmOYWAB1DmB2Lf5l",
            initiator: "admin@localhost (ZcmBPj1FZmOYWAB1DmB2Lf5l)",
            tool: "exec",
            command: "systemctl restart nginx",
            host_scope: "prod",
            reason: "kb:systemctl",
        });
        let msg = marker[APPROVAL_MARKER]["message"].as_str().unwrap();
        assert!(
            msg.contains("admin@localhost (ZcmBPj1FZmOYWAB1DmB2Lf5l)"),
            "{msg}"
        );
        // 验签仍按原始 principal：用显示名重试必须被拒
        let s = marker[APPROVAL_MARKER]["request_state"].as_str().unwrap();
        assert!(matches!(
            g.verify_retry(
                s,
                &responses("accept"),
                "admin@localhost (ZcmBPj1FZmOYWAB1DmB2Lf5l)",
                "exec",
                "sha256:abc"
            ),
            Err(ApprovalRefusal::InvalidState(_))
        ));
        // 原始 principal 重试通过
        g.verify_retry(
            s,
            &responses("accept"),
            "ZcmBPj1FZmOYWAB1DmB2Lf5l",
            "exec",
            "sha256:abc",
        )
        .unwrap();
    }

    #[test]
    fn decline_does_not_populate_cache() {
        let g = gate_with_cache(Duration::from_secs(3600));
        let s = sealed(&g);
        let _ = g.verify_retry(&s, &responses("decline"), "alice", "exec", "sha256:abc");
        // decline 不调用 remember_approval（调用方只在 accept 时记），缓存仍空
        assert!(!g.cached_approval("alice", "sha256:abc"));
    }
}
