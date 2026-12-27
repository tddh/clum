//! OAuth 2.0 resource-server authentication (the JWT half of the auth surface).
//!
//! clum accepts two credential kinds side by side:
//!
//! * **API keys** this server minted (`api_keys` table) — unchanged behaviour;
//! * **OAuth access tokens** issued by an external identity provider.
//!
//! Only the *resource server* half of OAuth lives here: verify the bearer token
//! and decide whether it may act. There is no login flow, no token issuance and
//! no refresh — the client obtains and refreshes tokens itself, directly against
//! the IdP. Authorization stays with [`crate::policy`]: a scope is an entry gate,
//! never a substitute for a role binding.
//!
//! # What is verified locally, and what is not
//!
//! Validation is entirely in-process: signature against a cached JWKS, then
//! `iss` / `aud` / `exp` / `nbf` / `typ` / scopes. **No per-request call to the
//! IdP.** The JWKS is fetched at startup, re-read periodically, and refetched on
//! an unknown `kid` (rate-limited by the library, since `kid` comes from an
//! unverified header and is attacker-controllable).
//!
//! The consequence is a **revocation window**: a token stays usable until it
//! expires even after the IdP disables the account. `max_token_age_secs` bounds
//! that window independently of the IdP's own token lifetime — see
//! [`OAuthSettings::max_token_age_secs`].
//!
//! # Configuration is read once, at startup
//!
//! Changing any of this requires a restart. Rebuilding a validator would mean
//! handing over its key cache and re-running discovery; `reload_config` does not
//! touch OAuth.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use oauth_resource_server::{KeyNaming, OAuthConfig, OAuthValidator};
use serde::Deserialize;

/// Library ceiling on clock-skew allowance. A leeway comparable to a token
/// lifetime would be a way of switching `exp` off, so the library caps it.
const MAX_LEEWAY_SECS: u64 = 300;
/// Library ceiling on the token-age bound (30 days).
const MAX_TOKEN_AGE_SECS: u64 = 30 * 24 * 3600;
/// Bounds a single JWKS/discovery fetch, and therefore how long a stalled IdP
/// can hold requests whose key is not cached.
const MIN_FETCH_TIMEOUT_SECS: u64 = 1;
const MAX_FETCH_TIMEOUT_SECS: u64 = 60;

/// `oauth:` block of `server-config.yaml`.
///
/// Absent or `enabled: false` means the server behaves exactly as before OAuth
/// existed: API keys only, no metadata document, no OAuth challenge.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthSettings {
    /// Master switch. Off by default.
    #[serde(default)]
    pub enabled: bool,

    /// The IdP's issuer identifier, compared **byte-exactly** against the
    /// token's `iss` — copy it from
    /// `<issuer>/.well-known/openid-configuration`, trailing slash included.
    #[serde(default)]
    pub issuer: String,

    /// JWKS URL. `None` discovers it from the issuer's metadata.
    #[serde(default)]
    pub jwks_uri: Option<String>,

    /// The audience this server requires. Usually the MCP resource URL when the
    /// IdP honours RFC 8707, otherwise the value the IdP stamps in `aud`.
    #[serde(default)]
    pub audience: String,

    /// Additional accepted audiences. A token passes when its `aud` contains
    /// **any** configured value — useful while migrating between IdPs.
    #[serde(default)]
    pub audiences: Vec<String>,

    /// This API's public URL, published in the RFC 9728 metadata document and
    /// in every `WWW-Authenticate` challenge so clients can discover where to
    /// authenticate. Must never carry a credential.
    #[serde(default)]
    pub resource: String,

    /// Scope every token must carry. A valid token missing it gets 403
    /// `insufficient_scope`, not 401.
    #[serde(default)]
    pub required_scope: Option<String>,

    /// Further required scopes (all-of, unioned with `required_scope`).
    #[serde(default)]
    pub required_scopes: Vec<String>,

    /// Scopes advertised in the metadata document. Defaults to the required
    /// ones when omitted.
    #[serde(default)]
    pub scopes_supported: Option<Vec<String>>,

    /// Claims the scopes are read from. `scope` (RFC 9068 string) and `scp`
    /// (array or string, as Okta/Entra/Authelia emit) cover most providers.
    #[serde(default)]
    pub scope_claims: Option<Vec<String>>,

    /// JWS algorithms accepted. HMAC and `none` are refused by the library: a
    /// resource server must never verify with a shared secret.
    #[serde(default)]
    pub algorithms: Option<Vec<String>>,

    /// Require the JWT header `typ` to be `at+jwt` (RFC 9068). Turn on for IdPs
    /// that emit it (Rauthy, Authelia, Kanidm): it stops an ID token minted for
    /// the same client from being replayed as an access token.
    #[serde(default)]
    pub require_at_jwt: bool,

    /// Restrict which OAuth clients may call this server. Empty accepts any
    /// client the IdP granted the audience to.
    #[serde(default)]
    pub allowed_client_ids: Vec<String>,

    /// Claims every token must carry with a given value, e.g.
    /// `{"groups": "clum-users"}`. All entries must pass.
    #[serde(default)]
    pub required_claims: std::collections::BTreeMap<String, serde_json::Value>,

    /// Clock-skew allowance in seconds, applied to `exp` and `nbf`.
    /// Capped at 300 by the library.
    #[serde(default = "default_leeway_secs")]
    pub leeway_secs: u64,

    /// **Revocation window.** Refuse tokens whose `iat` is older than this many
    /// seconds, regardless of the `exp` the IdP stamped. `None` follows the IdP
    /// lifetime alone.
    ///
    /// This can only make acceptance *stricter*: `exp` is signed, so clum cannot
    /// extend a token's life. A client whose token is refused this way gets 401
    /// and refreshes, so login frequency is unchanged — only the window in which
    /// a stolen or revoked token still works shrinks.
    ///
    /// Setting this shorter than the IdP's token lifetime causes periodic
    /// 401-then-refresh cycles. To avoid those, shorten the IdP's
    /// `access_token_lifetime` to match instead.
    #[serde(default)]
    pub max_token_age_secs: Option<u64>,

    /// Timeout for a single JWKS / discovery fetch. 1–60 s.
    #[serde(default = "default_fetch_timeout_secs")]
    pub fetch_timeout_secs: u64,

    /// How often clum re-reads the JWKS on its own timer.
    ///
    /// The library's own background task refreshes hourly and that interval is
    /// not configurable; this drives an additional `refresh_now()` so operators
    /// can notice a withdrawn signing key sooner. It never shortens the
    /// library's unknown-`kid` cooldown.
    #[serde(default = "default_jwks_refresh_interval_secs")]
    pub jwks_refresh_interval_secs: u64,

    /// Claims tried in order to name the caller in logs and audit. **Never used
    /// for an authorization decision** — the policy key is always the token's
    /// `sub`, which is signed and stable.
    #[serde(default)]
    pub principal_claims: Option<Vec<String>>,

    /// Accept a plain-`http` issuer / `jwks_uri` / resource on a non-loopback
    /// host. Off by default: keys fetched over cleartext can be substituted in
    /// transit. Enable only on a link that is already encrypted (e.g. a
    /// Tailscale tunnel) or for local testing.
    #[serde(default)]
    pub allow_insecure_http: bool,

    /// Extra TLS root certificate (PEM path) to trust when fetching the JWKS,
    /// for an IdP behind a private CA. Adds to the built-in roots, never
    /// replaces them.
    #[serde(default)]
    pub ca_cert: Option<String>,

    /// Keep accepting API keys alongside OAuth. On by default — turning it off
    /// makes the server OAuth-only and locks out every existing key.
    #[serde(default = "default_true")]
    pub accept_static_bearer: bool,
}

fn default_true() -> bool {
    true
}
fn default_leeway_secs() -> u64 {
    60
}
fn default_fetch_timeout_secs() -> u64 {
    10
}
fn default_jwks_refresh_interval_secs() -> u64 {
    3600
}

// Manual impl, not derived: a derived Default would zero the durations and
// `accept_static_bearer`, so a programmatically built settings value (and the
// absent-block case) would differ from the parsed one — a zero fetch timeout
// fails validation and `accept_static_bearer=false` would lock out every key.
impl Default for OAuthSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer: String::new(),
            jwks_uri: None,
            audience: String::new(),
            audiences: Vec::new(),
            resource: String::new(),
            required_scope: None,
            required_scopes: Vec::new(),
            scopes_supported: None,
            scope_claims: None,
            algorithms: None,
            require_at_jwt: false,
            allowed_client_ids: Vec::new(),
            required_claims: std::collections::BTreeMap::new(),
            leeway_secs: default_leeway_secs(),
            max_token_age_secs: None,
            fetch_timeout_secs: default_fetch_timeout_secs(),
            jwks_refresh_interval_secs: default_jwks_refresh_interval_secs(),
            principal_claims: None,
            allow_insecure_http: false,
            ca_cert: None,
            accept_static_bearer: default_true(),
        }
    }
}

impl OAuthSettings {
    /// Validate the settings and build the shared validator.
    ///
    /// Returns `Ok(None)` when OAuth is disabled. A malformed enabled config is
    /// an error, never a silent downgrade to "no OAuth": an operator who asked
    /// for OAuth must not end up with an endpoint that quietly accepts only
    /// keys, or worse, one that accepts anything.
    pub fn build(&self) -> anyhow::Result<Option<Arc<OAuthValidator>>> {
        if !self.enabled {
            return Ok(None);
        }

        if self.fetch_timeout_secs < MIN_FETCH_TIMEOUT_SECS
            || self.fetch_timeout_secs > MAX_FETCH_TIMEOUT_SECS
        {
            anyhow::bail!(
                "oauth.fetch_timeout_secs must be {MIN_FETCH_TIMEOUT_SECS}–{MAX_FETCH_TIMEOUT_SECS}, got {}",
                self.fetch_timeout_secs
            );
        }
        if self.jwks_refresh_interval_secs == 0 {
            anyhow::bail!("oauth.jwks_refresh_interval_secs must be greater than 0");
        }
        if self.leeway_secs > MAX_LEEWAY_SECS {
            anyhow::bail!(
                "oauth.leeway_secs must be at most {MAX_LEEWAY_SECS} (clock skew, not a way to disable expiry), got {}",
                self.leeway_secs
            );
        }
        if let Some(age) = self.max_token_age_secs {
            if age == 0 || age > MAX_TOKEN_AGE_SECS {
                anyhow::bail!(
                    "oauth.max_token_age_secs must be 1–{MAX_TOKEN_AGE_SECS} (30 days), got {age}"
                );
            }
        }
        if !self.accept_static_bearer {
            // Not an error, but a decision with a blast radius worth a log line.
            tracing::warn!(
                "oauth.accept_static_bearer=false — API keys will be REJECTED on the HTTP surface; \
                 every existing key loses access"
            );
        }

        let mut config = OAuthConfig {
            enabled: true,
            issuer: self.issuer.clone(),
            jwks_uri: self.jwks_uri.clone(),
            audience: self.audience.clone(),
            audiences: self.audiences.clone(),
            resource: self.resource.clone(),
            required_scope: self.required_scope.clone(),
            required_scopes: self.required_scopes.clone(),
            leeway_secs: self.leeway_secs,
            require_at_jwt: self.require_at_jwt,
            allow_insecure_http: self.allow_insecure_http,
            accept_static_bearer: self.accept_static_bearer,
            allowed_client_ids: self.allowed_client_ids.clone(),
            max_token_age_secs: self.max_token_age_secs,
            required_claims: self.required_claims.clone(),
            ..OAuthConfig::default()
        };
        if let Some(v) = &self.scopes_supported {
            config.scopes_supported = Some(v.clone());
        }
        if let Some(v) = &self.scope_claims {
            config.scope_claims = v.clone();
        }
        if let Some(v) = &self.principal_claims {
            config.principal_claims = v.clone();
        }
        if let Some(names) = &self.algorithms {
            // `resolve` parses these itself; check them here first so a bad
            // algorithm names the setting the operator wrote.
            for name in names {
                oauth_resource_server::parse_algorithm(name)
                    .map_err(|e| anyhow::anyhow!("oauth.algorithms: {e}"))?;
            }
            config.algorithms = names.clone();
        }

        let resolved = config
            .resolve(KeyNaming::Dotted("oauth"))
            .map_err(|e| anyhow::anyhow!("invalid oauth configuration: {e}"))?
            .context("oauth.enabled is true but resolve returned no configuration")?;

        let mut builder = OAuthValidator::builder(&resolved)
            .fetch_timeout(Duration::from_secs(self.fetch_timeout_secs));
        if let Some(path) = &self.ca_cert {
            let expanded = expand_tilde(path);
            let pem = std::fs::read(&expanded)
                .map_err(|e| anyhow::anyhow!("read oauth.ca_cert {}: {e}", expanded.display()))?;
            builder = builder.add_root_certificate_pem(&pem);
        }
        let validator = builder
            .build()
            .map_err(|e| anyhow::anyhow!("build OAuth validator: {e}"))?;

        tracing::info!(
            issuer = %resolved.issuer,
            audiences = ?resolved.accepted_audiences(),
            max_token_age_secs = ?self.max_token_age_secs,
            leeway_secs = self.leeway_secs,
            require_at_jwt = self.require_at_jwt,
            accept_static_bearer = self.accept_static_bearer,
            "OAuth resource-server authentication enabled"
        );
        Ok(Some(Arc::new(validator)))
    }

    /// Interval for clum's own periodic JWKS re-read.
    pub fn refresh_interval(&self) -> Duration {
        Duration::from_secs(self.jwks_refresh_interval_secs.max(1))
    }
}

fn expand_tilde(path: &str) -> std::path::PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        dirs::home_dir()
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join(rest)
    } else {
        std::path::PathBuf::from(path)
    }
}

/// Drive a periodic JWKS re-read on an operator-configured interval.
///
/// The library already refreshes hourly on its own and refetches on an unknown
/// `kid`; this adds a configurable cadence so a key the IdP has *withdrawn*
/// stops being trusted sooner. Failures are logged and retried on the next
/// tick — the validator keeps serving with the keys it already holds, which is
/// the library's fail-closed behaviour, not ours to override.
pub fn spawn_refresh_loop(
    validator: Arc<OAuthValidator>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    // Weak, like the library's own background task: the loop must not keep the
    // validator alive, or it would never end once the last owner drops it.
    let weak = Arc::downgrade(&validator);
    drop(validator);
    tokio::spawn(async move {
        // Wait in short slices rather than one `interval`-long sleep: the
        // library's own loop can wake on its private `alive` watch, which is not
        // exposed, so poll the weak handle instead. Otherwise the task would
        // stay pending for up to a full cadence (an hour by default) after
        // shutdown, delaying runtime teardown.
        const PROBE: Duration = Duration::from_millis(250);
        let mut waited = Duration::ZERO;
        loop {
            tokio::time::sleep(PROBE.min(interval)).await;
            let Some(validator) = weak.upgrade() else {
                return;
            };
            waited = waited.saturating_add(PROBE);
            if waited < interval {
                // Drop the strong handle before sleeping again, or the loop
                // would itself keep the validator alive.
                drop(validator);
                continue;
            }
            waited = Duration::ZERO;
            match validator.refresh_now().await {
                Ok(keys) => tracing::debug!(keys, "OAuth signing keys re-read"),
                Err(e) => tracing::warn!(
                    error = %e,
                    "OAuth signing key re-read failed; keeping the keys already held"
                ),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled() -> OAuthSettings {
        OAuthSettings {
            enabled: true,
            issuer: "https://idp.example.com/".into(),
            audience: "https://clum.example.com:9788/mcp".into(),
            resource: "https://clum.example.com:9788/mcp".into(),
            required_scope: Some("clum".into()),
            ..OAuthSettings::default()
        }
    }

    #[test]
    fn disabled_by_default_builds_nothing() {
        assert!(OAuthSettings::default().build().unwrap().is_none());
    }

    #[test]
    fn absent_oauth_block_keeps_server_key_only() {
        let cfg: crate::server_config::ServerConfig =
            serde_norway::from_str("server_addr: \"1.2.3.4:9788\"").unwrap();
        assert!(!cfg.oauth.enabled);
        assert!(cfg.oauth.build().unwrap().is_none());
        // API keys stay accepted when the block is absent.
        assert!(cfg.oauth.accept_static_bearer);
    }

    #[test]
    fn minimal_enabled_config_builds_a_validator() {
        // No I/O at build time: keys load on first use / background refresh.
        let validator = enabled().build().unwrap().expect("enabled builds Some");
        assert!(!validator.is_ready(), "no keys fetched yet at build time");
    }

    #[test]
    fn loopback_http_issuer_is_allowed_without_opt_in() {
        let settings = OAuthSettings {
            issuer: "http://localhost:8080/auth/v1/".into(),
            ..enabled()
        };
        assert!(settings.build().unwrap().is_some());
    }

    #[test]
    fn non_loopback_http_issuer_requires_explicit_opt_in() {
        let settings = OAuthSettings {
            issuer: "http://100.64.0.1:8080/auth/v1/".into(),
            ..enabled()
        };
        assert!(
            settings.build().is_err(),
            "cleartext non-loopback must refuse"
        );
        let opted_in = OAuthSettings {
            allow_insecure_http: true,
            ..settings
        };
        assert!(opted_in.build().unwrap().is_some());
    }

    #[test]
    fn leeway_over_library_ceiling_is_refused() {
        let settings = OAuthSettings {
            leeway_secs: MAX_LEEWAY_SECS + 1,
            ..enabled()
        };
        let err = settings.build().unwrap_err().to_string();
        assert!(err.contains("leeway_secs"), "{err}");
    }

    #[test]
    fn token_age_window_is_configurable_and_bounded() {
        for age in [1_u64, 300, 3600, MAX_TOKEN_AGE_SECS] {
            let settings = OAuthSettings {
                max_token_age_secs: Some(age),
                ..enabled()
            };
            assert!(
                settings.build().unwrap().is_some(),
                "age {age} should build"
            );
        }
        for age in [0_u64, MAX_TOKEN_AGE_SECS + 1] {
            let settings = OAuthSettings {
                max_token_age_secs: Some(age),
                ..enabled()
            };
            assert!(settings.build().is_err(), "age {age} must be refused");
        }
    }

    #[test]
    fn fetch_timeout_out_of_range_is_refused() {
        for secs in [0_u64, MAX_FETCH_TIMEOUT_SECS + 1] {
            let settings = OAuthSettings {
                fetch_timeout_secs: secs,
                ..enabled()
            };
            assert!(settings.build().is_err(), "timeout {secs} must be refused");
        }
    }

    #[test]
    fn zero_refresh_interval_is_refused() {
        let settings = OAuthSettings {
            jwks_refresh_interval_secs: 0,
            ..enabled()
        };
        assert!(settings.build().is_err());
    }

    #[test]
    fn hmac_and_none_algorithms_are_refused() {
        for alg in ["HS256", "none"] {
            let settings = OAuthSettings {
                algorithms: Some(vec![alg.into()]),
                ..enabled()
            };
            assert!(settings.build().is_err(), "{alg} must be refused");
        }
    }

    #[test]
    fn rs256_and_eddsa_are_accepted() {
        for alg in ["RS256", "EdDSA"] {
            let settings = OAuthSettings {
                algorithms: Some(vec![alg.into()]),
                ..enabled()
            };
            assert!(
                settings.build().unwrap().is_some(),
                "{alg} should be accepted"
            );
        }
    }

    #[test]
    fn no_scope_and_no_at_jwt_is_refused() {
        // Otherwise an ID token minted for the same client would be a working
        // API credential; the library refuses the combination.
        let settings = OAuthSettings {
            required_scope: None,
            require_at_jwt: false,
            ..enabled()
        };
        assert!(settings.build().is_err());
    }

    #[test]
    fn unknown_oauth_key_is_a_config_error_not_silently_ignored() {
        let parsed: Result<crate::server_config::ServerConfig, _> = serde_norway::from_str(
            "server_addr: \"1.2.3.4:9788\"\noauth:\n  enabled: true\n  typo_field: 1\n",
        );
        assert!(
            parsed.is_err(),
            "a typo must not silently disable a setting"
        );
    }

    #[test]
    fn yaml_round_trip_keeps_time_settings() {
        let cfg: crate::server_config::ServerConfig = serde_norway::from_str(
            r#"server_addr: "1.2.3.4:9788"
oauth:
  enabled: true
  issuer: "https://idp.example.com/"
  audience: "https://clum.example.com:9788/mcp"
  resource: "https://clum.example.com:9788/mcp"
  required_scope: "clum"
  leeway_secs: 30
  max_token_age_secs: 600
  fetch_timeout_secs: 5
  jwks_refresh_interval_secs: 120
"#,
        )
        .unwrap();
        assert_eq!(cfg.oauth.leeway_secs, 30);
        assert_eq!(cfg.oauth.max_token_age_secs, Some(600));
        assert_eq!(cfg.oauth.fetch_timeout_secs, 5);
        assert_eq!(cfg.oauth.refresh_interval(), Duration::from_secs(120));
        assert!(cfg.oauth.build().unwrap().is_some());
    }

    #[tokio::test]
    async fn refresh_loop_does_not_keep_validator_alive() {
        // The loop holds a Weak, so dropping the last owner must let the
        // validator go away (and the task end on its next tick).
        let validator = enabled().build().unwrap().expect("enabled builds Some");
        let handle = spawn_refresh_loop(Arc::clone(&validator), Duration::from_millis(20));
        drop(validator);
        // Give the task a few ticks to observe the drop and return.
        for _ in 0..40 {
            if handle.is_finished() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            handle.is_finished(),
            "refresh loop must exit once the validator is dropped"
        );
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn loop_exits_promptly_even_with_an_hour_long_cadence() {
        // The 20ms cadence used by the other tests hides this: with the
        // production default (3600s) a single uninterruptible sleep would leave
        // the task pending for an hour after shutdown, delaying runtime
        // teardown. It must notice the drop within a probe slice instead.
        let validator = enabled().build().unwrap().expect("enabled builds Some");
        let handle = spawn_refresh_loop(Arc::clone(&validator), Duration::from_secs(3600));
        drop(validator);
        for _ in 0..40 {
            if handle.is_finished() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            handle.is_finished(),
            "loop must exit shortly after the validator is dropped, not after a full interval"
        );
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn refresh_loop_runs_while_validator_is_held() {
        let validator = enabled().build().unwrap().expect("enabled builds Some");
        let handle = spawn_refresh_loop(Arc::clone(&validator), Duration::from_millis(20));
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(!handle.is_finished(), "loop must keep running while in use");
        drop(validator);
        handle.abort();
    }
}
