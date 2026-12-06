//! The LocalAgent certificate, fetched OUTSIDE a connection (M6 session
//! lane S3).
//!
//! A LocalAgent connection needs a certificate for its WireGuard key and
//! an API session to refresh it. Without either, the engine asks for a
//! fork selector only after the tunnel is up — and by then the host's
//! routes and DNS point into a tunnel that is not usable yet, so the
//! daemon's own API calls cannot get out (found in the S3 live test).
//! protun's answer is [`CertificateManager`]: fetch the certificate (and
//! store the key and the API session) in the connection's cache BEFORE
//! connecting. [`EngineCertificates`] wraps it so no protun type leaks
//! into the daemon.

use std::sync::Arc;

use protun::api::cert_refresh::{
    CertificateManager, CertificateRefreshConfig, CertificateRefreshResult, RefreshPolicy,
};
use protun::api::connection::PersistentCache;
use protun::api::coordination::{Coordination, Coordinator};

use crate::engine::{EngineForkSelector, EngineMuonEnv, muon_env_to_protun};

/// How long before the certificate's own refresh time it counts as due
/// (seconds): a connection never starts on a certificate about to be
/// refreshed.
pub const CERTIFICATE_REFRESH_MARGIN_SECS: u64 = 60;

/// What one certificate refresh did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateOutcome {
    /// A certificate is stored and current.
    Stored,
    /// No usable API session is stored (or the stored one was
    /// rejected): a fork selector is needed.
    SessionNeeded,
    /// A connection of the user took over, or one is active: the
    /// connection handles the certificate itself.
    Deferred,
    /// The refresh failed; a stable, never-secret reason.
    Failed(String),
}

/// A connection's part in the certificate-refresh coordination: the
/// refresher's coordinator and the user whose session it protects. A
/// connection started with it holds the user's connection lock, so an
/// outside refresh yields to it, and it waits out a running one.
#[derive(Clone)]
pub struct EngineCoordination {
    pub(crate) inner: Coordination,
}

impl std::fmt::Debug for EngineCoordination {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EngineCoordination")
    }
}

/// The certificate refresher over the connection's cache.
pub struct EngineCertificates {
    manager: Arc<CertificateManager>,
    coordinator: Arc<Coordinator>,
}

struct AlwaysSchedule;

impl RefreshPolicy for AlwaysSchedule {
    fn should_schedule_refresh(&self, _user_id: String) -> bool {
        true
    }
}

impl EngineCertificates {
    /// A refresher identifying as the engine does (`user_agent`,
    /// `app_version`, `muon_env` must equal the connection's LocalAgent
    /// mode), with its refresh lock files in `lock_dir`.
    pub fn new(
        user_agent: String,
        app_version: String,
        muon_env: EngineMuonEnv,
        lock_dir: &std::path::Path,
    ) -> Self {
        let coordinator = Coordinator::file_based(lock_dir.display().to_string());
        let manager = CertificateManager::new(
            CertificateRefreshConfig {
                user_agent,
                app_version,
                muon_env: muon_env_to_protun(muon_env),
                certificate_duration: None,
            },
            Arc::clone(&coordinator),
            Box::new(AlwaysSchedule),
        );
        Self {
            manager,
            coordinator,
        }
    }

    /// The coordination a connection for `user_id` takes part in (the
    /// same coordinator as this refresher's).
    pub fn coordination(&self, user_id: &str) -> EngineCoordination {
        EngineCoordination {
            inner: Coordination {
                coordinator: Arc::clone(&self.coordinator),
                user_id: user_id.to_owned(),
            },
        }
    }

    /// Whether the cache lacks a current certificate (none stored, or
    /// its refresh time is within [`CERTIFICATE_REFRESH_MARGIN_SECS`]).
    pub fn due(&self, user_id: &str, cache: Box<dyn PersistentCache>) -> bool {
        // protun answers the wall-clock now for an empty cache.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        self.manager
            .next_refresh_at(user_id.to_owned(), cache)
            .is_none_or(|refresh_at| refresh_at <= now + CERTIFICATE_REFRESH_MARGIN_SECS)
    }

    /// Refreshes with the stored API session, when one is stored.
    /// Blocks (bounded by protun at 150 s).
    pub fn refresh_stored(
        &self,
        user_id: &str,
        cache: Box<dyn PersistentCache>,
    ) -> CertificateOutcome {
        map(self.manager.force_refresh(user_id.to_owned(), cache, false))
    }

    /// Opens a new API session from `selector`, then fetches and stores
    /// the certificate. Blocks (bounded by protun at 150 s).
    pub fn refresh_with(
        &self,
        user_id: &str,
        cache: Box<dyn PersistentCache>,
        selector: &EngineForkSelector,
    ) -> CertificateOutcome {
        map(self
            .manager
            .feed_selector(user_id.to_owned(), cache, selector.to_protun()))
    }
}

fn map(result: CertificateRefreshResult) -> CertificateOutcome {
    match result {
        CertificateRefreshResult::Success { .. } => CertificateOutcome::Stored,
        CertificateRefreshResult::SessionNeeded => CertificateOutcome::SessionNeeded,
        CertificateRefreshResult::Cancelled | CertificateRefreshResult::SkippedConnectionActive => {
            CertificateOutcome::Deferred
        }
        // Scheduling is always on (AlwaysSchedule) and force/feed never
        // answer NotDue; both read as "nothing was stored".
        CertificateRefreshResult::NotDue { .. } | CertificateRefreshResult::Disabled => {
            CertificateOutcome::Failed("the refresh did not run".to_owned())
        }
        CertificateRefreshResult::Failed { error, .. } => {
            CertificateOutcome::Failed(describe(&error))
        }
    }
}

/// A never-secret description of a refresh error: the endpoint and the
/// codes, never the server's message text.
fn describe(error: &protun::api::events::ErrorEvent) -> String {
    use protun::api::events::ErrorEvent;
    match error {
        ErrorEvent::ApiError {
            endpoint,
            http_code,
            proton_code,
            ..
        } => format!(
            "the {endpoint:?} request failed (http {}, code {})",
            http_code.map_or("none".to_owned(), |code| code.to_string()),
            proton_code.map_or("none".to_owned(), |code| code.to_string()),
        ),
        ErrorEvent::ForkSelectorNeeded => "a new fork selector is needed".to_owned(),
        ErrorEvent::CertificateRefreshFatalError => "the certificate refresh gave up".to_owned(),
        ErrorEvent::LocalAgentSettingPolicyRefused { .. } => "a setting was refused".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NullCache;

    #[test]
    fn an_empty_cache_is_due() {
        let dir = std::env::temp_dir().join(format!("protonwire-certs-{}", std::process::id()));
        let certificates = EngineCertificates::new(
            "ProtonWire".into(),
            "linux-vpn-gui@6.2.0".into(),
            EngineMuonEnv::Prod,
            &dir,
        );
        assert!(certificates.due("user", Box::new(NullCache::default())));
    }

    /// A connection joins the refresher's OWN coordinator, for the
    /// user it refreshes (the Codex P2: one lock set excludes both).
    #[test]
    fn a_connection_shares_the_refreshers_coordinator() {
        let dir = std::env::temp_dir().join(format!("protonwire-coord-{}", std::process::id()));
        let certificates = EngineCertificates::new(
            "ProtonWire".into(),
            "linux-vpn-gui.2.0".into(),
            EngineMuonEnv::Prod,
            &dir,
        );
        let coordination = certificates.coordination("user-1");
        assert!(Arc::ptr_eq(
            &coordination.inner.coordinator,
            &certificates.coordinator
        ));
        assert_eq!(coordination.inner.user_id, "user-1");
    }

    #[test]
    fn outcomes_map_without_message_text() {
        use protun::api::events::{ApiEndpoint, ErrorEvent};
        let failed = map(CertificateRefreshResult::Failed {
            error: ErrorEvent::ApiError {
                endpoint: ApiEndpoint::CertificateRefresh,
                http_code: Some(422),
                proton_code: Some(2001),
                message: Some("secret-ish server text".into()),
                refresh_token_invalid: false,
            },
            retryable: false,
            next_attempt_at: None,
        });
        let CertificateOutcome::Failed(reason) = failed else {
            panic!("a failure maps to Failed");
        };
        assert!(
            reason.contains("422") && reason.contains("2001"),
            "{reason}"
        );
        assert!(!reason.contains("secret-ish"), "{reason}");
        assert_eq!(
            map(CertificateRefreshResult::SessionNeeded),
            CertificateOutcome::SessionNeeded
        );
        assert_eq!(
            map(CertificateRefreshResult::SkippedConnectionActive),
            CertificateOutcome::Deferred
        );
    }
}
