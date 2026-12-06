//! M6 session lane S3: the engine's API session.
//!
//! The LocalAgent session opens its own Proton API session (for the
//! certificate refresh) from a one-time FORK of the account session.
//! ProTUN asks with `ForkSelectorNeeded`, or with an `ApiError` whose
//! `refresh_token_invalid` is set (its own refresh token died: the same
//! answer applies). The [`ForkBroker`] answers both: it forks the
//! account session OFF the pump thread (the fork is a network call), at
//! most one at a time and at most one per [`FORK_MIN_INTERVAL`], and
//! hands the selector to the connection that asked, if it is still the
//! live one.
//!
//! A fork the account session cannot make because no usable session
//! exists moves the account to REAUTHENTICATION REQUIRED (FR-7M): the
//! connection is left as it is (the kill switch stays armed) and
//! `account` reports the state until a login or logout changes the
//! session. The selector never reaches a log (FR-7P: the engine type's
//! Debug is redacted and nothing here formats it).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use protonwire_protocol::EngineForkSelector;

/// The floor between two forks: a session that rejects every selector
/// cannot turn the engine's requests into a fork loop against the API.
pub const FORK_MIN_INTERVAL: Duration = Duration::from_secs(10);

/// Why a fork produced no selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForkFailure {
    /// No usable account session exists: the user must log in again.
    ReauthenticationRequired,
    /// The fork failed for a reason a later request may not hit (a
    /// transport failure, rate limiting); a stable, never-secret reason.
    Failed(String),
}

/// Mints fork selectors from the account session.
pub trait ForkSource: Send + Sync {
    /// Forks the account session for the engine's API session.
    ///
    /// # Errors
    /// [`ForkFailure`] when no selector could be made.
    fn fork(&self) -> Result<EngineForkSelector, ForkFailure>;
}

/// What the broker hands a selector to: the live connection.
pub(crate) trait AcceptsForkSelector: Send + 'static {
    fn provide_fork_selector(&self, selector: &EngineForkSelector);
}

impl AcceptsForkSelector for protonwire_protocol::ActiveConnection {
    fn provide_fork_selector(&self, selector: &EngineForkSelector) {
        protonwire_protocol::ActiveConnection::provide_fork_selector(self, selector);
    }
}

/// The single-flight fork worker and the account's reauthentication
/// flag (shared by the connection lane, which requests forks, and the
/// account surface, which reports the flag).
#[derive(Default)]
pub struct ForkBroker {
    source: RwLock<Option<Arc<dyn ForkSource>>>,
    in_flight: AtomicBool,
    last_fork: Mutex<Option<Instant>>,
    reauthentication_required: AtomicBool,
}

impl ForkBroker {
    /// Installs the fork source (the daemon's account session).
    pub fn install(&self, source: Arc<dyn ForkSource>) {
        *self.source.write().expect("fork source lock") = Some(source);
    }

    /// Whether the last fork found no usable account session.
    pub fn reauthentication_required(&self) -> bool {
        self.reauthentication_required.load(Ordering::SeqCst)
    }

    /// The account session changed (a login, a logout, another
    /// account): the reauthentication flag described the old one.
    pub fn session_changed(&self) {
        self.reauthentication_required
            .store(false, Ordering::SeqCst);
    }

    /// Forks now, on the caller's thread (the pre-connect certificate
    /// path: no connection exists to hand the selector to). A fork the
    /// account cannot make marks reauthentication required, as the
    /// in-connection path does.
    ///
    /// # Errors
    /// [`ForkFailure`] when no selector could be made (no source is a
    /// reauthentication: no account session engine runs).
    pub fn fork_now(&self) -> Result<EngineForkSelector, ForkFailure> {
        let source = self.source.read().expect("fork source lock").clone();
        let outcome = source.map_or(Err(ForkFailure::ReauthenticationRequired), |source| {
            source.fork()
        });
        if matches!(outcome, Err(ForkFailure::ReauthenticationRequired)) {
            self.reauthentication_required.store(true, Ordering::SeqCst);
        }
        outcome
    }

    /// Sets the reauthentication flag as a failed fork would (tests).
    #[cfg(test)]
    pub(crate) fn mark_reauthentication_required(&self) {
        self.reauthentication_required.store(true, Ordering::SeqCst);
    }

    /// Answers the engine's request for a selector: forks on a worker
    /// thread and hands the result to the connection in `slot`, if it
    /// is still there. A request while a fork runs joins it (the
    /// running fork answers the same connection).
    pub(crate) fn request<C: AcceptsForkSelector>(
        self: &Arc<Self>,
        slot: &Arc<Mutex<Option<C>>>,
    ) -> Option<std::thread::JoinHandle<()>> {
        let Some(source) = self.source.read().expect("fork source lock").clone() else {
            tracing::warn!(
                "the engine asked for an API session fork, but no account session engine \
                 is running"
            );
            return None;
        };
        if self.in_flight.swap(true, Ordering::SeqCst) {
            return None;
        }
        let broker = Arc::clone(self);
        let slot = Arc::clone(slot);
        Some(std::thread::spawn(move || {
            broker.wait_for_floor();
            let outcome = source.fork();
            *broker.last_fork.lock().expect("fork floor lock") = Some(Instant::now());
            match outcome {
                Ok(selector) => {
                    let delivered = slot
                        .lock()
                        .ok()
                        .and_then(|guard| {
                            guard
                                .as_ref()
                                .map(|connection| connection.provide_fork_selector(&selector))
                        })
                        .is_some();
                    if delivered {
                        tracing::info!("handed the engine a fresh API session fork");
                    } else {
                        tracing::info!(
                            "the connection that asked for a fork is gone; the selector is \
                             dropped"
                        );
                    }
                }
                Err(ForkFailure::ReauthenticationRequired) => {
                    broker
                        .reauthentication_required
                        .store(true, Ordering::SeqCst);
                    tracing::error!(
                        "the engine needs an API session but the account session is not \
                         usable — reauthentication is required (the kill switch stays as \
                         configured)"
                    );
                }
                Err(ForkFailure::Failed(reason)) => {
                    tracing::warn!(%reason, "the API session fork failed; the engine will ask again");
                }
            }
            broker.in_flight.store(false, Ordering::SeqCst);
        }))
    }

    fn wait_for_floor(&self) {
        let last = *self.last_fork.lock().expect("fork floor lock");
        if let Some(last) = last {
            let since = last.elapsed();
            if since < FORK_MIN_INTERVAL {
                std::thread::sleep(FORK_MIN_INTERVAL - since);
            }
        }
    }
}

/// The production fork source: the installed authentication adapter,
/// forking for the engine's own app (`child_id`, the name part of the
/// app version the engine identifies as).
pub struct AuthForkSource {
    auth: Arc<dyn Fn() -> Option<Arc<dyn protonwire_api::AuthenticationApi>> + Send + Sync>,
    child_id: String,
}

impl AuthForkSource {
    /// A source over `auth` (the daemon's auth cell read) forking for
    /// the app named by `app_version` (`name@version`).
    pub fn new(
        auth: Arc<dyn Fn() -> Option<Arc<dyn protonwire_api::AuthenticationApi>> + Send + Sync>,
        app_version: &str,
    ) -> Self {
        let child_id = app_version
            .split_once('@')
            .map_or(app_version, |(name, _)| name)
            .to_owned();
        Self { auth, child_id }
    }
}

impl ForkSource for AuthForkSource {
    fn fork(&self) -> Result<EngineForkSelector, ForkFailure> {
        let Some(auth) = (self.auth)() else {
            return Err(ForkFailure::ReauthenticationRequired);
        };
        match auth.fork(&self.child_id) {
            // The adapter has no cookie store: no cookies ride along.
            Ok(selector) => Ok(EngineForkSelector::new(
                selector.as_str().to_owned(),
                Vec::new(),
            )),
            Err(protonwire_api::ApiError::InvalidState(_)) => {
                Err(ForkFailure::ReauthenticationRequired)
            }
            Err(error) => Err(ForkFailure::Failed(error.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Recorder {
        provided: Mutex<usize>,
    }

    struct Live(Arc<Recorder>);

    impl AcceptsForkSelector for Live {
        fn provide_fork_selector(&self, _selector: &EngineForkSelector) {
            *self.0.provided.lock().unwrap() += 1;
        }
    }

    struct Scripted(Mutex<Vec<Result<EngineForkSelector, ForkFailure>>>);

    impl ForkSource for Scripted {
        fn fork(&self) -> Result<EngineForkSelector, ForkFailure> {
            self.0.lock().unwrap().remove(0)
        }
    }

    fn broker(outcomes: Vec<Result<EngineForkSelector, ForkFailure>>) -> Arc<ForkBroker> {
        let broker = Arc::new(ForkBroker::default());
        broker.install(Arc::new(Scripted(Mutex::new(outcomes))));
        broker
    }

    fn selector() -> EngineForkSelector {
        EngineForkSelector::new(
            "the-selector-secret".into(),
            vec![("Session-Id".into(), "c".into())],
        )
    }

    #[test]
    fn a_fork_reaches_the_live_connection() {
        let broker = broker(vec![Ok(selector())]);
        let recorder = Arc::new(Recorder::default());
        let slot = Arc::new(Mutex::new(Some(Live(Arc::clone(&recorder)))));
        broker
            .request(&slot)
            .expect("a fork starts")
            .join()
            .unwrap();
        assert_eq!(*recorder.provided.lock().unwrap(), 1);
        assert!(!broker.reauthentication_required());
    }

    #[test]
    fn a_retired_connection_gets_nothing() {
        let broker = broker(vec![Ok(selector())]);
        let slot: Arc<Mutex<Option<Live>>> = Arc::new(Mutex::new(None));
        broker
            .request(&slot)
            .expect("a fork starts")
            .join()
            .unwrap();
    }

    #[test]
    fn no_usable_session_requires_reauthentication_until_the_session_changes() {
        let broker = broker(vec![Err(ForkFailure::ReauthenticationRequired)]);
        let recorder = Arc::new(Recorder::default());
        let slot = Arc::new(Mutex::new(Some(Live(Arc::clone(&recorder)))));
        broker
            .request(&slot)
            .expect("a fork starts")
            .join()
            .unwrap();
        assert!(broker.reauthentication_required());
        assert_eq!(*recorder.provided.lock().unwrap(), 0);
        broker.session_changed();
        assert!(!broker.reauthentication_required());
    }

    #[test]
    fn a_request_while_a_fork_runs_joins_it() {
        let broker = broker(vec![Ok(selector())]);
        broker.in_flight.store(true, Ordering::SeqCst);
        let slot: Arc<Mutex<Option<Live>>> = Arc::new(Mutex::new(None));
        assert!(broker.request(&slot).is_none(), "no second worker");
    }

    #[test]
    fn without_a_source_nothing_forks() {
        let broker = Arc::new(ForkBroker::default());
        let slot: Arc<Mutex<Option<Live>>> = Arc::new(Mutex::new(None));
        assert!(broker.request(&slot).is_none());
    }

    #[test]
    fn the_child_id_is_the_app_name() {
        let source = AuthForkSource::new(Arc::new(|| None), "linux-vpn-gui@6.2.0");
        assert_eq!(source.child_id, "linux-vpn-gui");
        assert_eq!(
            source.fork().unwrap_err(),
            ForkFailure::ReauthenticationRequired
        );
    }

    #[test]
    fn the_selector_never_renders() {
        let rendered = format!("{:?}", selector());
        assert!(!rendered.contains("the-selector-secret"), "{rendered}");
        assert!(!rendered.contains("Session-Id\", \"c"), "{rendered}");
    }
}
