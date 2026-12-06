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

/// A fork asked for by a connection other than the one the running
/// fork answers: it runs once that fork finishes.
type QueuedFork = Box<dyn FnOnce() + Send>;

/// The single-flight fork worker and the account's reauthentication
/// flag (shared by the connection lane, which requests forks, and the
/// account surface, which reports the flag).
pub struct ForkBroker {
    source: RwLock<Option<Arc<dyn ForkSource>>>,
    /// The connection slot the running fork answers (its address), if
    /// one runs. A request for the SAME slot joins it; a request for
    /// another slot (a replacement connection) is queued, never
    /// dropped: the running fork's selector goes only to its own slot.
    in_flight: Mutex<Option<usize>>,
    /// The latest queued request from another slot (taken under the
    /// `in_flight` lock, so a request is never lost between them).
    queued: Mutex<Option<QueuedFork>>,
    /// Serializes every fork (both paths) across the floor wait.
    forking: Mutex<()>,
    last_fork: Mutex<Option<Instant>>,
    floor: Duration,
    reauthentication_required: AtomicBool,
}

impl Default for ForkBroker {
    fn default() -> Self {
        Self {
            source: RwLock::new(None),
            in_flight: Mutex::new(None),
            queued: Mutex::new(None),
            forking: Mutex::new(()),
            last_fork: Mutex::new(None),
            floor: FORK_MIN_INTERVAL,
            reauthentication_required: AtomicBool::new(false),
        }
    }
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
    /// in-connection path does. Paced and serialized with every other
    /// fork (it may wait out the floor).
    ///
    /// # Errors
    /// [`ForkFailure`] when no selector could be made (no source is a
    /// reauthentication: no account session engine runs).
    pub fn fork_now(&self) -> Result<EngineForkSelector, ForkFailure> {
        let source = self.source.read().expect("fork source lock").clone();
        let outcome = source.map_or(Err(ForkFailure::ReauthenticationRequired), |source| {
            self.paced_fork(source.as_ref())
        });
        if matches!(outcome, Err(ForkFailure::ReauthenticationRequired)) {
            self.reauthentication_required.store(true, Ordering::SeqCst);
        }
        outcome
    }

    /// A broker with no pacing floor (tests that are not about it).
    #[cfg(test)]
    pub(crate) fn without_floor() -> Self {
        Self {
            floor: Duration::ZERO,
            ..Self::default()
        }
    }

    /// Sets the reauthentication flag as a failed fork would (tests).
    #[cfg(test)]
    pub(crate) fn mark_reauthentication_required(&self) {
        self.reauthentication_required.store(true, Ordering::SeqCst);
    }

    /// Answers the engine's request for a selector: forks on a worker
    /// thread and hands the result to the connection in `slot`, if it
    /// is still there. A request for the same slot while a fork runs
    /// joins it; a request for another slot runs after it.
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
        let key = Arc::as_ptr(slot).cast::<()>() as usize;
        {
            let mut in_flight = self.in_flight.lock().expect("fork flight lock");
            match *in_flight {
                Some(running) if running == key => return None,
                Some(_) => {
                    let broker = Arc::clone(self);
                    let slot = Arc::clone(slot);
                    *self.queued.lock().expect("fork queue lock") = Some(Box::new(move || {
                        let _ = broker.request(&slot);
                    }));
                    return None;
                }
                None => *in_flight = Some(key),
            }
        }
        let broker = Arc::clone(self);
        let slot = Arc::clone(slot);
        Some(std::thread::spawn(move || {
            let outcome = broker.paced_fork(source.as_ref());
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
            let queued = {
                let mut in_flight = broker.in_flight.lock().expect("fork flight lock");
                *in_flight = None;
                broker.queued.lock().expect("fork queue lock").take()
            };
            if let Some(queued) = queued {
                queued();
            }
        }))
    }

    /// Every fork, pre-connect or in-connection, runs here: one at a
    /// time, and never sooner than the floor after the previous one
    /// (a retrying connect cannot outpace the API-abuse floor).
    fn paced_fork(&self, source: &dyn ForkSource) -> Result<EngineForkSelector, ForkFailure> {
        let _serial = self.forking.lock().expect("fork serial lock");
        self.wait_for_floor();
        let outcome = source.fork();
        *self.last_fork.lock().expect("fork floor lock") = Some(Instant::now());
        outcome
    }

    fn wait_for_floor(&self) {
        let last = *self.last_fork.lock().expect("fork floor lock");
        if let Some(last) = last {
            let since = last.elapsed();
            if since < self.floor {
                std::thread::sleep(self.floor - since);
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
    fn a_request_from_the_same_connection_joins_the_running_fork() {
        let broker = broker(vec![Ok(selector())]);
        let slot: Arc<Mutex<Option<Live>>> = Arc::new(Mutex::new(None));
        *broker.in_flight.lock().unwrap() = Some(Arc::as_ptr(&slot).cast::<()>() as usize);
        assert!(broker.request(&slot).is_none(), "no second worker");
        assert!(broker.queued.lock().unwrap().is_none(), "nothing queued");
    }

    /// A fork source that blocks until released (the running fork).
    struct Gated {
        release: Mutex<std::sync::mpsc::Receiver<()>>,
        forks: Mutex<usize>,
    }

    impl ForkSource for Gated {
        fn fork(&self) -> Result<EngineForkSelector, ForkFailure> {
            let first = {
                let mut forks = self.forks.lock().unwrap();
                *forks += 1;
                *forks == 1
            };
            if first {
                self.release.lock().unwrap().recv().unwrap();
            }
            Ok(selector())
        }
    }

    #[test]
    fn a_replacement_connection_gets_its_own_fork_after_the_running_one() {
        let (release, gate) = std::sync::mpsc::channel();
        let source = Arc::new(Gated {
            release: Mutex::new(gate),
            forks: Mutex::new(0),
        });
        let broker = Arc::new(ForkBroker {
            floor: Duration::ZERO,
            ..ForkBroker::default()
        });
        broker.install(Arc::clone(&source) as Arc<dyn ForkSource>);
        // The first connection asks, then retires mid-fork.
        let old = Arc::new(Mutex::new(Some(Live(Arc::new(Recorder::default())))));
        let running = broker.request(&old).expect("a fork starts");
        old.lock().unwrap().take();
        // Its replacement asks while that fork still runs.
        let recorder = Arc::new(Recorder::default());
        let replacement = Arc::new(Mutex::new(Some(Live(Arc::clone(&recorder)))));
        assert!(
            broker.request(&replacement).is_none(),
            "queued, not started"
        );
        release.send(()).unwrap();
        running.join().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while *recorder.provided.lock().unwrap() == 0 {
            assert!(
                Instant::now() < deadline,
                "the replacement never got a selector"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(*source.forks.lock().unwrap(), 2);
    }

    #[test]
    fn without_a_source_nothing_forks() {
        let broker = Arc::new(ForkBroker::default());
        let slot: Arc<Mutex<Option<Live>>> = Arc::new(Mutex::new(None));
        assert!(broker.request(&slot).is_none());
    }

    /// The pre-connect path keeps the floor too, and shares it with the
    /// in-connection worker.
    #[test]
    fn pre_connect_forks_keep_the_floor_shared_with_the_worker() {
        let floor = Duration::from_millis(150);
        let broker = Arc::new(ForkBroker {
            floor,
            ..ForkBroker::default()
        });
        broker.install(Arc::new(Scripted(Mutex::new(vec![
            Ok(selector()),
            Ok(selector()),
            Ok(selector()),
        ]))));
        let started = Instant::now();
        broker.fork_now().expect("first fork");
        broker.fork_now().expect("second fork");
        assert!(started.elapsed() >= floor, "a retry outpaced the floor");
        let slot = Arc::new(Mutex::new(Some(Live(Arc::new(Recorder::default())))));
        let before = Instant::now();
        broker
            .request(&slot)
            .expect("a fork starts")
            .join()
            .unwrap();
        assert!(
            before.elapsed() >= floor / 2,
            "the worker ignored the floor"
        );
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
