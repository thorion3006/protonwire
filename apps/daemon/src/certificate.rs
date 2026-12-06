//! M6 session lane S3: the LocalAgent certificate, fetched BEFORE a
//! connection.
//!
//! The S3 live test found the in-connection path unworkable for a first
//! connection: the engine asks for a fork selector only once the tunnel
//! is up, when the host's routes and DNS already point into it, so the
//! daemon's own fork request cannot reach the API. The
//! [`CertificateWarmer`] instead stores the certificate, the key and the
//! engine's API session in the connection's cache before any route or
//! firewall rule changes:
//!
//! - on login and on a restored session (in the background), and
//! - on connect, when the cache holds no current certificate: the
//!   connect waits a bounded time and refuses typed if the certificate
//!   is not there (never a connect that strands the host in a tunnel it
//!   cannot authenticate).
//!
//! It first refreshes with the stored engine API session; only when
//! none is usable does it fork the account session. One refresh runs at
//! a time; concurrent callers join it.
//!
//! Every refresh is FENCED to the account session it started under. A
//! logout or account switch calls [`CertificateWarmer::invalidate`]
//! BEFORE the cache is cleared: it bumps the session epoch (waiting out
//! any cache write in progress) and detaches the running flight, so the
//! old worker's later writes are dropped, the new account never joins
//! the old flight, and the old flight reports no certificate.

use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::Duration;

use protonwire_protocol::{CertificateOutcome, EngineForkSelector};

use crate::fork::{ForkBroker, ForkFailure};

/// How long a connect waits for a running refresh: inside the IPC
/// request deadline (10 s) with room for the connect itself.
pub const CONNECT_CERTIFICATE_WAIT: Duration = Duration::from_secs(4);

/// Why the certificate is not there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateFailure {
    /// No account session is logged in.
    NotLoggedIn,
    /// The account session cannot fork: log in again.
    ReauthenticationRequired,
    /// The refresh is still running.
    Pending,
    /// The account session changed while the connect was being
    /// approved: retry.
    SessionChanged,
    /// A live connection holds the certificate refresh and no current
    /// certificate is cached: disconnect, then connect.
    HeldByConnection,
    /// The refresh failed; a stable, never-secret reason.
    Failed(String),
}

impl std::fmt::Display for CertificateFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotLoggedIn => formatter.write_str(
                "no account is logged in — the VPN certificate needs an account session",
            ),
            Self::ReauthenticationRequired => {
                formatter.write_str("the account session can no longer be used — log in again")
            }
            Self::SessionChanged => {
                formatter.write_str("the account session changed during the connect — retry")
            }
            Self::HeldByConnection => formatter.write_str(
                "the running connection holds the VPN certificate refresh and no current \
                 certificate is stored — disconnect, then connect",
            ),
            Self::Pending => formatter
                .write_str("the VPN certificate is still being fetched — retry in a few seconds"),
            Self::Failed(reason) => write!(formatter, "the VPN certificate fetch failed: {reason}"),
        }
    }
}

/// The account session a refresh belongs to: the epoch it started
/// under. A cache write holds the epoch's read lock across its check
/// and the write, and [`CertificateWarmer::invalidate`] takes the write
/// lock, so no stale write can land after an invalidation returns.
#[derive(Clone)]
pub struct Fence {
    epoch: Arc<RwLock<u64>>,
    expected: u64,
}

impl Fence {
    /// Runs `write` only while the fence's session is still current.
    /// Returns whether it ran.
    pub fn write(&self, write: impl FnOnce()) -> bool {
        let epoch = self.epoch.read().expect("certificate epoch lock");
        if *epoch != self.expected {
            return false;
        }
        write();
        true
    }

    /// Whether the fence's session is still current.
    pub fn current(&self) -> bool {
        *self.epoch.read().expect("certificate epoch lock") == self.expected
    }
}

/// The certificate operations over the connection's cache (production:
/// protun's certificate manager over the persistence facade). Every
/// cache write goes through `fence`.
pub trait CertificateStore: Send + Sync {
    /// Whether no current certificate is stored for `user`.
    fn due(&self, user: &str) -> bool;
    /// Refreshes with the stored engine API session.
    fn refresh_stored(&self, user: &str, fence: &Fence) -> CertificateOutcome;
    /// Opens a new engine API session from `selector` and refreshes.
    fn refresh_with(
        &self,
        user: &str,
        selector: &EngineForkSelector,
        fence: &Fence,
    ) -> CertificateOutcome;
    /// The refresh coordination a connection for `user` joins (M6 S3:
    /// the live engine and this store share one cache). `None`: no
    /// coordination (test stores).
    fn coordination(&self, _user: &str) -> Option<protonwire_protocol::EngineCoordination> {
        None
    }
}

/// The facade cache with its writes fenced to one account session (a
/// stale refresh's reads see nothing either).
pub(crate) struct FencedCache {
    inner: protonwire_protocol::SharedFacadeCache,
    fence: Fence,
}

impl FencedCache {
    /// The facade cache, its writes fenced by `fence`.
    pub(crate) fn new(facade: Arc<protonwire_protocol::PersistenceFacade>, fence: Fence) -> Self {
        Self {
            inner: protonwire_protocol::SharedFacadeCache(facade),
            fence,
        }
    }
}

impl protonwire_protocol::protun::api::connection::PersistentCache for FencedCache {
    fn put(&self, key: protonwire_protocol::protun::api::connection::CacheKey, bytes: Vec<u8>) {
        self.fence.write(|| self.inner.put(key, bytes));
    }
    fn get(&self, key: protonwire_protocol::protun::api::connection::CacheKey) -> Option<Vec<u8>> {
        if self.fence.current() {
            self.inner.get(key)
        } else {
            None
        }
    }
    fn remove(&self, key: protonwire_protocol::protun::api::connection::CacheKey) {
        self.fence.write(|| self.inner.remove(key));
    }
    fn clear_all(&self) {
        self.fence.write(|| self.inner.clear_all());
    }
}

/// The production store: protun's manager over the daemon's facade.
pub struct EngineCertificateStore {
    certificates: protonwire_protocol::EngineCertificates,
    facade: Arc<protonwire_protocol::PersistenceFacade>,
}

impl EngineCertificateStore {
    /// A store over `facade` (the connection lane's cache).
    pub fn new(
        certificates: protonwire_protocol::EngineCertificates,
        facade: Arc<protonwire_protocol::PersistenceFacade>,
    ) -> Self {
        Self {
            certificates,
            facade,
        }
    }

    fn cache(&self) -> Box<dyn protonwire_protocol::protun::api::connection::PersistentCache> {
        Box::new(protonwire_protocol::SharedFacadeCache(Arc::clone(
            &self.facade,
        )))
    }

    fn fenced(
        &self,
        fence: &Fence,
    ) -> Box<dyn protonwire_protocol::protun::api::connection::PersistentCache> {
        Box::new(FencedCache {
            inner: protonwire_protocol::SharedFacadeCache(Arc::clone(&self.facade)),
            fence: fence.clone(),
        })
    }
}

impl CertificateStore for EngineCertificateStore {
    fn due(&self, user: &str) -> bool {
        self.certificates.due(user, self.cache())
    }
    fn refresh_stored(&self, user: &str, fence: &Fence) -> CertificateOutcome {
        self.certificates.refresh_stored(user, self.fenced(fence))
    }
    fn refresh_with(
        &self,
        user: &str,
        selector: &EngineForkSelector,
        fence: &Fence,
    ) -> CertificateOutcome {
        self.certificates
            .refresh_with(user, self.fenced(fence), selector)
    }
    fn coordination(&self, user: &str) -> Option<protonwire_protocol::EngineCoordination> {
        Some(self.certificates.coordination(user))
    }
}

/// One refresh: the epoch it runs under, and its result once done.
struct FlightState {
    epoch: u64,
    result: Mutex<Option<Result<(), CertificateFailure>>>,
    done: Condvar,
}

type Flight = Arc<FlightState>;

/// The single-flight certificate refresher.
pub struct CertificateWarmer {
    store: RwLock<Option<Arc<dyn CertificateStore>>>,
    forks: Arc<ForkBroker>,
    account: Mutex<Option<String>>,
    flight: Mutex<Option<Flight>>,
    /// The account-session epoch (see [`Fence`]).
    epoch: Arc<RwLock<u64>>,
}

impl CertificateWarmer {
    /// A warmer forking through `forks` (it also carries the
    /// reauthentication flag); inert until a store is installed.
    pub fn new(forks: Arc<ForkBroker>) -> Self {
        Self {
            store: RwLock::new(None),
            forks,
            account: Mutex::new(None),
            flight: Mutex::new(None),
            epoch: Arc::new(RwLock::new(0)),
        }
    }

    /// Installs the certificate store (the production lane's cache).
    pub fn install(&self, store: Arc<dyn CertificateStore>) {
        *self.store.write().expect("certificate store lock") = Some(store);
    }

    /// The refresh coordination the next connection joins: the current
    /// account's, over the installed store (`None` without either).
    pub fn coordination(&self) -> Option<protonwire_protocol::EngineCoordination> {
        let store = self.store.read().expect("certificate store lock").clone()?;
        let account = self
            .account
            .lock()
            .expect("certificate account lock")
            .clone()?;
        store.coordination(&account)
    }

    /// A fence for the CURRENT account session: the live connection's
    /// cache writes go through it, so a logout or account switch (which
    /// invalidates before clearing the cache) cannot be undone by a
    /// connection that outlives it.
    pub fn fence(&self) -> Fence {
        let _slot = self.flight.lock().expect("certificate flight slot lock");
        Fence {
            epoch: Arc::clone(&self.epoch),
            expected: *self.epoch.read().expect("certificate epoch lock"),
        }
    }

    /// Ends the current account session's refreshes: bumps the epoch
    /// (returning only once no fenced cache write is in progress) and
    /// detaches the running flight. Call it BEFORE clearing the
    /// engine's cache on a logout or account switch.
    pub fn invalidate(&self) {
        // ONE critical section under the flight slot lock, shared with
        // start(): the account clears and the epoch bumps together, so
        // start() reads either (old account, old epoch) — a flight this
        // detaches and fences — or (no account). An old account can
        // never pair with the new epoch.
        let mut slot = self.flight.lock().expect("certificate flight slot lock");
        *self.account.lock().expect("certificate account lock") = None;
        *self.epoch.write().expect("certificate epoch lock") += 1;
        *slot = None;
    }

    /// The account session changed: `account` is the new account (None
    /// after a logout). Invalidates the old session's refreshes; a
    /// logged-in account warms in the background.
    pub fn session_changed(self: &Arc<Self>, account: Option<String>) {
        self.invalidate();
        *self.account.lock().expect("certificate account lock") = account.clone();
        if account.is_some() {
            let _ = self.start();
        }
    }

    /// Starts a background refresh for the current account, if one is
    /// logged in and a store is installed (startup: the store arrives
    /// after a restored session).
    pub fn warm(self: &Arc<Self>) {
        let _ = self.start();
    }

    /// Makes sure a current certificate is stored before a connection
    /// starts, waiting up to `wait` for a refresh. `Ok(Some(fence))`:
    /// the approval, bound to the account session it checked (the lane
    /// re-checks it before touching routes); `Ok(None)` without a store
    /// installed (the agent-less lanes have no certificate).
    ///
    /// # Errors
    /// [`CertificateFailure`] when no current certificate is stored.
    pub fn ensure(self: &Arc<Self>, wait: Duration) -> Result<Option<Fence>, CertificateFailure> {
        let Some(store) = self.store.read().expect("certificate store lock").clone() else {
            return Ok(None);
        };
        // The approval is for ONE account session: the account and its
        // epoch are read together (under the slot lock, as start() and
        // invalidate() do).
        let (account, fence) = {
            let _slot = self.flight.lock().expect("certificate flight slot lock");
            let account = self
                .account
                .lock()
                .expect("certificate account lock")
                .clone();
            let fence = Fence {
                epoch: Arc::clone(&self.epoch),
                expected: *self.epoch.read().expect("certificate epoch lock"),
            };
            (account, fence)
        };
        let Some(account) = account else {
            return Err(CertificateFailure::NotLoggedIn);
        };
        if store.due(&account) {
            let Some(flight) = self.start() else {
                return Err(CertificateFailure::NotLoggedIn);
            };
            if flight.epoch != fence.expected {
                return Err(CertificateFailure::SessionChanged);
            }
            let guard = flight.result.lock().expect("certificate flight lock");
            let (guard, _) = flight
                .done
                .wait_timeout_while(guard, wait, |outcome| outcome.is_none())
                .expect("certificate flight wait");
            guard.clone().unwrap_or(Err(CertificateFailure::Pending))?;
        }
        if !fence.current() {
            return Err(CertificateFailure::SessionChanged);
        }
        Ok(Some(fence))
    }

    /// Starts a refresh, or joins the running one of the SAME session.
    fn start(self: &Arc<Self>) -> Option<Flight> {
        let store = self.store.read().expect("certificate store lock").clone()?;
        let mut slot = self.flight.lock().expect("certificate flight slot lock");
        // The account AND the epoch are read under the slot lock:
        // invalidate() clears the one and bumps the other under it, so
        // the pair always belongs to one session.
        let account = self
            .account
            .lock()
            .expect("certificate account lock")
            .clone()?;
        let epoch = *self.epoch.read().expect("certificate epoch lock");
        if let Some(flight) = slot.as_ref().filter(|flight| flight.epoch == epoch) {
            return Some(Arc::clone(flight));
        }
        let flight: Flight = Arc::new(FlightState {
            epoch,
            result: Mutex::new(None),
            done: Condvar::new(),
        });
        *slot = Some(Arc::clone(&flight));
        drop(slot);
        let fence = Fence {
            epoch: Arc::clone(&self.epoch),
            expected: epoch,
        };
        let warmer = Arc::clone(self);
        let worker_flight = Arc::clone(&flight);
        std::thread::spawn(move || {
            let mut outcome = warmer.refresh(store.as_ref(), &account, &fence);
            if outcome.is_ok() && !fence.current() {
                // The session changed mid-refresh: whatever it fetched
                // was dropped by the fence.
                outcome = Err(CertificateFailure::Failed(
                    "the account session changed during the fetch".to_owned(),
                ));
            }
            match &outcome {
                Ok(()) => tracing::info!("the VPN certificate is stored"),
                Err(failure) => tracing::warn!(%failure, "the VPN certificate is not stored"),
            }
            // The slot clears (if it still holds THIS flight) BEFORE the
            // result publishes: a caller woken by it that asks again
            // starts a fresh refresh.
            {
                let mut slot = warmer.flight.lock().expect("certificate flight slot lock");
                if slot
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, &worker_flight))
                {
                    *slot = None;
                }
            }
            *worker_flight
                .result
                .lock()
                .expect("certificate flight lock") = Some(outcome);
            worker_flight.done.notify_all();
        });
        Some(flight)
    }

    /// A refresh that yielded to a live connection (it holds the user's
    /// refresh coordination) stored nothing: it is a success only when a
    /// current certificate is cached anyway. A logout + login with the
    /// VPN still up clears the cache while the old connection holds the
    /// lock: the next connect must not start on an empty cache.
    fn deferred(store: &dyn CertificateStore, account: &str) -> Result<(), CertificateFailure> {
        if store.due(account) {
            Err(CertificateFailure::HeldByConnection)
        } else {
            Ok(())
        }
    }

    fn refresh(
        &self,
        store: &dyn CertificateStore,
        account: &str,
        fence: &Fence,
    ) -> Result<(), CertificateFailure> {
        if !store.due(account) {
            return Ok(());
        }
        match store.refresh_stored(account, fence) {
            CertificateOutcome::Stored => return Ok(()),
            CertificateOutcome::Deferred => return Self::deferred(store, account),
            CertificateOutcome::SessionNeeded => {}
            // A stored session that failed for another reason may still
            // be fine; a fork would not help a transport failure.
            CertificateOutcome::Failed(reason) => return Err(CertificateFailure::Failed(reason)),
        }
        let selector = self.forks.fork_now().map_err(|failure| match failure {
            ForkFailure::ReauthenticationRequired => CertificateFailure::ReauthenticationRequired,
            ForkFailure::Failed(reason) => CertificateFailure::Failed(reason),
        })?;
        match store.refresh_with(account, &selector, fence) {
            CertificateOutcome::Stored => Ok(()),
            CertificateOutcome::Deferred => Self::deferred(store, account),
            CertificateOutcome::SessionNeeded => Err(CertificateFailure::Failed(
                "the API rejected the forked session".to_owned(),
            )),
            CertificateOutcome::Failed(reason) => Err(CertificateFailure::Failed(reason)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fork::ForkSource;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Default)]
    struct FakeStore {
        stored: AtomicBool,
        session: AtomicBool,
        fed: AtomicUsize,
        refreshes: AtomicUsize,
    }

    impl CertificateStore for FakeStore {
        fn due(&self, _user: &str) -> bool {
            !self.stored.load(Ordering::SeqCst)
        }
        fn refresh_stored(&self, _user: &str, fence: &Fence) -> CertificateOutcome {
            self.refreshes.fetch_add(1, Ordering::SeqCst);
            if self.session.load(Ordering::SeqCst) {
                fence.write(|| self.stored.store(true, Ordering::SeqCst));
                CertificateOutcome::Stored
            } else {
                CertificateOutcome::SessionNeeded
            }
        }
        fn refresh_with(
            &self,
            _user: &str,
            _selector: &EngineForkSelector,
            fence: &Fence,
        ) -> CertificateOutcome {
            self.fed.fetch_add(1, Ordering::SeqCst);
            fence.write(|| {
                self.session.store(true, Ordering::SeqCst);
                self.stored.store(true, Ordering::SeqCst);
            });
            CertificateOutcome::Stored
        }
    }

    /// A store whose fork-fed refresh blocks until released, then
    /// writes through the fence (the old account's slow refresh).
    struct SlowStore {
        inner: FakeStore,
        entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl CertificateStore for SlowStore {
        fn due(&self, user: &str) -> bool {
            self.inner.due(user)
        }
        fn refresh_stored(&self, user: &str, fence: &Fence) -> CertificateOutcome {
            self.inner.refresh_stored(user, fence)
        }
        fn refresh_with(
            &self,
            user: &str,
            selector: &EngineForkSelector,
            fence: &Fence,
        ) -> CertificateOutcome {
            if let Some(entered) = self.entered.lock().unwrap().take() {
                entered.send(()).unwrap();
                self.release.lock().unwrap().recv().unwrap();
            }
            self.inner.refresh_with(user, selector, fence)
        }
    }

    #[test]
    fn an_account_change_fences_the_old_refresh_and_starts_a_new_one() {
        let (entered_tx, entered) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        let store = Arc::new(SlowStore {
            inner: FakeStore::default(),
            entered: Mutex::new(Some(entered_tx)),
            release: Mutex::new(release_rx),
        });
        let broker = Arc::new(ForkBroker::without_floor());
        broker.install(Arc::new(Forks(Ok(()))));
        let warmer = Arc::new(CertificateWarmer::new(broker));
        warmer.install(Arc::clone(&store) as Arc<dyn CertificateStore>);
        *warmer.account.lock().unwrap() = Some("alice".into());
        let old = warmer.start().expect("alice's refresh starts");
        entered.recv().unwrap();
        // Logout/switch: invalidate before the cache is cleared.
        warmer.invalidate();
        *warmer.account.lock().unwrap() = Some("bob".into());
        let new = warmer.start().expect("bob's refresh starts");
        assert!(!Arc::ptr_eq(&old, &new), "bob must not join alice's flight");
        // Alice's worker finishes AFTER the invalidation: its writes
        // are dropped and its flight reports no certificate.
        release.send(()).unwrap();
        let guard = old.result.lock().unwrap();
        let (guard, _) = old
            .done
            .wait_timeout_while(guard, WAIT, |outcome| outcome.is_none())
            .unwrap();
        assert!(
            matches!(guard.clone(), Some(Err(CertificateFailure::Failed(_)))),
            "{:?}",
            *guard
        );
        drop(guard);
        // Bob's own flight stores his certificate.
        let guard = new.result.lock().unwrap();
        let (guard, _) = new
            .done
            .wait_timeout_while(guard, WAIT, |outcome| outcome.is_none())
            .unwrap();
        assert_eq!(guard.clone(), Some(Ok(())));
    }

    /// A live connection's fence goes stale on a logout or account
    /// switch (the Codex P1: its cache writes cannot undo the clear).
    #[test]
    fn a_connection_fence_goes_stale_when_the_session_changes() {
        let warmer = Arc::new(CertificateWarmer::new(Arc::new(ForkBroker::default())));
        let fence = warmer.fence();
        assert!(fence.current());
        warmer.session_changed(None);
        assert!(!fence.current());
        assert!(!fence.write(|| panic!("a stale write ran")));
        assert!(
            warmer.fence().current(),
            "a new connection gets the new session"
        );
    }

    /// A store whose refresh always yields to a live connection.
    struct Yielding;

    impl CertificateStore for Yielding {
        fn due(&self, _user: &str) -> bool {
            true
        }
        fn refresh_stored(&self, _user: &str, _fence: &Fence) -> CertificateOutcome {
            CertificateOutcome::Deferred
        }
        fn refresh_with(
            &self,
            _user: &str,
            _selector: &EngineForkSelector,
            _fence: &Fence,
        ) -> CertificateOutcome {
            CertificateOutcome::Deferred
        }
    }

    /// The Codex P2: a refresh that yielded to a live connection with
    /// no certificate cached (logout + login while connected) never
    /// approves a connect.
    #[test]
    fn a_yielded_refresh_without_a_certificate_refuses_the_connect() {
        let broker = Arc::new(ForkBroker::default());
        broker.install(Arc::new(Forks(Ok(()))));
        let warmer = Arc::new(CertificateWarmer::new(broker));
        warmer.install(Arc::new(Yielding));
        *warmer.account.lock().unwrap() = Some("alice".into());
        assert_eq!(
            warmer.ensure(WAIT).map(|_| ()),
            Err(CertificateFailure::HeldByConnection)
        );
    }

    /// The Codex P2: a connect approval is bound to the account session
    /// it checked; a logout before the routes go in makes it stale.
    #[test]
    fn an_approval_goes_stale_when_the_session_changes() {
        let store = Arc::new(FakeStore::default());
        store.stored.store(true, Ordering::SeqCst);
        let warmer = warmer(&store, Ok(()));
        warmer.session_changed(Some("alice".into()));
        let approval = warmer
            .ensure(WAIT)
            .expect("a current certificate")
            .expect("a store is installed");
        assert!(approval.current());
        warmer.session_changed(None);
        assert!(!approval.current(), "the lane must refuse this approval");
    }

    #[test]
    fn a_stale_fence_drops_the_write() {
        let epoch = Arc::new(RwLock::new(0));
        let fence = Fence {
            epoch: Arc::clone(&epoch),
            expected: 0,
        };
        assert!(fence.write(|| {}));
        *epoch.write().unwrap() += 1;
        let mut wrote = false;
        assert!(!fence.write(|| wrote = true));
        assert!(!wrote && !fence.current());
    }

    struct Forks(Result<(), ForkFailure>);

    impl ForkSource for Forks {
        fn fork(&self) -> Result<EngineForkSelector, ForkFailure> {
            self.0
                .clone()
                .map(|()| EngineForkSelector::new("selector".into(), Vec::new()))
        }
    }

    fn warmer(store: &Arc<FakeStore>, forks: Result<(), ForkFailure>) -> Arc<CertificateWarmer> {
        let broker = Arc::new(ForkBroker::default());
        broker.install(Arc::new(Forks(forks)));
        let warmer = Arc::new(CertificateWarmer::new(broker));
        warmer.install(Arc::clone(store) as Arc<dyn CertificateStore>);
        warmer
    }

    const WAIT: Duration = Duration::from_secs(5);

    #[test]
    fn without_a_store_a_connect_proceeds() {
        let warmer = Arc::new(CertificateWarmer::new(Arc::new(ForkBroker::default())));
        assert_eq!(warmer.ensure(WAIT).map(|_| ()), Ok(()));
    }

    #[test]
    fn logged_out_refuses() {
        let store = Arc::new(FakeStore::default());
        let warmer = warmer(&store, Ok(()));
        assert_eq!(
            warmer.ensure(WAIT).map(|_| ()),
            Err(CertificateFailure::NotLoggedIn)
        );
    }

    #[test]
    fn no_stored_session_forks_once_and_stores_the_certificate() {
        let store = Arc::new(FakeStore::default());
        let warmer = warmer(&store, Ok(()));
        *warmer.account.lock().unwrap() = Some("alice".into());
        assert_eq!(warmer.ensure(WAIT).map(|_| ()), Ok(()));
        assert_eq!(store.fed.load(Ordering::SeqCst), 1);
        // A current certificate: the next connect does nothing.
        assert_eq!(warmer.ensure(WAIT).map(|_| ()), Ok(()));
        assert_eq!(store.refreshes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_stored_session_refreshes_without_a_fork() {
        let store = Arc::new(FakeStore::default());
        store.session.store(true, Ordering::SeqCst);
        let warmer = warmer(&store, Err(ForkFailure::Failed("must not fork".into())));
        *warmer.account.lock().unwrap() = Some("alice".into());
        assert_eq!(warmer.ensure(WAIT).map(|_| ()), Ok(()));
        assert_eq!(store.fed.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn an_account_that_cannot_fork_requires_reauthentication() {
        let store = Arc::new(FakeStore::default());
        let warmer = warmer(&store, Err(ForkFailure::ReauthenticationRequired));
        *warmer.account.lock().unwrap() = Some("alice".into());
        assert_eq!(
            warmer.ensure(WAIT).map(|_| ()),
            Err(CertificateFailure::ReauthenticationRequired)
        );
        assert!(warmer.forks.reauthentication_required());
    }

    #[test]
    fn a_login_warms_in_the_background() {
        let store = Arc::new(FakeStore::default());
        let warmer = warmer(&store, Ok(()));
        warmer.session_changed(Some("alice".into()));
        let deadline = std::time::Instant::now() + WAIT;
        while store.fed.load(Ordering::SeqCst) == 0 {
            assert!(std::time::Instant::now() < deadline, "no background warm");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(warmer.ensure(WAIT).map(|_| ()), Ok(()));
        assert_eq!(store.fed.load(Ordering::SeqCst), 1);
    }
}
