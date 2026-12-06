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
            Self::Pending => formatter
                .write_str("the VPN certificate is still being fetched — retry in a few seconds"),
            Self::Failed(reason) => write!(formatter, "the VPN certificate fetch failed: {reason}"),
        }
    }
}

/// The certificate operations over the connection's cache (production:
/// protun's certificate manager over the persistence facade).
pub trait CertificateStore: Send + Sync {
    /// Whether no current certificate is stored for `user`.
    fn due(&self, user: &str) -> bool;
    /// Refreshes with the stored engine API session.
    fn refresh_stored(&self, user: &str) -> CertificateOutcome;
    /// Opens a new engine API session from `selector` and refreshes.
    fn refresh_with(&self, user: &str, selector: &EngineForkSelector) -> CertificateOutcome;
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
}

impl CertificateStore for EngineCertificateStore {
    fn due(&self, user: &str) -> bool {
        self.certificates.due(user, self.cache())
    }
    fn refresh_stored(&self, user: &str) -> CertificateOutcome {
        self.certificates.refresh_stored(user, self.cache())
    }
    fn refresh_with(&self, user: &str, selector: &EngineForkSelector) -> CertificateOutcome {
        self.certificates.refresh_with(user, self.cache(), selector)
    }
}

type Flight = Arc<(Mutex<Option<Result<(), CertificateFailure>>>, Condvar)>;

/// The single-flight certificate refresher.
pub struct CertificateWarmer {
    store: RwLock<Option<Arc<dyn CertificateStore>>>,
    forks: Arc<ForkBroker>,
    account: Mutex<Option<String>>,
    flight: Mutex<Option<Flight>>,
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
        }
    }

    /// Installs the certificate store (the production lane's cache).
    pub fn install(&self, store: Arc<dyn CertificateStore>) {
        *self.store.write().expect("certificate store lock") = Some(store);
    }

    /// The account session changed: `account` is the new account (None
    /// after a logout). A logged-in account warms in the background.
    pub fn session_changed(self: &Arc<Self>, account: Option<String>) {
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
    /// starts, waiting up to `wait` for a refresh. `Ok` without a store
    /// installed (the agent-less lanes have no certificate).
    ///
    /// # Errors
    /// [`CertificateFailure`] when no current certificate is stored.
    pub fn ensure(self: &Arc<Self>, wait: Duration) -> Result<(), CertificateFailure> {
        let Some(store) = self.store.read().expect("certificate store lock").clone() else {
            return Ok(());
        };
        let Some(account) = self
            .account
            .lock()
            .expect("certificate account lock")
            .clone()
        else {
            return Err(CertificateFailure::NotLoggedIn);
        };
        if !store.due(&account) {
            return Ok(());
        }
        let Some(flight) = self.start() else {
            return Err(CertificateFailure::NotLoggedIn);
        };
        let (result, done) = &*flight;
        let guard = result.lock().expect("certificate flight lock");
        let (guard, _) = done
            .wait_timeout_while(guard, wait, |outcome| outcome.is_none())
            .expect("certificate flight wait");
        guard.clone().unwrap_or(Err(CertificateFailure::Pending))
    }

    /// Starts a refresh, or joins the running one.
    fn start(self: &Arc<Self>) -> Option<Flight> {
        let store = self.store.read().expect("certificate store lock").clone()?;
        let account = self
            .account
            .lock()
            .expect("certificate account lock")
            .clone()?;
        let mut slot = self.flight.lock().expect("certificate flight slot lock");
        if let Some(flight) = slot.as_ref() {
            return Some(Arc::clone(flight));
        }
        let flight: Flight = Arc::new((Mutex::new(None), Condvar::new()));
        *slot = Some(Arc::clone(&flight));
        drop(slot);
        let warmer = Arc::clone(self);
        let worker_flight = Arc::clone(&flight);
        std::thread::spawn(move || {
            let outcome = warmer.refresh(store.as_ref(), &account);
            match &outcome {
                Ok(()) => tracing::info!("the VPN certificate is stored"),
                Err(failure) => tracing::warn!(%failure, "the VPN certificate is not stored"),
            }
            // The slot clears BEFORE the result publishes: a caller
            // woken by it that asks again starts a fresh refresh.
            *warmer.flight.lock().expect("certificate flight slot lock") = None;
            let (result, done) = &*worker_flight;
            *result.lock().expect("certificate flight lock") = Some(outcome);
            done.notify_all();
        });
        Some(flight)
    }

    fn refresh(
        &self,
        store: &dyn CertificateStore,
        account: &str,
    ) -> Result<(), CertificateFailure> {
        if !store.due(account) {
            return Ok(());
        }
        match store.refresh_stored(account) {
            CertificateOutcome::Stored | CertificateOutcome::Deferred => return Ok(()),
            CertificateOutcome::SessionNeeded => {}
            // A stored session that failed for another reason may still
            // be fine; a fork would not help a transport failure.
            CertificateOutcome::Failed(reason) => return Err(CertificateFailure::Failed(reason)),
        }
        let selector = self.forks.fork_now().map_err(|failure| match failure {
            ForkFailure::ReauthenticationRequired => CertificateFailure::ReauthenticationRequired,
            ForkFailure::Failed(reason) => CertificateFailure::Failed(reason),
        })?;
        match store.refresh_with(account, &selector) {
            CertificateOutcome::Stored | CertificateOutcome::Deferred => Ok(()),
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
        fn refresh_stored(&self, _user: &str) -> CertificateOutcome {
            self.refreshes.fetch_add(1, Ordering::SeqCst);
            if self.session.load(Ordering::SeqCst) {
                self.stored.store(true, Ordering::SeqCst);
                CertificateOutcome::Stored
            } else {
                CertificateOutcome::SessionNeeded
            }
        }
        fn refresh_with(&self, _user: &str, _selector: &EngineForkSelector) -> CertificateOutcome {
            self.fed.fetch_add(1, Ordering::SeqCst);
            self.session.store(true, Ordering::SeqCst);
            self.stored.store(true, Ordering::SeqCst);
            CertificateOutcome::Stored
        }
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
        assert_eq!(warmer.ensure(WAIT), Ok(()));
    }

    #[test]
    fn logged_out_refuses() {
        let store = Arc::new(FakeStore::default());
        let warmer = warmer(&store, Ok(()));
        assert_eq!(warmer.ensure(WAIT), Err(CertificateFailure::NotLoggedIn));
    }

    #[test]
    fn no_stored_session_forks_once_and_stores_the_certificate() {
        let store = Arc::new(FakeStore::default());
        let warmer = warmer(&store, Ok(()));
        *warmer.account.lock().unwrap() = Some("alice".into());
        assert_eq!(warmer.ensure(WAIT), Ok(()));
        assert_eq!(store.fed.load(Ordering::SeqCst), 1);
        // A current certificate: the next connect does nothing.
        assert_eq!(warmer.ensure(WAIT), Ok(()));
        assert_eq!(store.refreshes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_stored_session_refreshes_without_a_fork() {
        let store = Arc::new(FakeStore::default());
        store.session.store(true, Ordering::SeqCst);
        let warmer = warmer(&store, Err(ForkFailure::Failed("must not fork".into())));
        *warmer.account.lock().unwrap() = Some("alice".into());
        assert_eq!(warmer.ensure(WAIT), Ok(()));
        assert_eq!(store.fed.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn an_account_that_cannot_fork_requires_reauthentication() {
        let store = Arc::new(FakeStore::default());
        let warmer = warmer(&store, Err(ForkFailure::ReauthenticationRequired));
        *warmer.account.lock().unwrap() = Some("alice".into());
        assert_eq!(
            warmer.ensure(WAIT),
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
        assert_eq!(warmer.ensure(WAIT), Ok(()));
        assert_eq!(store.fed.load(Ordering::SeqCst), 1);
    }
}
