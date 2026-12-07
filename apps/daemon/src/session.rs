//! The account session engine (M6 session lane S1; PRD FR-7A..7JC).
//!
//! The daemon builds ONE Muon authentication adapter at startup over a
//! [`DurableSessionStore`] and installs it into the auth provider cell,
//! so the login family (BeginLogin, 2FA, refresh, logout) stops
//! answering the empty-cell refusal. This module owns the two halves
//! around it:
//!
//! * [`start`] — the startup order FR-7JB requires: resolve the
//!   writable store, read its envelope BEFORE the Muon client exists
//!   (Muon reads its store once, at construction), preload it, then
//!   build the adapter. Every refusal leaves the engine UNINSTALLED with
//!   a value-free reason the login family and `account --json` report;
//!   a corrupt or untrusted envelope is never discarded or overwritten.
//! * [`SessionPersistence`] — the serialized persistence worker the
//!   store's sink feeds. Muon calls the sink on its own threads, so
//!   enqueueing is a short lock and a condvar notify; the I/O happens on
//!   the worker thread. One slot, latest wins: only the session's final
//!   state matters, so a burst of token rewrites costs one write.
//!   FR-7J: the health reports `Pending` from the moment a save is
//!   queued until the durable write lands, and `Failed` (value-free
//!   reason) when it does not — a session is never reported
//!   restart-persistent before its write succeeded.
//!
//! Provisioned systemd sessions (FR-7F/7JC): when the writable store is
//! EMPTY and the systemd `session` credential holds a valid envelope,
//! the engine starts from it EPHEMERALLY — nothing is copied into the
//! writable store (that import is an explicit administrator action, not
//! a startup side effect), refreshed tokens are not written, and the
//! health warns that refresh progress may be lost at restart. A logout
//! ends the ephemeral mode: the next login persists normally. A
//! non-empty writable store is authoritative and the provisioned
//! envelope is ignored (never replayed over refreshed state).

use std::sync::Arc;
use std::sync::Condvar;
use std::sync::Mutex;
use std::sync::RwLock;
use std::time::Duration;
use std::time::Instant;

use veilport_api::ApiError;
use veilport_api::AuthenticationApi;
use veilport_api::persist::DurableSessionStore;
use veilport_api::persist::PersistOp;
use veilport_api::persist::PersistSink;
use veilport_frontend_api::PersistenceHealth;
use veilport_store::config::SystemConfig;
use veilport_store::paths::ConfigPaths;
use veilport_store::session::SessionEnvelope;
use veilport_store::writable_store::ResolvedWritableStore;
use veilport_store::writable_store::SecretServiceStatus;

/// The daemon's one Muon session key (single-account daemon: the same
/// identity the envelope stores give their one record).
///
/// Upgrade note (the rename): the key lives only in Muon's in-process
/// auth map. The persisted envelope carries the credentials alone and
/// is preloaded under whatever key this build passes, so renaming the
/// key needs no migration and logs nobody out — pinned by
/// `the_persisted_session_does_not_depend_on_the_session_key`.
pub const SESSION_KEY: &str = "veilport";

/// How long shutdown waits for a queued write before giving up on it
/// (reported, never silently dropped).
pub const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// Where envelopes go: the resolved writable store in production, a
/// scripted double in tests.
pub trait EnvelopeBackend: Send + Sync + 'static {
    /// Persists the envelope durably.
    ///
    /// # Errors
    /// A value-free description of the refusal.
    fn save(&self, envelope: &SessionEnvelope) -> Result<(), String>;
    /// Removes the envelope; an empty backend succeeds.
    ///
    /// # Errors
    /// A value-free description of the refusal.
    fn clear(&self) -> Result<(), String>;
}

impl EnvelopeBackend for ResolvedWritableStore {
    fn save(&self, envelope: &SessionEnvelope) -> Result<(), String> {
        ResolvedWritableStore::save(self, envelope).map_err(|error| error.to_string())
    }

    fn clear(&self) -> Result<(), String> {
        ResolvedWritableStore::clear(self).map_err(|error| error.to_string())
    }
}

/// How the worker treats saves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistenceMode {
    /// Saves go to a store that survives restarts.
    Durable,
    /// The `none` store (FR-7EA): saves land in memory only.
    NotRestartPersistent,
    /// A provisioned systemd session (FR-7JC): saves are NOT written
    /// until a logout ends this mode.
    Ephemeral,
}

/// The persistence state the account surface reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    /// No session, nothing to persist.
    NoSession,
    /// The session's latest state is durably written.
    Durable,
    /// A write is queued or in flight.
    Pending,
    /// The last write (or clear) failed; the reason is value-free.
    Failed(String),
    /// The `none` store: restart persistence is unavailable.
    NotRestartPersistent,
    /// A provisioned session running without a durable copy.
    Ephemeral,
}

impl Health {
    /// The wire shape (ER-18): only a written session, or no session at
    /// all on a durable store, is healthy.
    #[must_use]
    pub fn to_wire(&self) -> PersistenceHealth {
        let unhealthy = |reason: &str| PersistenceHealth::Unhealthy {
            reason: reason.to_owned(),
        };
        match self {
            Self::NoSession | Self::Durable => PersistenceHealth::Healthy,
            Self::Pending => unhealthy("a durable session write is pending"),
            Self::Failed(reason) => PersistenceHealth::Unhealthy {
                reason: format!("the last durable session write failed: {reason}"),
            },
            Self::NotRestartPersistent => unhealthy(
                "the `none` writable store keeps the session in memory only; \
                 restart persistence is unavailable (FR-7EA)",
            ),
            Self::Ephemeral => unhealthy(
                "running on the provisioned systemd session without importing it; \
                 refresh progress may be lost at restart (FR-7JC)",
            ),
        }
    }
}

struct WorkerState {
    queued: Option<PersistOp>,
    busy: bool,
    stop: bool,
    mode: PersistenceMode,
    /// What the backend itself provides (`Durable` or
    /// `NotRestartPersistent`): the mode a logout returns to from
    /// `Ephemeral`.
    backend_mode: PersistenceMode,
    health: Health,
}

struct Shared {
    state: Mutex<WorkerState>,
    wake: Condvar,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, WorkerState> {
        // Poison recovery: every critical section assigns whole fields.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// The serialized persistence worker (FR-7JB): see the module docs.
pub struct SessionPersistence {
    shared: Arc<Shared>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl SessionPersistence {
    /// Starts the worker over `backend`. `last` is the envelope the
    /// store held at startup (its generation is the floor the next write
    /// continues from); `has_session` says whether a session was
    /// preloaded. `backend_mode` is what the backend itself provides
    /// (`Durable` or `NotRestartPersistent`); it differs from `mode`
    /// only for a provisioned session, which starts `Ephemeral` and
    /// returns to `backend_mode` on logout.
    #[must_use]
    pub fn start(
        backend: Arc<dyn EnvelopeBackend>,
        last: Option<SessionEnvelope>,
        mode: PersistenceMode,
        backend_mode: PersistenceMode,
        has_session: bool,
    ) -> Arc<Self> {
        let health = match mode {
            PersistenceMode::NotRestartPersistent => Health::NotRestartPersistent,
            PersistenceMode::Ephemeral => Health::Ephemeral,
            PersistenceMode::Durable if has_session => Health::Durable,
            PersistenceMode::Durable => Health::NoSession,
        };
        let shared = Arc::new(Shared {
            state: Mutex::new(WorkerState {
                queued: None,
                busy: false,
                stop: false,
                mode,
                backend_mode,
                health,
            }),
            wake: Condvar::new(),
        });
        let worker_shared = Arc::clone(&shared);
        let worker = std::thread::Builder::new()
            .name("veilport-session-persist".to_owned())
            .spawn(move || run_worker(&worker_shared, backend.as_ref(), last))
            .expect("spawning the session persistence worker");
        Arc::new(Self {
            shared,
            worker: Mutex::new(Some(worker)),
        })
    }

    /// The enqueue side the [`DurableSessionStore`] calls on Muon's
    /// threads: a short lock, never I/O.
    #[must_use]
    pub fn sink(self: &Arc<Self>) -> PersistSink {
        let shared = Arc::clone(&self.shared);
        Arc::new(move |op| {
            let mut state = shared.lock();
            if state.stop {
                // After shutdown nothing is written; the session state
                // Muon holds dies with the process.
                tracing::warn!("a session persistence change arrived after shutdown; not written");
                return;
            }
            match op {
                // A logout ends the provisioned-session mode HERE, at
                // enqueue time, not when the worker runs the clear: a
                // new login's save can replace the queued clear before
                // the worker takes it, and the transition must survive
                // that coalescing. The mode returns to what the backend
                // provides — `NotRestartPersistent` for the `none` store,
                // never a durability it does not have.
                PersistOp::Clear if state.mode == PersistenceMode::Ephemeral => {
                    state.mode = state.backend_mode;
                }
                PersistOp::Save(_) if state.mode != PersistenceMode::Ephemeral => {
                    state.health = Health::Pending;
                }
                _ => {}
            }
            state.queued = Some(op);
            shared.wake.notify_all();
        })
    }

    /// The current persistence health.
    #[must_use]
    pub fn health(&self) -> Health {
        self.shared.lock().health.clone()
    }

    /// Waits until nothing is queued or in flight, up to `timeout`.
    /// Returns whether the worker went idle.
    pub fn flush(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = self.shared.lock();
        while state.queued.is_some() || state.busy {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            state = self
                .shared
                .wake
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
        true
    }

    /// Flushes (bounded), then stops the worker. A write still pending
    /// at the deadline is reported and abandoned with the worker thread
    /// detached — shutdown never hangs on a stuck store. Returns whether
    /// everything queued was written (or attempted).
    pub fn shutdown(&self, timeout: Duration) -> bool {
        let flushed = self.flush(timeout);
        {
            let mut state = self.shared.lock();
            state.stop = true;
            self.shared.wake.notify_all();
        }
        let handle = self
            .worker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if flushed {
            if let Some(handle) = handle {
                let _ = handle.join();
            }
        } else {
            tracing::error!(
                timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                "the session persistence worker did not finish its last write before \
                 shutdown; the latest session state may not be durable"
            );
        }
        flushed
    }
}

fn run_worker(shared: &Shared, backend: &dyn EnvelopeBackend, mut last: Option<SessionEnvelope>) {
    loop {
        let (op, mode) = {
            let mut state = shared.lock();
            while state.queued.is_none() && !state.stop {
                state = shared
                    .wake
                    .wait(state)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
            match state.queued.take() {
                Some(op) => {
                    state.busy = true;
                    (op, state.mode)
                }
                None => return, // stop with nothing queued
            }
        };
        let health = apply(backend, &mut last, op, mode);
        let mut state = shared.lock();
        state.busy = false;
        // A newer op queued while this one ran keeps the Pending mark.
        if !(state.queued.is_some() && state.health == Health::Pending) {
            state.health = health;
        }
        shared.wake.notify_all();
    }
}

/// One op against the backend under the mode the worker took it with:
/// the resulting health. Mode changes happen in the sink.
fn apply(
    backend: &dyn EnvelopeBackend,
    last: &mut Option<SessionEnvelope>,
    op: PersistOp,
    mode: PersistenceMode,
) -> Health {
    match op {
        PersistOp::Save(_) if mode == PersistenceMode::Ephemeral => Health::Ephemeral,
        PersistOp::Save(credentials) => {
            let envelope = match last {
                Some(previous) => previous.regenerate(credentials),
                None => SessionEnvelope::new(credentials),
            };
            let envelope = match envelope {
                Ok(envelope) => envelope,
                Err(error) => return Health::Failed(error.to_string()),
            };
            match backend.save(&envelope) {
                Ok(()) => {
                    *last = Some(envelope);
                    match mode {
                        PersistenceMode::NotRestartPersistent => Health::NotRestartPersistent,
                        _ => Health::Durable,
                    }
                }
                Err(reason) => {
                    tracing::error!(%reason, "the durable session write failed");
                    Health::Failed(reason)
                }
            }
        }
        PersistOp::Clear => {
            // The sink already ended any provisioned-session mode, so
            // `mode` is the backend's own.
            // `last` stays: its generation keeps the next write above
            // every envelope this process ever wrote.
            match backend.clear() {
                Ok(()) => match mode {
                    PersistenceMode::NotRestartPersistent => Health::NotRestartPersistent,
                    _ => Health::NoSession,
                },
                Err(reason) => {
                    tracing::error!(%reason, "removing the durable session failed");
                    Health::Failed(reason)
                }
            }
        }
    }
}

/// The session cell on the daemon services: the running persistence
/// worker, or the reason the engine is not running.
#[derive(Default)]
pub struct SessionCell {
    persistence: RwLock<Option<Arc<SessionPersistence>>>,
    unavailable: RwLock<Option<String>>,
}

impl SessionCell {
    /// Records the running engine's persistence worker.
    pub fn install(&self, persistence: Arc<SessionPersistence>) {
        *self
            .persistence
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(persistence);
    }

    /// Records why the engine did not start.
    pub fn mark_unavailable(&self, reason: String) {
        *self
            .unavailable
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(reason);
    }

    /// The persistence worker, when the engine runs.
    #[must_use]
    pub fn persistence(&self) -> Option<Arc<SessionPersistence>> {
        self.persistence
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Why the engine did not start, when it did not.
    #[must_use]
    pub fn unavailable_reason(&self) -> Option<String> {
        self.unavailable
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

/// Builds the CURRENT session's data adapters on demand (M6 session
/// lane S2): `None` while no completed login is observed.
pub type AdapterSource = Arc<dyn Fn() -> Option<veilport_api::SessionAdapters> + Send + Sync>;

/// What the connect seam hands back: the auth adapter and the source
/// of the data adapters scoped to its session.
pub struct ConnectedAuth {
    /// The authentication adapter.
    pub auth: Arc<dyn AuthenticationApi>,
    /// The session-scoped data adapters' source.
    pub adapters: AdapterSource,
}

/// A started engine: the adapter to install, its persistence worker,
/// and the source of the session-scoped data adapters.
pub struct SessionEngine {
    /// The authentication adapter (the auth provider cell's content).
    pub auth: Arc<dyn AuthenticationApi>,
    /// The persistence worker behind the adapter's store.
    pub persistence: Arc<SessionPersistence>,
    /// The session-scoped data adapters' source.
    pub adapters: AdapterSource,
}

/// Builds the adapter over a preloaded store (production:
/// `MuonAuth::connect_durable` against the Proton environment).
pub type ConnectAdapter<'a> =
    dyn FnOnce(DurableSessionStore) -> Result<ConnectedAuth, ApiError> + 'a;

/// Starts the session engine over the configured writable store — see
/// the module docs for the order and the refusal rules. `provisioned`
/// is the systemd `session` credential's envelope, when the credential
/// source is systemd and the startup read succeeded.
///
/// # Errors
/// A value-free reason the engine cannot run; the caller leaves the
/// auth cell empty and records the reason.
pub fn start(
    config: &SystemConfig,
    paths: &ConfigPaths,
    provisioned: Option<SessionEnvelope>,
    connect: Box<ConnectAdapter<'_>>,
) -> Result<SessionEngine, String> {
    // The root daemon never opens a desktop D-Bus session (FR-7JA): the
    // keyring is reachable only through a registered credential agent,
    // which does not exist yet — `auto` records the skip.
    let resolution = veilport_store::writable_store::resolve(
        config.account.writable_session_store,
        &config.account,
        paths,
        SecretServiceStatus::Unavailable,
    )
    .map_err(|error| format!("no writable session store: {error}"))?;
    for skipped in &resolution.skipped {
        tracing::info!(
            store = skipped.store.as_str(),
            reason = skipped.reason.as_str(),
            "writable session store skipped"
        );
    }
    let store = resolution.store;
    let on_store = store.load().map_err(|error| {
        format!(
            "the writable session store refused its envelope ({error}); the engine will not \
             start over it — repair or remove the envelope"
        )
    })?;
    let durable_mode = if store.is_restart_persistent() {
        PersistenceMode::Durable
    } else {
        PersistenceMode::NotRestartPersistent
    };
    let (preload, mode, last) = match (on_store, provisioned) {
        (Some(envelope), provisioned) => {
            if provisioned.is_some() {
                tracing::info!(
                    "the writable session store holds a session; it is authoritative and the \
                     provisioned systemd session is ignored (FR-7JC)"
                );
            }
            (
                Some(envelope.credentials().clone()),
                durable_mode,
                Some(envelope),
            )
        }
        (None, Some(provisioned)) => {
            tracing::warn!(
                "starting from the provisioned systemd session without importing it; refresh \
                 progress may be lost at restart (FR-7JC)"
            );
            (
                Some(provisioned.credentials().clone()),
                PersistenceMode::Ephemeral,
                None,
            )
        }
        (None, None) => (None, durable_mode, None),
    };
    let has_session = preload.is_some();
    let persistence =
        SessionPersistence::start(Arc::new(store), last, mode, durable_mode, has_session);
    let sink = persistence.sink();
    let muon_store = match preload {
        Some(credentials) => DurableSessionStore::preloaded(SESSION_KEY, credentials, sink),
        None => Ok(DurableSessionStore::new(SESSION_KEY, sink)),
    };
    let muon_store = match muon_store {
        Ok(store) => store,
        Err(error) => {
            persistence.shutdown(Duration::ZERO);
            return Err(format!("the stored session does not restore: {error}"));
        }
    };
    match connect(muon_store) {
        Ok(ConnectedAuth { auth, adapters }) => Ok(SessionEngine {
            auth,
            persistence,
            adapters,
        }),
        Err(error) => {
            persistence.shutdown(Duration::ZERO);
            Err(format!("the session engine did not start: {error}"))
        }
    }
}

/// The file beside the state file remembering the API hosts' last
/// addresses (host names and addresses only).
pub const API_ADDRESSES_FILE: &str = "api-addresses.json";

/// The daemon's API network: every socket carries `bypass`'s mark, so
/// its own API traffic (forks, catalog, entitlements) leaves through the
/// host's routes while a connection is up; lookups fall back to the
/// addresses remembered in `state_dir`'s [`API_ADDRESSES_FILE`] when the
/// tunnel's resolver does not answer — also after a restart (with no
/// state directory, only within this process).
#[must_use]
pub fn api_os(
    bypass: veilport_api::runtime::BypassMark,
    state_dir: Option<&std::path::Path>,
) -> veilport_api::runtime::TokioOs {
    let os = veilport_api::runtime::TokioOs::with_bypass(bypass);
    match state_dir {
        Some(dir) => os.with_resolver(veilport_api::runtime::TokioResolver::persisted(
            dir.join(API_ADDRESSES_FILE),
        )),
        None => os,
    }
}

/// The production adapter: `MuonAuth` over the Proton production
/// environment, identified as `app_version` (`account.api_app_version`:
/// the official Linux app's identity — Proton refuses unknown or
/// retired versions with 422 / code 5003, found by the S1 production
/// login test; the owner chose to claim the official version,
/// 2026-12-05).
///
/// It dials and resolves through `os` (the daemon's: [`api_os`]).
///
/// # Errors
/// The app identity or the adapter construction failed.
pub fn connect_production(
    app_version: &str,
    store: DurableSessionStore,
    os: veilport_api::runtime::TokioOs,
) -> Result<ConnectedAuth, ApiError> {
    let app = veilport_api::muon::App::new(app_version)
        .map_err(|error| ApiError::Transport(format!("app identity `{app_version}`: {error}")))?;
    let auth = veilport_api::auth::MuonAuth::connect_durable(
        app,
        veilport_api::muon::Environment::new_prod(),
        SESSION_KEY,
        store,
        os,
    )?;
    let auth = Arc::new(auth);
    let source = Arc::clone(&auth);
    Ok(ConnectedAuth {
        auth,
        adapters: Arc::new(move || source.session_adapters()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The shipped default identity is one Muon accepts (the app
    /// version is parsed offline; a malformed default would leave the
    /// session engine unavailable on every install).
    #[test]
    fn the_default_app_version_is_a_valid_muon_identity() {
        let _app = veilport_api::muon::App::new(veilport_store::config::DEFAULT_API_APP_VERSION)
            .expect("the default app version parses");
    }

    /// A scripted backend: records every envelope generation it was
    /// handed and can be told to fail or to block.
    #[derive(Default)]
    struct Scripted {
        saved: Mutex<Vec<(u64, String)>>,
        clears: Mutex<u32>,
        fail: Mutex<Option<String>>,
        gate: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    impl Scripted {
        fn wait_gate(&self) {
            let gate = self.gate.lock().unwrap().take();
            if let Some(gate) = gate {
                let _ = gate.recv();
            }
        }
    }

    impl EnvelopeBackend for Scripted {
        fn save(&self, envelope: &SessionEnvelope) -> Result<(), String> {
            self.wait_gate();
            if let Some(reason) = self.fail.lock().unwrap().clone() {
                return Err(reason);
            }
            self.saved.lock().unwrap().push((
                envelope.envelope_generation,
                envelope.credentials()["AccessToken"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            ));
            Ok(())
        }

        fn clear(&self) -> Result<(), String> {
            self.wait_gate();
            if let Some(reason) = self.fail.lock().unwrap().clone() {
                return Err(reason);
            }
            *self.clears.lock().unwrap() += 1;
            Ok(())
        }
    }

    fn creds(access: &str) -> serde_json::Value {
        json!({
            "UID": "uid-1",
            "UserID": "user-1",
            "AccessToken": access,
            "RefreshToken": "refresh-1",
            "Scopes": ["loggedin", "full"],
        })
    }

    const WAIT: Duration = Duration::from_secs(5);

    #[test]
    fn a_save_is_pending_until_written_then_durable() {
        let backend = Arc::new(Scripted::default());
        let (open, gate) = std::sync::mpsc::channel();
        *backend.gate.lock().unwrap() = Some(gate);
        let persistence = SessionPersistence::start(
            Arc::clone(&backend) as Arc<dyn EnvelopeBackend>,
            None,
            PersistenceMode::Durable,
            PersistenceMode::Durable,
            false,
        );
        assert_eq!(persistence.health(), Health::NoSession);
        (persistence.sink())(PersistOp::Save(creds("acc-1")));
        // FR-7J: not durable until the write lands.
        assert_eq!(persistence.health(), Health::Pending);
        assert!(!persistence.flush(Duration::from_millis(50)));
        open.send(()).unwrap();
        assert!(persistence.flush(WAIT));
        assert_eq!(persistence.health(), Health::Durable);
        assert_eq!(*backend.saved.lock().unwrap(), [(1, "acc-1".to_owned())]);
        assert!(persistence.shutdown(WAIT));
    }

    #[test]
    fn generations_continue_from_the_startup_envelope_across_a_logout() {
        let backend = Arc::new(Scripted::default());
        let on_disk = SessionEnvelope::new(creds("acc-0"))
            .and_then(|e| e.regenerate(creds("acc-0b")))
            .unwrap();
        let persistence = SessionPersistence::start(
            Arc::clone(&backend) as Arc<dyn EnvelopeBackend>,
            Some(on_disk),
            PersistenceMode::Durable,
            PersistenceMode::Durable,
            true,
        );
        assert_eq!(persistence.health(), Health::Durable);
        let sink = persistence.sink();
        sink(PersistOp::Save(creds("acc-3")));
        assert!(persistence.flush(WAIT));
        sink(PersistOp::Clear);
        assert!(persistence.flush(WAIT));
        assert_eq!(persistence.health(), Health::NoSession);
        sink(PersistOp::Save(creds("acc-4")));
        assert!(persistence.flush(WAIT));
        assert_eq!(
            *backend.saved.lock().unwrap(),
            [(3, "acc-3".to_owned()), (4, "acc-4".to_owned())],
            "a write after a logout must still outrank every earlier generation"
        );
        assert_eq!(*backend.clears.lock().unwrap(), 1);
        persistence.shutdown(WAIT);
    }

    #[test]
    fn a_burst_collapses_to_the_latest_state() {
        let backend = Arc::new(Scripted::default());
        let (open, gate) = std::sync::mpsc::channel();
        *backend.gate.lock().unwrap() = Some(gate);
        let persistence = SessionPersistence::start(
            Arc::clone(&backend) as Arc<dyn EnvelopeBackend>,
            None,
            PersistenceMode::Durable,
            PersistenceMode::Durable,
            false,
        );
        let sink = persistence.sink();
        sink(PersistOp::Save(creds("acc-1"))); // taken by the worker, blocked
        // Wait until the worker holds the first op.
        let deadline = Instant::now() + WAIT;
        while persistence.shared.lock().queued.is_some() {
            assert!(Instant::now() < deadline, "the worker never took the op");
            std::thread::yield_now();
        }
        sink(PersistOp::Save(creds("acc-2")));
        sink(PersistOp::Save(creds("acc-3")));
        open.send(()).unwrap();
        assert!(persistence.flush(WAIT));
        assert_eq!(
            *backend.saved.lock().unwrap(),
            [(1, "acc-1".to_owned()), (2, "acc-3".to_owned())]
        );
        persistence.shutdown(WAIT);
    }

    #[test]
    fn a_failed_write_is_reported_without_values() {
        let backend = Arc::new(Scripted::default());
        *backend.fail.lock().unwrap() = Some("disk full".to_owned());
        let persistence = SessionPersistence::start(
            Arc::clone(&backend) as Arc<dyn EnvelopeBackend>,
            None,
            PersistenceMode::Durable,
            PersistenceMode::Durable,
            false,
        );
        (persistence.sink())(PersistOp::Save(creds("SECRET-ACCESS")));
        assert!(persistence.flush(WAIT));
        let health = persistence.health();
        assert_eq!(health, Health::Failed("disk full".to_owned()));
        let wire = format!("{:?}", health.to_wire());
        assert!(
            wire.contains("disk full") && !wire.contains("SECRET"),
            "{wire}"
        );
        persistence.shutdown(WAIT);
    }

    #[test]
    fn an_ephemeral_session_writes_nothing_until_a_logout() {
        let backend = Arc::new(Scripted::default());
        let persistence = SessionPersistence::start(
            Arc::clone(&backend) as Arc<dyn EnvelopeBackend>,
            None,
            PersistenceMode::Ephemeral,
            PersistenceMode::Durable,
            true,
        );
        let sink = persistence.sink();
        sink(PersistOp::Save(creds("acc-refreshed")));
        assert!(persistence.flush(WAIT));
        assert_eq!(persistence.health(), Health::Ephemeral);
        assert!(backend.saved.lock().unwrap().is_empty());
        sink(PersistOp::Clear);
        assert!(persistence.flush(WAIT));
        sink(PersistOp::Save(creds("acc-new-login")));
        assert!(persistence.flush(WAIT));
        assert_eq!(persistence.health(), Health::Durable);
        assert_eq!(
            *backend.saved.lock().unwrap(),
            [(1, "acc-new-login".to_owned())]
        );
        persistence.shutdown(WAIT);
    }

    /// PR #42 review (P2): a logout's clear followed at once by a new
    /// login's save may coalesce in the single queued slot — the save
    /// replaces the clear before the worker takes it. The end of the
    /// provisioned-session mode must survive that, or the new
    /// account's saves are all dropped as ephemeral. Enqueued back to
    /// back with no flush between them (the coalescing window).
    #[test]
    fn a_save_coalescing_over_a_logout_still_ends_the_ephemeral_mode() {
        let backend = Arc::new(Scripted::default());
        let persistence = SessionPersistence::start(
            Arc::clone(&backend) as Arc<dyn EnvelopeBackend>,
            None,
            PersistenceMode::Ephemeral,
            PersistenceMode::Durable,
            true,
        );
        let sink = persistence.sink();
        sink(PersistOp::Clear);
        sink(PersistOp::Save(creds("acc-new-login")));
        assert!(persistence.flush(WAIT));
        assert_eq!(persistence.health(), Health::Durable);
        assert_eq!(
            *backend.saved.lock().unwrap(),
            [(1, "acc-new-login".to_owned())]
        );
        sink(PersistOp::Save(creds("acc-refreshed")));
        assert!(persistence.flush(WAIT));
        assert_eq!(
            backend.saved.lock().unwrap().len(),
            2,
            "refreshes persist too"
        );
        persistence.shutdown(WAIT);
    }

    /// PR #42 review (P2): a provisioned session over the `none` store
    /// returns to the store's own mode on logout — the next login
    /// reports not-restart-persistent, never a durability the memory
    /// store does not have.
    #[test]
    fn an_ephemeral_logout_on_the_none_store_never_reports_durable() {
        let backend = Arc::new(Scripted::default());
        let persistence = SessionPersistence::start(
            Arc::clone(&backend) as Arc<dyn EnvelopeBackend>,
            None,
            PersistenceMode::Ephemeral,
            PersistenceMode::NotRestartPersistent,
            true,
        );
        let sink = persistence.sink();
        sink(PersistOp::Clear);
        assert!(persistence.flush(WAIT));
        assert_eq!(persistence.health(), Health::NotRestartPersistent);
        sink(PersistOp::Save(creds("acc-new-login")));
        assert!(persistence.flush(WAIT));
        assert_eq!(persistence.health(), Health::NotRestartPersistent);
        assert!(matches!(
            persistence.health().to_wire(),
            PersistenceHealth::Unhealthy { .. }
        ));
        persistence.shutdown(WAIT);
    }

    #[test]
    fn the_none_store_never_reports_durable() {
        let backend = Arc::new(Scripted::default());
        let persistence = SessionPersistence::start(
            Arc::clone(&backend) as Arc<dyn EnvelopeBackend>,
            None,
            PersistenceMode::NotRestartPersistent,
            PersistenceMode::NotRestartPersistent,
            false,
        );
        (persistence.sink())(PersistOp::Save(creds("acc-1")));
        assert!(persistence.flush(WAIT));
        assert_eq!(persistence.health(), Health::NotRestartPersistent);
        assert!(matches!(
            persistence.health().to_wire(),
            PersistenceHealth::Unhealthy { .. }
        ));
        persistence.shutdown(WAIT);
    }

    #[test]
    fn shutdown_is_bounded_by_a_stuck_store() {
        let backend = Arc::new(Scripted::default());
        let (_never_opened, gate) = std::sync::mpsc::channel::<()>();
        *backend.gate.lock().unwrap() = Some(gate);
        let persistence = SessionPersistence::start(
            Arc::clone(&backend) as Arc<dyn EnvelopeBackend>,
            None,
            PersistenceMode::Durable,
            PersistenceMode::Durable,
            false,
        );
        (persistence.sink())(PersistOp::Save(creds("acc-1")));
        let started = Instant::now();
        assert!(!persistence.shutdown(Duration::from_millis(100)));
        assert!(
            started.elapsed() < WAIT,
            "shutdown must not wait on the stuck write"
        );
        // After shutdown the sink writes nothing more.
        (persistence.sink())(PersistOp::Clear);
        assert_eq!(*backend.clears.lock().unwrap(), 0);
    }

    // ---- start(): the startup order over a real (rooted) store ----

    /// A unique scratch root (the crate keeps `tempfile` out of its
    /// dev-dependencies — the lib/main test idiom).
    fn scratch_root() -> std::path::PathBuf {
        static CALL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "veilport-daemon-session-{}-{}",
            std::process::id(),
            CALL.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn rooted_config(root: &std::path::Path) -> (SystemConfig, ConfigPaths) {
        let mut config = SystemConfig::default();
        config.account.writable_session_store =
            veilport_store::config::WritableSessionStore::EncryptedLocal;
        (config, ConfigPaths::rooted(root))
    }

    /// The adapter double: records the store it was handed.
    fn capture(slot: &Arc<Mutex<Option<DurableSessionStore>>>) -> Box<ConnectAdapter<'static>> {
        let slot = Arc::clone(slot);
        Box::new(move |store| {
            *slot.lock().unwrap() = Some(store);
            Ok(ConnectedAuth {
                auth: Arc::new(crate::services::testkit::FakeAuth::new(
                    veilport_api::LoginStatus::LoggedOut,
                )),
                adapters: Arc::new(|| None),
            })
        })
    }

    #[test]
    fn an_empty_store_starts_with_no_session() {
        let root = scratch_root();
        let (config, paths) = rooted_config(&root);
        let slot = Arc::new(Mutex::new(None));
        let engine = start(&config, &paths, None, capture(&slot)).expect("engine");
        let store = slot.lock().unwrap().take().expect("adapter built");
        use veilport_api::muon::store::Store as _;
        assert!(store.get_all_auth().is_empty());
        assert_eq!(engine.persistence.health(), Health::NoSession);
        engine.persistence.shutdown(WAIT);
    }

    #[test]
    fn a_corrupt_envelope_refuses_to_start_and_is_left_in_place() {
        let root = scratch_root();
        let (config, paths) = rooted_config(&root);
        let file = paths.state_file.parent().unwrap().join("session.json");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"{not json").unwrap();
        let slot = Arc::new(Mutex::new(None));
        let Err(reason) = start(&config, &paths, None, capture(&slot)) else {
            panic!("a corrupt envelope must refuse");
        };
        assert!(reason.contains("refused its envelope"), "{reason}");
        assert!(
            slot.lock().unwrap().is_none(),
            "no adapter over a refused store"
        );
        assert_eq!(std::fs::read(&file).unwrap(), b"{not json");
    }

    #[test]
    fn a_provisioned_session_on_an_empty_store_preloads_ephemerally() {
        let root = scratch_root();
        let (config, paths) = rooted_config(&root);
        let provisioned = SessionEnvelope::new(creds("acc-provisioned")).unwrap();
        let slot = Arc::new(Mutex::new(None));
        let engine = start(&config, &paths, Some(provisioned), capture(&slot)).expect("engine");
        let store = slot.lock().unwrap().take().expect("adapter built");
        use veilport_api::muon::store::Store as _;
        let all = store.get_all_auth();
        assert_eq!(
            all.get(SESSION_KEY).and_then(|a| a.acc_tok()),
            Some("acc-provisioned")
        );
        assert_eq!(engine.persistence.health(), Health::Ephemeral);
        assert!(
            !paths
                .state_file
                .parent()
                .unwrap()
                .join("session.json")
                .exists(),
            "the provisioned session must not be copied into the writable store"
        );
        engine.persistence.shutdown(WAIT);
    }

    /// The whole chain below Muon: auth changes on the durable store →
    /// the worker → the REAL encrypted-local envelope file (mode 0600),
    /// whose credentials restore a logged-in store; a logout removes it.
    #[test]
    fn store_changes_reach_the_envelope_file_and_logout_removes_it() {
        use std::os::unix::fs::MetadataExt as _;
        use veilport_api::muon::auth::{Auth, Tokens};
        use veilport_api::muon::store::Store as _;

        let root = scratch_root();
        let (config, paths) = rooted_config(&root);
        let slot = Arc::new(Mutex::new(None));
        let engine = start(&config, &paths, None, capture(&slot)).expect("engine");
        let mut store = slot.lock().unwrap().take().expect("adapter built");
        let file = paths.state_file.parent().unwrap().join("session.json");

        store.set_auth(
            SESSION_KEY.to_owned(),
            Auth::internal(
                "user-1",
                "uid-1",
                Tokens::access("acc-file", "ref-file", vec!["full".to_owned()]),
            ),
        );
        assert!(engine.persistence.flush(WAIT));
        assert_eq!(engine.persistence.health(), Health::Durable);
        assert_eq!(std::fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        let written = veilport_store::session::SessionEnvelopeStore::new(&file)
            .load()
            .unwrap()
            .expect("the envelope was written");
        assert_eq!(written.envelope_generation, 1);
        let restored = DurableSessionStore::preloaded(
            SESSION_KEY,
            written.credentials().clone(),
            Arc::new(|_| {}),
        )
        .expect("the written envelope restores");
        assert_eq!(
            restored
                .get_all_auth()
                .get(SESSION_KEY)
                .and_then(|a| a.acc_tok()),
            Some("acc-file")
        );

        store.remove_auth(&SESSION_KEY.to_owned());
        assert!(engine.persistence.flush(WAIT));
        assert!(!file.exists(), "logout must remove the envelope");
        assert_eq!(engine.persistence.health(), Health::NoSession);
        engine.persistence.shutdown(WAIT);
    }

    /// The rename's upgrade guarantee: a session persisted by a build
    /// that used ANOTHER key restores under [`SESSION_KEY`] (the key is
    /// never written into the envelope).
    #[test]
    fn the_persisted_session_does_not_depend_on_the_session_key() {
        use veilport_api::muon::auth::{Auth, Tokens};
        use veilport_api::muon::store::Store as _;
        use veilport_api::persist::PersistOp;

        let saved = Arc::new(Mutex::new(None));
        let sink_slot = Arc::clone(&saved);
        let mut earlier = DurableSessionStore::new(
            "an-earlier-build-key",
            Arc::new(move |op| {
                if let PersistOp::Save(value) = op {
                    *sink_slot.lock().unwrap() = Some(value);
                }
            }),
        );
        earlier.set_auth(
            "an-earlier-build-key".to_owned(),
            Auth::internal(
                "user-1",
                "uid-1",
                Tokens::access("acc-old", "ref-old", vec!["full".to_owned()]),
            ),
        );
        let value = saved.lock().unwrap().take().expect("the session was saved");
        let restored = DurableSessionStore::preloaded(SESSION_KEY, value, Arc::new(|_| {}))
            .expect("an envelope written under another key restores");
        assert_eq!(
            restored
                .get_all_auth()
                .get(SESSION_KEY)
                .and_then(|a| a.acc_tok()),
            Some("acc-old")
        );
    }

    #[test]
    fn an_explicit_keyring_without_an_agent_refuses() {
        let root = scratch_root();
        let (mut config, paths) = rooted_config(&root);
        config.account.writable_session_store =
            veilport_store::config::WritableSessionStore::Keyring;
        let slot = Arc::new(Mutex::new(None));
        let Err(reason) = start(&config, &paths, None, capture(&slot)) else {
            panic!("keyring without an agent must refuse");
        };
        assert!(reason.starts_with("no writable session store"), "{reason}");
    }
}
