//! M6 slice 3b: the per-connection port-forwarding worker (FR-90..94A).
//!
//! One [`PfCell`] per active connection. The engine pump calls
//! [`PfCell::sync`] on every cadence with whether the ENGINE reports the
//! session Connected with port forwarding APPLIED by the LocalAgent
//! (FR-85's server-side enable): the cell starts the worker on the
//! first such report and stops it (no release — the agent or tunnel is
//! re-negotiating) when the report goes away. Teardown calls
//! [`PfCell::close`] BEFORE the net session reverts: a user teardown
//! releases the mapping while the tunnel still routes it; an engine
//! death skips the release (the tunnel is already gone). A closed cell
//! never starts again.
//!
//! The worker is a named std thread (the daemon's per-connection
//! concurrency model — no async runtime here) driving the pure
//! [`LeaseFsm`]: each owed `Map` send runs [`map_proton_pair`] over a
//! gateway socket pinned to the TUN device, each [`PortEvent`] updates
//! the FR-94A file, and every step reports status to the core (which
//! emits the FR-93 event when the port itself changes). A blocking
//! exchange (≤ ~3.5 s) delays a stop by at most that long; a stop is
//! bounded by `STOP_BOUND` (10 s) regardless — past it the worker is
//! abandoned and its status generation retired (M6 3c).

use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use protonwire_core::state::DaemonCore;
use protonwire_frontend_api::{ForwardedPortPhase, ForwardedPortState};
use protonwire_pf::{
    Event, GatewayStream, LeaseFsm, LeaseState, NAT_PMP_PORT, Owed, PortEvent, PortFileOwner,
    PublishError, RetryPlan, UdpGateway, map_proton_pair, release_proton_pair,
};
use protonwire_protocol::engine::{EngineConnectionState, EngineVpnState};

/// Proton's in-tunnel NAT-PMP gateway (the tunnel's server-side
/// address — also its DNS resolver; Proton's port-forwarding guide
/// points `natpmpc -g` at it).
pub const GATEWAY: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)), NAT_PMP_PORT);

/// The idle wake when the FSM owes nothing (it always owes a deadline
/// while running; this bounds a stop's latency if it ever does not).
const IDLE_WAKE: Duration = Duration::from_secs(60);

/// How long a stop waits for the worker (the 3b gate's deferred wedge):
/// an in-flight exchange (≤ ~3.5 s) plus the release and the file walk.
/// Past it the worker is ABANDONED — its status generation is retired
/// (nothing it reports afterwards lands) and teardown proceeds; once
/// unblocked it exits WITHOUT another side effect (the 3c gate's P3: no
/// late release, socket reopen, or file write — any of which could hit
/// the successor connection on the same TUN name and file).
const STOP_BOUND: Duration = Duration::from_secs(10);

/// What the worker needs from the world — production talks to the
/// gateway, the user's runtime dir and the core; tests double it.
pub trait PfEnv: Send + Sync + 'static {
    /// A fresh gateway stream (reopened after an I/O failure).
    fn open_gateway(&self) -> io::Result<Box<dyn GatewayStream + Send>>;
    /// FR-94A: publish the port to the owner's compatibility file.
    /// `abandoned` is the worker's cancellation: an implementation with
    /// a blocking step BEFORE the file write (the owner record's disk
    /// I/O) rechecks it after that step and then touches nothing.
    fn publish(&self, port: u16, abandoned: &AtomicBool) -> Result<(), PublishError>;
    /// FR-94A: remove the owner's compatibility file (`abandoned` as for
    /// [`PfEnv::publish`]).
    fn unpublish(&self, abandoned: &AtomicBool) -> Result<(), PublishError>;
    /// Starts a status generation for one worker; returns its token.
    fn begin(&self) -> u64;
    /// FR-92/93: generation `epoch`'s lease status (`None` = no lease).
    fn report(&self, epoch: u64, status: Option<ForwardedPortState>);
    /// Ends generation `epoch`: its status clears and its later reports
    /// are ignored (the worker may be abandoned, still running).
    fn retire(&self, epoch: u64);
}

/// The production environment of one connection's worker.
pub struct ProductionPfEnv {
    /// The connection owner; `None` when the owner has no passwd entry
    /// (the file publication is skipped — the API still carries it).
    pub owner: Option<PortFileOwner>,
    /// The TUN device the gateway socket is pinned to.
    pub tun_ifname: String,
    /// Status + FR-93 event sink.
    pub core: Arc<DaemonCore>,
    /// Who the daemon's FR-94A file belongs to, across restarts (`None`:
    /// not recorded — tests and an agentless lane).
    pub record: Option<Arc<PfOwnerRecord>>,
}

/// The daemon-start sweep's memory (the 3c track item): every uid whose
/// FR-94A file this daemon may have left behind, one per line, in the
/// root-owned state directory. A uid is added BEFORE its publication (a
/// crash between the two leaves an entry and no file — the sweep's
/// unpublish is then a no-op) and removed only AFTER its successful
/// unpublish. A SET, not one slot (the follow-up gate's P3): an abandoned
/// worker or a failed unpublish leaves an owner's file behind while the
/// next owner publishes — neither may erase the other's entry. Every
/// read-modify-write runs under one lock and lands atomically (a 0600
/// temp file renamed over the record, the directory then synced).
///
/// Known gap (pre-existing, self-healing): a file operation and its
/// record update are separate critical sections, so for ONE uid a
/// late `forget` (an earlier party's unpublish) can land after a new
/// worker's `note` + publish, leaving a live file unrecorded. The live
/// worker's next renewal (~30 s) notes it again; only a crash inside
/// that window leaves the file to logout or the owner's next connect.
/// An ABANDONED worker never takes part in it: its forget is checked
/// under the lock (`forget_unless_abandoned`).
#[derive(Debug)]
pub struct PfOwnerRecord {
    path: PathBuf,
    lock: Mutex<()>,
}

impl PfOwnerRecord {
    /// The record file inside the daemon's state directory.
    pub fn in_state_dir(state_dir: &Path) -> Self {
        Self {
            path: state_dir.join("forwarded-port.owner"),
            lock: Mutex::new(()),
        }
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The recorded uids (empty: absent). A garbled line (a corrupted
    /// byte included — the body is read lossily) is dropped, never
    /// trusted, and never costs the other lines. `Err`: the record could
    /// not be READ — callers then leave it untouched rather than
    /// rewriting it from an empty set (which would erase every owner).
    fn read_locked(&self) -> io::Result<BTreeSet<u32>> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
            Err(error) => {
                tracing::warn!(%error, "the forwarded-port owner record is unreadable — left as is");
                return Err(error);
            }
        };
        let body = String::from_utf8_lossy(&bytes);
        let mut uids = BTreeSet::new();
        for line in body.lines().filter(|line| !line.trim().is_empty()) {
            match line.trim().parse() {
                Ok(uid) => {
                    uids.insert(uid);
                }
                Err(_) => tracing::warn!("a garbled forwarded-port owner record line was dropped"),
            }
        }
        Ok(uids)
    }

    /// Replaces the record with `uids` (removed when empty).
    fn write_locked(&self, uids: &BTreeSet<u32>) {
        if uids.is_empty() {
            if let Err(error) = std::fs::remove_file(&self.path)
                && error.kind() != io::ErrorKind::NotFound
            {
                tracing::warn!(%error, "the forwarded-port owner record was not removed");
            }
            return;
        }
        let temp = self.path.with_extension("owner.tmp");
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temp)
            .and_then(|mut file| {
                use std::io::Write as _;
                for uid in uids {
                    writeln!(file, "{uid}")?;
                }
                file.sync_all()
            })
            .and_then(|()| std::fs::rename(&temp, &self.path))
            // The rename is durable only once the directory is synced.
            .and_then(|()| match self.path.parent() {
                Some(dir) => std::fs::File::open(dir)?.sync_all(),
                None => Ok(()),
            });
        if let Err(error) = written {
            let _ = std::fs::remove_file(&temp);
            tracing::warn!(%error, "the forwarded-port owner record was not written");
        }
    }

    #[cfg(test)]
    fn read(&self) -> BTreeSet<u32> {
        let _guard = self.guard();
        self.read_locked().unwrap_or_default()
    }

    /// Adds `uid` (kept alongside anyone already recorded).
    fn note(&self, uid: u32) {
        let _guard = self.guard();
        let Ok(mut uids) = self.read_locked() else {
            return;
        };
        if uids.insert(uid) {
            self.write_locked(&uids);
        }
    }

    /// Removes `uid` only (everyone else's entry is kept).
    fn forget(&self, uid: u32) {
        self.forget_unless_abandoned(uid, &AtomicBool::new(false));
    }

    /// [`PfOwnerRecord::forget`] for a worker: checked UNDER the record
    /// lock, so a worker abandoned while it waited on a stalled record
    /// update never erases the entry its successor (same uid) noted
    /// meanwhile — keeping a stale entry is harmless (the sweep tolerates
    /// a missing file), erasing a live one is not.
    fn forget_unless_abandoned(&self, uid: u32, abandoned: &AtomicBool) {
        let _guard = self.guard();
        if abandoned.load(Ordering::SeqCst) {
            return;
        }
        let Ok(mut uids) = self.read_locked() else {
            return;
        };
        if uids.remove(&uid) {
            self.write_locked(&uids);
        }
    }

    /// The daemon-start sweep: removes each recorded owner's FR-94A file
    /// — one a crash, SIGKILL, abandoned worker or failed unpublish left
    /// advertising a dead port — and forgets the owners it settled. A
    /// failed removal, or a passwd LOOKUP failure (NSS not ready at boot),
    /// keeps the entry for the next start (or that owner's next connect);
    /// an owner with NO passwd entry is forgotten (no tree can be proven
    /// for them). Runs before the lane exists: no connection publishes.
    pub fn sweep(&self) {
        self.sweep_with(|uid| {
            let raw = nix::unistd::Uid::from_raw(uid);
            match nix::unistd::User::from_uid(raw) {
                Ok(Some(user)) => protonwire_pf::unpublish_port(PortFileOwner::new(raw, user.gid)),
                Ok(None) => Ok(()),
                Err(error) => Err(PublishError::Io(format!("passwd lookup: {error}"))),
            }
        });
    }

    fn sweep_with(&self, mut unpublish: impl FnMut(u32) -> Result<(), PublishError>) {
        let _guard = self.guard();
        let Ok(recorded) = self.read_locked() else {
            return;
        };
        if recorded.is_empty() {
            return;
        }
        let kept: BTreeSet<u32> = recorded
            .iter()
            .copied()
            .filter(|&uid| match unpublish(uid) {
                Ok(()) => {
                    tracing::info!(uid, "a forwarded-port file from a previous run was settled");
                    false
                }
                Err(error) => {
                    tracing::warn!(uid, %error, "a stale forwarded-port file was not removed");
                    true
                }
            })
            .collect();
        if kept != recorded {
            self.write_locked(&kept);
        }
    }
}

impl ProductionPfEnv {
    /// The owner (uid + primary gid) from passwd; quiet.
    fn lookup(uid: u32) -> Option<PortFileOwner> {
        let uid = nix::unistd::Uid::from_raw(uid);
        match nix::unistd::User::from_uid(uid) {
            Ok(Some(user)) => Some(PortFileOwner::new(uid, user.gid)),
            Ok(None) | Err(_) => None,
        }
    }

    /// M6 3c (the 3b gate's deferred stale file): a connection WITHOUT
    /// port forwarding removes the owner's FR-94A file — one an unclean
    /// daemon exit left behind would otherwise advertise a dead port to
    /// the owner's tools until logout. Best-effort and quiet (no passwd
    /// entry, no runtime dir, or an unsafe tree all leave it alone). Runs
    /// on the IPC thread before any lane lock: the walk is the hardened
    /// one (no mount is ever entered below the tmpfs base).
    pub(crate) fn clear_stale_file(uid: u32, record: Option<&PfOwnerRecord>) {
        let Some(owner) = Self::lookup(uid) else {
            return;
        };
        match protonwire_pf::unpublish_port(owner) {
            Ok(()) => {
                if let Some(record) = record {
                    record.forget(uid);
                }
            }
            Err(error) => tracing::debug!(%error, "no stale forwarded-port file was removed"),
        }
    }

    /// Resolves the owner's primary group from passwd (the FR-94A file
    /// belongs to the user's own uid:gid, not to whatever effective
    /// group the requesting process ran under). Runs on the IPC thread
    /// at connect: NSS lookups may block.
    pub(crate) fn owner_for(uid: u32) -> Option<PortFileOwner> {
        match Self::lookup(uid) {
            Some(owner) => Some(owner),
            None => {
                tracing::warn!(
                    uid,
                    "no passwd entry for the connection owner — the forwarded-port file \
                     will not be published (the API still reports the port)"
                );
                None
            }
        }
    }
}

impl PfEnv for ProductionPfEnv {
    fn open_gateway(&self) -> io::Result<Box<dyn GatewayStream + Send>> {
        Ok(Box::new(UdpGateway::connect_on_device(
            GATEWAY,
            &self.tun_ifname,
        )?))
    }

    fn publish(&self, port: u16, abandoned: &AtomicBool) -> Result<(), PublishError> {
        match self.owner {
            Some(owner) => publish_recorded(
                abandoned,
                || {
                    if let Some(record) = &self.record {
                        record.note(owner.uid().as_raw());
                    }
                },
                || protonwire_pf::publish_port(owner, port),
            ),
            None => Ok(()),
        }
    }

    fn unpublish(&self, abandoned: &AtomicBool) -> Result<(), PublishError> {
        match self.owner {
            Some(owner) => {
                protonwire_pf::unpublish_port(owner)?;
                if let Some(record) = &self.record {
                    record.forget_unless_abandoned(owner.uid().as_raw(), abandoned);
                }
                Ok(())
            }
            None => Ok(()),
        }
    }

    fn begin(&self) -> u64 {
        self.core.begin_forwarded_port()
    }

    fn report(&self, epoch: u64, status: Option<ForwardedPortState>) {
        self.core.set_forwarded_port(epoch, status);
    }

    fn retire(&self, epoch: u64) {
        self.core.retire_forwarded_port(epoch);
    }
}

/// The FR-94A publication sequence: the owner record first (a crash
/// then leaves an entry and no file, never the reverse), the file
/// after. `note` may block on disk I/O (its `sync_all`s) past the stop
/// bound — the worker is then abandoned with its pre-publication
/// liveness check long passed — so `abandoned` is RECHECKED here,
/// after the blocking step and before the file is touched: a dead
/// worker never recreates a file advertising its dead port, nor
/// overwrites a successor's publication for the same owner.
fn publish_recorded(
    abandoned: &AtomicBool,
    note: impl FnOnce(),
    publish: impl FnOnce() -> Result<(), PublishError>,
) -> Result<(), PublishError> {
    note();
    if abandoned.load(Ordering::SeqCst) {
        return Err(PublishError::Io(
            "the worker was abandoned during the owner-record update — not published".into(),
        ));
    }
    publish()
}

/// Whether the engine reports a session the worker should run for:
/// Connected, with the LocalAgent having APPLIED port forwarding.
pub(crate) fn pf_desired(state: &EngineVpnState) -> bool {
    matches!(
        &state.connection,
        EngineConnectionState::Connected { agent: Some(agent), .. }
            if agent.applied.port_forwarding == Some(true)
    )
}

/// How a worker stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// A user teardown: release the mapping (the tunnel still routes).
    Release,
    /// The tunnel or agent went away: no release.
    TunnelDown,
}

struct Worker {
    stop: mpsc::Sender<Stop>,
    /// Signalled (or dropped) when `run` returns.
    done: mpsc::Receiver<()>,
    join: JoinHandle<()>,
    env: Arc<dyn PfEnv>,
    epoch: u64,
    /// Set on abandonment, read by the worker before every side effect.
    abandoned: Arc<AtomicBool>,
}

impl Worker {
    /// Signals and joins. Called under the CELL lock only (the worker
    /// never takes it; it takes only the core lock, which no cell
    /// caller holds) — never under the lane or slot locks.
    ///
    /// Bounded by `bound`: a worker still running past it is abandoned
    /// (detached), and either way its status generation is retired.
    fn finish(self, how: Stop, bound: Duration) {
        let _ = self.stop.send(how);
        match self.done.recv_timeout(bound) {
            // Disconnected: the worker panicked before signalling.
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                if self.join.join().is_err() {
                    tracing::error!("the port-forwarding worker panicked");
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                self.abandoned.store(true, Ordering::SeqCst);
                tracing::error!(
                    bound_secs = bound.as_secs(),
                    "the port-forwarding worker did not stop in time — abandoned; its \
                     status is retired and teardown proceeds"
                );
            }
        }
        self.env.retire(self.epoch);
    }
}

#[derive(Default)]
struct CellInner {
    worker: Option<Worker>,
    closed: bool,
}

/// One connection's port-forwarding slot (see the module doc).
pub struct PfCell {
    /// `None`: port forwarding was not requested — the cell never starts.
    env: Option<Arc<dyn PfEnv>>,
    inner: Mutex<CellInner>,
    /// The worker stop bound ([`STOP_BOUND`]; tests shorten it).
    stop_bound: Duration,
}

impl PfCell {
    /// A cell for one connection; `env` is `None` when the connection
    /// did not request port forwarding.
    pub fn new(env: Option<Arc<dyn PfEnv>>) -> Self {
        Self {
            env,
            inner: Mutex::new(CellInner::default()),
            stop_bound: STOP_BOUND,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CellInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Starts the worker when `desired` and none runs; stops it (no
    /// release) when not `desired`. A closed cell does nothing.
    ///
    /// The stop JOINS UNDER THE CELL LOCK (the 3b QA gate's P2): a
    /// concurrent [`PfCell::close`] queues behind it, so close never
    /// returns while a worker stopped here is still running (its
    /// unpublish and status clear land before the net session reverts).
    pub fn sync(&self, desired: bool) {
        let Some(env) = &self.env else { return };
        let mut inner = self.lock();
        if inner.closed {
            return;
        }
        match (desired, inner.worker.take()) {
            (true, None) => inner.worker = spawn_worker(Arc::clone(env)),
            (false, Some(worker)) => worker.finish(Stop::TunnelDown, self.stop_bound),
            (_, running) => inner.worker = running,
        }
    }

    /// Closes the cell for good: stops the worker — releasing the
    /// mapping first when `release` (a user teardown, tunnel still up)
    /// — and waits for it (unpublished, status cleared), at most
    /// `STOP_BOUND` (then abandoned, its status retired). Idempotent.
    pub fn close(&self, release: bool) {
        let mut inner = self.lock();
        inner.closed = true;
        if let Some(worker) = inner.worker.take() {
            let how = if release {
                Stop::Release
            } else {
                Stop::TunnelDown
            };
            worker.finish(how, self.stop_bound);
        }
    }

    /// A cell with a short stop bound (the abandonment tests).
    #[cfg(test)]
    fn with_stop_bound(env: Arc<dyn PfEnv>, stop_bound: Duration) -> Self {
        Self {
            stop_bound,
            ..Self::new(Some(env))
        }
    }

    #[cfg(test)]
    pub(crate) fn running(&self) -> bool {
        self.lock().worker.is_some()
    }
}

fn spawn_worker(env: Arc<dyn PfEnv>) -> Option<Worker> {
    let (stop, commands) = mpsc::channel();
    let (done_tx, done) = mpsc::channel();
    let epoch = env.begin();
    let worker_env = Arc::clone(&env);
    let abandoned = Arc::new(AtomicBool::new(false));
    let worker_abandoned = Arc::clone(&abandoned);
    match std::thread::Builder::new()
        .name("protonwire-pf".into())
        .spawn(move || {
            run(worker_env.as_ref(), epoch, &commands, &worker_abandoned);
            let _ = done_tx.send(());
        }) {
        Ok(join) => Some(Worker {
            stop,
            done,
            join,
            env,
            epoch,
            abandoned,
        }),
        Err(error) => {
            tracing::error!(%error, "could not start the port-forwarding worker");
            env.retire(epoch);
            None
        }
    }
}

/// Converts a monotonic deadline to Unix seconds for the wire (computed
/// at report time — a wall-clock jump shifts only the display).
fn unix_seconds(at: Instant) -> u64 {
    let now = Instant::now();
    let wall = if at >= now {
        SystemTime::now() + (at - now)
    } else {
        SystemTime::now() - (now - at)
    };
    wall.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The FSM as status shows it.
fn status_of(fsm: &LeaseFsm) -> Option<ForwardedPortState> {
    let info = fsm.lease_info();
    let (phase, failures) = match fsm.state() {
        LeaseState::Inactive => return None,
        LeaseState::Requesting { failures } => (ForwardedPortPhase::Requesting, failures),
        LeaseState::Active { .. } => (ForwardedPortPhase::Active, 0),
        LeaseState::Expiring { misses, .. } => (ForwardedPortPhase::Expiring, misses),
    };
    Some(ForwardedPortState {
        phase,
        port: info.map(|i| i.port),
        renew_at_unix: info.map(|i| unix_seconds(i.renew_at)),
        expires_at_unix: info.map(|i| unix_seconds(i.expires_at)),
        failures,
    })
}

/// The worker's mutable world: the gateway socket (lazily reopened),
/// the port the lease holds, and the port actually in the file.
struct Session<'a> {
    env: &'a dyn PfEnv,
    gateway: Option<Box<dyn GatewayStream + Send>>,
    /// The held port the FR-94A file should carry.
    wanted: Option<u16>,
    /// The port the file carries (`None`: no file of ours).
    published: Option<u16>,
    /// The cell gave up on this worker: no further side effect.
    abandoned: &'a AtomicBool,
}

impl Session<'_> {
    /// Still this connection's worker (not abandoned at the stop bound).
    fn live(&self) -> bool {
        !self.abandoned.load(Ordering::SeqCst)
    }

    fn gateway(&mut self) -> io::Result<&mut (dyn GatewayStream + Send)> {
        if !self.live() {
            return Err(io::Error::other("the worker was abandoned"));
        }
        if self.gateway.is_none() {
            self.gateway = Some(self.env.open_gateway()?);
        }
        Ok(self.gateway.as_deref_mut().expect("just opened"))
    }

    /// One owed map exchange → the FSM's answer event.
    fn map(&mut self, suggested_external_port: u16) -> Event {
        let outcome = self
            .gateway()
            .map_err(protonwire_pf::ExchangeError::from)
            .and_then(|gateway| {
                map_proton_pair(gateway, suggested_external_port, &RetryPlan::default())
            });
        match outcome {
            Ok(mapping) => Event::Mapped(mapping),
            Err(error) => {
                tracing::warn!(%error, "the NAT-PMP mapping request failed");
                let io = |e: &protonwire_pf::ExchangeError| {
                    matches!(e, protonwire_pf::ExchangeError::Io { .. })
                };
                if io(&error)
                    || matches!(&error, protonwire_pf::ExchangeError::Partial { tcp, .. } if io(tcp))
                {
                    self.gateway = None; // reopen on the next attempt
                }
                // An ANSWERED failure that replaced the held mapping (a
                // split-port pair, a UDP grant before a TCP failure) is
                // not a plain miss: the transport says which it is.
                error.lease_event()
            }
        }
    }

    /// Applies a port change to the FR-94A file.
    fn apply(&mut self, change: Option<PortEvent>) {
        match change {
            Some(PortEvent::Assigned(port) | PortEvent::Changed { new: port, .. }) => {
                self.wanted = Some(port);
                self.reconcile();
            }
            Some(PortEvent::Lost) => {
                self.wanted = None;
                self.unpublish();
            }
            None => {}
        }
    }

    /// Brings the file to the held port on a port change. A failure is
    /// logged, never fatal (the API carries the port regardless); a
    /// stale file for an OLD port is removed rather than left pointing
    /// at a dead mapping.
    fn reconcile(&mut self) {
        let Some(port) = self.wanted else { return };
        if self.published == Some(port) {
            return;
        }
        self.write(port);
    }

    /// Rewrites the file on every successful same-port renewal (the 3b
    /// gates' P2 + re-review P3): the cached `published` cannot see a
    /// file the system removed — a publication that failed before the
    /// owner's runtime dir existed, or a file logind wiped with the dir
    /// on a logout/login cycle. The write is atomic (temp + rename), so
    /// rewriting an intact file is harmless; the cost is one walk per
    /// renewal (~30 s). A failure here is logged at debug and leaves
    /// the file alone: it would be for the SAME port, and an owner who
    /// is logged out would otherwise log a warning every renewal.
    fn refresh(&mut self) {
        let Some(port) = self.wanted.filter(|_| self.live()) else {
            return;
        };
        match self.env.publish(port, self.abandoned) {
            Ok(()) => self.published = Some(port),
            Err(error) => {
                tracing::debug!(%error, "the forwarded-port file was not refreshed");
            }
        }
    }

    fn write(&mut self, port: u16) {
        if !self.live() {
            return;
        }
        match self.env.publish(port, self.abandoned) {
            Ok(()) => self.published = Some(port),
            Err(error) => {
                tracing::warn!(%error, "the forwarded-port file was not published");
                self.unpublish();
            }
        }
    }

    fn unpublish(&mut self) {
        if self.live()
            && self.published.take().is_some()
            && let Err(error) = self.env.unpublish(self.abandoned)
        {
            tracing::warn!(%error, "the forwarded-port file was not removed");
        }
    }
}

/// The worker loop.
fn run(env: &dyn PfEnv, epoch: u64, commands: &mpsc::Receiver<Stop>, abandoned: &AtomicBool) {
    let mut fsm = LeaseFsm::default();
    let mut session = Session {
        env,
        gateway: None,
        wanted: None,
        published: None,
        abandoned,
    };
    let mut step = fsm.handle(Event::Start, Instant::now());
    let stop = loop {
        if !session.live() {
            // Abandoned while blocked: exit with no further effect (the
            // final report below is a retired generation's — ignored).
            break None;
        }
        session.apply(step.port_event);
        if let Some(Owed::Map {
            suggested_external_port,
        }) = step.send
        {
            // The grant's clock starts when the request reaches the
            // gateway: anchor the lease at the SEND, not the answer.
            let began = Instant::now();
            let answer = session.map(suggested_external_port);
            let renewed = matches!(answer, Event::Mapped(_));
            step = fsm.handle(answer, began);
            if renewed && step.port_event.is_none() {
                session.refresh();
            }
            env.report(epoch, status_of(&fsm));
            continue;
        }
        env.report(epoch, status_of(&fsm));
        let wait = fsm.next_deadline().map_or(IDLE_WAKE, |due| {
            due.saturating_duration_since(Instant::now())
        });
        match commands.recv_timeout(wait) {
            Ok(how) => break Some(how),
            // The cell vanished without a word: treat as tunnel down.
            Err(RecvTimeoutError::Disconnected) => break Some(Stop::TunnelDown),
            Err(RecvTimeoutError::Timeout) => step = fsm.handle(Event::Tick, Instant::now()),
        }
    };
    let Some(stop) = stop else {
        env.report(epoch, None);
        return;
    };
    let event = match stop {
        Stop::Release => Event::Release,
        Stop::TunnelDown => Event::TunnelDown,
    };
    let last = fsm.handle(event, Instant::now());
    if last.send == Some(Owed::Release) {
        match session.gateway() {
            Ok(gateway) => {
                if let Err(error) = release_proton_pair(gateway) {
                    tracing::warn!(%error, "the NAT-PMP release could not be sent");
                }
            }
            Err(error) => tracing::warn!(%error, "no gateway socket for the NAT-PMP release"),
        }
    }
    session.unpublish();
    env.report(epoch, None);
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use protonwire_pf::nat_pmp::{MapRequest, Protocol};
    use std::collections::VecDeque;
    use std::sync::Condvar;

    /// What the fake world saw, in order.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Seen {
        Sent(Vec<u8>),
        /// The owner-record update before a publication (recorded only
        /// while `hold_record` is set — it then parks there).
        Recorded,
        Published(u16),
        Unpublished,
        /// `report(None)` — the status clear, ordered with the file ops.
        Cleared,
        /// The cell retired the worker's status generation.
        Retired,
        /// The lane disconnected the engine (connect.rs's pump tests:
        /// ordered against the worker's own effects).
        EngineDisconnected,
    }

    #[derive(Default)]
    pub(crate) struct World {
        pub(crate) seen: Vec<Seen>,
        reports: Vec<Option<ForwardedPortState>>,
        /// Answers the gateway gives, one per received request.
        answers: VecDeque<Option<Vec<u8>>>,
        publish_fails: bool,
        /// Sends that fail with an I/O error before any succeeds.
        send_failures: u32,
        /// TCP-leg sends (opcode 2) that fail with an I/O error — a
        /// partial pair whose UDP leg was already granted.
        tcp_send_failures: u32,
        /// Gateway sockets opened.
        opens: u32,
        /// While set, `unpublish` parks (after recording itself).
        hold_unpublish: bool,
        /// While set, `publish` parks (after recording itself).
        hold_publish: bool,
        /// While set, the owner-record step BEFORE the file write parks
        /// (a stalled `sync_all`; after recording itself).
        hold_record: bool,
        /// The current status generation (the core's epoch rule).
        epoch: u64,
        /// Reports from a superseded generation (ignored, counted).
        stale_reports: u32,
    }

    #[derive(Default)]
    pub(crate) struct FakeEnv {
        world: Mutex<World>,
        changed: Condvar,
    }

    impl FakeEnv {
        pub(crate) fn with_answers(answers: Vec<Option<Vec<u8>>>) -> Arc<Self> {
            let env = Arc::new(Self::default());
            env.world.lock().unwrap().answers = answers.into();
            env
        }

        /// Waits until `pred` holds over the world (bounded).
        pub(crate) fn wait_for(&self, pred: impl Fn(&World) -> bool) {
            let guard = self.world.lock().unwrap();
            let (_guard, timeout) = self
                .changed
                .wait_timeout_while(guard, Duration::from_secs(10), |w| !pred(w))
                .unwrap();
            assert!(!timeout.timed_out(), "condition not reached");
        }

        /// Records an outside effect (ordered with the worker's).
        pub(crate) fn note(&self, seen: Seen) {
            self.world.lock().unwrap().seen.push(seen);
            self.changed.notify_all();
        }

        pub(crate) fn seen(&self) -> Vec<Seen> {
            self.world.lock().unwrap().seen.clone()
        }

        fn last_report(&self) -> Option<Option<ForwardedPortState>> {
            self.world.lock().unwrap().reports.last().cloned()
        }
    }

    struct FakeGateway(Arc<FakeEnv>, Option<Vec<u8>>);

    impl GatewayStream for FakeGateway {
        fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
            let mut world = self.0.world.lock().unwrap();
            if world.send_failures > 0 {
                world.send_failures -= 1;
                return Err(io::Error::other("network is unreachable"));
            }
            if world.tcp_send_failures > 0 && bytes[1] == 2 {
                world.tcp_send_failures -= 1;
                return Err(io::Error::other("network is unreachable"));
            }
            world.seen.push(Seen::Sent(bytes.to_vec()));
            // Answer map requests from the queue; releases get none.
            self.1 = if bytes[8..12] == [0, 0, 0, 0] {
                None
            } else {
                world.answers.pop_front().flatten()
            };
            self.0.changed.notify_all();
            Ok(())
        }

        /// A silent gateway BLOCKS until the deadline, like the real
        /// socket — stop latency during an exchange is measured honestly.
        fn recv_until(&mut self, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
            match self.1.take() {
                Some(bytes) => {
                    buf[..bytes.len()].copy_from_slice(&bytes);
                    Ok(bytes.len())
                }
                None => {
                    std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                    Err(io::ErrorKind::TimedOut.into())
                }
            }
        }
    }

    impl PfEnv for Arc<FakeEnv> {
        fn open_gateway(&self) -> io::Result<Box<dyn GatewayStream + Send>> {
            self.world.lock().unwrap().opens += 1;
            Ok(Box::new(FakeGateway(Arc::clone(self), None)))
        }

        /// The production sequence ([`publish_recorded`]): the record
        /// step (parkable), then the file.
        fn publish(&self, port: u16, abandoned: &AtomicBool) -> Result<(), PublishError> {
            publish_recorded(
                abandoned,
                || {
                    let mut world = self.world.lock().unwrap();
                    if world.hold_record {
                        world.seen.push(Seen::Recorded);
                        self.changed.notify_all();
                        let _parked = self.changed.wait_while(world, |w| w.hold_record).unwrap();
                    }
                },
                || {
                    let mut world = self.world.lock().unwrap();
                    if world.publish_fails {
                        return Err(PublishError::NoRuntimeDir);
                    }
                    world.seen.push(Seen::Published(port));
                    self.changed.notify_all();
                    let _parked = self.changed.wait_while(world, |w| w.hold_publish).unwrap();
                    Ok(())
                },
            )
        }

        fn unpublish(&self, _abandoned: &AtomicBool) -> Result<(), PublishError> {
            let mut world = self.world.lock().unwrap();
            world.seen.push(Seen::Unpublished);
            self.changed.notify_all();
            let _parked = self
                .changed
                .wait_while(world, |w| w.hold_unpublish)
                .unwrap();
            Ok(())
        }

        fn begin(&self) -> u64 {
            let mut world = self.world.lock().unwrap();
            world.epoch += 1;
            world.epoch
        }

        fn retire(&self, epoch: u64) {
            let mut world = self.world.lock().unwrap();
            if world.epoch == epoch {
                world.epoch += 1;
            }
            world.seen.push(Seen::Retired);
            self.changed.notify_all();
        }

        fn report(&self, epoch: u64, status: Option<ForwardedPortState>) {
            let mut world = self.world.lock().unwrap();
            if world.epoch != epoch {
                world.stale_reports += 1;
                self.changed.notify_all();
                return;
            }
            if status.is_none() {
                world.seen.push(Seen::Cleared);
            }
            world.reports.push(status);
            drop(world);
            self.changed.notify_all();
        }
    }

    /// A Proton success for `protocol` on port 41234, 60 s.
    pub(crate) fn granted(protocol: Protocol) -> Option<Vec<u8>> {
        granted_for(protocol, 41234, 60)
    }

    /// A Proton success for `protocol` on `port` for `lifetime` seconds.
    fn granted_for(protocol: Protocol, port: u16, lifetime: u32) -> Option<Vec<u8>> {
        let op = match protocol {
            Protocol::Udp => 129,
            Protocol::Tcp => 130,
        };
        let mut bytes = vec![0, op, 0, 0, 0, 0, 3, 232];
        bytes.extend_from_slice(&protonwire_pf::nat_pmp::PROTON_INTERNAL_PORT.to_be_bytes());
        bytes.extend_from_slice(&port.to_be_bytes());
        bytes.extend_from_slice(&lifetime.to_be_bytes());
        Some(bytes)
    }

    /// A short-lived (4 s → renewal at 2 s) UDP+TCP grant on `port`.
    fn short_pair(port: u16) -> [Option<Vec<u8>>; 2] {
        [
            granted_for(Protocol::Udp, port, 4),
            granted_for(Protocol::Tcp, port, 4),
        ]
    }

    pub(crate) fn cell(env: &Arc<FakeEnv>) -> PfCell {
        PfCell::new(Some(Arc::new(Arc::clone(env)) as Arc<dyn PfEnv>))
    }

    fn map_request(protocol: Protocol, suggested: u16) -> Seen {
        Seen::Sent(MapRequest::proton(protocol, suggested).encode().to_vec())
    }

    pub(crate) fn release_request(protocol: Protocol) -> Seen {
        Seen::Sent(
            MapRequest::release(protocol, protonwire_pf::nat_pmp::PROTON_INTERNAL_PORT)
                .encode()
                .to_vec(),
        )
    }

    /// FR-90/94A/92 + FR-85's release: Connected-with-PF starts the
    /// worker, the UDP+TCP pair maps, the port is published and
    /// reported Active; a user teardown releases BOTH mappings, then
    /// unpublishes, then clears the status — in that order.
    #[test]
    fn a_user_teardown_releases_then_unpublishes_then_clears() {
        let env = FakeEnv::with_answers(vec![granted(Protocol::Udp), granted(Protocol::Tcp)]);
        let cell = cell(&env);
        cell.sync(true);
        env.wait_for(|w| w.seen.contains(&Seen::Published(41234)));
        let status = env.last_report().flatten().expect("a lease");
        assert_eq!(status.phase, ForwardedPortPhase::Active);
        assert_eq!(status.port, Some(41234));
        assert!(status.expires_at_unix > status.renew_at_unix);

        cell.close(true);
        assert_eq!(
            env.seen(),
            vec![
                map_request(Protocol::Udp, 0),
                map_request(Protocol::Tcp, 41234),
                Seen::Published(41234),
                release_request(Protocol::Udp),
                release_request(Protocol::Tcp),
                Seen::Unpublished,
                Seen::Cleared,
                Seen::Retired,
            ]
        );
        assert_eq!(env.last_report(), Some(None), "status cleared last");
        assert!(!cell.running());
    }

    /// Engine death / agent re-negotiation: NO release is sent (the
    /// tunnel is gone), the file is still removed, status cleared.
    #[test]
    fn a_tunnel_down_stop_unpublishes_without_a_release() {
        let env = FakeEnv::with_answers(vec![granted(Protocol::Udp), granted(Protocol::Tcp)]);
        let cell = cell(&env);
        cell.sync(true);
        env.wait_for(|w| w.seen.contains(&Seen::Published(41234)));
        cell.sync(false);
        assert!(!cell.running());
        let seen = env.seen();
        assert_eq!(
            seen[seen.len() - 3..],
            [Seen::Unpublished, Seen::Cleared, Seen::Retired],
            "the file goes before the status clears"
        );
        assert!(!seen.contains(&release_request(Protocol::Udp)));
        assert_eq!(env.last_report(), Some(None));

        // Re-Connected with PF: a fresh worker maps again.
        env.world.lock().unwrap().answers =
            vec![granted(Protocol::Udp), granted(Protocol::Tcp)].into();
        cell.sync(true);
        env.wait_for(|w| {
            w.seen
                .iter()
                .filter(|s| **s == Seen::Published(41234))
                .count()
                == 2
        });
        cell.close(false);
    }

    /// A closed cell never starts again (a teardown racing the pump's
    /// next sync cannot resurrect the worker), and close is idempotent.
    #[test]
    fn a_closed_cell_never_restarts() {
        let env = FakeEnv::with_answers(vec![]);
        let cell = cell(&env);
        cell.close(true);
        cell.sync(true);
        assert!(!cell.running());
        cell.close(true);
        assert!(env.seen().is_empty(), "nothing sent, nothing published");
    }

    /// A connection that did not request PF has no env: sync is inert.
    #[test]
    fn a_cell_without_port_forwarding_is_inert() {
        let cell = PfCell::new(None);
        cell.sync(true);
        assert!(!cell.running());
        cell.close(true);
    }

    /// A silent gateway: the status reports Requesting with failures,
    /// nothing is published, and a stop during backoff exits promptly.
    #[test]
    fn a_silent_gateway_reports_requesting_and_publishes_nothing() {
        let env = FakeEnv::with_answers(vec![None, None, None]);
        let cell = cell(&env);
        cell.sync(true);
        env.wait_for(|w| {
            w.reports
                .iter()
                .flatten()
                .any(|s| s.phase == ForwardedPortPhase::Requesting && s.failures >= 1)
        });
        let started = Instant::now();
        cell.close(true);
        assert!(started.elapsed() < Duration::from_secs(5), "stop is prompt");
        assert!(!env.seen().iter().any(|s| matches!(s, Seen::Published(_))));
        assert!(
            !env.seen().contains(&Seen::Unpublished),
            "nothing was published, so nothing is removed"
        );
    }

    /// A failed FILE publication is not fatal: the lease stays up and
    /// the API status still carries the port.
    #[test]
    fn a_failed_file_publication_keeps_the_lease() {
        let env = FakeEnv::with_answers(vec![granted(Protocol::Udp), granted(Protocol::Tcp)]);
        env.world.lock().unwrap().publish_fails = true;
        let cell = cell(&env);
        cell.sync(true);
        env.wait_for(|w| w.reports.iter().flatten().any(|s| s.port == Some(41234)));
        cell.close(true);
        assert!(!env.seen().contains(&Seen::Unpublished));
    }

    /// FR-92/94A: a renewal granting a DIFFERENT port re-publishes the
    /// new port (the PortEvent::Changed arm) without an unpublish gap.
    #[test]
    fn a_renewal_to_a_new_port_republishes_it() {
        let [udp, tcp] = short_pair(41234);
        let [udp2, tcp2] = short_pair(50000);
        let env = FakeEnv::with_answers(vec![udp, tcp, udp2, tcp2]);
        let cell = cell(&env);
        cell.sync(true);
        env.wait_for(|w| w.seen.contains(&Seen::Published(50000)));
        cell.close(false);
        let files: Vec<_> = env
            .seen()
            .into_iter()
            .filter(|s| !matches!(s, Seen::Sent(_)))
            .collect();
        assert_eq!(
            files,
            vec![
                Seen::Published(41234),
                Seen::Published(50000),
                Seen::Unpublished,
                Seen::Cleared,
                Seen::Retired
            ]
        );
        // The renewal suggested the HELD port.
        assert!(env.seen().contains(&map_request(Protocol::Udp, 41234)));
    }

    /// The bot round's split-port P2: a renewal granting UDP and TCP on
    /// DIFFERENT ports already replaced the held mapping, so the worker
    /// unpublishes at once (Lost) — not at the old 4 s horizon, as a
    /// transport miss would.
    #[test]
    fn a_split_port_renewal_unpublishes_at_once() {
        let [udp, tcp] = short_pair(41234);
        let env = FakeEnv::with_answers(vec![
            udp,
            tcp,
            granted_for(Protocol::Udp, 41234, 4),
            granted_for(Protocol::Tcp, 50000, 4),
        ]);
        let cell = cell(&env);
        cell.sync(true);
        env.wait_for(|w| w.seen.contains(&Seen::Published(41234)));
        let published = Instant::now();
        env.wait_for(|w| w.seen.contains(&Seen::Unpublished));
        let held_for = published.elapsed();
        // Renewal is due at 2 s; a miss would keep the file to 4 s.
        assert!(
            held_for < Duration::from_millis(3500),
            "the split pair lost the port at once, not at the horizon ({held_for:?})"
        );
        cell.close(false);
    }

    /// The bot round's partial-pair P2: the renewal's UDP leg moved to
    /// a NEW port, then the TCP leg was refused — the held port is
    /// stale for UDP, so the worker unpublishes at once rather than at
    /// the old 4 s horizon.
    #[test]
    fn a_partial_renewal_to_a_new_udp_port_unpublishes_at_once() {
        let [udp, tcp] = short_pair(41234);
        // A TCP refusal (result code 2, not authorized).
        let refused_tcp = Some(vec![0, 130, 0, 2, 0, 0, 3, 232, 0, 0, 0, 0, 0, 0, 0, 0]);
        let env = FakeEnv::with_answers(vec![
            udp,
            tcp,
            granted_for(Protocol::Udp, 50000, 4),
            refused_tcp,
        ]);
        let cell = cell(&env);
        cell.sync(true);
        env.wait_for(|w| w.seen.contains(&Seen::Published(41234)));
        let published = Instant::now();
        env.wait_for(|w| w.seen.contains(&Seen::Unpublished));
        let held_for = published.elapsed();
        assert!(
            held_for < Duration::from_millis(3500),
            "the stale UDP port was lost at once, not at the horizon ({held_for:?})"
        );
        cell.close(false);
    }

    /// The 3b rust gate's P2: a publication that failed (no runtime dir
    /// yet — the owner had not logged in) is retried at the next
    /// successful renewal of the SAME port, not abandoned.
    #[test]
    fn a_failed_publication_is_retried_on_renewal() {
        let [udp, tcp] = short_pair(41234);
        let [udp2, tcp2] = short_pair(41234);
        let env = FakeEnv::with_answers(vec![udp, tcp, udp2, tcp2]);
        env.world.lock().unwrap().publish_fails = true;
        let cell = cell(&env);
        cell.sync(true);
        env.wait_for(|w| w.reports.iter().flatten().any(|s| s.port == Some(41234)));
        env.world.lock().unwrap().publish_fails = false;
        env.wait_for(|w| w.seen.contains(&Seen::Published(41234)));
        cell.close(false);
    }

    /// The re-review's P3: a file published once and then wiped (logind
    /// removes the runtime dir on logout) is REWRITTEN at the next
    /// same-port renewal — the cached publication state is not trusted.
    #[test]
    fn a_same_port_renewal_rewrites_the_file() {
        let [udp, tcp] = short_pair(41234);
        let [udp2, tcp2] = short_pair(41234);
        let env = FakeEnv::with_answers(vec![udp, tcp, udp2, tcp2]);
        let cell = cell(&env);
        cell.sync(true);
        env.wait_for(|w| {
            w.seen
                .iter()
                .filter(|s| **s == Seen::Published(41234))
                .count()
                == 2
        });
        cell.close(false);
    }

    /// A send I/O failure drops the socket: the retry REOPENS the
    /// gateway and the lease then maps.
    #[test]
    fn an_io_failure_reopens_the_gateway() {
        let env = FakeEnv::with_answers(vec![granted(Protocol::Udp), granted(Protocol::Tcp)]);
        env.world.lock().unwrap().send_failures = 1;
        let cell = cell(&env);
        cell.sync(true);
        env.wait_for(|w| w.seen.contains(&Seen::Published(41234)));
        assert_eq!(env.world.lock().unwrap().opens, 2, "reopened once");
        cell.close(false);
    }

    /// The review round's P3: a partial pair whose TCP leg failed with
    /// an I/O error reopens the gateway socket, like a plain I/O error
    /// (the UDP leg's grant does not hide the broken socket).
    #[test]
    fn a_partial_pair_io_failure_reopens_the_gateway() {
        let env = FakeEnv::with_answers(vec![
            granted(Protocol::Udp),
            granted(Protocol::Udp),
            granted(Protocol::Tcp),
        ]);
        env.world.lock().unwrap().tcp_send_failures = 1;
        let cell = cell(&env);
        cell.sync(true);
        env.wait_for(|w| w.seen.contains(&Seen::Published(41234)));
        assert_eq!(env.world.lock().unwrap().opens, 2, "reopened once");
        cell.close(false);
    }

    /// A silent renewal: the held port is reported EXPIRING (port still
    /// carried, misses counted) until the horizon, not dropped at once.
    #[test]
    fn a_missed_renewal_reports_expiring_with_the_port() {
        let [udp, tcp] = short_pair(41234);
        let env = FakeEnv::with_answers(vec![udp, tcp]);
        let cell = cell(&env);
        cell.sync(true);
        env.wait_for(|w| {
            w.reports.iter().flatten().any(|s| {
                s.phase == ForwardedPortPhase::Expiring && s.port == Some(41234) && s.failures >= 1
            })
        });
        cell.close(false);
    }

    /// The 3b QA gate's P2: a close racing a sync(false) stop waits for
    /// that stop — when close returns, the worker has unpublished and
    /// cleared (the net session may revert).
    #[test]
    fn close_waits_for_a_concurrent_tunnel_down_stop() {
        let env = FakeEnv::with_answers(vec![granted(Protocol::Udp), granted(Protocol::Tcp)]);
        let cell = Arc::new(cell(&env));
        cell.sync(true);
        env.wait_for(|w| w.seen.contains(&Seen::Published(41234)));
        env.world.lock().unwrap().hold_unpublish = true;
        let stopper = {
            let cell = Arc::clone(&cell);
            std::thread::spawn(move || cell.sync(false))
        };
        // The stop is mid-teardown (parked in unpublish) when close runs.
        env.wait_for(|w| w.seen.contains(&Seen::Unpublished));
        let closer = {
            let cell = Arc::clone(&cell);
            std::thread::spawn(move || cell.close(true))
        };
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            !closer.is_finished(),
            "close must wait for the in-flight stop, not return early"
        );
        env.world.lock().unwrap().hold_unpublish = false;
        env.changed.notify_all();
        closer.join().unwrap();
        stopper.join().unwrap();
        let seen = env.seen();
        assert_eq!(seen[seen.len() - 2..], [Seen::Cleared, Seen::Retired]);
    }

    /// The 3b gate's deferred wedge: a worker stuck in the file walk (a
    /// hostile mount) is ABANDONED at the stop bound — close returns,
    /// teardown proceeds, the status generation is retired, and the
    /// late worker's reports never land.
    #[test]
    fn a_wedged_worker_is_abandoned_at_the_stop_bound() {
        let env = FakeEnv::with_answers(vec![granted(Protocol::Udp), granted(Protocol::Tcp)]);
        let cell = PfCell::with_stop_bound(
            Arc::new(Arc::clone(&env)) as Arc<dyn PfEnv>,
            Duration::from_millis(300),
        );
        cell.sync(true);
        env.wait_for(|w| w.seen.contains(&Seen::Published(41234)));
        env.world.lock().unwrap().hold_unpublish = true;
        let started = Instant::now();
        cell.close(true);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "the stop is bounded"
        );
        assert!(!cell.running());
        assert_eq!(env.seen().last(), Some(&Seen::Retired));
        // Unblock the abandoned worker: its final report(None) is stale.
        env.world.lock().unwrap().hold_unpublish = false;
        env.changed.notify_all();
        env.wait_for(|w| w.stale_reports >= 1);
        assert!(
            !env.seen().contains(&Seen::Cleared),
            "the abandoned generation's clear never landed"
        );
    }

    /// An abandoned worker, once unblocked, makes NO further side effect
    /// (the 3c gate's P3): no NAT-PMP release (which could reopen a
    /// socket on the successor's TUN and delete its mapping), no file
    /// write or removal — only its ignored, retired-generation report.
    #[test]
    fn an_abandoned_worker_never_releases_or_touches_the_file_late() {
        let env = FakeEnv::with_answers(vec![granted(Protocol::Udp), granted(Protocol::Tcp)]);
        env.world.lock().unwrap().hold_publish = true;
        let cell = PfCell::with_stop_bound(
            Arc::new(Arc::clone(&env)) as Arc<dyn PfEnv>,
            Duration::from_millis(300),
        );
        cell.sync(true);
        env.wait_for(|w| w.seen.contains(&Seen::Published(41234)));
        cell.close(true);
        assert_eq!(env.seen().last(), Some(&Seen::Retired));
        let opens = env.world.lock().unwrap().opens;
        env.world.lock().unwrap().hold_publish = false;
        env.changed.notify_all();
        // Two stale reports: the in-loop one, then the FINAL one (after any
        // late release or unpublish would have happened).
        env.wait_for(|w| w.stale_reports >= 2);
        assert_eq!(
            env.seen().last(),
            Some(&Seen::Retired),
            "nothing after the abandonment: no release, no unpublish"
        );
        assert_eq!(env.world.lock().unwrap().opens, opens, "no socket reopened");
    }

    /// PR #38's P2: the owner-record update BEFORE the file write stalls
    /// (disk I/O) past the stop bound — the worker is abandoned while its
    /// liveness check already passed. Once the I/O resumes the publication
    /// must stop there: a late write would advertise the dead port, or
    /// overwrite the successor's file on the same owner.
    #[test]
    fn an_abandoned_worker_never_publishes_after_a_stalled_record_update() {
        let env = FakeEnv::with_answers(vec![granted(Protocol::Udp), granted(Protocol::Tcp)]);
        env.world.lock().unwrap().hold_record = true;
        let cell = PfCell::with_stop_bound(
            Arc::new(Arc::clone(&env)) as Arc<dyn PfEnv>,
            Duration::from_millis(300),
        );
        cell.sync(true);
        env.wait_for(|w| w.seen.contains(&Seen::Recorded));
        cell.close(true);
        assert_eq!(env.seen().last(), Some(&Seen::Retired));
        env.world.lock().unwrap().hold_record = false;
        env.changed.notify_all();
        // The in-loop report after the publication attempt, then the final.
        env.wait_for(|w| w.stale_reports >= 2);
        assert!(
            !env.seen().iter().any(|s| matches!(s, Seen::Published(_))),
            "no file written after the abandonment: {:?}",
            env.seen()
        );
        assert_eq!(env.seen().last(), Some(&Seen::Retired));
    }

    /// A worker abandoned while its record update waited never erases
    /// the entry (its successor's, same uid); a live one still forgets.
    #[test]
    fn an_abandoned_worker_never_forgets_the_owner_record() {
        let (dir, record) = record_in("abandoned");
        record.note(1000);
        record.forget_unless_abandoned(1000, &AtomicBool::new(true));
        assert_eq!(record.read(), BTreeSet::from([1000]), "kept");
        record.forget_unless_abandoned(1000, &AtomicBool::new(false));
        assert!(record.read().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn record_in(tag: &str) -> (PathBuf, PfOwnerRecord) {
        let dir = std::env::temp_dir().join(format!("pw-pf-record-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let record = PfOwnerRecord::in_state_dir(&dir);
        (dir, record)
    }

    /// The record is a SET: written 0600, atomic, idempotent; a second
    /// owner never erases the first (an unswept file stays tracked);
    /// forget removes only its own uid; a garbled line is dropped.
    #[test]
    fn the_owner_record_keeps_every_owner_until_each_is_forgotten() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, record) = record_in("note");
        let file = dir.join("forwarded-port.owner");
        assert!(record.read().is_empty());
        record.note(1000);
        record.note(1000);
        record.note(2000);
        assert_eq!(record.read(), BTreeSet::from([1000, 2000]));
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        record.forget(3000);
        assert_eq!(record.read(), BTreeSet::from([1000, 2000]));
        record.forget(1000);
        assert_eq!(record.read(), BTreeSet::from([2000]), "only its own uid");
        record.forget(2000);
        assert!(!file.exists(), "an empty record is removed");
        std::fs::write(&file, b"1000\n20\xff0\n3000\n").unwrap();
        record.note(4000);
        assert_eq!(
            record.read(),
            BTreeSet::from([1000, 3000, 4000]),
            "a corrupted line costs only itself"
        );
        record.forget(1000);
        record.forget(3000);
        record.forget(4000);
        std::fs::write(&file, "1000\nnot-a-uid\n").unwrap();
        assert_eq!(record.read(), BTreeSet::from([1000]), "garbage dropped");
        record.forget(1000);
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "no temp residue"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The daemon-start sweep tries EVERY recorded owner, forgets those it
    /// settled and keeps each failure (a lookup error included) for a
    /// retry; no record → nothing is attempted.
    #[test]
    fn the_start_sweep_settles_each_owner_and_keeps_failures() {
        let (dir, record) = record_in("sweep");
        let mut asked = Vec::new();
        record.sweep_with(|uid| {
            asked.push(uid);
            Ok(())
        });
        assert!(asked.is_empty(), "no record, no unpublish");
        record.note(1000);
        record.note(2000);
        record.sweep_with(|uid| {
            asked.push(uid);
            if uid == 2000 {
                Err(PublishError::Io("passwd lookup: EIO".into()))
            } else {
                Ok(())
            }
        });
        assert_eq!(asked, vec![1000, 2000], "every owner is tried");
        assert_eq!(record.read(), BTreeSet::from([2000]), "the failure is kept");
        record.sweep_with(|_| Ok(()));
        assert!(record.read().is_empty(), "settled on the retry");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The trigger: only Connected with PF APPLIED by the agent.
    #[test]
    fn pf_is_desired_only_when_the_agent_applied_it() {
        use protonwire_protocol::engine::{
            EngineAgentInfo, EngineAgentSettings, EnginePeerRef, EngineTransport,
        };
        let state = |agent: Option<EngineAgentInfo>| EngineVpnState {
            interface_up: true,
            interface_error: None,
            connection: EngineConnectionState::Connected {
                peer: EnginePeerRef {
                    peer_id: "GB#1".into(),
                    entry_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                    protocol: EngineTransport::WireGuardUdp,
                    port: 51820,
                },
                agent,
            },
        };
        let applied = |pf: Option<bool>| EngineAgentInfo {
            server_exit_v4: None,
            server_exit_v6: None,
            server_mtu: None,
            groups: Vec::new(),
            restrictions: Vec::new(),
            applied: EngineAgentSettings {
                port_forwarding: pf,
                ..Default::default()
            },
        };
        assert!(pf_desired(&state(Some(applied(Some(true))))));
        assert!(!pf_desired(&state(Some(applied(Some(false))))));
        assert!(!pf_desired(&state(Some(applied(None)))));
        assert!(!pf_desired(&state(None)));
    }
}
