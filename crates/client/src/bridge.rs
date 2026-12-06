//! The event bridge (redesign slice 4): one call gives a frontend a
//! stream of updates and a handle for commands, and the bridge keeps the
//! link to the daemon alive on its own.
//!
//! [`watch`] starts one background thread that:
//!
//! - connects, sends [`Update::Linked`] and then the full state as
//!   [`Update::Snapshot`] with [`SnapshotCause::Initial`];
//! - forwards every daemon event in order as [`Update::Event`], and
//!   follows an event that changes the daemon's state with a fresh
//!   snapshot ([`SnapshotCause::AfterEvent`]);
//! - turns a missed-event gap into a snapshot
//!   ([`SnapshotCause::Resynchronized`]), so state is never silently
//!   lost (FR-127D);
//! - optionally refreshes the snapshot while a tunnel is up
//!   ([`BridgeConfig::refresh_while_connected`]), for traffic counters;
//! - keeps a quiet link open: the daemon closes a session that sends
//!   nothing for ten minutes, so the bridge pings it after
//!   [`BridgeConfig::keepalive`] without a request;
//! - when the link drops or the daemon is not there, sends
//!   [`Update::Unlinked`] and tries again after an exponential backoff
//!   ([`BridgeConfig::initial_backoff`] doubling up to
//!   [`BridgeConfig::max_backoff`]). A relink always starts a new
//!   connection and a new event cursor: a restarted daemon numbers its
//!   events from 1 again, and the new snapshot is the truth.
//!
//! Commands go through [`CommandHandle::call`] on a second connection,
//! so a slow command never holds up the event stream. A command
//! connection left unused for [`BridgeConfig::keepalive`] is replaced
//! before the next command (the daemon may have closed it as idle), so
//! the first command after a quiet stretch does not fail. A command is
//! never retried for the caller: a connect that may or may not have
//! reached the daemon is the caller's decision to repeat.
//!
//! The bridge stops when [`CommandHandle::shutdown`] is called, when
//! every handle is dropped, or when the [`Updates`] receiver is
//! dropped; each is noticed within about one
//! [`BridgeConfig::poll_slice`]. It never logs; what happened reaches
//! the caller as updates.
//!
//! Treat each [`Update::Snapshot`] as the authority: it reflects the
//! daemon at or after every [`Update::Event`] sent before it. Events are
//! for notices and for reacting to a change as it happens.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use veilport_frontend_api::{ClientSurface, DaemonState, Event, EventEnvelope, VpnState};

use crate::{ClientError, ClientEvent, IpcSecurityChecks, VeilportClient};

/// The first wait after a failed link.
pub const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
/// The longest wait between link attempts.
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(30);
/// How long one event wait lasts before the thread checks for shutdown.
pub const DEFAULT_POLL_SLICE: Duration = Duration::from_millis(500);
/// How long a connection may go without a request before the bridge
/// pings it (events) or replaces it (commands). Well under the daemon's
/// ten-minute idle ceiling for a session that sends nothing.
pub const DEFAULT_KEEPALIVE: Duration = Duration::from_secs(90);

/// What the bridge sends to the frontend.
#[derive(Debug, Clone)]
pub enum Update {
    /// The bridge reached the daemon. A snapshot follows.
    Linked {
        /// The daemon's version from the handshake.
        daemon_version: String,
    },
    /// The daemon's full state.
    Snapshot {
        /// The state.
        state: Box<DaemonState>,
        /// Why it was fetched.
        cause: SnapshotCause,
    },
    /// One daemon event, in order since the last snapshot.
    Event(EventEnvelope),
    /// The link is down or could not be made. The bridge tries again
    /// after `retry_in`.
    Unlinked {
        /// What went wrong, for display.
        reason: String,
        /// How long until the next attempt.
        retry_in: Duration,
    },
}

/// Why a snapshot was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotCause {
    /// The first state after a link.
    Initial,
    /// Events were missed; this state replaces them.
    Resynchronized {
        /// The event sequence the state covers.
        resumed_at_seq: u64,
    },
    /// An event changed the daemon's state.
    AfterEvent,
    /// The periodic refresh while a tunnel is up.
    Refresh,
}

/// How the bridge connects and paces itself.
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    /// The daemon socket.
    pub socket: PathBuf,
    /// The socket trust checks.
    pub checks: IpcSecurityChecks,
    /// Which client surface the bridge identifies as.
    pub surface: ClientSurface,
    /// The first wait after a failed link; it doubles after each
    /// failure and resets once a link delivers its first snapshot.
    pub initial_backoff: Duration,
    /// The longest wait between link attempts.
    pub max_backoff: Duration,
    /// How long one event wait lasts. Shutdown and a dropped receiver
    /// are noticed within about this long.
    pub poll_slice: Duration,
    /// When set, a fresh snapshot is sent this often while the VPN is
    /// connected (traffic counters move without events).
    pub refresh_while_connected: Option<Duration>,
    /// How long either connection may go without a request: the event
    /// connection is pinged after this long, and an unused command
    /// connection is replaced before the next command. Keep it well
    /// under the daemon's ten-minute idle ceiling.
    pub keepalive: Duration,
}

impl BridgeConfig {
    /// A configuration for `socket` with the default pacing and no
    /// periodic refresh.
    pub fn new(socket: PathBuf, surface: ClientSurface, checks: IpcSecurityChecks) -> Self {
        Self {
            socket,
            checks,
            surface,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            poll_slice: DEFAULT_POLL_SLICE,
            refresh_while_connected: None,
            keepalive: DEFAULT_KEEPALIVE,
        }
    }

    /// The production configuration: the socket and trust checks the
    /// other SDK entry points use ([`crate::resolve_socket_from_env`],
    /// [`crate::security_checks_from_env`]). A deprecated socket
    /// spelling is announced once, as [`VeilportClient::connect_default`] does.
    pub fn from_env(surface: ClientSurface) -> Self {
        let resolved = crate::resolve_socket_from_env(None);
        crate::announce_socket_deprecation(&resolved);
        Self::new(resolved.path, surface, crate::security_checks_from_env())
    }
}

/// The bridge's updates. It is a [`Receiver`] (every receiving method
/// works through it); dropping it stops the bridge within about one
/// poll slice, even while no update is due.
#[derive(Debug)]
pub struct Updates {
    receiver: Receiver<Update>,
    closed: Arc<AtomicBool>,
}

impl std::ops::Deref for Updates {
    type Target = Receiver<Update>;

    fn deref(&self) -> &Receiver<Update> {
        &self.receiver
    }
}

impl Drop for Updates {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

/// Starts the bridge: the updates arrive on [`Updates`], and the handle
/// runs commands and stops it.
pub fn watch(config: BridgeConfig) -> (Updates, CommandHandle) {
    let (sender, receiver) = std::sync::mpsc::channel();
    let closed = Arc::new(AtomicBool::new(false));
    let handle = start(
        config,
        Box::new(StdSink {
            sender,
            closed: Arc::clone(&closed),
        }),
    );
    (Updates { receiver, closed }, handle)
}

/// Where the bridge thread puts its updates.
pub(crate) trait Sink: Send {
    /// Hands over one update; `false` means nobody is listening any
    /// more, and the thread stops.
    fn send(&self, update: Update) -> bool;
    /// Whether the receiving side is gone, checked on every poll slice
    /// so a quiet link notices too.
    fn is_closed(&self) -> bool;
}

/// The std channel's sink: the [`Updates`] wrapper raises `closed` when
/// it is dropped (std's sender cannot tell otherwise until it sends).
struct StdSink {
    sender: std::sync::mpsc::Sender<Update>,
    closed: Arc<AtomicBool>,
}

impl Sink for StdSink {
    fn send(&self, update: Update) -> bool {
        !self.is_closed() && self.sender.send(update).is_ok()
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

/// Starts the bridge thread over any sink (the std channel, or the
/// tokio adapter's).
pub(crate) fn start(config: BridgeConfig, sink: Box<dyn Sink>) -> CommandHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let thread = {
        let config = config.clone();
        let stop = Arc::clone(&stop);
        std::thread::Builder::new()
            .name("veilport-bridge".into())
            .spawn(move || {
                // Dropped when the thread ends, however it ends: the
                // shutdown wait sees the channel close.
                let _done = done_tx;
                run(&config, &stop, &*sink);
            })
            .map_err(|error| error.to_string())
    };
    let shared = Arc::new(Shared {
        config,
        stop,
        command: Mutex::new(None),
        thread: Mutex::new(thread.ok().map(|thread| (thread, done_rx))),
    });
    CommandHandle { shared }
}

/// Runs commands against the daemon and stops the bridge. Cloning it is
/// cheap; the bridge stops when the last clone is dropped.
#[derive(Clone)]
pub struct CommandHandle {
    shared: Arc<Shared>,
}

/// The command connection and when it last ran a request.
struct CommandLink {
    client: VeilportClient,
    last_used: Instant,
}

struct Shared {
    config: BridgeConfig,
    stop: Arc<AtomicBool>,
    /// The command connection, made on first use, dropped after a
    /// transport failure and replaced after a quiet stretch, so the
    /// next call makes a new one.
    command: Mutex<Option<CommandLink>>,
    /// The bridge thread, and the channel that closes when it ends.
    thread: Mutex<Option<(std::thread::JoinHandle<()>, Receiver<()>)>>,
}

impl Drop for Shared {
    fn drop(&mut self) {
        // The last handle is gone: the thread notices within one poll
        // slice. Not joined here, so dropping never blocks.
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl std::fmt::Debug for CommandHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandHandle")
            .field("socket", &self.shared.config.socket)
            .finish_non_exhaustive()
    }
}

impl CommandHandle {
    /// Runs `command` on the command connection, linking first when
    /// there is none or when it sat unused for
    /// [`BridgeConfig::keepalive`] (the daemon may have closed it as
    /// idle; replacing it before the command is safe because nothing
    /// has been sent yet). A transport failure drops the connection so
    /// the next call links again; the command itself is not repeated.
    /// Calls from several threads run one at a time.
    pub fn call<T>(
        &self,
        command: impl FnOnce(&mut VeilportClient) -> Result<T, ClientError>,
    ) -> Result<T, ClientError> {
        if self.shared.stop.load(Ordering::SeqCst) {
            return Err(shut_down());
        }
        let mut slot = self
            .shared
            .command
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let config = &self.shared.config;
        if slot
            .as_ref()
            .is_some_and(|link| link.last_used.elapsed() >= config.keepalive)
        {
            *slot = None;
        }
        if slot.is_none() {
            let client = VeilportClient::connect_to(&config.socket, config.surface, config.checks)?;
            *slot = Some(CommandLink {
                client,
                last_used: Instant::now(),
            });
        }
        let link = slot.as_mut().expect("linked above");
        let outcome = command(&mut link.client);
        link.last_used = Instant::now();
        if self.shared.stop.load(Ordering::SeqCst)
            || matches!(
                outcome,
                Err(ClientError::Io(_) | ClientError::DaemonUnavailable(_))
            )
        {
            // A shutdown that arrived during the command could not take
            // the connection; it goes now.
            *slot = None;
        }
        outcome
    }

    /// Stops the bridge. Later calls fail, and the bridge sends nothing
    /// more. Waits for the bridge thread at most about one poll slice:
    /// a thread still inside a daemon request (a handshake or a state
    /// read, each bounded by the request timeout) is left to finish on
    /// its own. Never waits for a command another thread is running;
    /// its connection closes when that command returns.
    pub fn shutdown(&self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Ok(mut slot) = self.shared.command.try_lock() {
            slot.take();
        }
        let thread = self
            .shared
            .thread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some((thread, done)) = thread
            && thread.thread().id() != std::thread::current().id()
        {
            let wait = self.shared.config.poll_slice + SHUTDOWN_GRACE;
            if let Err(std::sync::mpsc::RecvTimeoutError::Disconnected) = done.recv_timeout(wait) {
                let _ = thread.join();
            }
        }
    }

    /// Whether the bridge was stopped.
    pub fn is_shut_down(&self) -> bool {
        self.shared.stop.load(Ordering::SeqCst)
    }
}

/// What [`CommandHandle::shutdown`] waits beyond one poll slice.
const SHUTDOWN_GRACE: Duration = Duration::from_millis(250);

fn shut_down() -> ClientError {
    ClientError::Io(std::io::Error::new(
        std::io::ErrorKind::NotConnected,
        "the bridge is shut down",
    ))
}

/// Events after which the daemon's state is worth fetching again.
fn changes_state(event: &Event) -> bool {
    matches!(
        event,
        Event::StateChanged { .. } | Event::ForwardedPortChanged { .. } | Event::AccountChanged
    )
}

/// The receiver is gone: the thread has nobody to talk to.
struct Gone;

/// Why a linked session ended.
enum Ended {
    Stopped,
    Failed(String),
}

fn run(config: &BridgeConfig, stop: &AtomicBool, sink: &dyn Sink) {
    let mut backoff = config.initial_backoff;
    let ended = || stop.load(Ordering::SeqCst) || sink.is_closed();
    while !ended() {
        let reason = match VeilportClient::connect_to(&config.socket, config.surface, config.checks)
        {
            Ok(client) => match session(config, stop, sink, client, &mut backoff) {
                Ok(Ended::Stopped) | Err(Gone) => return,
                Ok(Ended::Failed(reason)) => reason,
            },
            Err(error) => error.to_string(),
        };
        if ended() {
            return;
        }
        let retry_in = backoff;
        if !sink.send(Update::Unlinked { reason, retry_in }) {
            return;
        }
        if !sleep_unless(retry_in, config.poll_slice, &ended) {
            return;
        }
        backoff = backoff.saturating_mul(2).min(config.max_backoff);
    }
}

/// One linked session: the initial snapshot, then events until the
/// link fails or the bridge stops.
fn session(
    config: &BridgeConfig,
    stop: &AtomicBool,
    sink: &dyn Sink,
    mut client: VeilportClient,
    backoff: &mut Duration,
) -> Result<Ended, Gone> {
    // Nothing goes out once the bridge is stopped, even when a request
    // that was in flight at shutdown completes afterwards.
    let send = |update: Update| {
        if !stop.load(Ordering::SeqCst) && sink.send(update) {
            Ok(())
        } else {
            Err(Gone)
        }
    };
    send(Update::Linked {
        daemon_version: client.daemon_version().to_owned(),
    })?;
    let state = match client.state() {
        Ok(state) => state,
        Err(error) => return Ok(Ended::Failed(error.to_string())),
    };
    let mut requested = Instant::now();
    let mut connected = state.vpn_state == VpnState::Connected;
    send(Update::Snapshot {
        state: Box::new(state),
        cause: SnapshotCause::Initial,
    })?;
    *backoff = config.initial_backoff;
    let mut refreshed = Instant::now();
    loop {
        if stop.load(Ordering::SeqCst) || sink.is_closed() {
            return Ok(Ended::Stopped);
        }
        let snapshot = |client: &mut VeilportClient, cause| match client.state() {
            Ok(state) => Ok((state, cause)),
            Err(error) => Err(error.to_string()),
        };
        let fetched = match client.poll_event(config.poll_slice) {
            Ok(None) => match config.refresh_while_connected {
                Some(every) if connected && refreshed.elapsed() >= every => {
                    Some(snapshot(&mut client, SnapshotCause::Refresh))
                }
                _ if requested.elapsed() >= config.keepalive => {
                    // The daemon counts only what a session sends: a
                    // quiet link pings so it is not closed as idle.
                    requested = Instant::now();
                    if let Err(error) = client.ping() {
                        return Ok(Ended::Failed(error.to_string()));
                    }
                    None
                }
                _ => None,
            },
            Ok(Some(ClientEvent::Event(envelope))) => {
                let follow = changes_state(&envelope.event);
                send(Update::Event(envelope))?;
                follow.then(|| snapshot(&mut client, SnapshotCause::AfterEvent))
            }
            Ok(Some(ClientEvent::Resynchronized {
                state,
                resumed_at_seq,
            })) => Some(Ok((
                state,
                SnapshotCause::Resynchronized { resumed_at_seq },
            ))),
            Err(error) => return Ok(Ended::Failed(error.to_string())),
        };
        if fetched.is_some() {
            // A state read (the resynchronization does its own) is a
            // request: the link is not idle.
            requested = Instant::now();
        }
        match fetched {
            None => {}
            Some(Ok((state, cause))) => {
                connected = state.vpn_state == VpnState::Connected;
                refreshed = Instant::now();
                send(Update::Snapshot {
                    state: Box::new(state),
                    cause,
                })?;
            }
            Some(Err(reason)) => return Ok(Ended::Failed(reason)),
        }
    }
}

/// Sleeps `total` in slices, returning `false` as soon as `ended` says
/// the bridge should stop.
fn sleep_unless(total: Duration, slice: Duration, ended: &dyn Fn() -> bool) -> bool {
    let deadline = Instant::now() + total;
    loop {
        if ended() {
            return false;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        std::thread::sleep(left.min(slice).max(Duration::from_millis(1)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use std::time::Duration;
    use veilport_frontend_api::{
        Event, EventEnvelope, NetworkIntegration, Request, RequestResult, RpcError, ServerMessage,
    };
    use veilport_ipc::test_util::TestServer;
    use veilport_ipc::{EventBus, RequestHandler, SessionContext};

    /// A fake daemon: `GetState` answers the current state; `Ping`
    /// publishes a `StateChanged` event first. Each instance numbers its
    /// events from 1, like a restarted daemon.
    struct FakeDaemon {
        bus: EventBus,
        seq: AtomicU64,
        connected: AtomicBool,
        /// Whether `Ping` publishes a `StateChanged` (a quiet daemon's
        /// ping is only a ping, like the real one).
        ping_publishes: bool,
        /// How long `GetState` takes.
        state_delay: Mutex<Duration>,
    }

    impl FakeDaemon {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                bus: EventBus::new(),
                seq: AtomicU64::new(0),
                connected: AtomicBool::new(false),
                ping_publishes: true,
                state_delay: Mutex::new(Duration::ZERO),
            })
        }

        /// A daemon whose `Ping` publishes nothing.
        fn quiet() -> Arc<Self> {
            Arc::new(Self {
                bus: EventBus::new(),
                seq: AtomicU64::new(0),
                connected: AtomicBool::new(false),
                ping_publishes: false,
                state_delay: Mutex::new(Duration::ZERO),
            })
        }

        fn state(&self) -> DaemonState {
            DaemonState {
                protocol_version: 1,
                daemon_version: "fake".into(),
                vpn_state: if self.connected.load(Ordering::SeqCst) {
                    VpnState::Connected
                } else {
                    VpnState::Disconnected
                },
                network_integration: NetworkIntegration::Auto,
                active_owner_uid: None,
                latest_event_seq: Some(self.seq.load(Ordering::SeqCst)),
                features: None,
                forwarded_port: None,
                agent_wait: None,
                connection: None,
                kill_switch: None,
            }
        }

        fn publish(&self, event: Event) {
            let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
            self.bus
                .publish(ServerMessage::Event(EventEnvelope { seq, event }));
        }
    }

    impl RequestHandler for FakeDaemon {
        fn handle(
            &self,
            _ctx: &SessionContext,
            request: Request,
        ) -> Result<RequestResult, RpcError> {
            match request {
                Request::GetState => {
                    let delay = *self.state_delay.lock().unwrap();
                    std::thread::sleep(delay);
                    Ok(RequestResult::State {
                        state: self.state(),
                    })
                }
                Request::Ping { nonce } if !self.ping_publishes => {
                    Ok(RequestResult::Pong { nonce })
                }
                Request::Ping { nonce } => {
                    self.connected.store(true, Ordering::SeqCst);
                    self.publish(Event::StateChanged {
                        from: VpnState::Disconnected,
                        to: VpnState::Connected,
                    });
                    Ok(RequestResult::Pong { nonce })
                }
                other => Err(RpcError::new(
                    veilport_frontend_api::RpcErrorCode::NotImplemented,
                    format!("{other:?}"),
                )),
            }
        }

        fn daemon_version(&self) -> &str {
            "fake"
        }

        fn event_bus(&self) -> &EventBus {
            &self.bus
        }

        fn latest_event_seq(&self) -> u64 {
            self.seq.load(Ordering::SeqCst)
        }
    }

    fn config(socket: PathBuf) -> BridgeConfig {
        BridgeConfig {
            initial_backoff: Duration::from_millis(20),
            max_backoff: Duration::from_millis(80),
            poll_slice: Duration::from_millis(20),
            ..BridgeConfig::new(
                socket,
                ClientSurface::Other,
                IpcSecurityChecks::dev_unchecked(),
            )
        }
    }

    const WAIT: Duration = Duration::from_secs(5);

    /// Starts `daemon` on `d.sock` once the stopped server has let go of
    /// it (its accept loop notices the stop flag on its own schedule).
    fn restart(dir: &std::path::Path, daemon: Arc<FakeDaemon>) -> TestServer {
        let deadline = Instant::now() + WAIT;
        loop {
            match TestServer::start(dir, "d.sock", Arc::clone(&daemon)) {
                Ok(server) => return server,
                Err(error) if Instant::now() < deadline => {
                    let _ = error;
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(error) => panic!("the socket never came free: {error}"),
            }
        }
    }

    fn next(receiver: &Receiver<Update>) -> Update {
        receiver.recv_timeout(WAIT).expect("an update in time")
    }

    /// Skips `Unlinked` updates until something else arrives.
    fn next_linked(receiver: &Receiver<Update>) -> Update {
        loop {
            match next(receiver) {
                Update::Unlinked { .. } => continue,
                other => return other,
            }
        }
    }

    fn expect_initial(receiver: &Receiver<Update>) -> DaemonState {
        match next_linked(receiver) {
            Update::Linked { daemon_version } => assert!(!daemon_version.is_empty()),
            other => panic!("expected Linked, got {other:?}"),
        }
        match next(receiver) {
            Update::Snapshot {
                state,
                cause: SnapshotCause::Initial,
            } => *state,
            other => panic!("expected the initial snapshot, got {other:?}"),
        }
    }

    #[test]
    fn links_then_forwards_events_followed_by_a_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = FakeDaemon::new();
        let server = TestServer::start(dir.path(), "d.sock", Arc::clone(&daemon)).unwrap();
        let (receiver, handle) = watch(config(server.socket_path().to_owned()));
        let state = expect_initial(&receiver);
        assert_eq!(state.vpn_state, VpnState::Disconnected);

        let nonce = handle
            .call(|client| client.ping())
            .expect("the command runs");
        assert_eq!(nonce, "ping");
        match next(&receiver) {
            Update::Event(envelope) => {
                assert_eq!(envelope.seq, 1);
                assert!(matches!(envelope.event, Event::StateChanged { .. }));
            }
            other => panic!("expected the event, got {other:?}"),
        }
        match next(&receiver) {
            Update::Snapshot {
                state,
                cause: SnapshotCause::AfterEvent,
            } => assert_eq!(state.vpn_state, VpnState::Connected),
            other => panic!("expected the follow-up snapshot, got {other:?}"),
        }
        handle.shutdown();
    }

    #[test]
    fn unlinked_with_growing_backoff_until_the_daemon_appears() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("d.sock");
        let (receiver, handle) = watch(config(socket));
        let mut waits = Vec::new();
        for _ in 0..4 {
            match next(&receiver) {
                Update::Unlinked { retry_in, reason } => {
                    assert!(!reason.is_empty());
                    waits.push(retry_in);
                }
                other => panic!("expected Unlinked, got {other:?}"),
            }
        }
        assert_eq!(
            waits,
            [20, 40, 80, 80].map(Duration::from_millis),
            "doubling, capped at max_backoff"
        );
        let daemon = FakeDaemon::new();
        let _server = TestServer::start(dir.path(), "d.sock", daemon).unwrap();
        expect_initial(&receiver);
        handle.shutdown();
    }

    #[test]
    fn a_restarted_daemon_relinks_with_a_new_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let first = FakeDaemon::new();
        let server = TestServer::start(dir.path(), "d.sock", Arc::clone(&first)).unwrap();
        let socket = server.socket_path().to_owned();
        let (receiver, handle) = watch(config(socket));
        expect_initial(&receiver);
        handle.call(|client| client.ping()).unwrap();
        assert!(matches!(next(&receiver), Update::Event(e) if e.seq == 1));
        assert!(matches!(next(&receiver), Update::Snapshot { .. }));

        drop(server);
        match next(&receiver) {
            Update::Unlinked { .. } => {}
            other => panic!("expected Unlinked after the daemon stopped, got {other:?}"),
        }
        // The command connection died with the daemon: the next call
        // fails once (not retried) and the one after relinks.
        let second = FakeDaemon::new();
        let _server = restart(dir.path(), Arc::clone(&second));
        let initial = expect_initial(&receiver);
        assert_eq!(initial.latest_event_seq, Some(0));
        let mut outcome = handle.call(|client| client.ping());
        if outcome.is_err() {
            outcome = handle.call(|client| client.ping());
        }
        outcome.expect("a later call relinks");
        // The new daemon's first event is seq 1 again, and it is
        // delivered: the cursor is new.
        match next(&receiver) {
            Update::Event(envelope) => assert_eq!(envelope.seq, 1),
            other => panic!("expected seq 1 from the new daemon, got {other:?}"),
        }
        handle.shutdown();
    }

    #[test]
    fn refreshes_while_connected() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = FakeDaemon::new();
        daemon.connected.store(true, Ordering::SeqCst);
        let server = TestServer::start(dir.path(), "d.sock", daemon).unwrap();
        let (receiver, handle) = watch(BridgeConfig {
            refresh_while_connected: Some(Duration::from_millis(30)),
            ..config(server.socket_path().to_owned())
        });
        expect_initial(&receiver);
        match next(&receiver) {
            Update::Snapshot {
                cause: SnapshotCause::Refresh,
                ..
            } => {}
            other => panic!("expected a refresh, got {other:?}"),
        }
        handle.shutdown();
    }

    #[test]
    fn shutdown_stops_the_thread_and_later_calls() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = FakeDaemon::new();
        let server = TestServer::start(dir.path(), "d.sock", daemon).unwrap();
        let (receiver, handle) = watch(config(server.socket_path().to_owned()));
        expect_initial(&receiver);
        let clone = handle.clone();
        handle.shutdown();
        assert!(clone.is_shut_down());
        assert!(clone.call(|client| client.ping()).is_err());
        // The thread is gone: the channel drains and closes.
        loop {
            match receiver.recv_timeout(WAIT) {
                Ok(_) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    panic!("the bridge thread did not stop")
                }
            }
        }
    }

    #[test]
    fn dropping_every_handle_stops_the_bridge() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = FakeDaemon::new();
        let server = TestServer::start(dir.path(), "d.sock", daemon).unwrap();
        let (receiver, handle) = watch(config(server.socket_path().to_owned()));
        expect_initial(&receiver);
        drop(handle);
        let deadline = Instant::now() + WAIT;
        loop {
            match receiver.recv_timeout(Duration::from_millis(50)) {
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                _ if Instant::now() > deadline => panic!("the bridge thread did not stop"),
                _ => continue,
            }
        }
    }

    /// Waits until the daemon holds `count` sessions.
    fn await_sessions(daemon: &FakeDaemon, count: usize) {
        let deadline = Instant::now() + WAIT;
        while daemon.bus.active_sessions() != count {
            assert!(
                Instant::now() < deadline,
                "the daemon holds {} sessions, expected {count}",
                daemon.bus.active_sessions()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The daemon closes a session that sends nothing for its idle
    /// ceiling. A quiet event link pings under it, and a command after
    /// a quiet stretch replaces the connection the daemon closed
    /// instead of failing on it.
    #[test]
    fn quiet_links_outlive_the_daemons_idle_ceiling() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = FakeDaemon::quiet();
        let ceiling = Duration::from_millis(400);
        let server =
            TestServer::start_with_idle_timeout(dir.path(), "d.sock", Arc::clone(&daemon), ceiling)
                .unwrap();
        let (receiver, handle) = watch(BridgeConfig {
            keepalive: Duration::from_millis(100),
            ..config(server.socket_path().to_owned())
        });
        expect_initial(&receiver);
        handle.call(|client| client.ping()).unwrap();
        match receiver.recv_timeout(ceiling * 3) {
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            other => panic!("the quiet event link changed: {other:?}"),
        }
        handle
            .call(|client| client.ping())
            .expect("the first command after a quiet stretch runs");
        handle.shutdown();
    }

    /// Shutdown neither waits for a command another thread is running
    /// nor for the bridge thread's slow state read, and nothing is sent
    /// after it.
    #[test]
    fn shutdown_does_not_wait_for_a_running_command_or_a_slow_read() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = FakeDaemon::quiet();
        let server = TestServer::start(dir.path(), "d.sock", Arc::clone(&daemon)).unwrap();
        let (receiver, handle) = watch(config(server.socket_path().to_owned()));
        expect_initial(&receiver);

        let busy = handle.clone();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            busy.call(|client| {
                started_tx.send(()).unwrap();
                std::thread::sleep(Duration::from_secs(2));
                client.ping()
            })
        });
        started_rx.recv_timeout(WAIT).expect("the command started");

        *daemon.state_delay.lock().unwrap() = Duration::from_secs(2);
        daemon.publish(Event::StateChanged {
            from: VpnState::Disconnected,
            to: VpnState::Connecting,
        });
        assert!(matches!(next(&receiver), Update::Event(_)));
        // The bridge thread is now inside the slow GetState.

        let started = Instant::now();
        handle.shutdown();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "shutdown blocked for {:?}",
            started.elapsed()
        );
        loop {
            match receiver.recv_timeout(WAIT) {
                Ok(Update::Snapshot { .. }) => panic!("a snapshot after shutdown"),
                Ok(_) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    panic!("the bridge thread did not stop")
                }
            }
        }
        let _ = worker.join().unwrap();
    }

    /// A receiver dropped while the link is quiet (no update is due)
    /// still stops the bridge and releases its daemon session.
    #[test]
    fn dropping_the_receiver_on_a_quiet_link_stops_the_bridge() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = FakeDaemon::quiet();
        let server = TestServer::start(dir.path(), "d.sock", Arc::clone(&daemon)).unwrap();
        let (receiver, handle) = watch(config(server.socket_path().to_owned()));
        expect_initial(&receiver);
        await_sessions(&daemon, 1);
        drop(receiver);
        await_sessions(&daemon, 0);
        assert!(!handle.is_shut_down(), "only the receiver went away");
    }
}
