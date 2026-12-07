//! The daemon connection lane (M4 PR-5, FR-24/28/32A): the bridge
//! between the frontend's `Connect`/`Disconnect` and Veilport's
//! engine.
//!
//! One [`ConnectionLane`] per daemon owns the engine, the process-wide
//! persistent facade (each connection borrows it as a
//! [`SharedFacadeCache`] box ProTUN drops on disconnect), the event
//! pump thread (FR-32D's consumer), and the ACTIVE OWNER discipline:
//! one connection at a time, owned by the UID that requested it — a
//! second UID's connect refuses typed, never silently takes over
//! (FR-9's authorization floor).
//!
//! State events flow engine → [`map_vpn_state`] → the core state
//! machine's sequenced `set_vpn_state` (the process-wide event
//! sequence and the resync protocol stay intact).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use veilport_core::state::DaemonCore as CoreState;
use veilport_frontend_api::VpnState;
use veilport_net::kill_switch::{GenerationId, KillSwitchPolicy};
pub use veilport_net::session::SessionError;
use veilport_net::session::{self, SessionState};
use veilport_protocol::engine::{
    ActiveConnection, ConnectionEngine, EngineConfig, EngineConnectionState, EngineEvent,
    EngineMode, EngineMuonEnv, EngineVpnState,
};
use veilport_protocol::params::TunnelParams;
use veilport_protocol::{EngineError, PersistenceFacade, SharedFacadeCache};

use crate::fork::ForkBroker;
use crate::netctx::NetContext;
use crate::port_forward::{PfCell, PfEnv, PfOwnerRecord, ProductionPfEnv, pf_desired};

/// Why a lane call refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LaneRefusal {
    /// Another UID owns the active connection.
    #[error("uid {owner} owns the active connection")]
    NotOwner {
        /// The owning UID.
        owner: u32,
    },
    /// Nothing is connected.
    #[error("no active connection")]
    NoActiveConnection,
    /// The daemon is shutting down; no new connections start.
    #[error("the daemon is draining")]
    Draining,
    /// A reconnect is in its serialized teardown window (the bot
    /// round-12 P2); retry.
    #[error("a reconnect is in progress; retry")]
    Reconnecting,
    /// A disconnect is mid-teardown (the bot round-24 P2); retry —
    /// the lane frees when the join completes.
    #[error("a disconnect is in progress; retry")]
    Disconnecting,
    /// The account session the connect was approved for (its
    /// certificate) changed before the routes were installed (M6 S3);
    /// retry.
    #[error("the account session changed during the connect; retry")]
    SessionChanged,
    /// The connection's feature request (or the connection itself)
    /// changed between the read a mid-session change overlaid and its
    /// write (M6 S4); retry against the new request.
    #[error("the connection's features changed concurrently; retry")]
    FeaturesChanged,
}

/// The live connection's feature request as its owner read it (M6 S4):
/// the base a mid-session change overlays, bound to the connection it
/// was read from. [`ConnectionLane::update_features`] writes only if
/// both are still current — a compare-and-set, so two concurrent
/// changes never lose one silently and a replacement connection never
/// receives an overlay computed from its predecessor's request.
pub struct LiveFeatures {
    slot: ConnectionSlot,
    requested: veilport_protocol::engine::EngineAgentSettings,
}

impl LiveFeatures {
    /// The live request the change overlays.
    pub fn requested(&self) -> veilport_protocol::engine::EngineAgentSettings {
        self.requested
    }
}

/// A failed connect: the typed refusal, the engine's own error, or
/// the net session's phase-named failure (the session refuses typed
/// per PHASE — the daemon surfaces the phase, not a generic error).
#[derive(Debug, thiserror::Error)]
pub enum LaneError {
    /// The owner gate refused.
    #[error("{0}")]
    Refused(#[from] LaneRefusal),
    /// The engine could not compose/start the connection.
    #[error("{0}")]
    Engine(#[from] EngineError),
    /// The net session (kill switch / routes / DNS) failed — the
    /// variant's phase names where.
    #[error("{0}")]
    Net(#[from] SessionError),
}

/// The owner gate (pure, pinned): one connection, one owner.
fn gate_owner(current: Option<u32>, requester: u32) -> Result<(), LaneRefusal> {
    match current {
        Some(owner) if owner != requester => Err(LaneRefusal::NotOwner { owner }),
        _ => Ok(()),
    }
}

/// Maps one engine state onto the frontend's VPN state machine
/// (pure, pinned shape-by-shape).
pub fn map_vpn_state(state: &EngineVpnState) -> VpnState {
    match state.connection {
        EngineConnectionState::Disconnected { .. } => VpnState::Disconnected,
        EngineConnectionState::Connecting { .. }
        | EngineConnectionState::ConnectingToAgent { .. } => VpnState::Connecting,
        EngineConnectionState::Connected { .. } => VpnState::Connected,
    }
}

/// The shared connection slot: the pump reads events from it, the
/// lane tears it down — one owner at a time via `take`.
type Slot<C> = Arc<Mutex<Option<C>>>;
type ConnectionSlot = Slot<ActiveConnection>;

/// What the pump needs from a live connection: the engine's
/// [`ActiveConnection`] in production; a scripted double in the tests
/// that drive the pump's engine-death, certificate-fatal and lane-drop
/// arms (the M6 3c track item — those arms close the NAT-PMP worker
/// WITHOUT a release, and no engine is needed to prove it).
trait PumpConnection: crate::fork::AcceptsForkSelector {
    fn events(&mut self) -> &mut std::sync::mpsc::Receiver<EngineEvent>;
    fn latest_state(&self) -> Option<EngineVpnState>;
    fn take_critical_events(&self) -> Vec<EngineEvent>;
    fn dropped_states(&self) -> u64;
    fn disconnect(self);
}

impl PumpConnection for ActiveConnection {
    fn events(&mut self) -> &mut std::sync::mpsc::Receiver<EngineEvent> {
        ActiveConnection::events(self)
    }
    fn latest_state(&self) -> Option<EngineVpnState> {
        ActiveConnection::latest_state(self)
    }
    fn take_critical_events(&self) -> Vec<EngineEvent> {
        ActiveConnection::take_critical_events(self)
    }
    fn dropped_states(&self) -> u64 {
        ActiveConnection::dropped_states(self)
    }
    fn disconnect(self) {
        ActiveConnection::disconnect(self);
    }
}

struct ActiveLane {
    connection: ConnectionSlot,
    pump: JoinHandle<()>,
    /// The M6 1b net session state (what disconnect must undo). Set
    /// only after the full composition succeeded; teardown runs it
    /// BEFORE the engine teardown (DNS revert → routes → switch, the
    /// M5 inverse).
    session: Option<SessionState>,
    /// M6 3b: the connection's NAT-PMP worker slot (shared with the
    /// pump, which starts/stops it on the engine's applied-PF report).
    /// Every teardown CLOSES it before the net session reverts: a user
    /// teardown releases the mapping while the tunnel still routes.
    pf: Arc<PfCell>,
    /// What the lane recorded when it accepted the connect (slice 4):
    /// the selected server, when it started, and when the pump last
    /// saw it reach Connected (the status card's source).
    meta: Arc<ConnectionMeta>,
}

impl ActiveLane {
    /// Takes the connection out (whoever gets it first) and waits for
    /// the pump to exit — teardown and pump-death race for the same
    /// slot, exactly once either way. The net session reverts FIRST.
    fn teardown(self, net: &NetContext) {
        self.pf.close(true);
        revert_session(net, self.session.as_ref(), &net.tun_ifname);
        let taken = self.connection.lock().map(|mut slot| slot.take());
        if let Ok(Some(connection)) = taken {
            connection.disconnect();
        }
        let _ = self.pump.join();
    }

    /// RETIRES the slot first (the bot round-33 P2), handing the
    /// connection back: the pump's retirement check sees an empty
    /// slot the moment the caller decides to tear down — a dequeued
    /// stale state can no longer observe the populated slot and
    /// publish through the transition. The caller then publishes the
    /// transition and calls finish_tear to revert the session,
    /// disconnect and join.
    fn retire(
        self,
    ) -> (
        Option<ActiveConnection>,
        Option<SessionState>,
        JoinHandle<()>,
        Arc<PfCell>,
    ) {
        let taken = self.connection.lock().map(|mut slot| slot.take());
        (taken.ok().flatten(), self.session, self.pump, self.pf)
    }
}

/// The current wall-clock time in Unix seconds (0 before the epoch).
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// What the lane records about one connection when it accepts the
/// connect (redesign slice 4, FR-127M's connection card): the server
/// the selection picked, when the connect started, and when the
/// connection last reached the Connected state. The pump keeps
/// `connected_since` current: stamped the first time it sees
/// Connected, cleared when the state leaves it (an engine-internal
/// reconnect restarts the clock). A status read stamps it too, from the
/// same engine state, so a snapshot fetched the moment Connected is
/// published never shows a connected card without its clock.
pub struct ConnectionMeta {
    server: veilport_frontend_api::ConnectedServer,
    started_unix: u64,
    connected_since: Mutex<Option<u64>>,
    /// Runs once, the first time the connection reaches Connected
    /// (the recents record: a connect that never connected is not
    /// a recent).
    on_first_connected: Mutex<Option<FirstConnectedHook>>,
}

/// What runs when a connection first reaches Connected, given the
/// time it did.
type FirstConnectedHook = Box<dyn FnOnce(u64) + Send>;

impl std::fmt::Debug for ConnectionMeta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionMeta")
            .field("server", &self.server)
            .field("started_unix", &self.started_unix)
            .field("connected_since", &self.connected_since())
            .finish_non_exhaustive()
    }
}

impl ConnectionMeta {
    /// The record for a connect to `server` accepted at `started_unix`.
    pub fn new(server: veilport_frontend_api::ConnectedServer, started_unix: u64) -> Self {
        Self {
            server,
            started_unix,
            connected_since: Mutex::new(None),
            on_first_connected: Mutex::new(None),
        }
    }

    /// Runs `hook` once, with the time, the first time the connection
    /// reaches Connected (never for a connect that does not get
    /// there; not again after an engine-internal reconnect).
    #[must_use]
    pub fn on_first_connected(self, hook: impl FnOnce(u64) + Send + 'static) -> Self {
        *self
            .on_first_connected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(hook));
        self
    }

    /// The convenience lanes' record ([`ConnectionLane::connect`]): no
    /// selection ran, so only the first peer's id is known — it names
    /// the server and the countries stay empty. Production dispatch
    /// always passes the selection winner instead.
    fn from_params(params: &TunnelParams) -> Self {
        let id = params
            .peers
            .first()
            .map(|peer| peer.id.clone())
            .unwrap_or_default();
        Self::new(
            veilport_frontend_api::ConnectedServer {
                id: id.clone(),
                name: id,
                entry_country: String::new(),
                exit_country: String::new(),
                city: None,
                tier: 0,
            },
            now_unix(),
        )
    }

    /// When the connection last reached Connected, if it is connected.
    pub fn connected_since(&self) -> Option<u64> {
        *self
            .connected_since
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Records the connection's state as observed at `now` (by the
    /// pump or a status read). The first-connected hook runs outside
    /// the lock.
    pub(crate) fn observe(&self, connected: bool, now: u64) {
        let reached = {
            let mut since = self
                .connected_since
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match (connected, *since) {
                (true, None) => {
                    *since = Some(now);
                    true
                }
                (false, Some(_)) => {
                    *since = None;
                    false
                }
                _ => false,
            }
        };
        if reached {
            let hook = self
                .on_first_connected
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(hook) = hook {
                hook(now);
            }
        }
    }
}

/// The wire transport for the engine's (a live connection is never
/// Smart).
fn transport_to_wire(
    transport: veilport_protocol::engine::EngineTransport,
) -> veilport_frontend_api::SelectionProtocol {
    use veilport_frontend_api::SelectionProtocol;
    use veilport_protocol::engine::EngineTransport;
    match transport {
        EngineTransport::WireGuardUdp => SelectionProtocol::WireguardUdp,
        EngineTransport::WireGuardTcp => SelectionProtocol::WireguardTcp,
        EngineTransport::Stealth => SelectionProtocol::Stealth,
    }
}

/// The connection card from what the lane recorded and what the engine
/// last reported (pure, so the mapping is unit-pinned without an
/// engine): the entry endpoint once a peer is selected, the exit IPs
/// once the LocalAgent reported them, the WireGuard counters once a
/// sample arrived. Every unknown stays absent.
pub fn connection_info_from(
    meta: &ConnectionMeta,
    state: Option<&EngineVpnState>,
    stats: Option<veilport_protocol::engine::EngineStats>,
) -> veilport_frontend_api::ConnectionInfo {
    let (peer, agent) = match state.map(|state| &state.connection) {
        Some(EngineConnectionState::ConnectingToAgent { peer, .. }) => (Some(peer), None),
        Some(EngineConnectionState::Connected { peer, agent }) => (Some(peer), agent.as_ref()),
        _ => (None, None),
    };
    let exit_ips = agent
        .map(|agent| {
            [agent.server_exit_v4, agent.server_exit_v6]
                .into_iter()
                .flatten()
                .map(|ip| ip.to_string())
                .collect()
        })
        .unwrap_or_default();
    veilport_frontend_api::ConnectionInfo {
        server: meta.server.clone(),
        entry_ip: peer.map(|peer| peer.entry_ip.to_string()),
        exit_ips,
        protocol: peer.map(|peer| transport_to_wire(peer.protocol)),
        port: peer.map(|peer| peer.port),
        started_unix: meta.started_unix,
        connected_since_unix: meta.connected_since(),
        stats: stats.map(|stats| veilport_frontend_api::TrafficStats {
            rx_bytes: stats.received_bytes,
            tx_bytes: stats.sent_bytes,
            last_handshake_age_secs: stats.time_since_last_handshake.as_secs(),
            rtt_ms: u64::try_from(stats.estimated_round_trip_time.as_millis()).unwrap_or(u64::MAX),
            loss_ratio: loss_ratio(stats.estimated_loss),
        }),
    }
}

/// [`connection_info_from`] after recording the engine state it reads
/// (`connected_since` is stamped from the same state the card shows):
/// the pump stamps the clock only after it publishes Connected, and a
/// status read racing that publish would otherwise show a connected
/// card with no clock until the next state change.
fn observed_connection_info(
    meta: &ConnectionMeta,
    state: Option<&EngineVpnState>,
    stats: Option<veilport_protocol::engine::EngineStats>,
    now: u64,
) -> veilport_frontend_api::ConnectionInfo {
    if let Some(state) = state {
        meta.observe(
            matches!(state.connection, EngineConnectionState::Connected { .. }),
            now,
        );
    }
    connection_info_from(meta, state, stats)
}

/// The loss estimate for the wire: a ratio in 0.0..=1.0, or absent when
/// the engine's estimate is not a finite number (JSON cannot carry NaN or
/// infinity, and a status reply that does not parse would cut every
/// client's link).
fn loss_ratio(estimate: f32) -> Option<f32> {
    estimate.is_finite().then(|| estimate.clamp(0.0, 1.0))
}

/// The host's kill switch for status: the configured posture and
/// whether a switch of ours is on record as installed (pure over the
/// two facts, so the mapping is unit-pinned).
pub fn kill_switch_state_from(
    posture: veilport_net::session::KillSwitchPosture,
    installed: bool,
) -> veilport_frontend_api::KillSwitchState {
    use veilport_frontend_api::KillSwitchMode;
    use veilport_net::session::KillSwitchPosture;
    veilport_frontend_api::KillSwitchState {
        mode: match posture {
            KillSwitchPosture::Off => KillSwitchMode::Off,
            KillSwitchPosture::On => KillSwitchMode::On,
            KillSwitchPosture::Permanent => KillSwitchMode::Permanent,
        },
        engaged: installed,
    }
}

/// Keeps the connection's `connected_since` current from the engine's
/// authoritative state (the pump calls it after every event and every
/// quiet cadence, like the NAT-PMP sync). A retired slot changes
/// nothing.
fn sync_connected_since<C: PumpConnection>(slot: &Slot<C>, meta: &ConnectionMeta) {
    let connected = slot
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(C::latest_state))
        .map(|state| {
            state.is_some_and(|state| {
                matches!(state.connection, EngineConnectionState::Connected { .. })
            })
        });
    if let Some(connected) = connected {
        meta.observe(connected, now_unix());
    }
}

/// The second half of [`ActiveLane::retire`]: revert the net session
/// (best-effort — teardown must proceed even when the revert fails;
/// the failure is logged), disconnect the retired connection and
/// join the pump.
fn finish_tear(
    net: &NetContext,
    retired: Option<ActiveConnection>,
    session: Option<SessionState>,
    pump: JoinHandle<()>,
    pf: &PfCell,
) {
    // The user teardown RELEASES the NAT-PMP mapping first, while the
    // tunnel (and its routes) still carry the release to the gateway.
    pf.close(true);
    revert_session(net, session.as_ref(), &net.tun_ifname);
    if let Some(connection) = retired {
        connection.disconnect();
    }
    let _ = pump.join();
}

/// The M5 inverse, best-effort: DNS revert → route cleanup → kill
/// switch remove. A failed revert is LOGGED, never blocking — the
/// engine teardown must run either way, and the switch's own
/// lookalike/live-marker discipline governs what remains.
fn revert_session(net: &NetContext, state: Option<&SessionState>, if_name: &str) {
    let Some(state) = state else { return };
    let mut executor = veilport_net::route_txn::RtnetlinkExecutor::new(net.handle.clone());
    let result = net.runtime.block_on(session::disconnect(
        &mut executor,
        state,
        if_name,
        // The ADMINISTRATOR's posture rides the context (the bot
        // round's P1): `permanent` KEEPS the switch through every
        // teardown until an explicit authorized disable (FR-63); `off`
        // armed nothing, so the disconnect touches no switch.
        net.kill_switch_posture,
        // THE INSTALLED GENERATION (the bot round's P1): the live
        // table's marker equals the session's own generation — with
        // None, decide_live reads a marker-without-prior as a
        // LOOKALIKE and REFUSES, leaving the switch armed on every
        // normal disconnect.
        Some(state.generation),
    ));
    if let Err(error) = &result {
        tracing::error!(%error, if_name, "the net session revert failed (best-effort teardown)");
    }
    settle_revert(net, state.generation, result.is_ok());
}

/// pvpnclient's local-service addresses (both families): the kill
/// switch drops host traffic to them before any permit — defence in
/// depth on top of the engine's always-deny of the out-of-tunnel
/// SOCKS relay they serve.
fn local_service_destinations() -> Vec<std::net::IpAddr> {
    use veilport_protocol::tun_contract::{IPV4_LOCAL_SERVICE, IPV6_LOCAL_SERVICE};
    [IPV4_LOCAL_SERVICE, IPV6_LOCAL_SERVICE]
        .iter()
        .map(|address| address.parse().expect("contract address literal"))
        .collect()
}

/// The session's connect inputs from the daemon's net context. The
/// PRIOR is the daemon's kill-switch record (the bot round's P1): a
/// permanent switch outlives the session that armed it — and the
/// daemon process — so the next apply must prove the preserved
/// table's marker against the record, never against `None` (which
/// decide_live reads as a lookalike and refuses).
fn session_inputs(
    net: &NetContext,
    tun_ifindex: u32,
    uplink_ifname: String,
) -> session::ConnectInputs {
    session::ConnectInputs {
        tun_ifindex,
        tun_ifname: net.tun_ifname.clone(),
        uplink_ifname,
        bypass_mark: net.mark,
        ipv6: net.ipv6,
        dns: net.dns.clone(),
        generation: net.next_generation(),
        prior_generation: net.kill_switch.installed(),
        persisted_tables: None, // (live-marker discipline governs)
        kill_switch: net.kill_switch_posture,
    }
}

/// Settles the kill-switch record after a composition that minted
/// `generation`. A composed session armed the switch at
/// `generation`. On ANY failure the record follows the live marker
/// (`live`, production: [`kill_switch::live_generation`]): apply's
/// validate() and enforcement_probe() run AFTER the atomic
/// `batch.send()`, so a post-commit Validation OR Netfilter error —
/// or a route/DNS rollback that could not remove the switch — leaves
/// `generation` live, and only recording it lets the next apply
/// replace it (a stale prior reads it as a lookalike: traffic blocked
/// for good). A pre-send refusal leaves the prior's table live, a
/// rolled-back switch leaves none — both keep the record. Only the
/// generation THIS composition minted is ever recorded; an
/// unreadable table keeps the record (fail closed, never adopt).
/// Under `Off` nothing was armed, so nothing is recorded (and a
/// record a former `permanent` posture left stands untouched).
///
/// [`kill_switch::live_generation`]: veilport_net::kill_switch::live_generation
fn settle_compose(
    net: &NetContext,
    generation: GenerationId,
    result: &Result<SessionState, SessionError>,
    live: impl FnOnce() -> Result<Option<GenerationId>, veilport_net::kill_switch::KillSwitchError>,
) {
    if !net.kill_switch_posture.arms() {
        return;
    }
    let committed = match result {
        Ok(_) => true,
        Err(_) => matches!(live(), Ok(Some(marker)) if marker == generation),
    };
    if committed {
        net.kill_switch.record_installed(generation);
    }
}

/// Settles the kill-switch record after a session revert of the
/// switch at `generation`: only a SUCCESSFUL non-permanent revert
/// removed it. A permanent revert keeps the table (and so the
/// record); a failed revert may have stopped before the switch came
/// off, so the record stays — the next apply replaces it as ours.
/// Under `Off` the session armed nothing: the record is not touched.
fn settle_revert(net: &NetContext, generation: GenerationId, reverted: bool) {
    if reverted && net.kill_switch_posture.removes_on_teardown() {
        net.kill_switch.record_removed(generation);
    }
}

#[derive(Default)]
struct LaneState {
    active: Option<ActiveLane>,
    owner: Option<u32>,
    // A reconnect's guard-drop window (the bot round-12 P2): while
    // set, connect() refuses — an interloper cannot install a lane
    // the reconnecting owner would then clobber or leak.
    reconnecting: bool,
    /// An ordinary disconnect's teardown window (the bot round-23 P2):
    /// armed before the guard drop, cleared after the join — the lane
    /// never looks free mid-teardown.
    disconnecting: bool,
    /// A drain's teardown is IN PROGRESS (the bot round-38 P2): armed
    /// by the drain caller that took the active lane, cleared after
    /// its teardown joins — concurrent drain callers wait it out, so
    /// the blocking-shutdown contract holds for EVERY caller, not
    /// just the one that won the take.
    drain_in_progress: bool,
}

/// Whether drain's wait loop must yield right now: a user window
/// (reconnecting/disconnecting — the round-28 discipline) or ANOTHER
/// drain's in-progress teardown. Pure so the serialization contract
/// is testable without a live engine.
fn drain_waits(lane: &LaneState) -> bool {
    lane.drain_in_progress || lane.reconnecting || lane.disconnecting
}

/// The lane's shared state: the pump must retire the lane when the
// engine dies on its own (the bot round's P2) — an Arc'd lane the
// pump and the daemon-side methods share.
type SharedLane = Arc<Mutex<LaneState>>;

/// The disconnect ADMISSION decision: which window (if any) refuses
/// this disconnect before the owner gate. Pure so the window contract
/// is testable without a live engine (the round-38 gap was a missing
/// arm here). Administrator first: a draining daemon owns the lane
/// outright — the user windows only refuse when no drain is armed.
///
/// The windows it guards (each a landed round): RECONNECTING (the
/// round-20 P2 — an owner reconnect temporarily sets owner=None with
/// no active lane; a disconnect here would "succeed" on the empty
/// lane and the in-flight reconnect would then install a tunnel AFTER
/// the completed disconnect), DISCONNECTING (the round-24 P2 — the
/// first disconnect took the lane and is joining its pump; a second
/// would "succeed" on the empty lane and CLEAR the window's flag
/// while the first teardown still runs), and DRAINING (the round-38
/// P2 — drain takes the lane and tears it down with no transition
/// flag armed; between its take and the join the lane reads empty
/// and unowned, and a disconnect "succeeded" on it while the pump
/// and TUN teardown still ran).
fn disconnect_refusal(lane: &LaneState, draining: bool) -> Option<LaneRefusal> {
    if draining {
        return Some(LaneRefusal::Draining);
    }
    if lane.reconnecting {
        return Some(LaneRefusal::Reconnecting);
    }
    if lane.disconnecting {
        return Some(LaneRefusal::Disconnecting);
    }
    None
}

/// The lane. Construct once at daemon startup with the production
/// mode and the startup-allocated net context; the engine inside is
/// stateless configuration.
pub struct ConnectionLane {
    engine: ConnectionEngine,
    facade: Arc<PersistenceFacade>,
    core: Arc<CoreState>,
    /// Shared with the pump thread: the engine-death claim arms must
    /// revert the net session (the 1b rust gate's P1-1) — an Arc, not
    /// an owned value, so the pump carries one too.
    net: Arc<NetContext>,
    state: SharedLane,
    draining: AtomicBool,
    /// The FR-94A owner record (`None`: not recorded — see
    /// [`Self::with_pf_owner_record`]).
    pf_record: Option<Arc<PfOwnerRecord>>,
    /// The engine's API-session forks (M6 S3): every connection's pump
    /// answers `ForkSelectorNeeded` through it.
    forks: Arc<ForkBroker>,
    /// The account-session fence the engine's cache writes go through
    /// (M6 S3: a logout or account switch is never undone by a live
    /// connection's certificate or API-session write). `None`: an
    /// unfenced cache (the agent-less and test lanes).
    session_fence: Option<Arc<crate::certificate::CertificateWarmer>>,
}

impl ConnectionLane {
    /// The mode-parameterized construction (IT-32's agentless lane;
    /// the production [`Self::new`] pins LocalAgent over the
    /// encrypted cache).
    pub fn new_with_mode(
        net: NetContext,
        mode: EngineMode,
        facade: Arc<PersistenceFacade>,
        core: Arc<CoreState>,
    ) -> Self {
        let if_name = net.tun_ifname.clone();
        Self {
            engine: ConnectionEngine::new(EngineConfig {
                if_name,
                bypass_mark: net.mark,
                mode,
            }),
            facade,
            core,
            net: Arc::new(net),
            state: Arc::new(Mutex::new(LaneState::default())),
            draining: AtomicBool::new(false),
            pf_record: None,
            forks: Arc::new(ForkBroker::default()),
            session_fence: None,
        }
    }

    /// Answers the engine's API-session requests through `forks` (M6
    /// S3; without one, a request is logged and left unanswered).
    #[must_use]
    pub fn with_fork_broker(mut self, forks: Arc<ForkBroker>) -> Self {
        self.forks = forks;
        self
    }

    /// Fences the engine's cache writes to the current account session
    /// of `certificates` (M6 S3).
    #[must_use]
    pub fn with_session_fence(
        mut self,
        certificates: Arc<crate::certificate::CertificateWarmer>,
    ) -> Self {
        self.session_fence = Some(certificates);
        self
    }

    /// The cache the next connection gets: fenced to the current account
    /// session when a fence is installed.
    fn engine_cache(
        &self,
        approval: Option<&crate::certificate::Fence>,
    ) -> Box<dyn veilport_protocol::protun::api::connection::PersistentCache> {
        match (approval, &self.session_fence) {
            (Some(fence), _) => Box::new(crate::certificate::FencedCache::new(
                Arc::clone(&self.facade),
                fence.clone(),
            )),
            (None, Some(certificates)) => Box::new(crate::certificate::FencedCache::new(
                Arc::clone(&self.facade),
                certificates.fence(),
            )),
            (None, None) => Box::new(SharedFacadeCache(Arc::clone(&self.facade))),
        }
    }

    /// Drops the engine's cached API session and certificate (M6 S3):
    /// after a logout or an account change, the next connection must
    /// use the current account's, never the previous one's (the WireGuard
    /// key stays: the next certificate binds it to the new account). The
    /// caller invalidates the session fence FIRST, so a live connection's
    /// later writes cannot restore what this removes. A
    /// live connection keeps what it already opened.
    pub fn forget_api_session(&self) {
        use veilport_protocol::protun::api::connection::{CacheKey, PersistentCache};
        self.facade.remove(CacheKey::ApiSession);
        self.facade.remove(CacheKey::Certificate);
    }

    /// Records who each published FR-94A file belongs to, so the next
    /// daemon start can remove one a crash left behind
    /// ([`PfOwnerRecord::sweep`]).
    #[must_use]
    pub fn with_pf_owner_record(mut self, record: Arc<PfOwnerRecord>) -> Self {
        self.pf_record = Some(record);
        self
    }

    /// The production lane: LocalAgent mode over the encrypted cache
    /// (FR-32A), interface name from the daemon config (FR-26), the
    /// STARTUP-ALLOCATED bypass mark (the 2026-10-08 owner decision)
    /// reaching the engine, the switch, and the policy rules as ONE
    /// value.
    pub fn new(
        net: NetContext,
        user_agent: String,
        app_version: String,
        settings: veilport_protocol::engine::EngineAgentSettings,
        facade: Arc<PersistenceFacade>,
        core: Arc<CoreState>,
    ) -> Self {
        Self::new_with_mode(
            net,
            EngineMode::LocalAgent {
                user_agent,
                app_version,
                muon_env: EngineMuonEnv::Prod,
                settings,
            },
            facade,
            core,
        )
    }

    /// The UID owning the active connection, if any (the status
    /// surface's `active_owner_uid`).
    pub fn active_owner_uid(&self) -> Option<u32> {
        self.state.lock().ok().and_then(|lane| lane.owner)
    }

    /// A snapshot of the active connection's T-20 feature ledger
    /// (requested vs applied vs refused — T-39's status source).
    /// `None` when no connection is live. The lane guard is HELD
    /// only to clone the slot Arc (no lock nesting: the slot locks
    /// after the guard drops, the same discipline the pump's split
    /// arms use).
    pub fn reconciliation_snapshot(&self) -> Option<veilport_protocol::FeatureReconciliation> {
        let slot: ConnectionSlot = {
            let lane = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            lane.active
                .as_ref()
                .map(|active| Arc::clone(&active.connection))?
        };
        slot.lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|connection| connection.reconciliation()))
    }

    /// The owner's live connection slot, through the same admission as
    /// a disconnect: the teardown windows refuse (retry), another UID
    /// is refused, and no connection is `NoActiveConnection`. The lane
    /// guard is held only to clone the slot Arc.
    fn owned_slot(&self, uid: u32) -> Result<ConnectionSlot, LaneRefusal> {
        let lane = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(refusal) = disconnect_refusal(&lane, self.draining.load(Ordering::SeqCst)) {
            return Err(refusal);
        }
        gate_owner(lane.owner, uid)?;
        lane.active
            .as_ref()
            .map(|active| Arc::clone(&active.connection))
            .ok_or(LaneRefusal::NoActiveConnection)
    }

    /// The owner's live feature request (M6 S4): the base a mid-session
    /// change overlays. Read from the engine's T-20 ledger, which owns
    /// the request since `update_agent_settings` writes it.
    pub fn live_features(&self, uid: u32) -> Result<LiveFeatures, LaneRefusal> {
        let slot = self.owned_slot(uid)?;
        let requested = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(ActiveConnection::requested_settings)
            .ok_or(LaneRefusal::NoActiveConnection)?;
        Ok(LiveFeatures { slot, requested })
    }

    /// Sends a mid-session feature change to the live connection (M6
    /// S4, IT-33). `settings` must already be T-18-validated (the
    /// daemon's resolver owns that; the lane never re-validates).
    ///
    /// The write is a compare-and-set against `live`: it lands only on
    /// the connection `live` was read from, and only while that
    /// connection still requests `live.requested()` — otherwise
    /// [`LaneRefusal::FeaturesChanged`]. The engine advances the
    /// ledger's epoch with the send, so an answer to the previous
    /// request is quarantined. An unchanged request sends nothing (no
    /// epoch advance for a no-op).
    pub fn update_features(
        &self,
        uid: u32,
        live: &LiveFeatures,
        settings: veilport_protocol::engine::EngineAgentSettings,
    ) -> Result<(), LaneRefusal> {
        let slot = self.owned_slot(uid)?;
        if !Arc::ptr_eq(&slot, &live.slot) {
            return Err(LaneRefusal::FeaturesChanged);
        }
        // The slot locks after the lane guard dropped (owned_slot
        // returns it released) — the lane's no-nesting discipline.
        let guard = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let connection = guard.as_ref().ok_or(LaneRefusal::NoActiveConnection)?;
        if connection.requested_settings() != live.requested {
            return Err(LaneRefusal::FeaturesChanged);
        }
        if settings != live.requested {
            connection.update_agent_settings(settings);
        }
        Ok(())
    }

    /// Why the live connection's LocalAgent session is waiting, if it
    /// is (M6 S3, FR-7M: the jail states status surfaces), WITH the
    /// owner of that same connection: both are read under one lane
    /// lock (the connection slot is per connection), so a jail is never
    /// paired with another connection's owner. Read from the engine's
    /// latest state; `None` with no connection or no wait.
    pub fn agent_wait_snapshot(
        &self,
    ) -> Option<(Option<u32>, veilport_protocol::engine::EngineAgentWait)> {
        let (owner, slot): (Option<u32>, ConnectionSlot) = {
            let lane = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let slot = lane
                .active
                .as_ref()
                .map(|active| Arc::clone(&active.connection))?;
            (lane.owner, slot)
        };
        let state = slot
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().and_then(ActiveConnection::latest_state))?;
        match state.connection {
            EngineConnectionState::ConnectingToAgent { wait, .. } => wait.map(|wait| (owner, wait)),
            _ => None,
        }
    }

    /// The active connection's slot and record, cloned under the lane
    /// guard (the guard drops before the slot locks — the lane's
    /// no-nesting discipline).
    fn active_slot(&self) -> Option<(ConnectionSlot, Arc<ConnectionMeta>)> {
        let lane = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        lane.active
            .as_ref()
            .map(|active| (Arc::clone(&active.connection), Arc::clone(&active.meta)))
    }

    /// The active connection's card (redesign slice 4, FR-127M):
    /// the selected server, the engine's peer endpoint and the
    /// LocalAgent's exit IPs as last reported, and the newest WireGuard
    /// counters. `None` with no connection. The counters are only as
    /// fresh as the engine's last sample ([`Self::request_stats`] asks
    /// for a new one).
    pub fn connection_info(&self) -> Option<veilport_frontend_api::ConnectionInfo> {
        let (slot, meta) = self.active_slot()?;
        let (state, stats) = {
            let guard = slot.lock().ok()?;
            let connection = guard.as_ref()?;
            (connection.latest_state(), connection.latest_stats().wg)
        };
        Some(observed_connection_info(
            &meta,
            state.as_ref(),
            stats,
            now_unix(),
        ))
    }

    /// Asks the engine for a fresh statistics sample (non-blocking;
    /// the next [`Self::connection_info`] reads it once it arrives). A
    /// no-op with no connection.
    pub fn request_stats(&self) {
        if let Some((slot, _)) = self.active_slot()
            && let Ok(guard) = slot.lock()
            && let Some(connection) = guard.as_ref()
        {
            connection.request_stats();
        }
    }

    /// The host's kill switch: the configured posture and whether a
    /// switch of the daemon's is installed now (a permanent switch
    /// stays installed after its connection ends).
    pub fn kill_switch_state(&self) -> veilport_frontend_api::KillSwitchState {
        kill_switch_state_from(
            self.net.kill_switch_posture,
            self.net.kill_switch.installed().is_some(),
        )
    }

    /// Starts one connection for `uid` (the IPC-authenticated peer)
    /// with the engine's configured agent request. Convenience form:
    /// NO feature validation happens here — the T-18 front door is
    /// `DaemonHandler::effective_agent_settings`, which production
    /// dispatch runs before calling in. Prefer
    /// [`Self::connect_with_settings`] with an already-validated
    /// request.
    pub fn connect(&self, uid: u32, params: &TunnelParams) -> Result<(), LaneError> {
        self.connect_with_settings(uid, params, self.engine.config().mode.agent_settings())
    }

    /// Starts one connection for `uid` with THIS connection's agent
    /// request (M6 slice 2: the configured posture with the
    /// per-connection modifiers resolved and validated by the caller —
    /// the lane never re-validates, the daemon's feature resolver owns
    /// T-18). The request opens the T-20 ledger and the initial agent
    /// handshake with the same value.
    ///
    /// The facade rides in as a shared box; the pump thread drains the
    /// engine's events into the core state machine until the
    /// connection dies.
    pub fn connect_with_settings(
        &self,
        uid: u32,
        params: &TunnelParams,
        agent_settings: veilport_protocol::engine::EngineAgentSettings,
    ) -> Result<(), LaneError> {
        self.connect_approved(
            uid,
            params,
            agent_settings,
            None,
            ConnectionMeta::from_params(params),
        )
    }

    /// [`Self::connect_with_settings`] under a certificate APPROVAL (M6
    /// S3): the fence of the account session whose certificate was
    /// checked. The engine's cache is fenced to THAT session, and a
    /// session change before the routes are installed refuses the
    /// connect (the certificate it was approved for may be gone).
    ///
    /// `meta` is what status reports about the connection (the
    /// selected server and the start time, slice 4).
    pub fn connect_approved(
        &self,
        uid: u32,
        params: &TunnelParams,
        agent_settings: veilport_protocol::engine::EngineAgentSettings,
        approval: Option<crate::certificate::Fence>,
        meta: ConnectionMeta,
    ) -> Result<(), LaneError> {
        // M6 3b: the port-forwarding owner resolves HERE, before any
        // lane lock (an NSS lookup may block) — only when the request
        // asks the server for port forwarding (FR-90).
        let pf_owner =
            (agent_settings.port_forwarding == Some(true)).then(|| ProductionPfEnv::owner_for(uid));
        if pf_owner.is_none() {
            ProductionPfEnv::clear_stale_file(uid, self.pf_record.as_deref());
        }
        let mut lane = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        gate_owner(lane.owner, uid)?;
        if self.draining.load(Ordering::SeqCst) {
            return Err(LaneRefusal::Draining.into());
        }
        // The SPECIFIC window's refusal (the bot round-26 P2): the
        // caller must be able to distinguish the two teardown
        // windows — retry timing and diagnostics differ.
        if lane.reconnecting {
            return Err(LaneRefusal::Reconnecting.into());
        }
        if lane.disconnecting {
            return Err(LaneRefusal::Disconnecting.into());
        }
        // Reconnect by the owner: tear the previous session down first
        // (FR-28's reconnect IS a fresh connection — peer rotation on
        // a LIVE session is update_peers, the engine's own surface).
        // NO JOIN UNDER THE LANE LOCK (the refactor pass's P1): the
        // pump's retire_lane needs this same mutex on engine death —
        // dropping the guard before joining breaks the circular wait.
        // The WINDOW is armed HERE (the bot round-14 P2: the round-13
        // flag was checked but never SET — the interloper exclusion
        // did not exist): reconnecting = true travels with the guard
        // drop and is only cleared after the engine attempt.
        lane.reconnecting = true;
        let superseded = lane.active.take();
        // The old owner is cleared BEFORE the engine attempt: a FAILED
        // reconnect must not leave a phantom owner locking every other
        // UID out with no tunnel existing (the gate's P2 — no state
        // commits on failing paths; the owner is recorded only after a
        // confirmed start).
        lane.owner = None;
        drop(lane);
        if let Some(active) = superseded {
            // The REPLACEMENT publishes its transition too (the bot
            // round-31 P2): teardown-observed publishing is silent
            // (round-28) and the old Connected would read as live
            // through the whole setup. RETIRE FIRST (the bot round-33
            // P2): the slot empties BEFORE the transition publishes —
            // a just-dequeued stale state meets an empty slot at the
            // retirement check and never reverts Disconnecting.
            let (retired, session, pump, pf) = active.retire();
            self.core.set_vpn_state(VpnState::Disconnecting);
            finish_tear(&self.net, retired, session, pump, &pf);
        }
        let mut lane = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Re-acquiring may observe a pump-retired lane — the same
        // empty, unowned state we want. The window closes BEFORE the
        // engine attempt (a failure below leaves the lane open, not
        // wedged). The DRAINING flag is RE-CHECKED here (the bot
        // round-13 P2): drain may have set it and observed the
        // temporarily empty slot while the lock was down — starting
        // an engine connection now would install a tunnel outside
        // the administrator's controlled teardown. The reconnecting
        // flag STAYS ARMED through the setup (the bot round-30 P2):
        // clearing it before engine.connect let the lane look
        // completely free mid-setup — a drain observed no active
        // lane and returned before the installation, a concurrent
        // connect superseded it. It clears only when the result is
        // atomically installed (or on the way out of a failure).
        if self.draining.load(Ordering::SeqCst) {
            lane.reconnecting = false;
            return Err(LaneRefusal::Draining.into());
        }
        lane.owner = None;
        drop(lane);
        // The connection joins the daemon's certificate-refresh
        // coordination (M6 S3): the outside refresh shares its cache.
        let coordination = self
            .session_fence
            .as_ref()
            .and_then(|certificates| certificates.coordination());
        let connection = match self.engine.connect_coordinated(
            params,
            self.engine_cache(approval.as_ref()),
            agent_settings,
            coordination,
        ) {
            Ok(connection) => connection,
            Err(error) => {
                // The TERMINAL publish on the failure path (the bot
                // round-29 P2): the previous lane is already torn
                // down and the pump's None arm now intentionally
                // publishes nothing — without this, the core could
                // read Connected/Connecting forever with no active
                // slot or TUN.
                self.core.set_vpn_state(VpnState::Disconnected);
                self.state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .reconnecting = false;
                return Err(error.into());
            }
        };
        // === THE NET COMPOSITION (M6 1b, IT-13) ===
        // The engine owns the TUN and the marked outer sockets; the
        // session owns the kill switch, the routes, and the DNS. The
        // ORDER is the contract: the engine's marks are health-gated
        // FIRST (no route commits before at least one outer socket
        // carried the bypass mark — FR-32B's gate), then the session
        // arms and routes. A composition failure tears the engine
        // connection down — nothing half-armed survives.
        // A stale approval never reaches the routes: the account
        // session it checked changed (a logout or switch cleared its
        // certificate) while the engine started.
        if approval.as_ref().is_some_and(|fence| !fence.current()) {
            connection.disconnect();
            self.core.set_vpn_state(VpnState::Disconnected);
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .reconnecting = false;
            return Err(LaneRefusal::SessionChanged.into());
        }
        let composed = match self.compose_net_session(&connection) {
            Ok(session) => session,
            Err(error) => {
                connection.disconnect();
                self.core.set_vpn_state(VpnState::Disconnected);
                self.state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .reconnecting = false;
                return Err(error);
            }
        };
        let mut lane = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot: ConnectionSlot = Arc::new(Mutex::new(Some(connection)));
        let core = Arc::clone(&self.core);
        let pump_slot = Arc::clone(&slot);
        // A WEAK lane reference (the bot round-18 P2): a strong Arc
        // from the pump back into LaneState (which holds the
        // ActiveLane and the slot) formed an ownership CYCLE — a
        // ConnectionLane dropped without drain() (an early return or
        // unwind in the daemon composition) left nothing able to take
        // the connection, so ActiveConnection::drop never ran and the
        // ProTUN session/TUN outlived the lane. Weak breaks the cycle;
        // the pump's retirement upgrades only while the lane lives
        // (a dropped lane needs no retirement — its drop IS one).
        let pump_lane = Arc::downgrade(&self.state);
        // The pump carries the net context (the P1-1 fix): when the
        // engine dies on its own, the pump's claim arms revert the
        // net session BEFORE disconnecting the engine.
        let pump_net = Arc::clone(&self.net);
        let pf = Arc::new(PfCell::new(pf_owner.map(|owner| {
            Arc::new(ProductionPfEnv {
                owner,
                tun_ifname: self.net.tun_ifname.clone(),
                core: Arc::clone(&self.core),
                record: self.pf_record.clone(),
            }) as Arc<dyn PfEnv>
        })));
        let pump_pf = Arc::clone(&pf);
        // Bound to the account session current as the connection
        // starts: its fork requests die with that session.
        let pump_forks = self.forks.ticket();
        let meta = Arc::new(meta);
        let pump_meta = Arc::clone(&meta);
        let pump = std::thread::spawn(move || {
            pump_events(
                &pump_slot,
                &pump_lane,
                &core,
                &pump_net,
                &pump_pf,
                &pump_forks,
                &pump_meta,
            );
        });
        lane.active = Some(ActiveLane {
            connection: slot,
            pump,
            session: Some(composed),
            pf,
            meta,
        });
        lane.owner = Some(uid);
        // The window closes HERE (the bot round-30 P2): the result is
        // atomically installed — active lane, owner, and the flag
        // clear under one guard; the mid-setup free-lane window no
        // longer exists.
        lane.reconnecting = false;
        Ok(())
    }

    /// The M6 1b composition: gate the engine's marks (IT-13), then
    /// run the M5 session sequence (mark re-check → kill switch →
    /// routes → DNS) against the live host. Runs on the caller's
    /// (IPC-handler) thread via the context's runtime `block_on` —
    /// never inside a tokio worker (the kill-switch module's own
    /// async-runtime contract).
    fn compose_net_session(
        &self,
        connection: &ActiveConnection,
    ) -> Result<SessionState, LaneError> {
        // IT-13's gate: no route commits before the engine's outer
        // sockets carry the bypass mark. The engine marks its sockets
        // ASYNCHRONOUSLY as protun opens them — `healthy()` is a
        // snapshot AT CALL TIME (the marks module's disclosed
        // residual), so the gate WAITS, bounded, for the first
        // successful report: a FAILED mark refuses immediately (it
        // is permanent), a silent engine refuses at the deadline.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let health = connection.mark_health();
            if health.healthy() {
                break;
            }
            if !health.all_marked() {
                return Err(SessionError::Plan(
                    "an engine outer socket FAILED its bypass mark — refusing to commit \
                     routes (IT-13)"
                        .to_owned(),
                )
                .into());
            }
            if std::time::Instant::now() > deadline {
                return Err(SessionError::Plan(
                    "the engine reported no bypass-marked outer socket within 10s — \
                     refusing to commit routes (IT-13)"
                        .to_owned(),
                )
                .into());
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let net = &self.net;
        // The TUN's kernel index (the engine created it by name) —
        // via the link dump: no unsafe, and the answer is the same
        // netlink view the route transaction commits against.
        let tun_ifindex = net
            .runtime
            .block_on(crate::netctx::ifindex_by_name(&net.handle, &net.tun_ifname))
            .ok_or_else(|| {
                SessionError::Plan(format!(
                    "the TUN interface {} has no kernel index (not created?)",
                    net.tun_ifname
                ))
            })?;
        // The TUN comes UP when the manager raises it — protun's
        // InterfaceState::Up only means the stream registered, the
        // kernel link stays DOWN (ENETDOWN on the route commit
        // otherwise). Up, then bounded-wait for the flag to land.
        net.runtime
            .block_on(crate::netctx::set_link_up(&net.handle, tun_ifindex))
            .map_err(SessionError::Plan)?;
        if !net.runtime.block_on(crate::netctx::wait_link_up(
            &net.handle,
            tun_ifindex,
            std::time::Instant::now() + Duration::from_secs(10),
        )) {
            return Err(SessionError::Plan(format!(
                "the TUN interface {} never reported UP within 10s",
                net.tun_ifname
            ))
            .into());
        }
        // The CONTRACT addresses (the bot round's P1): the engine
        // creates the TUN; tun.rs leaves address application to the
        // manager — without 10.2.0.2/32 the full-tunnel traffic
        // sources from the uplink and the peer cannot return it.
        net.runtime
            .block_on(crate::netctx::assign_tun_addresses(
                &net.handle,
                tun_ifindex,
                matches!(net.ipv6, veilport_net::route_drift::Ipv6Desired::Tunnelled),
            ))
            .map_err(SessionError::Plan)?;
        // The uplink: re-detect per connect (a DHCP renew may have
        // moved the default route since startup).
        let uplink_ifname = net
            .runtime
            .block_on(crate::netctx::detect_uplink(&net.handle))
            .or_else(|| net.uplink_ifname.clone())
            .ok_or_else(|| {
                SessionError::Plan("no default route — no uplink for the kill switch".to_owned())
            })?;
        let mut executor = veilport_net::route_txn::RtnetlinkExecutor::new(net.handle.clone());
        let inputs = session_inputs(net, tun_ifindex, uplink_ifname);
        let policy = KillSwitchPolicy {
            tun_ifindex,
            allow_dhcp_v4: true, // lease renewal while the tunnel establishes
            lan_permits: Vec::new(),
            bypass_mark: net.mark,
            blocked_destinations: local_service_destinations(),
        };
        let result = net.runtime.block_on(session::connect(
            &mut executor,
            &net.rt_tables,
            &inputs,
            &policy,
        ));
        settle_compose(
            net,
            inputs.generation,
            &result,
            veilport_net::kill_switch::live_generation,
        );
        result.map_err(Into::into)
    }

    /// Tears the active connection down. Only the owner (a disconnect
    /// with no active connection is an idempotent success).
    pub fn disconnect(&self, uid: u32) -> Result<(), LaneRefusal> {
        let mut lane = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The window refusals are ONE admission decision (pure, so
        // the contract is testable without a live engine). The
        // draining read rides THIS guard: drain arms the flag before
        // its take (round-28), so a disconnect acquiring the guard
        // after the take sees it — and one that won the guard first
        // is waited out by drain's loop, its teardown finishing
        // before its own Ok.
        if let Some(refusal) = disconnect_refusal(&lane, self.draining.load(Ordering::SeqCst)) {
            return Err(refusal);
        }
        gate_owner(lane.owner, uid)?;
        // NO JOIN UNDER THE LANE LOCK (the refactor pass's P1): take
        // the entry, clear the owner, DROP the guard, then join — the
        // pump's retire_lane parks on this mutex at engine death.
        // The DISCONNECTING window is armed ONLY FOR A REAL TEARDOWN
        // (the bot round-38 P2, the round-23 window narrowed): an
        // empty lane has nothing to protect — arming it anyway
        // briefly refused a concurrent idempotent disconnect (typed
        // Disconnecting) and a concurrent connect with no teardown
        // running. Take first, arm on Some — the same shape drain's
        // take uses for drain_in_progress; when a lane IS taken the
        // window means what round-23 said: the lane must not look
        // free while the teardown runs (a concurrent connect hit a
        // spurious setup failure, a concurrent drain returned without
        // joining the pump).
        let active = lane.active.take();
        let armed = active.is_some();
        if armed {
            lane.disconnecting = true;
        }
        lane.owner = None;
        drop(lane);
        // RETIRE FIRST (the bot round-33 P2): the slot empties
        // BEFORE Disconnecting publishes — a just-dequeued stale
        // state meets the empty slot at the retirement check and
        // cannot revert the transition mid-join. The terminal lands
        // after the join (round-26); idempotent when nothing was
        // taken (round-27).
        if let Some(active) = active {
            let (retired, session, pump, pf) = active.retire();
            self.core.set_vpn_state(VpnState::Disconnecting);
            finish_tear(&self.net, retired, session, pump, &pf);
            self.core.set_vpn_state(VpnState::Disconnected);
        }
        // CLEAR ONLY THE WINDOW THIS CALL ARMED (the bot round-38 P2,
        // the narrowing's consequence): the empty path now holds NO
        // flag across its guard-drop gap — an unconditional clear
        // landing after a deschedule could strip a SECOND
        // disconnect's real window (a connection installed in the
        // gap, its owner mid-teardown) and free the lane while that
        // teardown still joins. The armed-local pairing matches
        // drain's drain_in_progress.
        if armed {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .disconnecting = false;
        }
        Ok(())
    }

    /// Daemon shutdown: unconditional teardown (the administrator's
    /// lane, not a user's — no owner gate), blocking until the pump
    /// exits so no event races the IPC socket's close.
    pub fn drain(&self) {
        self.draining.store(true, Ordering::SeqCst);
        // The flag check AND the take under ONE guard (the bot
        // round-28 P2): a separate take-acquisition let a disconnect
        // slip into the gap (set its flag, take the lane, start its
        // join) — drain then saw None and returned while the pump
        // still ran. The window check and active.take() are now one
        // critical section; the join still runs guard-free (the
        // round-21 no-join-under-lock discipline).
        //
        // Concurrent drain callers SERIALIZE (the bot round-38 P2):
        // the first caller's teardown arms no transition flag, so a
        // second shutdown path observed the taken lane as idle and
        // returned while the first pump/TUN teardown still ran. The
        // take-armed drain_in_progress (cleared below, after the
        // teardown joins) makes every later caller WAIT for the
        // teardown's completion — this method blocks for EVERY
        // caller, not just the one that won the take. The `draining`
        // atomic stays armed forever (shutdown is terminal; it only
        // refuses new work) and cannot carry this meaning.
        let mut armed = false;
        let active = loop {
            let mut lane = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if drain_waits(&lane) {
                drop(lane);
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            if lane.active.is_some() {
                lane.drain_in_progress = true;
                armed = true;
            }
            lane.owner = None;
            break lane.active.take();
        };
        if let Some(active) = active {
            active.teardown(&self.net);
        }
        if armed {
            // Released only by the caller that armed it; a waiter
            // that looped past another drain's teardown breaks on
            // the empty lane with armed == false and clears nothing.
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .drain_in_progress = false;
        }
    }
}
/// The pump's wait cadence: every slot-guard hold is bounded by this
/// timeout, so teardown's `take()` never waits longer than one cadence
/// on a pump that is itself waiting on a silent peer (the rust gate's
/// P1: a blocking recv under the mutex deadlocked every teardown path
/// against protun's change-gated, pull-only event stream).
const PUMP_POLL: Duration = Duration::from_millis(200);

/// Pumps engine events into the core state machine until the channel
/// dies (teardown takes the connection — its Drop closes the engine —
/// or the engine died on its own; either way the terminal state is
/// published and the lane RETIRED, never left stranded at
/// Connecting/Connected with a dead owner). Runs on its own thread;
/// every step is non-blocking on the engine side.
/// The terminal teardown (the engine contract: the caller must close
/// the connection on a fatal certificate-refresh failure — delivered
fn terminate_on_fatal<C: PumpConnection>(
    slot: &Slot<C>,
    lane: &std::sync::Weak<Mutex<LaneState>>,
    core: &CoreState,
    net: &NetContext,
    pf: &PfCell,
) -> bool {
    // CLAIM-OR-YIELD (the bot round-35 P2): take the connection to
    // establish this pump owns the fatal cleanup; a teardown that
    // retired the slot first owns the terminal publish — publishing
    // here would overwrite its Disconnecting with a false terminal
    // mid-join. Returns whether the caller should continue its own
    // teardown handling (the claimed arm reverts the net session,
    // disconnects, publishes the terminal, retires the lane).
    let Some(connection) = slot.lock().ok().and_then(|mut guard| guard.take()) else {
        tracing::warn!(
            "certificate refresh failed terminally — teardown already owns the slot; \
             the caller publishes the terminal state"
        );
        return true;
    };
    tracing::warn!("certificate refresh failed terminally — tearing the session down");
    // The tunnel is dying: stop the NAT-PMP worker without a release.
    pf.close(false);
    // THE NET SESSION REVERTS FIRST (the 1b rust gate's P1-1): the
    // engine is about to die with the TUN — an unreverted session
    // would leave the switch armed and routes committed with no
    // tunnel, and the empty-lane disconnect could never clean it.
    let session = claim_session(slot, lane);
    revert_session(net, session.as_ref(), &net.tun_ifname);
    connection.disconnect();
    core.set_vpn_state(VpnState::Disconnected);
    retire_lane(slot, lane);
    true
}

/// Claims THIS pump's net session out of the lane entry — only the
/// entry whose connection slot is OURS (a reconnect may already have
/// replaced it, and the replacement's session is the replacement's).
fn claim_session<C>(
    slot: &Slot<C>,
    lane: &std::sync::Weak<Mutex<LaneState>>,
) -> Option<SessionState> {
    let shared = lane.upgrade()?;
    let mut guard = shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let ours = guard.active.as_ref().is_some_and(|active| {
        std::ptr::addr_eq(Arc::as_ptr(&active.connection), Arc::as_ptr(slot))
    });
    ours.then(|| {
        guard
            .active
            .as_mut()
            .and_then(|active| active.session.take())
    })
    .flatten()
}

fn pump_events<C: PumpConnection>(
    slot: &Slot<C>,
    lane: &std::sync::Weak<Mutex<LaneState>>,
    core: &CoreState,
    net: &NetContext,
    pf: &PfCell,
    forks: &crate::fork::ForkTicket,
    meta: &ConnectionMeta,
) {
    let mut last: Option<VpnState> = None;
    let mut dropped_watermark: u64 = 0;
    let mut backlog: bool = false;
    // The disarm probe's catch (the bot round-38 P2): an event the
    // zero-time probe found after the quiet reconcile is processed
    // by the NEXT iteration's normal receive path — the suppression
    // stays armed behind it.
    let mut pending: Option<EngineEvent> = None;
    loop {
        let received = if let Some(event) = pending.take() {
            Some(Ok(event))
        } else {
            slot.lock().ok().and_then(|mut guard| {
                guard
                    .as_mut()
                    .map(|connection| connection.events().recv_timeout(PUMP_POLL))
            })
        };
        let event = match received {
            Some(Ok(event)) => {
                // RECONCILE BEFORE PROCESSING (the bot round-29 P2):
                // if the queue dropped a state, THIS dequeued item is
                // pre-drop — arming the backlog and publishing the
                // authoritative snapshot FIRST means the stale
                // transition is suppressed here (its sequence was
                // never spent on a misleading state).
                if reconcile_drops(
                    slot,
                    core,
                    forks,
                    &mut last,
                    &mut dropped_watermark,
                    &mut backlog,
                ) {
                    terminate_on_fatal(slot, lane, core, net, pf);
                    break;
                }
                // A received event does NOT disarm the backlog (the
                // bot round-16 P2): the queue may still hold PRE-DROP
                // states behind this one. The backlog stays armed until
                // the queue is QUIET (the timeout arm's zero-time
                // probe proves the queue empty AFTER its reconcile);
                // every quiet cadence re-reconciles in the meantime.
                event
            }
            Some(Err(std::sync::mpsc::RecvTimeoutError::Timeout)) => {
                // LANE-DROPPED CHECK (the bot round-21 P2): the only
                // upgrade site was retire_lane AFTER a terminal — the
                // healthy-lane case looped forever holding the slot
                // (the session and TUN leaked). The quiet cadence
                // checks: a lane that can no longer upgrade has been
                // dropped — exit, taking the slot (and the
                // ActiveConnection) with us.
                if lane.upgrade().is_none() {
                    pf.close(false);
                    if let Some(connection) = slot.lock().ok().and_then(|mut guard| guard.take()) {
                        connection.disconnect();
                    }
                    break;
                }
                // The quiet path still converges (the bot round's
                // P2): a consumer that stalled while the bounded
                // engine queue dropped states is caught up NOW —
                // reconcile the core with the engine's authoritative
                // poll surface instead of leaving the frontend state
                // stale until the next (possibly never) push.
                if reconcile_drops(
                    slot,
                    core,
                    forks,
                    &mut last,
                    &mut dropped_watermark,
                    &mut backlog,
                ) {
                    terminate_on_fatal(slot, lane, core, net, pf);
                    break;
                }
                // DISARM ON CURRENT EMPTINESS (the bot round-38 P2):
                // the timeout's emptiness is STALE by now — events
                // enqueued during the reconcile above leave a
                // non-empty queue that a disarm here would expose:
                // the queued state predates the reconcile's
                // just-published snapshot (a Disconnected landing
                // after a Connected snapshot) and would publish and
                // revert it on the next receive. The zero-time probe
                // is the disarm's proof, taken AFTER the reconcile:
                // EMPTY disarms — anything arriving later is newer
                // than every published snapshot, so in-order
                // publishing is correct; an EVENT defers to the next
                // iteration's receive path with the suppression
                // still armed (the rounds 14+16 discipline: only
                // emptiness disarms); a DISCONNECTED channel or a
                // vanished slot changes nothing here — the next
                // iteration's recv surfaces the engine death (or the
                // teardown-observed None) through its own arm.
                match slot.lock().ok().and_then(|mut guard| {
                    guard
                        .as_mut()
                        .map(|connection| connection.events().try_recv())
                }) {
                    Some(Err(std::sync::mpsc::TryRecvError::Empty)) => backlog = false,
                    Some(Ok(event)) => pending = Some(event),
                    _ => {}
                }
                sync_port_forwarding(slot, pf);
                sync_connected_since(slot, meta);
                continue;
            }
            // SPLIT ARMS (the refactor pass's P1): engine death
            // (Disconnected, the slot still holding OUR connection)
            // retires the lane; a teardown-observed None belongs to
            // the CALLER's cleanup (disconnect/drain already own the
            // join AND the terminal publish — the bot round-28 P2:
            // publishing Disconnected here raced the caller's
            // after-join publication with a FALSE terminal while
            // teardown still ran). The engine-death arm ALSO yields
            // to a teardown that won the race (the bot round-34 P2):
            // an empty slot means the caller retired it mid-teardown
            // and owns the terminal publish — exit publishing
            // nothing.
            Some(Err(std::sync::mpsc::RecvTimeoutError::Disconnected)) => {
                // CLAIM-TO-PUBLISH (the bot round-36 P2): the
                // observation-only check could release the guard and a
                // teardown's retire() + Disconnecting landed before
                // this publish. The TAKE establishes ownership — only
                // the take that succeeds publishes the terminal; the
                // loser (a teardown emptied the slot) owns it.
                let claimed = slot.lock().ok().and_then(|mut guard| guard.take());
                if let Some(connection) = claimed {
                    // The engine died with the tunnel: no NAT-PMP release.
                    pf.close(false);
                    // THE NET SESSION REVERTS FIRST (the 1b rust
                    // gate's P1-1, the engine-death twin of
                    // terminate_on_fatal): the engine died on its
                    // own — without this, the switch stays armed and
                    // the routes committed over a dead TUN, and the
                    // empty-lane disconnect could never clean it.
                    let session = claim_session(slot, lane);
                    revert_session(net, session.as_ref(), &net.tun_ifname);
                    connection.disconnect();
                    core.set_vpn_state(VpnState::Disconnected);
                    retire_lane(slot, lane);
                }
                break;
            }
            None => {
                // Teardown-observed: the caller publishes the terminal
                // state after its join — exit publishing nothing.
                break;
            }
        };
        match event {
            EngineEvent::State(state) => {
                // STALE-BACKLOG SUPPRESSION (the bot round-28 P2):
                // while recovery is armed, every queued State event is
                // PRE-DROP (older than the authoritative snapshot the
                // reconcile just published) — publishing one would
                // transiently misreport (an old Disconnected reading
                // as a real teardown). The quiet-cadence reconcile
                // re-publishes latest_state; the backlog disarms only
                // on a proven-empty queue.
                if backlog {
                    continue;
                }
                // RETIREMENT SUPPRESSION (the bot rounds 32+34+35
                // P2): the event was dequeued BEFORE the teardown
                // took the connection — publishing it now would
                // falsely revert the just-published Disconnecting to
                // an old Connecting/Connected while
                // disconnect_and_wait still runs (or leave a stale
                // state through a slow replacement setup). The guard
                // is held THROUGH the publish (the round-35 atom: the
                // round-34 shape dropped it after the check — a
                // retire-first teardown landed in that exact gap). A
                // retirement can now only land before the check
                // (stale — suppressed) or after the guard releases
                // (a genuinely newer transition).
                let guard = slot.lock();
                let retired = match &guard {
                    Ok(inner) => inner.as_ref().is_none(),
                    Err(_) => true,
                };
                if retired {
                    continue;
                }
                if let EngineConnectionState::Disconnected {
                    error: Some(ref detail),
                } = state.connection
                {
                    tracing::warn!(error = %detail, "the engine disconnected with an error");
                }
                let mapped = map_vpn_state(&state);
                if last.as_ref() != Some(&mapped) {
                    core.set_vpn_state(mapped);
                    last = Some(mapped);
                }
                drop(guard);
            }
            // The engine contract: the caller must close the
            // connection (the bot round's P2). Same for a retained
            // critical event recovered from a full queue — drain the
            // recovery slot on the quiet path too.
            EngineEvent::CertificateFatal => {
                terminate_on_fatal(slot, lane, core, net, pf);
                break;
            }
            // M6 S3: the engine needs an API session — a missing one
            // (ForkSelectorNeeded) or a dead one (its refresh token is
            // invalid; ProTUN's contract answers both with a new fork
            // selector). The broker forks off this thread; a fork the
            // account cannot make marks reauthentication required.
            // The retained arm in reconcile_drops answers the same.
            EngineEvent::ForkSelectorNeeded
            | EngineEvent::ApiError {
                refresh_token_invalid: true,
                ..
            } => {
                forks.request(slot);
            }
            // Stats/refusals ride the engine's own recovery surfaces;
            // the daemon's stat broadcast is the M6 observability
            // lane.
            _ => {}
        }
        if reconcile_drops(
            slot,
            core,
            forks,
            &mut last,
            &mut dropped_watermark,
            &mut backlog,
        ) {
            terminate_on_fatal(slot, lane, core, net, pf);
            break;
        }
        sync_port_forwarding(slot, pf);
        sync_connected_since(slot, meta);
    }
}

/// M6 3b: drives the connection's NAT-PMP worker from the engine's
/// authoritative state — running exactly while the session is Connected
/// with port forwarding APPLIED by the LocalAgent. The state is read
/// under the slot guard; the cell is driven OUTSIDE it (a stop joins the
/// worker, which may sit in a gateway exchange). A retired slot is
/// skipped: the teardown that emptied it owns the cell's close.
fn sync_port_forwarding<C: PumpConnection>(slot: &Slot<C>, pf: &PfCell) {
    let desired = slot
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(C::latest_state))
        .map(|state| state.as_ref().is_some_and(pf_desired));
    if let Some(desired) = desired {
        pf.sync(desired);
    }
}

/// Publishes the engine's authoritative state when the bounded queue
/// dropped pushes (the bot round's P2): `latest_state` stays current
/// even when the push lane did not.
fn reconcile_drops<C: PumpConnection>(
    slot: &Slot<C>,
    core: &CoreState,
    forks: &crate::fork::ForkTicket,
    last: &mut Option<VpnState>,
    watermark: &mut u64,
    backlog: &mut bool,
) -> bool {
    let guard = match slot.lock() {
        Ok(guard) => guard,
        Err(_) => return false, // teardown took the connection
    };
    let Some(connection) = guard.as_ref() else {
        return false; // teardown took the connection
    };
    // The retained CRITICAL event drains here: a CertificateFatal
    // dropped by the full queue has no other delivery — and it is
    // PROPAGATED (the bot round-12 P2): the pump runs the same
    // teardown path as a directly delivered fatal (taking the event
    // and only logging it destroyed its sole recovery copy with the
    // tunnel still live).
    // EVERY retained critical is surfaced (the bot round-18 P2): the
    // terminal fatal tears down HERE; a retained API-session request
    // (ForkSelectorNeeded, or the credential-invalid ApiError) is
    // ANSWERED here exactly as the delivered arm answers it (M6 S3 —
    // dropping it would leave the engine without a session); the
    // others WARN.
    let mut fork_requested = false;
    for critical in connection.take_critical_events() {
        match critical {
            EngineEvent::CertificateFatal => {
                tracing::warn!(
                    "a retained certificate-fatal surfaced from the drop lane — tearing the session down"
                );
                return true;
            }
            EngineEvent::ForkSelectorNeeded
            | EngineEvent::ApiError {
                refresh_token_invalid: true,
                ..
            } => {
                fork_requested = true;
            }
            other => {
                tracing::warn!(
                    ?other,
                    "a retained critical event surfaced from the drop lane"
                );
            }
        }
    }
    // WATERMARK-GATED (the refactor pass's P3): read the counter
    // first; the latest_state clone (a lock + a String/Vec-carrying
    // struct) happens only when drops actually moved — the common
    // quiet tick pays one load.
    // STALE-BACKLOG MODE (the bot rounds 14+16): once a drop is
    // observed, the queue holds PRE-DROP state events that can each
    // overwrite the reconciled core after this pass. The mode stays
    // armed until the queue is QUIET — this arm only runs on the
    // timeout path (an empty queue behind the cursor) or after a
    // received event (whose drain leaves the rest) — and every
    // invocation re-reconciles the core onto latest_state, so a
    // stale queued state is authoritative for at most one cadence
    // and never after the drain. The watermark only ARMS the mode.
    let dropped = connection.dropped_states();
    if dropped > *watermark {
        *watermark = dropped;
        *backlog = true;
    }
    if *backlog && let Some(state) = connection.latest_state() {
        let mapped = map_vpn_state(&state);
        if last.as_ref() != Some(&mapped) {
            core.set_vpn_state(mapped);
            *last = Some(mapped);
        }
    }
    // The fork request goes out only AFTER the slot guard drops (the
    // Codex P1): the broker takes its generation lock, and a delivery
    // worker holding that lock waits for this slot — requesting under
    // the guard deadlocks against a queued session change.
    drop(guard);
    if fork_requested {
        forks.request(slot);
    }
    false
}

/// Retires THIS pump's lane entry when the engine died on its own
/// (the bot round's P2): a reconnect may already have replaced the
/// lane — only the entry whose connection slot is OURS is retired.
fn retire_lane<C>(slot: &Slot<C>, lane: &std::sync::Weak<Mutex<LaneState>>) {
    // Poison recovery matches the lane methods (the refactor
    // pass's P3): silently skipping retirement on a poisoned mutex
    // re-creates the stranded-owner state this function exists to
    // prevent.
    let Some(shared) = lane.upgrade() else {
        return; // a dropped lane needs no retirement (its drop IS one)
    };
    let mut lane = shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Ours only: a reconnect may already have replaced the entry —
    // the ptr_eq read decides WITHOUT a take-and-put-back dance.
    let ours = lane.active.as_ref().is_some_and(|active| {
        std::ptr::addr_eq(Arc::as_ptr(&active.connection), Arc::as_ptr(slot))
    });
    if ours {
        lane.active = None;
        lane.owner = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veilport_net::session::KillSwitchPosture;

    fn test_server() -> veilport_frontend_api::ConnectedServer {
        veilport_frontend_api::ConnectedServer {
            id: "id-CH#1".into(),
            name: "CH#1".into(),
            entry_country: "CH".into(),
            exit_country: "CH".into(),
            city: Some("Zurich".into()),
            tier: 2,
        }
    }

    fn peer() -> veilport_protocol::engine::EnginePeerRef {
        veilport_protocol::engine::EnginePeerRef {
            peer_id: "CH#1".into(),
            entry_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            protocol: veilport_protocol::engine::EngineTransport::WireGuardTcp,
            port: 443,
        }
    }

    fn vpn_state(connection: EngineConnectionState) -> EngineVpnState {
        EngineVpnState {
            interface_up: true,
            interface_error: None,
            connection,
        }
    }

    /// Slice 4: the connection card maps what the engine reported and
    /// leaves every unknown absent — no peer while cycling, the entry
    /// endpoint once negotiating, the exit IPs only from the agent's
    /// report, the counters only from a sample.
    #[test]
    fn the_connection_card_maps_only_what_the_engine_reported() {
        let meta = ConnectionMeta::new(test_server(), 1_000);
        let cycling = vpn_state(EngineConnectionState::Connecting {
            peer_ids: vec!["CH#1".into()],
            waiting_for_network: false,
        });
        let info = connection_info_from(&meta, Some(&cycling), None);
        assert_eq!(info.server, test_server());
        assert_eq!(info.started_unix, 1_000);
        assert_eq!(
            (info.entry_ip, info.protocol, info.port),
            (None, None, None)
        );
        assert!(info.exit_ips.is_empty());
        assert_eq!(info.connected_since_unix, None);
        assert_eq!(info.stats, None);
        assert_eq!(connection_info_from(&meta, None, None).entry_ip, None);

        let negotiating = vpn_state(EngineConnectionState::ConnectingToAgent {
            peer: peer(),
            wait: None,
        });
        let info = connection_info_from(&meta, Some(&negotiating), None);
        assert_eq!(info.entry_ip.as_deref(), Some("192.0.2.1"));
        assert_eq!(
            info.protocol,
            Some(veilport_frontend_api::SelectionProtocol::WireguardTcp)
        );
        assert_eq!(info.port, Some(443));
        assert!(info.exit_ips.is_empty());

        let agentless = vpn_state(EngineConnectionState::Connected {
            peer: peer(),
            agent: None,
        });
        assert!(
            connection_info_from(&meta, Some(&agentless), None)
                .exit_ips
                .is_empty()
        );

        let connected = vpn_state(EngineConnectionState::Connected {
            peer: peer(),
            agent: Some(veilport_protocol::engine::EngineAgentInfo {
                server_exit_v4: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    198, 51, 100, 7,
                ))),
                server_exit_v6: Some("2001:db8::7".parse().unwrap()),
                server_mtu: None,
                groups: Vec::new(),
                restrictions: Vec::new(),
                applied: Default::default(),
            }),
        });
        meta.observe(true, 1_005);
        let stats = veilport_protocol::engine::EngineStats {
            received_bytes: 4096,
            sent_bytes: 2048,
            time_since_last_handshake: Duration::from_millis(12_900),
            estimated_loss: 0.25,
            estimated_round_trip_time: Duration::from_micros(31_700),
        };
        let info = connection_info_from(&meta, Some(&connected), Some(stats));
        assert_eq!(info.exit_ips, ["198.51.100.7", "2001:db8::7"]);
        assert_eq!(info.connected_since_unix, Some(1_005));
        assert_eq!(
            info.stats,
            Some(veilport_frontend_api::TrafficStats {
                rx_bytes: 4096,
                tx_bytes: 2048,
                last_handshake_age_secs: 12,
                rtt_ms: 31,
                loss_ratio: Some(0.25),
            })
        );
    }

    /// Slice 4: connected-since is stamped once on reaching Connected,
    /// kept while it stays Connected, and cleared when it leaves (an
    /// engine-internal reconnect restarts the clock).
    #[test]
    fn connected_since_is_stamped_once_and_cleared_on_leaving() {
        let meta = ConnectionMeta::new(test_server(), 0);
        meta.observe(false, 5);
        assert_eq!(meta.connected_since(), None);
        meta.observe(true, 10);
        meta.observe(true, 20);
        assert_eq!(meta.connected_since(), Some(10));
        meta.observe(false, 30);
        assert_eq!(meta.connected_since(), None);
        meta.observe(true, 40);
        assert_eq!(meta.connected_since(), Some(40));
    }

    /// The first-connected hook (the recents record) runs once, when
    /// the connection first reaches Connected: not while it only
    /// connects, and not again after an engine-internal reconnect.
    #[test]
    fn the_first_connected_hook_runs_once_on_reaching_connected() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let meta = ConnectionMeta::new(test_server(), 0).on_first_connected({
            let calls = Arc::clone(&calls);
            move |at| calls.lock().unwrap().push(at)
        });
        meta.observe(false, 5);
        assert!(calls.lock().unwrap().is_empty(), "not connected yet");
        meta.observe(true, 10);
        meta.observe(true, 20);
        meta.observe(false, 30);
        meta.observe(true, 40);
        assert_eq!(*calls.lock().unwrap(), [10]);
    }

    /// A status read stamps the clock from the engine state it shows:
    /// a card read before the pump's own stamp (the snapshot a client
    /// fetches on the Connected event) is never connected without a
    /// clock. A non-connected state clears it.
    #[test]
    fn a_status_read_stamps_connected_since_from_the_engine_state() {
        let meta = ConnectionMeta::new(test_server(), 1_000);
        let connected = vpn_state(EngineConnectionState::Connected {
            peer: peer(),
            agent: None,
        });
        let info = observed_connection_info(&meta, Some(&connected), None, 1_003);
        assert_eq!(info.connected_since_unix, Some(1_003));
        let again = observed_connection_info(&meta, Some(&connected), None, 1_009);
        assert_eq!(again.connected_since_unix, Some(1_003), "stamped once");
        let cycling = vpn_state(EngineConnectionState::Connecting {
            peer_ids: vec!["CH#1".into()],
            waiting_for_network: false,
        });
        let info = observed_connection_info(&meta, Some(&cycling), None, 1_010);
        assert_eq!(info.connected_since_unix, None);
        let unknown = observed_connection_info(&meta, None, None, 1_011);
        assert_eq!(unknown.connected_since_unix, None);
    }

    /// The loss estimate reaches the wire only as a finite ratio: NaN
    /// or infinity would serialize as `null` and fail every client's
    /// parse of the status reply.
    #[test]
    fn a_non_finite_loss_estimate_is_left_out() {
        let meta = ConnectionMeta::new(test_server(), 0);
        let stats = |loss| veilport_protocol::engine::EngineStats {
            received_bytes: 1,
            sent_bytes: 1,
            time_since_last_handshake: Duration::ZERO,
            estimated_loss: loss,
            estimated_round_trip_time: Duration::ZERO,
        };
        for (estimate, wire) in [
            (f32::NAN, None),
            (f32::INFINITY, None),
            (f32::NEG_INFINITY, None),
            (1.5, Some(1.0)),
            (-0.5, Some(0.0)),
            (0.25, Some(0.25)),
        ] {
            let info = connection_info_from(&meta, None, Some(stats(estimate)));
            let ratio = info.stats.expect("a sample").loss_ratio;
            assert_eq!(ratio, wire, "{estimate}");
            let json = serde_json::to_string(&info).unwrap();
            let back: veilport_frontend_api::ConnectionInfo =
                serde_json::from_str(&json).expect("the card parses back");
            assert_eq!(back.stats.unwrap().loss_ratio, wire);
        }
    }

    #[test]
    fn the_kill_switch_state_maps_posture_and_record() {
        use veilport_frontend_api::KillSwitchMode;
        for (posture, mode) in [
            (KillSwitchPosture::Off, KillSwitchMode::Off),
            (KillSwitchPosture::On, KillSwitchMode::On),
            (KillSwitchPosture::Permanent, KillSwitchMode::Permanent),
        ] {
            for installed in [false, true] {
                let state = kill_switch_state_from(posture, installed);
                assert_eq!(state.mode, mode);
                assert_eq!(state.engaged, installed);
            }
        }
    }

    /// The kill switch blocks exactly pvpnclient's local-service
    /// address, v4 AND v6, and never the client address itself.
    #[test]
    fn the_kill_switch_blocks_the_local_service_address() {
        let blocked = local_service_destinations();
        assert_eq!(
            blocked,
            vec![
                "10.2.0.3".parse::<std::net::IpAddr>().unwrap(),
                "2a07:b944::2:3".parse().unwrap(),
            ]
        );
    }

    /// The P1-1 claim semantics: the pump's engine-death arms claim
    /// the session ONLY from the lane entry whose connection slot is
    /// theirs (a reconnect may have replaced the entry — the
    /// replacement's session belongs to the replacement), and the
    /// claim is single-shot (the second claim finds the field empty).
    #[test]
    fn claim_session_takes_only_this_pumps_entry_once() {
        fn session_state(generation: u64) -> SessionState {
            SessionState {
                plan: veilport_net::tables::plan_tables(&Default::default()),
                installed_ops: Vec::new(),
                dns_evidence: None,
                dns_backend: veilport_net::dns::DnsBackend::ResolvConf,
                dns_mutated: false,
                generation: veilport_net::kill_switch::GenerationId(generation),
                kill_switch_armed: true,
            }
        }
        fn entry(session: Option<SessionState>) -> (ActiveLane, ConnectionSlot) {
            let slot: ConnectionSlot = Arc::new(Mutex::new(None));
            let pump = std::thread::spawn(|| ());
            (
                ActiveLane {
                    connection: Arc::clone(&slot),
                    pump,
                    session,
                    pf: Arc::new(PfCell::new(None)),
                    meta: Arc::new(ConnectionMeta::new(test_server(), 0)),
                },
                slot,
            )
        }
        let shared: SharedLane = Arc::new(Mutex::new(LaneState::default()));
        // OUR entry, with a session (only its slot is needed for the
        // ptr check against the replacement).
        let (_ours, our_slot) = entry(Some(session_state(7)));
        // A REPLACEMENT entry (different slot), with its own session.
        let (replacement, replacement_slot) = entry(Some(session_state(9)));
        shared.lock().unwrap().active = Some(replacement);
        let weak = Arc::downgrade(&shared);
        // Our slot is no longer the lane's entry: the claim yields
        // NOTHING (the replacement's session is not ours to take).
        assert!(
            claim_session(&our_slot, &weak).is_none(),
            "a replaced entry's session is not claimable by the old pump"
        );
        // Swap ourselves back in: the claim takes the session and
        // empties the field (single-shot).
        {
            let mut guard = shared.lock().unwrap();
            let retired = guard.active.take();
            if let Some(active) = retired {
                let _ = active.pump.join();
            }
        }
        drop(our_slot);
        let (ours, our_slot) = entry(Some(session_state(7)));
        shared.lock().unwrap().active = Some(ours);
        let claimed = claim_session(&our_slot, &weak).expect("our entry's session");
        assert_eq!(
            claimed.generation,
            veilport_net::kill_switch::GenerationId(7)
        );
        assert!(
            claim_session(&our_slot, &weak).is_none(),
            "the claim is single-shot"
        );
        // The replacement's slot never claimed: cleanup its thread.
        drop(replacement_slot);
    }

    fn session_state(generation: GenerationId) -> SessionState {
        SessionState {
            plan: veilport_net::tables::plan_tables(&Default::default()),
            installed_ops: Vec::new(),
            dns_evidence: None,
            dns_backend: veilport_net::dns::DnsBackend::ResolvConf,
            dns_mutated: false,
            generation,
            kill_switch_armed: true,
        }
    }

    /// A failed composition: the record follows the LIVE marker. Only
    /// a failure that left the generation this composition MINTED live
    /// (a post-send validation or netfilter error, a rollback that
    /// could not remove it) moves the record; a pre-send refusal, a
    /// rolled-back switch, or an unreadable table leaves it as it was.
    #[test]
    fn a_failed_composition_records_only_a_committed_switch() {
        use veilport_net::kill_switch::KillSwitchError;
        let runtime = test_runtime();
        let net = crate::netctx::test_context(&runtime, KillSwitchPosture::Permanent, None);
        let kept = net.next_generation();
        net.kill_switch.record_installed(kept);
        // Failures whose live table still carries the prior (or no
        // table): the record stands.
        let refused = net.next_generation();
        settle_compose(
            &net,
            refused,
            &Err(SessionError::KillSwitch(KillSwitchError::Lookalike)),
            || Ok(Some(kept)),
        );
        settle_compose(
            &net,
            refused,
            &Err(SessionError::Plan("no uplink".into())),
            || Ok(None),
        );
        // A PRE-send Validation refusal never committed: the live
        // marker is still the prior, so the record must not move.
        settle_compose(
            &net,
            refused,
            &Err(SessionError::KillSwitch(KillSwitchError::Validation(
                "zero mark".into(),
            ))),
            || Ok(Some(kept)),
        );
        // The live probe failing leaves the record alone.
        settle_compose(
            &net,
            refused,
            &Err(SessionError::KillSwitch(KillSwitchError::Netfilter(
                "dump".into(),
            ))),
            || Err(KillSwitchError::Netfilter("dump".into())),
        );
        assert_eq!(net.kill_switch.installed(), Some(kept));
        // POST-commit failures — validation, or a Netfilter error
        // from validate()/enforcement_probe() after batch.send() —
        // leave OUR minted generation live: the record follows it.
        let committed = net.next_generation();
        settle_compose(
            &net,
            committed,
            &Err(SessionError::KillSwitch(KillSwitchError::Netfilter(
                "SO_BINDTODEVICE: no such device".into(),
            ))),
            || Ok(Some(committed)),
        );
        assert_eq!(net.kill_switch.installed(), Some(committed));
        let validated = net.next_generation();
        settle_compose(
            &net,
            validated,
            &Err(SessionError::KillSwitch(KillSwitchError::Validation(
                "probe".into(),
            ))),
            || Ok(Some(validated)),
        );
        assert_eq!(net.kill_switch.installed(), Some(validated));
        // A route/DNS-phase failure whose rollback could not remove
        // the new switch also leaves it live.
        let stuck = net.next_generation();
        settle_compose(
            &net,
            stuck,
            &Err(SessionError::Plan("route commit".into())),
            || Ok(Some(stuck)),
        );
        assert_eq!(net.kill_switch.installed(), Some(stuck));
    }

    fn test_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime")
    }

    /// The bot round's P1: with `permanent`, the first teardown KEEPS
    /// the switch — and every LATER composition must still prove that
    /// preserved table as ours. The composition's prior is the
    /// daemon's record, not the (gone) session's: a None prior read
    /// the preserved marker as a lookalike and refused every connect
    /// after the first, traffic blocked for good.
    #[test]
    fn a_permanent_switch_stays_replaceable_after_its_session_ends() {
        use veilport_net::kill_switch::{ApplyDecision, decide_live};
        let runtime = test_runtime();
        let net = crate::netctx::test_context(&runtime, KillSwitchPosture::Permanent, None);
        // Connect #1: a fresh install (no table, no record).
        let first = session_inputs(&net, 7, "uplink0".to_owned());
        assert_eq!(first.prior_generation, None);
        settle_compose(
            &net,
            first.generation,
            &Ok(session_state(first.generation)),
            || unreachable!("a composed session never probes the live table"),
        );
        // Teardown in PERMANENT mode: the revert keeps the table.
        settle_revert(&net, first.generation, true);
        // Connect #2 (the owner reconnects, or a new connect): the
        // preserved table carries connect #1's marker.
        let second = session_inputs(&net, 7, "uplink0".to_owned());
        assert_eq!(
            second.prior_generation,
            Some(first.generation),
            "the preserved table's generation is the next prior"
        );
        assert_eq!(
            decide_live(Some(&[first.generation]), second.prior_generation),
            ApplyDecision::ReplaceOwned(first.generation),
            "the preserved switch is replaced, never refused as a lookalike"
        );
        assert_ne!(second.generation, first.generation);
    }

    /// Non-permanent: a successful revert REMOVED the switch, so the
    /// record clears (a later table with that marker is not ours);
    /// a FAILED revert may have left it, so the record stays.
    #[test]
    fn the_record_follows_the_revert_outcome() {
        let runtime = test_runtime();
        let net = crate::netctx::test_context(&runtime, KillSwitchPosture::On, None);
        let generation = net.next_generation();
        net.kill_switch.record_installed(generation);
        settle_revert(&net, generation, false);
        assert_eq!(
            net.kill_switch.installed(),
            Some(generation),
            "a failed revert may have left the switch — the record stays"
        );
        settle_revert(&net, generation, true);
        assert_eq!(
            net.kill_switch.installed(),
            None,
            "a removed switch comes off the record"
        );
    }

    /// The live-test regression (`kill_switch: off` armed the switch
    /// anyway): an OFF context hands the session an `Off` posture, and
    /// neither the compose nor the revert touches the ownership record
    /// — no switch was armed, so none is recorded, probed or removed.
    /// A record a former `permanent` posture left stands untouched.
    #[test]
    fn an_off_posture_never_arms_or_records_a_switch() {
        let runtime = test_runtime();
        let net = crate::netctx::test_context(&runtime, KillSwitchPosture::Off, None);
        let inputs = session_inputs(&net, 7, "uplink0".to_owned());
        assert_eq!(inputs.kill_switch, KillSwitchPosture::Off);
        let mut composed = session_state(inputs.generation);
        composed.kill_switch_armed = false;
        settle_compose(&net, inputs.generation, &Ok(composed), || {
            unreachable!("an off compose never probes the live table")
        });
        settle_compose(
            &net,
            inputs.generation,
            &Err(SessionError::Plan("route commit".into())),
            || unreachable!("an off compose never probes the live table"),
        );
        assert_eq!(net.kill_switch.installed(), None, "nothing recorded");
        settle_revert(&net, inputs.generation, true);
        assert_eq!(net.kill_switch.installed(), None);

        // A preserved record (a former permanent posture's table) is
        // not this posture's to drop.
        let preserved = net.next_generation();
        net.kill_switch.record_installed(preserved);
        settle_revert(&net, inputs.generation, true);
        assert_eq!(net.kill_switch.installed(), Some(preserved));
    }

    /// `on` and `permanent` keep their posture through to the session.
    #[test]
    fn on_and_permanent_contexts_arm_the_session() {
        let runtime = test_runtime();
        for posture in [KillSwitchPosture::On, KillSwitchPosture::Permanent] {
            let net = crate::netctx::test_context(&runtime, posture, None);
            assert_eq!(
                session_inputs(&net, 7, "uplink0".to_owned()).kill_switch,
                posture
            );
        }
    }

    /// Across a DAEMON RESTART: the record is persisted, so the first
    /// composition of a new process proves the preserved table.
    #[test]
    fn a_permanent_switch_stays_replaceable_across_a_restart() {
        let store = crate::netctx::test_state_store("connect-restart");
        let runtime = test_runtime();
        let before = crate::netctx::test_context(
            &runtime,
            KillSwitchPosture::Permanent,
            Some(store.clone()),
        );
        let installed = session_inputs(&before, 7, "uplink0".to_owned()).generation;
        before.kill_switch.record_installed(installed);
        settle_revert(&before, installed, true);
        drop(before);
        let after = crate::netctx::test_context(
            &runtime,
            KillSwitchPosture::Permanent,
            Some(store.clone()),
        );
        let inputs = session_inputs(&after, 7, "uplink0".to_owned());
        assert_eq!(inputs.prior_generation, Some(installed));
        let _ = std::fs::remove_dir_all(store.path().parent().expect("dir"));
    }

    #[test]
    fn owner_gate_refuses_second_uid_and_allows_owner() {
        assert_eq!(gate_owner(None, 1000), Ok(()));
        assert_eq!(gate_owner(Some(1000), 1000), Ok(()));
        assert_eq!(
            gate_owner(Some(1000), 1001),
            Err(LaneRefusal::NotOwner { owner: 1000 })
        );
    }

    #[test]
    fn disconnect_refuses_through_every_window() {
        // The round-38 arm: drain takes the lane with no transition
        // flag armed — between its take and the join the lane reads
        // empty and unowned, and the admission decision must refuse
        // (the empty-lane idempotent success is ONLY for a lane no
        // window owns).
        assert_eq!(
            disconnect_refusal(&LaneState::default(), true),
            Some(LaneRefusal::Draining)
        );
        // Administrator first: a reconnect already in flight when the
        // drain armed still refuses as Draining — the drain loop owns
        // what happens to that lane next.
        let reconnecting = LaneState {
            reconnecting: true,
            ..LaneState::default()
        };
        assert_eq!(
            disconnect_refusal(&reconnecting, true),
            Some(LaneRefusal::Draining)
        );
        assert_eq!(
            disconnect_refusal(&reconnecting, false),
            Some(LaneRefusal::Reconnecting)
        );
        let disconnecting = LaneState {
            disconnecting: true,
            ..LaneState::default()
        };
        assert_eq!(
            disconnect_refusal(&disconnecting, false),
            Some(LaneRefusal::Disconnecting)
        );
        assert_eq!(disconnect_refusal(&LaneState::default(), false), None);
    }

    #[test]
    fn drain_waits_out_windows_and_concurrent_teardowns() {
        // An idle lane takes immediately: nothing runs, nothing to
        // wait for.
        assert!(!drain_waits(&LaneState::default()));
        // The round-28 user windows still gate the take.
        let reconnecting = LaneState {
            reconnecting: true,
            ..LaneState::default()
        };
        let disconnecting = LaneState {
            disconnecting: true,
            ..LaneState::default()
        };
        assert!(drain_waits(&reconnecting));
        assert!(drain_waits(&disconnecting));
        // The round-38 serialization: another drain's teardown is in
        // progress — the second caller WAITS for its completion
        // instead of observing the taken lane as idle and returning
        // while the first pump/TUN teardown still runs.
        let draining_now = LaneState {
            drain_in_progress: true,
            ..LaneState::default()
        };
        assert!(drain_waits(&draining_now));
    }

    #[test]
    fn engine_states_map_onto_the_frontend_state_machine() {
        let disconnected = EngineVpnState {
            interface_up: false,
            interface_error: None,
            connection: EngineConnectionState::Disconnected { error: None },
        };
        let connecting = EngineVpnState {
            interface_up: true,
            interface_error: None,
            connection: EngineConnectionState::Connecting {
                peer_ids: Vec::new(),
                waiting_for_network: false,
            },
        };
        let to_agent = EngineVpnState {
            interface_up: true,
            interface_error: None,
            connection: EngineConnectionState::ConnectingToAgent {
                peer: veilport_protocol::engine::EnginePeerRef {
                    peer_id: "uk-42".to_owned(),
                    entry_ip: "185.159.158.1".parse().unwrap(),
                    protocol: veilport_protocol::engine::EngineTransport::WireGuardUdp,
                    port: 51820,
                },
                wait: None,
            },
        };
        let connected = EngineVpnState {
            interface_up: true,
            interface_error: None,
            connection: EngineConnectionState::Connected {
                peer: veilport_protocol::engine::EnginePeerRef {
                    peer_id: "uk-42".to_owned(),
                    entry_ip: "185.159.158.1".parse().unwrap(),
                    protocol: veilport_protocol::engine::EngineTransport::WireGuardUdp,
                    port: 51820,
                },
                agent: None,
            },
        };
        assert_eq!(map_vpn_state(&disconnected), VpnState::Disconnected);
        assert_eq!(map_vpn_state(&connecting), VpnState::Connecting);
        // Agent negotiation is still Connecting to the frontend —
        // Connected means the whole session (FR-29's honest surface).
        assert_eq!(map_vpn_state(&to_agent), VpnState::Connecting);
        assert_eq!(map_vpn_state(&connected), VpnState::Connected);
    }

    /// A PF cell whose worker holds a mapped, published lease.
    fn leased_cell() -> (
        Arc<crate::port_forward::tests::FakeEnv>,
        Arc<crate::port_forward::PfCell>,
    ) {
        use crate::port_forward::tests::{FakeEnv, Seen, cell, granted};
        use veilport_pf::nat_pmp::Protocol;
        let env = FakeEnv::with_answers(vec![granted(Protocol::Udp), granted(Protocol::Tcp)]);
        let pf = Arc::new(cell(&env));
        pf.sync(true);
        env.wait_for(|w| w.seen.contains(&Seen::Published(41234)));
        (env, pf)
    }

    /// M6 3b (the QA gate's P2): the user teardown (disconnect and
    /// reconnect's supersede, via finish_tear) RELEASES the mapping and
    /// finishes the worker before returning, and the cell is closed —
    /// the pump's next sync cannot restart it.
    #[test]
    fn finish_tear_releases_port_forwarding_and_closes_the_cell() {
        use crate::port_forward::tests::{Seen, release_request};
        use veilport_pf::nat_pmp::Protocol;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        let net = crate::netctx::test_context(&runtime, KillSwitchPosture::On, None);
        let (env, pf) = leased_cell();
        finish_tear(&net, None, None, std::thread::spawn(|| ()), &pf);
        let seen = env.seen();
        assert!(seen.contains(&release_request(Protocol::Udp)));
        assert!(seen.contains(&release_request(Protocol::Tcp)));
        assert_eq!(seen[seen.len() - 2..], [Seen::Cleared, Seen::Retired]);
        pf.sync(true);
        assert!(!pf.running(), "a torn-down lane's cell never restarts");
    }

    /// The drain path (ActiveLane::teardown) releases too.
    #[test]
    fn drain_teardown_releases_port_forwarding() {
        use crate::port_forward::tests::{Seen, release_request};
        use veilport_pf::nat_pmp::Protocol;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        let net = crate::netctx::test_context(&runtime, KillSwitchPosture::On, None);
        let (env, pf) = leased_cell();
        ActiveLane {
            connection: Arc::new(Mutex::new(None)),
            pump: std::thread::spawn(|| ()),
            session: None,
            pf: Arc::clone(&pf),
            meta: Arc::new(ConnectionMeta::new(test_server(), 0)),
        }
        .teardown(&net);
        let seen = env.seen();
        assert!(seen.contains(&release_request(Protocol::Udp)));
        assert_eq!(seen[seen.len() - 2..], [Seen::Cleared, Seen::Retired]);
        assert!(!pf.running());
    }

    /// The pump's engine-death call sites (the M6 3c track item), driven
    /// through the REAL pump with a scripted connection: every arm closes
    /// the NAT-PMP worker WITHOUT a release (the tunnel is gone) and
    /// BEFORE the engine disconnect.
    mod pump_arms {
        use super::*;
        use crate::port_forward::tests::{FakeEnv, Seen, granted};
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::mpsc;
        use veilport_core::state::EventSinkFn;
        use veilport_pf::nat_pmp::Protocol;
        use veilport_protocol::engine::{
            EngineAgentInfo, EngineAgentSettings, EnginePeerRef, EngineTransport,
        };
        use veilport_store::config::SystemConfig;

        struct ScriptedConnection {
            events: mpsc::Receiver<EngineEvent>,
            latest: Arc<Mutex<Option<EngineVpnState>>>,
            critical: Arc<Mutex<Vec<EngineEvent>>>,
            env: Arc<FakeEnv>,
            provided: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl crate::fork::AcceptsForkSelector for ScriptedConnection {
            fn provide_fork_selector(&self, _selector: &veilport_protocol::EngineForkSelector) {
                self.provided.fetch_add(1, Ordering::SeqCst);
            }
        }

        impl PumpConnection for ScriptedConnection {
            fn events(&mut self) -> &mut mpsc::Receiver<EngineEvent> {
                &mut self.events
            }
            fn latest_state(&self) -> Option<EngineVpnState> {
                self.latest.lock().unwrap().clone()
            }
            fn take_critical_events(&self) -> Vec<EngineEvent> {
                std::mem::take(&mut *self.critical.lock().unwrap())
            }
            fn dropped_states(&self) -> u64 {
                0
            }
            fn disconnect(self) {
                self.env.note(Seen::EngineDisconnected);
            }
        }

        /// Connected with port forwarding APPLIED by the agent.
        fn connected_with_pf() -> EngineVpnState {
            EngineVpnState {
                interface_up: true,
                interface_error: None,
                connection: EngineConnectionState::Connected {
                    peer: EnginePeerRef {
                        peer_id: "GB#1".into(),
                        entry_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                        protocol: EngineTransport::WireGuardUdp,
                        port: 51820,
                    },
                    agent: Some(EngineAgentInfo {
                        server_exit_v4: None,
                        server_exit_v6: None,
                        server_mtu: None,
                        groups: Vec::new(),
                        restrictions: Vec::new(),
                        applied: EngineAgentSettings {
                            port_forwarding: Some(true),
                            ..Default::default()
                        },
                    }),
                },
            }
        }

        struct Rig {
            env: Arc<FakeEnv>,
            pf: PfCell,
            slot: Slot<ScriptedConnection>,
            events: Option<mpsc::Sender<EngineEvent>>,
            critical: Arc<Mutex<Vec<EngineEvent>>>,
            core: CoreState,
            forks: Arc<ForkBroker>,
            provided: Arc<std::sync::atomic::AtomicUsize>,
        }

        /// A fork source that always mints a selector.
        struct AlwaysForks;

        impl crate::fork::ForkSource for AlwaysForks {
            fn fork(
                &self,
            ) -> Result<veilport_protocol::EngineForkSelector, crate::fork::ForkFailure>
            {
                Ok(veilport_protocol::EngineForkSelector::new(
                    "selector".into(),
                    Vec::new(),
                ))
            }
        }

        /// A scripted connection reporting Connected-with-PF, its pump's
        /// cell, and a leased worker (the pump started it).
        fn rig() -> Rig {
            let env = FakeEnv::with_answers(vec![granted(Protocol::Udp), granted(Protocol::Tcp)]);
            let (events, rx) = mpsc::channel();
            let latest = Arc::new(Mutex::new(Some(connected_with_pf())));
            let critical = Arc::new(Mutex::new(Vec::new()));
            let provided = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let slot = Arc::new(Mutex::new(Some(ScriptedConnection {
                events: rx,
                latest,
                critical: Arc::clone(&critical),
                env: Arc::clone(&env),
                provided: Arc::clone(&provided),
            })));
            let forks = Arc::new(ForkBroker::default());
            forks.install(Arc::new(AlwaysForks));
            let core = CoreState::new(
                "pump-arms",
                Arc::new(SystemConfig::default()),
                Arc::new(EventSinkFn(|_| {})),
            );
            Rig {
                pf: crate::port_forward::tests::cell(&env),
                env,
                slot,
                events: Some(events),
                critical,
                core,
                forks,
                provided,
            }
        }

        /// Runs the real pump until it exits. `trigger` fires once the
        /// pump has started (and published) the worker; it gets the
        /// engine's event sender and the recovery slot, and returns the
        /// sender to keep alive (`None`: the engine is dead).
        fn run_pump(
            rig: &mut Rig,
            lane: &std::sync::Weak<Mutex<LaneState>>,
            trigger: impl FnOnce(
                mpsc::Sender<EngineEvent>,
                &Mutex<Vec<EngineEvent>>,
            ) -> Option<mpsc::Sender<EngineEvent>>,
        ) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("test runtime");
            let net = crate::netctx::test_context(&runtime, KillSwitchPosture::On, None);
            let sender = rig.events.take().expect("events");
            sender
                .send(EngineEvent::State(connected_with_pf()))
                .unwrap();
            let Rig {
                env,
                pf,
                slot,
                critical,
                core,
                forks,
                ..
            } = &*rig;
            let ticket = forks.ticket();
            let meta = ConnectionMeta::new(test_server(), 0);
            std::thread::scope(|scope| {
                let pump = scope.spawn(|| pump_events(slot, lane, core, &net, pf, &ticket, &meta));
                env.wait_for(|w| w.seen.contains(&Seen::Published(41234)));
                let _alive = trigger(sender, critical);
                pump.join().expect("the pump exits");
            });
        }

        /// The closing tail: unpublished, cleared, retired — THEN the
        /// engine disconnect; no release was ever sent.
        fn assert_closed_without_release(rig: &Rig) {
            let seen = rig.env.seen();
            assert!(
                !seen
                    .iter()
                    .any(|s| matches!(s, Seen::Sent(bytes) if bytes[8..12] == [0, 0, 0, 0])),
                "no NAT-PMP release on a dead tunnel: {seen:?}"
            );
            assert_eq!(
                seen[seen.len() - 4..],
                [
                    Seen::Unpublished,
                    Seen::Cleared,
                    Seen::Retired,
                    Seen::EngineDisconnected
                ],
                "the worker closes before the engine disconnect"
            );
            assert!(!rig.pf.running());
            assert!(
                rig.slot.lock().unwrap().is_none(),
                "the pump claimed the connection"
            );
        }

        #[test]
        fn engine_death_closes_port_forwarding_without_a_release() {
            let mut rig = rig();
            let lane = Arc::new(Mutex::new(LaneState::default()));
            // The engine dies: its event channel disconnects.
            run_pump(&mut rig, &Arc::downgrade(&lane), |sender, _| {
                drop(sender);
                None
            });
            assert_closed_without_release(&rig);
            assert_eq!(rig.core.state().vpn_state, VpnState::Disconnected);
        }

        #[test]
        fn a_delivered_certificate_fatal_closes_port_forwarding_without_a_release() {
            let mut rig = rig();
            let lane = Arc::new(Mutex::new(LaneState::default()));
            run_pump(&mut rig, &Arc::downgrade(&lane), |sender, _| {
                sender.send(EngineEvent::CertificateFatal).unwrap();
                Some(sender)
            });
            assert_closed_without_release(&rig);
            assert_eq!(rig.core.state().vpn_state, VpnState::Disconnected);
        }

        #[test]
        fn a_retained_certificate_fatal_closes_port_forwarding_without_a_release() {
            let mut rig = rig();
            let lane = Arc::new(Mutex::new(LaneState::default()));
            // Dropped by a full queue: only the recovery slot carries it
            // (surfaced by the quiet-cadence reconcile).
            run_pump(&mut rig, &Arc::downgrade(&lane), |sender, critical| {
                critical.lock().unwrap().push(EngineEvent::CertificateFatal);
                Some(sender)
            });
            assert_closed_without_release(&rig);
        }

        #[test]
        fn a_dropped_lane_closes_port_forwarding_without_a_release() {
            let mut rig = rig();
            let lane = Arc::new(Mutex::new(LaneState::default()));
            let weak = Arc::downgrade(&lane);
            // The lane goes away under a live connection: the quiet
            // cadence notices and exits, taking the connection along.
            run_pump(&mut rig, &weak, move |sender, _| {
                drop(lane);
                Some(sender)
            });
            assert_closed_without_release(&rig);
        }

        /// Waits (bounded) until the connection got `count` selectors.
        fn wait_for_selectors(provided: &std::sync::atomic::AtomicUsize, count: usize) {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while provided.load(Ordering::SeqCst) < count {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the selector never reached the connection"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        /// M6 S3: a delivered ForkSelectorNeeded is answered with a
        /// selector handed to the live connection.
        #[test]
        fn a_delivered_fork_request_hands_the_connection_a_selector() {
            let mut rig = rig();
            let lane = Arc::new(Mutex::new(LaneState::default()));
            let provided = Arc::clone(&rig.provided);
            run_pump(&mut rig, &Arc::downgrade(&lane), move |sender, _| {
                sender.send(EngineEvent::ForkSelectorNeeded).unwrap();
                wait_for_selectors(&provided, 1);
                drop(sender);
                None
            });
            assert_eq!(rig.provided.load(Ordering::SeqCst), 1);
        }

        /// M6 S3: a RETAINED credential-invalid ApiError (dropped by a
        /// full queue) is answered the same way — ProTUN's contract
        /// for a dead engine refresh token is a new fork selector.
        #[test]
        fn a_retained_credential_invalid_error_hands_the_connection_a_selector() {
            let mut rig = rig();
            let lane = Arc::new(Mutex::new(LaneState::default()));
            let provided = Arc::clone(&rig.provided);
            run_pump(&mut rig, &Arc::downgrade(&lane), move |sender, critical| {
                critical.lock().unwrap().push(EngineEvent::ApiError {
                    endpoint: veilport_protocol::engine::EngineApiEndpoint::Auth,
                    http_code: Some(401),
                    refresh_token_invalid: true,
                });
                wait_for_selectors(&provided, 1);
                drop(sender);
                None
            });
            assert_eq!(rig.provided.load(Ordering::SeqCst), 1);
        }
    }

    /// A RETIRED slot (teardown took the connection) is skipped by the
    /// pump's sync: the teardown owns the cell — the pump neither stops
    /// nor starts the worker behind its back.
    #[test]
    fn the_pump_sync_skips_a_retired_slot() {
        let (env, pf) = leased_cell();
        let retired: ConnectionSlot = Arc::new(Mutex::new(None));
        sync_port_forwarding(&retired, &pf);
        assert!(pf.running(), "a retired slot is not a reason to stop");
        pf.close(false);
        assert!(!env.seen().is_empty());
    }
}
