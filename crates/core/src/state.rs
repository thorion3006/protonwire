//! Daemon state machine and request dispatch.
//!
//! Milestone 1 scope: state snapshots, ping, sequencing of events, and typed
//! refusals for the connection lifecycle. The ProTUN-backed engine, selection
//! policies, and feature reconciliation attach here in later milestones
//! behind the adapter traits living in their own crates.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use veilport_frontend_api::{
    DaemonState, Event, EventEnvelope, ForwardedPortState, NetworkIntegration, NoticeLevel,
    PROTOCOL_VERSION, Request, RequestResult, RpcError, VpnState,
};
use veilport_store::config::SystemConfig;

use crate::error::CoreError;

/// Where core publishes sequenced events. The daemon supplies an
/// implementation backed by the IPC event bus.
pub trait EventSink: Send + Sync {
    /// Publishes one already-sequenced event.
    fn publish(&self, event: EventEnvelope);
}

/// An [`EventSink`] built from a function.
pub struct EventSinkFn<F: Fn(EventEnvelope) + Send + Sync>(pub F);

impl<F: Fn(EventEnvelope) + Send + Sync> EventSink for EventSinkFn<F> {
    fn publish(&self, event: EventEnvelope) {
        (self.0)(event)
    }
}

/// The authoritative daemon state machine.
///
/// All mutation goes through methods on this type so every observer sees a
/// consistent, sequenced view.
pub struct DaemonCore {
    version: String,
    config: Arc<SystemConfig>,
    seq: AtomicU64,
    sink: Arc<dyn EventSink>,
    inner: std::sync::Mutex<CoreInner>,
}

struct CoreInner {
    vpn_state: VpnState,
    active_owner_uid: Option<u32>,
    forwarded_port: Option<ForwardedPortState>,
    /// The forwarded-port reporter generation: only the CURRENT
    /// generation's reports land (a worker abandoned after a bounded
    /// stop can never overwrite its successor's status).
    pf_epoch: u64,
}

impl DaemonCore {
    /// Creates the core in the disconnected state.
    pub fn new(
        version: impl Into<String>,
        config: Arc<SystemConfig>,
        sink: Arc<dyn EventSink>,
    ) -> Self {
        Self {
            version: version.into(),
            config,
            seq: AtomicU64::new(0),
            sink,
            inner: std::sync::Mutex::new(CoreInner {
                vpn_state: VpnState::Disconnected,
                active_owner_uid: None,
                forwarded_port: None,
                pf_epoch: 0,
            }),
        }
    }

    /// The daemon build version.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The loaded and validated system configuration.
    pub fn config(&self) -> &Arc<SystemConfig> {
        &self.config
    }

    /// Sequence number of the newest event emitted so far.
    pub fn latest_event_seq(&self) -> u64 {
        self.seq.load(Ordering::SeqCst)
    }

    /// Full-state snapshot for `GetState`.
    pub fn state(&self) -> DaemonState {
        let inner = self.inner.lock().expect("core lock");
        // Stamped under the same lock emitters hold across mutation,
        // sequence allocation, and publication: the sequence reads back
        // exactly the set of events whose effects this snapshot reflects,
        // so a client can advance its resync cursor to it coherently
        // (Codex PR review round 2, finding 1).
        let latest_event_seq = self.seq.load(Ordering::SeqCst);
        DaemonState {
            protocol_version: PROTOCOL_VERSION,
            daemon_version: self.version.clone(),
            vpn_state: inner.vpn_state,
            network_integration: self.config.daemon.network_integration.into(),
            active_owner_uid: inner.active_owner_uid,
            latest_event_seq: Some(latest_event_seq),
            // The lane overlays this at the daemon boundary (core
            // cannot see the connection's reconciliation ledger).
            features: None,
            forwarded_port: inner.forwarded_port.clone(),
            // The lane overlays this too (the connection's latest state).
            agent_wait: None,
            // The lane overlays both (the connection's details and the
            // host's kill switch live there, not in core).
            connection: None,
            kill_switch: None,
        }
    }

    /// Executes one authenticated request (after IPC-level authorization).
    ///
    /// `_peer_uid` is the authenticated requesting UID; per-UID ownership
    /// enforcement keys off it once the Milestone 4 engine records real
    /// connection owners.
    pub fn handle_request(
        &self,
        _peer_uid: u32,
        request: Request,
    ) -> Result<RequestResult, RpcError> {
        match request {
            Request::Ping { nonce } => Ok(RequestResult::Pong { nonce }),
            Request::GetState => Ok(RequestResult::State {
                state: self.state(),
            }),
            Request::Connect { .. } => {
                // M6: the DAEMON intercepts Connect before delegation
                // (selection → catalog join → the connection lane,
                // which composes engine ∘ net session and records the
                // owner only after a confirmed start). This arm is the
                // DEFENSIVE refusal for a future dispatch path that
                // bypasses the handler — core never guesses a tunnel.
                Err(CoreError::Internal(
                    "connect must be handled by the daemon's connection lane".into(),
                )
                .into_rpc())
            }
            Request::Disconnect => {
                // Same shape: the lane's teardown owns it; core never
                // fabricates a disconnect over a lane it cannot see.
                Err(CoreError::Internal(
                    "disconnect must be handled by the daemon's connection lane".into(),
                )
                .into_rpc())
            }
            Request::Shutdown => {
                // Intercepted by the daemon (admin-gated) before reaching core.
                Err(CoreError::Internal("shutdown must be handled by the daemon".into()).into_rpc())
            }
            // M2 S9: the servers/account/credential surface is owned by
            // the daemon handler, which intercepts every one of those
            // methods before delegation — core never sees them. This
            // arm is the defensive refusal if one ever slips through
            // (the S9 unit could not add wire variants without breaking
            // this match; the wildcard trades a compile error for a
            // typed refusal, and the M4 engine transition — which owns
            // the next surface growth — is where this dispatch is
            // revisited).
            _ => Err(
                CoreError::Internal("this request surface is handled by the daemon".into())
                    .into_rpc(),
            ),
        }
    }

    /// Transitions the VPN state, sequencing and publishing the event.
    ///
    /// Mutation, sequence allocation, and publication all happen under one
    /// hold of the state lock: concurrent emitters serialize there, so the
    /// order events reach the sink always matches their sequence numbers
    /// and `from`/`to` stay coherent (rust-review finding 2 — publishing
    /// after unlock allowed inversions that broke the monotonic-`seq`
    /// contract the client resync logic relies on).
    pub fn set_vpn_state(&self, to: VpnState) {
        let mut inner = self.inner.lock().expect("core lock");
        let from = inner.vpn_state;
        if from == to {
            return;
        }
        inner.vpn_state = to;
        self.emit_locked(Event::StateChanged { from, to }, &mut inner);
    }

    /// Starts a new forwarded-port reporter generation (one per worker)
    /// and returns its token. Any status a previous generation left is
    /// cleared (emitting the loss when it carried a port).
    pub fn begin_forwarded_port(&self) -> u64 {
        let mut inner = self.inner.lock().expect("core lock");
        inner.pf_epoch += 1;
        self.replace_forwarded_port_locked(None, &mut inner);
        inner.pf_epoch
    }

    /// Ends generation `epoch`: when it is still current, its status is
    /// cleared and every later report it makes is ignored. A no-op for a
    /// superseded generation.
    pub fn retire_forwarded_port(&self, epoch: u64) {
        let mut inner = self.inner.lock().expect("core lock");
        if inner.pf_epoch == epoch {
            inner.pf_epoch += 1;
            self.replace_forwarded_port_locked(None, &mut inner);
        }
    }

    /// Records generation `epoch`'s forwarded-port lease status (FR-92)
    /// and, when the forwarded PORT changed (assigned, changed, or lost),
    /// emits [`Event::ForwardedPortChanged`] (FR-93) — status and event
    /// under one lock hold, so a snapshot's `latest_event_seq` covers
    /// exactly the port it shows. Phase/deadline-only updates emit
    /// nothing; a superseded generation's report is ignored.
    pub fn set_forwarded_port(&self, epoch: u64, status: Option<ForwardedPortState>) {
        let mut inner = self.inner.lock().expect("core lock");
        if inner.pf_epoch == epoch {
            self.replace_forwarded_port_locked(status, &mut inner);
        }
    }

    fn replace_forwarded_port_locked(
        &self,
        status: Option<ForwardedPortState>,
        inner: &mut std::sync::MutexGuard<'_, CoreInner>,
    ) {
        let before = inner.forwarded_port.as_ref().and_then(|s| s.port);
        let after = status.as_ref().and_then(|s| s.port);
        inner.forwarded_port = status;
        if before != after {
            self.emit_locked(
                Event::ForwardedPortChanged {
                    available: after.is_some(),
                },
                inner,
            );
        }
    }

    /// Publishes a notice.
    pub fn notice(&self, level: NoticeLevel, message: impl Into<String>) {
        let mut inner = self.inner.lock().expect("core lock");
        self.emit_locked(
            Event::Notice {
                level,
                message: message.into(),
            },
            &mut inner,
        );
    }

    /// The configured network integration mode as exposed in status.
    pub fn network_integration(&self) -> NetworkIntegration {
        self.config.daemon.network_integration.into()
    }

    /// Allocates the next sequence number and publishes. The `_proof`
    /// guard parameter makes the single-lock hold a compile-time property:
    /// every emitter holds `inner` across allocation and publication.
    fn emit_locked(&self, event: Event, _proof: &mut std::sync::MutexGuard<'_, CoreInner>) {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.sink.publish(EventEnvelope { seq, event });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn core() -> (DaemonCore, Arc<Mutex<Vec<EventEnvelope>>>) {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let recorded = Arc::clone(&recorded);
            Arc::new(EventSinkFn(move |env| recorded.lock().unwrap().push(env)))
        };
        let config = Arc::new(SystemConfig::default());
        (DaemonCore::new("0.1.0-test", config, sink), recorded)
    }

    #[test]
    fn starts_disconnected_and_sequences_events() {
        let (core, recorded) = core();
        assert_eq!(core.state().vpn_state, VpnState::Disconnected);
        assert_eq!(core.latest_event_seq(), 0);

        core.set_vpn_state(VpnState::Connecting);
        core.set_vpn_state(VpnState::Connecting); // no-op, no event
        core.notice(NoticeLevel::Info, "hello");

        let events = recorded.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].seq, 1);
        assert!(matches!(events[0].event, Event::StateChanged { .. }));
        assert_eq!(events[1].seq, 2);
    }

    /// M6 3b (FR-92/93): the lease status lands in the snapshot on
    /// every report, but the event fires only when the PORT changes
    /// (assigned, changed, lost) — renewal and phase churn are silent —
    /// and the snapshot's stamp covers it under the same lock.
    #[test]
    fn forwarded_port_events_fire_on_port_changes_only() {
        use veilport_frontend_api::ForwardedPortPhase;
        let lease = |phase, port| ForwardedPortState {
            phase,
            port,
            renew_at_unix: None,
            expires_at_unix: None,
            failures: 0,
        };
        let (core, recorded) = core();
        let epoch = core.begin_forwarded_port();
        core.set_forwarded_port(epoch, Some(lease(ForwardedPortPhase::Requesting, None)));
        assert!(recorded.lock().unwrap().is_empty(), "no port, no signal");
        assert_eq!(
            core.state().forwarded_port.map(|s| s.phase),
            Some(ForwardedPortPhase::Requesting)
        );
        core.set_forwarded_port(epoch, Some(lease(ForwardedPortPhase::Active, Some(41234))));
        core.set_forwarded_port(
            epoch,
            Some(lease(ForwardedPortPhase::Expiring, Some(41234))),
        );
        core.set_forwarded_port(epoch, Some(lease(ForwardedPortPhase::Active, Some(50000))));
        core.set_forwarded_port(epoch, None);
        let events: Vec<_> = recorded
            .lock()
            .unwrap()
            .iter()
            .map(|env| match env.event {
                Event::ForwardedPortChanged { available } => available,
                ref other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(events, vec![true, true, false], "assigned, changed, lost");
        let snapshot = core.state();
        assert_eq!(snapshot.forwarded_port, None);
        assert_eq!(snapshot.latest_event_seq, Some(3));
    }

    /// M6 3c (the bounded worker stop): a RETIRED or superseded
    /// generation's reports never land — an abandoned worker cannot
    /// overwrite its successor's status, and retiring clears what the
    /// retired generation left (emitting the loss).
    #[test]
    fn a_superseded_forwarded_port_generation_is_ignored() {
        use veilport_frontend_api::ForwardedPortPhase;
        let active = |port| ForwardedPortState {
            phase: ForwardedPortPhase::Active,
            port: Some(port),
            renew_at_unix: None,
            expires_at_unix: None,
            failures: 0,
        };
        let (core, recorded) = core();
        let old = core.begin_forwarded_port();
        core.set_forwarded_port(old, Some(active(41234)));
        core.retire_forwarded_port(old);
        assert_eq!(core.state().forwarded_port, None, "retiring clears");
        core.set_forwarded_port(old, Some(active(41234)));
        assert_eq!(
            core.state().forwarded_port,
            None,
            "a retired report is ignored"
        );

        let new = core.begin_forwarded_port();
        core.set_forwarded_port(new, Some(active(50000)));
        core.set_forwarded_port(old, None);
        core.retire_forwarded_port(old);
        assert_eq!(
            core.state().forwarded_port.and_then(|s| s.port),
            Some(50000),
            "the stale generation cannot clear its successor"
        );
        let signals: Vec<_> = recorded
            .lock()
            .unwrap()
            .iter()
            .map(|env| matches!(env.event, Event::ForwardedPortChanged { available: true }))
            .collect();
        assert_eq!(signals, vec![true, false, true]);
    }

    /// Codex PR review round 2, finding 1: the snapshot carries the sequence
    /// it reflects, so the SDK can pair `GetState` with its cursor instead
    /// of guessing from the gap event that triggered the resync.
    #[test]
    fn snapshot_stamps_the_sequence_it_reflects() {
        let (core, _) = core();
        assert_eq!(core.state().latest_event_seq, Some(0));
        core.notice(NoticeLevel::Info, "one");
        core.notice(NoticeLevel::Info, "two");
        assert_eq!(core.state().latest_event_seq, Some(2));
        core.set_vpn_state(VpnState::Connecting);
        assert_eq!(core.state().latest_event_seq, Some(3));
    }

    /// QA mutation gap (item G2): the snapshot stamp is read under the
    /// emitter lock, so a snapshot can never complete against a
    /// half-finished publication — it either predates the event entirely
    /// or reflects it (fields AND sequence) together. The EventSinkFn seam
    /// makes the interleaving deterministic: the emitter parks mid-publish
    /// while holding the state lock, and state() must queue behind it.
    ///
    /// Mutation-analysis note: a bare "read the atomic outside the lock"
    /// mutation is NOT distinguishable through this seam — because
    /// `emit_locked` allocates the sequence under the same lock that
    /// guards the fields, the field reads force state() to wait for the
    /// emitter regardless, and an unlocked read can only ever produce a
    /// stamp that LAGS the fields (never one that leads them), in a
    /// window no deterministic test can widen. What this test pins is the
    /// serialization the locked read is part of: no snapshot observes a
    /// sequence number whose event is still inside the sink.
    #[test]
    fn snapshot_stamp_waits_for_an_inflight_publication() {
        use std::sync::mpsc;

        let recorded = Arc::new(Mutex::new(Vec::new()));
        let (publish_started_tx, publish_started_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        // Channel endpoints are Send but not Sync; the sink closure must be
        // both, so each endpoint rides inside a Mutex.
        let publish_started_tx = Mutex::new(publish_started_tx);
        let release_rx = Mutex::new(release_rx);
        let sink = {
            let recorded = Arc::clone(&recorded);
            EventSinkFn(move |env| {
                recorded.lock().unwrap().push(env);
                // Signal, then park: the emitter holds the state lock here.
                let _ = publish_started_tx.lock().unwrap().send(());
                let _ = release_rx.lock().unwrap().recv();
            })
        };
        let core = Arc::new(DaemonCore::new(
            "0.1.0-test",
            Arc::new(SystemConfig::default()),
            Arc::new(sink),
        ));

        let emitter = {
            let core = Arc::clone(&core);
            std::thread::spawn(move || core.notice(NoticeLevel::Info, "in flight"))
        };
        assert!(
            publish_started_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .is_ok(),
            "emitter must reach the sink"
        );

        // Sequence 1 is allocated but NOT yet published (the sink is
        // parked). state() must block on the emitter's lock instead of
        // handing out a snapshot stamped Some(1).
        let snapshot = {
            let core = Arc::clone(&core);
            std::thread::spawn(move || core.state())
        };
        for _ in 0..8 {
            assert!(
                !snapshot.is_finished(),
                "state() observed the sequence of an unpublished event — \
                 the stamp is read outside the emitter lock"
            );
            std::thread::sleep(std::time::Duration::from_millis(15));
        }

        // Let the publication finish; now the stamp legitimately reads 1.
        release_tx.send(()).unwrap();
        let state = snapshot.join().unwrap();
        assert_eq!(state.latest_event_seq, Some(1));
        assert_eq!(recorded.lock().unwrap().len(), 1);
        emitter.join().unwrap();
    }

    /// Regression (rust-review finding 2): with several threads emitting
    /// concurrently, publication order must always match sequence order —
    /// an inversion makes clients see a fake gap and rewind their cursor.
    #[test]
    fn concurrent_emissions_publish_in_sequence_order() {
        let (core, recorded) = core();
        let core = Arc::new(core);
        let threads: Vec<_> = (0..4)
            .map(|t| {
                let core = Arc::clone(&core);
                std::thread::spawn(move || {
                    for i in 0..250 {
                        if (t + i) % 3 == 0 {
                            core.notice(NoticeLevel::Info, "tick");
                        } else {
                            core.set_vpn_state(VpnState::Connecting);
                            core.set_vpn_state(VpnState::Disconnecting);
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let events = recorded.lock().unwrap();
        assert!(!events.is_empty());
        for pair in events.windows(2) {
            assert!(
                pair[0].seq < pair[1].seq,
                "publish order inverted: seq {} was published after seq {}",
                pair[1].seq,
                pair[0].seq
            );
        }
    }

    #[test]
    fn connect_refused_without_committing_owner_state() {
        let (core, _) = core();
        let err = core
            .handle_request(
                1000,
                Request::Connect {
                    target: veilport_frontend_api::ConnectTarget::Fastest,
                    modifiers: None,
                },
            )
            .unwrap_err();
        // M6: core's arm is the defensive Internal refusal (the
        // daemon's lane owns Connect); the CONTRACT under test — no
        // owner state committed on a refusal — is unchanged.
        assert_eq!(err.code, veilport_frontend_api::RpcErrorCode::Internal);
        // No owner was recorded: a failed request must not squat the
        // host-global owner slot (any subsequent user is equally free to
        // request, and status shows no owner).
        assert_eq!(core.state().active_owner_uid, None);
        let err = core
            .handle_request(
                2000,
                Request::Connect {
                    target: veilport_frontend_api::ConnectTarget::Fastest,
                    modifiers: None,
                },
            )
            .unwrap_err();
        assert_eq!(err.code, veilport_frontend_api::RpcErrorCode::Internal);
    }

    #[test]
    fn ping_and_state_answer() {
        let (core, _) = core();
        match core
            .handle_request(0, Request::Ping { nonce: "x".into() })
            .unwrap()
        {
            RequestResult::Pong { nonce } => assert_eq!(nonce, "x"),
            other => panic!("unexpected: {other:?}"),
        }
        assert!(matches!(
            core.handle_request(0, Request::GetState).unwrap(),
            RequestResult::State { .. }
        ));
    }
}
