//! IT-34 (M6 3c), the daemon half: the PRODUCTION worker environment
//! (`ProductionPfEnv` — the TUN-pinned gateway socket at the daemon's
//! `10.2.0.1:5351`, the core as status + FR-93 event sink) driven through
//! a connection's `PfCell` against the in-namespace gateway double:
//! - Connected-with-PF → the pair maps, the core reports Active with the
//!   port and emits the bare `available` signal;
//! - the user teardown (`close(true)`) RELEASES both mappings over the
//!   pinned socket, then clears the status;
//! - the tunnel vanishing mid-lease (engine death) fails closed: renewals
//!   cannot leave through the uplink, the lease expires to Lost, and the
//!   tunnel-down stop (`close(false)`) sends no release.
//!
//! Runs under `cargo xtask netns-it`; skips elsewhere. The FR-94A file is
//! out of scope here (`owner: None` — the pf crate's `it_publish` proves
//! the walk).

#[path = "../../../crates/port-forwarding/tests/support/mod.rs"]
mod support;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use protonwire_core::state::{DaemonCore, EventSinkFn};
use protonwire_daemon::port_forward::{GATEWAY, PfCell, PfEnv, ProductionPfEnv};
use protonwire_frontend_api::{Event, EventEnvelope, ForwardedPortPhase, ForwardedPortState};
use protonwire_net::netns;
use protonwire_store::config::SystemConfig;
use support::{FIRST_PORT, Responder, Topology};

type Recorded = Arc<Mutex<Vec<EventEnvelope>>>;

fn core() -> (Arc<DaemonCore>, Recorded) {
    let recorded: Recorded = Arc::default();
    let sink = {
        let recorded = Arc::clone(&recorded);
        Arc::new(EventSinkFn(move |env| recorded.lock().unwrap().push(env)))
    };
    let core = DaemonCore::new("it-34", Arc::new(SystemConfig::default()), sink);
    (Arc::new(core), recorded)
}

fn cell(core: &Arc<DaemonCore>, tun: &str) -> PfCell {
    PfCell::new(Some(Arc::new(ProductionPfEnv {
        owner: None,
        tun_ifname: tun.to_owned(),
        core: Arc::clone(core),
    }) as Arc<dyn PfEnv>))
}

/// Waits (bounded) until the core's lease status satisfies `pred`.
fn wait_status(core: &DaemonCore, what: &str, pred: impl Fn(Option<&ForwardedPortState>) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !pred(core.state().forwarded_port.as_ref()) {
        assert!(Instant::now() < deadline, "status: {what} not reached");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn signals(recorded: &Recorded) -> Vec<bool> {
    recorded
        .lock()
        .unwrap()
        .iter()
        .filter_map(|env| match env.event {
            Event::ForwardedPortChanged { available } => Some(available),
            _ => None,
        })
        .collect()
}

#[test]
fn it34_the_daemon_worker_maps_reports_and_releases_over_the_pinned_tunnel() {
    if !netns::gate("IT-34 daemon PF worker") {
        return;
    }
    assert_eq!(
        GATEWAY,
        support::gateway(),
        "the IT serves the daemon's gateway"
    );
    let topology = Topology::up("pw-tun2", "pw-up2");
    let responder = Responder::start(60);
    let (core, recorded) = core();
    let pf = cell(&core, &topology.tun);

    pf.sync(true);
    wait_status(&core, "Active", |s| {
        s.is_some_and(|s| s.phase == ForwardedPortPhase::Active && s.port == Some(FIRST_PORT))
    });
    assert_eq!(responder.mappings().len(), 2, "UDP + TCP mapped");
    assert_eq!(
        signals(&recorded),
        vec![true],
        "the bare availability signal"
    );

    pf.close(true);
    assert!(
        responder.mappings().is_empty(),
        "the user teardown released both mappings before close returned"
    );
    assert_eq!(core.state().forwarded_port, None);
    assert_eq!(signals(&recorded), vec![true, false]);
}

#[test]
fn it34_a_tunnel_lost_mid_lease_expires_closed_without_leaking_or_releasing() {
    if !netns::gate("IT-34 daemon PF tunnel loss") {
        return;
    }
    let topology = Topology::up("pw-tun3", "pw-up3");
    // A 4 s grant (the FSM minimum): renewal at 2 s, expiry at 4 s.
    let responder = Responder::start(4);
    let (core, recorded) = core();
    let pf = cell(&core, &topology.tun);

    pf.sync(true);
    wait_status(&core, "Active", |s| s.is_some_and(|s| s.port.is_some()));
    let before = topology.uplink_tx_packets();
    topology.drop_tunnel();
    let requests_at_loss = responder.requests().len();

    wait_status(&core, "the port lost at expiry", |s| {
        s.is_none_or(|s| s.port.is_none())
    });
    assert_eq!(signals(&recorded), vec![true, false], "assigned, then lost");
    assert_eq!(
        topology.uplink_tx_packets(),
        before,
        "no renewal left through the uplink once the tunnel was gone"
    );

    pf.close(false);
    assert_eq!(core.state().forwarded_port, None);
    assert_eq!(
        responder.requests().len(),
        requests_at_loss,
        "nothing reached the gateway after the loss"
    );
    // The gateway is unreachable once the tunnel is gone, so the line
    // above cannot see a release attempt: the uplink can (an unpinned
    // release would leave through it) — the tunnel-down stop sent none.
    assert_eq!(
        topology.uplink_tx_packets(),
        before,
        "no release left through the uplink on the tunnel-down stop"
    );
}
