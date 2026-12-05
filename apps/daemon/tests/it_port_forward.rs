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
//! - the FR-94A owner record: the production env records the owner before
//!   it publishes and forgets it after it unpublishes; a file a crash left
//!   behind is removed by the daemon-start sweep (over a private tmpfs
//!   `/run` — the pf crate's `it_publish` proves the walk itself).
//!
//! Runs under `cargo xtask netns-it`; skips elsewhere.

#[path = "../../../crates/port-forwarding/tests/support/mod.rs"]
mod support;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use protonwire_core::state::{DaemonCore, EventSinkFn};
use protonwire_daemon::port_forward::{GATEWAY, PfCell, PfEnv, PfOwnerRecord, ProductionPfEnv};
use protonwire_frontend_api::{Event, EventEnvelope, ForwardedPortPhase, ForwardedPortState};
use protonwire_net::netns;
use protonwire_pf::PortFileOwner;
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
        record: None,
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

/// A private tmpfs `/run` with the logind layout and the namespace root's
/// (uid 0) per-user runtime tmpfs; unmounted on drop.
struct RuntimeTree;

impl RuntimeTree {
    fn mount() -> Self {
        use nix::mount::{MsFlags, mount};
        use std::os::unix::fs::PermissionsExt as _;
        let tmpfs = |at: &str, mode: &str| {
            mount(
                Some("tmpfs"),
                at,
                Some("tmpfs"),
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                Some(format!("mode={mode}").as_str()),
            )
            .unwrap_or_else(|e| panic!("mount tmpfs at {at}: {e}"));
        };
        tmpfs("/run", "0755");
        std::fs::create_dir_all("/run/user/0").unwrap();
        std::fs::set_permissions("/run/user", std::fs::Permissions::from_mode(0o755)).unwrap();
        tmpfs("/run/user/0", "0700");
        Self
    }
}

impl Drop for RuntimeTree {
    fn drop(&mut self) {
        use nix::mount::{MntFlags, umount2};
        let _ = umount2("/run/user/0", MntFlags::MNT_DETACH);
        let _ = umount2("/run", MntFlags::MNT_DETACH);
    }
}

const PORT_FILE: &str = "/run/user/0/Proton/VPN/forwarded_port";

/// The daemon-start sweep's evidence (the 3c track item): the production
/// env RECORDS the owner before its publication and forgets it after its
/// unpublish; a file a crash left behind (published, recorded, never
/// unpublished) is removed by the next start's sweep, record and all.
#[test]
fn it34_the_owner_record_lets_the_next_start_clear_a_crashed_file() {
    if !netns::mount_gate("IT-34 daemon PF owner record") {
        return;
    }
    let _tree = RuntimeTree::mount();
    let state_dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("it34-state-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_dir);
    std::fs::create_dir_all(&state_dir).unwrap();
    let record_file = state_dir.join("forwarded-port.owner");
    let record = Arc::new(PfOwnerRecord::in_state_dir(&state_dir));
    let owner = PortFileOwner::new(0.into(), 0.into());

    // A clean lifecycle: recorded while published, forgotten after.
    let topology = Topology::up("pw-tun4", "pw-up4");
    let responder = Responder::start(60);
    let (core, _recorded) = core();
    let pf = PfCell::new(Some(Arc::new(ProductionPfEnv {
        owner: Some(owner),
        tun_ifname: topology.tun.clone(),
        core: Arc::clone(&core),
        record: Some(Arc::clone(&record)),
    }) as Arc<dyn PfEnv>));
    pf.sync(true);
    wait_status(&core, "Active", |s| s.is_some_and(|s| s.port.is_some()));
    assert_eq!(
        std::fs::read_to_string(PORT_FILE).unwrap(),
        format!("{FIRST_PORT}\n")
    );
    assert_eq!(std::fs::read_to_string(&record_file).unwrap(), "0\n");
    pf.close(true);
    assert!(!std::path::Path::new(PORT_FILE).exists(), "unpublished");
    assert!(!record_file.exists(), "forgotten after the unpublish");
    drop(responder);

    // A crash: the file and the record survive (no unpublish ran).
    protonwire_pf::publish_port(owner, 50000).unwrap();
    std::fs::write(&record_file, "0\n").unwrap();
    record.sweep();
    assert!(
        !std::path::Path::new(PORT_FILE).exists(),
        "the sweep removed the stale file"
    );
    assert!(!record_file.exists(), "and then the record");
    record.sweep(); // idempotent: nothing recorded, nothing touched
    let _ = std::fs::remove_dir_all(&state_dir);
}
