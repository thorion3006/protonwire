//! IT-33 (M6 S4, the re-slotted slice-2 test): a mid-session feature
//! change rides the T-20 reconcile epoch, through the daemon's
//! connection lane, in a network namespace (NFR-31).
//!
//! The lane composes a real connection (engine ∘ net session: the mark
//! allocated against the live namespace, the kill switch armed, routes
//! committed). The peer is unreachable on purpose: the change acts on
//! the connection's T-20 ledger, which exists from the moment the lane
//! installs the connection, so no handshake is needed — and IT-32's
//! mocked-peer handshake stays parked (see `xtask/src/netns_it.rs`).
//!
//! The lane's entry point must:
//! - land the new request in the ledger and advance its epoch once, so
//!   an answer stamped with the previous epoch is quarantined;
//! - write compare-and-set: a change computed from a superseded read
//!   refuses;
//! - refuse another UID;
//! - send nothing for an unchanged request (no epoch advance);
//! - leave the connection in place.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use veilport_core::state::{DaemonCore, EventSink};
use veilport_daemon::connect::{ConnectionLane, LaneRefusal};
use veilport_daemon::netctx::NetContext;
use veilport_frontend_api::EventEnvelope;
use veilport_net::dns::{DnsConfig, DnsMode, DnsRouting};
use veilport_net::kill_switch;
use veilport_net::netns;
use veilport_net::route_drift::Ipv6Desired;
use veilport_protocol::engine::{EngineAgentSettings, EngineMode, EngineNetshield};
use veilport_protocol::params::{
    ClientPrivateKey, PeerParams, SniStrategy, TransportEndpoint, TunnelParams,
};
use veilport_protocol::{PersistenceFacade, Protocol};

const UPLINK: &str = "pw-feat-uplink";
const TUN: &str = "pw-feat-tun";

struct NullSink;
impl EventSink for NullSink {
    fn publish(&self, _event: EventEnvelope) {}
}

/// Runs the fixture tool `ip` (the harness's precedent: IT-32's
/// default route).
fn ip(args: &[&str]) {
    let status = std::process::Command::new("ip")
        .args(args)
        .status()
        .expect("spawn ip");
    assert!(status.success(), "ip {args:?}");
}

#[test]
fn it33_a_mid_session_feature_change_rides_the_reconcile_epoch() {
    if !netns::gate("it33: a mid-session feature change rides the reconcile epoch") {
        return;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("test runtime");

    // Topology: an uplink with an address and a default route (the
    // kill switch's uplink).
    ip(&["link", "add", UPLINK, "type", "dummy"]);
    ip(&["link", "set", UPLINK, "up"]);
    ip(&["addr", "add", "192.0.2.254/24", "dev", UPLINK]);
    ip(&["route", "add", "default", "via", "192.0.2.1", "dev", UPLINK]);

    let net = NetContext::startup(
        runtime.handle().clone(),
        TUN.to_owned(),
        DnsConfig {
            mode: DnsMode::None, // no /etc mutation from the harness
            servers: vec![],
            routing: DnsRouting::ThroughVpn,
        },
        Ipv6Desired::Blocked,
        veilport_net::session::KillSwitchPosture::On,
        None,
        None, // no legacy pass: the netns shares the host's /etc
    )
    .expect("the net context starts (mark allocated)");

    let core = Arc::new(DaemonCore::new(
        "0.1.0-it",
        Arc::new(veilport_store::config::SystemConfig::default()),
        Arc::new(NullSink),
    ));
    let dir = std::env::temp_dir().join(format!("pw-it33-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("cache dir");
    let cache = Arc::new(
        veilport_protocol::EncryptedCache::with_key_bytes(&dir, &[7u8; 32]).expect("cache"),
    );
    let facade = Arc::new(PersistenceFacade::start(cache));
    let lane = ConnectionLane::new_with_mode(net, EngineMode::NoLocalAgent, facade, core);

    // An unreachable peer (TEST-NET-1 through the dummy uplink): the
    // handshake never completes, which this test does not need.
    let key = |byte: u8| {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode([byte; 32])
    };
    let params = TunnelParams {
        peers: vec![PeerParams {
            id: "it33-peer".to_owned(),
            public_key_base64: key(0x5B),
            udp: Some(TransportEndpoint {
                entry_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
                ports: vec![51820],
            }),
            tcp: None,
            tls: None,
            priority: 1,
            exit_label: Some("it33".to_owned()),
            server_name: None,
        }],
        protocol: Protocol::WireGuardUdp,
        network_available: true,
        client_private_key: Some(ClientPrivateKey::new(key(0x7A))),
        sni_strategy: SniStrategy::Random,
    };

    // With nothing connected, a change refuses typed.
    assert!(matches!(
        lane.live_features(1000),
        Err(LaneRefusal::NoActiveConnection)
    ));

    lane.connect(1000, &params).expect("the lane connects");
    kill_switch::enforcement_probe(UPLINK).expect("the switch is armed");

    let ledger = || {
        lane.reconciliation_snapshot()
            .expect("the live connection has a ledger")
    };
    let epoch = || ledger().epoch_handle().load(Ordering::SeqCst);

    let live = lane
        .live_features(1000)
        .expect("the owner reads its request");
    assert_eq!(live.requested(), ledger().requested());
    let before = epoch();

    let changed = EngineAgentSettings {
        netshield_level: Some(EngineNetshield::MalwareFilter),
        split_tcp: Some(false),
        ..live.requested()
    };
    assert_ne!(changed, live.requested(), "the change changes something");
    lane.update_features(1000, &live, changed)
        .expect("the owner changes its features mid-session");
    let after = ledger();
    assert_eq!(
        after.requested(),
        changed,
        "the ledger owns the new request"
    );
    assert_eq!(epoch(), before + 1, "the change advanced the epoch once");
    assert!(
        after.applied().is_none(),
        "the previous applied set no longer answers the new request"
    );

    // An answer stamped with the pre-change epoch is quarantined (on a
    // snapshot: its epoch is a copy of the live one).
    let mut quarantine = after.clone();
    quarantine.note_applied(live.requested(), before);
    assert!(
        quarantine.applied().is_none(),
        "a stale applied set is discarded"
    );

    // The read the change was computed from is superseded: refused,
    // and the ledger keeps the change.
    let stale = lane.update_features(1000, &live, live.requested());
    assert!(
        matches!(stale, Err(LaneRefusal::FeaturesChanged)),
        "a superseded read refuses: {stale:?}"
    );
    assert_eq!(ledger().requested(), changed);

    // Another UID neither reads nor writes the owner's request.
    assert!(matches!(
        lane.live_features(2000),
        Err(LaneRefusal::NotOwner { owner: 1000 })
    ));

    // An unchanged request sends nothing: no epoch advance.
    let live = lane.live_features(1000).expect("re-read");
    lane.update_features(1000, &live, live.requested())
        .expect("a no-op change");
    assert_eq!(epoch(), before + 1, "a no-op does not advance the epoch");

    // The connection is still the lane's.
    assert_eq!(lane.active_owner_uid(), Some(1000));
    kill_switch::enforcement_probe(UPLINK).expect("the switch is still armed");

    // A change computed against a connection that has since gone
    // refuses rather than reaching a successor.
    let gone = lane.live_features(1000).expect("read before disconnect");
    lane.disconnect(1000).expect("the lane disconnects");
    assert!(matches!(
        lane.update_features(1000, &gone, changed),
        Err(LaneRefusal::NoActiveConnection)
    ));
    assert!(
        kill_switch::enforcement_probe(UPLINK).is_err(),
        "the switch is removed after disconnect"
    );

    lane.drain();
    let _ = std::fs::remove_dir_all(&dir);
}
