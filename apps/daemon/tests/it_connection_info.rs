//! Redesign slice 4: what status reports about a live connection,
//! through the daemon's connection lane, in a network namespace
//! (NFR-31).
//!
//! The rig is IT-33's: a real lane connection (the mark allocated, the
//! kill switch armed, routes committed) to an unreachable peer, so no
//! handshake completes. That is enough for the parts of the connection
//! card the lane owns from the start:
//! - the selected server and start time ride from the connect;
//! - `connected_since` stays unset while no handshake has completed;
//! - a stats request on a live connection is answered without blocking;
//! - the kill switch reports its posture and that it is engaged;
//! - another user's view drops the card, the kill switch stays;
//! - after a disconnect there is no card and the switch is released;
//! - all of it through `DaemonHandler::handle(GetState)` too, with the
//!   lane installed: the owner and root get the card, another UID gets
//!   only the kill switch.
//!
//! The handshake-dependent fields (the exit IPs, real traffic counters)
//! are pinned by the unit tests over `connection_info_from`.

use std::sync::Arc;

use std::sync::atomic::AtomicBool;

use veilport_core::state::DaemonCore;
use veilport_daemon::connect::{ConnectionLane, ConnectionMeta};
use veilport_daemon::netctx::NetContext;
use veilport_daemon::{BusSink, DaemonHandler, DaemonServices};
use veilport_frontend_api::{
    ClientInfo, ClientSurface, ConnectedServer, DaemonState, KillSwitchMode, NetworkIntegration,
    Request, RequestResult, VpnState,
};
use veilport_ipc::{EventBus, PeerCredentials, RequestHandler, SessionContext};
use veilport_net::dns::{DnsConfig, DnsMode, DnsRouting};
use veilport_net::kill_switch;
use veilport_net::netns;
use veilport_net::route_drift::Ipv6Desired;
use veilport_protocol::engine::EngineMode;
use veilport_protocol::params::{
    ClientPrivateKey, PeerParams, SniStrategy, TransportEndpoint, TunnelParams,
};
use veilport_protocol::{PersistenceFacade, Protocol};

const UPLINK: &str = "pw-info-uplink";
const TUN: &str = "pw-info-tun";

fn ctx(uid: u32) -> SessionContext {
    SessionContext {
        peer: PeerCredentials {
            uid,
            gid: uid,
            pid: None,
        },
        client: ClientInfo {
            name: "it".into(),
            version: "0".into(),
            surface: ClientSurface::Other,
        },
    }
}

/// `uid`'s full state through the daemon's request handler.
fn get_state(handler: &DaemonHandler, uid: u32) -> DaemonState {
    match handler
        .handle(&ctx(uid), Request::GetState)
        .expect("GetState answers")
    {
        RequestResult::State { state } => state,
        other => panic!("unexpected result: {other:?}"),
    }
}

fn ip(args: &[&str]) {
    let status = std::process::Command::new("ip")
        .args(args)
        .status()
        .expect("spawn ip");
    assert!(status.success(), "ip {args:?}");
}

fn server() -> ConnectedServer {
    ConnectedServer {
        id: "id-CH#10".into(),
        name: "CH#10".into(),
        entry_country: "CH".into(),
        exit_country: "CH".into(),
        city: Some("Zurich".into()),
        tier: 2,
    }
}

#[test]
fn it_connection_info_reports_the_live_connection_and_the_kill_switch() {
    if !netns::gate("it_connection_info: status reports the live connection") {
        return;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("test runtime");

    ip(&["link", "add", UPLINK, "type", "dummy"]);
    ip(&["link", "set", UPLINK, "up"]);
    ip(&["addr", "add", "192.0.2.254/24", "dev", UPLINK]);
    ip(&["route", "add", "default", "via", "192.0.2.1", "dev", UPLINK]);

    let net = NetContext::startup(
        runtime.handle().clone(),
        TUN.to_owned(),
        DnsConfig {
            mode: DnsMode::None,
            servers: vec![],
            routing: DnsRouting::ThroughVpn,
        },
        Ipv6Desired::Blocked,
        veilport_net::session::KillSwitchPosture::On,
        None,
        None,
    )
    .expect("the net context starts (mark allocated)");

    let bus = Arc::new(EventBus::new());
    let core = Arc::new(DaemonCore::new(
        "0.1.0-it",
        Arc::new(veilport_store::config::SystemConfig::default()),
        Arc::new(BusSink(Arc::clone(&bus))),
    ));
    let dir = std::env::temp_dir().join(format!("pw-it-info-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("cache dir");
    let state_root = std::env::temp_dir().join(format!("pw-it-info-state-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_root);
    let services = Arc::new(
        DaemonServices::build_with_trust_root(
            Arc::new(veilport_store::config::SystemConfig::default()),
            &veilport_store::paths::ConfigPaths::rooted(&state_root),
            &state_root,
        )
        .expect("first-boot services construct"),
    );
    let cache = Arc::new(
        veilport_protocol::EncryptedCache::with_key_bytes(&dir, &[7u8; 32]).expect("cache"),
    );
    let facade = Arc::new(PersistenceFacade::start(cache));
    let lane = Arc::new(ConnectionLane::new_with_mode(
        net,
        EngineMode::NoLocalAgent,
        facade,
        Arc::clone(&core),
    ));
    services.lane.install(Arc::clone(&lane));
    let handler = DaemonHandler {
        core,
        stop: Arc::new(AtomicBool::new(false)),
        bus,
        services,
    };

    let key = |byte: u8| {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode([byte; 32])
    };
    let params = TunnelParams {
        peers: vec![PeerParams {
            id: "id-CH#10/p0".to_owned(),
            public_key_base64: key(0x5B),
            udp: Some(TransportEndpoint {
                entry_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
                ports: vec![51820],
            }),
            tcp: None,
            tls: None,
            priority: 1,
            exit_label: Some("CH#10".to_owned()),
            server_name: None,
        }],
        protocol: Protocol::WireGuardUdp,
        network_available: true,
        client_private_key: Some(ClientPrivateKey::new(key(0x7A))),
        sni_strategy: SniStrategy::Random,
    };

    // Nothing connected: no card; the switch reports its posture.
    assert!(lane.connection_info().is_none());
    assert_eq!(lane.kill_switch_state().mode, KillSwitchMode::On);
    let idle = get_state(&handler, 1000);
    assert!(idle.connection.is_none());
    let switch = idle.kill_switch.expect("the handler reports the switch");
    assert_eq!(switch.mode, KillSwitchMode::On);
    assert!(!switch.engaged, "nothing armed yet");

    let started = 1_771_000_000;
    lane.connect_approved(
        1000,
        &params,
        EngineMode::NoLocalAgent.agent_settings(),
        None,
        ConnectionMeta::new(server(), started),
    )
    .expect("the lane connects");
    kill_switch::enforcement_probe(UPLINK).expect("the switch is armed");

    // A stats request never blocks the status read.
    lane.request_stats();
    let info = lane
        .connection_info()
        .expect("a live connection has a card");
    assert_eq!(info.server, server(), "the selected server rides along");
    assert_eq!(info.started_unix, started);
    assert_eq!(
        info.connected_since_unix, None,
        "no handshake completed: not connected yet"
    );
    assert!(info.exit_ips.is_empty(), "no agent answered: no exit IPs");
    let switch = lane.kill_switch_state();
    assert_eq!(switch.mode, KillSwitchMode::On);
    assert!(switch.engaged, "the switch of this connection is on record");

    // Another user's view drops the card; the switch stays visible.
    let mut state = DaemonState {
        protocol_version: 1,
        daemon_version: "it".into(),
        vpn_state: VpnState::Connecting,
        network_integration: NetworkIntegration::Auto,
        active_owner_uid: lane.active_owner_uid(),
        latest_event_seq: Some(0),
        features: None,
        forwarded_port: None,
        agent_wait: None,
        connection: Some(Box::new(info)),
        kill_switch: Some(switch),
    };
    let mut other = state.clone();
    veilport_daemon::redact_state_for_peer(&mut other, 2000);
    assert!(other.connection.is_none());
    assert!(other.kill_switch.is_some());
    veilport_daemon::redact_state_for_peer(&mut state, 1000);
    assert!(state.connection.is_some(), "the owner sees its card");

    // The same through the handler (GetState with the lane installed):
    // the owner and root get the card with the selected server; another
    // UID gets the engaged kill switch and no card.
    for uid in [1000, 0] {
        let state = get_state(&handler, uid);
        let card = state
            .connection
            .unwrap_or_else(|| panic!("uid {uid} sees the card"));
        assert_eq!(card.server, server());
        assert_eq!(card.started_unix, started);
        assert_eq!(state.active_owner_uid, Some(1000));
        assert!(state.kill_switch.expect("the switch").engaged);
    }
    let other = get_state(&handler, 2000);
    assert!(
        other.connection.is_none(),
        "another user never sees the card"
    );
    assert_eq!(other.active_owner_uid, None);
    let switch = other.kill_switch.expect("every user sees the switch");
    assert_eq!(switch.mode, KillSwitchMode::On);
    assert!(switch.engaged);

    lane.disconnect(1000).expect("the lane disconnects");
    assert!(lane.connection_info().is_none(), "no connection, no card");
    assert!(
        !lane.kill_switch_state().engaged,
        "the switch is released after the disconnect"
    );
    assert!(kill_switch::enforcement_probe(UPLINK).is_err());
    let after = get_state(&handler, 1000);
    assert!(after.connection.is_none(), "no connection, no card");
    assert!(!after.kill_switch.expect("the switch").engaged);

    lane.drain();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&state_root);
}
