//! IT: the daemon's own API traffic leaves through the bypass, not the
//! tunnel (netns-gated, NFR-31).
//!
//! A full-tunnel session is committed with the kill switch ARMED: the
//! tunnel's rule and default route through `pw-tun0`, the bypass rules
//! for the session's mark, and the inet drop with its `meta mark`
//! permit. The API adapter's own dialer (`TokioOs`'s `TcpConnect`, the
//! socket Muon opens for every request — the engine's fork, catalog,
//! entitlements) then dials an off-link address:
//!
//! - with the daemon's bypass mark set, its SYN egresses the UPLINK —
//!   the bypass rule won the lookup AND the armed kill switch let it out
//!   (the switch's OUTPUT drop runs before the device transmits);
//! - with no mark (the control), the same dial egresses the TUN — the
//!   tunnel's default route is installed and in effect.
//!
//! Evidence is each dummy device's TX packet count (`/proc/net/dev`,
//! which reflects the namespace; sysfs does not). Nothing answers the
//! SYN: each dial is bounded and expected to time out.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use protonwire_api::muon::rt::TcpConnect as _;
use protonwire_api::runtime::{BypassMark, TokioDialer};
use protonwire_net::dns::{DnsConfig, DnsMode, DnsRouting};
use protonwire_net::kill_switch::GenerationId;
use protonwire_net::netns;
use protonwire_net::route_drift::Ipv6Desired;
use protonwire_net::route_txn::{
    DestPrefix, KERNEL_MAIN, NetOp, NetlinkExecutor, RouteSpec, RtnetlinkExecutor,
};
use protonwire_net::session::{self, ConnectInputs, KillSwitchPosture};

/// The session's bypass mark (inside the allocator's space).
const MARK: u32 = 0x0012_3457;

/// An off-link "API" address (RFC 5737 TEST-NET-2): reachable only by
/// a default route, so the routing decision is the whole test.
const API: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 443);

/// The TX packet count of `ifname` from `/proc/net/dev`.
fn tx_packets(ifname: &str) -> u64 {
    let dev = std::fs::read_to_string("/proc/net/dev").expect("/proc/net/dev");
    dev.lines()
        .find_map(|line| {
            let (name, counters) = line.split_once(':')?;
            (name.trim() == ifname).then(|| {
                // Receive: 8 fields, then transmit: bytes, packets, ...
                counters
                    .split_whitespace()
                    .nth(9)
                    .and_then(|packets| packets.parse().ok())
                    .expect("tx packets column")
            })
        })
        .unwrap_or_else(|| panic!("{ifname} in /proc/net/dev"))
}

/// Dials `API` through the adapter's dialer; nothing answers, so the
/// dial must not complete — the SYN's egress is the evidence.
async fn dial(dialer: &TokioDialer) {
    let outcome = tokio::time::timeout(Duration::from_millis(300), dialer.tcp_connect(API)).await;
    match outcome {
        Err(_elapsed) => {}
        Ok(Err(error)) => panic!("the dial failed before its SYN left: {error}"),
        Ok(Ok(_)) => panic!("nothing listens at {API}: the dial cannot complete"),
    }
}

#[tokio::test]
async fn it_api_traffic_takes_the_bypass_while_the_tunnel_owns_the_default_route() {
    if !netns::gate("it_api_traffic_takes_the_bypass_while_the_tunnel_owns_the_default_route") {
        return;
    }
    let (connection, handle, _) = rtnetlink::new_connection().expect("netlink connection");
    tokio::spawn(connection);
    let mut executor = RtnetlinkExecutor::new(handle.clone());

    // Topology: TUN + uplink dummies (the session ITs' shape).
    use futures_util::StreamExt;
    for name in ["pw-tun0", "pw-uplink0"] {
        handle
            .link()
            .add(rtnetlink::LinkDummy::new(name).up().build())
            .execute()
            .await
            .expect(name);
    }
    let mut links = handle.link().get().execute();
    let mut tun_ifindex = 0;
    let mut uplink_ifindex = 0;
    while let Some(message) = links.next().await {
        let m = message.expect("dump");
        match m.attributes.iter().find_map(|a| match a {
            rtnetlink::packet_route::link::LinkAttribute::IfName(name) => {
                Some(name.as_str().to_owned())
            }
            _ => None,
        }) {
            Some(ref n) if n == "pw-tun0" => tun_ifindex = m.header.index,
            Some(ref n) if n == "pw-uplink0" => uplink_ifindex = m.header.index,
            _ => {}
        }
    }
    assert!(tun_ifindex > 0 && uplink_ifindex > 0, "interfaces exist");
    for (index, address, len) in [
        (tun_ifindex, Ipv4Addr::new(10, 2, 0, 2), 32),
        (uplink_ifindex, Ipv4Addr::new(192, 0, 2, 254), 24),
    ] {
        handle
            .address()
            .add(index, std::net::IpAddr::V4(address), len)
            .execute()
            .await
            .expect("address");
    }
    // The host's own default route: through the uplink, in main.
    executor
        .exec(NetOp::AddRoute(RouteSpec {
            table: KERNEL_MAIN,
            dest: DestPrefix::V4_DEFAULT,
            oif: uplink_ifindex,
        }))
        .await
        .expect("the host's default route");

    // === CONNECT: switch armed, tunnel rule + default route, bypass ===
    let kill_policy = protonwire_net::kill_switch::KillSwitchPolicy {
        tun_ifindex,
        allow_dhcp_v4: false,
        lan_permits: Vec::new(),
        bypass_mark: MARK,
        blocked_destinations: Vec::new(),
    };
    let inputs = ConnectInputs {
        tun_ifindex,
        tun_ifname: "pw-tun0".into(),
        uplink_ifname: "pw-uplink0".into(),
        bypass_mark: MARK,
        ipv6: Ipv6Desired::Blocked,
        // DnsMode::None: a namespace does not isolate the host's
        // /etc/resolv.conf (see it_session).
        dns: DnsConfig {
            mode: DnsMode::None,
            servers: vec![],
            routing: DnsRouting::ThroughVpn,
        },
        generation: GenerationId(1),
        prior_generation: None,
        persisted_tables: None,
        kill_switch: KillSwitchPosture::On,
    };
    let state = session::connect(&mut executor, "", &inputs, &kill_policy)
        .await
        .expect("the full connect sequence");
    assert!(state.kill_switch_armed, "the switch is armed for the proof");

    // === MARKED: the daemon's API dialer with the session's mark ===
    let bypass = BypassMark::new();
    bypass.set(MARK);
    let marked = TokioDialer::new(bypass);
    let (uplink_before, tun_before) = (tx_packets("pw-uplink0"), tx_packets("pw-tun0"));
    dial(&marked).await;
    assert!(
        tx_packets("pw-uplink0") > uplink_before,
        "the marked API SYN left through the uplink (bypass rule + kill-switch permit)"
    );
    assert_eq!(
        tx_packets("pw-tun0"),
        tun_before,
        "the marked API SYN never entered the tunnel"
    );

    // === CONTROL: the same dialer unmarked takes the tunnel ===
    let unmarked = TokioDialer::new(BypassMark::new());
    let (uplink_before, tun_before) = (tx_packets("pw-uplink0"), tx_packets("pw-tun0"));
    dial(&unmarked).await;
    assert!(
        tx_packets("pw-tun0") > tun_before,
        "an unmarked SYN follows the tunnel's default route"
    );
    assert_eq!(
        tx_packets("pw-uplink0"),
        uplink_before,
        "an unmarked SYN never reaches the uplink"
    );

    session::disconnect(
        &mut executor,
        &state,
        "pw-tun0",
        KillSwitchPosture::On,
        Some(GenerationId(1)),
    )
    .await
    .expect("teardown");
}
