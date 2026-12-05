//! IT-34 (M6 3c), the exchange half: the production NAT-PMP client over a
//! socket PINNED to the tunnel device, against an in-namespace gateway —
//! mapping, renewal, release, and the fail-closed tunnel loss (no request
//! leaks through the uplink once the tunnel is gone). Runs under
//! `cargo xtask netns-it`; skips (with a disclosure) everywhere else.

mod support;

use protonwire_net::netns;
use protonwire_pf::{ExchangeError, RetryPlan, UdpGateway, map_proton_pair, release_proton_pair};
use support::{FIRST_PORT, Responder, Topology, gateway};

/// The Proton pair maps on ONE port over the pinned socket; a renewal
/// suggesting the held port keeps it; the release removes BOTH mappings.
#[test]
fn it34_the_pinned_client_maps_renews_and_releases_the_pair() {
    if !netns::gate("IT-34 NAT-PMP map/renew/release") {
        return;
    }
    let topology = Topology::up("pw-tun0", "pw-up0");
    let responder = Responder::start(60);
    let mut socket = UdpGateway::connect_on_device(gateway(), &topology.tun).expect("pinned");

    let mapping = map_proton_pair(&mut socket, 0, &RetryPlan::default()).expect("mapped");
    assert_eq!(mapping.public_port, FIRST_PORT);
    assert_eq!(mapping.lifetime.as_secs(), 60);
    assert_eq!(
        responder.mappings(),
        vec![(1, 0, FIRST_PORT), (2, 0, FIRST_PORT)],
        "UDP and TCP on the same external port, internal port 0 (`natpmpc -a 1 0`)"
    );

    let renewed =
        map_proton_pair(&mut socket, mapping.public_port, &RetryPlan::default()).expect("renewed");
    assert_eq!(
        renewed.public_port, mapping.public_port,
        "a renewal keeps the port"
    );
    // The responder would keep a held port whatever was suggested: prove
    // the CLIENT suggested it (the renewal's own claim).
    let requests = responder.requests();
    let renewal = &requests[requests.len() - 2..];
    assert!(
        renewal
            .iter()
            .all(|r| r.suggested == FIRST_PORT && r.lifetime > 0),
        "the renewal suggested the held port: {renewal:?}"
    );

    release_proton_pair(&mut socket).expect("released");
    responder.wait_for("both releases", |seen| {
        seen.iter().filter(|s| s.lifetime == 0).count() == 2
    });
    assert!(
        responder.mappings().is_empty(),
        "the release removed both mappings"
    );
}

/// Tunnel loss fails CLOSED: once the tunnel device is gone, the pinned
/// socket's exchange errors and NOTHING leaves through the uplink — while
/// an unpinned socket to the same gateway would (the control proving the
/// uplink counter observes the leak path).
#[test]
fn it34_a_vanished_tunnel_never_leaks_a_request_through_the_uplink() {
    if !netns::gate("IT-34 tunnel loss fails closed") {
        return;
    }
    let topology = Topology::up("pw-tun1", "pw-up1");
    let responder = Responder::start(60);
    let mut pinned = UdpGateway::connect_on_device(gateway(), &topology.tun).expect("pinned");
    map_proton_pair(&mut pinned, 0, &RetryPlan::default()).expect("mapped");

    topology.drop_tunnel();
    drop(responder); // its address is gone with the tunnel
    let before = topology.uplink_tx_packets();
    let fast = RetryPlan {
        attempts: 1,
        ..RetryPlan::default()
    };
    let error = map_proton_pair(&mut pinned, FIRST_PORT, &fast).expect_err("no tunnel");
    assert!(
        matches!(error, ExchangeError::Io { .. } | ExchangeError::Timeout),
        "{error:?}"
    );
    assert_eq!(
        topology.uplink_tx_packets(),
        before,
        "the pinned socket sent nothing through the uplink"
    );

    // The control: an UNPINNED socket follows the default route out.
    let mut unpinned = UdpGateway::connect(gateway()).expect("unpinned");
    let _ = map_proton_pair(&mut unpinned, FIRST_PORT, &fast);
    assert!(
        topology.uplink_tx_packets() > before,
        "the control leak must be observable, or the assertion above proves nothing"
    );
}
