//! IT: the session orchestrator under `kill_switch: off`
//! (netns-gated, NFR-31) — its own binary, so the session IT's armed
//! table in the same namespace cannot muddy the "no table" proof.
//! The live-test regression: with the switch OFF a connect must
//! commit routes WITHOUT installing the `inet protonwire` table, and
//! the disconnect must revert the routes and succeed with no switch to
//! remove — nothing left behind to block host traffic. It opens with
//! the permanent → off change: a switch a `permanent` session kept
//! through teardown comes down through `session::release_preserved`.

use protonwire_net::dns::{DnsConfig, DnsMode, DnsRouting};
use protonwire_net::kill_switch::GenerationId;
use protonwire_net::netns;
use protonwire_net::route_drift::Ipv6Desired;
use protonwire_net::route_txn::{NetlinkExecutor, RtnetlinkExecutor};
use protonwire_net::session::{self, ConnectInputs, KillSwitchPosture};

#[tokio::test]
async fn it_session_lifecycle_with_the_kill_switch_off() {
    if !netns::gate("it_session_lifecycle_with_the_kill_switch_off") {
        return;
    }
    let (connection, handle, _) = rtnetlink::new_connection().expect("netlink connection");
    tokio::spawn(connection);
    let mut executor = RtnetlinkExecutor::new(handle.clone());

    // Topology: TUN + uplink dummies (same as the kill-switch IT).
    use futures_util::StreamExt;
    handle
        .link()
        .add(rtnetlink::LinkDummy::new("pw-tun0").up().build())
        .execute()
        .await
        .expect("tun");
    handle
        .link()
        .add(rtnetlink::LinkDummy::new("pw-uplink0").up().build())
        .execute()
        .await
        .expect("uplink");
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

    // Addresses (without a source on the uplink, the probe gets EINVAL).
    handle
        .address()
        .add(
            tun_ifindex,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 2, 0, 2)),
            32,
        )
        .execute()
        .await
        .expect("tun addr");
    handle
        .address()
        .add(
            uplink_ifindex,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 254)),
            24,
        )
        .execute()
        .await
        .expect("uplink addr");

    let kill_policy = protonwire_net::kill_switch::KillSwitchPolicy {
        tun_ifindex,
        allow_dhcp_v4: false,
        lan_permits: Vec::new(),
        bypass_mark: 0x21,
        blocked_destinations: Vec::new(),
    };
    let inputs = ConnectInputs {
        tun_ifindex,
        tun_ifname: "pw-tun0".into(),
        uplink_ifname: "pw-uplink0".into(),
        bypass_mark: 0x21,
        ipv6: Ipv6Desired::Blocked,
        // DnsMode::None: a namespace does not isolate the filesystem
        // (the host's /etc/resolv.conf) — see it_session.
        dns: DnsConfig {
            mode: DnsMode::None,
            servers: vec![],
            routing: DnsRouting::ThroughVpn,
        },
        generation: GenerationId(2),
        prior_generation: None,
        persisted_tables: None,
        kill_switch: KillSwitchPosture::Off,
    };

    // === THE PERMANENT → OFF CHANGE: a former `permanent` session
    // leaves its switch armed through teardown (FR-63)... ===
    let permanent = ConnectInputs {
        generation: GenerationId(1),
        kill_switch: KillSwitchPosture::Permanent,
        ..inputs.clone()
    };
    let preserved = session::connect(&mut executor, "", &permanent, &kill_policy)
        .await
        .expect("the permanent session connects");
    session::disconnect(
        &mut executor,
        &preserved,
        "pw-tun0",
        KillSwitchPosture::Permanent,
        Some(GenerationId(1)),
    )
    .await
    .expect("the permanent teardown keeps the switch");
    protonwire_net::kill_switch::enforcement_probe("pw-uplink0")
        .expect("the preserved switch still blocks after teardown");
    // ...and the daemon restarted under `off` releases it (the record
    // names generation 1), leaving no table behind.
    assert_eq!(
        session::release_preserved(KillSwitchPosture::Off, Some(GenerationId(1)))
            .expect("the preserved switch is ours and comes down"),
        Some(GenerationId(1))
    );
    assert!(
        protonwire_net::kill_switch::dropped_packets().is_err(),
        "no protonwire table after the release"
    );
    assert_eq!(
        session::release_preserved(KillSwitchPosture::Off, Some(GenerationId(1)))
            .expect("a second release finds no table: idempotent"),
        Some(GenerationId(1))
    );

    // === CONNECT: routes commit, the switch never arms ===
    let state = session::connect(&mut executor, "", &inputs, &kill_policy)
        .await
        .expect("an off posture connects without the switch");
    assert!(!state.kill_switch_armed);
    assert!(
        protonwire_net::kill_switch::dropped_packets().is_err(),
        "no protonwire table exists under kill_switch: off"
    );
    let survey = executor.survey("").await.expect("post-connect survey");
    assert!(
        survey.occupied.contains(
            &state
                .plan
                .assignment(protonwire_net::tables::TableKind::Main)
                .id
        ),
        "the plan's main table carries the session's routes"
    );

    // === DISCONNECT: routes revert, no switch to remove ===
    session::disconnect(
        &mut executor,
        &state,
        "pw-tun0",
        KillSwitchPosture::Off,
        Some(GenerationId(1)),
    )
    .await
    .expect("an off teardown succeeds with no switch armed");
    assert!(
        protonwire_net::kill_switch::dropped_packets().is_err(),
        "still no protonwire table after disconnect"
    );
    let survey = executor.survey("").await.expect("post-disconnect survey");
    for id in state.plan.ids() {
        assert!(
            !survey.occupied.contains(&id),
            "plan table {id} unreferenced after disconnect"
        );
    }
}
