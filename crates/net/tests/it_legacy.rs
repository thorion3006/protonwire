//! IT: the legacy `inet protonwire` kill-switch cleanup against a REAL
//! kernel (netns-gated, NFR-31; outside `cargo xtask netns-it` it skips
//! and touches nothing). Remove with `veilport_net::legacy` after the
//! first Veilport release.
//!
//! The contract: a legacy table is deleted (or, under `permanent`,
//! converted in one batch into `inet veilport` at the same generation)
//! ONLY when its `pw-gen-` marker equals the daemon's record; a
//! marker-less or mismatched table is a lookalike and stays intact.

use rustables::{Batch, Chain, ChainPolicy, Hook, HookClass, MsgType, ProtocolFamily, Table};
use veilport_net::kill_switch::{self, GenerationId};
use veilport_net::legacy::{
    self, LEGACY_MARKER_PREFIX, LEGACY_NFT_TABLE, LegacyKillSwitchOutcome, LegacyRefusal,
};
use veilport_net::netns;
use veilport_net::session::KillSwitchPosture;

const G: GenerationId = GenerationId(0x2a);
const UPLINK_STANDIN: &str = "vp-legacy-up0";

/// Install a legacy-shaped table: optional `pw-gen-` marker + the
/// previous build's drop-policy output chain.
fn install_legacy(marker: Option<GenerationId>) -> Table {
    let table = Table::new(ProtocolFamily::Inet).with_name(LEGACY_NFT_TABLE);
    let mut batch = Batch::new();
    batch.add(&table, MsgType::Add);
    if let Some(marker) = marker {
        batch.add(
            &Chain::new(&table).with_name(format!("{LEGACY_MARKER_PREFIX}{:016x}", marker.0)),
            MsgType::Add,
        );
    }
    // Policy ACCEPT: the cleanup decides by the marker and the record,
    // never by the chain's shape.
    batch.add(
        &Chain::new(&table)
            .with_name("pw-output")
            .with_hook(Hook::new(HookClass::Out, 0))
            .with_policy(ChainPolicy::Accept),
        MsgType::Add,
    );
    batch.send().expect("the legacy table installs");
    table
}

fn legacy_present() -> bool {
    rustables::list_tables().expect("dump").iter().any(|table| {
        table
            .get_name()
            .is_some_and(|name| name == LEGACY_NFT_TABLE)
    })
}

fn delete(table: &Table) {
    let mut batch = Batch::new();
    batch.add(table, MsgType::Del);
    batch.send().expect("cleanup");
}

#[test]
fn it_legacy_kill_switch_cleanup() {
    if !netns::gate("it_legacy_kill_switch_cleanup") {
        return;
    }
    let on = KillSwitchPosture::On;

    // Nothing there: nothing done.
    assert_eq!(
        legacy::cleanup_legacy_kill_switch(Some(G), on, 0x1234, None),
        LegacyKillSwitchOutcome::Absent
    );

    // A marker-less lookalike: refused, intact.
    let table = install_legacy(None);
    assert_eq!(
        legacy::cleanup_legacy_kill_switch(Some(G), on, 0x1234, None),
        LegacyKillSwitchOutcome::Refused(LegacyRefusal::NoMarker)
    );
    assert!(legacy_present(), "a lookalike is never deleted");
    delete(&table);

    // Our marker shape but NOT our record: refused, intact.
    let table = install_legacy(Some(G));
    assert_eq!(
        legacy::cleanup_legacy_kill_switch(Some(GenerationId(7)), on, 0x1234, None),
        LegacyKillSwitchOutcome::Refused(LegacyRefusal::RecordMismatch {
            marker: G,
            recorded: GenerationId(7)
        })
    );
    assert!(legacy_present());
    assert_eq!(
        legacy::cleanup_legacy_kill_switch(None, on, 0x1234, None),
        LegacyKillSwitchOutcome::Refused(LegacyRefusal::NoRecord { marker: G })
    );
    assert!(legacy_present());

    // Proven by the record, posture `on`: deleted.
    assert_eq!(
        legacy::cleanup_legacy_kill_switch(Some(G), on, 0x1234, None),
        LegacyKillSwitchOutcome::Removed(G)
    );
    assert!(!legacy_present(), "the stale legacy switch did not survive");
    drop(table);

    // Proven, posture `permanent`: converted in one batch — the legacy
    // table is gone and `inet veilport` carries the SAME generation.
    // The enforcement probe needs a routable uplink: a dummy with an
    // on-link TEST-NET-1 prefix stands in.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        use futures_util::StreamExt;
        let (connection, handle, _) = rtnetlink::new_connection().expect("netlink connection");
        tokio::spawn(connection);
        handle
            .link()
            .add(rtnetlink::LinkDummy::new(UPLINK_STANDIN).up().build())
            .execute()
            .await
            .expect("dummy uplink");
        let message = handle
            .link()
            .get()
            .match_name(UPLINK_STANDIN)
            .execute()
            .next()
            .await
            .expect("uplink present")
            .expect("link dump");
        handle
            .address()
            .add(
                message.header.index,
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 254)),
                24,
            )
            .execute()
            .await
            .expect("uplink address");
    });
    let _table = install_legacy(Some(G));
    let outcome = legacy::cleanup_legacy_kill_switch(
        Some(G),
        KillSwitchPosture::Permanent,
        0x1234,
        Some(UPLINK_STANDIN),
    );
    assert_eq!(outcome, LegacyKillSwitchOutcome::Converted(G));
    assert!(!legacy_present());
    assert_eq!(
        kill_switch::live_generation().expect("live marker"),
        Some(G)
    );
    kill_switch::remove(Some(G)).expect("owned removal");
}

#[test]
fn it_legacy_link_cleanup_leaves_a_non_tun() {
    if !netns::gate("it_legacy_link_cleanup_leaves_a_non_tun") {
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (connection, handle, _) = rtnetlink::new_connection().expect("netlink connection");
        tokio::spawn(connection);
        assert_eq!(
            legacy::cleanup_legacy_link(&handle, "veilport0").await,
            legacy::LegacyLinkOutcome::Absent
        );
        // A DUMMY under the legacy name is someone else's link: left.
        handle
            .link()
            .add(rtnetlink::LinkDummy::new(legacy::LEGACY_TUN_IFNAME).build())
            .execute()
            .await
            .expect("dummy under the legacy name");
        assert_eq!(
            legacy::cleanup_legacy_link(&handle, "veilport0").await,
            legacy::LegacyLinkOutcome::Left(legacy::LegacyLinkRefusal::NotTun)
        );
        assert_eq!(
            legacy::cleanup_legacy_link(&handle, legacy::LEGACY_TUN_IFNAME).await,
            legacy::LegacyLinkOutcome::Left(legacy::LegacyLinkRefusal::ConfiguredName)
        );
        use futures_util::StreamExt;
        let mut links = handle
            .link()
            .get()
            .match_name(legacy::LEGACY_TUN_IFNAME)
            .execute();
        let message = links
            .next()
            .await
            .expect("still present")
            .expect("link dump");
        handle
            .link()
            .del(message.header.index)
            .execute()
            .await
            .expect("cleanup");
    });
}
