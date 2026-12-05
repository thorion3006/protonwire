//! IT-31: the bypass-mark allocator against LIVE kernel state
//! (netns-gated, NFR-31). A foreign ip-rule fwmark and a foreign
//! nftables meta-mark match are seeded before the survey; the
//! allocator must avoid BOTH, and the session re-check must flag
//! both seeds as collisions. Our own priority band and our own table
//! are exercised from the other side: a rule in the band referencing
//! the daemon's current mark does NOT collide (attribution).

use protonwire_net::mark::{self, MARK_MAX, MARK_MIN};
use protonwire_net::netns;
use protonwire_net::route_txn::{NetOp, NetlinkExecutor, RtnetlinkExecutor};

/// A foreign rule's fwmark (outside our band, inside the allocatable
/// space — the adversarial neighbor).
const FOREIGN_RULE_MARK: u32 = 0x0011_0001;
/// A foreign nftables mark match (same conditions).
const FOREIGN_NFT_MARK: u32 = 0x0022_0002;

#[tokio::test]
async fn it31_the_allocator_avoids_live_foreign_marks() {
    if !netns::gate("it31: the bypass-mark allocator vs live foreign marks") {
        return;
    }
    let (connection, handle, _) = rtnetlink::new_connection().expect("netlink connection");
    tokio::spawn(connection);
    let mut executor = RtnetlinkExecutor::new(handle.clone());

    // === SEED 1: a foreign policy rule routing by FOREIGN_RULE_MARK
    // (priority 100 — nowhere near our 31699..=31700 band). ===
    executor
        .exec(NetOp::AddRule(protonwire_net::route_txn::RuleSpec {
            table: 1000,
            priority: 100,
            fwmark: Some(FOREIGN_RULE_MARK),
            family: protonwire_net::route_txn::Family::V4,
            action: protonwire_net::route_txn::RuleKind::ToTable,
        }))
        .await
        .expect("seed the foreign rule");

    // === SEED 2: a foreign nftables table whose rule matches
    // FOREIGN_NFT_MARK (the Meta(Mark)→Cmp(Eq) shape our own kill
    // switch renders — in a REGULAR chain: the survey reads
    // configuration, evaluation is not required). ===
    {
        use rustables::expr::{Cmp, CmpOp, Meta, MetaType};
        use rustables::{Batch, Chain, MsgType, ProtocolFamily, Rule, Table};
        let mut batch = Batch::new();
        let table = Table::new(ProtocolFamily::Inet).with_name("foreign-marks");
        batch.add(&table, MsgType::Add);
        let chain = Chain::new(&table).with_name("match-marks");
        batch.add(&chain, MsgType::Add);
        let rule = Rule::new(&chain)
            .expect("foreign mark rule")
            .with_expr(Meta::new(MetaType::Mark))
            .with_expr(Cmp::new(CmpOp::Eq, FOREIGN_NFT_MARK.to_le_bytes()));
        batch.add(&rule, MsgType::Add);
        batch.send().expect("seed the foreign nft table");
    }

    // === THE ALLOCATION: neither seed may come back. ===
    let chosen = mark::allocate(&mut executor)
        .await
        .expect("allocate against the seeded world")
        .mark;
    assert!(
        (MARK_MIN..=MARK_MAX).contains(&chosen),
        "the mark is inside the allocatable space: {chosen:#x}"
    );
    assert_ne!(chosen, FOREIGN_RULE_MARK, "the foreign rule mark is taken");
    assert_ne!(chosen, FOREIGN_NFT_MARK, "the foreign nft mark is taken");

    // === THE SESSION RE-CHECK: both seeds collide; a fresh mark
    // does not; and a rule in OUR band referencing a mark does NOT
    // collide (attribution — reconnect must not fight its own
    // crash residue). ===
    assert!(
        mark::session_collision(&mut executor, FOREIGN_RULE_MARK)
            .await
            .expect("netlink half"),
        "the foreign rule mark collides"
    );
    assert!(
        mark::session_collision(&mut executor, FOREIGN_NFT_MARK)
            .await
            .expect("both halves"),
        "the foreign nft mark collides"
    );
    assert!(
        !mark::session_collision(&mut executor, chosen)
            .await
            .expect("both halves"),
        "the freshly allocated mark is free"
    );

    // OUR band: a rule at priority 31699 routing by OUR_MARK is our
    // own (prior-session residue) — not a collision.
    const OUR_RESIDUE_MARK: u32 = 0x0033_0003;
    executor
        .exec(NetOp::AddRule(protonwire_net::route_txn::RuleSpec {
            table: 1001,
            priority: 31699, // BYPASS_RULE_PRIORITY — ours by definition
            fwmark: Some(OUR_RESIDUE_MARK),
            family: protonwire_net::route_txn::Family::V4,
            action: protonwire_net::route_txn::RuleKind::ToTable,
        }))
        .await
        .expect("seed our own residue rule");
    assert!(
        !mark::session_collision(&mut executor, OUR_RESIDUE_MARK)
            .await
            .expect("both halves"),
        "our own band's residue rule does not collide with itself"
    );

    // === CLEANUP (netns-isolated, but tidy): drop the foreign
    // table; the rules die with the namespace. ===
    {
        use rustables::{Batch, MsgType};
        for table in rustables::list_tables().expect("list tables") {
            if table.get_name().is_some_and(|name| name == "foreign-marks") {
                let mut batch = Batch::new();
                batch.add(&table, MsgType::Del);
                batch.send().expect("drop the foreign table");
            }
        }
    }
}

/// The nftables survey against a real firewall's rule shapes, seeded
/// with the `nft` CLI (the only seeder that renders them exactly as a
/// real firewall does; skipped with a disclosure when `nft` is not
/// installed):
///
/// * concatenations that never touch the mark — the shapes rustables
///   could not decode (2026-12-05: a stock NixOS firewall failed the
///   whole survey, and with it daemon startup) — are silent;
/// * exact compares (`==`, `!=`) and `meta mark set` are taken;
/// * a masked compare (the Tailscale shape) becomes a constraint the
///   allocator honours;
/// * set lookups on the mark and `meta mark set ct mark` are reported
///   as unresolved (warn-and-continue), with their location;
/// * our own table is ignored.
#[tokio::test]
async fn it31_the_nft_survey_reads_real_firewall_shapes() {
    if !netns::gate("it31: the nft survey vs real firewall shapes") {
        return;
    }
    const RULESET: &str = "
        table inet foreign-shapes {
          set s { type inet_proto . inet_service; flags interval; elements = { tcp . 22 } }
          set marks { type mark; elements = { 0x00330009 } }
          chain input {
            type filter hook input priority 0; policy accept;
            meta nfproto ipv4 udp sport . udp dport { 67 . 68, 68 . 67 } accept
            meta l4proto . th dport @s accept
            meta mark 0x00330003 accept
            meta mark != 0x00330004 counter
            meta mark set 0x00330005 counter
            meta mark & 0x0f000000 == 0x01000000 accept
          }
          chain unresolved {
            meta mark @marks accept
            meta mark set ct mark
          }
        }
        table inet protonwire {
          chain own { meta mark 0x00330006 accept; }
        }
    ";
    let mut child = match std::process::Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("SKIP [it31 nft shapes]: no `nft` binary on PATH");
            return;
        }
        Err(error) => panic!("spawn nft: {error}"),
    };
    {
        use std::io::Write as _;
        let mut stdin = child.stdin.take().expect("nft stdin");
        stdin
            .write_all(RULESET.as_bytes())
            .expect("write the ruleset");
    }
    assert!(child.wait().expect("nft").success(), "seed the ruleset");

    let survey = mark::nft_survey().expect("the survey reads the ruleset");
    for expected in [0x0033_0003, 0x0033_0004, 0x0033_0005] {
        assert!(
            survey.exact.contains(&expected),
            "{expected:#x} is reported: {survey:x?}"
        );
    }
    assert!(
        !survey.collides(0x0033_0006),
        "our own table's mark is not foreign: {survey:x?}"
    );
    assert!(
        survey.masked.contains(&mark::MaskedMark {
            mask: 0x0f00_0000,
            value: 0x0100_0000
        }),
        "the masked compare is a constraint: {survey:x?}"
    );
    assert!(survey.collides(0x0123_4567), "inside the masked class");

    let ours: Vec<_> = survey
        .unresolved
        .iter()
        .filter(|u| u.table == "foreign-shapes")
        .collect();
    assert_eq!(ours.len(), 2, "lookup + set-from-ct-mark: {ours:#?}");
    assert!(
        ours.iter()
            .all(|u| u.chain == "unresolved" && u.family == "inet"),
        "only the mark-touching rules, located: {ours:#?}"
    );

    // The allocator honours the masked class.
    let (connection, handle, _) = rtnetlink::new_connection().expect("netlink connection");
    tokio::spawn(connection);
    let mut executor = RtnetlinkExecutor::new(handle);
    for _ in 0..200 {
        let chosen = mark::allocate(&mut executor).await.expect("allocate").mark;
        assert_ne!(
            chosen & 0x0f00_0000,
            0x0100_0000,
            "{chosen:#x} is in the masked class"
        );
    }
}
