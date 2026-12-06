//! The daemon's net context (M6 slice 1b): everything the connection
//! lane needs from the HOST side to compose the engine with the M5
//! session orchestrator — the STARTUP-ALLOCATED bypass mark (the
//! 2026-10-08 owner decision: random, collision-checked against the
//! live world before anything arms), the routing-tables text, the
//! default-route uplink, the DNS/IPv6 posture from the daemon's
//! config surface, and the kill-switch generation counter.
//!
//! The startup allocation runs BEFORE the IPC socket binds: a
//! saturated or un-surveyable host fails the daemon at boot, not at
//! the first connect.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use veilport_net::dns::DnsConfig;
use veilport_net::kill_switch::{GenerationId, KillSwitchError};
use veilport_net::mark::MarkError;
use veilport_net::route_drift::Ipv6Desired;
use veilport_net::route_txn::RtnetlinkExecutor;
use veilport_net::session::KillSwitchPosture;
use veilport_store::StateStore;

/// The kill-switch OWNERSHIP RECORD: the generation of the table the
/// daemon last installed and has not removed — the persisted prior
/// that `kill_switch::decide_live` proves a live marker against
/// (FR-59's ownership proof; a marker the record does not name stays
/// a lookalike). A `permanent` switch (FR-63) outlives the session
/// that armed it, so the record is held HERE, independent of any
/// lane entry, and mirrored to the daemon's state file so it also
/// survives a daemon restart: without it every composition after
/// the first permanent teardown supplied no prior and refused its
/// own preserved table (the bot round's P1).
///
/// A state-file failure never blocks the lane: a failed load starts
/// with NO record (fail closed — a live table then refuses as a
/// lookalike and the switch stays armed), a failed save keeps the
/// in-memory record and is logged.
pub struct KillSwitchRecord {
    installed: Mutex<Option<GenerationId>>,
    store: Option<StateStore>,
}

impl KillSwitchRecord {
    /// Loads the record from `store` (`None` = in-memory only).
    pub fn load(store: Option<StateStore>) -> Self {
        let installed = store.as_ref().and_then(|store| match store.load() {
            Ok(state) => state.kill_switch_generation.map(GenerationId),
            Err(error) => {
                tracing::error!(
                    %error,
                    path = %store.path().display(),
                    "the kill-switch record could not be loaded — starting with none \
                     (a preserved switch refuses as a lookalike until removed)"
                );
                None
            }
        });
        Self {
            installed: Mutex::new(installed),
            store,
        }
    }

    /// The generation on record (the next apply's persisted prior).
    pub fn installed(&self) -> Option<GenerationId> {
        *self
            .installed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A switch at `generation` is now live and ours.
    pub fn record_installed(&self, generation: GenerationId) {
        self.set(Some(generation));
    }

    /// The switch at `generation` was removed. A record that already
    /// names ANOTHER generation is left alone (only the table we
    /// proved gone comes off the record).
    pub fn record_removed(&self, generation: GenerationId) {
        if self.installed() == Some(generation) {
            self.set(None);
        }
    }

    fn set(&self, value: Option<GenerationId>) {
        let mut installed = self
            .installed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *installed == value {
            return;
        }
        *installed = value;
        let Some(store) = &self.store else { return };
        // Read-modify-write: the state document carries other fields.
        let result = store.load().and_then(|mut state| {
            state.kill_switch_generation = value.map(|generation| generation.0);
            store.save(&state)
        });
        if let Err(error) = result {
            tracing::error!(
                %error,
                path = %store.path().display(),
                "the kill-switch record could not be persisted (kept in memory)"
            );
        }
    }
}

/// Why startup refused: no safe mark exists on this host, or the
/// surveys needed to prove it cannot run.
#[derive(Debug, thiserror::Error)]
pub enum NetStartupError {
    #[error("bypass-mark allocation: {0}")]
    Mark(#[from] MarkError),
    #[error("netlink: {0}")]
    Netlink(String),
}

/// The host paths the startup legacy pass (the pre-rename build's
/// leftovers, `veilport_net::legacy::cleanup_legacy`) inspects. `None`
/// to [`NetContext::startup`] skips the pass (the netns ITs, which share
/// the host's `/etc`).
#[derive(Debug, Clone)]
pub struct LegacyHost {
    /// `/etc/resolv.conf`.
    pub resolv_conf: std::path::PathBuf,
    /// `/etc/systemd/system`.
    pub systemd_unit_dir: std::path::PathBuf,
}

impl LegacyHost {
    /// The production host paths.
    pub fn system() -> Self {
        Self {
            resolv_conf: "/etc/resolv.conf".into(),
            systemd_unit_dir: "/etc/systemd/system".into(),
        }
    }
}

/// The per-daemon net context (one, built at startup).
pub struct NetContext {
    /// The allocated bypass mark — the engine's outer sockets carry
    /// it (SO_MARK), the kill switch permits it, the policy rules
    /// route it. The SAME value reaches every layer through this
    /// context and the lane's [`veilport_protocol::engine`]
    /// configuration built from it.
    pub mark: u32,
    /// The shared netlink handle (the rtnetlink connection is
    /// spawned on the daemon's runtime at startup).
    pub handle: rtnetlink::Handle,
    /// The daemon's async runtime (the lane composes the async net
    /// session from sync IPC-handler threads via `block_on`).
    pub runtime: tokio::runtime::Handle,
    /// The TUN interface's name (the engine's `if_name`; carried for
    /// the session's DNS revert and teardown).
    pub tun_ifname: String,
    /// `/etc/iproute2/rt_tables` as read at startup (empty when the
    /// file is absent — the planner treats named tables as absent).
    pub rt_tables: String,
    /// The DNS posture (the daemon config's mode + servers).
    pub dns: DnsConfig,
    /// The IPv6 posture (the daemon config's).
    pub ipv6: Ipv6Desired,
    /// The default route's interface — the kill switch's uplink.
    /// `None` (no default route at boot) REFUSES connects typed
    /// until a default route exists; the lane re-detects per connect.
    pub uplink_ifname: Option<String>,
    /// The administrator's kill-switch posture (the config's
    /// `features.kill_switch`): `Off` never arms the switch (routes and
    /// DNS still apply); `On` arms it per session and removes it on
    /// teardown; `Permanent` (FR-63) KEEPS it through every teardown —
    /// disconnect, reconnect teardown, engine-fatal cleanup, and daemon
    /// drain — until an explicit authorized disable (the bot round's P1).
    pub kill_switch_posture: KillSwitchPosture,
    /// The kill-switch ownership record (the persisted prior every
    /// apply proves the live table against) — held per DAEMON, not
    /// per session: a permanent switch outlives its session.
    pub kill_switch: KillSwitchRecord,
    generation: AtomicU32,
}

impl NetContext {
    /// STARTUP: spawn the netlink connection on `runtime`, allocate
    /// the mark against the live world, survey the uplink, and load
    /// the kill-switch ownership record from `state` (the daemon's
    /// state file; `None` keeps the record in memory only).
    ///
    /// With `legacy`, the pre-rename build's leftovers (its kill-switch
    /// table, resolv.conf temp, early-boot unit; a link still under its
    /// TUN name is only reported) are handled once — AFTER the record
    /// loads (the legacy table's ownership proof; the state directory
    /// was migrated before this runs) and BEFORE the preserved switch is
    /// released or anything connects (`settle_startup`).
    pub fn startup(
        runtime: tokio::runtime::Handle,
        tun_ifname: String,
        dns: DnsConfig,
        ipv6: Ipv6Desired,
        kill_switch_posture: KillSwitchPosture,
        state: Option<StateStore>,
        legacy: Option<&LegacyHost>,
    ) -> Result<Self, NetStartupError> {
        let kill_switch = KillSwitchRecord::load(state);
        let recorded_generation = kill_switch.installed();
        // Everything netlink runs INSIDE one block_on: the
        // connection constructor itself needs an active reactor at
        // call time (calling it on a plain thread panics in
        // netlink-sys), and the surveys share the executor.
        let (mark, uplink_ifname, handle) = runtime.block_on(async {
            let (connection, handle, _) =
                rtnetlink::new_connection().map_err(|e| NetStartupError::Netlink(e.to_string()))?;
            tokio::spawn(connection);
            let mut executor = RtnetlinkExecutor::new(handle.clone());
            let allocation = veilport_net::mark::allocate(&mut executor).await?;
            // Warn-and-continue (the 2026-12-05 owner decision): a
            // foreign rule that uses the mark in a way the survey
            // cannot resolve does not block startup, but the operator
            // is told which rule and why the bypass mark may collide.
            for rule in &allocation.unresolved {
                tracing::warn!(
                    rule = %rule,
                    "a foreign nftables rule uses the packet mark in a way the \
                     collision survey cannot resolve; the bypass mark may collide with it"
                );
            }
            let mark = allocation.mark;
            let uplink = detect_uplink(&handle).await;
            Ok::<_, NetStartupError>((mark, uplink, handle))
        })?;
        let rt_tables = std::fs::read_to_string("/etc/iproute2/rt_tables").unwrap_or_default();
        let generation = AtomicU32::new(first_generation(kill_switch.installed()));
        let context = Self {
            mark,
            handle,
            runtime,
            tun_ifname,
            rt_tables,
            dns,
            ipv6,
            uplink_ifname,
            kill_switch_posture,
            kill_switch,
            generation,
        };
        context.settle_startup(
            |context| {
                if let Some(host) = legacy {
                    context.run_legacy_pass(host, recorded_generation);
                }
            },
            veilport_net::session::release_preserved,
        );
        Ok(context)
    }

    /// THE STARTUP ORDER the upgrade path depends on: the legacy pass
    /// first — while the record still names the generation that proves
    /// the previous build's table — and only then the release of a
    /// preserved switch (a release first would forget that proof and
    /// strand the legacy drop table).
    pub(crate) fn settle_startup(
        &self,
        legacy_pass: impl FnOnce(&Self),
        release: impl FnOnce(
            KillSwitchPosture,
            Option<GenerationId>,
        ) -> Result<Option<GenerationId>, KillSwitchError>,
    ) {
        legacy_pass(self);
        self.release_preserved_switch(release);
    }

    /// The previous build's leftovers ([`veilport_net::legacy::cleanup_legacy`]),
    /// logged one line per action. Runs its blocking nftables calls
    /// inline on the startup thread (via `block_on`, never a worker).
    fn run_legacy_pass(&self, host: &LegacyHost, recorded_generation: Option<GenerationId>) {
        let report = self.runtime.block_on(veilport_net::legacy::cleanup_legacy(
            &self.handle,
            &veilport_net::legacy::LegacyCleanupInputs {
                recorded_generation,
                posture: self.kill_switch_posture,
                bypass_mark: self.mark,
                uplink_ifname: self.uplink_ifname.as_deref(),
                configured_tun_ifname: &self.tun_ifname,
                resolv_conf: &host.resolv_conf,
                systemd_unit_dir: &host.systemd_unit_dir,
            },
        ));
        // `Removed(g)` leaves the record naming g: the release that
        // follows finds no table of ours and settles it. `Converted`
        // keeps it (the new table carries the same generation).
        crate::upgrade::emit(&crate::upgrade::legacy_cleanup_notes(
            &report,
            &host.resolv_conf,
        ));
        crate::upgrade::emit(&crate::upgrade::legacy_rt_tables_notes(&self.rt_tables));
        if report.needs_daemon_reload() {
            crate::upgrade::reload_systemd();
        }
    }

    /// The startup release: a switch a former `permanent` posture
    /// preserved comes down once the config no longer says
    /// `permanent`, so an `off` (or `on`) daemon does not keep blocking
    /// the host until a connect. Never fails startup: a refused
    /// removal (a lookalike, a netfilter error) is logged and the
    /// record kept, so the next apply still proves the table.
    /// `release` is [`veilport_net::session::release_preserved`] in
    /// production.
    pub fn release_preserved_switch(
        &self,
        release: impl FnOnce(
            KillSwitchPosture,
            Option<GenerationId>,
        ) -> Result<Option<GenerationId>, KillSwitchError>,
    ) {
        let recorded = self.kill_switch.installed();
        match release(self.kill_switch_posture, recorded) {
            Ok(Some(generation)) => {
                self.kill_switch.record_removed(generation);
                tracing::info!(
                    generation = generation.0,
                    posture = ?self.kill_switch_posture,
                    "released the kill switch a former permanent posture preserved"
                );
            }
            Ok(None) => {}
            Err(error) => tracing::warn!(
                %error,
                posture = ?self.kill_switch_posture,
                "the preserved kill switch could not be released; it stays armed and on record"
            ),
        }
    }

    /// The next kill-switch generation: 1, 2, 3, … per daemon
    /// process — or, when a preserved switch is on record, counting
    /// on PAST its generation (a restarted daemon never re-mints the
    /// marker of the table it is about to replace).
    pub fn next_generation(&self) -> GenerationId {
        GenerationId(self.generation.fetch_add(1, Ordering::SeqCst).into())
    }
}

/// The generation counter's start: one past the recorded generation
/// (wrapping back to 1 past the counter's range), else 1.
fn first_generation(recorded: Option<GenerationId>) -> u32 {
    recorded
        .and_then(|GenerationId(generation)| u32::try_from(generation.checked_add(1)?).ok())
        .unwrap_or(1)
}

/// The interface index for `name`, via the link dump — the same
/// netlink view the route transaction commits against (no C-ABI
/// call: the workspace denies unsafe).
pub async fn ifindex_by_name(handle: &rtnetlink::Handle, name: &str) -> Option<u32> {
    use futures_util::StreamExt;
    let mut links = handle.link().get().execute();
    while let Some(message) = links.next().await {
        let Ok(message) = message else { continue };
        for attribute in &message.attributes {
            if let rtnetlink::packet_route::link::LinkAttribute::IfName(if_name) = attribute
                && if_name == name
            {
                return Some(message.header.index);
            }
        }
    }
    None
}

/// Assigns the TUN's contract addresses (the bot round's P1): the
/// engine creates the device but tun.rs leaves address application
/// to the MANAGER — without `10.2.0.2/32` (and the v6 address when
/// tunnelled), traffic routed into the TUN sources from the uplink
/// address and the peer cannot return it. Idempotent (a duplicate
/// add is ENEXIST, swallowed — reconnect reuses the same TUN name).
pub async fn assign_tun_addresses(
    handle: &rtnetlink::Handle,
    ifindex: u32,
    ipv6_tunneled: bool,
) -> Result<(), String> {
    let plan = veilport_protocol::tun::TunAddressPlan::contract();
    let mut failures = Vec::new();
    for address in [Some(plan.ipv4), ipv6_tunneled.then_some(plan.ipv6)]
        .into_iter()
        .flatten()
    {
        if let Err(error) = handle
            .address()
            .add(ifindex, address.address, address.prefix_len)
            .execute()
            .await
        {
            // EEXIST on reconnect: the address is already ours.
            let text = error.to_string();
            if !text.contains("File exists") {
                failures.push(format!(
                    "assign {} on {}: {}",
                    address.address, ifindex, text
                ));
            }
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

/// Brings the interface UP (RTM_NEWLINK flags+mask): protun's
/// `InterfaceState::Up` only means the TUN STREAM registered — the
/// kernel link itself stays administratively DOWN until the manager
/// raises it (the wg-quick role; the route commit's ENETDOWN without
/// it).
pub async fn set_link_up(handle: &rtnetlink::Handle, ifindex: u32) -> Result<(), String> {
    use rtnetlink::packet_route::link::{LinkFlags, LinkMessage};
    let mut message = LinkMessage::default();
    message.header.index = ifindex;
    message.header.flags |= LinkFlags::Up;
    message.header.change_mask |= LinkFlags::Up;
    handle
        .link()
        .set(message)
        .execute()
        .await
        .map_err(|e| format!("set link up: {e}"))
}

/// Waits (bounded) for the interface to report IFF_UP: the engine
/// creates the TUN asynchronously and sets it up moments after its
/// sockets open — a route commit against a DOWN device fails with
/// ENETDOWN (the IT-32 race). `false` on the deadline: the caller
/// refuses typed, never guessing.
pub async fn wait_link_up(
    handle: &rtnetlink::Handle,
    ifindex: u32,
    deadline: std::time::Instant,
) -> bool {
    use futures_util::StreamExt;
    loop {
        let mut links = handle.link().get().execute();
        let mut up = false;
        while let Some(message) = links.next().await {
            let Ok(message) = message else { continue };
            if message.header.index == ifindex {
                up = message
                    .header
                    .flags
                    .contains(rtnetlink::packet_route::link::LinkFlags::Up);
            }
        }
        if up {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

/// The v4 default route's interface name (the uplink the kill switch
/// probes): lowest-metric default in the MAIN TABLE wins — the bypass
/// rules route through main, so a zero-metric default in an unrelated
/// policy table must not beat the usable DHCP default (the bot
/// round's P2: cross-table metric ranking probed the wrong uplink on
/// multi-VPN hosts). `None` when no main-table default exists.
pub async fn detect_uplink(handle: &rtnetlink::Handle) -> Option<String> {
    use futures_util::StreamExt;
    use rtnetlink::packet_route::route::{RouteAttribute, RouteMessage};
    // (metric, ifindex) of the best default so far.
    let mut best: Option<(u32, u32)> = None;
    let mut routes = handle.route().get(RouteMessage::default()).execute();
    while let Some(message) = routes.next().await {
        let Ok(message) = message else { continue };
        if message.header.destination_prefix_length != 0 {
            continue; // not a default route
        }
        if message.header.address_family != rtnetlink::packet_route::AddressFamily::Inet {
            continue; // the v4 default is the kill switch's uplink
        }
        let mut oif = None;
        // The metric defaults to ZERO, not u32::MAX (the rust gate's
        // P2): the kernel emits RTA_PRIORITY only when non-zero, so a
        // plain zero-metric default carries NO attribute — a u32::MAX
        // default would rank it BELOW a metric-100 DHCP default and
        // the switch would probe the wrong uplink.
        let mut priority = 0u32;
        // MAIN TABLE only (table 254): the header's byte field is the
        // compatibility marker when >255 ids ride the attribute —
        // read the attribute when present, else the header byte.
        let mut table = message.header.table as u32;
        for attribute in &message.attributes {
            match attribute {
                RouteAttribute::Oif(index) => oif = Some(*index),
                RouteAttribute::Priority(metric) => priority = *metric,
                RouteAttribute::Table(id) => table = *id,
                _ => {}
            }
        }
        if table != 254 {
            continue; // another manager's policy table
        }
        if let Some(index) = oif
            && best.is_none_or(|(metric, _)| priority < metric)
        {
            best = Some((priority, index));
        }
    }
    let (_, ifindex) = best?;
    // Resolve the index to a name via the link dump.
    let mut links = handle.link().get().execute();
    while let Some(message) = links.next().await {
        let Ok(message) = message else { continue };
        if message.header.index != ifindex {
            continue;
        }
        for attribute in &message.attributes {
            if let rtnetlink::packet_route::link::LinkAttribute::IfName(name) = attribute {
                return Some(name.clone());
            }
        }
    }
    None
}

/// A netlink-free test context (no startup surveys): the record and
/// the generation counter seed exactly as `startup` seeds them.
#[cfg(test)]
pub(crate) fn test_context(
    runtime: &tokio::runtime::Runtime,
    kill_switch_posture: KillSwitchPosture,
    state: Option<StateStore>,
) -> NetContext {
    // The rtnetlink handle needs a reactor even to CONSTRUCT — the
    // caller's runtime supplies one and stays alive for the
    // context's lifetime (its handle is a field).
    let handle = runtime.block_on(async { rtnetlink::new_connection().expect("netlink").1 });
    let kill_switch = KillSwitchRecord::load(state);
    let generation = AtomicU32::new(first_generation(kill_switch.installed()));
    NetContext {
        mark: 0x0010_0001,
        handle,
        runtime: runtime.handle().clone(),
        tun_ifname: "pw-test0".to_owned(),
        rt_tables: String::new(),
        dns: DnsConfig {
            mode: veilport_net::dns::DnsMode::None,
            servers: vec![],
            routing: veilport_net::dns::DnsRouting::ThroughVpn,
        },
        ipv6: Ipv6Desired::Blocked,
        uplink_ifname: None,
        kill_switch_posture,
        kill_switch,
        generation,
    }
}

/// A fresh per-test state file under the temp dir (no tempfile dev
/// dependency in this crate): `tag` keeps concurrent tests apart.
#[cfg(test)]
pub(crate) fn test_state_store(tag: &str) -> StateStore {
    let dir = std::env::temp_dir().join(format!("pw-netctx-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    StateStore::new(dir.join("state.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime")
    }

    #[test]
    fn generations_advance_from_one() {
        let runtime = runtime();
        let context = test_context(&runtime, KillSwitchPosture::On, None);
        assert_eq!(context.next_generation(), GenerationId(1));
        assert_eq!(context.next_generation(), GenerationId(2));
        assert_eq!(context.next_generation(), GenerationId(3));
    }

    /// The record survives a daemon RESTART through the state file:
    /// a fresh context over the same file names the preserved table's
    /// generation as its prior (the live marker proves against it),
    /// and its counter starts PAST that generation.
    #[test]
    fn the_kill_switch_record_survives_a_restart() {
        let store = test_state_store("restart");
        let runtime = runtime();
        let first = test_context(&runtime, KillSwitchPosture::Permanent, Some(store.clone()));
        assert_eq!(first.kill_switch.installed(), None);
        let generation = first.next_generation();
        first.kill_switch.record_installed(generation);
        drop(first);

        let restarted = test_context(&runtime, KillSwitchPosture::Permanent, Some(store.clone()));
        assert_eq!(restarted.kill_switch.installed(), Some(generation));
        assert_eq!(
            veilport_net::kill_switch::decide_live(
                Some(&[generation]),
                restarted.kill_switch.installed()
            ),
            veilport_net::kill_switch::ApplyDecision::ReplaceOwned(generation),
            "the preserved table is ours after a restart"
        );
        assert_ne!(
            restarted.next_generation(),
            generation,
            "a restarted daemon never re-mints the recorded marker"
        );
        let _ = std::fs::remove_dir_all(store.path().parent().expect("dir"));
    }

    /// Only the removed generation comes off the record; a removal
    /// clears the persisted copy too.
    #[test]
    fn record_removed_clears_only_the_named_generation() {
        let store = test_state_store("removed");
        let record = KillSwitchRecord::load(Some(store.clone()));
        record.record_installed(GenerationId(4));
        record.record_removed(GenerationId(3));
        assert_eq!(record.installed(), Some(GenerationId(4)));
        record.record_removed(GenerationId(4));
        assert_eq!(record.installed(), None);
        assert_eq!(store.load().expect("state").kill_switch_generation, None);
        let _ = std::fs::remove_dir_all(store.path().parent().expect("dir"));
    }

    /// An unreadable state file never blocks startup: no record
    /// (fail closed — a live table then refuses as a lookalike).
    #[test]
    fn a_corrupt_state_file_loads_no_record() {
        let store = test_state_store("corrupt");
        std::fs::create_dir_all(store.path().parent().expect("dir")).expect("dir");
        std::fs::write(store.path(), b"{ not json").expect("write");
        assert_eq!(
            KillSwitchRecord::load(Some(store.clone())).installed(),
            None
        );
        let _ = std::fs::remove_dir_all(store.path().parent().expect("dir"));
    }

    #[test]
    fn the_counter_starts_past_the_record() {
        assert_eq!(first_generation(None), 1);
        assert_eq!(first_generation(Some(GenerationId(7))), 8);
        assert_eq!(first_generation(Some(GenerationId(u64::from(u32::MAX)))), 1);
    }

    /// `NetOpError` is the executor's string error — the context
    /// surfaces it verbatim, never guessing a layer.
    #[test]
    fn netstartuperror_renders_its_sources() {
        let error = NetStartupError::Netlink("boom".into());
        assert!(error.to_string().contains("netlink"));
        let error = NetStartupError::Mark(MarkError::Saturated);
        assert!(error.to_string().contains("saturated"));
    }

    // detect_uplink is netlink-live: proven by IT-32 in the netns
    // harness (a dummy uplink + default route → its name).

    /// The permanent → off/on change: startup releases the switch a
    /// former `permanent` posture preserved and clears the record —
    /// persisted, so a later restart does not try again. `permanent`
    /// keeps it untouched.
    #[test]
    fn startup_releases_a_preserved_switch_once_the_posture_leaves_permanent() {
        let runtime = runtime();
        for posture in [KillSwitchPosture::Off, KillSwitchPosture::On] {
            let store = test_state_store(&format!("release-{posture:?}"));
            let preserved = GenerationId(41);
            test_context(&runtime, KillSwitchPosture::Permanent, Some(store.clone()))
                .kill_switch
                .record_installed(preserved);
            let restarted = test_context(&runtime, posture, Some(store.clone()));
            let mut asked = None;
            restarted.release_preserved_switch(|seen, recorded| {
                asked = Some((seen, recorded));
                Ok(recorded) // the live remove succeeded
            });
            assert_eq!(asked, Some((posture, Some(preserved))));
            assert_eq!(restarted.kill_switch.installed(), None, "{posture:?}");
            assert_eq!(
                store.load().expect("state").kill_switch_generation,
                None,
                "the release is persisted"
            );
            let _ = std::fs::remove_dir_all(store.path().parent().expect("dir"));
        }
    }

    /// The upgrade path's ordering: the legacy pass runs FIRST, while
    /// the record still names the preserved generation (the previous
    /// build's table's proof), and the release only after it.
    #[test]
    fn startup_runs_the_legacy_pass_before_the_release() {
        let runtime = runtime();
        let preserved = GenerationId(17);
        let context = test_context(&runtime, KillSwitchPosture::Off, None);
        context.kill_switch.record_installed(preserved);
        let order = std::cell::RefCell::new(Vec::new());
        context.settle_startup(
            |context| {
                assert_eq!(
                    context.kill_switch.installed(),
                    Some(preserved),
                    "the legacy pass must still see the record"
                );
                order.borrow_mut().push("legacy");
            },
            |_, recorded| {
                order.borrow_mut().push("release");
                Ok(recorded)
            },
        );
        assert_eq!(*order.borrow(), ["legacy", "release"]);
        assert_eq!(context.kill_switch.installed(), None, "then released");
    }

    /// A refused release (a lookalike, a netfilter error) never fails
    /// startup and keeps the record, so the next apply still proves
    /// the table; under `permanent` nothing is released.
    #[test]
    fn a_refused_or_permanent_release_keeps_the_record() {
        let runtime = runtime();
        let preserved = GenerationId(9);
        let off = test_context(&runtime, KillSwitchPosture::Off, None);
        off.kill_switch.record_installed(preserved);
        off.release_preserved_switch(|_, _| Err(KillSwitchError::Lookalike));
        assert_eq!(off.kill_switch.installed(), Some(preserved));

        let permanent = test_context(&runtime, KillSwitchPosture::Permanent, None);
        permanent.kill_switch.record_installed(preserved);
        permanent.release_preserved_switch(veilport_net::session::release_preserved);
        assert_eq!(permanent.kill_switch.installed(), Some(preserved));
    }
}
