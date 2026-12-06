//! The upgrade path from the previous build (the ProtonWire → Veilport
//! rename): every name that build gave a kernel object or a file this
//! crate manages, and the ONE startup pass that cleans its leftovers up.
//!
//! Remove this module after the first Veilport release.
//!
//! The rules (the owner-approved rename policy):
//!
//! * Only NEW names are ever created; legacy names are only read here.
//! * A legacy object is deleted ONLY with ownership proof; a foreign
//!   object (a lookalike) is never deleted — it is reported, and the
//!   daemon logs it with the manual remediation.
//! * A stale legacy kill switch never silently survives: proven, it is
//!   removed (posture `off`/`on`) or converted IN ONE BATCH into the new
//!   `inet veilport` table at the same generation (posture `permanent`,
//!   so the host is never without a switch); unproven, it is left in
//!   place — fail closed, a drop table blocks rather than leaks — and
//!   reported.
//!
//! Entry point: [`cleanup_legacy`](crate::legacy::cleanup_legacy). Pure decisions
//! ([`decide_legacy_kill_switch`](crate::legacy::decide_legacy_kill_switch),
//! [`decide_legacy_link`](crate::legacy::decide_legacy_link)) are split from
//! the netlink/filesystem effects so every branch is unit-tested.

use std::fmt;
use std::path::{Path, PathBuf};

use rtnetlink::packet_core::Nla;
use rtnetlink::packet_route::link::{InfoData, InfoKind, InfoTun, LinkAttribute, LinkInfo};

use crate::kill_switch::{self, GenerationId, KillSwitchError};
use crate::session::KillSwitchPosture;
use crate::tables::TableKind;

/// The previous build's nftables kill-switch table (`inet protonwire`).
/// Remove after the first Veilport release.
pub const LEGACY_NFT_TABLE: &str = "protonwire";

/// The previous build's ownership-marker chain prefix
/// (`pw-gen-<16 hex>`). The new table's chains are `vp-*`; this prefix is
/// parsed ONLY inside [`LEGACY_NFT_TABLE`]. Remove after the first
/// Veilport release.
pub const LEGACY_MARKER_PREFIX: &str = "pw-gen-";

/// The previous build's default TUN interface name. Remove after the
/// first Veilport release.
pub const LEGACY_TUN_IFNAME: &str = "protonwire0";

/// The previous build's resolv.conf atomic-replace temp extension
/// (`/etc/resolv.conf` → `/etc/resolv.protonwire.tmp`). Remove after the
/// first Veilport release.
pub const LEGACY_RESOLV_TMP_EXTENSION: &str = "protonwire.tmp";

/// The previous build's resolv.conf header. A crash-left resolv.conf
/// may still carry it. Remove after the first Veilport release.
pub const LEGACY_RESOLV_HEADER: &str = "# Managed by ProtonWire";

/// The previous build's early-boot unit name. Remove after the first
/// Veilport release.
pub const LEGACY_EARLY_UNIT_NAME: &str = "protonwire-early-firewall.service";

/// The ExecStart line the previous build rendered into
/// [`LEGACY_EARLY_UNIT_NAME`] — the unit file's ownership proof.
/// Remove after the first Veilport release.
const LEGACY_EARLY_UNIT_EXEC: &str = "ExecStart=/usr/bin/protonwire early-firewall apply";

/// The previous build's rt_tables names, accepted as aliases of
/// [`TableKind::canonical_name`] for one release. Remove after the first
/// Veilport release.
pub fn legacy_rt_table_name(kind: TableKind) -> &'static str {
    match kind {
        TableKind::Main => "protonwire-main",
        TableKind::Bypass => "protonwire-bypass",
        TableKind::Lan => "protonwire-lan",
    }
}

/// Whether `content`'s first line is the previous build's resolv.conf
/// header.
pub fn has_legacy_resolv_header(content: &str) -> bool {
    content
        .lines()
        .next()
        .is_some_and(|first| first.starts_with(LEGACY_RESOLV_HEADER))
}

// ---------------------------------------------------------------------------
// The legacy `inet protonwire` kill switch
// ---------------------------------------------------------------------------

/// Why a legacy table was NOT touched (each is a lookalike or an
/// ambiguity — fail closed, the daemon logs it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyRefusal {
    /// More than one table named `protonwire` (families cannot be told
    /// apart) — never guess.
    Ambiguous { tables: usize },
    /// The table carries no `pw-gen-<16 hex>` marker chain.
    NoMarker,
    /// The table carries several marker chains.
    SeveralMarkers(Vec<GenerationId>),
    /// A marker, but the daemon holds no kill-switch record to prove it
    /// against (names are forgeable; the private record is the proof).
    NoRecord { marker: GenerationId },
    /// A marker that is not the recorded generation.
    RecordMismatch {
        marker: GenerationId,
        recorded: GenerationId,
    },
}

impl fmt::Display for LegacyRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ambiguous { tables } => {
                write!(f, "{tables} nftables tables are named `{LEGACY_NFT_TABLE}`")
            }
            Self::NoMarker => write!(f, "the table carries no `{LEGACY_MARKER_PREFIX}` marker"),
            Self::SeveralMarkers(markers) => {
                write!(f, "the table carries {} marker chains", markers.len())
            }
            Self::NoRecord { marker } => write!(
                f,
                "marker {:016x} found but no kill-switch record proves it",
                marker.0
            ),
            Self::RecordMismatch { marker, recorded } => write!(
                f,
                "marker {:016x} does not match the recorded generation {:016x}",
                marker.0, recorded.0
            ),
        }?;
        write!(
            f,
            " — left in place; if it is yours, remove it with `nft delete table inet {LEGACY_NFT_TABLE}`"
        )
    }
}

/// What to do with the legacy kill switch (pure).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyKillSwitchAction {
    /// No legacy table.
    Nothing,
    /// Proven ours, posture `off`/`on`: delete it.
    Delete(GenerationId),
    /// Proven ours, posture `permanent`: replace it, in one batch, with
    /// an `inet veilport` table at the same generation.
    Convert(GenerationId),
    /// Not provably ours: leave it.
    Refuse(LegacyRefusal),
}

/// Decide from the observed legacy tables: `tables` = how many tables
/// are named [`LEGACY_NFT_TABLE`]; `markers` = the single table's
/// `pw-gen-` generations; `recorded` = the daemon's persisted kill-switch
/// generation (migrated from the previous build's state). Ownership is
/// EXACTLY one table with EXACTLY one marker equal to the record — the
/// same zero/one/many rule as [`kill_switch::decide_live`].
pub fn decide_legacy_kill_switch(
    tables: usize,
    markers: &[GenerationId],
    recorded: Option<GenerationId>,
    posture: KillSwitchPosture,
) -> LegacyKillSwitchAction {
    match tables {
        0 => return LegacyKillSwitchAction::Nothing,
        1 => {}
        tables => return LegacyKillSwitchAction::Refuse(LegacyRefusal::Ambiguous { tables }),
    }
    let marker = match markers {
        [] => return LegacyKillSwitchAction::Refuse(LegacyRefusal::NoMarker),
        [marker] => *marker,
        several => {
            return LegacyKillSwitchAction::Refuse(LegacyRefusal::SeveralMarkers(several.to_vec()));
        }
    };
    match recorded {
        None => LegacyKillSwitchAction::Refuse(LegacyRefusal::NoRecord { marker }),
        Some(recorded) if recorded != marker => {
            LegacyKillSwitchAction::Refuse(LegacyRefusal::RecordMismatch { marker, recorded })
        }
        Some(_) if posture == KillSwitchPosture::Permanent => {
            LegacyKillSwitchAction::Convert(marker)
        }
        Some(_) => LegacyKillSwitchAction::Delete(marker),
    }
}

/// What the legacy kill-switch pass did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyKillSwitchOutcome {
    /// No `inet protonwire` table existed.
    Absent,
    /// The proven legacy table was deleted (posture `off`/`on`). The
    /// record still names this generation; the daemon's usual
    /// `release_preserved` / connect flow settles it (no `veilport`
    /// table at that generation is success).
    Removed(GenerationId),
    /// Posture `permanent`: the legacy table was replaced, atomically, by
    /// an `inet veilport` idle switch at the SAME generation — the record
    /// stays valid as is.
    Converted(GenerationId),
    /// The conversion batch COMMITTED (the legacy table is gone, the new
    /// one is live at `generation`) but post-apply validation or the
    /// enforcement probe failed — treat the switch as unproven (FR-65).
    ConvertedUnverified {
        generation: GenerationId,
        error: String,
    },
    /// Not provably ours — left in place (fail closed).
    Refused(LegacyRefusal),
    /// A netfilter error; nothing is known to have changed.
    Failed(String),
}

/// The live legacy kill-switch pass. SYNCHRONOUS (blocking netfilter
/// calls), like the rest of [`kill_switch`].
pub fn cleanup_legacy_kill_switch(
    recorded: Option<GenerationId>,
    posture: KillSwitchPosture,
    bypass_mark: u32,
    uplink_ifname: Option<&str>,
) -> LegacyKillSwitchOutcome {
    let tables = match kill_switch::tables_named(LEGACY_NFT_TABLE) {
        Ok(tables) => tables,
        Err(error) => return LegacyKillSwitchOutcome::Failed(error.to_string()),
    };
    let markers = match tables.as_slice() {
        [table] => match kill_switch::marker_generations_with_prefix(table, LEGACY_MARKER_PREFIX) {
            Ok(markers) => markers,
            Err(error) => return LegacyKillSwitchOutcome::Failed(error.to_string()),
        },
        _ => Vec::new(),
    };
    match decide_legacy_kill_switch(tables.len(), &markers, recorded, posture) {
        LegacyKillSwitchAction::Nothing => LegacyKillSwitchOutcome::Absent,
        LegacyKillSwitchAction::Refuse(refusal) => LegacyKillSwitchOutcome::Refused(refusal),
        LegacyKillSwitchAction::Delete(generation) => match kill_switch::delete_table(&tables[0]) {
            Ok(()) => LegacyKillSwitchOutcome::Removed(generation),
            Err(error) => LegacyKillSwitchOutcome::Failed(error.to_string()),
        },
        LegacyKillSwitchAction::Convert(generation) => {
            let policy = crate::permanent::idle_policy(bypass_mark);
            let result = kill_switch::apply_replacing(
                "lo",
                uplink_ifname.unwrap_or("lo"),
                &policy,
                generation,
                Some(generation),
                Some(&tables[0]),
            );
            classify_conversion(generation, result, || {
                kill_switch::tables_named(LEGACY_NFT_TABLE).map(|t| t.is_empty())
            })
        }
    }
}

/// Classify a conversion's result: an error AFTER the batch committed
/// (the legacy table is gone) is `ConvertedUnverified`; an error before
/// it (the legacy table is still there, or we cannot tell) is `Failed`.
fn classify_conversion(
    generation: GenerationId,
    result: Result<(), KillSwitchError>,
    legacy_gone: impl FnOnce() -> Result<bool, KillSwitchError>,
) -> LegacyKillSwitchOutcome {
    match result {
        Ok(()) => LegacyKillSwitchOutcome::Converted(generation),
        Err(error) => match legacy_gone() {
            Ok(true) => LegacyKillSwitchOutcome::ConvertedUnverified {
                generation,
                error: error.to_string(),
            },
            _ => LegacyKillSwitchOutcome::Failed(error.to_string()),
        },
    }
}

// ---------------------------------------------------------------------------
// A leftover `protonwire0` link
// ---------------------------------------------------------------------------

/// IFLA_TUN_* attribute numbers (linux/if_link.h).
const IFLA_TUN_OWNER: u16 = 1;
const IFLA_TUN_GROUP: u16 = 2;
const IFLA_TUN_TYPE: u16 = 3;
const IFLA_TUN_PERSIST: u16 = 6;
const IFLA_TUN_NUM_QUEUES: u16 = 8;
const IFLA_TUN_NUM_DISABLED_QUEUES: u16 = 9;
/// IFF_TUN (layer 3) — as opposed to IFF_TAP.
const IFF_TUN: u8 = 0x01;

/// What the kernel reports about a link named [`LEGACY_TUN_IFNAME`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyLinkFacts {
    pub index: u32,
    /// `IFLA_INFO_KIND` is `tun`.
    pub is_tun_kind: bool,
    pub tun_type: Option<u8>,
    pub persist: Option<u8>,
    pub owner: Option<u32>,
    pub group: Option<u32>,
    pub num_queues: Option<u32>,
    pub num_disabled_queues: Option<u32>,
}

/// Why a `protonwire0` link was left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyLinkRefusal {
    /// The configured interface name IS `protonwire0` (an explicit
    /// `daemon.interface_name`) — it is the daemon's own live name.
    ConfiguredName,
    /// Not a tun device — someone else's link.
    NotTun,
    /// A TAP (layer-2) device — never ours.
    Tap,
    /// A file descriptor is still attached (a running process owns it).
    Attached,
    /// Owned by a non-root uid/gid — someone's own persistent device.
    UserOwned,
    /// The kernel did not report the attributes needed to prove it is
    /// orphaned (older kernel) — leave it.
    Unprovable,
    /// An unattached, PERSISTENT layer-3 tun. The previous build never
    /// set `TUNSETPERSIST`, so its link died with its file descriptor:
    /// a persistent one was created by someone else (`ip tuntap add`,
    /// another tool). The name alone is no ownership proof — reported,
    /// never deleted.
    Persistent,
}

/// What to do with a `protonwire0` link (pure).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyLinkAction {
    Nothing,
    Leave(LegacyLinkRefusal),
}

/// The rule: a `protonwire0` link is NEVER deleted, only classified for
/// the report. The previous build never set `TUNSETPERSIST`, so the
/// kernel destroyed its tun when the old daemon's file descriptor
/// closed (exit or crash alike): no link that survives to this start can
/// be one it left behind. What remains is a live process's link
/// (attached), someone else's link (not a tun, a TAP, user-owned, or a
/// persistent tun), or one the kernel cannot describe — each reported
/// with its reason so the administrator decides.
pub fn decide_legacy_link(
    configured_tun_ifname: &str,
    facts: Option<&LegacyLinkFacts>,
) -> LegacyLinkAction {
    let Some(facts) = facts else {
        return LegacyLinkAction::Nothing;
    };
    if configured_tun_ifname == LEGACY_TUN_IFNAME {
        return LegacyLinkAction::Leave(LegacyLinkRefusal::ConfiguredName);
    }
    if !facts.is_tun_kind {
        return LegacyLinkAction::Leave(LegacyLinkRefusal::NotTun);
    }
    match facts.tun_type {
        Some(IFF_TUN) => {}
        Some(_) => return LegacyLinkAction::Leave(LegacyLinkRefusal::Tap),
        None => return LegacyLinkAction::Leave(LegacyLinkRefusal::Unprovable),
    }
    if facts.owner.is_some_and(|uid| uid != 0) || facts.group.is_some_and(|gid| gid != 0) {
        return LegacyLinkAction::Leave(LegacyLinkRefusal::UserOwned);
    }
    match (facts.num_queues, facts.num_disabled_queues) {
        (Some(0), Some(0) | None) if facts.persist == Some(1) => {
            LegacyLinkAction::Leave(LegacyLinkRefusal::Persistent)
        }
        (Some(0), Some(0) | None) => LegacyLinkAction::Leave(LegacyLinkRefusal::Unprovable),
        (Some(_), _) | (_, Some(_)) => LegacyLinkAction::Leave(LegacyLinkRefusal::Attached),
        (None, None) => LegacyLinkAction::Leave(LegacyLinkRefusal::Unprovable),
    }
}

/// Fold a link's `IFLA_INFO_DATA` tun attributes into `facts`.
fn read_tun_attributes(facts: &mut LegacyLinkFacts, attributes: &[InfoTun]) {
    for attribute in attributes {
        let mut value = vec![0_u8; attribute.value_len()];
        attribute.emit_value(&mut value);
        let as_u8 = value.first().copied();
        let as_u32 = <[u8; 4]>::try_from(value.as_slice())
            .ok()
            .map(u32::from_ne_bytes);
        match attribute.kind() {
            IFLA_TUN_TYPE => facts.tun_type = as_u8,
            IFLA_TUN_PERSIST => facts.persist = as_u8,
            IFLA_TUN_OWNER => facts.owner = as_u32,
            IFLA_TUN_GROUP => facts.group = as_u32,
            IFLA_TUN_NUM_QUEUES => facts.num_queues = as_u32,
            IFLA_TUN_NUM_DISABLED_QUEUES => facts.num_disabled_queues = as_u32,
            _ => {}
        }
    }
}

/// Read a link message's facts (pure over the parsed attributes).
fn link_facts(index: u32, attributes: &[LinkAttribute]) -> LegacyLinkFacts {
    let mut facts = LegacyLinkFacts {
        index,
        ..Default::default()
    };
    for attribute in attributes {
        let LinkAttribute::LinkInfo(infos) = attribute else {
            continue;
        };
        for info in infos {
            match info {
                LinkInfo::Kind(InfoKind::Tun) => facts.is_tun_kind = true,
                LinkInfo::Data(InfoData::Tun(tun)) => read_tun_attributes(&mut facts, tun),
                _ => {}
            }
        }
    }
    facts
}

/// What the legacy link pass found (it never deletes — see
/// [`decide_legacy_link`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyLinkOutcome {
    Absent,
    Left(LegacyLinkRefusal),
    Failed(String),
}

/// The live legacy link pass (async: the daemon's rtnetlink handle):
/// reports a link still named `protonwire0`; never deletes it.
pub async fn cleanup_legacy_link(
    handle: &rtnetlink::Handle,
    configured_tun_ifname: &str,
) -> LegacyLinkOutcome {
    use futures_util::StreamExt;
    let mut facts = None;
    let mut links = handle.link().get().execute();
    while let Some(message) = links.next().await {
        let message = match message {
            Ok(message) => message,
            Err(error) => return LegacyLinkOutcome::Failed(error.to_string()),
        };
        let named_legacy = message.attributes.iter().any(|attribute| {
            matches!(attribute, LinkAttribute::IfName(name) if name == LEGACY_TUN_IFNAME)
        });
        if named_legacy {
            facts = Some(link_facts(message.header.index, &message.attributes));
        }
    }
    match decide_legacy_link(configured_tun_ifname, facts.as_ref()) {
        LegacyLinkAction::Nothing => LegacyLinkOutcome::Absent,
        LegacyLinkAction::Leave(refusal) => LegacyLinkOutcome::Left(refusal),
    }
}

// ---------------------------------------------------------------------------
// Files: the resolv.conf temp and header, the early-boot unit
// ---------------------------------------------------------------------------

/// What a legacy file pass did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyFileOutcome {
    Absent,
    Removed,
    /// Present but not provably ours (reason) — left.
    Left(&'static str),
    Failed(String),
}

/// The legacy resolv.conf temp path next to `resolv_conf`.
pub fn legacy_resolv_tmp_path(resolv_conf: &Path) -> PathBuf {
    resolv_conf.with_extension(LEGACY_RESOLV_TMP_EXTENSION)
}

/// Remove a stale `/etc/resolv.protonwire.tmp` (a crash between the
/// previous build's write and rename): only a REGULAR file (never a
/// symlink — never followed) owned by root or by this process's uid.
pub fn cleanup_legacy_resolv_tmp(resolv_conf: &Path) -> LegacyFileOutcome {
    use std::os::unix::fs::MetadataExt;
    let path = legacy_resolv_tmp_path(resolv_conf);
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return LegacyFileOutcome::Absent;
        }
        Err(error) => return LegacyFileOutcome::Failed(error.to_string()),
    };
    if !metadata.file_type().is_file() {
        return LegacyFileOutcome::Left("not a regular file");
    }
    let euid = nix::unistd::geteuid().as_raw();
    if metadata.uid() != 0 && metadata.uid() != euid {
        return LegacyFileOutcome::Left("owned by another user");
    }
    match std::fs::remove_file(&path) {
        Ok(()) => LegacyFileOutcome::Removed,
        Err(error) => LegacyFileOutcome::Failed(error.to_string()),
    }
}

/// Whether the live resolv.conf still carries the previous build's
/// header — a crash leftover pointing at the old tunnel's resolver. The
/// daemon holds no evidence to restore it, so it only WARNS (the header
/// is never ownership; nothing is rewritten here).
pub fn resolv_conf_has_legacy_header(resolv_conf: &Path) -> bool {
    std::fs::read_to_string(resolv_conf).is_ok_and(|content| has_legacy_resolv_header(&content))
}

/// Remove the previous build's early-boot unit from `unit_dir`
/// (`/etc/systemd/system`): only a REGULAR file carrying the previous
/// build's ExecStart line, plus its `network-pre.target.requires/`
/// symlink. Under posture `permanent` it is removed only once the new
/// [`crate::permanent::EARLY_UNIT_NAME`] exists beside it — never a
/// window with neither. `Removed` means the caller must run
/// `systemctl daemon-reload`. (No build installed this unit so far;
/// the pass is a safety net for when installation lands.)
pub fn cleanup_legacy_early_unit(unit_dir: &Path, posture: KillSwitchPosture) -> LegacyFileOutcome {
    let unit = unit_dir.join(LEGACY_EARLY_UNIT_NAME);
    let metadata = match std::fs::symlink_metadata(&unit) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return LegacyFileOutcome::Absent;
        }
        Err(error) => return LegacyFileOutcome::Failed(error.to_string()),
    };
    if !metadata.file_type().is_file() {
        return LegacyFileOutcome::Left("not a regular file");
    }
    let ours = std::fs::read_to_string(&unit).is_ok_and(|content| {
        content
            .lines()
            .any(|line| line.trim() == LEGACY_EARLY_UNIT_EXEC)
    });
    if !ours {
        return LegacyFileOutcome::Left("not the previous build's unit");
    }
    if posture == KillSwitchPosture::Permanent
        && !unit_dir.join(crate::permanent::EARLY_UNIT_NAME).is_file()
    {
        return LegacyFileOutcome::Left("permanent posture and the new unit is not installed yet");
    }
    let requires = unit_dir
        .join("network-pre.target.requires")
        .join(LEGACY_EARLY_UNIT_NAME);
    if std::fs::symlink_metadata(&requires).is_ok_and(|m| m.file_type().is_symlink())
        && let Err(error) = std::fs::remove_file(&requires)
    {
        return LegacyFileOutcome::Failed(error.to_string());
    }
    match std::fs::remove_file(&unit) {
        Ok(()) => LegacyFileOutcome::Removed,
        Err(error) => LegacyFileOutcome::Failed(error.to_string()),
    }
}

// ---------------------------------------------------------------------------
// The startup entry point
// ---------------------------------------------------------------------------

/// The daemon's inputs to [`cleanup_legacy`].
#[derive(Debug, Clone)]
pub struct LegacyCleanupInputs<'a> {
    /// The persisted kill-switch generation — the state dir MUST be
    /// migrated before this is read (it is the legacy table's proof).
    pub recorded_generation: Option<GenerationId>,
    /// The configured kill-switch posture.
    pub posture: KillSwitchPosture,
    /// The daemon's freshly allocated bypass mark (a `permanent`
    /// conversion permits it, like the early-boot switch does).
    pub bypass_mark: u32,
    /// The detected uplink (the conversion's enforcement probe egress;
    /// `lo` when none).
    pub uplink_ifname: Option<&'a str>,
    /// The configured TUN name (`daemon.interface_name`).
    pub configured_tun_ifname: &'a str,
    /// `/etc/resolv.conf`.
    pub resolv_conf: &'a Path,
    /// `/etc/systemd/system`.
    pub systemd_unit_dir: &'a Path,
}

/// Everything the legacy pass did — the daemon logs each non-trivial
/// field (a `Refused`/`Left`/`Failed` as a warning with the remediation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyCleanupReport {
    pub kill_switch: LegacyKillSwitchOutcome,
    pub link: LegacyLinkOutcome,
    pub resolv_tmp: LegacyFileOutcome,
    /// The live resolv.conf still carries the previous build's header.
    pub resolv_legacy_header: bool,
    pub early_unit: LegacyFileOutcome,
}

impl LegacyCleanupReport {
    /// Whether a legacy unit was removed (the caller runs
    /// `systemctl daemon-reload`).
    pub fn needs_daemon_reload(&self) -> bool {
        self.early_unit == LegacyFileOutcome::Removed
    }
}

/// THE STARTUP LEGACY PASS. Call once per daemon start, AFTER the state
/// dir migration and the bypass-mark allocation, BEFORE
/// `release_preserved_switch` and before any connect (a later apply
/// would otherwise leave the legacy drop table behind, and a release
/// would forget the generation that proves it). Never fails startup:
/// every refusal or error lands in the report.
///
/// Runs the blocking nftables pass inline — call it from the daemon's
/// startup `block_on` (or `spawn_blocking`), never on a tokio worker.
pub async fn cleanup_legacy(
    handle: &rtnetlink::Handle,
    inputs: &LegacyCleanupInputs<'_>,
) -> LegacyCleanupReport {
    let kill_switch = cleanup_legacy_kill_switch(
        inputs.recorded_generation,
        inputs.posture,
        inputs.bypass_mark,
        inputs.uplink_ifname,
    );
    let link = cleanup_legacy_link(handle, inputs.configured_tun_ifname).await;
    LegacyCleanupReport {
        kill_switch,
        link,
        resolv_tmp: cleanup_legacy_resolv_tmp(inputs.resolv_conf),
        resolv_legacy_header: resolv_conf_has_legacy_header(inputs.resolv_conf),
        early_unit: cleanup_legacy_early_unit(inputs.systemd_unit_dir, inputs.posture),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtnetlink::packet_core::DefaultNla;

    const G: GenerationId = GenerationId(0x2a);

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vp-legacy-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // --- kill switch decisions ---

    #[test]
    fn no_legacy_table_does_nothing() {
        assert_eq!(
            decide_legacy_kill_switch(0, &[], Some(G), KillSwitchPosture::On),
            LegacyKillSwitchAction::Nothing
        );
    }

    #[test]
    fn a_proven_legacy_table_is_deleted_under_off_and_on() {
        for posture in [KillSwitchPosture::Off, KillSwitchPosture::On] {
            assert_eq!(
                decide_legacy_kill_switch(1, &[G], Some(G), posture),
                LegacyKillSwitchAction::Delete(G)
            );
        }
    }

    #[test]
    fn a_proven_legacy_table_is_converted_under_permanent() {
        assert_eq!(
            decide_legacy_kill_switch(1, &[G], Some(G), KillSwitchPosture::Permanent),
            LegacyKillSwitchAction::Convert(G)
        );
    }

    #[test]
    fn lookalikes_and_ambiguity_are_refused() {
        use LegacyKillSwitchAction::Refuse;
        let on = KillSwitchPosture::On;
        assert_eq!(
            decide_legacy_kill_switch(2, &[], Some(G), on),
            Refuse(LegacyRefusal::Ambiguous { tables: 2 })
        );
        assert_eq!(
            decide_legacy_kill_switch(1, &[], Some(G), on),
            Refuse(LegacyRefusal::NoMarker)
        );
        assert_eq!(
            decide_legacy_kill_switch(1, &[G, GenerationId(1)], Some(G), on),
            Refuse(LegacyRefusal::SeveralMarkers(vec![G, GenerationId(1)]))
        );
        assert_eq!(
            decide_legacy_kill_switch(1, &[G], None, on),
            Refuse(LegacyRefusal::NoRecord { marker: G })
        );
        assert_eq!(
            decide_legacy_kill_switch(1, &[G], Some(GenerationId(7)), KillSwitchPosture::Permanent),
            Refuse(LegacyRefusal::RecordMismatch {
                marker: G,
                recorded: GenerationId(7)
            })
        );
    }

    #[test]
    fn refusals_name_the_manual_remediation() {
        let text = LegacyRefusal::NoRecord { marker: G }.to_string();
        assert!(text.contains("nft delete table inet protonwire"), "{text}");
        assert!(text.contains("000000000000002a"), "{text}");
    }

    #[test]
    fn legacy_markers_parse_only_with_the_legacy_prefix() {
        let legacy = format!("{LEGACY_MARKER_PREFIX}{:016x}", G.0);
        assert_eq!(
            GenerationId::from_chain_name_with_prefix(&legacy, LEGACY_MARKER_PREFIX),
            Some(G)
        );
        // The new table never accepts the old prefix, and vice versa.
        assert_eq!(GenerationId::from_chain_name(&legacy), None);
        assert_eq!(
            GenerationId::from_chain_name_with_prefix(&G.marker_chain_name(), LEGACY_MARKER_PREFIX),
            None
        );
        assert_ne!(LEGACY_MARKER_PREFIX, kill_switch::MARKER_PREFIX);
    }

    #[test]
    fn a_conversion_error_is_classified_by_whether_the_batch_committed() {
        let error = || Err(KillSwitchError::Validation("probe".into()));
        assert_eq!(
            classify_conversion(G, Ok(()), || unreachable!()),
            LegacyKillSwitchOutcome::Converted(G)
        );
        assert!(matches!(
            classify_conversion(G, error(), || Ok(true)),
            LegacyKillSwitchOutcome::ConvertedUnverified { generation, .. } if generation == G
        ));
        assert!(matches!(
            classify_conversion(G, error(), || Ok(false)),
            LegacyKillSwitchOutcome::Failed(_)
        ));
        assert!(matches!(
            classify_conversion(G, error(), || Err(KillSwitchError::Lookalike)),
            LegacyKillSwitchOutcome::Failed(_)
        ));
    }

    // --- link decisions ---

    fn orphan_tun() -> LegacyLinkFacts {
        LegacyLinkFacts {
            index: 9,
            is_tun_kind: true,
            tun_type: Some(IFF_TUN),
            persist: Some(1),
            owner: None,
            group: None,
            num_queues: Some(0),
            num_disabled_queues: Some(0),
        }
    }

    /// An unattached root/unowned PERSISTENT tun under the legacy name
    /// cannot be the previous build's (it never set TUNSETPERSIST): it
    /// is reported, never deleted — the name is no ownership proof.
    #[test]
    fn a_persistent_orphan_tun_is_reported_never_deleted() {
        assert_eq!(
            decide_legacy_link("veilport0", Some(&orphan_tun())),
            LegacyLinkAction::Leave(LegacyLinkRefusal::Persistent)
        );
        let root_owned = LegacyLinkFacts {
            owner: Some(0),
            group: Some(0),
            ..orphan_tun()
        };
        assert_eq!(
            decide_legacy_link("veilport0", Some(&root_owned)),
            LegacyLinkAction::Leave(LegacyLinkRefusal::Persistent)
        );
        // Not persistent yet unattached: a link mid-teardown, or one the
        // kernel does not describe — still never deleted.
        for persist in [Some(0), None] {
            let facts = LegacyLinkFacts {
                persist,
                ..orphan_tun()
            };
            assert_eq!(
                decide_legacy_link("veilport0", Some(&facts)),
                LegacyLinkAction::Leave(LegacyLinkRefusal::Unprovable),
                "{facts:?}"
            );
        }
    }

    #[test]
    fn anything_not_provably_an_orphaned_tun_is_left() {
        use LegacyLinkAction::Leave;
        assert_eq!(
            decide_legacy_link("veilport0", None),
            LegacyLinkAction::Nothing
        );
        assert_eq!(
            decide_legacy_link(LEGACY_TUN_IFNAME, Some(&orphan_tun())),
            Leave(LegacyLinkRefusal::ConfiguredName)
        );
        let cases = [
            (
                LegacyLinkFacts {
                    is_tun_kind: false,
                    ..orphan_tun()
                },
                LegacyLinkRefusal::NotTun,
            ),
            (
                LegacyLinkFacts {
                    tun_type: Some(0x02),
                    ..orphan_tun()
                },
                LegacyLinkRefusal::Tap,
            ),
            (
                LegacyLinkFacts {
                    tun_type: None,
                    ..orphan_tun()
                },
                LegacyLinkRefusal::Unprovable,
            ),
            (
                LegacyLinkFacts {
                    owner: Some(1000),
                    ..orphan_tun()
                },
                LegacyLinkRefusal::UserOwned,
            ),
            (
                LegacyLinkFacts {
                    group: Some(100),
                    ..orphan_tun()
                },
                LegacyLinkRefusal::UserOwned,
            ),
            (
                LegacyLinkFacts {
                    num_queues: Some(1),
                    ..orphan_tun()
                },
                LegacyLinkRefusal::Attached,
            ),
            (
                LegacyLinkFacts {
                    num_disabled_queues: Some(1),
                    ..orphan_tun()
                },
                LegacyLinkRefusal::Attached,
            ),
            (
                LegacyLinkFacts {
                    num_queues: None,
                    num_disabled_queues: None,
                    ..orphan_tun()
                },
                LegacyLinkRefusal::Unprovable,
            ),
        ];
        for (facts, refusal) in cases {
            assert_eq!(
                decide_legacy_link("veilport0", Some(&facts)),
                Leave(refusal),
                "{facts:?}"
            );
        }
    }

    #[test]
    fn tun_attributes_decode_from_link_info() {
        let tun = vec![
            InfoTun::Other(DefaultNla::new(IFLA_TUN_TYPE, vec![IFF_TUN])),
            InfoTun::Other(DefaultNla::new(IFLA_TUN_PERSIST, vec![1])),
            InfoTun::Other(DefaultNla::new(
                IFLA_TUN_OWNER,
                0_u32.to_ne_bytes().to_vec(),
            )),
            InfoTun::Other(DefaultNla::new(
                IFLA_TUN_GROUP,
                5_u32.to_ne_bytes().to_vec(),
            )),
            InfoTun::Other(DefaultNla::new(
                IFLA_TUN_NUM_QUEUES,
                0_u32.to_ne_bytes().to_vec(),
            )),
            InfoTun::Other(DefaultNla::new(
                IFLA_TUN_NUM_DISABLED_QUEUES,
                2_u32.to_ne_bytes().to_vec(),
            )),
            InfoTun::Other(DefaultNla::new(42, vec![9, 9])),
        ];
        let attributes = vec![
            LinkAttribute::IfName(LEGACY_TUN_IFNAME.into()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::Tun),
                LinkInfo::Data(InfoData::Tun(tun)),
            ]),
        ];
        assert_eq!(
            link_facts(4, &attributes),
            LegacyLinkFacts {
                index: 4,
                is_tun_kind: true,
                tun_type: Some(IFF_TUN),
                persist: Some(1),
                owner: Some(0),
                group: Some(5),
                num_queues: Some(0),
                num_disabled_queues: Some(2),
            }
        );
        // A non-tun link reports nothing tun-shaped.
        let dummy = vec![LinkAttribute::LinkInfo(vec![LinkInfo::Kind(
            InfoKind::Dummy,
        )])];
        assert_eq!(
            link_facts(5, &dummy),
            LegacyLinkFacts {
                index: 5,
                ..Default::default()
            }
        );
    }

    // --- resolv.conf ---

    #[test]
    fn legacy_resolv_tmp_is_removed_when_a_regular_file_we_own() {
        let dir = scratch("resolv-tmp");
        let resolv = dir.join("resolv.conf");
        let tmp = legacy_resolv_tmp_path(&resolv);
        assert_eq!(tmp, dir.join("resolv.protonwire.tmp"));
        assert_eq!(
            cleanup_legacy_resolv_tmp(&resolv),
            LegacyFileOutcome::Absent
        );
        std::fs::write(&tmp, "# Managed by ProtonWire — DO NOT EDIT\n").unwrap();
        assert_eq!(
            cleanup_legacy_resolv_tmp(&resolv),
            LegacyFileOutcome::Removed
        );
        assert!(!tmp.exists());
        // The NEW temp name is not the legacy pass's to touch.
        let new_tmp = resolv.with_extension(crate::dns::RESOLV_TMP_EXTENSION);
        std::fs::write(&new_tmp, "x").unwrap();
        assert_eq!(
            cleanup_legacy_resolv_tmp(&resolv),
            LegacyFileOutcome::Absent
        );
        assert!(new_tmp.exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_legacy_resolv_tmp_symlink_or_directory_is_left() {
        let dir = scratch("resolv-link");
        let resolv = dir.join("resolv.conf");
        let target = dir.join("precious");
        std::fs::write(&target, "keep").unwrap();
        let tmp = legacy_resolv_tmp_path(&resolv);
        std::os::unix::fs::symlink(&target, &tmp).unwrap();
        assert_eq!(
            cleanup_legacy_resolv_tmp(&resolv),
            LegacyFileOutcome::Left("not a regular file")
        );
        assert!(target.exists() && std::fs::symlink_metadata(&tmp).is_ok());
        std::fs::remove_file(&tmp).unwrap();
        std::fs::create_dir(&tmp).unwrap();
        assert_eq!(
            cleanup_legacy_resolv_tmp(&resolv),
            LegacyFileOutcome::Left("not a regular file")
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn both_headers_read_as_managed_but_only_the_old_one_as_legacy() {
        let legacy = "# Managed by ProtonWire — DO NOT EDIT\nnameserver 10.2.0.1\n";
        let current = crate::dns::render_resolv_conf(&[]);
        assert!(has_legacy_resolv_header(legacy));
        assert!(!has_legacy_resolv_header(&current));
        assert!(crate::dns::is_managed_resolv_conf(legacy));
        assert!(crate::dns::is_managed_resolv_conf(&current));
        assert!(!crate::dns::is_managed_resolv_conf("nameserver 1.1.1.1\n"));
        // Only the FIRST line counts.
        assert!(!has_legacy_resolv_header(
            "nameserver 1.1.1.1\n# Managed by ProtonWire\n"
        ));

        let dir = scratch("resolv-header");
        let resolv = dir.join("resolv.conf");
        assert!(!resolv_conf_has_legacy_header(&resolv), "absent file");
        std::fs::write(&resolv, legacy).unwrap();
        assert!(resolv_conf_has_legacy_header(&resolv));
        std::fs::write(&resolv, &current).unwrap();
        assert!(!resolv_conf_has_legacy_header(&resolv));
        std::fs::remove_dir_all(&dir).ok();
    }

    // --- the early-boot unit ---

    fn legacy_unit_body() -> String {
        crate::permanent::render_early_unit().replace("/usr/bin/veilport", "/usr/bin/protonwire")
    }

    fn install_legacy_unit(dir: &Path) -> (PathBuf, PathBuf) {
        let unit = dir.join(LEGACY_EARLY_UNIT_NAME);
        std::fs::write(&unit, legacy_unit_body()).unwrap();
        let requires_dir = dir.join("network-pre.target.requires");
        std::fs::create_dir_all(&requires_dir).unwrap();
        let link = requires_dir.join(LEGACY_EARLY_UNIT_NAME);
        std::os::unix::fs::symlink(&unit, &link).unwrap();
        (unit, link)
    }

    #[test]
    fn the_legacy_early_unit_is_removed_with_its_requires_link() {
        let dir = scratch("unit-on");
        assert_eq!(
            cleanup_legacy_early_unit(&dir, KillSwitchPosture::On),
            LegacyFileOutcome::Absent
        );
        let (unit, link) = install_legacy_unit(&dir);
        assert!(legacy_unit_body().contains(LEGACY_EARLY_UNIT_EXEC));
        assert_eq!(
            cleanup_legacy_early_unit(&dir, KillSwitchPosture::On),
            LegacyFileOutcome::Removed
        );
        assert!(!unit.exists());
        assert!(std::fs::symlink_metadata(&link).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn under_permanent_the_legacy_unit_waits_for_the_new_one() {
        let dir = scratch("unit-permanent");
        let (unit, _) = install_legacy_unit(&dir);
        assert_eq!(
            cleanup_legacy_early_unit(&dir, KillSwitchPosture::Permanent),
            LegacyFileOutcome::Left("permanent posture and the new unit is not installed yet")
        );
        assert!(unit.exists(), "never a window with neither unit");
        std::fs::write(
            dir.join(crate::permanent::EARLY_UNIT_NAME),
            crate::permanent::render_early_unit(),
        )
        .unwrap();
        assert_eq!(
            cleanup_legacy_early_unit(&dir, KillSwitchPosture::Permanent),
            LegacyFileOutcome::Removed
        );
        assert!(!unit.exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_foreign_unit_under_the_legacy_name_is_left() {
        let dir = scratch("unit-foreign");
        let unit = dir.join(LEGACY_EARLY_UNIT_NAME);
        std::fs::write(
            &unit,
            "[Service]\nExecStart=/usr/local/bin/something-else\n",
        )
        .unwrap();
        assert_eq!(
            cleanup_legacy_early_unit(&dir, KillSwitchPosture::Off),
            LegacyFileOutcome::Left("not the previous build's unit")
        );
        assert!(unit.exists());
        std::fs::remove_file(&unit).unwrap();
        std::os::unix::fs::symlink("/dev/null", &unit).unwrap();
        assert_eq!(
            cleanup_legacy_early_unit(&dir, KillSwitchPosture::Off),
            LegacyFileOutcome::Left("not a regular file"),
            "a masked unit (symlink to /dev/null) is the admin's"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_report_asks_for_a_reload_only_after_a_unit_removal() {
        let mut report = LegacyCleanupReport {
            kill_switch: LegacyKillSwitchOutcome::Absent,
            link: LegacyLinkOutcome::Absent,
            resolv_tmp: LegacyFileOutcome::Absent,
            resolv_legacy_header: false,
            early_unit: LegacyFileOutcome::Absent,
        };
        assert!(!report.needs_daemon_reload());
        report.early_unit = LegacyFileOutcome::Removed;
        assert!(report.needs_daemon_reload());
    }

    #[test]
    fn legacy_rt_table_names_cover_every_kind() {
        for kind in TableKind::ALL {
            let legacy = legacy_rt_table_name(kind);
            assert!(legacy.starts_with("protonwire-"));
            assert_eq!(
                legacy.trim_start_matches("protonwire-"),
                kind.canonical_name().trim_start_matches("veilport-")
            );
        }
    }
}
