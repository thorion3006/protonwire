//! The daemon's upgrade path from the pre-rename build.
//!
//! **Remove this module after the first Veilport release** (together
//! with `veilport_store::legacy` and `veilport_net::legacy`, which own
//! every legacy spelling — this module names none of its own).
//!
//! Start-up order, which `main` wires through [`run_startup_gate`]:
//!
//! 1. The legacy socket ([`clean_legacy_socket`]): an old daemon still LISTENING on the
//!    legacy socket refuses start-up (both would contend for the state
//!    directory and the kernel objects); a stale, non-listening,
//!    root-owned socket and its directory are removed. The daemon binds
//!    only the new socket.
//! 2. The store's migrate-once of the state and cache directories
//!    ([`migration_notes`]), BEFORE any store, cache or session opens. A
//!    refused state migration is fatal (fail closed: the legacy tree
//!    holds the session and the kill-switch record). A found legacy
//!    state tree is recorded ([`veilport_store::legacy::record_upgrade`])
//!    as the durable upgrade evidence the socket-group alias requires.
//! 3. `veilport_net::legacy::cleanup_legacy` inside
//!    [`crate::netctx::NetContext::startup`], after the record loads and
//!    before the preserved switch is released; its report is logged by
//!    [`legacy_cleanup_notes`].
//!
//! Every action is logged as ONE concise line ([`Note`]); the store's
//! migration itself logs nothing, so nothing is logged twice. Nothing
//! here logs a secret: only paths, generations and refusal reasons.

use std::io;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use veilport_net::legacy::{
    LegacyCleanupReport, LegacyFileOutcome, LegacyKillSwitchOutcome, LegacyLinkOutcome,
};
use veilport_store::legacy::{DirMigration, LegacyLayout, MigrationReport, MoveMethod};
use veilport_store::paths::ConfigPaths;

/// How loud a [`Note`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteLevel {
    Info,
    Warn,
    Error,
}

/// One log line describing one upgrade action (or refusal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub level: NoteLevel,
    pub message: String,
}

impl Note {
    fn info(message: String) -> Self {
        Self {
            level: NoteLevel::Info,
            message,
        }
    }
    fn warn(message: String) -> Self {
        Self {
            level: NoteLevel::Warn,
            message,
        }
    }
    fn error(message: String) -> Self {
        Self {
            level: NoteLevel::Error,
            message,
        }
    }
}

/// Logs every note at its level.
pub fn emit(notes: &[Note]) {
    for note in notes {
        match note.level {
            NoteLevel::Info => {
                tracing::info!(target: "veilport_daemon::upgrade", "{}", note.message)
            }
            NoteLevel::Warn => {
                tracing::warn!(target: "veilport_daemon::upgrade", "{}", note.message)
            }
            NoteLevel::Error => {
                tracing::error!(target: "veilport_daemon::upgrade", "{}", note.message);
            }
        }
    }
}

// ---------------------------------------------------------------------
// 1. The legacy socket
// ---------------------------------------------------------------------

/// What [`clean_legacy_socket`] found and did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacySocketOutcome {
    /// No legacy socket directory.
    Absent,
    /// The stale socket (if any) was removed; `dir_removed` says whether
    /// the directory went too (it stays when it holds anything else).
    Removed { socket: bool, dir_removed: bool },
    /// A process still accepts connections on the legacy socket: an old
    /// daemon is running. Nothing was touched.
    Live,
    /// Not provably ours (reason) — left in place.
    Left(&'static str),
    /// A filesystem step failed.
    Failed(String),
}

/// Removes a stale legacy socket and its directory: the directory must
/// be a real directory (never a followed symlink) owned by `owner_uid`;
/// the socket inside must be a socket owned by `owner_uid` that REFUSES
/// connections (no listener). A listening socket is reported
/// [`LegacySocketOutcome::Live`] and left alone. The directory is
/// removed only once empty (`rmdir`).
pub fn clean_legacy_socket(dir: &Path, name: &str, owner_uid: u32) -> LegacySocketOutcome {
    let dir_meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return LegacySocketOutcome::Absent;
        }
        Err(error) => return LegacySocketOutcome::Failed(error.to_string()),
    };
    if !dir_meta.file_type().is_dir() {
        return LegacySocketOutcome::Left("the socket directory is not a directory");
    }
    if dir_meta.uid() != owner_uid {
        return LegacySocketOutcome::Left("the socket directory is not root-owned");
    }
    let socket = dir.join(name);
    let socket_removed = match std::fs::symlink_metadata(&socket) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return LegacySocketOutcome::Failed(error.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return LegacySocketOutcome::Left("the socket path is not a socket");
            }
            if meta.uid() != owner_uid {
                return LegacySocketOutcome::Left("the socket is not root-owned");
            }
            match UnixStream::connect(&socket) {
                Ok(_) => return LegacySocketOutcome::Live,
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {}
                Err(_) => return LegacySocketOutcome::Left("the socket could not be probed"),
            }
            if let Err(error) = std::fs::remove_file(&socket) {
                return LegacySocketOutcome::Failed(error.to_string());
            }
            true
        }
    };
    let dir_removed = std::fs::remove_dir(dir).is_ok();
    if !socket_removed && !dir_removed {
        return LegacySocketOutcome::Left("the socket directory holds other files");
    }
    LegacySocketOutcome::Removed {
        socket: socket_removed,
        dir_removed,
    }
}

/// The notes for a legacy socket pass, and whether start-up must stop
/// (an old daemon is still serving).
#[must_use]
pub fn legacy_socket_notes(dir: &Path, outcome: &LegacySocketOutcome) -> (Vec<Note>, bool) {
    let dir = dir.display();
    match outcome {
        LegacySocketOutcome::Absent => (Vec::new(), false),
        LegacySocketOutcome::Removed {
            socket,
            dir_removed,
        } => {
            let what = match (socket, dir_removed) {
                (true, true) => "stale socket and its directory",
                (true, false) => "stale socket (the directory holds other files and stays)",
                (false, _) => "empty socket directory",
            };
            (
                vec![Note::info(format!(
                    "removed the previous build's {what} at {dir}"
                ))],
                false,
            )
        }
        LegacySocketOutcome::Live => (
            vec![Note::error(format!(
                "the previous build's daemon is still serving at {dir}; stop it before \
                 starting this daemon (both would own the same state and kill switch)"
            ))],
            true,
        ),
        LegacySocketOutcome::Left(reason) => (
            vec![Note::warn(format!(
                "left the previous build's socket directory {dir}: {reason}"
            ))],
            false,
        ),
        LegacySocketOutcome::Failed(error) => (
            vec![Note::warn(format!(
                "could not clean the previous build's socket directory {dir}: {error}"
            ))],
            false,
        ),
    }
}

// ---------------------------------------------------------------------
// 2. The state and cache directories
// ---------------------------------------------------------------------

fn dir_notes(kind: &str, outcome: &DirMigration, fatal_on_refusal: bool) -> Option<Note> {
    match outcome {
        DirMigration::NotApplicable | DirMigration::NoLegacy => None,
        DirMigration::Moved { from, to, method } => {
            let how = match method {
                MoveMethod::Rename => "renamed",
                MoveMethod::Copy => "copied across filesystems",
                MoveMethod::IntoExisting => "merged into the empty, pre-mounted new directory",
            };
            Some(Note::info(format!(
                "migrated the {kind} directory {} to {} ({how})",
                from.display(),
                to.display()
            )))
        }
        DirMigration::KeptNew { legacy } => Some(Note::warn(format!(
            "both the {kind} directory and the previous build's {} exist; using the new one \
             and leaving the old one untouched (remove it once satisfied)",
            legacy.display()
        ))),
        DirMigration::RemovedLegacy { legacy } => Some(Note::info(format!(
            "removed the previous build's {kind} directory {} (regenerable)",
            legacy.display()
        ))),
        DirMigration::Refused { legacy, error } if fatal_on_refusal => Some(Note::error(format!(
            "refused to migrate the previous build's {kind} directory {}: {error}; \
             not starting, so the session and the kill-switch record are not lost",
            legacy.display()
        ))),
        DirMigration::Refused { legacy, error } => Some(Note::warn(format!(
            "ignored the previous build's {kind} directory {}: {error}",
            legacy.display()
        ))),
    }
}

/// The notes for a migration report, and `Err` when the report blocks
/// start-up ([`MigrationReport::blocking`]).
pub fn migration_notes(report: &MigrationReport) -> (Vec<Note>, Result<(), String>) {
    let notes = [
        dir_notes("state", &report.state, true),
        dir_notes("cache", &report.cache, false),
    ]
    .into_iter()
    .flatten()
    .collect();
    let verdict = match report.blocking() {
        Some(DirMigration::Refused { legacy, error }) => Err(format!(
            "the previous build's state directory {} was not migrated: {error}",
            legacy.display()
        )),
        Some(_) => Err("the previous build's state directory was not migrated".to_owned()),
        None => Ok(()),
    };
    (notes, verdict)
}

// ---------------------------------------------------------------------
// Steps 1 + 2 together: the start-up gate
// ---------------------------------------------------------------------

/// Where the gate looks for the previous build's leftovers.
#[derive(Debug, Clone)]
pub struct UpgradeHost {
    /// The previous build's socket directory.
    pub socket_dir: PathBuf,
    /// The previous build's socket file name.
    pub socket_name: String,
    /// The uid the legacy socket and its directory must be owned by.
    pub owner_uid: u32,
    /// `None`: the production layout through
    /// [`veilport_store::legacy::migrate_system_layout`] (only for
    /// production-default paths). `Some((layout, trust_root))`: that
    /// layout, unconditionally, proven root-owned up to `trust_root`.
    pub layout: Option<(LegacyLayout, PathBuf)>,
}

impl UpgradeHost {
    /// The production host: `/run/protonwire`, root-owned, and the
    /// system layout.
    #[must_use]
    pub fn system() -> Self {
        use veilport_store::legacy::{LEGACY_SOCKET_DIR, LEGACY_SOCKET_NAME};
        Self {
            socket_dir: PathBuf::from(LEGACY_SOCKET_DIR),
            socket_name: LEGACY_SOCKET_NAME.to_owned(),
            owner_uid: 0,
            layout: None,
        }
    }
}

/// Why start-up must stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeStop {
    /// The previous build's daemon still serves its socket.
    OldDaemonRunning(String),
    /// The previous build's state directory was not migrated.
    StateNotMigrated(String),
}

impl UpgradeStop {
    /// The daemon's exit code: 1 for a contended runtime (the bind
    /// class), 15 for a refused state migration (the fs-trust/config
    /// refusal class).
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::OldDaemonRunning(_) => 1,
            Self::StateNotMigrated(_) => 15,
        }
    }
}

impl std::fmt::Display for UpgradeStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OldDaemonRunning(message) | Self::StateNotMigrated(message) => {
                f.write_str(message)
            }
        }
    }
}

/// Steps 1 and 2: the legacy socket, then the state and cache
/// migration. Call after tracing is up and BEFORE any store, cache or
/// session opens. `Ok(upgraded)` says whether there is positive
/// evidence this host ran the previous build (a stale legacy socket was
/// found, a legacy state tree was found now, or an earlier start
/// recorded one) — the socket-group alias requires it.
///
/// # Errors
/// [`UpgradeStop`] when start-up must stop.
pub fn run_startup_gate(host: &UpgradeHost, paths: &ConfigPaths) -> Result<bool, UpgradeStop> {
    let outcome = clean_legacy_socket(&host.socket_dir, &host.socket_name, host.owner_uid);
    let (notes, fatal) = legacy_socket_notes(&host.socket_dir, &outcome);
    emit(&notes);
    if fatal {
        return Err(UpgradeStop::OldDaemonRunning(format!(
            "the previous build's daemon is still running ({}); stop it first",
            host.socket_dir.join(&host.socket_name).display()
        )));
    }
    let mut upgraded = matches!(outcome, LegacySocketOutcome::Removed { .. });

    let report = match &host.layout {
        None => veilport_store::legacy::migrate_system_layout(paths),
        Some((layout, trust_root)) => {
            veilport_store::legacy::migrate_legacy_layout(paths, layout, trust_root)
        }
    };
    let (notes, verdict) = migration_notes(&report);
    emit(&notes);
    verdict.map_err(UpgradeStop::StateNotMigrated)?;

    let state_dir = veilport_store::legacy::state_dir(paths);
    if report.state.found_legacy() {
        upgraded = true;
        if let Err(error) = veilport_store::legacy::record_upgrade(state_dir) {
            emit(&[Note::warn(format!(
                "could not record the upgrade in {}: {error} (the deprecated socket group \
                 stops applying once the previous build's tree is gone)",
                state_dir.display()
            ))]);
        }
    }
    Ok(upgraded || veilport_store::legacy::host_was_upgraded(state_dir))
}

// ---------------------------------------------------------------------
// 3. Kernel objects and host files
// ---------------------------------------------------------------------

/// The notes for the net crate's legacy pass.
#[must_use]
pub fn legacy_cleanup_notes(report: &LegacyCleanupReport, resolv_conf: &Path) -> Vec<Note> {
    use veilport_net::legacy::{
        LEGACY_EARLY_UNIT_NAME, LEGACY_NFT_TABLE, LEGACY_TUN_IFNAME, legacy_resolv_tmp_path,
    };
    let mut notes = Vec::new();
    let table = format!("inet {LEGACY_NFT_TABLE}");
    match &report.kill_switch {
        LegacyKillSwitchOutcome::Absent => {}
        LegacyKillSwitchOutcome::Removed(generation) => notes.push(Note::info(format!(
            "removed the previous build's kill switch ({table}, generation {:016x})",
            generation.0
        ))),
        LegacyKillSwitchOutcome::Converted(generation) => notes.push(Note::info(format!(
            "replaced the previous build's permanent kill switch ({table}) with this \
             daemon's at the same generation {:016x}",
            generation.0
        ))),
        LegacyKillSwitchOutcome::ConvertedUnverified { generation, error } => {
            notes.push(Note::error(format!(
                "replaced the previous build's permanent kill switch ({table}) at generation \
                 {:016x}, but its enforcement is unproven: {error}",
                generation.0
            )));
        }
        LegacyKillSwitchOutcome::Refused(refusal) => notes.push(Note::warn(format!(
            "left the previous build's kill switch ({table}): {refusal}"
        ))),
        LegacyKillSwitchOutcome::Failed(error) => notes.push(Note::warn(format!(
            "could not clean the previous build's kill switch ({table}): {error}"
        ))),
    }
    match &report.link {
        LegacyLinkOutcome::Absent => {}
        LegacyLinkOutcome::Left(reason) => notes.push(Note::warn(format!(
            "left the link {LEGACY_TUN_IFNAME} ({reason:?}): the previous build never left a \
             link behind, so it is not ours; remove it with `ip link del {LEGACY_TUN_IFNAME}` \
             if nothing needs it"
        ))),
        LegacyLinkOutcome::Failed(error) => notes.push(Note::warn(format!(
            "could not remove the link {LEGACY_TUN_IFNAME}: {error}"
        ))),
    }
    let tmp = legacy_resolv_tmp_path(resolv_conf);
    file_note(&mut notes, &report.resolv_tmp, &tmp.display().to_string());
    if report.resolv_legacy_header {
        notes.push(Note::warn(format!(
            "{} still carries the previous build's managed header (a crash leftover pointing \
             at the old tunnel's resolver); restore it from your backup or your network manager",
            resolv_conf.display()
        )));
    }
    file_note(&mut notes, &report.early_unit, LEGACY_EARLY_UNIT_NAME);
    notes
}

fn file_note(notes: &mut Vec<Note>, outcome: &LegacyFileOutcome, what: &str) {
    match outcome {
        LegacyFileOutcome::Absent => {}
        LegacyFileOutcome::Removed => {
            notes.push(Note::info(format!("removed the previous build's {what}")))
        }
        LegacyFileOutcome::Left(reason) => {
            notes.push(Note::warn(format!("left {what}: {reason}")));
        }
        LegacyFileOutcome::Failed(error) => {
            notes.push(Note::warn(format!("could not remove {what}: {error}")));
        }
    }
}

/// One warning per `/etc/iproute2/rt_tables` entry still carrying a
/// previous build's table name (accepted as an alias for one release).
#[must_use]
pub fn legacy_rt_tables_notes(rt_tables: &str) -> Vec<Note> {
    let named = veilport_net::tables::parse_rt_tables(rt_tables);
    veilport_net::tables::legacy_named_tables(&named)
        .into_iter()
        .map(|(id, kind)| {
            Note::warn(format!(
                "/etc/iproute2/rt_tables names table {id} `{}`; rename it to `{}` (the old \
                 name is accepted for one release only)",
                veilport_net::legacy::legacy_rt_table_name(kind),
                kind.canonical_name()
            ))
        })
        .collect()
}

/// Runs `systemctl daemon-reload` after a legacy unit was removed, and
/// logs the result in one line.
pub fn reload_systemd() {
    match std::process::Command::new("systemctl")
        .arg("daemon-reload")
        .status()
    {
        Ok(status) if status.success() => {
            tracing::info!("reloaded systemd after removing the previous build's unit");
        }
        Ok(status) => tracing::warn!(%status, "systemctl daemon-reload failed"),
        Err(error) => tracing::warn!(%error, "systemctl daemon-reload could not run"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use veilport_net::kill_switch::GenerationId;
    use veilport_net::legacy::{LegacyLinkRefusal, LegacyRefusal};
    use veilport_net::tables::TableKind;
    use veilport_store::legacy::MigrationError;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vp-upgrade-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn me() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    // --- 1. the legacy socket ---

    #[test]
    fn an_absent_socket_directory_does_nothing() {
        let root = scratch("absent");
        let outcome = clean_legacy_socket(&root.join("missing"), "x.sock", me());
        assert_eq!(outcome, LegacySocketOutcome::Absent);
        let (notes, fatal) = legacy_socket_notes(&root, &outcome);
        assert!(notes.is_empty() && !fatal);
    }

    #[test]
    fn a_stale_socket_and_its_directory_are_removed() {
        let root = scratch("stale");
        let dir = root.join("run");
        std::fs::create_dir(&dir).unwrap();
        // Bound then dropped: the file stays, nothing listens.
        drop(UnixListener::bind(dir.join("x.sock")).unwrap());
        let outcome = clean_legacy_socket(&dir, "x.sock", me());
        assert_eq!(
            outcome,
            LegacySocketOutcome::Removed {
                socket: true,
                dir_removed: true
            }
        );
        assert!(!dir.exists());
        let (notes, fatal) = legacy_socket_notes(&dir, &outcome);
        assert!(!fatal);
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].level, NoteLevel::Info);
    }

    #[test]
    fn a_stale_socket_beside_other_files_keeps_the_directory() {
        let root = scratch("others");
        let dir = root.join("run");
        std::fs::create_dir(&dir).unwrap();
        drop(UnixListener::bind(dir.join("x.sock")).unwrap());
        std::fs::write(dir.join("other"), b"").unwrap();
        assert_eq!(
            clean_legacy_socket(&dir, "x.sock", me()),
            LegacySocketOutcome::Removed {
                socket: true,
                dir_removed: false
            }
        );
        assert!(dir.join("other").exists());
        assert!(!dir.join("x.sock").exists());
    }

    #[test]
    fn an_empty_socket_directory_is_removed() {
        let root = scratch("empty");
        let dir = root.join("run");
        std::fs::create_dir(&dir).unwrap();
        assert_eq!(
            clean_legacy_socket(&dir, "x.sock", me()),
            LegacySocketOutcome::Removed {
                socket: false,
                dir_removed: true
            }
        );
    }

    #[test]
    fn a_directory_of_foreign_files_is_left() {
        let root = scratch("foreign-files");
        let dir = root.join("run");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("other"), b"").unwrap();
        assert!(matches!(
            clean_legacy_socket(&dir, "x.sock", me()),
            LegacySocketOutcome::Left(_)
        ));
        assert!(dir.join("other").exists());
    }

    #[test]
    fn a_listening_socket_is_live_untouched_and_fatal() {
        let root = scratch("live");
        let dir = root.join("run");
        std::fs::create_dir(&dir).unwrap();
        let _listener = UnixListener::bind(dir.join("x.sock")).unwrap();
        let outcome = clean_legacy_socket(&dir, "x.sock", me());
        assert_eq!(outcome, LegacySocketOutcome::Live);
        assert!(dir.join("x.sock").exists());
        let (notes, fatal) = legacy_socket_notes(&dir, &outcome);
        assert!(fatal);
        assert_eq!(notes[0].level, NoteLevel::Error);
    }

    #[test]
    fn a_foreign_owner_is_left() {
        let root = scratch("owner");
        let dir = root.join("run");
        std::fs::create_dir(&dir).unwrap();
        drop(UnixListener::bind(dir.join("x.sock")).unwrap());
        let outcome = clean_legacy_socket(&dir, "x.sock", me().wrapping_add(1));
        assert!(matches!(outcome, LegacySocketOutcome::Left(_)));
        assert!(dir.join("x.sock").exists());
        let (notes, fatal) = legacy_socket_notes(&dir, &outcome);
        assert!(!fatal);
        assert_eq!(notes[0].level, NoteLevel::Warn);
    }

    #[test]
    fn a_symlinked_directory_is_never_followed() {
        let root = scratch("symlink");
        let real = root.join("real");
        std::fs::create_dir(&real).unwrap();
        drop(UnixListener::bind(real.join("x.sock")).unwrap());
        let link = root.join("run");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(matches!(
            clean_legacy_socket(&link, "x.sock", me()),
            LegacySocketOutcome::Left(_)
        ));
        assert!(real.join("x.sock").exists());
    }

    #[test]
    fn a_regular_file_at_the_socket_path_is_left() {
        let root = scratch("file");
        let dir = root.join("run");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("x.sock"), b"").unwrap();
        assert!(matches!(
            clean_legacy_socket(&dir, "x.sock", me()),
            LegacySocketOutcome::Left(_)
        ));
        assert!(dir.join("x.sock").exists());
    }

    #[test]
    fn a_failed_socket_cleanup_only_warns() {
        let (notes, fatal) =
            legacy_socket_notes(Path::new("/x"), &LegacySocketOutcome::Failed("boom".into()));
        assert!(!fatal);
        assert_eq!(notes[0].level, NoteLevel::Warn);
    }

    // --- 2. the state and cache directories ---

    fn report(state: DirMigration, cache: DirMigration) -> MigrationReport {
        MigrationReport { state, cache }
    }

    fn io_refusal(path: &str) -> DirMigration {
        DirMigration::Refused {
            legacy: PathBuf::from(path),
            error: MigrationError::Io {
                step: "renaming",
                path: PathBuf::from(path),
                source: io::Error::other("boom"),
            },
        }
    }

    #[test]
    fn nothing_to_migrate_is_silent_and_starts() {
        let (notes, verdict) =
            migration_notes(&report(DirMigration::NoLegacy, DirMigration::NotApplicable));
        assert!(notes.is_empty());
        assert!(verdict.is_ok());
    }

    #[test]
    fn a_moved_state_and_removed_cache_log_one_line_each() {
        let (notes, verdict) = migration_notes(&report(
            DirMigration::Moved {
                from: "/old/state".into(),
                to: "/new/state".into(),
                method: MoveMethod::Rename,
            },
            DirMigration::RemovedLegacy {
                legacy: "/old/cache".into(),
            },
        ));
        assert!(verdict.is_ok());
        assert_eq!(notes.len(), 2);
        assert!(notes.iter().all(|n| n.level == NoteLevel::Info));
        assert!(notes[0].message.contains("/old/state") && notes[0].message.contains("renamed"));
        assert!(notes[1].message.contains("/old/cache"));
    }

    #[test]
    fn a_cross_device_move_says_so() {
        let (notes, _) = migration_notes(&report(
            DirMigration::Moved {
                from: "/a".into(),
                to: "/b".into(),
                method: MoveMethod::Copy,
            },
            DirMigration::NoLegacy,
        ));
        assert!(notes[0].message.contains("copied"));
    }

    #[test]
    fn both_trees_existing_warns_and_starts() {
        let (notes, verdict) = migration_notes(&report(
            DirMigration::KeptNew {
                legacy: "/old/state".into(),
            },
            DirMigration::NoLegacy,
        ));
        assert!(verdict.is_ok());
        assert_eq!(notes[0].level, NoteLevel::Warn);
    }

    #[test]
    fn a_refused_state_migration_is_fatal() {
        let (notes, verdict) =
            migration_notes(&report(io_refusal("/old/state"), DirMigration::NoLegacy));
        assert_eq!(notes[0].level, NoteLevel::Error);
        let error = verdict.expect_err("a refused state migration must stop start-up");
        assert!(error.contains("/old/state"));
    }

    #[test]
    fn a_refused_cache_migration_only_warns() {
        let (notes, verdict) =
            migration_notes(&report(DirMigration::NoLegacy, io_refusal("/old/cache")));
        assert!(verdict.is_ok());
        assert_eq!(notes[0].level, NoteLevel::Warn);
    }

    /// The real store call: an untrusted (runner-owned, not root-owned)
    /// legacy state tree is refused, left in place, and blocks start-up.
    #[test]
    fn an_untrusted_legacy_state_tree_blocks_start_up_and_is_kept() {
        let root = scratch("untrusted");
        let legacy = LegacyLayout {
            system_config: root.join("old-config.yaml"),
            state_dir: root.join("old-state"),
            cache_dir: root.join("old-cache"),
        };
        std::fs::create_dir(&legacy.state_dir).unwrap();
        std::fs::write(legacy.state_dir.join("state.json"), b"{}").unwrap();
        let paths = ConfigPaths::rooted(&root.join("new"));
        let report = veilport_store::legacy::migrate_legacy_layout(&paths, &legacy, &root);
        let (_notes, verdict) = migration_notes(&report);
        if nix::unistd::geteuid().is_root() {
            // Root owns the tree, but the temp dir ancestors may not
            // pass: either outcome is consistent with the policy.
            return;
        }
        assert!(verdict.is_err(), "{report:?}");
        assert!(legacy.state_dir.join("state.json").exists());
        assert!(!paths.state_file.exists());
    }

    // --- the start-up gate (steps 1 + 2) ---

    fn gate_host(root: &Path) -> UpgradeHost {
        UpgradeHost {
            socket_dir: root.join("run-old"),
            socket_name: "old.sock".to_owned(),
            owner_uid: me(),
            layout: Some((
                LegacyLayout {
                    system_config: root.join("old-config.yaml"),
                    state_dir: root.join("old-state"),
                    cache_dir: root.join("old-cache"),
                },
                root.to_path_buf(),
            )),
        }
    }

    #[test]
    fn a_clean_host_passes_the_gate_without_evidence() {
        let root = scratch("gate-clean");
        let paths = ConfigPaths::rooted(&root.join("new"));
        assert_eq!(run_startup_gate(&gate_host(&root), &paths), Ok(false));
    }

    #[test]
    fn a_live_old_daemon_stops_the_gate_with_exit_1() {
        let root = scratch("gate-live");
        let host = gate_host(&root);
        std::fs::create_dir(&host.socket_dir).unwrap();
        let _listener = UnixListener::bind(host.socket_dir.join(&host.socket_name)).unwrap();
        let paths = ConfigPaths::rooted(&root.join("new"));
        let stop = run_startup_gate(&host, &paths).expect_err("an old daemon is serving");
        assert!(matches!(stop, UpgradeStop::OldDaemonRunning(_)));
        assert_eq!(stop.exit_code(), 1);
    }

    #[test]
    fn a_refused_state_migration_stops_the_gate_with_exit_15() {
        let root = scratch("gate-refused");
        let host = gate_host(&root);
        let legacy_state = &host.layout.as_ref().unwrap().0.state_dir;
        std::fs::create_dir(legacy_state).unwrap();
        std::fs::write(legacy_state.join("state.json"), b"{}").unwrap();
        // World-writable: refused on every runner, root included.
        std::fs::set_permissions(
            legacy_state,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o777),
        )
        .unwrap();
        let paths = ConfigPaths::rooted(&root.join("new"));
        let stop = run_startup_gate(&host, &paths).expect_err("fail closed");
        assert!(matches!(stop, UpgradeStop::StateNotMigrated(_)), "{stop:?}");
        assert_eq!(stop.exit_code(), 15);
        assert!(legacy_state.join("state.json").exists(), "nothing dropped");
    }

    #[test]
    fn a_stale_socket_or_a_recorded_upgrade_is_evidence() {
        let root = scratch("gate-evidence");
        let host = gate_host(&root);
        std::fs::create_dir(&host.socket_dir).unwrap();
        drop(UnixListener::bind(host.socket_dir.join(&host.socket_name)).unwrap());
        let paths = ConfigPaths::rooted(&root.join("new"));
        assert_eq!(run_startup_gate(&host, &paths), Ok(true), "stale socket");
        // Later boots: nothing legacy remains, the marker carries it.
        assert_eq!(run_startup_gate(&host, &paths), Ok(false));
        let state_dir = veilport_store::legacy::state_dir(&paths);
        std::fs::create_dir_all(state_dir).unwrap();
        veilport_store::legacy::record_upgrade(state_dir).unwrap();
        assert_eq!(run_startup_gate(&host, &paths), Ok(true), "recorded");
    }

    // --- 3. kernel objects and host files ---

    fn cleanup_report() -> LegacyCleanupReport {
        LegacyCleanupReport {
            kill_switch: LegacyKillSwitchOutcome::Absent,
            link: LegacyLinkOutcome::Absent,
            resolv_tmp: LegacyFileOutcome::Absent,
            resolv_legacy_header: false,
            early_unit: LegacyFileOutcome::Absent,
        }
    }

    const G: GenerationId = GenerationId(0x2a);

    #[test]
    fn a_clean_host_logs_nothing() {
        assert!(legacy_cleanup_notes(&cleanup_report(), Path::new("/etc/resolv.conf")).is_empty());
    }

    #[test]
    fn every_kill_switch_outcome_logs_one_line_at_its_level() {
        let cases = [
            (LegacyKillSwitchOutcome::Removed(G), NoteLevel::Info),
            (LegacyKillSwitchOutcome::Converted(G), NoteLevel::Info),
            (
                LegacyKillSwitchOutcome::ConvertedUnverified {
                    generation: G,
                    error: "probe".into(),
                },
                NoteLevel::Error,
            ),
            (
                LegacyKillSwitchOutcome::Refused(LegacyRefusal::NoMarker),
                NoteLevel::Warn,
            ),
            (LegacyKillSwitchOutcome::Failed("x".into()), NoteLevel::Warn),
        ];
        for (outcome, level) in cases {
            let mut report = cleanup_report();
            report.kill_switch = outcome.clone();
            let notes = legacy_cleanup_notes(&report, Path::new("/etc/resolv.conf"));
            assert_eq!(notes.len(), 1, "{outcome:?}");
            assert_eq!(notes[0].level, level, "{outcome:?}");
        }
    }

    #[test]
    fn a_refusal_carries_the_manual_remedy() {
        let mut report = cleanup_report();
        report.kill_switch =
            LegacyKillSwitchOutcome::Refused(LegacyRefusal::NoRecord { marker: G });
        let notes = legacy_cleanup_notes(&report, Path::new("/etc/resolv.conf"));
        assert!(notes[0].message.contains("nft delete table"), "{notes:?}");
    }

    #[test]
    fn link_and_file_outcomes_log_one_line_each() {
        let mut report = cleanup_report();
        report.link = LegacyLinkOutcome::Left(LegacyLinkRefusal::NotTun);
        report.resolv_tmp = LegacyFileOutcome::Removed;
        report.resolv_legacy_header = true;
        report.early_unit = LegacyFileOutcome::Left("not the previous build's unit");
        let notes = legacy_cleanup_notes(&report, Path::new("/etc/resolv.conf"));
        let levels: Vec<_> = notes.iter().map(|n| n.level).collect();
        assert_eq!(
            levels,
            [
                NoteLevel::Warn,
                NoteLevel::Info,
                NoteLevel::Warn,
                NoteLevel::Warn
            ]
        );
        report.link = LegacyLinkOutcome::Left(LegacyLinkRefusal::Persistent);
        report.resolv_tmp = LegacyFileOutcome::Failed("x".into());
        report.resolv_legacy_header = false;
        report.early_unit = LegacyFileOutcome::Removed;
        let notes = legacy_cleanup_notes(&report, Path::new("/etc/resolv.conf"));
        let levels: Vec<_> = notes.iter().map(|n| n.level).collect();
        assert_eq!(levels, [NoteLevel::Warn, NoteLevel::Warn, NoteLevel::Info]);
        assert!(notes[0].message.contains("ip link del"), "{notes:?}");
        assert!(report.needs_daemon_reload());
        report.link = LegacyLinkOutcome::Failed("x".into());
        report.resolv_tmp = LegacyFileOutcome::Absent;
        report.early_unit = LegacyFileOutcome::Absent;
        let notes = legacy_cleanup_notes(&report, Path::new("/etc/resolv.conf"));
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].level, NoteLevel::Warn);
    }

    #[test]
    fn legacy_rt_tables_names_warn_once_each() {
        let mut text = String::from("255 local\n51820 veilport-main\n");
        for (id, kind) in [(51821, TableKind::Bypass), (51822, TableKind::Lan)] {
            text.push_str(&format!(
                "{id} {}\n",
                veilport_net::legacy::legacy_rt_table_name(kind)
            ));
        }
        let notes = legacy_rt_tables_notes(&text);
        assert_eq!(notes.len(), 2);
        assert!(notes.iter().all(|n| n.level == NoteLevel::Warn));
        assert!(notes[0].message.contains("51821"));
        assert!(legacy_rt_tables_notes("51820 veilport-main\n").is_empty());
    }
}
