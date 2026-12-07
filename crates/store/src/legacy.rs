//! The upgrade path from the pre-rename (ProtonWire-era) on-disk layout.
//!
//! **Remove this whole module after the first Veilport release.** It is
//! the ONE place the store crate names the legacy spellings: every
//! constant below carries the same removal note, and no other module may
//! spell the old name (the rest of the crate imports from here).
//!
//! What it covers, in the order the daemon must run it at start-up —
//! after logging is initialized and BEFORE any store opens (the
//! encrypted cache, the session store, the state store, the kill-switch
//! and routing cleanup that reads `state.json`):
//!
//! 1. [`migrate_system_layout`] — the state directory moves as ONE unit
//!    (`state.json` with the kill-switch ownership record and the
//!    routing-table mapping, `cache.key` together with the encrypted
//!    `*.bin` cache it keys, `session.json`, `api-addresses.json`,
//!    `forwarded-port.owner`, `certificate-locks/`, `overlays/<uid>/`).
//!    One `rename(2)` when both paths share a filesystem (atomic); a
//!    copy-into-staging, rename-into-place, remove-legacy fallback across
//!    filesystems. The legacy tree must pass the [`crate::fs_trust`]
//!    directory walk first; an untrusted tree REFUSES (fail closed, never
//!    a silent fresh start that would drop the login or the kill-switch
//!    record — [`MigrationReport::blocking`] tells the daemon to stop).
//!    When both trees exist the new one wins, the legacy one is left
//!    untouched, and a warning names it (never a merge). An EMPTY new
//!    directory is not "a tree": it is removed, or — when it cannot be
//!    (a mount point, e.g. systemd `StateDirectory=` under
//!    `ProtectSystem=strict`) — the legacy tree is merged INTO it
//!    (resumable, legacy removed last; a failure blocks). The cache
//!    directory is regenerable: it is moved when the new one is absent
//!    (keeping `deadlines.json` backoff state and sparing one catalog
//!    refetch) and otherwise removed.
//! 2. [`choose_system_config`] — the admin-owned `/etc` document is
//!    never moved; the legacy path is READ (through the same strict
//!    load) only when the new one is absent; when both exist the legacy
//!    one is IGNORED with a warning.
//! 3. Deprecated aliases for one release: the default systemd credential
//!    names ([`legacy_credential_name`], consumed by
//!    [`crate::credential_input`]), the default socket group
//!    ([`resolve_socket_group`], only with upgrade evidence —
//!    [`host_was_upgraded`]), and the Secret Service entry
//!    (migrate-once inside [`crate::writable_store`]).
//!
//! Frozen on purpose (no migration needed, nothing here touches them):
//! the inner file names (brand-free), every schema version, the
//! `PWCACHE` cache magic, and the session envelope format (its digest is
//! an unlabeled SHA-256; no product label is bound into any key, AAD or
//! KDF input).

use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use crate::ConfigPaths;
use crate::config::DaemonSection;
use crate::fs_trust::{FsTrustError, ROOT_GID, ROOT_UID, verify_trusted_dir_owned_by};

/// The pre-rename system configuration document. Read-only fallback;
/// never moved. Remove after the first Veilport release.
pub const LEGACY_SYSTEM_CONFIG: &str = "/etc/protonwire/config.yaml";

/// The pre-rename daemon state directory. Remove after the first
/// Veilport release.
pub const LEGACY_STATE_DIR: &str = "/var/lib/protonwire";

/// The pre-rename cache directory. Remove after the first Veilport
/// release.
pub const LEGACY_CACHE_DIR: &str = "/var/cache/protonwire";

/// The pre-rename IPC socket directory (for the daemon's stale-socket
/// cleanup and the clients' one-release fallback; the store itself never
/// binds it). Remove after the first Veilport release.
pub const LEGACY_SOCKET_DIR: &str = "/run/protonwire";

/// The pre-rename IPC socket file name inside [`LEGACY_SOCKET_DIR`].
/// Remove after the first Veilport release.
pub const LEGACY_SOCKET_NAME: &str = "protonwire.sock";

/// The pre-rename default socket group (the packaged system group whose
/// members may reach the daemon socket). Remove after the first Veilport
/// release.
pub const LEGACY_SOCKET_GROUP: &str = "protonwire";

/// The pre-rename Secret Service `service` attribute of the session
/// entry (the `user` attribute, `session`, is unchanged). Remove after
/// the first Veilport release.
pub(crate) const LEGACY_KEYRING_SERVICE: &str = "protonwire";

/// The default systemd credential names and the pre-rename name each one
/// aliases for one release, as (new default, legacy name). Remove after
/// the first Veilport release.
const LEGACY_CREDENTIAL_NAMES: [(&str, &str); 3] = [
    ("veilport-session", "protonwire-session"),
    ("veilport-username", "protonwire-username"),
    ("veilport-password", "protonwire-password"),
];

/// The legacy alias of a DEFAULT systemd credential name, if it has one.
///
/// Only the built-in default names alias: an administrator who set
/// `account.systemd_credential_names` to anything else gets exactly what
/// they wrote. (A name explicitly set to the new default spelling is
/// indistinguishable from the default after parsing, and aliases too —
/// the same intent.)
#[must_use]
pub fn legacy_credential_name(name: &str) -> Option<&'static str> {
    LEGACY_CREDENTIAL_NAMES
        .iter()
        .find(|(new, _)| *new == name)
        .map(|(_, legacy)| *legacy)
}

/// The pre-rename locations, mirroring the [`ConfigPaths`] fields the
/// upgrade path needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyLayout {
    /// The legacy system configuration document.
    pub system_config: PathBuf,
    /// The legacy state directory (the parent of the legacy
    /// `state.json`).
    pub state_dir: PathBuf,
    /// The legacy cache directory.
    pub cache_dir: PathBuf,
}

impl LegacyLayout {
    /// The production legacy locations.
    #[must_use]
    pub fn system() -> Self {
        Self {
            system_config: PathBuf::from(LEGACY_SYSTEM_CONFIG),
            state_dir: PathBuf::from(LEGACY_STATE_DIR),
            cache_dir: PathBuf::from(LEGACY_CACHE_DIR),
        }
    }
}

// ---------------------------------------------------------------------
// System configuration: read-only fallback
// ---------------------------------------------------------------------

/// Which system configuration document to load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemConfigChoice {
    /// The path to hand to `SystemConfig::load_strict` (the same strict
    /// trust walk applies whichever path is chosen).
    pub path: PathBuf,
    /// `Some(new path)` when the legacy document was chosen because the
    /// new one is absent: the caller logs [`Self::deprecation_message`]
    /// once its subscriber is up (config loads before logging does).
    pub replaces: Option<PathBuf>,
    /// `Some(legacy path)` when BOTH documents exist: the new one is
    /// loaded and the legacy one is ignored — the caller logs
    /// [`Self::ignored_legacy_message`] so an administrator whose old
    /// settings (a `permanent` kill switch, LAN permits, a socket group)
    /// silently stopped applying is told why.
    pub ignored_legacy: Option<PathBuf>,
}

impl SystemConfigChoice {
    /// The one-line deprecation warning for a legacy choice.
    #[must_use]
    pub fn deprecation_message(&self) -> Option<String> {
        self.replaces.as_ref().map(|new| {
            format!(
                "loaded the system configuration from the deprecated path {}; move it to {} \
                 (the old path is read for one release only)",
                self.path.display(),
                new.display()
            )
        })
    }

    /// The one-line warning when the legacy document exists but the new
    /// one was loaded instead.
    #[must_use]
    pub fn ignored_legacy_message(&self) -> Option<String> {
        self.ignored_legacy.as_ref().map(|legacy| {
            format!(
                "both {} and the deprecated {} exist; loaded the former and IGNORED the latter \
                 (merge any settings you still need into the new file, then remove the old one)",
                self.path.display(),
                legacy.display()
            )
        })
    }

    /// Whether this choice saw the previous build's document (read or
    /// ignored) — evidence that this host was upgraded.
    #[must_use]
    pub fn saw_legacy(&self) -> bool {
        self.replaces.is_some() || self.ignored_legacy.is_some()
    }
}

/// Chooses between the new system configuration path and its legacy
/// fallback: the legacy document is chosen only when nothing at all
/// (not even a dangling symlink) sits at `new`, and something sits at
/// `legacy`. Anything else — including an `lstat` failure other than
/// absence — keeps `new`, so the strict load reports the real defect.
/// The new path always wins when both exist, and the choice then
/// names the ignored legacy document so the caller warns about it.
#[must_use]
pub fn choose_system_config(new: &Path, legacy: &Path) -> SystemConfigChoice {
    let new_absent = matches!(
        std::fs::symlink_metadata(new),
        Err(error) if error.kind() == io::ErrorKind::NotFound
    );
    let legacy_present = std::fs::symlink_metadata(legacy).is_ok();
    match (new_absent, legacy_present) {
        (true, true) => SystemConfigChoice {
            path: legacy.to_path_buf(),
            replaces: Some(new.to_path_buf()),
            ignored_legacy: None,
        },
        (false, true) => SystemConfigChoice {
            path: new.to_path_buf(),
            replaces: None,
            ignored_legacy: Some(legacy.to_path_buf()),
        },
        (_, false) => SystemConfigChoice::verbatim(new),
    }
}

impl SystemConfigChoice {
    /// `path` as given, with no legacy involvement (an explicit
    /// `--config`, or a caller that skips the upgrade path).
    #[must_use]
    pub fn verbatim(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            replaces: None,
            ignored_legacy: None,
        }
    }
}

/// The daemon's entry point for the config fallback: applies
/// [`choose_system_config`] with [`LEGACY_SYSTEM_CONFIG`] only when
/// `configured` is the production default (an explicit `--config` is
/// honored verbatim, never redirected).
#[must_use]
pub fn system_config_with_legacy_fallback(configured: &Path) -> SystemConfigChoice {
    if configured == ConfigPaths::system().system_config {
        choose_system_config(configured, Path::new(LEGACY_SYSTEM_CONFIG))
    } else {
        SystemConfigChoice::verbatim(configured)
    }
}

// ---------------------------------------------------------------------
// Socket group: default fallback
// ---------------------------------------------------------------------

/// The socket group to apply, and whether the legacy group stood in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketGroupChoice {
    /// The group to chown the socket to (`None`: no hand-off).
    pub group: Option<String>,
    /// True when the default group does not exist and the legacy
    /// group was used instead (a deprecation warning was logged).
    pub legacy_fallback: bool,
}

/// Resolves `daemon.socket_group` against the groups that exist: when
/// the configured value is the built-in default, that group does not
/// exist, the legacy group does, AND `upgraded` is true (positive
/// evidence this host ran the previous build — see
/// [`host_was_upgraded`]), the legacy group is used for one release
/// with a deprecation warning, so an upgraded box whose users are
/// members of the legacy group keeps a reachable socket.
///
/// Without that evidence the default is returned unchanged and the bind
/// fails loudly on the missing group: a group that merely happens to be
/// named like the legacy one (another tool's, an administrator's) must
/// never be handed control of the root daemon's socket. Any other value
/// (an explicit group, `None`, or a default that exists) is returned
/// unchanged.
pub fn resolve_socket_group(
    configured: Option<&str>,
    upgraded: bool,
    group_exists: impl Fn(&str) -> bool,
) -> SocketGroupChoice {
    let default = DaemonSection::default().socket_group;
    let is_default = configured.is_some() && configured == default.as_deref();
    if upgraded
        && is_default
        && let Some(name) = configured
        && !group_exists(name)
        && group_exists(LEGACY_SOCKET_GROUP)
    {
        tracing::warn!(
            group = LEGACY_SOCKET_GROUP,
            replacement = name,
            "the socket group does not exist; using the deprecated group for one release \
             (rename it, e.g. `groupmod -n {name} {LEGACY_SOCKET_GROUP}`)"
        );
        return SocketGroupChoice {
            group: Some(LEGACY_SOCKET_GROUP.to_owned()),
            legacy_fallback: true,
        };
    }
    SocketGroupChoice {
        group: configured.map(str::to_owned),
        legacy_fallback: false,
    }
}

/// [`resolve_socket_group`] against the live group database
/// (`getgrnam`). A lookup failure counts as "does not exist".
pub fn resolve_socket_group_live(configured: Option<&str>, upgraded: bool) -> SocketGroupChoice {
    resolve_socket_group(configured, upgraded, |name| {
        matches!(nix::unistd::Group::from_name(name), Ok(Some(_)))
    })
}

// ---------------------------------------------------------------------
// Upgrade evidence: a marker in the migrated state directory
// ---------------------------------------------------------------------

/// The file the daemon writes into the NEW state directory once it has
/// migrated (or found) the previous build's state tree: durable proof
/// that this host was upgraded, so the one-release socket-group alias
/// keeps applying on later boots after the legacy tree is gone. Remove
/// after the first Veilport release (a leftover file is harmless).
pub const UPGRADE_MARKER: &str = "upgraded-from-previous-build";

/// Records [`UPGRADE_MARKER`] in `state_dir` (root-only, `0600`,
/// empty). Idempotent.
///
/// # Errors
/// The underlying I/O failure (the caller warns; the only cost is that
/// the socket-group alias stops applying once the legacy tree is gone).
pub fn record_upgrade(state_dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let marker = state_dir.join(UPGRADE_MARKER);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&marker)?;
    file.sync_all()
}

/// Whether `state_dir` holds [`UPGRADE_MARKER`] as a regular file
/// (never a followed symlink).
#[must_use]
pub fn host_was_upgraded(state_dir: &Path) -> bool {
    std::fs::symlink_metadata(state_dir.join(UPGRADE_MARKER)).is_ok_and(|meta| meta.is_file())
}

// ---------------------------------------------------------------------
// State and cache directories: migrate once
// ---------------------------------------------------------------------

/// How a directory crossed over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveMethod {
    /// One atomic `rename(2)` (same filesystem).
    Rename,
    /// Cross-filesystem: copied into a staging sibling, renamed into
    /// place, then the legacy tree was removed.
    Copy,
    /// The new location is an EMPTY directory that cannot be removed —
    /// typically a mount point (systemd `StateDirectory=` under
    /// `ProtectSystem=strict` bind-mounts it before `ExecStart`). The
    /// legacy tree was copied into a staging directory INSIDE it, each
    /// entry renamed into place, then the legacy tree was removed.
    IntoExisting,
}

/// Why a directory migration did not complete.
#[derive(Debug, thiserror::Error)]
pub enum MigrationError {
    /// The legacy tree failed the fs_trust directory walk: it is left
    /// exactly as found.
    #[error("the legacy tree is untrusted and was left in place: {0}")]
    Untrusted(#[from] FsTrustError),
    /// A filesystem step failed; the legacy tree is left in place (a
    /// partial staging copy is removed).
    #[error("{step} {path}: {source}")]
    Io {
        /// What was being done.
        step: &'static str,
        /// The path it was being done to.
        path: PathBuf,
        /// The underlying failure.
        #[source]
        source: io::Error,
    },
}

/// The outcome for one directory.
#[derive(Debug)]
pub enum DirMigration {
    /// The configured location is not the production default (a test or
    /// development override): no legacy tree is consulted.
    NotApplicable,
    /// No legacy tree exists: nothing to do (the steady state).
    NoLegacy,
    /// The legacy tree now lives at the new location.
    Moved {
        /// The legacy location.
        from: PathBuf,
        /// The new location.
        to: PathBuf,
        /// How it got there.
        method: MoveMethod,
    },
    /// Both exist: the new tree wins and the legacy one is left
    /// untouched (a warning names it). State only — never merged.
    KeptNew {
        /// The legacy tree that was left in place.
        legacy: PathBuf,
    },
    /// The (regenerable) legacy cache was removed.
    RemovedLegacy {
        /// The removed legacy tree.
        legacy: PathBuf,
    },
    /// The migration did not happen; see the error.
    Refused {
        /// The legacy tree.
        legacy: PathBuf,
        /// Why.
        error: MigrationError,
    },
}

impl DirMigration {
    fn is_refused(&self) -> bool {
        matches!(self, Self::Refused { .. })
    }

    /// Whether this outcome found a (trusted) previous-build tree:
    /// it moved, or it was left beside a newer one.
    #[must_use]
    pub fn found_legacy(&self) -> bool {
        matches!(self, Self::Moved { .. } | Self::KeptNew { .. })
    }
}

/// The outcome of [`migrate_system_layout`] / [`migrate_legacy_layout`].
#[derive(Debug)]
pub struct MigrationReport {
    /// The state directory (`/var/lib`).
    pub state: DirMigration,
    /// The cache directory (`/var/cache`).
    pub cache: DirMigration,
}

impl MigrationReport {
    /// The outcome the daemon must treat as FATAL, if any: a refused or
    /// failed STATE migration. Starting anyway would silently replace
    /// the user's session and the kill-switch ownership record with a
    /// fresh, empty state (fail closed instead; the legacy tree is left
    /// for the administrator). A cache refusal is never blocking — the
    /// cache is regenerable.
    #[must_use]
    pub fn blocking(&self) -> Option<&DirMigration> {
        self.state.is_refused().then_some(&self.state)
    }
}

/// Which policy a directory gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirClass {
    /// Must survive: move, or keep both and warn.
    State,
    /// Regenerable: move when cheap, otherwise remove the legacy tree.
    Cache,
}

/// The injectable filesystem seams (tests force the cross-device arm and
/// prove trust as the unprivileged runner).
struct Seams<'a> {
    /// The `(uid, gid)` every trusted component must be owned by.
    owner: (u32, u32),
    /// The trust root for the directory walk.
    trust_root: &'a Path,
    /// `rename(2)`.
    rename: &'a dyn Fn(&Path, &Path) -> io::Result<()>,
    /// `rmdir(2)` of the (empty) new location (tests force `EBUSY`, the
    /// mount-point answer).
    remove_dir: &'a dyn Fn(&Path) -> io::Result<()>,
}

/// The daemon's entry point: migrates the production legacy layout into
/// `paths`, for each directory only when `paths` holds the production
/// default for it (a `--cache-dir`/rooted override never adopts a system
/// tree). Trust is proven root-owned up to `/`. Call it once at start-up,
/// after logging is initialized and before any store opens; if
/// [`MigrationReport::blocking`] is `Some`, exit non-zero.
#[must_use]
pub fn migrate_system_layout(paths: &ConfigPaths) -> MigrationReport {
    let system = ConfigPaths::system();
    let legacy = LegacyLayout::system();
    let seams = Seams {
        owner: (ROOT_UID, ROOT_GID),
        trust_root: Path::new("/"),
        rename: &|from, to| std::fs::rename(from, to),
        remove_dir: &|path| std::fs::remove_dir(path),
    };
    let state = if paths.state_file == system.state_file {
        migrate_dir(&legacy.state_dir, state_dir(paths), DirClass::State, &seams)
    } else {
        DirMigration::NotApplicable
    };
    let cache = if paths.cache_dir == system.cache_dir {
        migrate_dir(&legacy.cache_dir, &paths.cache_dir, DirClass::Cache, &seams)
    } else {
        DirMigration::NotApplicable
    };
    MigrationReport { state, cache }
}

/// The general form of [`migrate_system_layout`]: migrates `legacy` into
/// `paths` unconditionally, proving the legacy trees root-owned up to
/// `trust_root`.
#[must_use]
pub fn migrate_legacy_layout(
    paths: &ConfigPaths,
    legacy: &LegacyLayout,
    trust_root: &Path,
) -> MigrationReport {
    let seams = Seams {
        owner: (ROOT_UID, ROOT_GID),
        trust_root,
        rename: &|from, to| std::fs::rename(from, to),
        remove_dir: &|path| std::fs::remove_dir(path),
    };
    migrate_with(paths, legacy, &seams)
}

fn migrate_with(paths: &ConfigPaths, legacy: &LegacyLayout, seams: &Seams<'_>) -> MigrationReport {
    // Order matters: the state tree (kill-switch record) first.
    let state = migrate_dir(&legacy.state_dir, state_dir(paths), DirClass::State, seams);
    let cache = migrate_dir(&legacy.cache_dir, &paths.cache_dir, DirClass::Cache, seams);
    MigrationReport { state, cache }
}

/// The state directory: the parent of `state.json` (the same derivation
/// `EncryptedLocalStore::from_paths` and the daemon use).
#[must_use]
pub fn state_dir(paths: &ConfigPaths) -> &Path {
    paths.state_file.parent().unwrap_or(Path::new("."))
}

/// The staging directory a merge into a pinned (unremovable, empty)
/// target copies into, INSIDE the target so the per-entry renames stay
/// on the target's mount. Its presence alone means a copy was cut short.
const MERGE_STAGING: &str = ".migrating";

/// The staging directory renamed once the copy completed: its presence
/// means a merge was interrupted mid-way through the per-entry renames
/// and is resumed on the next start.
const MERGE_COMPLETE: &str = ".migrated";

/// What sits at the new location.
enum Target {
    /// Nothing (or an empty directory that was removed).
    Absent,
    /// An empty directory that cannot be removed — a mount point. The
    /// legacy tree is merged INTO it (never a silent fresh start).
    EmptyPinned,
    /// A completed merge staging tree from an interrupted start: finish
    /// it.
    MergeInterrupted,
    /// Real content: the new tree wins.
    Present,
}

/// Inspects the new location. An EMPTY directory there counts as absent
/// and is removed (`rmdir` only succeeds while it is empty): a package
/// or tmpfiles rule that pre-created the new directory must not block
/// the move and log the user out. An empty directory that cannot be
/// removed (a mount point) is [`Target::EmptyPinned`], NOT present —
/// the legacy tree is merged into it. A leftover incomplete copy
/// ([`MERGE_STAGING`] alone) is discarded first; a completed one
/// ([`MERGE_COMPLETE`]) resumes.
fn inspect_target(target: &Path, seams: &Seams<'_>) -> Result<Target, MigrationError> {
    let io_err = |step: &'static str, path: &Path| {
        let path = path.to_path_buf();
        move |source| MigrationError::Io { step, path, source }
    };
    match std::fs::symlink_metadata(target) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Target::Absent),
        Err(source) => Err(io_err("inspecting", target)(source)),
        Ok(meta) if meta.is_dir() => {
            let mut names = Vec::new();
            for entry in std::fs::read_dir(target).map_err(io_err("listing", target))? {
                names.push(entry.map_err(io_err("listing", target))?.file_name());
            }
            if names.iter().any(|name| name == MERGE_COMPLETE) {
                return Ok(Target::MergeInterrupted);
            }
            if names.len() == 1 && names[0] == MERGE_STAGING {
                let staging = target.join(MERGE_STAGING);
                std::fs::remove_dir_all(&staging)
                    .map_err(io_err("removing stale staging", &staging))?;
                names.clear();
            }
            if !names.is_empty() {
                Ok(Target::Present)
            } else if (seams.remove_dir)(target).is_ok() {
                Ok(Target::Absent)
            } else {
                Ok(Target::EmptyPinned)
            }
        }
        Ok(_) => Ok(Target::Present),
    }
}

/// Migrates one directory. Logs nothing: the outcome carries every fact
/// and the daemon logs it once (`veilport_daemon::upgrade`).
fn migrate_dir(legacy: &Path, target: &Path, class: DirClass, seams: &Seams<'_>) -> DirMigration {
    let refused = |error: MigrationError| DirMigration::Refused {
        legacy: legacy.to_path_buf(),
        error,
    };
    match std::fs::symlink_metadata(legacy) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return DirMigration::NoLegacy,
        Err(source) => {
            return refused(MigrationError::Io {
                step: "inspecting",
                path: legacy.to_path_buf(),
                source,
            });
        }
        Ok(_) => {}
    }
    // Trust first, for every arm: nothing untrusted is moved, copied, or
    // deleted (fail closed — the tree stays for the administrator).
    let (uid, gid) = seams.owner;
    if let Err(error) = verify_trusted_dir_owned_by(legacy, seams.trust_root, uid, gid) {
        return refused(error.into());
    }
    let target_state = match inspect_target(target, seams) {
        Ok(state) => state,
        Err(error) => return refused(error),
    };
    match (target_state, class) {
        (Target::Present, DirClass::State) => DirMigration::KeptNew {
            legacy: legacy.to_path_buf(),
        },
        (Target::EmptyPinned | Target::MergeInterrupted, DirClass::State) => {
            match merge_into_pinned(legacy, target, seams.rename) {
                Ok(()) => DirMigration::Moved {
                    from: legacy.to_path_buf(),
                    to: target.to_path_buf(),
                    method: MoveMethod::IntoExisting,
                },
                Err(error) => refused(error),
            }
        }
        // The cache is regenerable: never merged.
        (Target::Present | Target::EmptyPinned | Target::MergeInterrupted, DirClass::Cache) => {
            remove_legacy(legacy).unwrap_or_else(refused)
        }
        (Target::Absent, _) => {
            if let Some(parent) = target.parent()
                && let Err(source) = std::fs::create_dir_all(parent)
            {
                return refused(MigrationError::Io {
                    step: "creating the parent of",
                    path: target.to_path_buf(),
                    source,
                });
            }
            match (seams.rename)(legacy, target) {
                Ok(()) => {
                    sync_parent(target);
                    DirMigration::Moved {
                        from: legacy.to_path_buf(),
                        to: target.to_path_buf(),
                        method: MoveMethod::Rename,
                    }
                }
                Err(error) if error.raw_os_error() == Some(nix::errno::Errno::EXDEV as i32) => {
                    match class {
                        // The cache is regenerable: a cross-device copy is
                        // not worth it.
                        DirClass::Cache => remove_legacy(legacy).unwrap_or_else(refused),
                        DirClass::State => match copy_then_swap(legacy, target, seams.rename) {
                            Ok(()) => DirMigration::Moved {
                                from: legacy.to_path_buf(),
                                to: target.to_path_buf(),
                                method: MoveMethod::Copy,
                            },
                            Err(error) => refused(error),
                        },
                    }
                }
                Err(source) => refused(MigrationError::Io {
                    step: "renaming",
                    path: legacy.to_path_buf(),
                    source,
                }),
            }
        }
    }
}

/// The pinned-target merge (crash-safe, resumable): copy the legacy
/// tree into [`MERGE_STAGING`] inside `target`, rename it to
/// [`MERGE_COMPLETE`] once whole, rename each of its entries into
/// `target` (same mount, so each is atomic), remove it, and only then
/// remove the legacy tree. The legacy tree survives every failure before
/// that last step, and an interrupted start resumes from
/// [`MERGE_COMPLETE`] (or discards a partial [`MERGE_STAGING`]). A
/// failure to remove the legacy tree after the merge only warns (the
/// next start sees both and keeps the new one).
fn merge_into_pinned(
    legacy: &Path,
    target: &Path,
    rename: &dyn Fn(&Path, &Path) -> io::Result<()>,
) -> Result<(), MigrationError> {
    let io_err = |step: &'static str, path: &Path| {
        let path = path.to_path_buf();
        move |source| MigrationError::Io { step, path, source }
    };
    let staging = target.join(MERGE_STAGING);
    let complete = target.join(MERGE_COMPLETE);
    if std::fs::symlink_metadata(&complete).is_err() {
        if let Err(error) = copy_tree(legacy, &staging) {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(error);
        }
        if let Err(source) = rename(&staging, &complete) {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(io_err("renaming staging into", &complete)(source));
        }
    }
    for entry in std::fs::read_dir(&complete).map_err(io_err("listing", &complete))? {
        let entry = entry.map_err(io_err("listing", &complete))?;
        let dest = target.join(entry.file_name());
        rename(&entry.path(), &dest).map_err(io_err("renaming into", &dest))?;
    }
    std::fs::remove_dir(&complete).map_err(io_err("removing", &complete))?;
    if let Err(source) = std::fs::File::open(target).and_then(|dir| dir.sync_all()) {
        return Err(io_err("syncing", target)(source));
    }
    if let Err(error) = std::fs::remove_dir_all(legacy) {
        tracing::warn!(
            legacy = %legacy.display(),
            %error,
            "the pre-rename state was copied but its old directory could not be removed"
        );
    }
    Ok(())
}

fn remove_legacy(legacy: &Path) -> Result<DirMigration, MigrationError> {
    std::fs::remove_dir_all(legacy).map_err(|source| MigrationError::Io {
        step: "removing",
        path: legacy.to_path_buf(),
        source,
    })?;
    Ok(DirMigration::RemovedLegacy {
        legacy: legacy.to_path_buf(),
    })
}

/// The cross-filesystem fallback: copy the whole tree into a staging
/// sibling of `target` (removing any leftover from a crashed attempt),
/// rename the staging tree into place (atomic on the target filesystem,
/// so `target` is either absent or complete), then remove the legacy
/// tree. A failure before the swap removes the staging copy and leaves
/// the legacy tree intact; a failure to remove the legacy tree after the
/// swap only warns (the next start sees both and keeps the new one).
fn copy_then_swap(
    legacy: &Path,
    target: &Path,
    rename: &dyn Fn(&Path, &Path) -> io::Result<()>,
) -> Result<(), MigrationError> {
    let mut staging_name = target.file_name().unwrap_or_default().to_os_string();
    staging_name.push(".migrating");
    let staging = target.with_file_name(staging_name);
    let io_err = |step: &'static str, path: &Path| {
        let path = path.to_path_buf();
        move |source| MigrationError::Io { step, path, source }
    };
    match std::fs::symlink_metadata(&staging) {
        Ok(_) => {
            std::fs::remove_dir_all(&staging).map_err(io_err("removing stale staging", &staging))?
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => return Err(io_err("inspecting", &staging)(source)),
    }
    if let Err(error) = copy_tree(legacy, &staging) {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(error);
    }
    if let Err(source) = rename(&staging, target) {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(io_err("renaming staging into", target)(source));
    }
    sync_parent(target);
    if let Err(error) = std::fs::remove_dir_all(legacy) {
        tracing::warn!(
            legacy = %legacy.display(),
            %error,
            "the pre-rename state was copied but its old directory could not be removed"
        );
    }
    Ok(())
}

/// Copies `from` (a trusted directory) to the not-yet-existing `to`,
/// preserving modes and ownership, never following symlinks, fsyncing
/// every file. Special files (FIFOs, sockets, devices) are skipped with
/// a warning — the state tree holds none.
fn copy_tree(from: &Path, to: &Path) -> Result<(), MigrationError> {
    let io_err = |step: &'static str, path: &Path| {
        let path = path.to_path_buf();
        move |source| MigrationError::Io { step, path, source }
    };
    let meta = std::fs::symlink_metadata(from).map_err(io_err("inspecting", from))?;
    std::fs::create_dir(to).map_err(io_err("creating", to))?;
    for entry in std::fs::read_dir(from).map_err(io_err("listing", from))? {
        let entry = entry.map_err(io_err("listing", from))?;
        let source = entry.path();
        let dest = to.join(entry.file_name());
        let kind = entry.file_type().map_err(io_err("inspecting", &source))?;
        if kind.is_dir() {
            copy_tree(&source, &dest)?;
        } else if kind.is_file() {
            let file_meta =
                std::fs::symlink_metadata(&source).map_err(io_err("inspecting", &source))?;
            std::fs::copy(&source, &dest).map_err(io_err("copying", &source))?;
            std::fs::File::open(&dest)
                .and_then(|file| file.sync_all())
                .map_err(io_err("syncing", &dest))?;
            std::os::unix::fs::lchown(&dest, Some(file_meta.uid()), Some(file_meta.gid()))
                .map_err(io_err("chowning", &dest))?;
        } else if kind.is_symlink() {
            let link_meta =
                std::fs::symlink_metadata(&source).map_err(io_err("inspecting", &source))?;
            let link = std::fs::read_link(&source).map_err(io_err("reading link", &source))?;
            std::os::unix::fs::symlink(&link, &dest).map_err(io_err("linking", &dest))?;
            std::os::unix::fs::lchown(&dest, Some(link_meta.uid()), Some(link_meta.gid()))
                .map_err(io_err("chowning", &dest))?;
        } else {
            tracing::warn!(path = %source.display(), "skipped a special file while copying");
        }
    }
    // Mode and owner last, so a read-only directory still took its
    // children.
    std::fs::set_permissions(to, meta.permissions()).map_err(io_err("setting the mode of", to))?;
    std::os::unix::fs::lchown(to, Some(meta.uid()), Some(meta.gid()))
        .map_err(io_err("chowning", to))?;
    std::fs::File::open(to)
        .and_then(|dir| dir.sync_all())
        .map_err(io_err("syncing", to))?;
    Ok(())
}

/// Best-effort durability of a rename: fsync the parent directory.
fn sync_parent(path: &Path) {
    if let Some(parent) = path.parent()
        && let Err(error) = std::fs::File::open(parent).and_then(|dir| dir.sync_all())
    {
        tracing::debug!(%error, "the parent directory was not synced after the rename");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    /// The runner's own `(uid, gid)`, as the tempdir shows it: the
    /// hermetic trust owner (production demands root).
    fn runner(root: &Path) -> (u32, u32) {
        let meta = std::fs::metadata(root).unwrap();
        (meta.uid(), meta.gid())
    }

    fn rename_real(from: &Path, to: &Path) -> io::Result<()> {
        std::fs::rename(from, to)
    }

    fn rename_exdev(_: &Path, _: &Path) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(
            nix::errno::Errno::EXDEV as i32,
        ))
    }

    /// The tempdir root itself is mode 0700, which the walk accepts.
    /// The legacy layout lives under `<root>/legacy/...` so it can
    /// never collide with `ConfigPaths::rooted`.
    fn layout(root: &Path) -> (ConfigPaths, LegacyLayout) {
        let legacy = LegacyLayout {
            system_config: root.join("legacy/etc/config.yaml"),
            state_dir: root.join("legacy/var/lib/old"),
            cache_dir: root.join("legacy/var/cache/old"),
        };
        (ConfigPaths::rooted(root), legacy)
    }

    /// A full legacy state tree: every file the daemon keeps there.
    fn stage_legacy_state(dir: &Path) {
        std::fs::create_dir_all(dir.join("certificate-locks")).unwrap();
        std::fs::create_dir_all(dir.join("overlays/1000")).unwrap();
        for (name, body) in [
            ("state.json", "{\"kill_switch_generation\":7}"),
            ("session.json", "{\"schema_version\":1}"),
            ("cache.key", "0123456789abcdef0123456789abcdef"),
            ("catalog.bin", "PWCACHE-bytes"),
            ("api-addresses.json", "[]"),
            ("forwarded-port.owner", "1000"),
            ("certificate-locks/1000.lock", ""),
            ("overlays/1000/config.yaml", "schema_version: 2\n"),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn assert_full_state(dir: &Path) {
        for name in [
            "state.json",
            "session.json",
            "cache.key",
            "catalog.bin",
            "api-addresses.json",
            "forwarded-port.owner",
            "certificate-locks/1000.lock",
            "overlays/1000/config.yaml",
        ] {
            let meta = std::fs::symlink_metadata(dir.join(name))
                .unwrap_or_else(|e| panic!("{name} must have moved: {e}"));
            assert_eq!(meta.mode() & 0o777, 0o600, "{name} keeps its mode");
        }
        assert_eq!(
            std::fs::read_to_string(dir.join("state.json")).unwrap(),
            "{\"kill_switch_generation\":7}",
            "the kill-switch record is carried over byte for byte"
        );
        assert_eq!(
            std::fs::metadata(dir).unwrap().mode() & 0o777,
            0o700,
            "the directory keeps its mode"
        );
    }

    fn run(root: &Path, rename: &dyn Fn(&Path, &Path) -> io::Result<()>) -> MigrationReport {
        run_with(root, rename, &|path| std::fs::remove_dir(path))
    }

    fn run_with(
        root: &Path,
        rename: &dyn Fn(&Path, &Path) -> io::Result<()>,
        remove_dir: &dyn Fn(&Path) -> io::Result<()>,
    ) -> MigrationReport {
        let (paths, legacy) = layout(root);
        let seams = Seams {
            owner: runner(root),
            trust_root: root,
            rename,
            remove_dir,
        };
        migrate_with(&paths, &legacy, &seams)
    }

    #[test]
    fn no_legacy_tree_is_a_no_op() {
        let root = tempfile::tempdir().unwrap();
        let report = run(root.path(), &rename_real);
        assert!(matches!(report.state, DirMigration::NoLegacy));
        assert!(matches!(report.cache, DirMigration::NoLegacy));
        assert!(report.blocking().is_none());
        assert!(
            !root.path().join("var/lib/veilport").exists(),
            "nothing created"
        );
    }

    #[test]
    fn the_state_tree_moves_as_one_unit_by_rename() {
        let root = tempfile::tempdir().unwrap();
        let (paths, legacy) = layout(root.path());
        stage_legacy_state(&legacy.state_dir);
        let report = run(root.path(), &rename_real);
        assert!(
            matches!(
                report.state,
                DirMigration::Moved {
                    method: MoveMethod::Rename,
                    ..
                }
            ),
            "{:?}",
            report.state
        );
        assert!(report.blocking().is_none());
        assert_full_state(state_dir(&paths));
        assert!(!legacy.state_dir.exists(), "the legacy tree is gone");
    }

    #[test]
    fn the_cross_device_fallback_copies_then_swaps_then_removes() {
        let root = tempfile::tempdir().unwrap();
        let (paths, legacy) = layout(root.path());
        stage_legacy_state(&legacy.state_dir);
        // A leftover staging tree from a crashed attempt is replaced.
        let staging = state_dir(&paths).with_file_name("veilport.migrating");
        std::fs::create_dir_all(staging.join("junk")).unwrap();
        // EXDEV for the legacy -> target rename only; the staging swap
        // is on the target filesystem and really renames.
        let legacy_dir = legacy.state_dir.clone();
        let rename = move |from: &Path, to: &Path| {
            if from == legacy_dir {
                rename_exdev(from, to)
            } else {
                rename_real(from, to)
            }
        };
        let report = run(root.path(), &rename);
        assert!(
            matches!(
                report.state,
                DirMigration::Moved {
                    method: MoveMethod::Copy,
                    ..
                }
            ),
            "{:?}",
            report.state
        );
        assert_full_state(state_dir(&paths));
        assert!(
            !legacy.state_dir.exists(),
            "the legacy tree is removed after the swap"
        );
        assert!(!staging.exists(), "no staging residue");
    }

    #[test]
    fn a_failed_copy_swap_leaves_the_legacy_tree_and_blocks() {
        let root = tempfile::tempdir().unwrap();
        let (paths, legacy) = layout(root.path());
        stage_legacy_state(&legacy.state_dir);
        let report = run(root.path(), &rename_exdev); // the swap fails too
        assert!(
            matches!(
                report.state,
                DirMigration::Refused {
                    error: MigrationError::Io { .. },
                    ..
                }
            ),
            "{:?}",
            report.state
        );
        assert!(report.blocking().is_some(), "a failed state move is fatal");
        assert_full_state(&legacy.state_dir);
        assert!(!state_dir(&paths).exists());
        assert!(
            !state_dir(&paths)
                .with_file_name("veilport.migrating")
                .exists()
        );
    }

    #[test]
    fn both_present_keeps_the_new_tree_and_leaves_the_legacy_one() {
        let root = tempfile::tempdir().unwrap();
        let (paths, legacy) = layout(root.path());
        stage_legacy_state(&legacy.state_dir);
        let current = state_dir(&paths);
        std::fs::create_dir_all(current).unwrap();
        std::fs::write(current.join("state.json"), "new").unwrap();
        let report = run(root.path(), &rename_real);
        assert!(matches!(report.state, DirMigration::KeptNew { .. }));
        assert!(report.state.found_legacy());
        assert!(report.blocking().is_none());
        assert_eq!(
            std::fs::read_to_string(current.join("state.json")).unwrap(),
            "new"
        );
        assert!(!current.join("session.json").exists(), "never merged");
        assert_full_state(&legacy.state_dir);
    }

    #[test]
    fn an_empty_precreated_target_does_not_block_the_move() {
        let root = tempfile::tempdir().unwrap();
        let (paths, legacy) = layout(root.path());
        stage_legacy_state(&legacy.state_dir);
        std::fs::create_dir_all(state_dir(&paths)).unwrap();
        let report = run(root.path(), &rename_real);
        assert!(
            matches!(report.state, DirMigration::Moved { .. }),
            "{:?}",
            report.state
        );
        assert_full_state(state_dir(&paths));
    }

    fn rmdir_busy(_: &Path) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(
            nix::errno::Errno::EBUSY as i32,
        ))
    }

    /// systemd `StateDirectory=` under `ProtectSystem=strict`: the new
    /// directory is an empty MOUNT POINT (`rmdir` → `EBUSY`). The legacy
    /// tree is merged into it — never `KeptNew` over an empty tree,
    /// which would log the user out and orphan the kill-switch record.
    #[test]
    fn an_empty_mount_point_target_takes_the_legacy_tree() {
        let root = tempfile::tempdir().unwrap();
        let (paths, legacy) = layout(root.path());
        stage_legacy_state(&legacy.state_dir);
        let current = state_dir(&paths);
        std::fs::create_dir_all(current).unwrap();
        std::fs::set_permissions(current, std::fs::Permissions::from_mode(0o700)).unwrap();
        let report = run_with(root.path(), &rename_real, &rmdir_busy);
        assert!(
            matches!(
                report.state,
                DirMigration::Moved {
                    method: MoveMethod::IntoExisting,
                    ..
                }
            ),
            "{:?}",
            report.state
        );
        assert!(report.state.found_legacy());
        assert!(report.blocking().is_none());
        assert_full_state(current);
        assert!(!current.join(MERGE_STAGING).exists(), "no staging residue");
        assert!(!current.join(MERGE_COMPLETE).exists(), "no staging residue");
        assert!(!legacy.state_dir.exists(), "the legacy tree is gone");
    }

    /// A merge cut short after the copy completed resumes on the next
    /// start: the entries already renamed stay, the rest follow, and
    /// the legacy tree (still present) is removed only at the end.
    #[test]
    fn an_interrupted_merge_resumes() {
        let root = tempfile::tempdir().unwrap();
        let (paths, legacy) = layout(root.path());
        stage_legacy_state(&legacy.state_dir);
        let current = state_dir(&paths);
        std::fs::create_dir_all(current).unwrap();
        std::fs::set_permissions(current, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Simulate: copy done, renamed to complete, `state.json` already
        // moved into place, then the process died.
        copy_tree(&legacy.state_dir, &current.join(MERGE_COMPLETE)).unwrap();
        std::fs::rename(
            current.join(MERGE_COMPLETE).join("state.json"),
            current.join("state.json"),
        )
        .unwrap();
        let report = run_with(root.path(), &rename_real, &rmdir_busy);
        assert!(
            matches!(
                report.state,
                DirMigration::Moved {
                    method: MoveMethod::IntoExisting,
                    ..
                }
            ),
            "{:?}",
            report.state
        );
        assert_full_state(current);
        assert!(!current.join(MERGE_COMPLETE).exists());
        assert!(!legacy.state_dir.exists());
    }

    /// A copy cut short (only the incomplete staging tree in the pinned
    /// target) is discarded and redone from the intact legacy tree.
    #[test]
    fn a_partial_merge_copy_is_discarded_and_redone() {
        let root = tempfile::tempdir().unwrap();
        let (paths, legacy) = layout(root.path());
        stage_legacy_state(&legacy.state_dir);
        let current = state_dir(&paths);
        std::fs::create_dir_all(current.join(MERGE_STAGING).join("junk")).unwrap();
        std::fs::set_permissions(current, std::fs::Permissions::from_mode(0o700)).unwrap();
        let report = run_with(root.path(), &rename_real, &rmdir_busy);
        assert!(
            matches!(report.state, DirMigration::Moved { .. }),
            "{:?}",
            report.state
        );
        assert_full_state(current);
        assert!(!current.join("junk").exists(), "the partial copy is gone");
        assert!(!current.join(MERGE_STAGING).exists());
    }

    /// A failed merge leaves the legacy tree and BLOCKS start-up (the
    /// pinned target never silently becomes the empty state).
    #[test]
    fn a_failed_merge_blocks_and_keeps_the_legacy_tree() {
        let root = tempfile::tempdir().unwrap();
        let (paths, legacy) = layout(root.path());
        stage_legacy_state(&legacy.state_dir);
        let current = state_dir(&paths);
        std::fs::create_dir_all(current).unwrap();
        let report = run_with(root.path(), &rename_exdev, &rmdir_busy);
        assert!(report.blocking().is_some(), "{:?}", report.state);
        assert_full_state(&legacy.state_dir);
        assert!(!current.join(MERGE_STAGING).exists(), "staging cleaned");
        assert_eq!(std::fs::read_dir(current).unwrap().count(), 0);
    }

    /// The cache never merges: a pinned (mount point) cache target just
    /// drops the regenerable legacy cache.
    #[test]
    fn a_pinned_cache_target_removes_the_legacy_cache() {
        let root = tempfile::tempdir().unwrap();
        let (paths, legacy) = layout(root.path());
        stage_legacy_cache(&legacy.cache_dir);
        std::fs::create_dir_all(&paths.cache_dir).unwrap();
        let report = run_with(root.path(), &rename_real, &rmdir_busy);
        assert!(
            matches!(report.cache, DirMigration::RemovedLegacy { .. }),
            "{:?}",
            report.cache
        );
        assert!(!legacy.cache_dir.exists());
    }

    #[test]
    fn the_upgrade_marker_round_trips_and_ignores_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        assert!(!host_was_upgraded(dir));
        record_upgrade(dir).unwrap();
        assert!(host_was_upgraded(dir));
        record_upgrade(dir).unwrap(); // idempotent
        let meta = std::fs::metadata(dir.join(UPGRADE_MARKER)).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);

        let other = tempfile::tempdir().unwrap();
        std::fs::write(other.path().join("target"), "").unwrap();
        std::os::unix::fs::symlink(
            other.path().join("target"),
            other.path().join(UPGRADE_MARKER),
        )
        .unwrap();
        assert!(!host_was_upgraded(other.path()), "a link is no evidence");
        assert!(record_upgrade(other.path()).is_err(), "never followed");
    }

    #[test]
    fn an_untrusted_legacy_state_tree_refuses_and_blocks() {
        let root = tempfile::tempdir().unwrap();
        let (paths, legacy) = layout(root.path());
        stage_legacy_state(&legacy.state_dir);
        std::fs::set_permissions(&legacy.state_dir, std::fs::Permissions::from_mode(0o777))
            .unwrap();
        let report = run(root.path(), &rename_real);
        assert!(
            matches!(
                report.state,
                DirMigration::Refused {
                    error: MigrationError::Untrusted(FsTrustError::GroupWorldWritable { .. }),
                    ..
                }
            ),
            "{:?}",
            report.state
        );
        assert!(report.blocking().is_some(), "fail closed");
        assert!(!state_dir(&paths).exists(), "nothing moved");
        assert!(
            legacy.state_dir.join("state.json").exists(),
            "nothing dropped"
        );
    }

    #[test]
    fn a_symlinked_or_foreign_owned_legacy_tree_refuses() {
        let root = tempfile::tempdir().unwrap();
        let (paths, legacy) = layout(root.path());
        let real = root.path().join("elsewhere");
        stage_legacy_state(&real);
        std::fs::create_dir_all(legacy.state_dir.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real, &legacy.state_dir).unwrap();
        let report = run(root.path(), &rename_real);
        assert!(
            matches!(
                report.state,
                DirMigration::Refused {
                    error: MigrationError::Untrusted(FsTrustError::Symlink { .. }),
                    ..
                }
            ),
            "{:?}",
            report.state
        );
        assert!(!state_dir(&paths).exists());

        // The production owner (root) on a tree the runner owns: refused
        // on ownership by unprivileged runners (root runners own it).
        std::fs::remove_file(&legacy.state_dir).unwrap();
        stage_legacy_state(&legacy.state_dir);
        let report = migrate_legacy_layout(&paths, &legacy, root.path());
        if runner(root.path()) != (0, 0) {
            assert!(
                matches!(
                    report.state,
                    DirMigration::Refused {
                        error: MigrationError::Untrusted(FsTrustError::NotRootOwned { .. }),
                        ..
                    }
                ),
                "{:?}",
                report.state
            );
            assert!(legacy.state_dir.join("state.json").exists());
        }
    }

    #[test]
    fn a_legacy_file_where_a_directory_belongs_refuses() {
        let root = tempfile::tempdir().unwrap();
        let (_, legacy) = layout(root.path());
        std::fs::create_dir_all(legacy.state_dir.parent().unwrap()).unwrap();
        std::fs::write(&legacy.state_dir, "not a dir").unwrap();
        let report = run(root.path(), &rename_real);
        assert!(
            matches!(
                report.state,
                DirMigration::Refused {
                    error: MigrationError::Untrusted(FsTrustError::NotADirectory { .. }),
                    ..
                }
            ),
            "{:?}",
            report.state
        );
    }

    fn stage_legacy_cache(dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(dir.join("servers.json"), "{}").unwrap();
        std::fs::write(dir.join("deadlines.json"), "{}").unwrap();
    }

    #[test]
    fn the_cache_moves_when_the_new_one_is_absent() {
        let root = tempfile::tempdir().unwrap();
        let (paths, legacy) = layout(root.path());
        stage_legacy_cache(&legacy.cache_dir);
        let report = run(root.path(), &rename_real);
        assert!(
            matches!(report.cache, DirMigration::Moved { .. }),
            "{:?}",
            report.cache
        );
        assert!(paths.cache_dir.join("deadlines.json").exists());
        assert!(!legacy.cache_dir.exists());
    }

    #[test]
    fn the_cache_is_removed_when_the_new_one_exists_or_across_devices() {
        let root = tempfile::tempdir().unwrap();
        let (paths, legacy) = layout(root.path());
        stage_legacy_cache(&legacy.cache_dir);
        std::fs::create_dir_all(&paths.cache_dir).unwrap();
        std::fs::write(paths.cache_dir.join("servers.json"), "new").unwrap();
        let report = run(root.path(), &rename_real);
        assert!(
            matches!(report.cache, DirMigration::RemovedLegacy { .. }),
            "{:?}",
            report.cache
        );
        assert!(!legacy.cache_dir.exists());
        assert_eq!(
            std::fs::read_to_string(paths.cache_dir.join("servers.json")).unwrap(),
            "new"
        );

        let root = tempfile::tempdir().unwrap();
        let (paths, legacy) = layout(root.path());
        stage_legacy_cache(&legacy.cache_dir);
        let report = run(root.path(), &rename_exdev);
        assert!(
            matches!(report.cache, DirMigration::RemovedLegacy { .. }),
            "{:?}",
            report.cache
        );
        assert!(!legacy.cache_dir.exists());
        assert!(!paths.cache_dir.exists(), "regenerable: not copied");
    }

    #[test]
    fn an_untrusted_cache_is_left_alone_and_never_blocks() {
        let root = tempfile::tempdir().unwrap();
        let (paths, legacy) = layout(root.path());
        stage_legacy_cache(&legacy.cache_dir);
        std::fs::set_permissions(&legacy.cache_dir, std::fs::Permissions::from_mode(0o777))
            .unwrap();
        let report = run(root.path(), &rename_real);
        assert!(report.cache.is_refused(), "{:?}", report.cache);
        assert!(report.blocking().is_none(), "the cache is regenerable");
        assert!(
            legacy.cache_dir.join("servers.json").exists(),
            "never deleted untrusted"
        );
        assert!(!paths.cache_dir.exists());
    }

    #[test]
    fn the_system_entry_point_skips_overridden_locations() {
        let root = tempfile::tempdir().unwrap();
        let report = migrate_system_layout(&ConfigPaths::rooted(root.path()));
        assert!(matches!(report.state, DirMigration::NotApplicable));
        assert!(matches!(report.cache, DirMigration::NotApplicable));
    }

    #[test]
    fn the_legacy_constants_are_the_pre_rename_layout() {
        let legacy = LegacyLayout::system();
        assert_eq!(legacy.state_dir, Path::new("/var/lib/protonwire"));
        assert_eq!(legacy.cache_dir, Path::new("/var/cache/protonwire"));
        assert_eq!(
            legacy.system_config,
            Path::new("/etc/protonwire/config.yaml")
        );
        assert_eq!(
            Path::new(LEGACY_SOCKET_DIR).join(LEGACY_SOCKET_NAME),
            Path::new("/run/protonwire/protonwire.sock")
        );
    }

    #[test]
    fn config_fallback_reads_legacy_only_when_new_is_absent() {
        let root = tempfile::tempdir().unwrap();
        let new = root.path().join("new/config.yaml");
        let legacy = root.path().join("old/config.yaml");

        let choice = choose_system_config(&new, &legacy);
        assert_eq!(choice.path, new, "neither exists: the new path (defaults)");
        assert!(choice.deprecation_message().is_none());

        std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        std::fs::write(&legacy, "schema_version: 2\n").unwrap();
        let choice = choose_system_config(&new, &legacy);
        assert_eq!(choice.path, legacy, "only legacy exists: read it");
        let message = choice.deprecation_message().unwrap();
        assert!(message.contains("deprecated") && message.contains(&*new.to_string_lossy()));

        std::fs::create_dir_all(new.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&legacy, &new).unwrap();
        let choice = choose_system_config(&new, &legacy);
        assert_eq!(
            choice.path, new,
            "a link at the new path is the strict load's to refuse"
        );

        std::fs::remove_file(&new).unwrap();
        std::fs::write(&new, "schema_version: 2\n").unwrap();
        let choice = choose_system_config(&new, &legacy);
        assert_eq!(choice.path, new, "new wins");
        assert!(choice.deprecation_message().is_none());
        assert_eq!(choice.ignored_legacy.as_deref(), Some(legacy.as_path()));
        let warning = choice
            .ignored_legacy_message()
            .expect("an ignored legacy document is never silent");
        assert!(warning.contains(&*legacy.to_string_lossy()) && !warning.contains('\n'));
        assert!(choice.saw_legacy());

        std::fs::remove_file(&legacy).unwrap();
        let choice = choose_system_config(&new, &legacy);
        assert!(choice.ignored_legacy_message().is_none());
        assert!(!choice.saw_legacy(), "no legacy document: no evidence");
    }

    #[test]
    fn an_explicit_config_path_is_never_redirected() {
        let explicit = Path::new("/nonexistent/explicit/config.yaml");
        let choice = system_config_with_legacy_fallback(explicit);
        assert_eq!(choice.path, explicit);
        assert!(choice.replaces.is_none());
    }

    #[test]
    fn credential_aliases_cover_only_the_default_names() {
        assert_eq!(
            legacy_credential_name("veilport-session"),
            Some("protonwire-session")
        );
        assert_eq!(
            legacy_credential_name("veilport-username"),
            Some("protonwire-username")
        );
        assert_eq!(
            legacy_credential_name("veilport-password"),
            Some("protonwire-password")
        );
        assert_eq!(legacy_credential_name("my-session"), None);
        assert_eq!(legacy_credential_name("protonwire-session"), None);
    }

    #[test]
    fn socket_group_falls_back_only_for_a_missing_default_on_an_upgraded_host() {
        let default = DaemonSection::default().socket_group;
        let default = default.as_deref();
        let only_legacy = |name: &str| name == LEGACY_SOCKET_GROUP;
        let both = |_: &str| true;
        let neither = |_: &str| false;

        let choice = resolve_socket_group(default, true, only_legacy);
        assert_eq!(choice.group.as_deref(), Some(LEGACY_SOCKET_GROUP));
        assert!(choice.legacy_fallback);

        // No upgrade evidence: a same-named group is NOT trusted; the
        // bind reports the missing default (fail closed).
        let choice = resolve_socket_group(default, false, only_legacy);
        assert_eq!(choice.group.as_deref(), default);
        assert!(!choice.legacy_fallback);

        let choice = resolve_socket_group(default, true, both);
        assert_eq!(choice.group.as_deref(), default, "the new group wins");
        assert!(!choice.legacy_fallback);

        let choice = resolve_socket_group(default, true, neither);
        assert_eq!(
            choice.group.as_deref(),
            default,
            "the bind reports the missing group"
        );
        assert!(!choice.legacy_fallback);

        let choice = resolve_socket_group(Some("vpn-users"), true, only_legacy);
        assert_eq!(
            choice.group.as_deref(),
            Some("vpn-users"),
            "explicit is verbatim"
        );
        assert!(!choice.legacy_fallback);

        let choice = resolve_socket_group(None, true, only_legacy);
        assert_eq!(choice.group, None, "an explicit null stays null");
    }
}
