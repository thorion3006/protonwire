//! FR-94A: the forwarded port published to the authenticated user's
//! runtime tree — `/run/user/$UID/Proton/VPN/forwarded_port`.
//!
//! The ROOT daemon writes into a USER-controlled directory, so every
//! step goes through pre-opened directory FDs, never a re-resolved
//! path, and the base is never caller-chosen:
//! - the walk starts at `/` and opens `run` → `user` → `$UID` → `Proton`
//!   → `VPN`, each `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` (a symlink
//!   anywhere on the path is a typed refusal);
//! - `/run` and `/run/user` must be root-owned and not group/world
//!   writable; `/run/user/$UID` must be owned by the session user AND be
//!   its own mount (the logind per-user tmpfs — "a verified user
//!   runtime directory"); `Proton` and `VPN` must be owned by the user,
//!   not group/world writable, and on the runtime dir's device;
//! - every check is `fstat` on the open FD; below the base, every open
//!   is `openat2(RESOLVE_NO_XDEV|RESOLVE_NO_SYMLINKS)` — a mount (a
//!   user's FUSE filesystem on `Proton` or `VPN`) is refused during path
//!   resolution, before its filesystem is ever asked, so a hostile mount
//!   cannot park the root daemon (without `openat2`, an `O_PATH` lookup
//!   plus a mount-ID comparison gives the same guarantee); the base
//!   itself must be a TMPFS mount, proven on the descriptor — an
//!   `O_PATH` lookup pins its mount without opening it, and that mount
//!   ID's fstype is read from `/proc/self/mountinfo` before the real
//!   open;
//! - a directory we create is `fchown`ed to the user (only if the FD
//!   still looks like our fresh `mkdirat`: root-owned, no
//!   subdirectories) and `fchmod`ed to 0700 — umask never decides a
//!   mode;
//! - the value lands in an exclusive (`O_CREAT|O_EXCL|O_NOFOLLOW`)
//!   randomly-named temp file, `fchown`ed to the user and `fchmod`ed to
//!   0600, then `renameat` within the same directory FD — atomic. A
//!   pre-existing symlink at the target is REPLACED, never followed
//!   (rename operates on the directory entry); a failed publish removes
//!   its temp file. (A daemon crash between create and rename can
//!   leave a `.forwarded_port.*.tmp` behind in the user's own dir —
//!   harmless: never read, never followed.)

use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use nix::errno::Errno;
use nix::fcntl::{OFlag, OpenHow, ResolveFlag, open, openat, openat2, renameat};
use nix::sys::stat::{FileStat, Mode, SFlag, fchmod, fstat, mkdirat};
use nix::unistd::{Gid, Uid, UnlinkatFlags, fchown, geteuid, unlinkat};

/// The system path down to the per-user runtime directories.
const RUNTIME_PARENTS: [&str; 2] = ["run", "user"];
/// The components below the runtime base.
const COMPONENTS: [&str; 2] = ["Proton", "VPN"];
/// The official Linux-app compatibility file name.
const TARGET_FILE: &str = "forwarded_port";
/// Exclusive temp-name attempts before giving up.
const TEMP_ATTEMPTS: usize = 8;

/// Who the published tree must belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortFileOwner {
    uid: Uid,
    gid: Gid,
}

impl PortFileOwner {
    /// The authenticated session user — the daemon resolves this from
    /// the connect request's peer credentials, never from a path.
    pub fn new(uid: Uid, gid: Gid) -> Self {
        Self { uid, gid }
    }

    /// The owner's uid (the daemon's published-owner record).
    pub fn uid(&self) -> Uid {
        self.uid
    }

    /// The calling process's user (tests only).
    #[cfg(test)]
    fn current() -> Self {
        Self {
            uid: nix::unistd::getuid(),
            gid: nix::unistd::getgid(),
        }
    }
}

/// FR-94A failure modes. `UnsafePath` is the fail-closed family: the
/// tree did not prove safe, so NOTHING was written or followed.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum PublishError {
    /// A path check failed (symlink, ownership, permissions, mount,
    /// type). The message names only our constant components — no
    /// user-supplied content.
    #[error("unsafe publication path: {0}")]
    UnsafePath(String),
    /// No verified user runtime directory exists.
    #[error("no user runtime directory")]
    NoRuntimeDir,
    /// A filesystem error outside the safety checks.
    #[error("publication I/O failure: {0}")]
    Io(String),
}

fn unsafe_path(what: &str, why: &str) -> PublishError {
    PublishError::UnsafePath(format!("{what}: {why}"))
}

fn io_error(what: &str, e: impl std::fmt::Display) -> PublishError {
    PublishError::Io(format!("{what}: {e}"))
}

/// Maps an open failure: a symlink (`ELOOP`) or a non-directory
/// (`ENOTDIR`) is unsafe; anything else is I/O.
fn open_error(what: &str, e: Errno) -> PublishError {
    match e {
        Errno::ELOOP => unsafe_path(what, "symbolic link"),
        Errno::ENOTDIR => unsafe_path(what, "not a directory"),
        // openat2's RESOLVE_NO_XDEV: refused during resolution, the
        // mounted filesystem never asked (distinct from the post-open
        // device check's "crosses a mount boundary").
        Errno::EXDEV => unsafe_path(what, "refused at a mount boundary"),
        other => io_error(what, other),
    }
}

const DIR_FLAGS: OFlag = OFlag::O_RDONLY
    .union(OFlag::O_DIRECTORY)
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC);

/// The per-directory proof, on the open FD (no path re-resolution):
/// a directory, owned by `owner_uid`, no group/world write, and —
/// when given — on `dev`.
fn check_dir(
    fd: BorrowedFd<'_>,
    what: &str,
    owner_uid: Uid,
    dev: Option<u64>,
) -> Result<FileStat, PublishError> {
    let st = fstat(fd).map_err(|e| io_error(what, e))?;
    if SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT != SFlag::S_IFDIR {
        return Err(unsafe_path(what, "not a directory"));
    }
    if st.st_uid != owner_uid.as_raw() {
        return Err(unsafe_path(what, "unexpected owner"));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(unsafe_path(what, "group- or world-writable"));
    }
    if dev.is_some_and(|dev| dev != st.st_dev) {
        return Err(unsafe_path(what, "crosses a mount boundary"));
    }
    Ok(st)
}

/// Opens `name` under `parent` WITHOUT crossing a mount (the 3b gate's
/// deferred FUSE wedge): `RESOLVE_NO_XDEV` refuses a mountpoint during
/// resolution (`EXDEV`), before the mounted filesystem sees any request;
/// `RESOLVE_NO_SYMLINKS` backs `O_NOFOLLOW`. A kernel without `openat2`
/// (pre-5.6, or a seccomp filter refusing it) takes
/// [`openat_same_mount_fallback`], which gives the same guarantee.
fn openat_same_mount(
    parent: BorrowedFd<'_>,
    name: &str,
    flags: OFlag,
    mode: Mode,
) -> nix::Result<OwnedFd> {
    if !FORCE_FALLBACK.load(Ordering::Relaxed) {
        let how = OpenHow::new()
            .flags(flags)
            .mode(mode)
            .resolve(ResolveFlag::RESOLVE_NO_XDEV | ResolveFlag::RESOLVE_NO_SYMLINKS);
        match openat2(parent, name, how) {
            Err(Errno::ENOSYS | Errno::EPERM) => {}
            other => return other,
        }
    }
    openat_same_mount_fallback(parent, name, flags, mode)
}

/// The no-`openat2` path, still never ENTERING a mount (the 3c gate's
/// P3: a plain `openat` would send a FUSE mount's OPENDIR before any
/// post-open check could refuse it). An exclusive create names no
/// existing entry — never a mountpoint — so it is a plain `openat`. A
/// directory is first looked up `O_PATH` (no `->open`: the mounted
/// filesystem receives no request), its mount compared with the
/// parent's by [`mount_id`] (the kernel's mount table, never the
/// filesystem), and only then reopened through `"."`.
fn openat_same_mount_fallback(
    parent: BorrowedFd<'_>,
    name: &str,
    flags: OFlag,
    mode: Mode,
) -> nix::Result<OwnedFd> {
    if flags.contains(OFlag::O_CREAT | OFlag::O_EXCL) {
        return openat(parent, name, flags, mode);
    }
    if !flags.contains(OFlag::O_DIRECTORY) {
        // No caller opens an existing non-directory below the base.
        return Err(Errno::EINVAL);
    }
    let path = openat(parent, name, PATH_FLAGS, Mode::empty())?;
    if mount_id(path.as_fd())? != mount_id(parent)? {
        return Err(Errno::EXDEV);
    }
    openat(path.as_fd(), ".", flags, mode)
}

/// A lookup-only directory FD: `O_PATH` resolves the name and pins the
/// mount WITHOUT opening it, so no filesystem request is made.
const PATH_FLAGS: OFlag = OFlag::O_PATH
    .union(OFlag::O_DIRECTORY)
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC);

/// Test-only: take the no-`openat2` path (IT-34 proves the fallback
/// refuses a mount without entering it).
static FORCE_FALLBACK: AtomicBool = AtomicBool::new(false);

/// Forces the no-`openat2` fallback for every later open (IT-34 only —
/// the fallback is otherwise unreachable on a modern kernel).
#[doc(hidden)]
pub fn force_openat2_fallback(on: bool) {
    FORCE_FALLBACK.store(on, Ordering::Relaxed);
}

/// The mount ID that `fd` pins, from `/proc/self/fdinfo` — answered from
/// the kernel's mount table, never by the filesystem behind the FD
/// (unlike `statx`/`fstatfs`, which may ask a FUSE daemon).
fn mount_id(fd: BorrowedFd<'_>) -> nix::Result<u64> {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))
        .map_err(|e| e.raw_os_error().map_or(Errno::EIO, Errno::from_raw))?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .and_then(|id| id.trim().parse().ok())
        .ok_or(Errno::EIO)
}

/// Opens `name` under `parent` (no creation). `Ok(None)`: absent.
/// `same_mount`: below the base, never cross a mount.
fn open_existing(
    parent: BorrowedFd<'_>,
    name: &str,
    same_mount: bool,
) -> Result<Option<OwnedFd>, PublishError> {
    let opened = if same_mount {
        openat_same_mount(parent, name, DIR_FLAGS, Mode::empty())
    } else {
        openat(parent, name, DIR_FLAGS, Mode::empty())
    };
    match opened {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::ENOENT) => Ok(None),
        Err(e) => Err(open_error(name, e)),
    }
}

/// Where the walk starts.
#[derive(Clone, Copy)]
enum Base<'a> {
    /// Production: `/run/user/$UID`, verified from `/`.
    Runtime,
    /// Tests: an arbitrary user-owned directory (no mount check).
    #[cfg_attr(not(test), expect(dead_code))]
    At(&'a Path),
}

/// Opens and proves the base; returns it with its device. `Ok(None)`:
/// no runtime directory.
fn open_base(base: Base<'_>, owner: PortFileOwner) -> Result<Option<(OwnedFd, u64)>, PublishError> {
    match base {
        Base::Runtime => {
            let mut dir = open("/", DIR_FLAGS, Mode::empty()).map_err(|e| io_error("/", e))?;
            let mut parent_dev = 0;
            for name in RUNTIME_PARENTS {
                let Some(fd) = open_existing(dir.as_fd(), name, false)? else {
                    return Ok(None);
                };
                parent_dev = check_dir(fd.as_fd(), name, Uid::from_raw(0), None)?.st_dev;
                dir = fd;
            }
            let uid = owner.uid.to_string();
            // The base is a mount BY DESIGN (no RESOLVE_NO_XDEV on the
            // lookup): it must be a TMPFS one, proven on the DESCRIPTOR
            // (the 3c gate's P2 — a path-keyed mountinfo check raced a
            // FUSE mount landing before the open). The O_PATH lookup
            // pins the topmost mount without opening it (no OPENDIR to a
            // FUSE daemon); that mount's fstype is read from mountinfo BY
            // ID; only a proven tmpfs is reopened for real through ".".
            let path = match openat(dir.as_fd(), uid.as_str(), PATH_FLAGS, Mode::empty()) {
                Ok(fd) => fd,
                Err(Errno::ENOENT) => return Ok(None),
                Err(e) => return Err(open_error("runtime base", e)),
            };
            let mnt = mount_id(path.as_fd()).map_err(|e| io_error("runtime base", e))?;
            let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
                .map_err(|e| io_error("mountinfo", e))?;
            if fstype_of_mount(&mountinfo, mnt) != Some("tmpfs") {
                return Err(unsafe_path("runtime base", "not a tmpfs mount"));
            }
            let fd = openat_same_mount(path.as_fd(), ".", DIR_FLAGS, Mode::empty())
                .map_err(|e| open_error("runtime base", e))?;
            let st = check_dir(fd.as_fd(), "runtime base", owner.uid, None)?;
            if st.st_dev == parent_dev {
                // Not the logind per-user mount: unverified.
                return Err(unsafe_path("runtime base", "not a per-user mount"));
            }
            Ok(Some((fd, st.st_dev)))
        }
        Base::At(path) => {
            let fd = match open(path, DIR_FLAGS, Mode::empty()) {
                Ok(fd) => fd,
                Err(Errno::ENOENT) => return Ok(None),
                Err(e) => return Err(open_error("runtime base", e)),
            };
            let st = check_dir(fd.as_fd(), "runtime base", owner.uid, None)?;
            Ok(Some((fd, st.st_dev)))
        }
    }
}

/// Opens `name` under `parent` as a proven component, creating it
/// (0700, user-owned) when `create` is set. `Ok(None)`: absent and not
/// created.
fn open_component(
    parent: BorrowedFd<'_>,
    name: &str,
    owner: PortFileOwner,
    base_dev: u64,
    create: bool,
) -> Result<Option<OwnedFd>, PublishError> {
    if !create {
        return match open_existing(parent, name, true)? {
            Some(fd) => check_dir(fd.as_fd(), name, owner.uid, Some(base_dev)).map(|_| Some(fd)),
            None => Ok(None),
        };
    }
    let created = match mkdirat(parent, name, Mode::S_IRWXU) {
        Ok(()) => true,
        Err(Errno::EEXIST) => false,
        Err(e) => return Err(io_error(name, e)),
    };
    let fd = openat_same_mount(parent, name, DIR_FLAGS, Mode::empty())
        .map_err(|e| open_error(name, e))?;
    if created {
        let st = fstat(&fd).map_err(|e| io_error(name, e))?;
        if st.st_uid != owner.uid.as_raw() {
            // Chown ONLY what still looks like our fresh mkdirat (owned
            // by us, no subdirectories): a directory swapped in between
            // mkdirat and openat is refused, never adopted.
            if st.st_uid != geteuid().as_raw() || st.st_nlink > 2 {
                return Err(unsafe_path(name, "replaced during creation"));
            }
            fchown(&fd, Some(owner.uid), Some(owner.gid)).map_err(|e| io_error(name, e))?;
        }
        fchmod(&fd, Mode::S_IRWXU).map_err(|e| io_error(name, e))?;
    }
    check_dir(fd.as_fd(), name, owner.uid, Some(base_dev))?;
    Ok(Some(fd))
}

/// Walks the base → Proton → VPN. `Ok(None)` when (without `create`)
/// any level is absent.
fn open_vpn_dir(
    base: Base<'_>,
    owner: PortFileOwner,
    create: bool,
) -> Result<Option<OwnedFd>, PublishError> {
    let Some((mut dir, base_dev)) = open_base(base, owner)? else {
        return if create {
            Err(PublishError::NoRuntimeDir)
        } else {
            Ok(None)
        };
    };
    for name in COMPONENTS {
        match open_component(dir.as_fd(), name, owner, base_dev, create)? {
            Some(fd) => dir = fd,
            None => return Ok(None),
        }
    }
    Ok(Some(dir))
}

/// The filesystem type of mount `mount_id` in a `/proc/self/mountinfo`
/// body (`None`: no such mount). The kernel octal-escapes spaces in
/// every field, so `" - "` only ever separates the optional fields from
/// the filesystem type.
fn fstype_of_mount(mountinfo: &str, mount_id: u64) -> Option<&str> {
    mountinfo.lines().find_map(|line| {
        let (mount, fs) = line.split_once(" - ")?;
        let id: u64 = mount.split(' ').next()?.parse().ok()?;
        (id == mount_id).then(|| fs.split(' ').next())?
    })
}

/// Removes the temp entry unless disarmed (every early return).
struct TempGuard<'a> {
    dir: BorrowedFd<'a>,
    name: String,
    armed: bool,
}

impl Drop for TempGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = unlinkat(self.dir, self.name.as_str(), UnlinkatFlags::NoRemoveDir);
        }
    }
}

/// An unpredictable temp name (RandomState's per-process random keys
/// over a counter): the user cannot pre-create the names to block
/// publication.
fn temp_name() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    format!(".{TARGET_FILE}.{:016x}.tmp", hasher.finish())
}

/// Creates the first free exclusive temp file among `names`.
fn create_temp_from(
    dir: BorrowedFd<'_>,
    names: impl IntoIterator<Item = String>,
) -> Result<(OwnedFd, TempGuard<'_>), PublishError> {
    let flags =
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    for name in names {
        match openat_same_mount(dir, name.as_str(), flags, Mode::S_IRUSR | Mode::S_IWUSR) {
            Ok(fd) => {
                let guard = TempGuard {
                    dir,
                    name,
                    armed: true,
                };
                return Ok((fd, guard));
            }
            Err(Errno::EEXIST) => continue,
            Err(e) => return Err(io_error("temp file", e)),
        }
    }
    Err(PublishError::Io("temp file: no free name".into()))
}

fn publish_in(base: Base<'_>, owner: PortFileOwner, port: u16) -> Result<(), PublishError> {
    let vpn = open_vpn_dir(base, owner, true)?.ok_or(PublishError::NoRuntimeDir)?;
    let (fd, mut guard) = create_temp_from(
        vpn.as_fd(),
        std::iter::repeat_with(temp_name).take(TEMP_ATTEMPTS),
    )?;
    fchown(&fd, Some(owner.uid), Some(owner.gid)).map_err(|e| io_error(TARGET_FILE, e))?;
    fchmod(&fd, Mode::S_IRUSR | Mode::S_IWUSR).map_err(|e| io_error(TARGET_FILE, e))?;
    let mut file = std::fs::File::from(fd);
    file.write_all(format!("{port}\n").as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| io_error(TARGET_FILE, e))?;
    drop(file);
    match renameat(vpn.as_fd(), guard.name.as_str(), vpn.as_fd(), TARGET_FILE) {
        Ok(()) => {
            guard.armed = false;
            Ok(())
        }
        Err(Errno::EISDIR | Errno::ENOTEMPTY | Errno::EEXIST) => {
            Err(unsafe_path(TARGET_FILE, "occupied by a directory"))
        }
        Err(e) => Err(io_error(TARGET_FILE, e)),
    }
}

fn unpublish_in(base: Base<'_>, owner: PortFileOwner) -> Result<(), PublishError> {
    let Some(vpn) = open_vpn_dir(base, owner, false)? else {
        return Ok(());
    };
    match unlinkat(vpn.as_fd(), TARGET_FILE, UnlinkatFlags::NoRemoveDir) {
        Ok(()) | Err(Errno::ENOENT) => Ok(()),
        Err(Errno::EISDIR) => Err(unsafe_path(TARGET_FILE, "occupied by a directory")),
        Err(e) => Err(io_error(TARGET_FILE, e)),
    }
}

/// Publishes `port` (ASCII + newline, the official format) into
/// `/run/user/$UID/Proton/VPN/forwarded_port` for `owner` — atomically,
/// user-owned, 0600. `NoRuntimeDir` when the user has no runtime dir.
pub fn publish_port(owner: PortFileOwner, port: u16) -> Result<(), PublishError> {
    publish_in(Base::Runtime, owner, port)
}

/// Removes `owner`'s publication (release/disconnect). Absence anywhere
/// is success; an unsafe tree is refused and left untouched (nothing is
/// followed to delete). A symlink AT the target is removed as a link.
pub fn unpublish_port(owner: PortFileOwner) -> Result<(), PublishError> {
    unpublish_in(Base::Runtime, owner)
}

#[cfg(test)]
fn publish_port_at(base: &Path, owner: PortFileOwner, port: u16) -> Result<(), PublishError> {
    publish_in(Base::At(base), owner, port)
}

#[cfg(test)]
fn unpublish_port_at(base: &Path, owner: PortFileOwner) -> Result<(), PublishError> {
    unpublish_in(Base::At(base), owner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    /// The base proof keys mountinfo by the FD's mount ID (a FUSE mount
    /// stacked on the logind tmpfs has its own ID and fstype).
    #[test]
    fn mountinfo_names_a_mount_by_its_id() {
        let mountinfo = "\
22 1 0:21 / /run rw,nosuid shared:5 - tmpfs tmpfs rw,mode=755
40 22 0:35 / /run/user/1000 rw,nosuid shared:20 - tmpfs tmpfs rw,uid=1000
411 22 0:36 / /run/user/a\\040-\\040b rw shared:21 - ext4 /dev/sda1 rw
55 40 0:48 / /run/user/1000 rw,nosuid master:9 - fuse.sshfs host: rw,user_id=1000
";
        assert_eq!(fstype_of_mount(mountinfo, 40), Some("tmpfs"));
        assert_eq!(fstype_of_mount(mountinfo, 55), Some("fuse.sshfs"));
        assert_eq!(
            fstype_of_mount(mountinfo, 411),
            Some("ext4"),
            "an escaped mount point never splits early"
        );
        assert_eq!(fstype_of_mount(mountinfo, 4), None, "exact ID only");
        assert_eq!(fstype_of_mount(mountinfo, 1), None);
    }

    /// The fallback walk (no openat2) and the mount-ID probe on a plain
    /// tree: same mount → opened; the IT proves a mount is refused.
    #[test]
    fn the_fallback_opens_a_same_mount_directory_and_reads_mount_ids() {
        let dir = TempDirGuard::new("fallback");
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let parent = open(dir.path(), DIR_FLAGS, Mode::empty()).unwrap();
        let sub = openat_same_mount_fallback(parent.as_fd(), "sub", DIR_FLAGS, Mode::empty())
            .expect("same-mount directory opens");
        assert_eq!(
            mount_id(sub.as_fd()).unwrap(),
            mount_id(parent.as_fd()).unwrap()
        );
        std::os::unix::fs::symlink("sub", dir.path().join("link")).unwrap();
        assert_eq!(
            openat_same_mount_fallback(parent.as_fd(), "link", DIR_FLAGS, Mode::empty())
                .unwrap_err(),
            Errno::ENOTDIR,
            "a symlink is never followed"
        );
        assert_eq!(
            openat_same_mount_fallback(parent.as_fd(), "sub", OFlag::O_RDONLY, Mode::empty())
                .unwrap_err(),
            Errno::EINVAL
        );
    }

    /// A per-test temp directory removed on drop (panic-safe cleanup).
    /// Created 0700 so the base passes the mode check regardless of the
    /// runner's umask.
    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "pw-pf-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::symlink_metadata(path).expect("metadata").mode() & 0o777
    }

    fn vpn_under(base: &Path) -> PathBuf {
        base.join("Proton").join("VPN")
    }

    fn target_under(base: &Path) -> PathBuf {
        vpn_under(base).join(TARGET_FILE)
    }

    fn me() -> PortFileOwner {
        PortFileOwner::current()
    }

    fn assert_unsafe(result: Result<(), PublishError>) {
        assert!(
            matches!(result, Err(PublishError::UnsafePath(_))),
            "got {result:?}"
        );
    }

    /// FR-94A happy path: ASCII+newline, 0600 file, 0700 directories,
    /// everything owned by the session user.
    #[test]
    fn the_port_lands_atomically_with_user_only_perms() {
        let base = TempDirGuard::new("happy");
        publish_port_at(base.path(), me(), 61234).expect("publish");

        let target = target_under(base.path());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "61234\n");
        assert_eq!(mode_of(&target), 0o600);
        for path in [base.path().join("Proton"), vpn_under(base.path()), target] {
            let md = std::fs::symlink_metadata(&path).unwrap();
            assert_eq!(md.uid(), me().uid.as_raw(), "{path:?} owner");
            assert_eq!(md.gid(), me().gid.as_raw(), "{path:?} group");
        }
        assert_eq!(mode_of(&base.path().join("Proton")), 0o700);
        assert_eq!(mode_of(&vpn_under(base.path())), 0o700);
    }

    /// Republish replaces the value and leaves no temp residue.
    #[test]
    fn republish_replaces_the_value_without_residue() {
        let base = TempDirGuard::new("republish");
        publish_port_at(base.path(), me(), 11111).expect("first");
        publish_port_at(base.path(), me(), 22222).expect("second");
        assert_eq!(
            std::fs::read_to_string(target_under(base.path())).unwrap(),
            "22222\n"
        );
        assert_eq!(
            std::fs::read_dir(vpn_under(base.path())).unwrap().count(),
            1
        );
    }

    /// A taken temp name (a stale file or a planted one) is skipped —
    /// never opened, never overwritten — and the next name is used;
    /// all names taken is a typed I/O failure.
    #[test]
    fn a_taken_temp_name_is_skipped_never_reused() {
        let dir = TempDirGuard::new("temp-names");
        std::fs::write(dir.path().join("taken"), "junk").unwrap();
        let dir_fd = open(dir.path(), DIR_FLAGS, Mode::empty()).unwrap();

        let (_fd, guard) =
            create_temp_from(dir_fd.as_fd(), ["taken".to_string(), "free".to_string()])
                .expect("second name");
        assert_eq!(guard.name, "free");
        assert_eq!(
            std::fs::read_to_string(dir.path().join("taken")).unwrap(),
            "junk"
        );
        drop(guard);
        assert!(!dir.path().join("free").exists(), "the guard cleans up");

        assert_eq!(
            create_temp_from(dir_fd.as_fd(), ["taken".to_string()]).map(|_| ()),
            Err(PublishError::Io("temp file: no free name".into()))
        );
    }

    /// Temp names are unpredictable (distinct, not a counter a user
    /// could pre-create).
    #[test]
    fn temp_names_are_unpredictable() {
        let a = temp_name();
        let b = temp_name();
        assert_ne!(a, b);
        assert!(a.starts_with(".forwarded_port.") && a.ends_with(".tmp"));
        assert!(!a.contains(&std::process::id().to_string()));
    }

    /// The per-directory proof refuses a foreign owner and a device
    /// mismatch on a real directory (the component-level checks the
    /// same-uid tests cannot reach).
    #[test]
    fn check_dir_refuses_foreign_owner_and_mount_crossing() {
        let dir = TempDirGuard::new("check-dir");
        let fd = open(dir.path(), DIR_FLAGS, Mode::empty()).unwrap();
        let st = check_dir(fd.as_fd(), "VPN", me().uid, None).expect("own dir passes");
        assert!(matches!(
            check_dir(fd.as_fd(), "VPN", Uid::from_raw(65534), Some(st.st_dev)),
            Err(PublishError::UnsafePath(m)) if m.contains("owner")
        ));
        assert!(matches!(
            check_dir(fd.as_fd(), "VPN", me().uid, Some(st.st_dev.wrapping_add(1))),
            Err(PublishError::UnsafePath(m)) if m.contains("mount")
        ));
    }

    /// The production entry point never takes a path: a user without a
    /// runtime dir gets NoRuntimeDir (or, where `/run` is not
    /// root-owned — e.g. inside a user namespace — a refusal), and
    /// unpublish is a no-op. Uses a uid that has no `/run/user` entry.
    #[test]
    fn the_runtime_entry_point_answers_for_a_user_without_a_runtime_dir() {
        let ghost = PortFileOwner::new(Uid::from_raw(4_000_000_001), Gid::from_raw(4_000_000_001));
        let run_root_owned = ["/run", "/run/user"]
            .iter()
            .all(|p| std::fs::metadata(p).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0));
        let published = publish_port(ghost, 61234);
        if run_root_owned {
            assert_eq!(published, Err(PublishError::NoRuntimeDir));
            assert_eq!(unpublish_port(ghost), Ok(()));
        } else {
            assert!(
                matches!(published, Err(PublishError::UnsafePath(_))),
                "{published:?}"
            );
        }
    }

    /// The production case FR-94A exists for: ROOT publishing for
    /// ANOTHER user — the created directories and the file end up owned
    /// by that user, and a component owned by a third uid is refused.
    /// Root-only: `sudo -E cargo test -p protonwire-pf -- --ignored`.
    #[test]
    #[ignore = "needs root"]
    fn root_publishes_for_another_user_with_user_ownership() {
        assert!(geteuid().is_root(), "run as root");
        let user = PortFileOwner::new(Uid::from_raw(65534), Gid::from_raw(65534));
        let base = TempDirGuard::new("root-publish");
        nix::unistd::chown(base.path(), Some(user.uid), Some(user.gid)).unwrap();
        publish_port_at(base.path(), user, 61234).expect("publish as root");
        for path in [
            base.path().join("Proton"),
            vpn_under(base.path()),
            target_under(base.path()),
        ] {
            let md = std::fs::symlink_metadata(&path).unwrap();
            assert_eq!((md.uid(), md.gid()), (65534, 65534), "{path:?}");
        }
        unpublish_port_at(base.path(), user).expect("unpublish as root");

        nix::unistd::chown(&vpn_under(base.path()), Some(Uid::from_raw(1)), None).unwrap();
        assert_unsafe(publish_port_at(base.path(), user, 61234));
    }

    /// A symlinked COMPONENT is refused: nothing followed, nothing
    /// created through the link.
    #[test]
    fn a_symlinked_component_is_refused_fail_closed() {
        let base = TempDirGuard::new("symlink-comp");
        let planted = TempDirGuard::new("planted");
        std::fs::write(planted.path().join("sentinel"), "untouched").unwrap();
        std::os::unix::fs::symlink(planted.path(), base.path().join("Proton")).unwrap();

        assert_unsafe(publish_port_at(base.path(), me(), 61234));
        assert_eq!(
            std::fs::read_to_string(planted.path().join("sentinel")).unwrap(),
            "untouched"
        );
        assert!(
            !planted.path().join("VPN").exists(),
            "nothing created through the link"
        );
    }

    /// A symlinked BASE is refused too.
    #[test]
    fn a_symlinked_base_is_refused() {
        let real = TempDirGuard::new("real-base");
        let holder = TempDirGuard::new("link-holder");
        let link = holder.path().join("base");
        std::os::unix::fs::symlink(real.path(), &link).unwrap();
        assert_unsafe(publish_port_at(&link, me(), 61234));
        assert!(!real.path().join("Proton").exists());
    }

    /// A component that is a regular FILE is refused.
    #[test]
    fn a_file_in_place_of_a_component_is_refused() {
        let base = TempDirGuard::new("file-comp");
        std::fs::write(base.path().join("Proton"), "not a dir").unwrap();
        assert_unsafe(publish_port_at(base.path(), me(), 61234));
    }

    /// A symlink AT the target is REPLACED by the rename, never
    /// followed: the planted destination is untouched and the target
    /// becomes our 0600 regular file.
    #[test]
    fn a_symlink_at_the_target_is_replaced_not_followed() {
        let base = TempDirGuard::new("symlink-target");
        std::fs::create_dir_all(vpn_under(base.path())).unwrap();
        let sentinel = base.path().join("sentinel");
        std::fs::write(&sentinel, "untouched").unwrap();
        std::os::unix::fs::symlink(&sentinel, target_under(base.path())).unwrap();

        publish_port_at(base.path(), me(), 61234).expect("publish over the link");
        assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "untouched");
        let md = std::fs::symlink_metadata(target_under(base.path())).unwrap();
        assert!(md.file_type().is_file());
        assert_eq!(md.mode() & 0o777, 0o600);
        assert_eq!(
            std::fs::read_to_string(target_under(base.path())).unwrap(),
            "61234\n"
        );
    }

    /// A DIRECTORY at the target fails the rename: a typed refusal and
    /// the temp file is cleaned up.
    #[test]
    fn a_directory_at_the_target_is_refused_without_residue() {
        let base = TempDirGuard::new("dir-target");
        std::fs::create_dir_all(target_under(base.path()).join("inner")).unwrap();
        assert_unsafe(publish_port_at(base.path(), me(), 61234));
        let names: Vec<_> = std::fs::read_dir(vpn_under(base.path()))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [TARGET_FILE], "no temp file left behind");
    }

    /// Group- or world-writable directories are refused at any level.
    #[test]
    fn writable_by_others_is_refused_at_every_level() {
        for (mode, level) in [
            (0o770, ""),
            (0o707, ""),
            (0o770, "Proton"),
            (0o722, "Proton/VPN"),
        ] {
            let base = TempDirGuard::new("writable");
            let dir = base.path().join(level);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_unsafe(publish_port_at(base.path(), me(), 61234));
            assert!(
                !target_under(base.path()).exists(),
                "mode {mode:o} at {level:?}"
            );
        }
    }

    /// A base owned by someone else is refused — the expected owner
    /// comes from peer credentials, not the path (holds under root
    /// too: the owner check is strict).
    #[test]
    fn a_foreign_owned_base_is_refused() {
        let base = TempDirGuard::new("foreign-owner");
        let nobody = PortFileOwner::new(Uid::from_raw(65534), Gid::from_raw(65534));
        assert_unsafe(publish_port_at(base.path(), nobody, 61234));
        assert!(!base.path().join("Proton").exists());
    }

    /// A missing runtime base is its own typed answer.
    #[test]
    fn a_missing_base_is_no_runtime_dir() {
        let holder = TempDirGuard::new("absent");
        assert_eq!(
            publish_port_at(&holder.path().join("missing"), me(), 61234),
            Err(PublishError::NoRuntimeDir)
        );
    }

    /// Unpublish removes the file and tolerates absence (of the file,
    /// the components, and the base).
    #[test]
    fn unpublish_removes_and_tolerates_absence() {
        let base = TempDirGuard::new("unpublish");
        unpublish_port_at(base.path(), me()).expect("nothing published yet");
        publish_port_at(base.path(), me(), 61234).expect("publish");
        unpublish_port_at(base.path(), me()).expect("unpublish");
        assert!(!target_under(base.path()).exists());
        unpublish_port_at(base.path(), me()).expect("absence tolerated");
        unpublish_port_at(&base.path().join("missing"), me()).expect("no base");
    }

    /// Unpublish through a symlinked component is refused and the
    /// planted file survives.
    #[test]
    fn unpublish_refuses_a_symlinked_component() {
        let base = TempDirGuard::new("unpublish-link");
        let planted = TempDirGuard::new("unpublish-planted");
        std::fs::create_dir_all(planted.path().join("VPN")).unwrap();
        let victim = planted.path().join("VPN").join(TARGET_FILE);
        std::fs::write(&victim, "keep").unwrap();
        std::os::unix::fs::symlink(planted.path(), base.path().join("Proton")).unwrap();

        assert_unsafe(unpublish_port_at(base.path(), me()));
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
    }

    /// Unpublish removes a symlink at the target AS A LINK.
    #[test]
    fn unpublish_removes_a_target_symlink_without_following() {
        let base = TempDirGuard::new("unpublish-target-link");
        std::fs::create_dir_all(vpn_under(base.path())).unwrap();
        let sentinel = base.path().join("sentinel");
        std::fs::write(&sentinel, "keep").unwrap();
        std::os::unix::fs::symlink(&sentinel, target_under(base.path())).unwrap();
        unpublish_port_at(base.path(), me()).expect("unlink the link");
        assert!(std::fs::symlink_metadata(target_under(base.path())).is_err());
        assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "keep");
    }
}
