//! IT-34 (M6 3c), the FR-94A half: the PRODUCTION publisher walk
//! (`/` → `run` → `user` → `$UID` → `Proton` → `VPN`) against a private
//! tmpfs `/run`, as the namespace's root publishing for "the user" (uid 0
//! inside the namespace — the only mapped uid). Adversarial trees prove
//! the root writer never follows, adopts, or crosses what the user planted.
//!
//! Runs only under `cargo xtask netns-it` (a private user + net + MOUNT
//! namespace — [`netns::mount_gate`]); every mount lands in that namespace.

use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Once;

use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::unistd::{Gid, Uid};
use protonwire_net::netns;
use protonwire_pf::publish::force_openat2_fallback;
use protonwire_pf::{PortFileOwner, PublishError, publish_port, unpublish_port};

const BASE: &str = "/run/user/0";

fn owner() -> PortFileOwner {
    PortFileOwner::new(Uid::from_raw(0), Gid::from_raw(0))
}

fn tmpfs(at: &str, mode: &str) {
    mount(
        Some("tmpfs"),
        at,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some(format!("mode={mode}").as_str()),
    )
    .unwrap_or_else(|e| panic!("mount tmpfs at {at}: {e}"));
}

/// The system half, once per binary: a root-owned 0755 tmpfs `/run` with
/// a root-owned 0755 `/run/user` (the logind layout).
fn system_run() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        tmpfs("/run", "0755");
        std::fs::create_dir("/run/user").expect("/run/user");
        std::fs::set_permissions("/run/user", std::fs::Permissions::from_mode(0o755))
            .expect("/run/user mode");
    });
}

/// A fresh per-user runtime dir: its own 0700 tmpfs at `/run/user/0`
/// (stacked per test; unmounted on drop).
struct RuntimeDir;

impl RuntimeDir {
    fn mount() -> Self {
        system_run();
        let _ = std::fs::create_dir(BASE);
        tmpfs(BASE, "0700");
        Self
    }

    fn path(&self, rel: &str) -> PathBuf {
        Path::new(BASE).join(rel)
    }
}

impl Drop for RuntimeDir {
    fn drop(&mut self) {
        let _ = umount2(BASE, MntFlags::MNT_DETACH);
    }
}

fn target() -> PathBuf {
    Path::new(BASE).join("Proton/VPN/forwarded_port")
}

/// A victim file outside the runtime dir that a planted link points at.
fn victim(name: &str) -> PathBuf {
    let path = Path::new("/run").join(name);
    std::fs::write(&path, "victim\n").expect("victim");
    path
}

fn assert_unsafe(result: Result<(), PublishError>, why: &str) {
    assert_unsafe_any(result, &[why]);
}

/// Any of `whys` (the kernel reports a trailing symlink opened
/// `O_DIRECTORY|O_NOFOLLOW` as ELOOP or ENOTDIR — both refuse).
fn assert_unsafe_any(result: Result<(), PublishError>, whys: &[&str]) {
    match result {
        Err(PublishError::UnsafePath(message)) => assert!(
            whys.iter().any(|why| message.contains(why)),
            "expected one of {whys:?}, got `{message}`"
        ),
        other => panic!("expected UnsafePath({whys:?}), got {other:?}"),
    }
}

/// The production happy path: created 0700 dirs, a 0600 owner file with
/// the official format, an atomic replace, and a clean unpublish.
#[test]
fn it34_publishes_into_the_verified_runtime_tree() {
    if !netns::mount_gate("IT-34 FR-94A publish") {
        return;
    }
    let runtime = RuntimeDir::mount();
    publish_port(owner(), 41234).expect("published");
    assert_eq!(std::fs::read_to_string(target()).unwrap(), "41234\n");
    for (path, mode) in [
        (runtime.path("Proton"), 0o700),
        (runtime.path("Proton/VPN"), 0o700),
        (target(), 0o600),
    ] {
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(meta.mode() & 0o777, mode, "{path:?}");
        assert_eq!(meta.uid(), 0);
    }
    publish_port(owner(), 50000).expect("republished");
    assert_eq!(std::fs::read_to_string(target()).unwrap(), "50000\n");
    let leftovers: Vec<_> = std::fs::read_dir(runtime.path("Proton/VPN"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(leftovers, vec!["forwarded_port"], "no temp file survives");
    unpublish_port(owner()).expect("unpublished");
    assert!(!target().exists());
    unpublish_port(owner()).expect("idempotent");
}

/// The base must be the per-user MOUNT: a plain directory is unverified.
#[test]
fn it34_refuses_a_runtime_dir_that_is_not_its_own_mount() {
    if !netns::mount_gate("IT-34 FR-94A base mount") {
        return;
    }
    system_run();
    let _ = umount2(BASE, MntFlags::MNT_DETACH);
    let _ = std::fs::create_dir(BASE);
    std::fs::set_permissions(BASE, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_unsafe(publish_port(owner(), 41234), "not a per-user mount");
    assert!(!Path::new(BASE).join("Proton").exists(), "nothing created");
}

/// A group-writable runtime dir is refused.
#[test]
fn it34_refuses_a_group_writable_runtime_dir() {
    if !netns::mount_gate("IT-34 FR-94A base mode") {
        return;
    }
    let _runtime = RuntimeDir::mount();
    std::fs::set_permissions(BASE, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert_unsafe(publish_port(owner(), 41234), "group- or world-writable");
}

/// A symlinked `Proton` or `VPN` is never followed — the victim dir
/// gains nothing, publish AND unpublish refuse.
#[test]
fn it34_never_follows_a_planted_directory_symlink() {
    if !netns::mount_gate("IT-34 FR-94A dir symlinks") {
        return;
    }
    for planted in ["Proton", "Proton/VPN"] {
        let runtime = RuntimeDir::mount();
        let elsewhere = Path::new("/run").join(format!("elsewhere-{}", planted.len()));
        let _ = std::fs::create_dir(&elsewhere);
        if planted == "Proton/VPN" {
            std::fs::create_dir(runtime.path("Proton")).unwrap();
            std::fs::set_permissions(
                runtime.path("Proton"),
                std::fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
        symlink(&elsewhere, runtime.path(planted)).unwrap();
        let refused = ["symbolic link", "not a directory"];
        assert_unsafe_any(publish_port(owner(), 41234), &refused);
        assert_unsafe_any(unpublish_port(owner()), &refused);
        assert_eq!(
            std::fs::read_dir(&elsewhere).unwrap().count(),
            0,
            "the link target gained nothing ({planted})"
        );
    }
}

/// A symlink or hard link AT the target is REPLACED as a directory entry,
/// never written through: the victim keeps its content.
#[test]
fn it34_replaces_a_planted_target_link_without_writing_through_it() {
    if !netns::mount_gate("IT-34 FR-94A target links") {
        return;
    }
    let runtime = RuntimeDir::mount();
    publish_port(owner(), 1).expect("tree");
    let soft = victim("victim-soft");
    std::fs::remove_file(target()).unwrap();
    symlink(&soft, target()).unwrap();
    publish_port(owner(), 41234).expect("replaced the symlink");
    assert_eq!(std::fs::read_to_string(&soft).unwrap(), "victim\n");
    assert!(!std::fs::symlink_metadata(target()).unwrap().is_symlink());

    // A hard link must share the filesystem: the victim lives in the
    // runtime tmpfs, outside the VPN dir.
    let hard = runtime.path("victim-hard");
    std::fs::write(&hard, "victim\n").unwrap();
    std::fs::remove_file(target()).unwrap();
    std::fs::hard_link(&hard, target()).unwrap();
    publish_port(owner(), 50000).expect("replaced the hard link");
    assert_eq!(std::fs::read_to_string(&hard).unwrap(), "victim\n");

    // Unpublish removes a planted symlink as a link, never its target.
    std::fs::remove_file(target()).unwrap();
    symlink(&soft, target()).unwrap();
    unpublish_port(owner()).expect("unpublished the link");
    assert!(soft.exists(), "the link target survives");
    drop(runtime);
}

/// A directory squatting on the target name is refused, not clobbered.
#[test]
fn it34_refuses_a_directory_at_the_target() {
    if !netns::mount_gate("IT-34 FR-94A target dir") {
        return;
    }
    let _runtime = RuntimeDir::mount();
    publish_port(owner(), 1).expect("tree");
    std::fs::remove_file(target()).unwrap();
    std::fs::create_dir(target()).unwrap();
    std::fs::write(target().join("keep"), "x").unwrap();
    assert_unsafe(publish_port(owner(), 41234), "occupied by a directory");
    assert!(target().join("keep").exists());
}

/// The 3b gate's deferred wedge: a MOUNT on `Proton` or `VPN` (a user's
/// FUSE filesystem in production; a tmpfs here) is refused before root
/// ever enters it — publish and unpublish both, nothing lands inside.
#[test]
fn it34_never_enters_a_mount_below_the_runtime_dir() {
    if !netns::mount_gate("IT-34 FR-94A nested mount") {
        return;
    }
    refuses_mounts_below_the_runtime_dir();
}

fn refuses_mounts_below_the_runtime_dir() {
    for planted in ["Proton", "Proton/VPN"] {
        let runtime = RuntimeDir::mount();
        std::fs::create_dir_all(runtime.path(planted)).unwrap();
        for dir in ["Proton", planted] {
            std::fs::set_permissions(runtime.path(dir), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let at = runtime.path(planted);
        tmpfs(at.to_str().unwrap(), "0700");
        // "refused at": openat2 refused during RESOLUTION — the foreign
        // filesystem was never asked (the post-open device check would
        // say "crosses", after already entering it).
        assert_unsafe(publish_port(owner(), 41234), "refused at a mount boundary");
        assert_unsafe(unpublish_port(owner()), "refused at a mount boundary");
        assert_eq!(
            std::fs::read_dir(&at).unwrap().count(),
            0,
            "nothing landed inside the foreign mount ({planted})"
        );
        let _ = umount2(&at, MntFlags::MNT_DETACH);
    }
}

/// The no-`openat2` fallback (pre-5.6 kernels, seccomp profiles that
/// refuse it) gives the SAME guarantee: an `O_PATH` lookup plus a
/// mount-ID comparison refuses a mount on `Proton`/`VPN` before it is
/// opened — and the happy path still publishes.
#[test]
fn it34_the_openat2_fallback_never_enters_a_mount_either() {
    if !netns::mount_gate("IT-34 FR-94A fallback") {
        return;
    }
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            force_openat2_fallback(false);
        }
    }
    force_openat2_fallback(true);
    let _restore = Restore;
    {
        let _runtime = RuntimeDir::mount();
        publish_port(owner(), 41234).expect("published via the fallback");
        assert_eq!(std::fs::read_to_string(target()).unwrap(), "41234\n");
        unpublish_port(owner()).expect("unpublished via the fallback");
    }
    refuses_mounts_below_the_runtime_dir();
}

/// The base must be a TMPFS (the logind per-user mount): any other
/// filesystem there — here a bind mount of the build tree's disk; in
/// production a user's FUSE mount on their own runtime dir — is refused
/// from the descriptor's mount ID, before the base is opened, and
/// nothing is created.
#[test]
fn it34_refuses_a_runtime_dir_that_is_not_a_tmpfs() {
    if !netns::mount_gate("IT-34 FR-94A non-tmpfs base") {
        return;
    }
    let source =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("it34-base-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&source);
    std::fs::create_dir_all(&source).unwrap();
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o700)).unwrap();
    let fs = nix::sys::statfs::statfs(&source).unwrap();
    if fs.filesystem_type() == nix::sys::statfs::TMPFS_MAGIC {
        eprintln!("SKIP: the build tree is itself on tmpfs — no non-tmpfs source to bind");
        return;
    }
    system_run();
    let _ = std::fs::create_dir(BASE);
    mount(
        Some(&source),
        BASE,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )
    .expect("bind mount");
    assert_unsafe(publish_port(owner(), 41234), "not a tmpfs mount");
    assert_unsafe(unpublish_port(owner()), "not a tmpfs mount");
    let _ = umount2(BASE, MntFlags::MNT_DETACH);
    assert_eq!(
        std::fs::read_dir(&source).unwrap().count(),
        0,
        "nothing was created"
    );
    let _ = std::fs::remove_dir_all(&source);
}
