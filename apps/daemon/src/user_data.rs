//! Per-UID recent and pinned connection targets (redesign slice 4,
//! FR-127M). One small JSON document per user under the daemon-owned
//! state directory, `<state_dir>/users/<uid>/lists.json`, keyed by the
//! requesting peer's kernel UID (SEC-27: no client-supplied uid exists
//! on the wire) and replaced atomically with mode 0600.
//!
//! - Recents: newest first, one entry per target, at most
//!   `RECENTS_MAX`; recorded when the lane accepts a connect.
//! - Pins: in pin order, idempotent, at most `PINS_MAX` (one more
//!   refuses typed).
//! - A present document that does not parse is refused, never silently
//!   replaced: the user's lists are not thrown away by a write.
//! - Logs carry the uid and the error kind only, never a target or a
//!   server.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use veilport_frontend_api::{
    ConnectTarget, ConnectedServer, PINS_MAX, RECENTS_MAX, RecentEntry, RpcError, RpcErrorCode,
    UserLists,
};
use veilport_store::state::MAX_STATE_BYTES;

/// The document's schema generation.
const SCHEMA_VERSION: u32 = 1;

/// The largest one target may serialize to: targets carry free-form
/// names, and a local user must not grow the daemon's state with them.
pub const MAX_TARGET_BYTES: usize = 1024;

/// The on-disk document.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListsDocument {
    schema_version: u32,
    #[serde(default)]
    recents: Vec<RecentEntry>,
    #[serde(default)]
    pinned: Vec<ConnectTarget>,
}

/// The per-UID list store. One lock serializes every read-modify-write,
/// so two requests from the same user cannot lose each other's change.
#[derive(Debug)]
pub struct UserDataStore {
    base: PathBuf,
    lock: Mutex<()>,
}

/// A failure, as the wire sees it (the uid is logged, nothing else).
fn failure(uid: u32, kind: &'static str, code: RpcErrorCode, message: String) -> RpcError {
    tracing::warn!(uid, kind, "the user's recents and pins could not be used");
    RpcError::new(code, message)
}

impl UserDataStore {
    /// The store over `users_dir` (`<state_dir>/users`, see
    /// `ConfigPaths::user_dir`).
    pub fn new(users_dir: impl Into<PathBuf>) -> Self {
        Self {
            base: users_dir.into(),
            lock: Mutex::new(()),
        }
    }

    /// `uid`'s document path: the raw integer is the only inserted
    /// component, so it can never traverse.
    pub fn path(&self, uid: u32) -> PathBuf {
        self.base.join(uid.to_string()).join("lists.json")
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `uid`'s lists. A missing document is empty lists; a present one
    /// that is too large or does not parse is `ConfigInvalid`.
    pub fn load(&self, uid: u32) -> Result<UserLists, RpcError> {
        let _guard = self.guard();
        self.read(uid).map(|document| UserLists {
            recents: document.recents,
            pinned: document.pinned,
        })
    }

    fn read(&self, uid: u32) -> Result<ListsDocument, RpcError> {
        let path = self.path(uid);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ListsDocument {
                    schema_version: SCHEMA_VERSION,
                    ..ListsDocument::default()
                });
            }
            Err(error) => {
                return Err(failure(
                    uid,
                    "read",
                    RpcErrorCode::Internal,
                    format!(
                        "could not read the stored recents and pins: {}",
                        error.kind()
                    ),
                ));
            }
        };
        let unreadable = |reason: &str| {
            failure(
                uid,
                "unreadable",
                RpcErrorCode::ConfigInvalid,
                format!(
                    "the stored recents and pins ({}) are unreadable ({reason}); they were \
                     left untouched — remove the file to start over",
                    path.display()
                ),
            )
        };
        if bytes.len() > MAX_STATE_BYTES {
            return Err(unreadable("over the size cap"));
        }
        let document: ListsDocument =
            serde_json::from_slice(&bytes).map_err(|_| unreadable("not a lists document"))?;
        if document.schema_version != SCHEMA_VERSION {
            return Err(unreadable("unknown schema version"));
        }
        Ok(document)
    }

    fn write(&self, uid: u32, document: &ListsDocument) -> Result<(), RpcError> {
        let bytes = serde_json::to_vec_pretty(document).map_err(|_| {
            failure(
                uid,
                "serialize",
                RpcErrorCode::Internal,
                "could not serialize the recents and pins".into(),
            )
        })?;
        if bytes.len() > MAX_STATE_BYTES {
            return Err(failure(
                uid,
                "size",
                RpcErrorCode::InvalidParams,
                "the recents and pins would exceed the size cap".into(),
            ));
        }
        let path = self.path(uid);
        veilport_store::atomic::create_private_dir(path.parent().unwrap_or(Path::new(".")))
            .and_then(|()| veilport_store::atomic::write_atomic(&path, &bytes, 0o600))
            .map_err(|error| {
                failure(
                    uid,
                    "write",
                    RpcErrorCode::Internal,
                    format!("could not store the recents and pins: {}", error.kind()),
                )
            })
    }

    /// Records a connect to `target` (resolved to `server`) at `now`:
    /// the target moves to the front, any older entry for it goes, and
    /// the list is cut to `RECENTS_MAX`.
    pub fn record_connect(
        &self,
        uid: u32,
        target: &ConnectTarget,
        server: Option<ConnectedServer>,
        now: u64,
    ) -> Result<UserLists, RpcError> {
        check_target(uid, target)?;
        let _guard = self.guard();
        let mut document = self.read(uid)?;
        document.recents.retain(|entry| entry.target != *target);
        document.recents.insert(
            0,
            RecentEntry {
                target: target.clone(),
                server,
                at_unix: now,
            },
        );
        document.recents.truncate(RECENTS_MAX);
        self.write(uid, &document)?;
        Ok(lists(document))
    }

    /// Pins `target`. Already pinned is a no-op success; one more than
    /// `PINS_MAX` refuses typed. The flag says whether anything changed.
    pub fn pin(&self, uid: u32, target: &ConnectTarget) -> Result<(UserLists, bool), RpcError> {
        check_target(uid, target)?;
        let _guard = self.guard();
        let mut document = self.read(uid)?;
        if document.pinned.contains(target) {
            return Ok((lists(document), false));
        }
        if document.pinned.len() >= PINS_MAX {
            return Err(RpcError::new(
                RpcErrorCode::InvalidParams,
                format!("at most {PINS_MAX} targets can be pinned; unpin one first"),
            ));
        }
        document.pinned.push(target.clone());
        self.write(uid, &document)?;
        Ok((lists(document), true))
    }

    /// Unpins `target`. Not pinned is a no-op success. The flag says
    /// whether anything changed.
    pub fn unpin(&self, uid: u32, target: &ConnectTarget) -> Result<(UserLists, bool), RpcError> {
        let _guard = self.guard();
        let mut document = self.read(uid)?;
        let before = document.pinned.len();
        document.pinned.retain(|pinned| pinned != target);
        let changed = document.pinned.len() != before;
        if changed {
            self.write(uid, &document)?;
        }
        Ok((lists(document), changed))
    }
}

fn lists(document: ListsDocument) -> UserLists {
    UserLists {
        recents: document.recents,
        pinned: document.pinned,
    }
}

/// Refuses a target too large to keep.
fn check_target(uid: u32, target: &ConnectTarget) -> Result<(), RpcError> {
    let size = serde_json::to_vec(target).map_or(usize::MAX, |bytes| bytes.len());
    if size > MAX_TARGET_BYTES {
        return Err(failure(
            uid,
            "target-size",
            RpcErrorCode::InvalidParams,
            format!("the target is too large to keep (over {MAX_TARGET_BYTES} bytes)"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn country(code: &str) -> ConnectTarget {
        ConnectTarget::Country {
            country: code.into(),
        }
    }

    fn store() -> (tempfile::TempDir, UserDataStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = UserDataStore::new(dir.path().join("users"));
        (dir, store)
    }

    #[test]
    fn a_missing_document_is_empty_lists() {
        let (_dir, store) = store();
        assert_eq!(store.load(1000).unwrap(), UserLists::default());
    }

    #[test]
    fn recents_deduplicate_move_to_front_and_stay_bounded() {
        let (_dir, store) = store();
        store.record_connect(1000, &country("CH"), None, 1).unwrap();
        store.record_connect(1000, &country("SE"), None, 2).unwrap();
        let lists = store.record_connect(1000, &country("CH"), None, 3).unwrap();
        let targets: Vec<_> = lists.recents.iter().map(|e| e.target.clone()).collect();
        assert_eq!(targets, [country("CH"), country("SE")]);
        assert_eq!(lists.recents[0].at_unix, 3);
        for n in 0..(RECENTS_MAX + 5) {
            store
                .record_connect(1000, &country(&format!("A{n}")), None, 10 + n as u64)
                .unwrap();
        }
        let lists = store.load(1000).unwrap();
        assert_eq!(lists.recents.len(), RECENTS_MAX);
        assert_eq!(
            lists.recents[0].target,
            country(&format!("A{}", RECENTS_MAX + 4))
        );
        assert_eq!(lists.last_target(), Some(&lists.recents[0].target));
    }

    #[test]
    fn pins_are_idempotent_bounded_and_unpin_is_idempotent() {
        let (_dir, store) = store();
        store.pin(1000, &country("CH")).unwrap();
        let (lists, changed) = store.pin(1000, &country("CH")).unwrap();
        assert!(!changed, "already pinned");
        assert_eq!(lists.pinned, [country("CH")]);
        for n in 1..PINS_MAX {
            store.pin(1000, &country(&format!("P{n}"))).unwrap();
        }
        let refused = store.pin(1000, &country("ZZ")).unwrap_err();
        assert_eq!(refused.code, RpcErrorCode::InvalidParams);
        assert_eq!(store.load(1000).unwrap().pinned.len(), PINS_MAX);
        // Re-pinning an existing one at the cap is still a success.
        store.pin(1000, &country("CH")).unwrap();
        let (lists, changed) = store.unpin(1000, &country("CH")).unwrap();
        assert!(changed);
        assert_eq!(lists.pinned.len(), PINS_MAX - 1);
        let (again, changed) = store.unpin(1000, &country("CH")).unwrap();
        assert!(!changed);
        assert_eq!(again, lists);
    }

    #[test]
    fn uids_are_isolated_and_documents_are_private() {
        let (_dir, store) = store();
        store.pin(1000, &country("CH")).unwrap();
        assert!(store.load(1001).unwrap().pinned.is_empty());
        use std::os::unix::fs::PermissionsExt;
        let path = store.path(1000);
        let file = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let dir = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file & 0o077, 0, "file {file:o}");
        assert_eq!(dir & 0o077, 0, "dir {dir:o}");
    }

    #[test]
    fn a_corrupt_document_is_refused_and_never_overwritten() {
        let (_dir, store) = store();
        let path = store.path(1000);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"{not json").unwrap();
        for result in [
            store.load(1000).map(|_| ()),
            store.pin(1000, &country("CH")).map(|_| ()),
            store
                .record_connect(1000, &country("CH"), None, 1)
                .map(|_| ()),
            store.unpin(1000, &country("CH")).map(|_| ()),
        ] {
            assert_eq!(result.unwrap_err().code, RpcErrorCode::ConfigInvalid);
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"{not json");
    }

    #[test]
    fn an_oversized_target_is_refused() {
        let (_dir, store) = store();
        let huge = ConnectTarget::Server {
            server: "x".repeat(MAX_TARGET_BYTES),
        };
        assert_eq!(
            store.pin(1000, &huge).unwrap_err().code,
            RpcErrorCode::InvalidParams
        );
        assert_eq!(
            store.record_connect(1000, &huge, None, 1).unwrap_err().code,
            RpcErrorCode::InvalidParams
        );
        assert!(!store.path(1000).exists());
    }

    #[test]
    fn the_path_is_derived_from_the_raw_uid() {
        let (dir, store) = store();
        assert_eq!(
            store.path(42),
            dir.path().join("users").join("42").join("lists.json")
        );
    }
}
