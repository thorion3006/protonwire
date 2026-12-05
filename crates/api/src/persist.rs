//! The durable Muon session store (M6 session lane S1; PRD FR-7C,
//! FR-7J, FR-7JB).
//!
//! Muon's [`Store`] contract is synchronous, infallible and called on
//! Muon's own threads ("a good implementation of this function should
//! not block"). [`DurableSessionStore`] therefore keeps the auth map in
//! memory — the bounded preloaded facade FR-7JB asks for — and reports
//! every change of the daemon's ONE session key to an injected
//! [`PersistSink`]. The sink is the daemon's serialized persistence
//! worker; it must only enqueue, never perform I/O on the calling
//! thread. Whether a write succeeded is the worker's to record
//! (FR-7J: a session is never reported restart-persistent before the
//! durable write lands).
//!
//! What is persisted is decided here, from the auth Muon stored:
//!
//! * an `Internal` auth holding an access token and NOT carrying the
//!   `twofactor` scope → [`PersistOp::Save`] with the serialized
//!   `SessionCredentials` (the exact value the FR-7C envelope wraps);
//! * an `Internal` auth parked at the second-factor step (`twofactor`
//!   scope) → nothing: a half-finished login is never written to disk;
//! * an `Internal` auth whose access token is gone (refresh-only) →
//!   nothing: the last durable envelope stays, because clearing it would
//!   throw away the refresh token Muon is about to use;
//! * `Anonymous`, `External`, `None`, or a removed key → [`PersistOp::Clear`],
//!   but only when a session was durable before (an anonymous mint on a
//!   fresh store clears nothing).
//!
//! Repeated identical saves are coalesced here (Muon rewrites the same
//! auth on every request it refreshes nothing for).
//!
//! Secrets: the credentials travel as a `serde_json::Value` because the
//! envelope embeds them verbatim; the value is moved into the sink and
//! the store keeps no copy beyond the auth map Muon itself needs. The
//! type's `Debug` names the key only.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;

use muon::auth::Auth;
use muon::auth::Tokens;
use muon::sessions::SessionCredentials;
use muon::store::Store;

use crate::ApiError;

/// The `twofactor` scope Muon parks a pending second-factor login under.
pub(crate) const TWO_FACTOR_SCOPE: &str = "twofactor";

/// One durable-store instruction for the persistence worker.
pub enum PersistOp {
    /// Persist these serialized `SessionCredentials` (wrap them in the
    /// next envelope generation).
    Save(serde_json::Value),
    /// The session ended (logout, revoked, replaced by an anonymous
    /// session): remove the durable envelope.
    Clear,
}

impl std::fmt::Debug for PersistOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Save(_) => f.write_str("Save([redacted])"),
            Self::Clear => f.write_str("Clear"),
        }
    }
}

/// The worker's enqueue side. Called on Muon's threads: it must not
/// block on I/O.
pub type PersistSink = Arc<dyn Fn(PersistOp) + Send + Sync>;

/// What the store last told the sink about the session key — the
/// coalescing and "clear only what was durable" memory.
#[derive(PartialEq)]
enum Reported {
    /// Nothing durable (fresh store, or after a clear).
    Nothing,
    /// The serialized credentials last saved.
    Saved(serde_json::Value),
}

struct Inner {
    auths: HashMap<String, Auth>,
    reported: Reported,
}

/// A Muon [`Store`] over an in-memory auth map that reports the
/// daemon session key's durable state to a [`PersistSink`]. Clones
/// share one map (the adapter's observation handle and Muon's
/// persistence view are the same storage, as with
/// [`crate::auth::MemorySessionStore`]).
#[derive(Clone)]
pub struct DurableSessionStore {
    inner: Arc<Mutex<Inner>>,
    key: Arc<str>,
    sink: PersistSink,
}

impl std::fmt::Debug for DurableSessionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DurableSessionStore")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl DurableSessionStore {
    /// An empty store for `key`: nothing preloaded, nothing durable.
    #[must_use]
    pub fn new(key: impl Into<String>, sink: PersistSink) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                auths: HashMap::new(),
                reported: Reported::Nothing,
            })),
            key: Arc::from(key.into()),
            sink,
        }
    }

    /// A store preloaded with a persisted session (FR-7JB: the durable
    /// read completes BEFORE Muon's client is built, which reads the
    /// store once, synchronously). `credentials` is the envelope's
    /// embedded `SessionCredentials` value; the preloaded session counts
    /// as durable, so a later logout clears it.
    ///
    /// # Errors
    /// [`ApiError::InvalidState`] when the value is not a logged-in
    /// session (unparseable, or an anonymous session without a user ID).
    /// The refusal never carries the value.
    pub fn preloaded(
        key: impl Into<String>,
        credentials: serde_json::Value,
        sink: PersistSink,
    ) -> Result<Self, ApiError> {
        let parsed: SessionCredentials = serde_json::from_value(credentials)
            .map_err(|_| ApiError::InvalidState("the persisted session does not parse"))?;
        let user_id = parsed
            .user_id()
            .ok_or(ApiError::InvalidState(
                "the persisted session is not a logged-in session",
            ))?
            .to_owned();
        let uid = parsed.uid().to_owned();
        let auth = Auth::internal(user_id, uid, Tokens::from(parsed));
        // The coalescing memory holds the value AS MUON RE-SERIALIZES
        // the auth (scope order is Muon's, not the file's), so Muon
        // rewriting the unchanged session is not mistaken for a change.
        let reported = match durable_value(Some(&auth)) {
            Durable::Save(value) => Reported::Saved(value),
            Durable::Keep | Durable::Clear => {
                return Err(ApiError::InvalidState(
                    "the persisted session is not a durable logged-in session",
                ));
            }
        };
        let store = Self::new(key, sink);
        {
            let mut inner = store.lock();
            inner.auths.insert(store.key.to_string(), auth);
            inner.reported = reported;
        }
        Ok(store)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // Poison recovery: every critical section leaves the map and the
        // report memory consistent (single inserts/removes).
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Re-derives the session key's durable state after a change and
    /// tells the sink when it moved. The sink is called with the lock
    /// RELEASED (it may take the worker's own lock).
    fn report(&self) {
        let op = {
            let mut inner = self.lock();
            let current = inner.auths.get(&*self.key);
            match durable_value(current) {
                Durable::Save(value) => {
                    if inner.reported == Reported::Saved(value.clone()) {
                        None
                    } else {
                        inner.reported = Reported::Saved(value.clone());
                        Some(PersistOp::Save(value))
                    }
                }
                Durable::Keep => None,
                Durable::Clear => match inner.reported {
                    Reported::Nothing => None,
                    Reported::Saved(_) => {
                        inner.reported = Reported::Nothing;
                        Some(PersistOp::Clear)
                    }
                },
            }
        };
        if let Some(op) = op {
            (self.sink)(op);
        }
    }
}

/// The durable decision for one observed auth.
enum Durable {
    Save(serde_json::Value),
    Keep,
    Clear,
}

fn durable_value(auth: Option<&Auth>) -> Durable {
    match auth {
        Some(auth @ Auth::Internal { .. }) => {
            if auth.has_scope(TWO_FACTOR_SCOPE) || auth.acc_tok().is_none() {
                return Durable::Keep;
            }
            match SessionCredentials::try_from(auth.clone())
                .ok()
                .and_then(|credentials| serde_json::to_value(credentials).ok())
            {
                Some(value) => Durable::Save(value),
                None => Durable::Keep,
            }
        }
        Some(Auth::Anonymous { .. } | Auth::External { .. } | Auth::None) | None => Durable::Clear,
    }
}

impl Store for DurableSessionStore {
    type Key = String;

    fn set_auth(&mut self, key: Self::Key, auth: Auth) {
        let ours = key == *self.key;
        self.lock().auths.insert(key, auth);
        if ours {
            self.report();
        }
    }

    fn remove_auth(&mut self, key: &Self::Key) {
        self.lock().auths.remove(key);
        if *key == *self.key {
            self.report();
        }
    }

    fn get_all_auth(&self) -> HashMap<Self::Key, Auth> {
        self.lock().auths.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A sink recording every op it receives.
    fn recording() -> (PersistSink, Arc<Mutex<Vec<String>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink_seen = Arc::clone(&seen);
        let sink: PersistSink = Arc::new(move |op| {
            let entry = match op {
                PersistOp::Save(value) => format!(
                    "save:{}",
                    value["AccessToken"].as_str().unwrap_or("<missing>")
                ),
                PersistOp::Clear => "clear".to_owned(),
            };
            sink_seen.lock().unwrap().push(entry);
        });
        (sink, seen)
    }

    fn internal(access: &str, scopes: &[&str]) -> Auth {
        Auth::internal(
            "user-1",
            "uid-1",
            Tokens::access(
                access,
                "refresh-1",
                scopes.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            ),
        )
    }

    fn credentials(access: &str) -> serde_json::Value {
        json!({
            "UID": "uid-1",
            "UserID": "user-1",
            "AccessToken": access,
            "RefreshToken": "refresh-1",
            "Scopes": ["loggedin", "full"],
        })
    }

    #[test]
    fn a_full_login_saves_and_a_repeat_is_coalesced() {
        let (sink, seen) = recording();
        let mut store = DurableSessionStore::new("protonwire", sink);
        store.set_auth("protonwire".into(), internal("acc-1", &["loggedin"]));
        store.set_auth("protonwire".into(), internal("acc-1", &["loggedin"]));
        store.set_auth("protonwire".into(), internal("acc-2", &["loggedin"]));
        assert_eq!(*seen.lock().unwrap(), ["save:acc-1", "save:acc-2"]);
    }

    #[test]
    fn a_pending_second_factor_is_never_persisted() {
        let (sink, seen) = recording();
        let mut store = DurableSessionStore::new("protonwire", sink);
        store.set_auth("protonwire".into(), internal("acc-2fa", &["twofactor"]));
        assert!(seen.lock().unwrap().is_empty());
        // Completing the second factor persists.
        store.set_auth("protonwire".into(), internal("acc-full", &["full"]));
        assert_eq!(*seen.lock().unwrap(), ["save:acc-full"]);
    }

    #[test]
    fn an_anonymous_mint_on_a_fresh_store_clears_nothing() {
        let (sink, seen) = recording();
        let mut store = DurableSessionStore::new("protonwire", sink);
        store.set_auth(
            "protonwire".into(),
            Auth::anonymous(
                "anon",
                Tokens::access("anon-acc", "anon-ref", Vec::<String>::new()),
            ),
        );
        store.remove_auth(&"protonwire".to_owned());
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn logout_after_a_save_clears_once() {
        let (sink, seen) = recording();
        let mut store = DurableSessionStore::new("protonwire", sink);
        store.set_auth("protonwire".into(), internal("acc-1", &["full"]));
        store.remove_auth(&"protonwire".to_owned());
        store.remove_auth(&"protonwire".to_owned());
        assert_eq!(*seen.lock().unwrap(), ["save:acc-1", "clear"]);
    }

    #[test]
    fn a_refresh_only_auth_keeps_the_durable_envelope() {
        let (sink, seen) = recording();
        let mut store = DurableSessionStore::new("protonwire", sink);
        store.set_auth("protonwire".into(), internal("acc-1", &["full"]));
        store.set_auth(
            "protonwire".into(),
            Auth::internal("user-1", "uid-1", Tokens::refresh("refresh-1")),
        );
        assert_eq!(*seen.lock().unwrap(), ["save:acc-1"]);
    }

    #[test]
    fn other_keys_never_reach_the_sink() {
        let (sink, seen) = recording();
        let mut store = DurableSessionStore::new("protonwire", sink);
        store.set_auth("other".into(), internal("acc-other", &["full"]));
        store.remove_auth(&"other".to_owned());
        assert!(seen.lock().unwrap().is_empty());
        assert!(store.get_all_auth().is_empty());
    }

    #[test]
    fn a_preloaded_session_is_visible_to_muon_and_counts_as_durable() {
        let (sink, seen) = recording();
        let mut store =
            DurableSessionStore::preloaded("protonwire", credentials("acc-disk"), sink).unwrap();
        let all = store.get_all_auth();
        let auth = all.get("protonwire").expect("preloaded");
        assert_eq!(auth.acc_tok(), Some("acc-disk"));
        assert_eq!(auth.user_id(), Some("user-1"));
        // Rewriting the same session coalesces; a logout clears it.
        store.set_auth("protonwire".into(), auth.clone());
        store.remove_auth(&"protonwire".to_owned());
        assert_eq!(*seen.lock().unwrap(), ["clear"]);
    }

    #[test]
    fn preloading_refuses_an_anonymous_or_garbled_value_without_echoing_it() {
        let (sink, _) = recording();
        let anonymous = json!({
            "UID": "uid-1",
            "UserID": null,
            "AccessToken": "SECRET-ACCESS",
            "RefreshToken": "SECRET-REFRESH",
            "Scopes": [],
        });
        let error = DurableSessionStore::preloaded("protonwire", anonymous, Arc::clone(&sink))
            .expect_err("anonymous refused");
        assert!(!format!("{error:?}{error}").contains("SECRET"));
        let error = DurableSessionStore::preloaded("protonwire", json!({"x": "SECRET"}), sink)
            .expect_err("garbled refused");
        assert!(!format!("{error:?}{error}").contains("SECRET"));
    }

    #[test]
    fn debug_never_renders_credentials() {
        let (sink, _) = recording();
        let store =
            DurableSessionStore::preloaded("protonwire", credentials("SECRET-ACC"), sink).unwrap();
        let rendered = format!("{store:?}{:?}", PersistOp::Save(credentials("SECRET-ACC")));
        assert!(!rendered.contains("SECRET"), "{rendered}");
    }
}
