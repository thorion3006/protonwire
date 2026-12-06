//! Per-user recent and pinned connection targets (FR-127M: quick connect
//! to the last used target and the recents/pinned list on the home
//! view). The daemon keeps one bounded list pair per UID; the requesting
//! peer's kernel-provided UID selects it, never a client-supplied value.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::proto::ConnectTarget;
use crate::state::ConnectedServer;

/// The most recent targets the daemon keeps per user.
pub const RECENTS_MAX: usize = 10;

/// The most pinned targets the daemon keeps per user.
pub const PINS_MAX: usize = 20;

/// One recently used connection target: a connect becomes a recent only
/// once its connection first reaches Connected (a connect that never
/// connected is not offered as "last used").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RecentEntry {
    /// The target as the user asked for it (connecting to it again
    /// re-runs selection).
    pub target: ConnectTarget,
    /// The server that target resolved to last time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<ConnectedServer>,
    /// When the connection first reached Connected (Unix seconds).
    pub at_unix: u64,
}

/// The requesting user's recent and pinned targets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UserLists {
    /// Recent targets, newest first, one entry per target, at most
    /// [`RECENTS_MAX`].
    pub recents: Vec<RecentEntry>,
    /// Pinned targets in the order they were pinned, at most
    /// [`PINS_MAX`].
    pub pinned: Vec<ConnectTarget>,
}

impl UserLists {
    /// The most recent target, for "reconnect to last" (FR-127M).
    pub fn last_target(&self) -> Option<&ConnectTarget> {
        self.recents.first().map(|entry| &entry.target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_round_trip_and_name_the_last_target() {
        let lists = UserLists {
            recents: vec![RecentEntry {
                target: ConnectTarget::Country {
                    country: "CH".into(),
                },
                server: None,
                at_unix: 5,
            }],
            pinned: vec![ConnectTarget::Fastest],
        };
        let json = serde_json::to_value(&lists).unwrap();
        assert_eq!(json["recents"][0]["target"]["kind"], "country");
        assert!(json["recents"][0].get("server").is_none());
        assert_eq!(json["pinned"][0]["kind"], "fastest");
        let back: UserLists = serde_json::from_value(json).unwrap();
        assert_eq!(back, lists);
        assert_eq!(
            back.last_target(),
            Some(&ConnectTarget::Country {
                country: "CH".into()
            })
        );
        assert_eq!(UserLists::default().last_target(), None);
    }
}
