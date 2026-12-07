//! Per-user persistent defaults (FR-127M's settings group): the fields of
//! the per-UID overlay the daemon actually applies, each reported with
//! its effective value, the user's own value and any policy lock.
//!
//! Only what the configuration model supports is here. Client-only
//! preferences (close behaviour, notifications, theme, autostart) live
//! in each client's own configuration, not in the daemon.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::proto::NatMode;
use crate::state::{KillSwitchMode, NetshieldLevel};

/// Why a setting cannot be changed by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SettingLock {
    /// The administrator pinned a floor no user can lower (the
    /// permanent kill switch).
    AdministratorFloor,
    /// The administrator turned off a feature that exposes the host,
    /// and no user can turn it on (port forwarding opens an inbound
    /// port on the tunnel every user shares). Turning it off stays
    /// allowed.
    AdministratorCeiling,
    /// The setting is host-wide: only the administrator's system
    /// configuration sets it.
    SystemScope,
}

/// One setting: what applies, what the user chose, and whether policy
/// locks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
pub struct Setting<T> {
    /// The value that applies to this user's next connection.
    pub effective: T,
    /// The user's own value; absent when the system default applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<T>,
    /// Why the user cannot change it, when they cannot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked: Option<SettingLock>,
}

/// The output format a CLI uses by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum OutputPreference {
    /// Human-readable output.
    Human,
    /// JSON output.
    Json,
}

/// The connection-feature defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FeatureDefaults {
    /// The NetShield level.
    pub netshield: Setting<NetshieldLevel>,
    /// The NAT mode.
    pub nat: Setting<NatMode>,
    /// VPN Accelerator.
    pub vpn_accelerator: Setting<bool>,
    /// Port forwarding.
    pub port_forwarding: Setting<bool>,
    /// The kill switch (host-wide, so always locked for users).
    pub kill_switch: Setting<KillSwitchMode>,
}

/// Presentation defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PresentationSettings {
    /// The default CLI output format; absent when neither the user nor
    /// the system set one (the client's own default applies).
    pub default_output: Setting<Option<OutputPreference>>,
}

/// The requesting user's persistent defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UserSettings {
    /// Connection-feature defaults.
    pub features: FeatureDefaults,
    /// Presentation defaults.
    pub presentation: PresentationSettings,
}

/// One change to one setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum SettingChange<T> {
    /// Store the user's own value.
    Set {
        /// The value.
        value: T,
    },
    /// Remove the user's value so the system default applies again.
    Reset,
}

/// A set of setting changes, applied together or not at all: the daemon
/// validates the merged result and refuses the whole patch on any
/// conflict. Absent fields are left as they are.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SettingsPatch {
    /// The NetShield level.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub netshield: Option<SettingChange<NetshieldLevel>>,
    /// The NAT mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nat: Option<SettingChange<NatMode>>,
    /// VPN Accelerator.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn_accelerator: Option<SettingChange<bool>>,
    /// Port forwarding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_forwarding: Option<SettingChange<bool>>,
    /// The kill switch. `Set` is always refused because the switch is
    /// host-wide; `Reset` is accepted and only clears a stale per-user value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kill_switch: Option<SettingChange<KillSwitchMode>>,
    /// The default CLI output format.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_output: Option<SettingChange<OutputPreference>>,
}

impl SettingsPatch {
    /// Whether the patch changes nothing.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setting_change_is_tagged_by_op() {
        let set = SettingChange::Set {
            value: NetshieldLevel::Malware,
        };
        assert_eq!(
            serde_json::to_value(set).unwrap(),
            serde_json::json!({"op": "set", "value": "malware"})
        );
        let reset: SettingChange<bool> = SettingChange::Reset;
        assert_eq!(
            serde_json::to_value(reset).unwrap(),
            serde_json::json!({"op": "reset"})
        );
        let back: SettingChange<bool> =
            serde_json::from_value(serde_json::json!({"op": "set", "value": true})).unwrap();
        assert_eq!(back, SettingChange::Set { value: true });
    }

    #[test]
    fn a_patch_omits_untouched_fields_and_round_trips() {
        let patch = SettingsPatch {
            nat: Some(SettingChange::Set {
                value: NatMode::Moderate,
            }),
            default_output: Some(SettingChange::Reset),
            ..SettingsPatch::default()
        };
        let json = serde_json::to_value(patch).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "nat": {"op": "set", "value": "moderate"},
                "default_output": {"op": "reset"},
            })
        );
        assert_eq!(
            serde_json::from_value::<SettingsPatch>(json).unwrap(),
            patch
        );
        assert!(SettingsPatch::default().is_empty());
        assert!(!patch.is_empty());
    }

    #[test]
    fn settings_render_effective_user_and_lock() {
        let settings = UserSettings {
            features: FeatureDefaults {
                netshield: Setting {
                    effective: NetshieldLevel::Malware,
                    user: Some(NetshieldLevel::Malware),
                    locked: None,
                },
                nat: Setting {
                    effective: NatMode::Strict,
                    user: None,
                    locked: None,
                },
                vpn_accelerator: Setting {
                    effective: true,
                    user: None,
                    locked: None,
                },
                port_forwarding: Setting {
                    effective: false,
                    user: None,
                    locked: None,
                },
                kill_switch: Setting {
                    effective: KillSwitchMode::Permanent,
                    user: None,
                    locked: Some(SettingLock::AdministratorFloor),
                },
            },
            presentation: PresentationSettings {
                default_output: Setting {
                    effective: None,
                    user: None,
                    locked: None,
                },
            },
        };
        let json = serde_json::to_value(settings).unwrap();
        assert_eq!(json["features"]["netshield"]["user"], "malware");
        assert!(json["features"]["nat"].get("user").is_none());
        assert_eq!(
            json["features"]["kill_switch"]["locked"],
            "administrator-floor"
        );
        assert!(json["presentation"]["default_output"]["effective"].is_null());
        let back: UserSettings = serde_json::from_value(json).unwrap();
        assert_eq!(back, settings);
    }
}
