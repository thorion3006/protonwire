//! Per-user persistent defaults over the per-UID overlay (redesign
//! slice 4): the read model (`user_settings`) and the write path
//! (`apply_patch`). Both are pure; the handler loads and saves.
//!
//! Only the overlay fields the daemon applies at connect are writable:
//! NetShield, NAT, VPN Accelerator, port forwarding, and the CLI's
//! default output. The kill switch is host-wide (the net context fixes
//! its posture at startup), so it is reported locked and a change is
//! refused. A patch applies as a whole or not at all: the merged
//! configuration is re-validated with the cross-field rules and the
//! connect path's feature rules (T-18) before anything is written.

use veilport_frontend_api::{
    FeatureDefaults, KillSwitchMode, NatMode, NetshieldLevel, OutputPreference,
    PresentationSettings, RpcError, RpcErrorCode, Setting, SettingChange, SettingLock,
    SettingsPatch, UserSettings,
};
use veilport_store::config::{
    self as store_config, OutputFormat, OverlayError, SystemConfig, UserOverlay,
};

use crate::features::{FeaturesError, PortForwardingEntitlement};

fn netshield_to_wire(level: store_config::NetShieldLevel) -> NetshieldLevel {
    match level {
        store_config::NetShieldLevel::Off => NetshieldLevel::Off,
        store_config::NetShieldLevel::Malware => NetshieldLevel::Malware,
        store_config::NetShieldLevel::AdsTrackersMalware => NetshieldLevel::AdsTrackersMalware,
        store_config::NetShieldLevel::AdultAdsTrackersMalware => {
            NetshieldLevel::AdultAdsTrackersMalware
        }
    }
}

fn netshield_from_wire(level: NetshieldLevel) -> store_config::NetShieldLevel {
    match level {
        NetshieldLevel::Off => store_config::NetShieldLevel::Off,
        NetshieldLevel::Malware => store_config::NetShieldLevel::Malware,
        NetshieldLevel::AdsTrackersMalware => store_config::NetShieldLevel::AdsTrackersMalware,
        NetshieldLevel::AdultAdsTrackersMalware => {
            store_config::NetShieldLevel::AdultAdsTrackersMalware
        }
    }
}

fn nat_to_wire(nat: store_config::NatMode) -> NatMode {
    match nat {
        store_config::NatMode::Strict => NatMode::Strict,
        store_config::NatMode::Moderate => NatMode::Moderate,
    }
}

fn nat_from_wire(nat: NatMode) -> store_config::NatMode {
    match nat {
        NatMode::Strict => store_config::NatMode::Strict,
        NatMode::Moderate => store_config::NatMode::Moderate,
    }
}

fn kill_switch_to_wire(mode: store_config::KillSwitchMode) -> KillSwitchMode {
    match mode {
        store_config::KillSwitchMode::Off => KillSwitchMode::Off,
        store_config::KillSwitchMode::On => KillSwitchMode::On,
        store_config::KillSwitchMode::Permanent => KillSwitchMode::Permanent,
    }
}

fn output_to_wire(format: OutputFormat) -> OutputPreference {
    match format {
        OutputFormat::Human => OutputPreference::Human,
        OutputFormat::Json => OutputPreference::Json,
    }
}

fn output_from_wire(preference: OutputPreference) -> OutputFormat {
    match preference {
        OutputPreference::Human => OutputFormat::Human,
        OutputPreference::Json => OutputFormat::Json,
    }
}

/// The wire refusal for an overlay that fails a check: a stored
/// document is the configuration's (`ConfigInvalid`); a patch whose
/// merged result breaks a rule is the caller's (`InvalidParams`).
fn overlay_error_to_rpc(error: &OverlayError, from_patch: bool) -> RpcError {
    let code = match error {
        OverlayError::Merge { .. } if from_patch => RpcErrorCode::InvalidParams,
        _ => RpcErrorCode::ConfigInvalid,
    };
    RpcError::new(code, error.to_string())
}

/// The kill switch's lock: the administrator's permanent switch is a
/// floor; otherwise it is simply host-wide.
fn kill_switch_lock(system: &SystemConfig) -> SettingLock {
    if system.features.kill_switch == store_config::KillSwitchMode::Permanent {
        SettingLock::AdministratorFloor
    } else {
        SettingLock::SystemScope
    }
}

/// Port forwarding's lock: it opens an inbound port on the tunnel every
/// user shares, so the administrator's `features.port_forwarding: false`
/// is a ceiling no user can raise (the merge clamps it too). With the
/// administrator's `true`, a user may still turn it off for themselves.
fn port_forwarding_lock(system: &SystemConfig) -> Option<SettingLock> {
    (!system.features.port_forwarding).then_some(SettingLock::AdministratorCeiling)
}

/// The user's settings: their overlay (if any) merged over the system
/// configuration. A present overlay that no longer merges is
/// `ConfigInvalid` (fail closed, as `effective_config_for`).
pub fn user_settings(
    system: &SystemConfig,
    overlay: Option<&UserOverlay>,
) -> Result<UserSettings, RpcError> {
    let effective = match overlay {
        Some(overlay) => overlay
            .merged_over(system)
            .map_err(|error| overlay_error_to_rpc(&error, false))?,
        None => system.clone(),
    };
    let user = overlay.map(|overlay| &overlay.features);
    let unlocked = |effective, user| Setting {
        effective,
        user,
        locked: None,
    };
    Ok(UserSettings {
        features: FeatureDefaults {
            netshield: unlocked(
                netshield_to_wire(effective.features.netshield),
                user.and_then(|user| user.netshield).map(netshield_to_wire),
            ),
            nat: Setting {
                effective: nat_to_wire(effective.features.nat),
                user: user.and_then(|user| user.nat).map(nat_to_wire),
                locked: None,
            },
            vpn_accelerator: Setting {
                effective: effective.features.vpn_accelerator,
                user: user.and_then(|user| user.vpn_accelerator),
                locked: None,
            },
            port_forwarding: Setting {
                effective: effective.features.port_forwarding,
                user: user.and_then(|user| user.port_forwarding),
                locked: port_forwarding_lock(system),
            },
            // The host-wide posture is what applies, whatever an overlay
            // says: the net context fixes it at startup.
            kill_switch: Setting {
                effective: kill_switch_to_wire(system.features.kill_switch),
                user: user
                    .and_then(|user| user.kill_switch)
                    .map(kill_switch_to_wire),
                locked: Some(kill_switch_lock(system)),
            },
        },
        presentation: PresentationSettings {
            default_output: Setting {
                effective: overlay
                    .and_then(|overlay| overlay.presentation.default_output)
                    .map(output_to_wire),
                user: overlay
                    .and_then(|overlay| overlay.presentation.default_output)
                    .map(|format| Some(output_to_wire(format))),
                locked: None,
            },
        },
    })
}

fn apply<T: Copy, S>(slot: &mut Option<S>, change: Option<SettingChange<T>>, map: impl Fn(T) -> S) {
    match change {
        Some(SettingChange::Set { value }) => *slot = Some(map(value)),
        Some(SettingChange::Reset) => *slot = None,
        None => {}
    }
}

/// The overlay after `patch`, validated against `system`: the whole
/// patch or nothing.
///
/// - Setting the kill switch is `PermissionDenied` (host-wide); a reset
///   only removes a value the overlay may carry.
/// - Turning port forwarding on is `PermissionDenied` under the
///   administrator's ceiling ([`SettingLock::AdministratorCeiling`]), and
///   `EntitlementMissing` when `port_forwarding_entitlement` says the
///   plan does not include it (asked only for that change, so no other
///   patch waits on an entitlement read). An entitlement that cannot be
///   read yet (signed out) is accepted: the connect path checks it
///   again, fail closed.
/// - The merged configuration must pass the cross-field rules and the
///   connect path's feature rules (port forwarding with moderate NAT,
///   NetShield with custom DNS): a violation is `InvalidParams`.
/// - A present overlay that is already invalid is `ConfigInvalid`.
pub fn apply_patch(
    system: &SystemConfig,
    current: Option<UserOverlay>,
    patch: &SettingsPatch,
    port_forwarding_entitlement: impl FnOnce() -> Result<PortForwardingEntitlement, RpcError>,
) -> Result<UserOverlay, RpcError> {
    if let Some(SettingChange::Set { .. }) = patch.kill_switch {
        return Err(RpcError::new(
            RpcErrorCode::PermissionDenied,
            if kill_switch_lock(system) == SettingLock::AdministratorFloor {
                "the administrator set the kill switch to permanent; no user can change it"
            } else {
                "the kill switch is host-wide; only the administrator's system \
                 configuration (features.kill_switch) sets it"
            },
        ));
    }
    if patch.port_forwarding == Some(SettingChange::Set { value: true }) {
        if port_forwarding_lock(system).is_some() {
            return Err(RpcError::new(
                RpcErrorCode::PermissionDenied,
                "the administrator turned port forwarding off \
                 (features.port_forwarding: false); no user can turn it on",
            ));
        }
        if port_forwarding_entitlement()? == PortForwardingEntitlement::Known(false) {
            return Err(FeaturesError::PortForwardingNotEntitled.to_rpc());
        }
    }
    if let Some(current) = current.as_ref() {
        current
            .merged_over(system)
            .map_err(|error| overlay_error_to_rpc(&error, false))?;
    }
    let mut overlay = current.unwrap_or_else(|| UserOverlay {
        schema_version: SystemConfig::EXPECTED_SCHEMA_VERSION,
        ..UserOverlay::default()
    });
    let features = &mut overlay.features;
    apply(
        &mut features.netshield,
        patch.netshield,
        netshield_from_wire,
    );
    apply(&mut features.nat, patch.nat, nat_from_wire);
    apply(&mut features.vpn_accelerator, patch.vpn_accelerator, |v| v);
    apply(&mut features.port_forwarding, patch.port_forwarding, |v| v);
    if patch.kill_switch == Some(SettingChange::Reset) {
        features.kill_switch = None;
    }
    apply(
        &mut overlay.presentation.default_output,
        patch.default_output,
        output_from_wire,
    );
    let merged = overlay
        .merged_over(system)
        .map_err(|error| overlay_error_to_rpc(&error, true))?;
    crate::features::posture(&merged).map_err(|error| error.to_rpc())?;
    Ok(overlay)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set<T>(value: T) -> Option<SettingChange<T>> {
        Some(SettingChange::Set { value })
    }

    /// The entitlement read for a patch that does not turn port
    /// forwarding on: it must never happen.
    fn unread() -> Result<PortForwardingEntitlement, RpcError> {
        panic!("only turning port forwarding on reads the entitlement")
    }

    /// A system document whose administrator allows port forwarding.
    fn allowing_port_forwarding() -> SystemConfig {
        let mut system = SystemConfig::default();
        system.features.port_forwarding = true;
        system
    }

    #[test]
    fn without_an_overlay_the_settings_are_the_system_values() {
        let system = SystemConfig::default();
        let settings = user_settings(&system, None).unwrap();
        let features = settings.features;
        assert_eq!(
            features.netshield.effective,
            netshield_to_wire(system.features.netshield)
        );
        assert_eq!(features.netshield.user, None);
        assert_eq!(features.nat.effective, NatMode::Strict);
        assert_eq!(
            features.vpn_accelerator.effective,
            system.features.vpn_accelerator
        );
        assert_eq!(features.kill_switch.locked, Some(SettingLock::SystemScope));
        assert_eq!(settings.presentation.default_output.effective, None);
    }

    #[test]
    fn a_patch_sets_and_resets_user_values() {
        let system = SystemConfig::default();
        let overlay = apply_patch(
            &system,
            None,
            &SettingsPatch {
                netshield: set(NetshieldLevel::Malware),
                nat: set(NatMode::Moderate),
                vpn_accelerator: set(false),
                default_output: set(OutputPreference::Json),
                ..SettingsPatch::default()
            },
            unread,
        )
        .unwrap();
        assert_eq!(
            overlay.schema_version,
            SystemConfig::EXPECTED_SCHEMA_VERSION
        );
        let settings = user_settings(&system, Some(&overlay)).unwrap();
        assert_eq!(
            settings.features.netshield.effective,
            NetshieldLevel::Malware
        );
        assert_eq!(
            settings.features.netshield.user,
            Some(NetshieldLevel::Malware)
        );
        assert_eq!(settings.features.nat.effective, NatMode::Moderate);
        assert!(!settings.features.vpn_accelerator.effective);
        assert_eq!(
            settings.presentation.default_output.effective,
            Some(OutputPreference::Json)
        );

        let overlay = apply_patch(
            &system,
            Some(overlay),
            &SettingsPatch {
                nat: Some(SettingChange::Reset),
                default_output: Some(SettingChange::Reset),
                ..SettingsPatch::default()
            },
            unread,
        )
        .unwrap();
        let settings = user_settings(&system, Some(&overlay)).unwrap();
        assert_eq!(settings.features.nat.user, None);
        assert_eq!(settings.features.nat.effective, NatMode::Strict);
        assert_eq!(settings.presentation.default_output.effective, None);
        // Untouched fields stay.
        assert_eq!(
            settings.features.netshield.user,
            Some(NetshieldLevel::Malware)
        );
    }

    #[test]
    fn the_kill_switch_is_refused_and_reports_the_floor() {
        let mut system = SystemConfig::default();
        let refused = apply_patch(
            &system,
            None,
            &SettingsPatch {
                kill_switch: set(KillSwitchMode::Off),
                ..SettingsPatch::default()
            },
            unread,
        )
        .unwrap_err();
        assert_eq!(refused.code, RpcErrorCode::PermissionDenied);
        system.features.kill_switch = store_config::KillSwitchMode::Permanent;
        let settings = user_settings(&system, None).unwrap();
        assert_eq!(
            settings.features.kill_switch.locked,
            Some(SettingLock::AdministratorFloor)
        );
        assert_eq!(
            settings.features.kill_switch.effective,
            KillSwitchMode::Permanent
        );
        // A reset is accepted (it only clears an overlay value).
        apply_patch(
            &system,
            None,
            &SettingsPatch {
                kill_switch: Some(SettingChange::Reset),
                ..SettingsPatch::default()
            },
            unread,
        )
        .unwrap();
    }

    #[test]
    fn a_conflicting_patch_is_refused_whole() {
        let system = allowing_port_forwarding();
        let refused = apply_patch(
            &system,
            None,
            &SettingsPatch {
                nat: set(NatMode::Moderate),
                port_forwarding: set(true),
                ..SettingsPatch::default()
            },
            || Ok(PortForwardingEntitlement::Known(true)),
        )
        .unwrap_err();
        assert_eq!(refused.code, RpcErrorCode::InvalidParams, "{refused}");

        // NetShield on beside the administrator's custom DNS (FR-49A).
        let mut custom = SystemConfig::default();
        custom.dns.mode = store_config::DnsMode::Custom;
        custom.features.netshield = store_config::NetShieldLevel::Off;
        if custom.validate().is_ok() {
            let refused = apply_patch(
                &custom,
                None,
                &SettingsPatch {
                    netshield: set(NetshieldLevel::Malware),
                    ..SettingsPatch::default()
                },
                unread,
            )
            .unwrap_err();
            assert_eq!(refused.code, RpcErrorCode::InvalidParams, "{refused}");
        }
    }

    #[test]
    fn an_invalid_stored_overlay_is_config_invalid() {
        let system = allowing_port_forwarding();
        let broken = UserOverlay {
            schema_version: SystemConfig::EXPECTED_SCHEMA_VERSION,
            features: store_config::OverlayFeatures {
                nat: Some(store_config::NatMode::Moderate),
                port_forwarding: Some(true),
                ..Default::default()
            },
            ..UserOverlay::default()
        };
        assert_eq!(
            user_settings(&system, Some(&broken)).unwrap_err().code,
            RpcErrorCode::ConfigInvalid
        );
        assert_eq!(
            apply_patch(&system, Some(broken), &SettingsPatch::default(), unread)
                .unwrap_err()
                .code,
            RpcErrorCode::ConfigInvalid
        );
    }

    /// Under the administrator's `port_forwarding: false` the setting
    /// is locked and turning it on is refused before any entitlement
    /// read; turning it off stays allowed.
    #[test]
    fn port_forwarding_is_capped_by_the_administrator() {
        let system = SystemConfig::default();
        assert!(!system.features.port_forwarding);
        let settings = user_settings(&system, None).unwrap();
        assert_eq!(
            settings.features.port_forwarding.locked,
            Some(SettingLock::AdministratorCeiling)
        );
        let refused = apply_patch(
            &system,
            None,
            &SettingsPatch {
                port_forwarding: set(true),
                ..SettingsPatch::default()
            },
            unread,
        )
        .unwrap_err();
        assert_eq!(refused.code, RpcErrorCode::PermissionDenied);
        apply_patch(
            &system,
            None,
            &SettingsPatch {
                port_forwarding: set(false),
                ..SettingsPatch::default()
            },
            unread,
        )
        .expect("turning it off is allowed");
        let allowed = user_settings(&allowing_port_forwarding(), None).unwrap();
        assert_eq!(allowed.features.port_forwarding.locked, None);
    }

    /// Turning port forwarding on checks the plan: a free plan refuses
    /// typed, a paid one or a not-yet-readable entitlement (the connect
    /// checks again, fail closed) is accepted, and a failed read is
    /// the refusal.
    #[test]
    fn turning_port_forwarding_on_checks_the_plan() {
        let system = allowing_port_forwarding();
        let patch = SettingsPatch {
            port_forwarding: set(true),
            ..SettingsPatch::default()
        };
        let refused = apply_patch(&system, None, &patch, || {
            Ok(PortForwardingEntitlement::Known(false))
        })
        .unwrap_err();
        assert_eq!(refused.code, RpcErrorCode::EntitlementMissing);
        for entitlement in [
            PortForwardingEntitlement::Known(true),
            PortForwardingEntitlement::Unknown,
        ] {
            let overlay = apply_patch(&system, None, &patch, || Ok(entitlement)).unwrap();
            assert_eq!(overlay.features.port_forwarding, Some(true));
        }
        let failed = apply_patch(&system, None, &patch, || {
            Err(RpcError::new(RpcErrorCode::Internal, "no read"))
        })
        .unwrap_err();
        assert_eq!(failed.code, RpcErrorCode::Internal);
    }
}
