//! Deprecated pre-rename spellings the client SDK still accepts (the
//! ProtonWire → Veilport rename). Remove after the first Veilport release.
//!
//! The ONE place the old client-side names live. This crate must not link
//! `veilport-core` (the dep-graph gate), so the core-side group-id alias
//! table lives separately in `veilport_core::groups::legacy`; this module
//! carries only what a frontend needs to meet an old daemon or an old
//! environment.
//!
//! `PROTONWIRE_DEV_UNSAFE_SOCKET` deliberately has NO alias: it is a
//! debug-only trust-check bypass and must not grow a second spelling.

/// The pre-rename socket override env var: a deprecated alias of
/// [`crate::SOCKET_ENV`]. Remove after the first Veilport release.
pub const LEGACY_SOCKET_ENV: &str = "PROTONWIRE_SOCKET";

/// The pre-rename default socket path. A new client falls back to it
/// when [`crate::DEFAULT_SOCKET_PATH`] does not exist (ENOENT), so it can
/// still reach (and stop) an old daemon left running across a package
/// upgrade. Remove after the first Veilport release.
pub const LEGACY_DEFAULT_SOCKET_PATH: &str = "/run/protonwire/protonwire.sock";

/// The pre-rename group-origin token an old daemon reports. Remove after
/// the first Veilport release.
pub const LEGACY_GROUP_ORIGIN: &str = "protonwire";

/// The canonical group-origin token for `token`: the deprecated
/// `protonwire` reads as `veilport`; every other token passes through
/// unchanged (an unknown token is never guessed). Frontends compare
/// origins through this so a new frontend still filters an old daemon's
/// catalog, and a user's old `--origin protonwire` still matches.
#[must_use]
pub fn canonical_group_origin(token: &str) -> &str {
    if token == LEGACY_GROUP_ORIGIN {
        "veilport"
    } else {
        token
    }
}

/// The one-line deprecation notice for a legacy `--origin` filter value,
/// or `None` when `token` is not the legacy spelling.
#[must_use]
pub fn legacy_group_origin_notice(token: &str) -> Option<String> {
    (token == LEGACY_GROUP_ORIGIN).then(|| {
        format!(
            "origin `{LEGACY_GROUP_ORIGIN}` is deprecated and will stop working after this \
             release; use `veilport`"
        )
    })
}

/// Whether a group's reported `origin` matches the requested filter,
/// with both sides read through [`canonical_group_origin`].
#[must_use]
pub fn group_origin_matches(group_origin: &str, wanted: &str) -> bool {
    canonical_group_origin(group_origin) == canonical_group_origin(wanted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_legacy_origin_reads_as_veilport_and_others_pass_through() {
        assert_eq!(canonical_group_origin("protonwire"), "veilport");
        assert_eq!(canonical_group_origin("veilport"), "veilport");
        assert_eq!(canonical_group_origin("proton"), "proton");
        assert_eq!(canonical_group_origin("ProtonWire"), "ProtonWire");
    }

    #[test]
    fn origin_matching_is_alias_aware_on_both_sides() {
        // New daemon, old filter spelling.
        assert!(group_origin_matches("veilport", "protonwire"));
        // Old daemon, new filter spelling.
        assert!(group_origin_matches("protonwire", "veilport"));
        assert!(group_origin_matches("veilport", "veilport"));
        assert!(group_origin_matches("proton", "proton"));
        assert!(!group_origin_matches("proton", "protonwire"));
        assert!(!group_origin_matches("proton", "veilport"));
    }

    #[test]
    fn only_the_legacy_origin_carries_a_notice() {
        let notice = legacy_group_origin_notice("protonwire").expect("legacy spelling warns");
        assert!(notice.contains("veilport") && !notice.contains('\n'));
        assert_eq!(legacy_group_origin_notice("veilport"), None);
        assert_eq!(legacy_group_origin_notice("proton"), None);
    }
}
