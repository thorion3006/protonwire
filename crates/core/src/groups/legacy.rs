//! Deprecated pre-rename group spellings (the ProtonWire → Veilport
//! rename). Remove after the first Veilport release.
//!
//! The ONE place the old `protonwire:` group-id namespace and the old
//! `protonwire` origin token live on the core side. Users of the old build
//! may hold `connection.default: group:protonwire:fastest-europe` in their
//! config or `protonwire:*` ids in scripts; for one release those resolve
//! to the matching `veilport:*` group with a one-line deprecation warning.
//!
//! This is an EXACT legacy-id table, not a prefix fallback: T-28's
//! "never fuzzy-match" rule holds — `protonwire:fastest-antarctica` is
//! still an unknown group. Responses and status always report the NEW id
//! because resolution returns the canonical registry entry.

use std::sync::Once;

/// The pre-rename group-origin / definition-source token. Remove after
/// the first Veilport release.
pub const LEGACY_GROUP_ORIGIN: &str = "protonwire";

/// Every pre-rename group id and the canonical id it now names. Remove
/// after the first Veilport release.
pub const LEGACY_GROUP_IDS: [(&str, &str); 6] = [
    ("protonwire:fastest-africa", "veilport:fastest-africa"),
    ("protonwire:fastest-asia", "veilport:fastest-asia"),
    ("protonwire:fastest-europe", "veilport:fastest-europe"),
    (
        "protonwire:fastest-north-america",
        "veilport:fastest-north-america",
    ),
    ("protonwire:fastest-oceania", "veilport:fastest-oceania"),
    (
        "protonwire:fastest-south-america",
        "veilport:fastest-south-america",
    ),
];

/// The unknown-group refusal's tail naming the deprecated namespace.
/// Remove after the first Veilport release (with its use in
/// [`super::GroupError::UnknownGroup`]).
pub const UNKNOWN_GROUP_HINT: &str =
    " (the pre-rename `protonwire:fastest-*` spellings are deprecated aliases for one release)";

/// The canonical id a deprecated `protonwire:*` group id maps to, or
/// `None` when `id` is not one of the exact legacy ids. Pure — no
/// warning (logged once per id).
#[must_use]
pub fn canonical_group_id(id: &str) -> Option<&'static str> {
    LEGACY_GROUP_IDS
        .iter()
        .find(|(legacy, _)| *legacy == id)
        .map(|(_, canonical)| *canonical)
}

/// The canonical origin / definition-source token for `token`: the
/// deprecated `protonwire` reads as `veilport`; every other token is
/// returned unchanged (an unknown token is never guessed).
#[must_use]
pub fn canonical_origin(token: &str) -> &str {
    if token == LEGACY_GROUP_ORIGIN {
        "veilport"
    } else {
        token
    }
}

/// The one-line deprecation notice for a legacy group id (no secrets:
/// group ids are public catalog names).
#[must_use]
pub fn legacy_group_id_notice(legacy: &str, canonical: &str) -> String {
    format!(
        "group id `{legacy}` is deprecated and will stop working after this release; use \
         `{canonical}`"
    )
}

static LEGACY_ID_WARNED: Once = Once::new();

/// Logs the deprecation warning for a legacy id at most once per process
/// (group lookups run on every selection; a config-default alias must not
/// flood the log).
pub(super) fn warn_legacy_group_id(legacy: &str, canonical: &str) {
    LEGACY_ID_WARNED.call_once(|| {
        tracing::warn!("{}", legacy_group_id_notice(legacy, canonical));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_legacy_id_maps_to_a_registry_group_of_veilport_origin() {
        for (legacy, canonical) in LEGACY_GROUP_IDS {
            assert_eq!(canonical_group_id(legacy), Some(canonical));
            let entry = super::super::all_groups()
                .iter()
                .find(|entry| entry.id == canonical)
                .unwrap_or_else(|| panic!("`{canonical}` must be a registry id"));
            assert_eq!(entry.origin.as_str(), "veilport");
            assert_eq!(
                legacy.strip_prefix("protonwire:"),
                canonical.strip_prefix("veilport:"),
                "the alias keeps the suffix verbatim"
            );
        }
    }

    #[test]
    fn the_alias_table_covers_every_veilport_group() {
        let veilport_ids: Vec<&str> = super::super::all_groups()
            .iter()
            .filter(|entry| entry.origin.as_str() == "veilport")
            .map(|entry| entry.id)
            .collect();
        for id in &veilport_ids {
            assert!(
                LEGACY_GROUP_IDS
                    .iter()
                    .any(|(_, canonical)| canonical == id),
                "`{id}` has no legacy alias"
            );
        }
        assert_eq!(veilport_ids.len(), LEGACY_GROUP_IDS.len());
    }

    #[test]
    fn non_legacy_ids_have_no_alias() {
        for id in [
            "veilport:fastest-europe",
            "proton:fastest-country",
            "protonwire:fastest-antarctica",
            "protonwire:",
            "PROTONWIRE:fastest-europe",
            "protonwire:fastest-europe ",
            "",
        ] {
            assert_eq!(canonical_group_id(id), None, "{id:?}");
        }
    }

    #[test]
    fn the_legacy_origin_reads_as_veilport_and_others_pass_through() {
        assert_eq!(canonical_origin("protonwire"), "veilport");
        assert_eq!(canonical_origin("veilport"), "veilport");
        assert_eq!(canonical_origin("proton"), "proton");
        assert_eq!(canonical_origin("Protonwire"), "Protonwire");
    }

    #[test]
    fn the_notice_names_both_ids_on_one_line() {
        let notice = legacy_group_id_notice("protonwire:fastest-asia", "veilport:fastest-asia");
        assert!(notice.contains("protonwire:fastest-asia"));
        assert!(notice.contains("veilport:fastest-asia"));
        assert!(!notice.contains('\n'));
    }
}
