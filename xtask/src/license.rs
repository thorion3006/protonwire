//! License inventory and the distribution release guard (compliance
//! findings 2+3): the pinned Proton registry crates publish no `license`
//! manifest field; distribution was blocked until the 2026-10-08
//! clearance (docs/LICENSE-CLEARANCE.md, PRD NFR-35/OQ-2 RESOLVED —
//! protun v4.0.1 bundles a GPLv3 LICENSE file (first verified at
//! v3.0.1, re-verified per pin bump) and the train is cleared
//! with it; the clearance was extended to the v4.0.1 train by owner
//! decision on 2026-12-05). The manifests still carry no field, so the unlicensed set
//! stays recorded as a drift baseline: it may not grow, and a crate
//! that gains a manifest license must shrink it.
//!
//! `license-scan` enumerates every resolved package with no license field
//! and fails on drift against the recorded baseline, so an engine upgrade
//! cannot silently grow the unlicensed set. It also classifies every declared
//! license against GPL-3.0-or-later compatibility (NFR-35: ProTUN is
//! GPL-3.0-or-later, so every linked dependency must be too): legacy slash
//! separators mean OR, OR needs any compatible branch, AND needs every
//! branch, and anything the classifier does not recognize fails loud for a
//! human to classify.
//!
//! `release-guard` re-runs the live `license-scan` FIRST and then fails
//! unless `docs/LICENSE-CLEARANCE.md` exists (R9-3): the marker is
//! clearance evidence, the scan re-verifies the tree actually being
//! tagged, so a tag on a commit that added an incompatible or
//! unrecognized dependency cannot pass on stale clearance. The
//! documentation-only blocker is thus an enforced AND re-verified gate
//! for tag builds.

use std::path::Path;

use anyhow::Result;

use crate::Reporter;

/// The recorded baseline of packages with no license field in the current
/// resolution (all Proton registry/git crates; see docs/review-log.md and
/// COPYING.md). Cleared 2026-10-08 (OQ-2 RESOLVED,
/// docs/LICENSE-CLEARANCE.md): protun v4.0.1 bundles a GPLv3 LICENSE
/// (first verified at v3.0.1) and the train is cleared with it (the
/// owner extended the clearance to the v4.0.1 train on 2026-12-05,
/// adding the two new crates the train brought), while still publishing no manifest
/// field — so the set stays recorded: it may not grow, and a crate that
/// gains a manifest license must shrink it.
const KNOWN_UNLICENSED: &[&str] = &[
    "muon",
    "muon-rest",
    "protun",
    "proton-os-interface",
    "proton-pfff",
    "proton-pfff-config",
    "proton-pfff-core",
    "proton-pfff-module",
    "proton-tls-parser",
    "proton-vpn-captive-portal-prober",
    "proton-vpn-haproxyv2",
    "proton-vpn-local-agent",
    "proton-vpn-netstack",
    "proton-vpn-rcrl",
    "proton-vpn-socks-proxy",
    "proton-vpn-toolkit",
    "proton-vpn-utils",
    "proton-vpn-yaourt",
    "pvpnclient",
];

/// The clearance marker whose existence unblocks releases.
pub const CLEARANCE_MARKER: &str = "docs/LICENSE-CLEARANCE.md";

/// SPDX IDs compatible with the workspace's GPL-3.0-or-later terms
/// (NFR-35). The GPL-3.0 family accepts exactly the deprecated bare
/// alias plus the two SPDX suffix forms (`GPL-3.0-only`,
/// `GPL-3.0-or-later`), the GPL-2.0 family exactly `GPL-2.0-only` and
/// `GPL-2.0-or-later`, and `LLVM-exception` is the one accepted
/// exception suffix. Everything else is either a known incompatible
/// GPL-2.0 form or unrecognized (fail loud).
const GPL3_COMPATIBLE: &[&str] = &[
    "MIT",
    "MIT-0",
    "Apache-2.0",
    "BSD-1-Clause",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "0BSD",
    "Unlicense",
    "MPL-2.0",
    "GPL-2.0-or-later",
    "LGPL-2.1-or-later",
    "LGPL-3.0-or-later",
    "BSL-1.0",
    "CC0-1.0",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "CDLA-Permissive-2.0",
    "bzip2-1.0.6",
    "WTFPL",
];

/// The GPL-3.0-or-later compatibility verdict for one license expression.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Compatibility {
    /// Redistributable under GPL-3.0-or-later.
    Compatible,
    /// Recognized as incompatible (the GPL-2.0 family short of the
    /// allowlisted `GPL-2.0-or-later`).
    Incompatible,
    /// Unknown token or malformed expression — a human must classify it
    /// and, if warranted, extend the allowlist.
    Unrecognized,
}

impl Compatibility {
    /// An OR branch satisfies the whole expression when any branch does;
    /// an unrecognized branch always fails loud.
    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unrecognized, _) | (_, Self::Unrecognized) => Self::Unrecognized,
            (Self::Compatible, _) | (_, Self::Compatible) => Self::Compatible,
            (Self::Incompatible, Self::Incompatible) => Self::Incompatible,
        }
    }

    /// An AND expression needs every branch; an unrecognized or
    /// incompatible branch sinks it.
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unrecognized, _) | (_, Self::Unrecognized) => Self::Unrecognized,
            (Self::Incompatible, _) | (_, Self::Incompatible) => Self::Incompatible,
            (Self::Compatible, Self::Compatible) => Self::Compatible,
        }
    }
}

/// Classifies one `license` field value against GPL-3.0-or-later
/// compatibility (NFR-35): legacy '/' separators mean OR, OR is satisfied
/// by any compatible branch, AND (parens included) by every branch, and
/// unknown tokens or malformed expressions return `Unrecognized`.
pub(crate) fn classify(raw: &str) -> Compatibility {
    // Legacy slash forms ("MIT/Apache-2.0", "Apache-2.0 / MIT",
    // "Unlicense/MIT") are OR expressions, and parens must stand alone as
    // tokens; no SPDX ID contains '/', '(' or ')'.
    let normalized = raw
        .replace('/', " OR ")
        .replace('(', " ( ")
        .replace(')', " ) ");
    let tokens: Vec<&str> = normalized.split_whitespace().collect();
    let mut pos = 0;
    let verdict = parse_or(&tokens, &mut pos);
    if pos != tokens.len() {
        // Trailing tokens: an unbalanced ')' or keyword.
        return Compatibility::Unrecognized;
    }
    verdict
}

/// `expr := and_expr (OR and_expr)*` — AND binds tighter than OR.
fn parse_or(tokens: &[&str], pos: &mut usize) -> Compatibility {
    let mut verdict = parse_and(tokens, pos);
    while peek(tokens, *pos) == Some("OR") {
        *pos += 1;
        verdict = verdict.or(parse_and(tokens, pos));
    }
    verdict
}

/// `and_expr := primary (AND primary)*`
fn parse_and(tokens: &[&str], pos: &mut usize) -> Compatibility {
    let mut verdict = parse_primary(tokens, pos);
    while peek(tokens, *pos) == Some("AND") {
        *pos += 1;
        verdict = verdict.and(parse_primary(tokens, pos));
    }
    verdict
}

/// `primary := '(' expr ')' | id (WITH LLVM-exception)?`
fn parse_primary(tokens: &[&str], pos: &mut usize) -> Compatibility {
    match peek(tokens, *pos) {
        Some("(") => {
            *pos += 1;
            let inner = parse_or(tokens, pos);
            if peek(tokens, *pos) == Some(")") {
                *pos += 1;
                inner
            } else {
                Compatibility::Unrecognized
            }
        }
        Some(")") | Some("OR") | Some("AND") | Some("WITH") | None => Compatibility::Unrecognized,
        Some(id) => {
            *pos += 1;
            let verdict = single(id);
            // The only accepted exception suffix; any other fails loud.
            if peek(tokens, *pos) == Some("WITH") {
                *pos += 1;
                if peek(tokens, *pos) == Some("LLVM-exception") {
                    *pos += 1;
                } else {
                    return Compatibility::Unrecognized;
                }
            }
            verdict
        }
    }
}

fn peek<'t>(tokens: &[&'t str], pos: usize) -> Option<&'t str> {
    tokens.get(pos).copied()
}

/// The verdict for one bare SPDX ID.
fn single(id: &str) -> Compatibility {
    match id {
        // The GPL-3.0 family, exactly: the deprecated bare alias and the
        // two SPDX suffix forms. Any other suffix (GPL-3.0-proprietary,
        // ...) is not an SPDX ID and fails loud for a human.
        "GPL-3.0" | "GPL-3.0-only" | "GPL-3.0-or-later" => Compatibility::Compatible,
        // The GPL-2.0 family, exactly: the deprecated bare alias and
        // -only cannot be combined with GPL-3 code; the one compatible
        // form (GPL-2.0-or-later) is allowlisted above.
        "GPL-2.0" | "GPL-2.0-only" => Compatibility::Incompatible,
        _ if GPL3_COMPATIBLE.contains(&id) => Compatibility::Compatible,
        _ => Compatibility::Unrecognized,
    }
}

/// Classifies the live unlicensed set against the baseline: returns the
/// newly blocked names (violations) and the resolved names (baseline
/// entries that now carry a license — informational, but the baseline
/// should be updated).
pub(crate) fn drift<'a>(unlicensed: &[String], known: &[&'a str]) -> (Vec<String>, Vec<&'a str>) {
    let newly_blocked = unlicensed
        .iter()
        .filter(|name| !known.contains(&name.as_str()))
        .cloned()
        .collect();
    let resolved = known
        .iter()
        .copied()
        .filter(|known_name| !unlicensed.iter().any(|live| live == known_name))
        .collect();
    (newly_blocked, resolved)
}

/// The NFR-35 scan proper: classifies every (package name, license) pair
/// and returns one formatted violation per package whose declared license
/// is either recognized as incompatible with the workspace's
/// GPL-3.0-or-later terms or unrecognized (a human classifies it and, if
/// warranted, extends the allowlist).
///
/// This is the scan-level gate, one step above `classify`: the classifier
/// alone is unit-tested, but only this wiring makes an incompatible
/// dependency actually fail `license-scan`. qa proved that replacing the
/// `classify` call inside `run` with a constant `Compatible` verdict kept
/// every classifier-level test green (the real tree is all-compatible),
/// so the scan itself must be pinned by its own test.
pub(crate) fn scan_licenses(entries: &[(String, String)]) -> Vec<String> {
    let mut violations = Vec::new();
    for (name, license) in entries {
        match classify(license) {
            Compatibility::Compatible => {}
            Compatibility::Incompatible => violations.push(format!(
                "`{name}` is `{license}` — incompatible with the workspace's \
                 GPL-3.0-or-later terms (NFR-35)"
            )),
            Compatibility::Unrecognized => violations.push(format!(
                "`{name}` is `{license}` — unrecognized license expression; \
                 classify it and extend the allowlist (NFR-35)"
            )),
        }
    }
    violations
}

/// The release decision: distribution requires the clearance marker.
pub(crate) fn release_allowed(clearance_exists: bool) -> Result<(), String> {
    if clearance_exists {
        Ok(())
    } else {
        Err(format!(
            "distribution is blocked: Proton registry crates carry no license; create \
             {CLEARANCE_MARKER} only after license clearance (see COPYING.md and \
             docs/official-parity.yaml upstream entries)"
        ))
    }
}

/// `cargo xtask license-scan`
pub fn run(root: &Path) -> Result<bool> {
    let mut reporter = Reporter::new("license-scan");
    let metadata = crate::deps::cargo_metadata(root)?;

    let mut unlicensed: Vec<String> = metadata
        .packages
        .iter()
        .filter(|package| package.license.as_deref().unwrap_or("").trim().is_empty())
        .map(|package| package.name.to_string())
        .collect();
    unlicensed.sort();
    unlicensed.dedup();

    let (newly_blocked, resolved) = drift(&unlicensed, KNOWN_UNLICENSED);
    reporter.rule(
        "unlicensed package set matches the recorded baseline",
        &newly_blocked
            .iter()
            .map(|name| {
                format!(
                    "`{name}` has no license field and is not in the baseline — \
                     the unlicensed set grew; record it only with the same \
                     clearance evidence as docs/LICENSE-CLEARANCE.md (OQ-2)"
                )
            })
            .collect::<Vec<_>>(),
    );
    for name in resolved {
        reporter.note(&format!(
            "`{name}` now carries a license — shrink the baseline and revisit \
             the distribution gate"
        ));
    }
    reporter.note(&format!(
        "{} package(s) without a manifest license field — cleared by \
         evidence (docs/LICENSE-CLEARANCE.md); the release-guard marker, \
         not this count, governs distribution",
        unlicensed.len()
    ));

    // NFR-35: every declared license must be compatible with the
    // workspace's GPL-3.0-or-later terms. Unknown expressions fail loud —
    // a human classifies them and extends the allowlist if warranted.
    let entries: Vec<(String, String)> = metadata
        .packages
        .iter()
        .filter_map(|package| {
            let license = package.license.as_deref().map(str::trim).unwrap_or("");
            if license.is_empty() {
                None // unlicensed: covered by the baseline drift rule above
            } else {
                Some((package.name.to_string(), license.to_string()))
            }
        })
        .collect();
    let classified = entries.len();
    let incompatible = scan_licenses(&entries);
    reporter.rule(
        "declared licenses are GPL-3.0-or-later compatible",
        &incompatible,
    );
    Ok(reporter.finish(&format!(
        "license inventory drift + GPL-3 compatibility ({classified} licensed package(s))"
    )))
}

/// `cargo xtask release-guard`
pub fn release_guard(root: &Path) -> Result<bool> {
    release_guard_with(root, run)
}

/// The distribution decision, composed (R9-3): the LIVE license scan runs
/// first, then the clearance-marker check. The marker is only evidence
/// that clearance happened at some past commit; the scan re-verifies the
/// tree actually being tagged, so a tag on a commit that added an
/// incompatible or unrecognized dependency fails even with the marker
/// present, and an un-runnable scan (a `cargo metadata` failure) blocks
/// the release too — a guard that cannot verify cannot pass.
///
/// The seam takes the scan operation so the composition is unit-testable
/// against a mocked scan; running the real `cargo metadata` in a unit
/// test would need a full fixture workspace with registry access.
fn release_guard_with(root: &Path, scan: fn(&Path) -> Result<bool>) -> Result<bool> {
    // BEFORE the marker check, by design: the guard's own output leads
    // with the live re-verification, and a scan failure fails the guard
    // even when the marker is present.
    let scan_ok = scan(root)?;
    let mut reporter = Reporter::new("release-guard");
    let scan_violations = if scan_ok {
        Vec::new()
    } else {
        vec![
            "the live license scan failed (see the license-scan lines above); \
             the clearance marker does not cover the tree being tagged"
                .to_string(),
        ]
    };
    reporter.rule("live license scan re-verifies this tree", &scan_violations);
    let allowed = release_allowed(root.join(CLEARANCE_MARKER).is_file());
    match allowed {
        Ok(()) => {
            reporter.rule("license clearance marker present", &[]);
        }
        Err(reason) => {
            reporter.rule("license clearance marker present", &[reason]);
        }
    }
    Ok(reporter
        .finish("distribution gate: live license scan + clearance marker (runs on release tags)"))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;

    fn set(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    /// Temp workspace root with (or without) the clearance marker, so the
    /// guard's file check runs against a fixture instead of this repo
    /// (which deliberately carries no marker while distribution is
    /// blocked).
    fn guard_root(name: &str, marker: bool) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("xtask-release-guard-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("docs")).unwrap();
        if marker {
            fs::write(root.join(CLEARANCE_MARKER), "clearance evidence\n").unwrap();
        }
        root
    }

    /// R9-3: a failing live license scan must fail release-guard EVEN
    /// WHEN the clearance marker exists. The marker is clearance
    /// evidence; the scan is the re-verification of the tree actually
    /// being tagged — a tag on a commit that added an incompatible
    /// dependency must not pass on stale clearance.
    #[test]
    fn scan_failure_fails_the_guard_even_with_the_marker() {
        let root = guard_root("scan-fails", true);
        let ok = release_guard_with(&root, |_| Ok(false)).expect("the guard must decide");
        assert!(
            !ok,
            "a failed license scan must fail release-guard even with the marker present"
        );
        let _ = fs::remove_dir_all(&root);
    }

    /// An un-runnable scan (e.g. `cargo metadata` fails) must block the
    /// release too: a guard that cannot verify cannot pass.
    #[test]
    fn unrunnable_scan_fails_the_guard() {
        let root = guard_root("scan-errors", true);
        let verdict = release_guard_with(&root, |_| Err(anyhow::anyhow!("cargo metadata failed")));
        assert!(verdict.is_err(), "an un-runnable scan must fail the guard");
        let _ = fs::remove_dir_all(&root);
    }

    /// The pass-through pin: the guard passes only when BOTH the live
    /// scan passes and the clearance marker exists.
    #[test]
    fn guard_passes_only_when_scan_passes_and_marker_exists() {
        let with_marker = guard_root("pass", true);
        let ok = release_guard_with(&with_marker, |_| Ok(true)).unwrap();
        assert!(ok, "scan pass + marker must pass the guard");
        let _ = fs::remove_dir_all(&with_marker);

        let bare = guard_root("no-marker", false);
        let ok = release_guard_with(&bare, |_| Ok(true)).unwrap();
        assert!(
            !ok,
            "a missing marker must fail the guard even when the scan passes"
        );
        let _ = fs::remove_dir_all(&bare);
    }

    #[test]
    fn no_drift_when_sets_match() {
        let (newly, resolved) = drift(&set(&["muon", "protun"]), &["muon", "protun"]);
        assert!(newly.is_empty());
        assert!(resolved.is_empty());
    }

    #[test]
    fn new_unlicensed_package_is_a_violation() {
        let (newly, resolved) = drift(&set(&["muon", "mystery-crate"]), &["muon"]);
        assert_eq!(newly, vec!["mystery-crate".to_string()]);
        assert!(resolved.is_empty());
    }

    #[test]
    fn resolved_package_is_reported_not_failed() {
        let (newly, resolved) = drift(&set(&["muon"]), &["muon", "protun"]);
        assert!(newly.is_empty());
        assert_eq!(resolved, vec!["protun"]);
    }

    #[test]
    fn release_blocked_without_clearance_marker() {
        let err = release_allowed(false).expect_err("must be blocked");
        assert!(err.contains(CLEARANCE_MARKER));
        assert!(err.contains("COPYING.md"));
        assert!(release_allowed(true).is_ok());
    }

    #[test]
    fn baseline_records_the_documented_blocked_set() {
        // The compliance review enumerated 17 unlicensed packages and the
        // 2026-10-08 clearance (OQ-2 RESOLVED) covered exactly that set;
        // the 2026-12-05 owner decision extended it to the protun v4.0.1
        // train (+ captive-portal-prober, socks-proxy = 19);
        // the manifests still publish no license field, so the pin stays.
        // Any change here must move in lockstep with
        // docs/LICENSE-CLEARANCE.md evidence.
        assert_eq!(KNOWN_UNLICENSED.len(), 19);
    }

    #[test]
    fn gpl2_only_is_incompatible() {
        // The NFR-35 regression: a GPL-2.0-only dependency cannot be
        // combined with the workspace's GPL-3.0-or-later terms.
        assert_eq!(classify("GPL-2.0-only"), Compatibility::Incompatible);
        assert_eq!(classify("GPL-2.0"), Compatibility::Incompatible);
    }

    /// Round-8 X2: `GPL-3.0-proprietary` classified Compatible (the
    /// starts_with("GPL-3.0-") branch) and `GPL-2.0-proprietary`
    /// Incompatible (the starts_with("GPL-2.0-") branch) — but neither is
    /// an SPDX ID; the fail-loud contract makes any suffix other than the
    /// known -only/-or-later forms Unrecognized, so a human classifies it.
    #[test]
    fn unknown_gpl_suffixes_fail_loud() {
        assert_eq!(classify("GPL-3.0-proprietary"), Compatibility::Unrecognized);
        assert_eq!(classify("GPL-2.0-proprietary"), Compatibility::Unrecognized);
        // The exact accepted families stay classified.
        assert_eq!(classify("GPL-3.0"), Compatibility::Compatible);
        assert_eq!(classify("GPL-3.0-only"), Compatibility::Compatible);
        assert_eq!(classify("GPL-3.0-or-later"), Compatibility::Compatible);
        assert_eq!(classify("GPL-2.0-or-later"), Compatibility::Compatible);
        assert_eq!(classify("GPL-2.0-only"), Compatibility::Incompatible);
        // Unrecognized verdicts surface as violations at the scan level.
        let violations = scan_licenses(&[(
            "mystery-crate".to_string(),
            "GPL-3.0-proprietary".to_string(),
        )]);
        assert_eq!(violations.len(), 1, "got {violations:?}");
        assert!(violations[0].contains("unrecognized"), "in: {violations:?}");
    }

    #[test]
    fn scan_licenses_flags_gpl2_only() {
        // The scan-level NFR-35 gate: a GPL-2.0-only dependency must fail
        // `license-scan`, not just the classifier. qa proved that a
        // constant `Compatible` verdict at the scan's classify call site
        // passed every classifier-level test (the real tree is
        // all-compatible), so this test feeds the scan itself: exactly one
        // violation, naming the package, its license, and the verdict.
        let violations = scan_licenses(&[
            ("evil-crate".to_string(), "GPL-2.0-only".to_string()),
            ("fine".to_string(), "MIT".to_string()),
        ]);
        assert_eq!(
            violations.len(),
            1,
            "only the GPL-2.0-only entry, got {violations:?}"
        );
        let violation = &violations[0];
        assert!(violation.contains("`evil-crate`"), "in: {violation}");
        assert!(violation.contains("GPL-2.0-only"), "in: {violation}");
        assert!(violation.contains("incompatible"), "in: {violation}");
    }

    #[test]
    fn mixed_and_or_binds_tighter() {
        // AND binds tighter than OR: `MIT OR Apache-2.0 AND GPL-2.0-only`
        // parses as MIT OR (Apache-2.0 AND GPL-2.0-only) and is therefore
        // compatible even though the AND branch is not. Every other
        // mixed-operator test parenthesizes, so swapping the
        // parse_or/parse_and nesting passed them all; this pins the
        // precedence itself.
        assert_eq!(
            classify("MIT OR Apache-2.0 AND GPL-2.0-only"),
            Compatibility::Compatible
        );
    }

    #[test]
    fn allowlist_length_is_pinned() {
        // 21 = the compliance-reviewer-verified set (PASS at e53fc40,
        // docs/review-log.md: "every entry verified GPL-3.0-or-later
        // compatible, zero allowlist corrections"). Growing or shrinking
        // the allowlist must be a deliberate, compliance-reviewed decision;
        // update this pin in the same commit as the reviewed change.
        assert_eq!(GPL3_COMPATIBLE.len(), 21);
    }

    #[test]
    fn gpl3_compatible_licenses_pass() {
        for id in [
            "MIT",
            "MIT-0",
            "Apache-2.0",
            "BSD-1-Clause",
            "BSD-2-Clause",
            "BSD-3-Clause",
            "ISC",
            "Zlib",
            "0BSD",
            "Unlicense",
            "MPL-2.0",
            "GPL-2.0-or-later",
            "LGPL-2.1-or-later",
            "LGPL-3.0-or-later",
            "BSL-1.0",
            "CC0-1.0",
            "Unicode-3.0",
            "Unicode-DFS-2016",
            "CDLA-Permissive-2.0",
            "bzip2-1.0.6",
            "WTFPL",
            // The GPL-3.0 family accepts exactly these three forms.
            "GPL-3.0",
            "GPL-3.0-only",
            "GPL-3.0-or-later",
        ] {
            assert_eq!(classify(id), Compatibility::Compatible, "{id}");
        }
    }

    #[test]
    fn or_semantics_accept_any_compatible_branch() {
        assert_eq!(classify("MIT OR Apache-2.0"), Compatibility::Compatible);
        assert_eq!(classify("GPL-2.0-only OR MIT"), Compatibility::Compatible);
        assert_eq!(
            classify("GPL-2.0-only OR GPL-2.0"),
            Compatibility::Incompatible
        );
    }

    #[test]
    fn and_semantics_require_every_branch() {
        assert_eq!(
            classify("MIT AND (Apache-2.0 OR BSD-2-Clause)"),
            Compatibility::Compatible
        );
        assert_eq!(
            classify("MIT AND GPL-2.0-only"),
            Compatibility::Incompatible
        );
    }

    #[test]
    fn legacy_slash_separators_mean_or() {
        assert_eq!(classify("MIT/Apache-2.0"), Compatibility::Compatible);
        assert_eq!(classify("Apache-2.0 / MIT"), Compatibility::Compatible);
        assert_eq!(classify("Unlicense/MIT"), Compatibility::Compatible);
        assert_eq!(classify("Apache-2.0/MIT"), Compatibility::Compatible);
    }

    #[test]
    fn llvm_exception_suffix_is_allowed() {
        assert_eq!(
            classify("Apache-2.0 WITH LLVM-exception"),
            Compatibility::Compatible
        );
        assert_eq!(
            classify("Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT"),
            Compatibility::Compatible
        );
        // Any other exception is unknown: fail loud, human classifies.
        assert_eq!(
            classify("MIT WITH Some-exception"),
            Compatibility::Unrecognized
        );
    }

    #[test]
    fn unknown_tokens_fail_loud() {
        assert_eq!(classify("AGPL-3.0-only"), Compatibility::Unrecognized);
        assert_eq!(
            classify("MIT OR Mystery-License"),
            Compatibility::Unrecognized
        );
        assert_eq!(
            classify("MIT AND (AGPL-3.0-only OR Apache-2.0)"),
            Compatibility::Unrecognized
        );
    }

    #[test]
    fn malformed_expressions_fail_loud() {
        assert_eq!(classify("(MIT"), Compatibility::Unrecognized);
        assert_eq!(classify("MIT)"), Compatibility::Unrecognized);
        assert_eq!(classify(""), Compatibility::Unrecognized);
    }

    #[test]
    fn real_tree_expressions_classify() {
        // ROT GUARD: a sample of the exact expressions `cargo metadata`
        // reports for the current resolution, including the legacy slash
        // forms and the parenthesized AND expressions. This test is
        // SUPPOSED to fail after a dependency change introduces a new
        // expression shape — that is the drift signal working, not a flake.
        // When it fails, classify the new expression deliberately (extend
        // the allowlist only after a compliance review) and update these
        // vectors in the same commit; never weaken the assertion to get
        // back to green.
        for expr in [
            "MIT OR Apache-2.0",
            "Apache-2.0 OR MIT",
            "Unicode-3.0",
            "Zlib OR Apache-2.0 OR MIT",
            "GPL-3.0-or-later",
            "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
            "Unlicense OR MIT",
            "Unlicense/MIT",
            "Apache-2.0 / MIT",
            "(MIT OR Apache-2.0) AND Unicode-DFS-2016",
            "(MIT OR Apache-2.0) AND Unicode-3.0",
            "MIT AND Unicode-DFS-2016",
            "CC0-1.0 OR MIT-0 OR Apache-2.0",
            "Apache-2.0 AND MIT",
            "Apache-2.0 OR BSL-1.0",
            "MIT OR Apache-2.0 OR LGPL-2.1-or-later",
            "bzip2-1.0.6",
            "Apache-2.0 WITH LLVM-exception",
        ] {
            assert_eq!(classify(expr), Compatibility::Compatible, "{expr}");
        }
    }
}
