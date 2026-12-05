//! `cargo xtask dep-graph` — enforces the monorepo dependency rules
//! (PRD T-23 / NFR-39): frontends only talk to `protonwire-client`, core-side
//! crates stay frontend-agnostic, `ratatui`/`tauri` stay inside their apps,
//! exactly one workspace `Cargo.lock` exists, and no dependency uses a
//! wildcard version.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, anyhow};
use cargo_metadata::{Metadata, Package};

use crate::Reporter;

/// Frontends and the client SDK must reach the service only through
/// `protonwire-client`; never the engines or deep crates directly.
const CLIENT_SIDE: &[&str] = &[
    "protonwire-cli",
    "protonwire-tui",
    "protonwire-gui",
    "protonwire-client",
];
/// The three frontend applications. They reach the daemon ONLY through
/// `protonwire-client`: a direct `protonwire-ipc` edge would bypass the
/// SDK's socket trust policy, protocol negotiation, and resynchronization
/// (Codex PR review round 2, finding 8). `protonwire-client` itself is not
/// in this class — speaking IPC is its job.
const FRONTEND_APPS: &[&str] = &["protonwire-cli", "protonwire-tui", "protonwire-gui"];

const DEEP_DEPS: &[&str] = &[
    "protonwire-core",
    "protonwire-net",
    "protonwire-store",
    "protonwire-protocol",
    "protonwire-api",
    "protonwire-policy",
    "protonwire-pf",
    "protun",
    "muon",
];

/// Core-side crates must not depend on any frontend or frontend technology.
const CORE_SIDE: &[&str] = &[
    "protonwire-core",
    "protonwire-api",
    "protonwire-protocol",
    "protonwire-net",
    "protonwire-policy",
    "protonwire-pf",
    "protonwire-store",
    "protonwire-ipc",
    "protonwire-frontend-api",
];
const FRONTEND_TECH: &[&str] = &[
    "protonwire-cli",
    "protonwire-tui",
    "protonwire-gui",
    "protonwire-client",
    "clap",
    "ratatui",
    "tauri",
    "tauri-build",
];

pub fn run(root: &Path) -> Result<bool> {
    let metadata = cargo_metadata(root)?;
    let adjacency = resolve_adjacency(&metadata)?;
    let mut reporter = Reporter::new("dep-graph");

    let mut members: Vec<&Package> = metadata
        .workspace_members
        .iter()
        .map(|id| metadata.packages.iter().find(|package| package.id == *id))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| anyhow!("workspace member missing from metadata packages"))?;
    members.sort_unstable_by(|a, b| a.name.cmp(&b.name));

    let mut edge_violations = Vec::new();
    let mut placement_violations = Vec::new();
    let mut edges_checked = 0usize;
    for package in &members {
        let deps: Vec<&str> = package
            .dependencies
            .iter()
            .map(|dependency| dependency.name.as_str())
            .collect();
        edges_checked += deps.len();
        edge_violations.extend(forbidden_edges(&package.name, &deps));
        let manifest_rel = package
            .manifest_path
            .as_std_path()
            .strip_prefix(metadata.workspace_root.as_std_path())
            .map(|rel| rel.to_string_lossy().into_owned())
            .unwrap_or_else(|_| package.manifest_path.to_string());
        placement_violations.extend(ui_crate_placement(&manifest_rel, &deps));
    }
    reporter.rule("forbidden dependency edges", &edge_violations);
    reporter.rule("UI crate placement", &placement_violations);
    reporter.rule(
        "transitive forbidden edges (resolve graph)",
        &transitive_forbidden_edges(&adjacency),
    );

    let mut lockfile_violations = Vec::new();
    let expected_lockfile = root.join("Cargo.lock");
    if !expected_lockfile.is_file() {
        lockfile_violations.push(format!(
            "workspace lockfile {} is missing",
            expected_lockfile.display()
        ));
    }
    for lockfile in find_lock_files(root) {
        if lockfile != expected_lockfile {
            lockfile_violations.push(format!(
                "unexpected additional lockfile at {}",
                lockfile.display()
            ));
        }
    }
    // The lockfile must be UNDER VERSION CONTROL, not merely present on
    // disk: PRD 6.5 makes it the resolution authority for the lockless
    // ProTUN pin, and a developer-global gitignore entry (a common Rust
    // setup) silently excludes it otherwise (FR-127A).
    if !lockfile_tracked_by_git(root) {
        lockfile_violations.push(
            "Cargo.lock exists on disk but is NOT tracked by git — add a \
             `!Cargo.lock` negation to the repo .gitignore and commit it"
                .to_string(),
        );
    }
    reporter.rule("single workspace Cargo.lock", &lockfile_violations);

    // THE TRAIN FREEZE (the 2026-10-06 dependency sweep): the
    // proton-registry subtree is held at the recorded versions —
    // PROTON_TRAIN's comment carries the os-interface 0.2/0.3 split a
    // piecemeal update causes. Checked at the LOCKFILE level because
    // no manifest names these transitive crates; the manifest's exact
    // pins own muon and proton-boringtun, and protun's rev pin owns
    // the git source (a missing lockfile already failed above).
    let mut train_violations = Vec::new();
    if let Ok(lock_text) = fs::read_to_string(root.join("Cargo.lock")) {
        train_violations.extend(proton_train_violations(&lock_text));
    }
    reporter.rule("proton registry train freeze", &train_violations);

    let mut wildcard_violations = Vec::new();
    for package in &members {
        let manifest = fs::read_to_string(package.manifest_path.as_std_path())
            .with_context(|| format!("failed to read {}", package.manifest_path))?;
        for violation in wildcard_versions(&manifest) {
            wildcard_violations.push(format!("{}: {violation}", package.manifest_path));
        }
    }
    // The virtual workspace declares external versions in the ROOT
    // manifest's [workspace.dependencies]; member manifests mostly carry
    // only `workspace = true`, so the root must be scanned too (Codex PR
    // review finding 15).
    let root_manifest_path = root.join("Cargo.toml");
    let root_manifest = fs::read_to_string(&root_manifest_path)
        .with_context(|| format!("failed to read {}", root_manifest_path.display()))?;
    for violation in wildcard_versions(&root_manifest) {
        wildcard_violations.push(format!("{}: {violation}", root_manifest_path.display()));
    }
    reporter.rule("no wildcard dependency versions", &wildcard_violations);

    let summary = format!(
        "{} workspace members, {} direct dependency edges checked",
        members.len(),
        edges_checked
    );
    Ok(reporter.finish(&summary))
}

pub(crate) fn cargo_metadata(root: &Path) -> Result<Metadata> {
    let output = run_cargo(root, &["metadata", "--format-version", "1"])?;
    serde_json::from_str(&output).context("failed to parse `cargo metadata` output")
}

fn run_cargo(root: &Path, args: &[&str]) -> Result<String> {
    // `cargo` from PATH first, then $CARGO_HOME/bin/cargo for setups where
    // the cargo bin directory is not on PATH (rust-review nit: no
    // developer-machine absolute paths in the repo).
    let mut candidates: Vec<String> = vec!["cargo".to_string()];
    if let Ok(cargo_home) = std::env::var("CARGO_HOME") {
        candidates.push(format!("{cargo_home}/bin/cargo"));
    }
    for binary in candidates {
        match Command::new(&binary).args(args).current_dir(root).output() {
            Ok(output) if output.status.success() => {
                return String::from_utf8(output.stdout).with_context(|| {
                    format!("`{binary} {}` produced non-UTF-8 output", args.join(" "))
                });
            }
            Ok(output) => {
                return Err(anyhow!(
                    "`{binary} {}` failed ({}):\n{}",
                    args.join(" "),
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(anyhow!("failed to run `{binary} {}`", args.join(" "))).context(err);
            }
        }
    }
    Err(anyhow!(
        "no usable cargo binary found; tried `cargo` on PATH and `$CARGO_HOME/bin/cargo`"
    ))
}

/// Direct-dependency rules by package name.
pub(crate) fn forbidden_edges(member: &str, deps: &[&str]) -> Vec<String> {
    let mut violations = Vec::new();
    if CLIENT_SIDE.contains(&member) {
        for dep in deps {
            if DEEP_DEPS.contains(dep) {
                violations.push(format!(
                    "{member} -> {dep} is forbidden: frontends reach the service only through protonwire-client (T-23)"
                ));
            }
        }
    }
    // The SDK is the boundary: the apps may not speak IPC directly, or
    // they would sidestep its trust policy, negotiation, and resync
    // (Codex PR review round 2, finding 8). protonwire-ipc therefore
    // cannot live in DEEP_DEPS — the SDK legitimately depends on it —
    // and gets its own frontend-only rule instead.
    if FRONTEND_APPS.contains(&member) {
        for dep in deps {
            if *dep == "protonwire-ipc" {
                violations.push(format!(
                    "{member} -> protonwire-ipc is forbidden: frontends talk to the daemon only through protonwire-client (T-23)"
                ));
            }
        }
    }
    if CORE_SIDE.contains(&member) {
        for dep in deps {
            if FRONTEND_TECH.contains(dep) {
                violations.push(format!(
                    "{member} -> {dep} is forbidden: core-side crates stay frontend-agnostic (NFR-39)"
                ));
            }
        }
    }
    violations
}

/// UI technology is confined to its app directory.
pub(crate) fn ui_crate_placement(manifest_rel: &str, deps: &[&str]) -> Vec<String> {
    let rel = manifest_rel.replace('\\', "/");
    let mut violations = Vec::new();
    if deps.contains(&"ratatui") && !rel.starts_with("apps/tui/") {
        violations.push(format!(
            "ratatui is only allowed under apps/tui/ (found {rel})"
        ));
    }
    for crate_name in ["tauri", "tauri-build"] {
        if deps.contains(&crate_name) && !rel.starts_with("apps/gui/") {
            violations.push(format!(
                "{crate_name} is only allowed under apps/gui/ (found {rel})"
            ));
        }
    }
    violations
}

/// The RESOLVED dependency graph as package-name adjacency: for every
/// resolve node, the names of the packages Cargo actually linked it to
/// (round-9 track item, M2 boundary-gate hardening: the direct-edge
/// rules below see only each member's declared dependencies, so a
/// neutral helper crate re-exporting a forbidden dependency bypassed
/// them). Names, not package ids, because the forbidden targets are
/// workspace crates — single-version path sources under the one
/// committed root lockfile — so keying by name cannot conflate two
/// versions of a target; two versions of an EXTERNAL package sharing a
/// name merge into one node, which only over-approximates reachability
/// (the conservative direction for a gate). Returns an error when the
/// resolve graph is absent rather than checking nothing.
pub(crate) fn resolve_adjacency(metadata: &Metadata) -> Result<BTreeMap<String, Vec<String>>> {
    let resolve = metadata
        .resolve
        .as_ref()
        .ok_or_else(|| anyhow!("cargo metadata returned no resolve graph (was --no-deps used?)"))?;
    let names: BTreeMap<&cargo_metadata::PackageId, &str> = metadata
        .packages
        .iter()
        .map(|package| (&package.id, package.name.as_str()))
        .collect();
    let mut adjacency: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in &resolve.nodes {
        let Some(name) = names.get(&node.id).copied() else {
            continue;
        };
        let deps: Vec<String> = node
            .dependencies
            .iter()
            .filter_map(|id| names.get(id).copied())
            .map(str::to_owned)
            .collect();
        adjacency.entry(name.to_owned()).or_default().extend(deps);
    }
    for deps in adjacency.values_mut() {
        deps.sort();
        deps.dedup();
    }
    Ok(adjacency)
}

/// Breadth-first closure of `root` over the resolved adjacency, mapping
/// every reached package to its route from the root. `conduit` names the
/// one package whose own dependencies are NOT traversed: for the
/// frontend-ipc rule that is `protonwire-client`, the sanctioned channel
/// (cli -> client -> ipc is the legal route), so any path that reaches
/// `protonwire-ipc` without passing through the conduit is a bypass.
fn closure_routes(
    adjacency: &BTreeMap<String, Vec<String>>,
    root: &str,
    conduit: Option<&str>,
) -> BTreeMap<String, Vec<String>> {
    let mut parent: BTreeMap<String, Option<String>> = BTreeMap::new();
    parent.insert(root.to_string(), None);
    let mut frontier: Vec<String> = vec![root.to_string()];
    while let Some(current) = frontier.pop() {
        if conduit == Some(current.as_str()) {
            continue;
        }
        let Some(deps) = adjacency.get(&current) else {
            continue;
        };
        for dep in deps {
            if parent.contains_key(dep) {
                continue;
            }
            parent.insert(dep.clone(), Some(current.clone()));
            frontier.push(dep.clone());
        }
    }
    let mut routes = BTreeMap::new();
    for (node, ancestor) in &parent {
        let mut path = vec![node.clone()];
        let mut ancestor = ancestor.clone();
        while let Some(step) = ancestor {
            path.push(step.clone());
            ancestor = parent[&step].clone();
        }
        path.reverse();
        routes.insert(node.clone(), path);
    }
    routes
}

/// The forbidden edges of the DIRECT rules, enforced TRANSITIVELY over
/// the resolved graph from every client-side package (cli/tui/gui plus
/// the SDK): (a) no client-side package may reach a deep crate
/// (engines/adapters) through any chain of dependencies, and (b) a
/// frontend app may reach `protonwire-ipc` only THROUGH
/// `protonwire-client` — the SDK's socket trust policy, protocol
/// negotiation, and resynchronization (T-23, round-2 finding 8) must not
/// be sidestepped via a neutral helper. Each violation names the exact
/// resolved route.
pub(crate) fn transitive_forbidden_edges(adjacency: &BTreeMap<String, Vec<String>>) -> Vec<String> {
    let deep: std::collections::BTreeSet<&str> = DEEP_DEPS.iter().copied().collect();
    let mut violations = Vec::new();
    for root in CLIENT_SIDE {
        if !adjacency.contains_key(*root) {
            violations.push(format!(
                "{root}: client-side package is missing from the resolve graph"
            ));
            continue;
        }
        let routes = closure_routes(adjacency, root, None);
        for dep in &deep {
            if let Some(route) = routes.get(*dep) {
                violations.push(format!(
                    "{root}: resolved route {} reaches deep crate `{dep}` transitively — \
                     frontends reach the service only through protonwire-client (T-23)",
                    route.join(" -> ")
                ));
            }
        }
    }
    for root in FRONTEND_APPS {
        // FRONTEND_APPS ⊆ CLIENT_SIDE (pinned by test), so a missing app
        // root is already named above.
        if !adjacency.contains_key(*root) {
            continue;
        }
        let routes = closure_routes(adjacency, root, Some("protonwire-client"));
        if let Some(route) = routes.get("protonwire-ipc") {
            violations.push(format!(
                "{root}: resolved route {} reaches protonwire-ipc WITHOUT passing through \
                 protonwire-client — frontends talk to the daemon only through the SDK \
                 (T-23, round-2 finding 8)",
                route.join(" -> ")
            ));
        }
    }
    violations
}

/// Recursively collect every `Cargo.lock`, skipping `.git` and `target`.
pub(crate) fn find_lock_files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    walk_for_lock_files(dir, &mut found);
    found.sort();
    found
}

/// The proton-registry TRAIN: every package the Proton sparse registry
/// contributes to the lockfile, at the versions the current protun tag
/// resolves (the 2026-12-05 sweep; anchored by protun v4.0.1, which
/// requires pvpnclient ~6.0.0, proton-pfff-module =0.8.12 (an upstream
/// FIXME pin), proton-vpn-rcrl ^2 and muon ^3 — 3.0.0 is still the only
/// 3.x release, so muon cannot move; pvpnclient 6.0.0 brings
/// proton-boringtun ^4.9 (disable-queuing), local-agent ^0.13,
/// netstack ^0.9.1, socks-proxy ^0.2.2 and captive-portal-prober ^0.1). The subtree
/// is a COORDINATED train: drifting ANY entry piecemeal (a bare
/// `cargo update`) splits the graph across proton-os-interface copies
/// and the trait impls stop compiling. The train moves as ONE unit,
/// anchored by a protun tag that requires the newer set; every entry
/// here changes in the same commit when that happens.
pub(crate) const PROTON_TRAIN: &[(&str, &str)] = &[
    ("muon", "3.0.0"),
    ("muon-rest", "0.1.0"),
    ("proton-boringtun", "4.9.0"),
    ("proton-os-interface", "0.3.10"),
    ("proton-pfff", "0.13.3"),
    ("proton-pfff-config", "0.1.0"),
    ("proton-pfff-core", "0.1.8"),
    ("proton-pfff-module", "0.8.12"),
    ("proton-srp", "0.8.4"),
    ("proton-tls-parser", "0.4.0"),
    ("proton-vpn-captive-portal-prober", "0.1.0"),
    ("proton-vpn-haproxyv2", "0.1.0"),
    ("proton-vpn-local-agent", "0.13.0"),
    ("proton-vpn-netstack", "0.9.1"),
    ("proton-vpn-rcrl", "2.1.0"),
    ("proton-vpn-socks-proxy", "0.2.2"),
    ("proton-vpn-toolkit", "0.1.0"),
    ("proton-vpn-utils", "0.2.4"),
    ("proton-vpn-yaourt", "0.2.4"),
    ("pvpnclient", "6.0.0"),
];

/// The sparse-index source prefix identifying a proton-registry
/// package in the lockfile.
const PROTON_REGISTRY_SOURCE: &str = "sparse+https://rust-registry.proton.me";

/// Every proton-registry entry in a Cargo.lock that is NOT at its
/// recorded [`PROTON_TRAIN`] version, plus any proton-registry package
/// missing from the table — a NEW proton crate entering the graph is a
/// train change too and must be recorded consciously, not absorbed by
/// an update. The reverse direction is enforced equally: a recorded
/// tuple ABSENT from the lockfile is a violation, so a crate leaving
/// the resolution (or one side of a version split disappearing) cannot
/// pass silently either — the table is an exact pin, both ways.
pub(crate) fn proton_train_violations(lock_text: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    // The (name, version) tuples the lockfile actually resolves; the
    // reverse check below pins the table as an EXACT set — a recorded
    // tuple leaving the resolution is drift too, not just a new or
    // drifted entry entering it.
    let mut seen: Vec<(String, String)> = Vec::new();
    for line in lock_text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("name = ") {
            name = Some(value.trim_matches('"').to_owned());
            version = None;
        } else if let Some(value) = line.strip_prefix("version = ") {
            version = Some(value.trim_matches('"').to_owned());
        } else if line.starts_with("source = ") && line.contains(PROTON_REGISTRY_SOURCE) {
            let (Some(name), Some(version)) = (name.as_ref(), version.as_ref()) else {
                continue; // malformed block; other rules own lockfile shape
            };
            seen.push((name.clone(), version.clone()));
            // A name may legitimately hold SEVERAL recorded versions
            // (the pre-3.0.5 train split os-interface across 0.2.x and
            // 0.3.x); the gate accepts ANY version listed for the name
            // in PROTON_TRAIN, while the reverse check below still
            // requires every recorded tuple to resolve.
            let known = PROTON_TRAIN
                .iter()
                .any(|(train_name, train_version)| train_name == name && train_version == version);
            let named = PROTON_TRAIN
                .iter()
                .any(|(train_name, _)| train_name == name);
            if known {
                // OK — this exact version is in the table
            } else if named {
                let recorded: Vec<&str> = PROTON_TRAIN
                    .iter()
                    .filter(|(train_name, _)| train_name == name)
                    .map(|(_, v)| *v)
                    .collect();
                violations.push(format!(
                    "{name} v{version} drifts the proton train (recorded {recorded:?}); \
                     the subtree moves as ONE unit behind a protun tag — see \
                     PROTON_TRAIN in xtask/src/deps.rs"
                ));
            } else {
                violations.push(format!(
                    "{name} v{version} is a proton-registry package missing from \
                     PROTON_TRAIN — record it (or hold it) consciously; an update \
                     must not absorb new proton crates silently"
                ));
            }
        }
    }
    for (train_name, train_version) in PROTON_TRAIN {
        if !seen
            .iter()
            .any(|(name, version)| name == train_name && version == train_version)
        {
            violations.push(format!(
                "{train_name} v{train_version} is recorded in PROTON_TRAIN but absent \
                 from the lockfile — the resolution dropped it; the train is an exact \
                 pin, so update the table consciously (or restore the pin)"
            ));
        }
    }
    violations
}

/// Whether git tracks the root `Cargo.lock`. A developer-global gitignore
/// commonly excludes Rust lockfiles for libraries; for this application
/// workspace the committed lockfile is the resolution authority, so its
/// absence from the index is a supply-chain regression (FR-127A).
pub(crate) fn lockfile_tracked_by_git(root: &Path) -> bool {
    let output = std::process::Command::new("git")
        .arg("ls-files")
        .arg("--error-unmatch")
        .arg("--")
        .arg("Cargo.lock")
        .current_dir(root)
        .output();
    matches!(output, Ok(out) if out.status.success())
}

fn walk_for_lock_files(dir: &Path, found: &mut Vec<PathBuf>) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if file_type.is_dir() {
            if name == ".git" || name == "target" {
                continue;
            }
            walk_for_lock_files(&path, found);
        } else if name == "Cargo.lock" {
            found.push(path);
        }
    }
}

/// Reject any dependency whose version requirement contains a wildcard
/// `*` (the bare `"*"` and partial forms like `"1.*"`). Covers package
/// manifests and the virtual workspace's root `[workspace.dependencies]`,
/// where the external versions are actually declared (Codex PR review
/// finding 15).
pub(crate) fn wildcard_versions(manifest: &str) -> Vec<String> {
    let Ok(table) = toml::from_str::<toml::Table>(manifest) else {
        return vec!["manifest is not valid TOML".to_string()];
    };
    let mut violations = Vec::new();
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(entries) = table.get(section) {
            scan_dependency_entries(section, entries, &mut violations);
        }
    }
    if let Some(workspace) = table.get("workspace").and_then(toml::Value::as_table)
        && let Some(entries) = workspace.get("dependencies")
    {
        scan_dependency_entries("workspace.dependencies", entries, &mut violations);
    }
    if let Some(targets) = table.get("target").and_then(toml::Value::as_table) {
        for (target, cfg_table) in targets {
            for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(entries) = cfg_table.get(section) {
                    scan_dependency_entries(
                        &format!("target.{target}.{section}"),
                        entries,
                        &mut violations,
                    );
                }
            }
        }
    }
    violations
}

fn scan_dependency_entries(section: &str, entries: &toml::Value, violations: &mut Vec<String>) {
    let Some(entries) = entries.as_table() else {
        return;
    };
    for (name, spec) in entries {
        let version = match spec {
            toml::Value::String(version) => Some(version.as_str()),
            toml::Value::Table(spec) => spec.get("version").and_then(toml::Value::as_str),
            _ => None,
        };
        // Round-9: ANY `*` in a version requirement is a wildcard — the
        // bare "*" and partial forms ("1.*", "0.4.*") resolve to the same
        // anything-goes class of unpinned dependency — and no ordinary
        // requirement shape (^, ~, =, ranges) contains one.
        if version.is_some_and(|v| v.contains('*')) {
            violations.push(format!(
                "[{section}] dependency `{name}` uses a wildcard version (\"{}\")",
                version.unwrap_or_default()
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frontends_cannot_reach_deep_crates() {
        assert!(
            !forbidden_edges(
                "protonwire-cli",
                &["protonwire-client", "protonwire-core", "anyhow"]
            )
            .is_empty()
        );
        assert!(
            !forbidden_edges("protonwire-tui", &["ratatui", "protonwire-client", "muon"])
                .is_empty()
        );
        assert!(!forbidden_edges("protonwire-gui", &["protonwire-net"]).is_empty());
        assert!(!forbidden_edges("protonwire-client", &["protun"]).is_empty());
        assert!(forbidden_edges("protonwire-client", &["protonwire-ipc", "anyhow"]).is_empty());
    }
    /// Codex PR review round 2, finding 8 (P2): the gate put the three
    /// frontend apps and protonwire-client in one CLIENT_SIDE class, so
    /// protonwire-ipc could not be forbidden there (the SDK legitimately
    /// depends on it) — a direct CLI/TUI/GUI dependency on protonwire-ipc
    /// passed dep-graph, bypassing the SDK's trust policy, protocol
    /// negotiation, and resynchronization.
    #[test]
    fn frontends_cannot_depend_on_ipc_directly() {
        for app in ["protonwire-cli", "protonwire-tui", "protonwire-gui"] {
            assert!(
                !forbidden_edges(app, &["protonwire-ipc", "anyhow"]).is_empty(),
                "{app} must not reach protonwire-ipc directly"
            );
        }
        // The SDK remains the one client-side crate allowed to speak IPC.
        assert!(forbidden_edges("protonwire-client", &["protonwire-ipc"]).is_empty());
    }

    #[test]
    fn daemon_may_depend_on_core() {
        assert!(
            forbidden_edges("protonwire-daemon", &["protonwire-core", "protonwire-net"]).is_empty()
        );
    }

    /// One [[package]] block in the sparse-registry lockfile shape.
    fn proton_lock_entry(name: &str, version: &str) -> String {
        format!(
            "[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \
             \"sparse+https://rust-registry.proton.me/index/\"\nchecksum = \"x\"\n"
        )
    }

    #[test]
    fn proton_train_accepts_the_recorded_versions() {
        let mut lock = String::new();
        for (name, version) in PROTON_TRAIN {
            lock.push_str(&proton_lock_entry(name, version));
        }
        // A crates.io package alongside the train is none of the
        // rule's business.
        lock.push_str(
            "[[package]]\nname = \"serde\"\nversion = \"1.0.2\"\nsource = \
                       \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        );
        assert!(proton_train_violations(&lock).is_empty());
    }

    #[test]
    fn proton_train_rejects_a_drifted_version() {
        // Full train lock, muon drifted to 3.0.1 (recorded 3.0.0): the
        // drift fires AND the recorded 3.0.0 tuple left the resolution —
        // two sides of the same conscious table update.
        let mut lock = String::new();
        for (name, version) in PROTON_TRAIN {
            let version = if *name == "muon" { "3.0.1" } else { version };
            lock.push_str(&proton_lock_entry(name, version));
        }
        let violations = proton_train_violations(&lock);
        assert_eq!(violations.len(), 2, "{violations:?}");
        assert!(
            violations.iter().any(|v| v.contains("muon v3.0.1 drifts")),
            "{violations:?}"
        );
        assert!(
            violations
                .iter()
                .any(|v| v.contains("muon") && v.contains("recorded in PROTON_TRAIN")),
            "{violations:?}"
        );
    }

    /// Codex review (P2): the gate validated every LOCKFILE entry
    /// against the table but never the reverse — a recorded tuple that
    /// VANISHED from the lockfile (a resolution change dropping one
    /// side of a split, or a crate leaving the graph) passed silently.
    /// The train is an exact pin: table and lockfile must match both
    /// ways, so a disappearance forces a conscious table update.
    #[test]
    fn proton_train_rejects_a_vanished_recorded_tuple() {
        let mut lock = String::new();
        for (name, version) in PROTON_TRAIN {
            if *name == "proton-os-interface" {
                continue;
            }
            lock.push_str(&proton_lock_entry(name, version));
        }
        let violations = proton_train_violations(&lock);
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert!(
            violations[0].contains("proton-os-interface"),
            "{violations:?}"
        );
        assert!(
            violations[0].contains("recorded in PROTON_TRAIN"),
            "{violations:?}"
        );
    }

    #[test]
    fn proton_train_rejects_an_unrecorded_proton_package() {
        let mut lock = String::new();
        for (name, version) in PROTON_TRAIN {
            lock.push_str(&proton_lock_entry(name, version));
        }
        lock.push_str(&proton_lock_entry("proton-vpn-newthing", "0.1.0"));
        let violations = proton_train_violations(&lock);
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert!(violations[0].contains("missing from PROTON_TRAIN"));
    }

    #[test]
    fn core_side_cannot_depend_on_frontend_tech() {
        assert!(!forbidden_edges("protonwire-core", &["protonwire-client", "clap"]).is_empty());
        assert!(!forbidden_edges("protonwire-frontend-api", &["ratatui"]).is_empty());
        assert!(!forbidden_edges("protonwire-store", &["protonwire-gui"]).is_empty());
        assert!(forbidden_edges("protonwire-core", &["serde", "protun"]).is_empty());
    }

    #[test]
    fn ui_technology_is_confined() {
        assert!(ui_crate_placement("apps/tui/Cargo.toml", &["ratatui", "anyhow"]).is_empty());
        assert!(
            ui_crate_placement("apps/gui/src-tauri/Cargo.toml", &["tauri", "tauri-build"])
                .is_empty()
        );
        assert!(!ui_crate_placement("apps/cli/Cargo.toml", &["clap", "ratatui"]).is_empty());
        assert!(!ui_crate_placement("crates/core/Cargo.toml", &["tauri"]).is_empty());
        assert!(ui_crate_placement("apps/cli/Cargo.toml", &["clap"]).is_empty());
    }

    #[test]
    fn wildcard_versions_are_rejected() {
        let manifest = r#"
[dependencies]
serde = "1"
wildcard = "*"
table-star = { version = "*" }
table-ok = { version = "1", features = ["x"] }
workspace-dep = { workspace = true }

[dev-dependencies]
dev-star = "*"

[target.'cfg(unix)'.dependencies]
nix-star = "*"

[target.'cfg(unix)'.build-dependencies]
build-star = "*"
"#;
        let violations = wildcard_versions(manifest);
        let text = violations.join("\n");
        for expected in [
            "dependency `wildcard`",
            "dependency `table-star`",
            "dependency `dev-star`",
            "dependency `nix-star`",
            "dependency `build-star`",
        ] {
            assert!(text.contains(expected), "missing {expected} in {text}");
        }
        assert!(!text.contains("`serde`"));
        assert!(!text.contains("`table-ok`"));
        assert!(!text.contains("`workspace-dep`"));
    }

    /// Round-9 final severity-bar disposal (P2): the wildcard check
    /// compared version == "*" exactly, so a PARTIAL wildcard requirement
    /// — "1.*", "0.4.*" — passed unseen, and semver wildcards resolve to
    /// the same anything-goes class of unpinned dependency the exact-"*"
    /// rule exists to reject. Every version string containing `*` (bare,
    /// prefix, or table form, in every dependency section including the
    /// root [workspace.dependencies]) must be reported.
    #[test]
    fn partial_wildcards_are_rejected() {
        let manifest = r#"
[dependencies]
partial-bare = "1.*"
partial-zero = "0.4.*"
partial-table = { version = "2.*", features = ["x"] }

[dev-dependencies]
dev-partial = "1.*"

[target.'cfg(unix)'.dependencies]
nix-partial = "2.*"

[target.'cfg(unix)'.build-dependencies]
build-partial = "1.*"
"#;
        let violations = wildcard_versions(manifest);
        let text = violations.join("\n");
        for expected in [
            "dependency `partial-bare`",
            "dependency `partial-zero`",
            "dependency `partial-table`",
            "dependency `dev-partial`",
            "dependency `nix-partial`",
            "dependency `build-partial`",
        ] {
            assert!(
                text.contains(expected),
                "partial wildcard must be reported: missing {expected} in {text}"
            );
        }
        // The violation must name the wildcard version, not just the dep.
        assert!(
            text.contains("\"1.*\""),
            "the message must quote `1.*`: {text}"
        );

        // The root workspace table too (finding-15 class).
        let root_manifest = r#"
[workspace]
members = ["crates/core"]

[workspace.dependencies]
root-partial = "1.*"
root-partial-table = { version = "0.*" }
"#;
        let text = wildcard_versions(root_manifest).join("\n");
        assert!(text.contains("dependency `root-partial`"), "got: {text}");
        assert!(
            text.contains("dependency `root-partial-table`"),
            "got: {text}"
        );

        // Pinned requirements of every ordinary shape stay green.
        let clean = r#"
[dependencies]
serde = "1"
caret = "^1.0"
tilde = "~1.2"
gte = ">=1.0, <2"
exact = "=1.0.7"
rangey = "1.0.0 - 1.5"
ws-star-name = { version = "1", package = "star*" }
"#;
        let violations = wildcard_versions(clean);
        assert!(
            violations.is_empty(),
            "no ordinary version requirement contains `*`: got {violations:?}"
        );
    }

    /// Codex PR review finding 15 (P2): this is a virtual workspace — the
    /// external versions live in the ROOT `[workspace.dependencies]`, so a
    /// wildcard there is exactly the case the gate exists to catch and it
    /// previously passed unseen.
    #[test]
    fn wildcard_versions_are_rejected_in_the_root_workspace_table() {
        let manifest = r#"
[workspace]
members = ["crates/core"]

[workspace.dependencies]
serde = "1"
root-star = "*"
root-table-star = { version = "*" }
"#;
        let violations = wildcard_versions(manifest);
        let text = violations.join("\n");
        assert!(text.contains("dependency `root-star`"), "got: {text}");
        assert!(text.contains("dependency `root-table-star`"), "got: {text}");
        assert!(!text.contains("`serde`"));
    }

    #[test]
    fn invalid_toml_is_reported() {
        assert_eq!(
            wildcard_versions("not [valid toml"),
            vec!["manifest is not valid TOML".to_string()]
        );
    }

    /// Round-9 severity-bar disposal (P2, tracked to M2): the gate
    /// checked DIRECT dependency names only, so a neutral helper crate
    /// re-exporting a forbidden dependency bypassed it — cli -> helper ->
    /// ipc speaks IPC without the SDK's trust policy, and client ->
    /// shim -> muon drags an engine into the client side, with every
    /// direct edge individually legal. The fixture builds exactly that
    /// shape through cargo_metadata's resolve graph, proves the direct
    /// rules pass it, and requires the transitive walk to name both
    /// routes.
    #[test]
    fn neutral_helper_routes_fail_the_transitive_walk() {
        // One declared package record (deps drive the DIRECT rules).
        fn pkg(id: &str, name: &str, deps: &[&str]) -> serde_json::Value {
            serde_json::json!({
                "name": name,
                "version": "0.1.0",
                "id": id,
                "manifest_path": format!("/w/{name}/Cargo.toml"),
                "source": null,
                "description": null,
                "license": null,
                "license_file": null,
                "targets": [],
                "features": {},
                "readme": null,
                "repository": null,
                "homepage": null,
                "documentation": null,
                "links": null,
                "publish": null,
                "default_run": null,
                "dependencies": deps.iter().map(|d| serde_json::json!({
                    "name": d,
                    "source": null,
                    "req": "1",
                    "kind": "normal",
                    "optional": false,
                    "uses_default_features": true,
                    "features": [],
                    "target": null,
                    "rename": null,
                    "registry": null,
                    "path": null,
                })).collect::<Vec<_>>(),
            })
        }
        // The edges of the bypass shape: the sanctioned conduit
        // (apps -> client -> ipc) PLUS the two neutral-helper routes.
        let shape: &[(&str, &[&str])] = &[
            (
                "protonwire-cli",
                &["protonwire-client", "protonwire-helper", "serde"],
            ),
            ("protonwire-tui", &["protonwire-client", "serde"]),
            ("protonwire-gui", &["protonwire-client", "serde"]),
            (
                "protonwire-client",
                &["protonwire-ipc", "protonwire-shim", "serde"],
            ),
            ("protonwire-helper", &["protonwire-ipc"]),
            ("protonwire-shim", &["muon"]),
            ("protonwire-ipc", &["serde"]),
            ("muon", &[]),
            ("serde", &[]),
        ];
        let packages: Vec<serde_json::Value> = shape
            .iter()
            .map(|(name, deps)| pkg(&format!("{name}#1"), name, deps))
            .collect();
        let nodes: Vec<serde_json::Value> = shape
            .iter()
            .map(|(name, deps)| {
                serde_json::json!({
                    "id": format!("{name}#1"),
                    "dependencies": deps.iter().map(|d| format!("{d}#1")).collect::<Vec<_>>(),
                })
            })
            .collect();
        let metadata: Metadata = serde_json::from_value(serde_json::json!({
            "packages": packages,
            "workspace_members": [],
            "resolve": {"root": null, "nodes": nodes},
            "workspace_root": "/w",
            "target_directory": "/w/target",
            "build_directory": null,
            "version": 1,
        }))
        .unwrap();

        // The DIRECT rules pass this shape: every edge is individually
        // legal (the helpers are not frontends, the SDK may speak IPC) —
        // the recorded gap, reproduced.
        for (name, deps) in shape {
            let declared: Vec<&str> = deps.to_vec();
            assert!(
                forbidden_edges(name, &declared).is_empty(),
                "fixture setup: {name} must pass the direct rules"
            );
        }

        let adjacency = resolve_adjacency(&metadata).unwrap();
        assert_eq!(
            adjacency["protonwire-cli"],
            ["protonwire-client", "protonwire-helper", "serde"],
            "the adjacency must carry the resolved edges"
        );

        let violations = transitive_forbidden_edges(&adjacency);
        let text = violations.join("\n");
        assert!(
            text.contains("protonwire-cli -> protonwire-helper -> protonwire-ipc")
                && text.contains("protonwire-client"),
            "the ipc bypass route must be named: got {text:?}"
        );
        assert!(
            text.contains("protonwire-cli -> protonwire-client -> protonwire-shim -> muon")
                || text.contains("protonwire-client -> protonwire-shim -> muon"),
            "the transitive engine route must be named: got {text:?}"
        );

        // The sanctioned conduit alone stays green: apps reaching ipc
        // only through protonwire-client is exactly the allowed shape.
        let clean: BTreeMap<String, Vec<String>> = [
            ("protonwire-cli", vec!["protonwire-client".to_string()]),
            ("protonwire-tui", vec!["protonwire-client".to_string()]),
            ("protonwire-gui", vec!["protonwire-client".to_string()]),
            ("protonwire-client", vec!["protonwire-ipc".to_string()]),
            ("protonwire-ipc", vec![]),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        assert!(
            transitive_forbidden_edges(&clean).is_empty(),
            "the sanctioned app -> client -> ipc conduit must pass"
        );

        // A client-side package missing from the resolve graph fails
        // loud rather than passing vacuously.
        let mut gutted = clean.clone();
        gutted.remove("protonwire-gui");
        assert!(
            transitive_forbidden_edges(&gutted)
                .iter()
                .any(|v| v.contains("protonwire-gui")
                    && v.contains("missing from the resolve graph")),
            "a missing client-side root must be named"
        );
    }

    #[test]
    fn lock_file_walk_skips_git_and_target() {
        let root = std::env::temp_dir().join(format!("xtask-deps-walk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates/core")).unwrap();
        fs::create_dir_all(root.join("target/debug")).unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join("Cargo.lock"), "").unwrap();
        fs::write(root.join("crates/core/Cargo.toml"), "").unwrap();
        fs::write(root.join("crates/Cargo.lock"), "").unwrap();
        fs::write(root.join("target/Cargo.lock"), "").unwrap();
        fs::write(root.join(".git/Cargo.lock"), "").unwrap();

        let found = find_lock_files(&root);
        let relative: Vec<String> = found
            .iter()
            .map(|path| {
                path.strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(relative, ["Cargo.lock", "crates/Cargo.lock"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn deep_dep_set_is_complete() {
        let deep: std::collections::BTreeSet<&str> = DEEP_DEPS.iter().copied().collect();
        for crate_name in ["protonwire-core", "protun", "muon", "protonwire-pf"] {
            assert!(deep.contains(crate_name));
        }
    }

    /// Consolidated round 3, item E: FRONTEND_APPS is CLIENT_SIDE minus
    /// the SDK by definition — the round-2 fix split the class but left
    /// the two lists hand-maintained, so a future client-side crate added
    /// to one and forgotten in the other would silently exempt (or
    /// over-restrict) the direct-IPC rule. The test fails on any drift.
    #[test]
    fn frontend_apps_is_client_side_minus_the_sdk() {
        let client_side: std::collections::BTreeSet<&str> = CLIENT_SIDE.iter().copied().collect();
        let apps: std::collections::BTreeSet<&str> = FRONTEND_APPS.iter().copied().collect();
        let expected: std::collections::BTreeSet<&str> = client_side
            .iter()
            .copied()
            .filter(|c| *c != "protonwire-client")
            .collect();
        assert_eq!(
            apps, expected,
            "FRONTEND_APPS drifted from CLIENT_SIDE minus protonwire-client"
        );
        // And the split is non-trivial in both directions.
        assert!(client_side.contains("protonwire-client"));
        assert!(!apps.contains("protonwire-client"));
    }
}
