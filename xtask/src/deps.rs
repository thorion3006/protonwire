//! `cargo xtask dep-graph` — enforces the monorepo dependency rules
//! (PRD T-23 / NFR-39): frontends only talk to `veilport-client`, core-side
//! crates stay frontend-agnostic, each UI toolkit stays inside its app
//! (`iocraft` in the TUI; `iced`, its renderer/windowing crates and the
//! desktop-integration crates in the GUI; `ratatui`, removed from the TUI in
//! slice 6, and `tauri` stay accepted by the gates until slice 9 drops
//! them), exactly one workspace `Cargo.lock` exists, and no dependency uses
//! a wildcard version.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, anyhow};
use cargo_metadata::{Metadata, Package};

use crate::Reporter;

/// Frontends and the client SDK must reach the service only through
/// `veilport-client`; never the engines or deep crates directly.
const CLIENT_SIDE: &[&str] = &[
    "veilport-cli",
    "veilport-tui",
    "veilport-gui",
    "veilport-client",
];
/// The three frontend applications. They reach the daemon ONLY through
/// `veilport-client`: a direct `veilport-ipc` edge would bypass the
/// SDK's socket trust policy, protocol negotiation, and resynchronization
/// (Codex PR review round 2, finding 8). `veilport-client` itself is not
/// in this class — speaking IPC is its job.
const FRONTEND_APPS: &[&str] = &["veilport-cli", "veilport-tui", "veilport-gui"];

const DEEP_DEPS: &[&str] = &[
    "veilport-core",
    "veilport-net",
    "veilport-store",
    "veilport-protocol",
    "veilport-api",
    "veilport-policy",
    "veilport-pf",
    "protun",
    "muon",
];

/// Core-side crates must not depend on any frontend or frontend technology.
const CORE_SIDE: &[&str] = &[
    "veilport-core",
    "veilport-api",
    "veilport-protocol",
    "veilport-net",
    "veilport-policy",
    "veilport-pf",
    "veilport-store",
    "veilport-ipc",
    "veilport-frontend-api",
];
/// Frontend applications and the presentation/desktop technology they use.
/// The 2026-12-06 toolkit amendment to ADR-0001 moves the TUI to `iocraft`
/// and the GUI to `iced` (with the `ksni` tray, `ashpd` portals and
/// `notify-rust` notifications); the outgoing toolkits (`ratatui`, removed
/// from the TUI in slice 6, and `tauri`) stay listed until slice 9 drops
/// them from the gates. `veilport-design-tokens` is frontend-only (PRD
/// §6.1, NFR-39). `zbus` is deliberately NOT here: a core-side
/// adapter may one day need D-Bus (systemd-resolved, NetworkManager), and
/// that is a placement decision, not a frontend-agnosticism one — see
/// `UI_PLACEMENT`.
const FRONTEND_TECH: &[&str] = &[
    "veilport-cli",
    "veilport-tui",
    "veilport-gui",
    "veilport-client",
    "clap",
    // Shell completion generation for the CLI (FR-127S, slice 5).
    "clap_complete",
    // Target toolkits (ADR-0001 amendment, 2026-12-06).
    "iocraft",
    "iced",
    // iced's renderer and windowing crates (PRD §6.1, NFR-39, SEC-22).
    "winit",
    "wgpu",
    "tiny-skia",
    "cosmic-text",
    "ksni",
    "ashpd",
    "notify-rust",
    "crossterm",
    // Presentation tokens shared by the TUI and GUI (crate created in slice 3).
    "veilport-design-tokens",
    // Outgoing toolkits: ratatui leaves the TUI in slice 6; the gates keep
    // accepting both until slice 9 drops them.
    "ratatui",
    "tauri",
    "tauri-build",
    "wry",
];

/// UI technology confined to one app directory: `(crate, allowed manifest
/// prefix)`. A direct dependency on the crate from a manifest outside the
/// prefix is a violation. `apps/gui/` covers both today's
/// `apps/gui/src-tauri/Cargo.toml` and the iced crate's future
/// `apps/gui/Cargo.toml`. During the toolkit transition (slices 2-9) BOTH
/// the outgoing and the target toolkits are accepted in their app.
const UI_PLACEMENT: &[(&str, &str)] = &[
    // TUI — target toolkit.
    ("iocraft", "apps/tui/"),
    // Terminal backend shared by both TUI toolkits.
    ("crossterm", "apps/tui/"),
    // TUI — outgoing toolkit: slice 6 removes it from the TUI; the gate
    // accepts it until slice 9.
    ("ratatui", "apps/tui/"),
    // GUI — target toolkit and desktop integration.
    ("iced", "apps/gui/"),
    // iced's renderer and windowing crates, if ever declared directly.
    ("winit", "apps/gui/"),
    ("wgpu", "apps/gui/"),
    ("tiny-skia", "apps/gui/"),
    ("cosmic-text", "apps/gui/"),
    ("ksni", "apps/gui/"),
    ("ashpd", "apps/gui/"),
    ("notify-rust", "apps/gui/"),
    // Our own D-Bus code (single instance). Widening this to the daemon
    // or a core-side adapter needs an explicit, recorded decision.
    ("zbus", "apps/gui/"),
    // GUI — outgoing toolkit, until slice 9 removes it.
    ("tauri", "apps/gui/"),
    ("tauri-build", "apps/gui/"),
    ("wry", "apps/gui/"),
];

/// iced's sub-crates (`iced_widget`, `iced_core`, ...) are held to the
/// facade's placement, so the rule cannot be sidestepped by naming a
/// sub-crate directly.
const UI_PLACEMENT_PREFIXES: &[(&str, &str)] = &[("iced_", "apps/gui/")];

/// Name prefixes that count as frontend technology for core-side crates,
/// so naming an `iced_*` sub-crate cannot sidestep `FRONTEND_TECH`.
const FRONTEND_TECH_PREFIXES: &[&str] = &["iced_"];

/// Workspace libraries only the frontend applications may depend on
/// (PRD §6.1, NFR-39). `FRONTEND_TECH` already bars them from the
/// core-side crates; this extends the bar to every other member (the
/// daemon, the credential agent, the SDK, xtask). A member-name rule, not
/// a `UI_PLACEMENT` entry: the CLI, TUI and GUI all use the tokens, and
/// `UI_PLACEMENT` allows one directory per crate. The libraries
/// themselves stay toolkit-free: no frontend technology and no other
/// `veilport-*` crate.
const FRONTEND_ONLY_LIBS: &[&str] = &["veilport-design-tokens"];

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
                    "{member} -> {dep} is forbidden: frontends reach the service only through veilport-client (T-23)"
                ));
            }
        }
    }
    // The SDK is the boundary: the apps may not speak IPC directly, or
    // they would sidestep its trust policy, negotiation, and resync
    // (Codex PR review round 2, finding 8). veilport-ipc therefore
    // cannot live in DEEP_DEPS — the SDK legitimately depends on it —
    // and gets its own frontend-only rule instead.
    if FRONTEND_APPS.contains(&member) {
        for dep in deps {
            if *dep == "veilport-ipc" {
                violations.push(format!(
                    "{member} -> veilport-ipc is forbidden: frontends talk to the daemon only through veilport-client (T-23)"
                ));
            }
        }
    }
    if CORE_SIDE.contains(&member) {
        for dep in deps {
            if FRONTEND_TECH.contains(dep)
                || FRONTEND_TECH_PREFIXES
                    .iter()
                    .any(|prefix| dep.starts_with(prefix))
            {
                violations.push(format!(
                    "{member} -> {dep} is forbidden: core-side crates stay frontend-agnostic (NFR-39)"
                ));
            }
        }
    }
    // Core-side members were reported above (FRONTEND_TECH lists the
    // frontend-only libraries), so only the remaining members are checked.
    if !FRONTEND_APPS.contains(&member) && !CORE_SIDE.contains(&member) {
        for dep in deps {
            if FRONTEND_ONLY_LIBS.contains(dep) {
                violations.push(format!(
                    "{member} -> {dep} is forbidden: presentation tokens are for the frontends only (NFR-39)"
                ));
            }
        }
    }
    if FRONTEND_ONLY_LIBS.contains(&member) {
        for dep in deps {
            if FRONTEND_TECH.contains(dep)
                || FRONTEND_TECH_PREFIXES
                    .iter()
                    .any(|prefix| dep.starts_with(prefix))
                || dep.starts_with("veilport-")
            {
                violations.push(format!(
                    "{member} -> {dep} is forbidden: the design tokens stay toolkit-free plain data (NFR-39)"
                ));
            }
        }
    }
    violations
}

/// UI technology is confined to its app directory (`UI_PLACEMENT`).
pub(crate) fn ui_crate_placement(manifest_rel: &str, deps: &[&str]) -> Vec<String> {
    let rel = manifest_rel.replace('\\', "/");
    let mut violations = Vec::new();
    for dep in deps {
        let allowed = UI_PLACEMENT
            .iter()
            .find(|(crate_name, _)| crate_name == dep)
            .or_else(|| {
                UI_PLACEMENT_PREFIXES
                    .iter()
                    .find(|(prefix, _)| dep.starts_with(prefix))
            })
            .map(|(_, dir)| *dir);
        if let Some(dir) = allowed
            && !rel.starts_with(dir)
        {
            violations.push(format!("{dep} is only allowed under {dir} (found {rel})"));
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
/// frontend-ipc rule that is `veilport-client`, the sanctioned channel
/// (cli -> client -> ipc is the legal route), so any path that reaches
/// `veilport-ipc` without passing through the conduit is a bypass.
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
/// frontend app may reach `veilport-ipc` only THROUGH
/// `veilport-client` — the SDK's socket trust policy, protocol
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
                     frontends reach the service only through veilport-client (T-23)",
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
        let routes = closure_routes(adjacency, root, Some("veilport-client"));
        if let Some(route) = routes.get("veilport-ipc") {
            violations.push(format!(
                "{root}: resolved route {} reaches veilport-ipc WITHOUT passing through \
                 veilport-client — frontends talk to the daemon only through the SDK \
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
                "veilport-cli",
                &["veilport-client", "veilport-core", "anyhow"]
            )
            .is_empty()
        );
        assert!(
            !forbidden_edges("veilport-tui", &["ratatui", "veilport-client", "muon"]).is_empty()
        );
        assert!(!forbidden_edges("veilport-gui", &["veilport-net"]).is_empty());
        assert!(!forbidden_edges("veilport-client", &["protun"]).is_empty());
        assert!(forbidden_edges("veilport-client", &["veilport-ipc", "anyhow"]).is_empty());
    }
    /// Codex PR review round 2, finding 8 (P2): the gate put the three
    /// frontend apps and veilport-client in one CLIENT_SIDE class, so
    /// veilport-ipc could not be forbidden there (the SDK legitimately
    /// depends on it) — a direct CLI/TUI/GUI dependency on veilport-ipc
    /// passed dep-graph, bypassing the SDK's trust policy, protocol
    /// negotiation, and resynchronization.
    #[test]
    fn frontends_cannot_depend_on_ipc_directly() {
        for app in ["veilport-cli", "veilport-tui", "veilport-gui"] {
            assert!(
                !forbidden_edges(app, &["veilport-ipc", "anyhow"]).is_empty(),
                "{app} must not reach veilport-ipc directly"
            );
        }
        // The SDK remains the one client-side crate allowed to speak IPC.
        assert!(forbidden_edges("veilport-client", &["veilport-ipc"]).is_empty());
    }

    #[test]
    fn daemon_may_depend_on_core() {
        assert!(forbidden_edges("veilport-daemon", &["veilport-core", "veilport-net"]).is_empty());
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
        assert!(!forbidden_edges("veilport-core", &["veilport-client", "clap"]).is_empty());
        assert!(!forbidden_edges("veilport-frontend-api", &["clap_complete"]).is_empty());
        assert!(!forbidden_edges("veilport-frontend-api", &["ratatui"]).is_empty());
        for toolkit in [
            "iocraft",
            "iced",
            "ksni",
            "ashpd",
            "notify-rust",
            "crossterm",
            "winit",
            "wgpu",
            "tiny-skia",
            "cosmic-text",
            "iced_widget",
            "veilport-design-tokens",
            "tauri",
            "wry",
        ] {
            assert!(
                !forbidden_edges("veilport-frontend-api", &[toolkit]).is_empty(),
                "{toolkit} must count as frontend tech"
            );
            assert!(!forbidden_edges("veilport-core", &[toolkit]).is_empty());
        }
        // zbus is a placement question, not frontend tech (see FRONTEND_TECH).
        assert!(forbidden_edges("veilport-store", &["zbus"]).is_empty());
        assert!(!forbidden_edges("veilport-store", &["veilport-gui"]).is_empty());
        assert!(forbidden_edges("veilport-core", &["serde", "protun"]).is_empty());
    }

    /// Slice 3: `veilport-design-tokens` is for the three frontends only;
    /// the SDK, the daemon, the credential agent, xtask and the core side
    /// may not take it (PRD §6.1, NFR-39).
    #[test]
    fn design_tokens_are_frontend_only() {
        for app in FRONTEND_APPS {
            assert!(
                forbidden_edges(app, &["veilport-client", "veilport-design-tokens"]).is_empty(),
                "{app} may use the tokens"
            );
        }
        for member in [
            "veilport-client",
            "veilport-daemon",
            "veilport-credential-agent",
            "xtask",
            "veilport-core",
            "veilport-frontend-api",
        ] {
            let violations = forbidden_edges(member, &["veilport-design-tokens"]);
            assert_eq!(violations.len(), 1, "{member}: {violations:?}");
        }
        assert_eq!(
            forbidden_edges("veilport-daemon", &["veilport-design-tokens"]),
            [
                "veilport-daemon -> veilport-design-tokens is forbidden: presentation tokens are for the frontends only (NFR-39)"
            ]
        );
        assert!(forbidden_edges("veilport-daemon", &["veilport-core", "serde"]).is_empty());
    }

    /// Slice 3: the tokens crate holds plain data; toolkit conversions live
    /// in the app that uses the toolkit.
    #[test]
    fn design_tokens_stay_toolkit_free() {
        for dep in [
            "iced",
            "iced_widget",
            "iocraft",
            "ratatui",
            "crossterm",
            "veilport-client",
            "veilport-frontend-api",
            "veilport-core",
        ] {
            assert_eq!(
                forbidden_edges("veilport-design-tokens", &[dep]),
                [format!(
                    "veilport-design-tokens -> {dep} is forbidden: the design tokens stay toolkit-free plain data (NFR-39)"
                )]
            );
        }
        assert!(forbidden_edges("veilport-design-tokens", &[]).is_empty());
        assert!(!ui_crate_placement("crates/design-tokens/Cargo.toml", &["iced"]).is_empty());
        assert!(!ui_crate_placement("crates/design-tokens/Cargo.toml", &["iocraft"]).is_empty());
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

    /// Slice 2 (toolkit transition): the target toolkits are accepted in
    /// their own app and nowhere else, while the outgoing ones keep
    /// passing in the gates until slice 9 drops them (ratatui already
    /// leaves the TUI in slice 6).
    #[test]
    fn target_toolkits_are_confined() {
        assert!(ui_crate_placement("apps/tui/Cargo.toml", &["iocraft", "crossterm"]).is_empty());
        assert!(
            ui_crate_placement(
                "apps/gui/Cargo.toml",
                &[
                    "iced",
                    "ksni",
                    "ashpd",
                    "notify-rust",
                    "zbus",
                    "iced_widget"
                ]
            )
            .is_empty()
        );
        // Both toolkits side by side during the transition (the gates
        // accept the outgoing ones until slice 9).
        assert!(ui_crate_placement("apps/tui/Cargo.toml", &["ratatui", "iocraft"]).is_empty());
        assert!(
            ui_crate_placement("apps/gui/src-tauri/Cargo.toml", &["tauri", "wry", "iced"])
                .is_empty()
        );

        assert!(!ui_crate_placement("apps/tui/Cargo.toml", &["iced"]).is_empty());
        assert!(!ui_crate_placement("apps/tui/Cargo.toml", &["iced_widget"]).is_empty());
        assert!(!ui_crate_placement("apps/tui/Cargo.toml", &["ksni"]).is_empty());
        assert!(!ui_crate_placement("apps/gui/Cargo.toml", &["iocraft"]).is_empty());
        assert!(!ui_crate_placement("apps/gui/Cargo.toml", &["crossterm"]).is_empty());
        let renderers = ["winit", "wgpu", "tiny-skia", "cosmic-text"];
        assert!(ui_crate_placement("apps/gui/Cargo.toml", &renderers).is_empty());
        for renderer in renderers {
            assert!(!ui_crate_placement("apps/tui/Cargo.toml", &[renderer]).is_empty());
            assert!(!ui_crate_placement("crates/core/Cargo.toml", &[renderer]).is_empty());
        }
        assert!(!ui_crate_placement("apps/cli/Cargo.toml", &["zbus"]).is_empty());
        assert!(!ui_crate_placement("apps/daemon/Cargo.toml", &["zbus"]).is_empty());
        assert!(!ui_crate_placement("crates/frontend-api/Cargo.toml", &["iocraft"]).is_empty());
        assert!(!ui_crate_placement("crates/frontend-api/Cargo.toml", &["iced"]).is_empty());
        assert!(!ui_crate_placement("crates/core/Cargo.toml", &["notify-rust"]).is_empty());

        let violations = ui_crate_placement("apps/cli/Cargo.toml", &["clap", "ashpd", "serde"]);
        assert_eq!(
            violations,
            ["ashpd is only allowed under apps/gui/ (found apps/cli/Cargo.toml)"]
        );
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
                "veilport-cli",
                &["veilport-client", "veilport-helper", "serde"],
            ),
            ("veilport-tui", &["veilport-client", "serde"]),
            ("veilport-gui", &["veilport-client", "serde"]),
            (
                "veilport-client",
                &["veilport-ipc", "veilport-shim", "serde"],
            ),
            ("veilport-helper", &["veilport-ipc"]),
            ("veilport-shim", &["muon"]),
            ("veilport-ipc", &["serde"]),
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
            adjacency["veilport-cli"],
            ["serde", "veilport-client", "veilport-helper"],
            "the adjacency must carry the resolved edges (sorted)"
        );

        let violations = transitive_forbidden_edges(&adjacency);
        let text = violations.join("\n");
        assert!(
            text.contains("veilport-cli -> veilport-helper -> veilport-ipc")
                && text.contains("veilport-client"),
            "the ipc bypass route must be named: got {text:?}"
        );
        assert!(
            text.contains("veilport-cli -> veilport-client -> veilport-shim -> muon")
                || text.contains("veilport-client -> veilport-shim -> muon"),
            "the transitive engine route must be named: got {text:?}"
        );

        // The sanctioned conduit alone stays green: apps reaching ipc
        // only through veilport-client is exactly the allowed shape.
        let clean: BTreeMap<String, Vec<String>> = [
            ("veilport-cli", vec!["veilport-client".to_string()]),
            ("veilport-tui", vec!["veilport-client".to_string()]),
            ("veilport-gui", vec!["veilport-client".to_string()]),
            ("veilport-client", vec!["veilport-ipc".to_string()]),
            ("veilport-ipc", vec![]),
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
        gutted.remove("veilport-gui");
        assert!(
            transitive_forbidden_edges(&gutted)
                .iter()
                .any(|v| v.contains("veilport-gui")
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
        for crate_name in ["veilport-core", "protun", "muon", "veilport-pf"] {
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
            .filter(|c| *c != "veilport-client")
            .collect();
        assert_eq!(
            apps, expected,
            "FRONTEND_APPS drifted from CLIENT_SIDE minus veilport-client"
        );
        // And the split is non-trivial in both directions.
        assert!(client_side.contains("veilport-client"));
        assert!(!apps.contains("veilport-client"));
    }
}
