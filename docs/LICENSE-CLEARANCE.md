# ProtonWire dependency license clearance

**Cleared: 2026-10-08** (owner decision); **extended 2026-12-05** to
the protun v4.0.1 train (owner decision; see the extension section
below).

- **protun** — GPLv3 `LICENSE` file bundled in the source repository
  (verified at tag `v3.0.1`, resolved revision `836715cd`, on
  2026-10-08; re-verified at tag `v3.0.5` / resolved revision
  `a498c38a` on 2026-10-29; re-verified at the current pin, tag
  `v4.0.1` / resolved revision `4bdad7ae`, on 2026-12-05 —
  byte-identical to the v3.0.5 file).
- **muon 3.0.0** and **pvpnclient 6.0.0** — cleared with the protun
  train by owner decision (2026-10-08 for the v3 train; the
  pvpnclient entry moved 4.0.2 → 4.4.1 with the 2026-10-29 protun
  v3.0.5 sweep, and 4.4.1 → 6.0.0 with the 2026-12-05 protun v4.0.1
  extension). Their published archives carry no license field and no
  bundled license text (verified 2026-10-29 by downloading
  pvpnclient@4.4.1.crate and inspecting the local Proton-registry
  cache for the rest: no `license` in `Cargo.toml`, no LICENSE/COPYING
  file, no README grant; the manifest-field half is additionally
  gate-verified by CI's license-scan on live cargo metadata); the
  clearance rests on Proton's stated licensing of the train and its
  GPLv3 Linux-client practice, not on bundled text. The NFR-37
  per-crate scan before the first shipped release re-verifies this.
- The remaining Proton-registry crates of the train are cleared on
  the same basis as muon/pvpnclient (also verified licenseless in
  their archives 2026-10-29; the 2026-12-05 additions below likewise).

Because no crate in the train publishes a `license` manifest field,
`cargo xtask license-scan` records all 19 names on the unlicensed
drift baseline (17 at the 2026-10-08 clearance, +2 with the
2026-12-05 extension): the set may not grow, and a crate that gains a
manifest license must shrink it. This resolves PRD OQ-2 and
NFR-35's distribution blocker. The pre-release SBOM and per-crate
license scan (NFR-37) remain before the first shipped release.

The `cargo xtask release-guard` command re-verifies the clearance
by re-running the live license scan against the current
`Cargo.lock` — stale clearance cannot pass (the scan fails on any
newly added unlicensed dependency).

## Extension 2026-12-05 — the protun v4.0.1 train (owner decision)

**Decision:** the repository owner extended the OQ-2 / NFR-35 GPLv3
clearance to the protun v4.0.1 dependency train, including the two
Proton-registry crates the train newly brings in.

**Scope:**

- protun `v4.0.1` (tag object `4decc6211a9be61d488273b16f4658fa3c9583d0`,
  peeling to commit `4bdad7ae99b4f9247e944744857d7192f4abeebf`).
- pvpnclient 4.4.1 → `6.0.0`; muon held at `3.0.0` and
  proton-boringtun held at `4.9.0` (both already cleared).
- Train moves, already-cleared names at new versions:
  proton-os-interface 0.3.5 → 0.3.10, proton-pfff 0.13.2 → 0.13.3,
  proton-pfff-core 0.1.4 → 0.1.8, proton-pfff-module 0.8.11 → 0.8.12,
  proton-vpn-netstack 0.8.1 → 0.9.1, proton-vpn-rcrl 2.0.0 → 2.1.0.
- **New crates:** `proton-vpn-captive-portal-prober` 0.1.0 and
  `proton-vpn-socks-proxy` 0.2.2 (pulled in by pvpnclient 6.0.0).

**Evidence:**

- protun v4.0.1's GPLv3 `LICENSE` is byte-identical to the v3.0.5
  file the 2026-10-29 re-verification covered.
- The two new crates, like the rest of the train, publish no `license`
  manifest field and no bundled license file or text; they are
  cleared on the same basis as muon/pvpnclient (Proton's stated
  licensing of the train shipped with the GPLv3 protun source), not
  on bundled text.

**Effect:** `KNOWN_UNLICENSED` in `xtask/src/license.rs` grows
17 → 19 (the two new crates) and `PROTON_TRAIN` in `xtask/src/deps.rs`
grows 18 → 20 entries. The growth is this recorded owner decision,
not drift; the baseline rule (may not grow without a recorded
decision, must shrink when a crate gains a manifest license) is
unchanged. NFR-37's pre-release per-crate scan still applies.
