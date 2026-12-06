# ADR-0001: Single-Core Monorepo with Three First-Party Clients

- **Status:** Accepted; amended 2026-12-06 (client toolkits, see [Amendment](#amendment-2026-12-06-client-toolkits))
- **Date:** 2026-08-14
- **Decision owners:** Veilport maintainers
- **Related:** `docs/PRD-veilport.md`, `docs/official-parity.yaml`, `docs/connection-groups.yaml`, `docs/brand/README.md`

## Context

Veilport needs a headless automation interface, a rich terminal application, and a desktop application without creating three implementations of authentication, Proton API behavior, tunnel lifecycle, selection, profiles, or network policy. TUN, routing, DNS, nftables, split tunneling, and socket marking also require a privilege boundary that must survive any client exiting or crashing.

## Decision

Veilport will be developed and released from one monorepo. One `veilport-core` application service owns all product behavior and authoritative state. A thin privileged `veilport-daemon` hosts core and its Linux infrastructure adapters.

Three unprivileged first-party clients ship in v1:

1. `veilport`: Clap CLI and automation interface.
2. `veilport-tui`: fullscreen iocraft terminal application. *(Transition: the shipped TUI is still the Ratatui application until slice 6 replaces it.)*
3. `veilport-gui`: native iced desktop application with a StatusNotifierItem tray and XDG-portal desktop integration, and no webview. *(Transition: the shipped GUI is still the Tauri application with bundled local UI assets until slice 9 removes it.)*

All three clients use `veilport-client`, the shared typed SDK for commands, queries, prompts, events, protocol negotiation, reconnect, and full-state resynchronization. The iced GUI calls this SDK directly from Rust; until slice 9, the Tauri Rust shell remains a narrow bridge from an allowlisted webview command surface to it. An optional `veilport-credential-agent` is a fourth process but not a client: it is a same-UID, policy-free broker for opaque Secret Service/KWallet records so the root daemon never adopts an arbitrary desktop D-Bus session.

```text
CLI (clap) ─────────────┐
TUI (iocraft;           │
     Ratatui until s6) ─┼──> veilport-client ──> versioned Unix IPC ──> daemon ──> core
GUI (iced;              │                                                    │
     Tauri until s9) ───┘                                                    │
                                                                             ├── Muon
                                                                             ├── ProTUN
                                                                             ├── netlink/nftables/DNS
                                                                             ├── policy/NAT-PMP
                                                                             └── secure storage ──> optional same-UID credential agent
```

## Invariants

- Core is the only application state machine and behavior implementation, including connection-group registry and resolution.
- The daemon owns privileges and process lifecycle, not a second set of product rules.
- Clients never link ProTUN, Muon, core, network adapters, or secure storage.
- The credential agent never links ProTUN, Muon, core, or policy. It accepts only the root daemon by Unix peer credentials, operates only on its own process UID, and exposes bounded opaque load/store/delete requests for allowlisted record kinds; a request cannot name another UID or arbitrary keyring operation.
- Clients never manipulate TUN, routes, DNS, nftables, socket marks, cgroups, or NAT-PMP directly.
- Client-specific code is limited to presentation, input, accessibility, desktop/terminal lifecycle, and automation formatting.
- Equivalent operations from all clients create equivalent typed core requests and converge on the same state and errors.
- Clients consume the generated connection-group catalog through the shared SDK and never carry independent preset or regional country lists.
- Closing or crashing a client does not disconnect or mutate the VPN.
- The CLI and TUI remain installable and usable without a graphical session or any GUI toolkit (iced; Tauri until slice 9). After slice 9 no Veilport client depends on WebKit at all.
- One root Cargo workspace and `Cargo.lock` govern Rust builds. Any GUI package-manager lockfile is committed and frozen in CI.
- The host-global tunnel has one active owner UID. Account/profile data is namespaced by peer UID, and another user cannot inspect or mutate it without an explicit administrative transfer.
- systemd credentials are immutable provisioning input, not a writable credential backend and not a credential-migration target.
- A provisioned session may bootstrap an empty writable store only through an explicit, idempotent import; restart or rebuild never replays it over newer refreshed state.
- Per-UID configuration overlays are allowlisted requests validated by core and cannot change host-global, credential, refresh-budget, or administrator protection policy.

## Security Consequences

- The iced GUI has no webview, script engine, or remote content: it renders natively and calls `veilport-client` directly. Its desktop integration is limited to the SNI tray (`ksni`), its own `org.freedesktop.Application` single-instance name (`zbus`), the Settings and Background XDG portals (`ashpd`), and desktop notifications (`notify-rust`); it exposes no generic shell, filesystem, HTTP, or process bridge.
- Until slice 9 removes it, the Tauri webview loads bundled assets only, uses a restrictive CSP and minimum capability allowlist, and exposes no generic shell, filesystem, HTTP, process, or arbitrary IPC bridge.
- Secret input is short-lived, never persisted in browser storage or terminal history, and redacted from logs, notifications, errors, analytics, and crash reports.
- Because core and Muon run in the root daemon, root is inside the authentication trust boundary; the design promises bounded/zeroized exposure and no propagation, not that a secret consumed by core is hidden from root.
- IPC authenticates both peers, validates bounded frames, negotiates a supported schema version, enforces per-method UID/owner authorization, and rejects unsafe downgrades.
- Pinned dependency logs are filtered before formatting, and production dependency trace logging is disabled because audited Muon/`pvpnclient` versions contain secret-bearing events.
- `Connect and Go` and browser handoffs execute as the requesting unprivileged user. The daemon returns an action intent but never launches a user application as root.

## Delivery Consequences

- CLI, TUI, and GUI are all v1 release artifacts, not sequential product generations.
- Feature work begins in core and schemas, then adds presentation in all applicable clients in the same change.
- A generated capability matrix and shared conformance harness block release when any client has an unexplained feature gap.
- TUI and GUI may be developed incrementally, but v1 is not complete until all three satisfy the parity contract.

## Rejected Alternatives

- Independent client implementations: rejected because security and feature behavior would drift.
- Embedding core directly in every client: rejected because privileged state would be duplicated and client failure could affect tunnel ownership.
- Letting the root daemon join a user's desktop D-Bus session for keyring access: rejected because it crosses user/session boundaries and makes headless behavior ambiguous.
- Treating `LoadCredential=` as application-managed storage: rejected because systemd credentials are immutable for a service lifetime and are provisioned outside Veilport.
- Making NetworkManager or systemd-networkd the VPN owner: rejected because either would become a hard architectural dependency.
- Shipping GUI or TUI after v1: rejected because all three are first-class Veilport clients.

## Amendment 2026-12-06: Client Toolkits

- **Status:** Accepted
- **Date:** 2026-12-06
- **Supersedes:** the toolkit choices in the original Decision (Ratatui for the TUI, Tauri for the GUI). Everything else in this ADR stands.

### Decision

- **TUI:** `veilport-tui` moves from Ratatui to **iocraft 0.9** in fullscreen (alternate-screen) mode. The existing `nix::sigaction` terminal-restore handling stays, because iocraft restores the terminal on unwind only, not on SIGTERM.
- **GUI:** `veilport-gui` moves from Tauri/WebKit to upstream **iced 0.14** (features `tokio` and `svg`, default features off, no bundled fonts), running as an `iced::daemon` application so closing the window can leave a tray icon.
- **Desktop integration** (GUI only): tray through **ksni 0.3** (StatusNotifierItem plus dbusmenu); single instance through **zbus 6** (`org.freedesktop.Application`); theme following and Flatpak autostart through **ashpd** (Settings and Background portals); notifications through **notify-rust**. iced's `linux-theme-detection` feature is not used; the Settings portal is the one theme source.
- **Brand:** the redesigned clients follow `docs/brand/README.md`: Veilport's own name and logo, Proton design tokens reused with attribution, and the "unofficial client, not affiliated with Proton AG" notice.

### What Does Not Change

- The single core, the thin privileged daemon, the versioned Unix-socket IPC, and every invariant above.
- All three clients still reach the daemon only through `veilport-client`. The iced GUI calls the SDK directly from Rust, with no webview command bridge in between.
- The CLI and TUI stay installable and usable without a graphical session or any GUI toolkit. After the transition they are also free of WebKit entirely, and so is the GUI.
- CLI, TUI, and GUI remain v1 release artifacts under the same parity contract. In `docs/official-parity.yaml` the capability IDs are renamed `clients.iocraft-tui` and `clients.iced-gui`, and both stay `required` until the new clients exist and pass their tests.

### Reasons

- **Linux-native desktop behaviour.** A tray with close-to-tray, notifications, autostart, single instance, and theme following come from the freedesktop protocols directly (SNI, portals, D-Bus), not through a webview runtime's plug-ins.
- **Smaller attack surface.** No webview means no HTML/JS engine, CSP, or capability allowlist to keep correct, no frontend package-manager lockfile, and no WebKitGTK in the GUI's runtime closure.
- **One language.** The GUI is Rust end to end and shares types with the SDK, so there is no IPC serialisation layer between a webview and the Rust shell.
- **iced over the alternatives.** It was compared with Slint, Expo Exact, GTK4/Relm4, egui, and keeping Tauri. Exact was one month old with no release. Tauri keeps the webview this amendment removes. iced is MIT, published on crates.io (no git dependency), supports Wayland and X11, and has a usable `daemon` model for close-to-tray. iocraft (MIT OR Apache-2.0) was chosen for the TUI for its declarative component model and mock-terminal test harness.

### Accessibility Trade-off

Upstream iced has no AccessKit integration, so the iced GUI has no screen-reader (AT-SPI) support. The PRD §9.10 amendment keeps keyboard navigation, visible focus, scalable text, reduced motion, and redundant non-colour state signalling, and records screen-reader support as a tracked gap to close when upstream iced merges AccessKit. The pop-os accessibility fork was rejected: it is an MPL-2.0 git dependency that diverges from upstream. Until then, users who rely on a screen reader are served by the CLI, whose plain-text output works with terminal screen readers.

### Transition

The change lands as a stack of slices. Slice 2 (this amendment) changes documentation and gates only:

- `cargo xtask dep-graph` confines iocraft and crossterm to `apps/tui/`, and iced (including its `iced_*` sub-crates and its winit, wgpu, tiny-skia and cosmic-text renderer/windowing crates), ksni, ashpd, notify-rust, and directly declared zbus to `apps/gui/`. It keeps accepting Ratatui in `apps/tui/` (which slice 6 removes from the TUI) and Tauri/wry in `apps/gui/` until slice 9 drops them from the gates. All of these except zbus, plus `veilport-design-tokens`, count as frontend technology that core-side crates may not depend on.
- Slice 6 replaces the Ratatui TUI with iocraft. Slices 7 and 8 build the iced GUI and its desktop integration. Slice 9 removes Tauri, the webview UI assets, and the WebKit build dependencies, then drops the outgoing toolkits from the gates.
