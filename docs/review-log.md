# Review Log

Chronological triage of SDLC agent reviews. Each entry records what was
fixed immediately versus tracked for a later milestone, so nothing reviewed
silently disappears.

## 2026-08-14 — Milestone 1 (IPC trust surface, sec-auditor)

Reviewed at `e51ba21`: `crates/ipc`, `crates/client`, `crates/core/redact.rs`,
`crates/core/state.rs` against PRD 6.2–6.4/FR-127.

### Fixed for M1

| # | Severity | Finding | Fix |
| --- | --- | --- | --- |
| 1 | HIGH | Client verified socket *metadata* but never the connected peer; stat-then-connect TOCTOU allowed daemon impersonation on writable socket dirs | `IpcClient::connect_with_timeout` now checks `SO_PEERCRED` of the connected stream and requires a root daemon peer; stat checks kept as defense in depth |
| 2 | MEDIUM | `PROTONWIRE_DEV_UNSAFE_SOCKET=1` disabled client trust checks in release builds | Bypass honored only under `cfg!(debug_assertions)` in SDK, CLI, and TUI; release builds always verify |
| 3 | MEDIUM | Slow-reader sessions pinned writer threads forever (no write timeout), pre-hello idlers held threads indefinitely, unbounded session count | 10 s write timeout, 5 s hello deadline, 64-session cap with backlog drain, unsubscribe drop-guard |
| 4 | MEDIUM | `Connect` recorded `active_owner_uid` then returned `NotImplemented` → unprivileged UID squatting of the host-global owner slot | No state committed on failing paths; owner recording deferred to the M4 engine transition (cross-UID refusal keys off the real owner) |
| 5 | MEDIUM | No committed root `Cargo.lock` (FR-127A; supply-chain authority for the lockless ProTUN tag) | **Correction 2026-08-14:** the first attempt did NOT commit it — a developer-global gitignore silently excluded the file (commit `a3d4acd`'s message was wrong). Found independently by the compliance and doc reviews. Fixed properly: repo `.gitignore` gains `!Cargo.lock`, the file is force-added, and `cargo xtask dep-graph` now fails whenever the lockfile is untracked (red-green verified). CI enforces `--locked` |
| 7 | LOW | Client-controlled hello `name`/`version` logged unsanitized → log forging via newlines/ANSI | `ClientInfo::sanitized()` (control chars stripped, 64/32-char caps) applied server-side before storage/logging |
| 13a | LOW | `HelloAck` replied with server version above the client's requested one | Reply with `min(requested, PROTOCOL_VERSION)` |

### Tracked for later milestones

- **6** (bus eviction starves lagging clients with no signal): terminate
  evicted sessions deterministically — M2 when event volume becomes real.
- **8** (`verify_socket_trusted` symlink-following metadata, parent-only
  walk, no socket-mode check): M2 hardening sweep; the post-connect
  SO_PEERCRED check is the authoritative gate now.
- **9** (`GetState` exposes `active_owner_uid` to non-owners; PRD 6.3 wants
  redaction): M2 with per-UID namespacing; decide redaction shape then.
- **10** (redaction registry: FIFO eviction could be poisoned by 256 junk
  registrations once peer-supplied secrets exist; line-based scrubbing and
  `from_utf8_lossy` edge evasions): unreachable in M1 (no secret IPC field);
  **blocking requirement for M2**: never register peer-derived values in
  the global registry; add the canary test then (T-32).
- **11** (bind does not validate the socket directory; stale-probe TOCTOU
  in writable dev dirs): M2 with production unit hardening.
- **12** (frame desync after a mid-frame read timeout): session-owned
  decoder buffer — fine to defer while senders are local and prompt.
- **13b** (`next_event` surfaces read timeout as an error): revisit with
  the TUI event loop (M8).

## 2026-08-14 — Milestone 1 (test coverage, qa-engineer)

Reviewed at `e51ba21` + in-flight tree.

### Fixed for M1

- `SystemConfig::default()` derived `schema_version: 0` → statically red
  `defaults_validate`; the daemon's missing-file path returned an invalid
  document. Manual `Default` with `schema_version: 2`; `load()` validates
  defaults too.
- `InvalidParams` mapped to exit 1, contradicting PRD 9.8 (2) and the CLI
  grammar test. Now 2, with an exhaustive code→exit table test.
- `SystemConfig::load` untested → missing-file/invalid/valid tests.
- Negative config tests only asserted `is_err()` → specific-violation and
  multi-violation tests (dns/custom, jitter ceiling, credential source,
  transport, combined report).
- `authority_report()` omitted `server_selection.secure_core`.
- (With the sec-auditor batch) handshake negative paths, request timeout,
  stale/live socket recovery tests — see the IPC test additions.

### Tracked for later milestones

- Per-UID overlay *loader* + `$XDG_CONFIG_HOME` path: M2 with the overlay
  IPC (T-37's daemon-side revalidation lives there).
- Field-level authority granularity (report is section-level): T-37, M2.
- `xtask it --netns` runner envelope + shared test daemon fixture: M1.1/M2
  per the QA harness recommendation (invocation contract and skip
  semantics first, netns fixtures with M5).
- Daemon `exit 15` on config failure and the TUI panic-restore path remain
  verified by component tests + manual smoke; binary-level harness lands
  with the systemd unit work (M8).
- Dead-weight items removed: duplicate event-envelope test in the IPC
  client, no-op anchor-bomb assertion in the YAML guard.

## 2026-08-14 — Milestone 1 (structure review, refactorer)

Full sequenced plan delivered; triage below. Executed TDD-first (failing
test → implementation) once the remaining reviewer reports landed, so
file:line citations in those reports stayed valid during review.

### Accepted — execute in this order (behavior-preserving, each step
verified by the full suite + `cargo xtask all`)

1. **Security-check policy consolidation** (~1 h): the
   `cfg!(debug_assertions) && env == "1"` trust-bypass policy is written
   three times (SDK `connect_default`, `apps/cli`, `apps/tui`) and is
   security-relevant — drift risk. One pure `checks_for(flag, debug)` seam
   in `protonwire-client` with four-case unit tests (the pure seam exists
   because edition 2024 makes `set_var` `unsafe` and the workspace denies
   `unsafe_code`); apps stop naming `IpcSecurityChecks` entirely.
2. **Handshake characterization tests** (~1 h): pin the four
   `serve_messages` refusals (duplicate-hello, request-before-hello,
   unsupported-version, negotiated `min(client, server)`) before M2's
   protocol-negotiation work edits that function; QA asked for the same
   tests. Hello-timeout stays unpinned (5 s wall-clock test not worth it).
3. **Shared in-process test fixture** (~1-1.5 h): feature-gated
   `protonwire-ipc::test_util` (`test-util` feature, never in releases, no
   new dependencies — PRD 6.1 fixes the member list, so no fixture crate);
   replaces the copy-pasted `spawn_server` fixtures in `ipc` and `client`
   test modules before M2's conformance harness copies them a third time.
4. **`frontend-api/src/proto.rs` split** (hello/rpc/target, root re-exports
   byte-identical; `schema-gen --check` proves the wire schemas did not
   move) and **`store/src/config.rs` split** (config/{mod,schema,overlay}):
   mechanical, lower priority; step 5 skippable if the M2 branch cuts first.
5. Micro: fold the triple-repeated "unexpected result" `RpcError` in the
   SDK into one helper (rides with step 1).

### Explicitly not refactoring (with reasons)

- No `Session` type in the IPC server — the function decomposition is
  right; the gap was tests, not structure.
- No new fixture crate, no splits of frame/bus/authz/peer (48-124 lines,
  stable through M8), no `DaemonCore`/`DaemonHandler` reshaping (M4 gets
  better information first), no `VpnState: Display` unification, no clap
  in the TUI's two-flag parser.

### Behavior items surfaced (not refactors)

- `apps/cli/src/commands.rs` `daemon start` calls `std::process::exit(1)`
  inside dispatch, contradicting the module's own no-exit contract —
  fixed in this round as a defect (return the error; exit mapping already
  lives in `main`).
- TUI opens a fresh IPC session every 750 ms refresh instead of holding
  one and consuming the event stream — queued as an M2 design item with
  the resync flow, where the event loop gets designed properly.

## 2026-08-14 — Milestone 1 (compliance mapping + docs audit)

The compliance review (OWASP ASVS V4/V5/V14 at L2 intent + supply-chain
provenance) and the docs accuracy audit ran against `fd82514`. Both
independently found the untracked `Cargo.lock` (see the corrected finding
5 above) — fixed red-green with a new xtask rule. Verdict "M1 is not done"
is discharged by that fix plus the items below.

### Fixed in this round

- **Cargo.lock under version control** (compliance Gap 1, docs finding 1;
  HIGH): repo `.gitignore` negation overrides developer-global excludes;
  `xtask dep-graph` now requires the lockfile to be *tracked*, not merely
  present. CI `--locked`/audit jobs are reproducible from fresh clones.
- **Stale `rust-toolchain.toml` comment** (compliance Gap 7, docs finding
  2): claimed a 1.85 floor contradicted by everything else; rewritten to
  the verified 1.97 floor.
- **`cargo xtask` alias** (docs finding 3): added to `.cargo/config.toml`;
  the three crate-doc references now name a working command.
- **`cargo audit --file .cargo/audit.toml`** (compliance Gap 6): policy
  application explicit in CI.
- Docs accuracy sweep (docs findings 4-10): README status/toolchain/
  examples/stop-path, spike tokio/reqwest clarification, CLI header
  precision on `daemon start`, GUI CSP wording, packaging README records
  the SBOM/license/reproducibility deferral, and CONTRIBUTING.md added
  (gates, TDD, reviewer loop, lockfile rule, GUI prerequisites).

### Tracked (M1.1 unless noted)

- **Release guard** (compliance Gap 2): the license blocker is documented
  everywhere but nothing *fails* at tag time; add a tag-triggered failing
  workflow or an xtask `release-guard` keyed to a clearance marker before
  any tag exists.
- **License inventory** (Gap 3): 17 packages in the live tree carry no
  license field (not just the two named in COPYING.md — the full Proton
  registry set incl. `protun` itself); add a cargo-deny/xtask enumeration
  so engine upgrades cannot silently grow the blocked set. No GPL
  incompatibility exists today (MPL-2.0 crates are GPLv3-compatible).
- **SBOM/license/reproducibility skeletons** (Gap 4 = PRD M1 bullet,
  re-baselined to M1.1 and recorded in packaging/README.md).
- **State/config file permissions 0600** (Gap 5 → M2 with the credential
  store; head-start when `StateStore` grows secrets).
- **`nix` `signal` feature unused** (docs finding 11): kept deliberately
  for the M2 SIGTERM/stop-path work; tracked there.
- Open human questions from the review: GitHub branch/tag protection and
  required-check configuration (not inspectable from the repo); whether
  the rsa/Marvin acceptance gets a formal owner risk-acceptance record.

## 2026-08-14 — Milestone 1 (Rust review)

Full manual review at `fd82514` against the crate/app surface; the
reviewer's summary of solid ground is recorded in the commit discussion.

### Fixed (TDD where behavior is testable: red observed, then green)

- **#1 CRITICAL — session teardown deadlock**: `handle_session` joined the
  writer before unsubscribing, but the event forwarder holds a writer-sender
  clone and only ends when the bus sender closes — so every ended session
  leaked its bus slot and two threads, and `MAX_SESSIONS` (64) wedged the
  daemon permanently after 64 short-lived connections. Fix: unsubscribe
  before joining, with the teardown order documented in code. Regression
  test `ended_sessions_release_their_bus_slot` (was red for the full 10 s
  deadline; green in 1.8 s after the fix).
- **#2 HIGH — event ordering**: `set_vpn_state` allocated and published
  sequence numbers after releasing the state lock, allowing publish order
  to invert against `seq` order (breaking the resync contract). Fix:
  mutation + allocation + publication under one lock hold via a
  guard-proof `emit_locked`. Regression test: 4-thread stress asserting
  publish order is strictly non-decreasing in `seq`.
- **#3 HIGH — TUI terminal restore**: normal quit (`q`/Esc/Ctrl-C) never
  restored raw mode/alternate screen (ratatui's Drop only restores the
  cursor), contradicting FR-127F. Fix: `run` borrows the terminal;
  `main` restores on every exit path. (No automated red-green: needs a
  tty; IT-22/M8 covers the lifecycle test.)
- **#9 — stale-event rewind**: `next_event` delivered stale/duplicate
  sequence numbers and rewound the cursor, making the next genuine event
  look like a gap. Fix: skip-and-continue. Red-green test
  `stale_events_are_skipped_without_rewinding`.
- **#10 — hello version floor**: version 0 below the oldest supported
  protocol was acked instead of refused. Red-green test added.
- **#6 (partial) — NaN/negative balanced weights** passed validation (all
  NaN comparisons are false). Fixed with a finiteness/non-negativity
  check + red-green tests.
- **#7 — dead config fields**: `daemon.log_level` is now applied (config
  loads before tracing init; `--log-level` overrides; RUST_LOG still
  wins); the no-op `--state-file` flag is removed until state persistence
  lands in M2.
- **#12 — `process::exit` inside CLI dispatch** (`daemon start`):
  returns a typed error; red-green test `daemon_start_returns_error`.
- **#11 + nits**: HelloAck send failure now ends the session instead of
  hanging the client; session writer channel reuses
  `bus::SESSION_QUEUE_LEN`; tautological tests deleted (protocol TUN
  constants, net route tables, duplicate envelope-shape test in ipc);
  `FALLBACK_CARGO` developer-machine path replaced by `$CARGO_HOME`
  resolution; `secure-core` rejects trailing words (test added); TUI
  `--socket` errors on a missing value.

### Tracked

- **#4 + #5 — client transport poisoning and request deadline** (M1.1): a
  read timeout strands the response in the stream and poisons the
  transport with a misleading `Internal` code; `request` has no overall
  deadline. Redesign: distinct transport-fatal error mapped to exit 13
  plus a poisoned flag; deserves its own TDD unit.
- **#6 (remainder) — stringly-typed config fields** (M2, before overlays):
  `dns.policy`, `connection.protocol`, `ipv6.mode`, `writable_session_store`,
  split-rule actions, ranking names → enums or validated vocabularies.
- **#8 — TUI per-750 ms reconnect** (M2, already tracked with the event
  loop redesign).
- Wire-shape nit (`request.request` nesting): revisit before the protocol
  freezes for M2 — flattening later costs a major version.
- `frame.rs`: `Closed` vs `Truncated` distinction; single-buffer writes.
- `redact.rs`: registry lock on the hot logging path (snapshot if volume
  grows); `StateStore`: parent-dir fsync, `schema_version` check on load;
  store→frontend-api conversion could live in core; client identity
  naming; socket-group comment pointing at PRD 6.3 (M8 packaging).

## 2026-08-15 — M1.1 closeout (refactorer steps + compliance gaps)

### Refactorer steps 1-3 — DONE (TDD where testable)

- **Step 3**: single trust-check policy seam (`checks_for(flag, debug)`
  pure fn, full input space pinned by test written first; CLI and TUI no
  longer assemble the policy).
- **Step 1**: feature-gated `protonwire-ipc::test_util::TestServer`
  (bind/serve/stop-on-drop) replaces both copy-pasted fixtures; the
  never-stopped serve-thread bookkeeping died with them.
- **Step 2**: `serve_messages` pinned by six characterization tests
  (duplicate-hello, request-before-hello, version above/below bounds,
  negotiated min, teardown slot release).
- Step 4 (proto.rs split) and step 5 (config.rs split): deferred to when
  M2 growth forces them — mechanical, low value today.

### Rust-review #4+#5 (transport redesign) — DONE (TDD: red on both)

`IpcClient::request` now distinguishes `RequestError::Rpc` from
`RequestError::Transport`: timeouts, I/O failures, and desynchronization
poison the connection (stranded bytes make the stream unusable), later
calls fail fast with a reconnect instruction, requests carry an overall
deadline (event streams can no longer keep one alive), and the SDK maps
transport failures to exit 13 (daemon unavailable) instead of exit 1.

### Compliance gaps — DONE

- **Gap 2 (release guard)**: `cargo xtask release-guard` fails unless
  `docs/LICENSE-CLEARANCE.md` exists; `.github/workflows/release.yml`
  runs it on every `v*` tag — the license blocker is now enforced, not
  just documented.
- **Gap 3 (license inventory)**: `cargo xtask license-scan` enumerates
  the live unlicensed set from `cargo metadata` and fails on drift
  against the recorded 17-crate baseline (verified matching live); runs
  in `xtask all`, so engine upgrades cannot silently grow the blocked
  set.
- **Gap 4 (SBOM/reproducibility skeletons)**: honest `cargo xtask sbom`
  stub alongside capability-matrix; disposition recorded here and in
  packaging/README.md.

Remaining tracked: Gap 5 (0600 file modes, M2 with the credential
store), the rust-review M2 items above, and the two open human questions
(branch/tag protection; rsa/Marvin risk-acceptance record).

## 2026-08-15 — Devshell policy (standing rule)

Build and runtime tools now come exclusively from the repo-scoped
devshell (`shell.nix`, nixpkgs pinned to the revision carrying the
verified toolchain): rustc 1.97.1/cargo 1.97.0, rustfmt, clippy, gcc,
cargo-audit, git; `nix-shell --arg gui true` (or
`PROTONWIRE_GUI=1 direnv allow`, via the committed `.envrc`) adds the
webkit2gtk stack so `protonwire-gui` compiles locally too — with it, the
Tauri shell's missing webview runtime feature (`wry`) was found and
fixed locally instead of through a 16-minute CI round-trip. No
system-wide Rust installation is used — the machine's rustup was removed
entirely at the owner's direction (`rustup self uninstall`; 5.7 GB
reclaimed), and the session's earlier ad-hoc `nix shell nixpkgs#gcc`
wrappers are retired.

A flake-based devshell is deliberately NOT shipped: this repository uses
git's reftable ref storage, which Nix's libgit2 (flake `git+file`
fetching) cannot read — every available git here (system and nixpkgs,
all 2.55) predates `git refstorage migrate`. Classic `nix-shell` never
touches git, so `shell.nix` works today; the flake lands with the M8
packaging work once nixpkgs/nix catch up.

## 2026-08-15 — Codex PR review (PR #3)

The Codex bot reviewed PR #3 with 15 inline findings (2x P1, 13x P2).
All 15 were accepted as genuine defects after verification — each maps
to a fix commit with red-first TDD evidence in its message (read them
with `git log origin/feat/m1-foundation..HEAD --format=full`). The two
transport P2s share one commit (same request/response path), and the
redact commit also carries the stale-socket classification.

| # | Sev | Finding (anchor) | Verdict | Commit |
|---|-----|------------------|---------|--------|
| 1 | P1 | Keep lagging sessions subscribed after a full queue (`crates/ipc/src/bus.rs:48`) | Fixed @ 3173f64 | retain-on-Full, drop only on Disconnected; red: `lagging_session_stays_subscribed_and_receives_later_events` |
| 2 | P1 | Reserve a session slot before spawning the worker (`crates/ipc/src/server.rs:112`) | Fixed @ b411595 | atomic `try_reserve_session` before spawn + drop-guard; red: 192-connection burst measured 69 live sessions vs the 64 cap |
| 3 | P1 | Pass Cargo.lock rather than the audit policy to `--file` (`.github/workflows/ci.yml:78`) | Fixed @ c932bf2 | plain `cargo audit` from the root; before/after evidence in the message (0 vs 760 crate dependencies scanned) |
| 4 | P2 | Apply `daemon.socket_path` before binding (`apps/daemon/src/main.rs:76`) | Fixed @ 63ab27b | pure `resolve_bind_location` (--socket-dir > config > default); red: precedence test did not compile |
| 5 | P2 | Preserve partial frame bytes across polling timeouts (`crates/ipc/src/frame.rs:72`) | Fixed @ 0e601cf | stateful `FrameReader` retains prefix/payload progress; red: 3-byte prefix + 750 ms stall desynced the session |
| 6 | P2 | Let explicit socket flags override the environment (`crates/client/src/lib.rs:301`) | Fixed @ 41dbe70 | pure `resolve_socket_path` (Some(path) > env > default); red: precedence test did not compile |
| 7 | P2 | Parse connect options after target words (`apps/cli/src/commands.rs:36`) | Fixed @ 468b3a0 | dropped `trailing_var_arg` from Connect/Select; red: `connect country GB --by latency` landed `--by` in `target` |
| 8 | P2 | Restore the terminal when setup fails partway (`apps/tui/src/main.rs:99`) | Fixed @ 3b2503d | per-step rollback (raw mode, alternate screen, Terminal); no test — needs a real tty, defensive fix per the standing exception |
| 9 | P2 | Bound each response read by the remaining deadline (`crates/ipc/src/client.rs:242`) | Fixed @ 6d00e20 | every read gets `deadline.saturating_duration_since(now)`; red: ~1.4 s elapsed against a 1 s timeout |
| 10 | P2 | Fail event reads fast after the transport is poisoned (`crates/ipc/src/client.rs:275`) | Fixed @ 6d00e20 (same commit as #9) | `next_event` now checks `poisoned` first; red: it returned the stranded late response |
| 11 | P2 | Preserve a live socket on inconclusive connect errors (`crates/ipc/src/server.rs:150`) | Fixed @ e610265 | `authorizes_unlink` accepts only `ECONNREFUSED`; inconclusive errors abort startup; red: `only_connection_refused_authorizes_unlinking_a_stale_socket` |
| 12 | P2 | Keep active secrets registered for redaction (`crates/core/src/redact.rs:43`) | Fixed @ e610265 (same commit as #11) | Weak-reference registry, no cap; red: anchor secret still scrubbable after 320 churned registrations |
| 13 | P2 | Give concurrent state saves unique temporary files (`crates/store/src/state.rs:97`) | Fixed @ 4e40fec | per-save atomic counter in the temp name; red: 8x25 concurrent saves panicked on the shared inode |
| 14 | P2 | Reject obsolete files in the generated schema directory (`xtask/src/schema_gen.rs:56`) | Fixed @ 1ce17e6 | `check_dir` reports `.json` files outside `root_schemas()`; red: obsolete file passed `--check` silently |
| 15 | P2 | Scan the root workspace dependency versions (`xtask/src/deps.rs:130`) | Fixed @ 769e4d7 | `wildcard_versions` walks `[workspace]->dependencies`; `run()` scans the root `Cargo.toml`; red: root wildcard passed unseen |

No findings were rejected and none deferred: every item was either a
demonstrable correctness bug (1, 2, 4, 5, 6, 7, 9, 10, 11, 12, 13), a
gate that protected nothing (3, 14, 15), or a broken terminal-lifecycle
guarantee (8). Full per-finding rationale and test names live in the
commit messages; the consolidated verdict comment is posted on PR #3.

## 2026-08-15 — Codex PR review round 2 (PR #3)

The Codex bot posted 8 further inline findings on `62a64d7` (after the
round-1 set was fully fixed). Each was verified against the code before
acceptance; 7 were genuine and fixed red-first, 1 was rejected with
remote evidence. Red/green evidence lives in the commit messages.

| # | Sev | Finding (anchor) | Verdict | Commit |
|---|-----|------------------|---------|--------|
| 1 | P2 | Pair the resync snapshot with its sequence (`crates/client/src/lib.rs:240`) | Fixed @ 3c2e37f | additive-optional `DaemonState.latest_event_seq` (stamped under the emitter lock in core); the SDK advances its cursor to the snapshot's sequence. **Correction 2026-08-15 (round 3):** the original framing here — "and drops covered buffered events" — overstated what the test pins: `resync_snapshot_advances_the_cursor_to_its_own_sequence` proves events 3/4 are not *delivered* after the snapshot, but that suppression is equally delivered by the stale-skip path, so the test survived with `discard_events_through` removed entirely (QA mutation round). The discard call is now pinned directly (`discard_events_through_bounds_the_pending_queue`, commit 7748fc2) |
| 2 | P2 | Enforce the hello deadline during frame reads (`crates/ipc/src/server.rs:272`) | Fixed @ 034f291 | `FrameReader::read_msg_within` checks a codec-level deadline before every read — a steady dribble (one byte per sub-250 ms interval) keeps socket reads succeeding forever; red: `hello_deadline_holds_against_a_steady_byte_dribble` (7 s read expired with WouldBlock, 2 s past the 5 s deadline, server never disconnected) |
| 3 | P2 | Run push CI on the actual main branch (`.github/workflows/ci.yml:5`) | Rejected | the premise is false: the remote's only branch IS `master` (`git ls-remote --symref origin HEAD` → `ref: refs/heads/master`; `ls-remote --heads` lists no `main`; GitHub API `default_branch` = `master`), so the filter already targets the integration branch |
| 4 | P2 | Flush the shutdown acknowledgement before stopping (`apps/daemon/src/lib.rs:76`) | Fixed @ 9bcdb57 | `serve()` joins every session worker before returning (session teardown already joins the writer after unsubscribe), so main's exit cannot beat the ack flush; red: `serve_returns_only_after_sessions_flushed_their_final_responses` (serve() returned at ~250 ms with `active_sessions() == 1` and the ack unqueued) |
| 5 | P2 | Reject statuses outside the fixed manifest vocabulary (`xtask/src/manifest.rs:159`) | Fixed @ 54f20c3 | `status_definitions` must equal `REQUIRED_STATUSES` exactly — missing AND unknown keys are violations; red: `status_definitions_must_match_the_frozen_vocabulary_exactly` (a `waived` definition, with and without a capability using it, passed) |
| 6 | P2 | Compare recorded package checksums to the pinned values (`xtask/src/manifest.rs:215`) | Fixed @ c454af6 | manifest-validate parses the committed Cargo.lock (toml) and requires the muon 2.6.1 / pvpnclient 3.0.3 digests to EQUAL the lockfile checksums; missing lock entries fail rather than pass vacuously; red: `upstream_checksums_must_match_the_lockfile` (a well-formed but wrong digest passed) |
| 7 | P2 | Bound request writes by the request deadline (`crates/ipc/src/client.rs:231`) | Fixed @ 1670afe | connect/set_timeout set the write ceiling alongside the read ceiling; `request()` applies the remaining deadline to the write (zero-remainder guarded) and poisons on expiry; red: `request_write_is_bounded_by_the_deadline` (request() never returned within 2 s against a non-reading peer) |
| 8 | P2 | Prevent frontends from depending directly on IPC (`xtask/src/deps.rs:24`) | Fixed @ 068ac3a | separate `FRONTEND_APPS` class forbids the cli/tui/gui → protonwire-ipc edge while `protonwire-client` keeps its exemption (why the edge could not live in `DEEP_DEPS`); red: `frontends_cannot_depend_on_ipc_directly` (the edge passed unseen) |

One finding rejected with evidence (#3): every other item was a
demonstrable defect — four wire/lifecycle correctness bugs (1, 2, 4, 7)
and three gates that protected nothing (5, 6, 8). A follow-up style
commit (`4a93fd2`) reattached two round-1 doc comments the new test
insertions had split (caught by the clippy gate before push).

## 2026-08-15 — Consolidated round 3 (rust-reviewer + sec-auditor + qa-engineer)

The three reports converged on one fix round; every item landed TDD-first
with mutation-verified reds where the pin targets an existing behavior.
Commit messages carry the full evidence.

| Item | Verdict | Commit |
| --- | --- | --- |
| A — bound the serve() drain (SO_SNDTIMEO is per-syscall, not per-join) | Fixed | 16c9df2 (DRAIN_CEILING = 3x WRITE_TIMEOUT; stragglers force-disconnected via a weak socket handle and detached) |
| B — client-side dribble defense + partial-frame resume in handshake/next_event | Fixed | 0469046 (`read_msg_within` deadlines; next_event now bounded by self.timeout — expiry means "no event yet", callers re-poll) |
| C — dead request-local write re-arms dropped; zero-budget guard kept with rationale | Fixed | 6a54f01 |
| D — host-independent deaf-peer write fixture (SO_RCVBUF pinned to 4 KiB) | Fixed | 6a54f01 |
| E — FRONTEND_APPS/CLIENT_SIDE drift pinned by test | Fixed | 9a12827 |
| F — DaemonState version-bump doc corrected (additive-optional needs no bump) | Fixed | 63efb11 |
| G1-G7 — QA mutation gaps (legacy-None resync, stamp coherence, discard unit, max branch, pvpnclient tamper symmetry, zero-budget guard, multi-session drain) | Fixed | 7748fc2 (G1-G4), 6a54f01 (G6), cdbb74e (G5), 16c9df2 (G7) |
| H — injectable HELLO_DEADLINE, 10x faster dribble fixture | Fixed | 1a7b14f (plumbing landed with A) |
| I — lockfile map keyed (name, version) silently overwrote duplicates | Fixed | cdbb74e (duplicates rejected at parse) |

### Accepted risks

- **Post-hello dribble (server side) is deliberately unbounded** (carried
  from round 2's design): once a session completes the handshake, its
  reads may take as long as the client needs between requests — a live
  session trickling bytes forever is indistinguishable from a slow one.
  The exposure is bounded by the 64-session cap (`MAX_SESSIONS`): a
  dribbler holds one reserved slot, not a thread per byte. The shutdown
  path is no longer hostage to it: item A's DRAIN_CEILING force-closes
  stragglers at stop time.
- **G2's specific mutation is un-killable deterministically** (analysis in
  `snapshot_stamp_waits_for_an_inflight_publication`): because
  `emit_locked` allocates the sequence under the same lock that guards
  the fields, a stamp read moved outside the lock can only ever lag the
  fields — never lead them — and the field reads force `state()` to
  serialize with the emitter regardless. The test pins the serialization
  contract; both mutated read placements were run and stayed green.

### Red-evidence nuances for future rounds

Two shapes of "red" showed up this round that future commit messages
should keep honest about (per QA's evidence audit):

1. **Compile-failure reds** (the test cannot be built against the
   pre-fix API): state "red with plumbing kept, \<behavior\> removed" —
   land the inert plumbing first, then observe the behavioral red. Used
   for items A/E.
2. **Kernel-dependent reds** (the mutation's failure mode varies by
   kernel): record the mode actually observed, not the scariest one.
   G6 with the guard removed failed FAST at 0.02 s on the
   message-content assert — this kernel's sub-µs SO_SNDTIMEO yields an
   immediate EAGAIN, so the unguarded write fails promptly with a
   "write failed" wording (a fast wrong result, not a hang). A HANG is
   the possibility on kernels that round the zero-duration timeout to
   blocking ("block forever" on Linux), and G6's watchdog assert ('a
   zero write budget hung the request') exists to catch that mode. A
   test that merely times out in CI proves nothing without the message.
3. **Pinning tests for existing behavior** (G-series): the pre-fix code
   is green by definition, so the red must be demonstrated against the
   named mutation and the commit must say which mutation was run.

## 2026-08-15 — Round-3 closure (final fix pass)

Both reviewers PASSed the round-3 batch; this closing hygiene pass
landed their five remaining items:

1. **request-path codec deadline** (Medium, both reviewers): the
   request loop's read is now `read_msg_within(deadline)` — the last
   per-syscall-only bound on the client side, closing the same dribble
   gap round 3 fixed for handshake/next_event. Red-first: a daemon
   dribbling the response frame pinned `request()` past its deadline
   (watchdog fired at 2.00 s); green at 0.30 s after the fix.
2. `server.rs`: the finished-session drain branch now joins the handle
   (`session.join.join()`) instead of the no-op place expression.
3. `server.rs`: `DRAIN_CEILING` is `WRITE_TIMEOUT.saturating_mul(3)` —
   no truncation to a zero ceiling for a sub-second `WRITE_TIMEOUT`.
4. G6 red-evidence narrative corrected (test comment + the
   red-evidence nuances above): the observed red is a fast
   wrong-result (immediate EAGAIN); the hang is the kernel-dependent
   possibility.
5. rustdoc: private-const intra-doc links converted to plain code
   spans; `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps
   --document-private-items` is clean.

Remaining Track items (informational):

- **Abandoned-drain bus-slot release**: a session detached past
  DRAIN_CEILING still releases its bus slot via its own drop-guard —
  but if `serve()` were ever reused for a second run, an abandoned
  straggler from the first run could outlive its slot accounting.
  Today `serve()` runs once per process, so this is unreachable.
- **JoinHandle retention**: detached stragglers' handles are dropped,
  so a panic in an abandoned worker is silent (the catch_unwind log
  line never runs for it).
- **Lockfile strictness vs Cargo's keying**: our duplicate check keys
  on (name, version) alone, which is stricter than Cargo's
  (name, version, source) — a legitimate multi-source duplicate would
  be rejected. No such package exists in the current tree.

## 2026-08-15 — Codex PR review round 4 (PR #3)

Two further Codex passes on `1912fca` (5 findings at 15:14Z, 3 at
17:14Z — the raw-API "re-posts" of round-1/2 anchors were the REST
listing's original comments at their original commit ids; GraphQL
ground truth showed no duplicate threads). 7 accepted as genuine and
fixed red-first; 1 rejected on pinned-framework evidence. All 8 were
answered in-thread and resolved.

| Finding (anchor) | Verdict | Commit |
|------------------|---------|--------|
| Reap completed session workers (`server.rs`) — P1; the TUI reconnects every 750 ms, ~115k retained handles/day | Fixed @ 5ada8ea | `reap_finished` at the top of the accept loop; drain semantics unchanged (`reap_finished_joins_and_removes_ended_workers`) |
| Queue the hello ack before forwarding events (`server.rs`) — P2; a pre-hello publish reached the wire before `HelloAck` and clients rejected the session | Fixed @ cf0b81d | event forwarder gated on a channel opened only after the ack is queued (writer FIFO ⇒ ack first); pre-hello exits drop the gate and end the forwarder (`hello_ack_is_the_first_frame_even_under_pre_hello_events`) |
| Chown the production socket to the client group (`server.rs`) — P1; root daemon left the socket root:root 0o660, EACCES for every unprivileged client (PRD 6.3) | Fixed @ 6b2ca35 | `daemon.socket_group` (system authority, unset = no chown) + `bind_with_group` fail-loud on an unknown group; root-gated foreign-group test (`bind_with_group_chowns_to_a_real_group_when_root`) |
| CSP blocks the dashboard inline script (`tauri.conf.json`) — P1 | Rejected | premise false for Tauri-served assets: tauri-codegen 2.6.3 (`context.rs:47-66`) hashes every inline `script:not(:empty)` of frontendDist HTML, and tauri 2.11.5 (`manager/mod.rs:86-94, 126-153`) creates `script-src` with `'self'` + those hashes because `dangerousDisableAssetCspModification` defaults to enabled (we do not disable it). frontend-reviewer concurred |
| Enforce GPL-3 dependency compatibility in license-scan (`license.rs`) — P2; any nonempty license string passed, NFR-35 unenforced | Fixed @ e53fc40 | recursive-descent SPDX classifier: `/` ⇒ OR, OR=any branch, AND=all, `WITH` limited to LLVM-exception, unknown tokens fail loud (`gpl2_only_is_incompatible` and the classifier suite) |
| Redact longer overlapping secrets before substrings (`redact.rs`) — P2; registration-order replacement disclosed the longer secret's residue | Fixed @ a28a800 | live secrets sorted longest-first before replacement (`overlapping_secrets_redact_longest_first`) |
| Model `servers refresh` as the documented subcommand (`commands.rs`) — P2; PRD 9.4 grammar died in clap debug asserts before reaching the milestone-2 refusal | Fixed @ 5a733f7 | `ServersSub::Refresh { --yes }`; parse + refusal tests (`servers_refresh_parses_as_documented_subcommand`) |
| Pin the canonical group ID set (`groups.rs`) — P2; count-only check let renames through | Fixed @ f267beb | `EXPECTED_GROUP_IDS: [&str; EXPECTED_GROUP_COUNT]` set-equality check, mirroring the regions pin (`renamed_group_id_violates`) |

Process notes:

- **Batch integrity disclosure**: 5a733f7 folded a test-fixture hunk in
  `xtask/src/groups.rs` (canonical IDs replacing synthetic
  `proton:g{i}` in `good_groups_yaml()` — a dependency of f267beb's
  set check) alongside its CLI work. Test-fixture-only, benign; kept
  as history rather than rewritten.
- **Host quirk (WO-7 test)**: this machine's user namespace rejects
  chown to supplementary gids (EINVAL), so the unprivileged test
  injects the process's primary gid (a legal owner chgrp) to exercise
  the real chown path; the foreign-group stat assertion lives in the
  root-gated test and skips as non-root.
- **M8 advisories from the CSP rejection** (frontend-reviewer): (1)
  Tauri's runtime style-src nonce injection means a nonce-source makes
  engines ignore `'unsafe-inline'` — keep styling in the stylesheet,
  or disable style-src modification, if inline style attributes are
  ever wanted; (2) the compile-time script hashes follow frontendDist
  output — any post-codegen HTML rewriting would invalidate them (we
  register none today).

### Round-4 required-reviewer verdicts and track items

**ZhFMP (socket group, 6b2ca35) — sec-auditor PASS, no must-fix.**
Verified: mode-then-chown ordering safe (permissions widen
monotonically to the steady state); unknown group fails loud with no
silent root:root fallback; `chown(None, Some(gid))` preserves root
ownership so both client gates hold; `daemon.socket_group` is
system-authority-only (overlay cannot express it); NSS/name-confusion
ruled out (root-managed config, exact-name match, NUL names fail at
lookup); runtime dir root:root 0755 satisfies non-replaceability and
traverse-needs. Four Low track items (M2 hardening, non-blocking):

- (a) Pre-existing bind→chmod umask window: a umask guard at bind
  closes it; folds into tracked item 11's M2 hardening.
- (b) `create_dir_all` does not pin 0755 — set_permissions explicitly
  or fail-loud verify the mode.
- (c) The root-gated foreign-group test silently skips on non-root
  hosts — add a skip notice and assert uid stays 0 in the same test.
- (d) Untested enforcement interplay: member-can-connect /
  non-member-EACCES, plus a strict-mode client accepting a root:<grp>
  socket (root-gated arm).

**ZhFMR (license gate, e53fc40) — compliance-reviewer PASS, zero
allowlist corrections.** Every entry verified GPL-3.0-or-later
compatible, including the load-bearing orderings: GPL-2.0-or-later is
allowlisted before the incompatible-prefix branch; plain MPL-2.0
passes while MPL-2.0-no-copyleft-exception correctly falls to
Unrecognized. Four track items:

1. When `docs/LICENSE-CLEARANCE.md` is created, embed the license-scan
   output (743 classified packages, allowlist, commit) as clearance
   evidence; carry per-package verdicts in the M8 SBOM.
2. Compose `license::run` into `release_guard` so `v*` tags re-verify
   compatibility, not just marker existence.
3. Optional allowlist annotations: CC0 as waiver-fallback, CDLA as a
   data license, MPL-2.0 variant scoping.
4. Optional choose-the-compatible-branch semantics for
   Compatible-OR-Unrecognized expressions.

rust-reviewer and qa-engineer batch verdicts pending; any adverse
finding reopens the affected thread and re-enters the fix loop.

## 2026-08-15 — QA test-effectiveness round on the round-4 batch

qa-engineer's mutation audit of the round-4 tests: 3 High, 2 Medium,
2 Low — all test-effectiveness/process; the production code itself had
passed rust-reviewer, sec-auditor, and compliance-reviewer. Every
finding was accepted; six test commits landed (9f488c8..13d82a2).

| # | Finding | Disposition | Commit |
|---|---------|-------------|--------|
| F1 | `bind_with_group_applies_the_resolved_gid` was tautological (fresh-socket gid == process egid, so the assert held with the chown deleted — qa proved it); the only real gid-change assert never runs in CI | Fixed @ e8ac83b | chown injectable beside the resolver; `chown_seam_receives_the_resolved_gid` records the hand-off (path, name, RESOLVED gid, exactly once); resolver-Err/None arms now panic if chown runs; root-gated test skips under a user namespace with a notice and asserts uid stays 0 |
| F2 | The classifier could be disconnected from `run()` with everything green (constant-Compatible passed all 14 tests and CI) — the NFR-35 red was unproducible | Fixed @ 338bdcc | `scan_licenses` extracted; `scan_licenses_flags_gpl2_only` fails under the constant-Compatible mutation; `mixed_and_or_binds_tighter` kills the OR/AND swap (all prior mixed tests used parens); allowlist length pinned to 21; rot-guard comment on the real-tree vectors |
| F3 | `renamed_group_id_violates` was planted in 5a733f7 while its pin landed two commits later (f267beb), leaving **5a733f7, 5ada8ea, cf0b81d individually red** at their own trees (qa verified); 5a733f7's message claimed only the cli suite passed; 5ada8ea half-disclosed the cross-stream contamination | Process note (below) | history is pushed and stays; no code change |
| F4 | Deleting the `reap_finished` call passed the whole suite (only `-D warnings` caught full removal; partial wiring slipped silently) | Fixed @ 606d2b6 | `serve_observed` reports cumulative `ReapStats` after every reap; `accept_loop_reaps_ended_workers` drives real connect/disconnect cycles — the call-deletion mutation now fails it alone (watchdog red) |
| F5 | Hello-gate test: green-side regressions hung the suite (no read timeout); red side relied on a 100 ms sleep heuristic | Fixed @ 13d82a2 | 5 s read timeout + punctual-arrival assert; deterministic POLLIN readability poll replaces the sleep — a gate-open mutation fails in ~10 ms reporting the leaked frame verbatim; the green path has no sleep |
| F6 | `canonical_id_set_length_matches_expected_count` was provably always-true (the array type pins the length) | Fixed @ 86f7d9a | replaced with namespace + uniqueness validation of the canonical IDs (what the type does not pin) |
| F7 | The overlap-scrub test pinned the instance, not the property (reverse-registration mutation survived) | Fixed @ 9e0e5e7 | reverse-registration arm (long-then-short) added — a plain `reverse()` in place of the sort now leaks and fails |
| F8 | (1) both group-lookup error texts unmapped; (2) daemon 3-line `socket_group` pass-through untested | (1) folded into e8ac83b; (2) accepted residual (below) | — |

### F3 — bisect hazard disclosure

Three pushed commits in the round-4 batch are individually red:
**5a733f7** and **5ada8ea** and **cf0b81d**. Cause: the
`renamed_group_id_violates` red test and the canonical-ID fixture edit
for WO-2 were staged inside the WO-3 (cli) commit while WO-2's
EXPECTED_GROUP_IDS check landed two commits later (f267beb) —
cross-stream fixture staging in a concurrently-implemented batch.
`git bisect` across 5a733f7..cf0b81d will stop on these. Rules for
future rounds: **a red test ships in the SAME commit as the fix that
turns it green, never an unrelated stream's commit**; concurrent
implementers stage by explicit paths and gate in isolation (the
xtask implementer's temp-worktree gate during this QA round is the
pattern to keep).

### Accepted residual

The daemon's three-line `config_socket_group` pass-through
(main.rs: config → `bind_with_group`) is untested end-to-end: both
ends (the config field, the bind seam) are tested and the wiring is
type-checked, but no test drives `main` itself. Covered when the M2
daemon/systemd-unit integration test lands.

Mutation acceptance bar (qa re-verification): each named mutation —
chown deletion, constant-Compatible, OR/AND swap, reap-call deletion,
gate-open, reverse-registration, dead-length assert — must FAIL the
new tests. `Cargo.toml`: nix gained the `poll` feature for WO-R4's
readability poll (existing dependency, no version change, lockfile
untouched).

### Reviewer verdicts and acceptance record (closing)

- **compliance-reviewer**: PASS at both levels (classifier + scan seam);
  zero allowlist corrections; mutations M2a (constant-Compatible) and
  M2b (OR/AND swap) confirmed killed by `scan_licenses_flags_gpl2_only`
  and `mixed_and_or_binds_tighter` respectively.
- **sec-auditor**: PASS on the WO-R1 seam (re-verdict scoped to the
  test surface; the production-code PASS stands).
- **rust-reviewer**: FAIL→fixed @ a368775. The High: the root-gated
  test's user-namespace heuristic false-negatives in keep-id-shaped
  sandboxes (userns + pidns — the container init shares the user
  namespace, so `/proc/self/ns/user` vs `/proc/1/ns/user` compares
  equal), making the "gate is broken" canary panic for a plain
  non-root run. Reproduced red with the reviewer's exact
  `unshare --user --map-current-user --fork --pid --mount-proc` repro;
  fixed skip-first (non-root NOTICE-skip before the userns gate, canary
  removed); repro green (skip + NOTICE). qa independently recommended
  the same shape while verifying at 13d82a2 in a worktree — converged.
  Two Lows + one nit rode along in a368775 (distinct panic for a
  leaked non-Event frame; shadowed Mutex import dropped).
- **qa-engineer**: acceptance bar MET. All 7 named mutations killed by
  their intended tests as sole/designated failures; deterministic reds
  re-verified under 2-CPU pinning 3×; the hello gate red fires in
  ~0.01 s with no hang, reporting the leaked frame verbatim; the
  proactive probes M4b (non-cumulative counter) and M4c (never-called
  observer) are also killed. qa's item 2 (root-gate assert would fail
  stock non-root CI) was resolved by a368775 before its report landed.

Track items (recorded, not built):

1. Rootful-CI canary: enforce the real-chown arm's root precondition
   via an explicit env var on a rootful runner (the in-test canary
   assert died with the skip-first fix).
2. `ReapStats` fields are `allow(dead_code)` outside tests — consume
   the snapshot with `tracing::trace!` in `serve_observed` instead of
   the attribute.
3. The `serve` → `serve_with` → `serve_observed` delegation chain is
   unpinned; a doc-comment note on the chain suffices.
4. The userns/root skip NOTICEs are invisible under bare `cargo test`
   (libtest captures per-test output); surface via `--nocapture` or a
   test-runner notice mechanism.

## 2026-08-16 — Codex PR review round 5 (PR #3)

Four findings on the round-4 close (00:20Z). All four verified genuine
and fixed; one rejection-side kernel observation came out of V1's
test work and is recorded below. Each fix landed red-first; V1 was
champion-landed under explicit blessing with a documented test
deviation.

| Finding (anchor) | Verdict | Commit |
|------------------|---------|--------|
| Close the session when its writer fails (`server.rs`) — P1; a held-open client kept its slot forever after any writer exit; x64 wedged MAX_SESSIONS | Fixed @ 842c0c1 | writer-loop exit now `shutdown(Shutdown::Both)` — clones share one socket, so the dispatcher's read fails and the normal teardown runs (`writer_failure_tears_down_the_session`, toggle red 10.02 s / green 0.25 s) |
| Refuse connect modifiers instead of discarding them (`commands.rs`) — P2; `--dry-run` would build a real tunnel once Connect lands | Fixed @ ee1ef8d | typed per-modifier refusal with planned milestone (`--by`/`--dry-run` M3, `--protocol` M4); `--json` stays presentation-only (`connect_modifier_flags_are_refused_with_their_milestones`) |
| Validate every canonical group target (`groups.rs`) — P2; absent targets and every kind but fastest-in-region escaped validation | Fixed @ 65c56fc | every group must carry a target; `ALLOWED_TARGET_KINDS` vocabulary plus a per-canonical-group `EXPECTED_GROUP_TARGET_KINDS` map pins each id's selection semantics; fastest-in-region still requires a primary region (fixture-backed red tests) |
| Propagate configuration metadata errors (`config.rs`) — P2; `exists()` read EACCES as absence and handed the daemon silent defaults | Fixed @ 66fb598 | direct `fs::read`: only `NotFound` yields defaults, every other I/O error is a hard `ConfigLoadError::Io` naming path and source (unreadable-parent red test; missing-file-yields-defaults unchanged) |

### V1 test deviation (approved)

The finding's literal trigger — a blocked write dying at the 10 s
SO_SNDTIMEO ceiling — does not fire on this kernel. The pin therefore
uses a deterministic writer failure (a 2 MiB pong beyond
MAX_FRAME_LEN), which exercises the same invariant: writer-loop exit
⇒ shared-socket shutdown ⇒ dispatcher read fails ⇒ teardown.

### Track item: SO_SNDTIMEO does not interrupt steady-state blocked AF_UNIX sends here

Instrumented evidence from V1's test work: a server-side send of a
0.9 MiB frame to a client whose `SO_RCVBUF` is 4 KiB and which never
reads **outlasted a 20 s window with a 10 s `set_write_timeout` set**
— the blocked send was never interrupted; teardown only occurred when
the test's unwind closed the client side (ECONNRESET). Scope: the
shutdown drain is still bounded (DRAIN_CEILING force-closes
stragglers), and 842c0c1 recovers the session whenever the writer
does exit; the residual exposure is a writer blocked forever by a
never-reading peer — session-level, bounded by MAX_SESSIONS, and it
contradicts WRITE_TIMEOUT's doc comment on this kernel. Candidate
fix if escalated in a later round: a writer-side deadline watchdog
(a fan-out variant of `read_msg_within`). Not built now.

### Round-5 reviewer verdicts and follow-up lane (close-out)

- **rust-reviewer**: PASS on all four fixes — the shutdown ordering
  provably preserves the flush guarantee, the clone-sharing primitive is
  correct, no live-session false teardown, the CLI gate is the only
  dispatch route, and the store taxonomy is clean. Its mutation-sanity
  table drove five follow-ups, all landed:
  - FU-1 @ fbd2c44 — kind-swap-for-another-valid-kind red test (the
    per-id kind pin's only exposure).
  - FU-2 @ 2ed831b — semantic target fields: all six catalog fields
    deserialized, per-kind requirements (fastest-in-country ⇒ country,
    secure-core ⇒ entry+exit) and per-id pins (exclude_physical_country
    on two groups, connection_type on seven, selection_authority on
    random-country) verified against docs/connection-groups.yaml; three
    red tests pre-fix.
  - FU-3 @ d8484ff — client-side EOF assertion, with an honest
    correction: the literal `Shutdown::Read` mutation stays green
    because the session's last strong fd dropping delivers EOF on
    close(2) anyway; the red was demonstrated with the
    weakened-shutdown+fd-outlive pair — the class that actually hangs
    clients and the one the bounded EOF read pins.
  - FU-4 @ 37da03c — hermetic nonexistent-socket fixture; the
    environment-dependent Rpc arm removed.
  - FU-5 @ 350b787 — ALLOWED_TARGET_KINDS contents pinned; the
    arm-deletion mutation is honestly unobservable (shadowed by the
    per-id pin plus the id set), so the constant pin is the enforceable
    defense.
- **qa-engineer**: teeth CONFIRMED — the V1 mutation is caught exactly,
  the half-fix blindness is PROVEN benign (channel close implies the
  dispatcher already returned, so the guards run; corroborated across
  every channel-close-path test), and the TooLarge trigger is faithful
  (the writer loop is error-variant-agnostic). The one narrow gap became
  FU-5.
- **Champion disposition**: `yaml::from_path` deleted @ aa4f9fd — zero
  callers after V4, and the wrapper is the exact vector that would
  re-wrap future read errors into the parse-error channel V4 closed.

## 2026-08-16 — Codex PR review round 6 (PR #3)

Ten findings on the accumulated close (01:03/01:16Z batches): nine
accepted and fixed across eleven commits, one deferred to M2 with
evidence. All verified against HEAD before acceptance; the three
reviewer verdicts (rust PASS, sec PASS on the trust surfaces, qa teeth
CONFIRMED) sanctioned thread resolution, with residuals triaged into a
follow-up lane.

| Finding (anchor) | Verdict | Commit |
|------------------|---------|--------|
| Never unlink a non-socket entry at the bind path (`server.rs`) — P2; a regular file also answers ECONNREFUSED, so the probe alone authorized destroying it | Fixed @ 88941b7 | type check BEFORE the probe (`refuse_unless_stale_socket`); non-socket entries abort bind naming what they are; sec-auditor verified the symlink matrix fail-closed in every case |
| Bound events buffered while awaiting responses (`client.rs`) — P2; `pending_events` grew without limit | Fixed @ fc6310d | capped at 256 mirroring `SESSION_QUEUE_LEN`; overflow drops the oldest with cumulative accounting surfaced once per episode by `next_event`; the seq gap is recovered by the latest_event_seq resync path |
| Move owned secrets directly into zeroizing storage (`redact.rs`) — P2; `register(&value.into())` stranded an unzeroized temporary | Fixed @ 0eef7cb | `register_owned` moves the allocation into `Arc<Zeroizing>` — no copy on the owned path (compile-red disclosed; the no-copy property itself is inspection-level, sec-verified at the move-semantics level) |
| Attempt alternate-screen restoration after raw-mode errors (`tui/main.rs`) — P2; `?` returned before LeaveAlternateScreen | Fixed @ 5d38ba4 + 67afd3e | `attempt_both` runs BOTH teardown steps independently, first error reported |
| Emit the missing-config warning after tracing initializes (`daemon/main.rs`) — P2; load warned before any subscriber existed | Fixed @ 0c64724 | `LoadedSystemConfig { config, used_defaults }`; the daemon re-emits after `init_tracing_filtered` (no double-emit: the pre-init record is discarded by design) |
| Pin official-client revisions to recorded baselines (`manifest.rs`) — P2; 40-hex shape check only | Fixed @ 1e57e29 | `OFFICIAL_REVISIONS` pins all six; authority = recorded constants (a doc cannot vouch for itself); the any-further-entry rule derives from the pin map |
| Preserve the canonical capability ID set (`manifest.rs`) — P2; deleting `account.login` passed | Fixed @ 6149259 | `EXPECTED_CAPABILITY_IDS` (72) set equality, full-catalog fixture + meta-test |
| Require test references to resolve (`manifest.rs`) — P2; `T-999999` passed | Fixed @ 0403c6e | `CANONICAL_TEST_IDS` (92: T-1..37, IT-1..30, E2E-1..25 from PRD 17.1-17.3), subset check + split meta-test |
| Require the complete canonical M49 country set (`m49.rs`) — P2; a 150-row floor let dozens of countries vanish | Fixed @ f9fbbbc | `EXPECTED_M49_ISO_CODES` (247) set equality both directions; the floor stays as defense-in-depth |
| Preserve the negotiated protocol for outbound messages (`server.rs`) — P2 | Deferred to M2 | `PROTOCOL_VERSION` is 1 — version variance is unconstructible in M1 — and the handshake negotiation surface is M2's per the characterization tests' own docs (server.rs:870). **M2 track item:** when the constant grows, the negotiated version must flow into the event forwarder and response paths with per-version filtering; do not land a speculative filtering layer against a single-version protocol |

Reviewer verdicts: rust-reviewer PASS (focus points sound; pins
manually cross-diffed against ground truth — exact matches), with one
Medium (daemon re-emit unpinned) and Lows triaged to the follow-up
lane; sec-auditor PASS on W1+W2 (fail-closed symlink matrix; copy-free
claim verified at move-semantics level; Lows are pre-existing tracked
items including the round-4 dir-mode pin); qa-engineer teeth CONFIRMED
(all four production reverts kill exactly their intended tests; gaps
disclosed, none blocking).

Evidence disclosures: W2's no-copy property is inspection-level
(compile-red for the API, move-semantics verification by sec-auditor);
W8's teardown red is behavioral against the short-circuit semantics
(no tty in CI); W9's daemon-side re-emit is unpinned pending its FU
(extract `run(args)` with an injectable tracing factory). qa's
suite-health note: several `replacen`-based red tests can pass for
the wrong reason if their anchor strings drift — new fixture tests
should prefer unique anchors (the round-5 FU-1 test documents the
pattern).

Residual triage (follow-up lane): FU-A daemon run(args) extraction
with injectable tracing (rust Medium); FU-B symlink existence via
symlink_metadata + link→stale-socket (removed-not-target) and
link→regular (refused) cases; FU-C one-shot warn pinned via a
capturing subscriber (per-episode + two-episode reset); FU-D
test-only PRD cross-check of CANONICAL_TEST_IDS (the GATE stays
PRD-independent; only the `#[cfg(test)]` reads the PRD) plus
max-id-per-prefix + contiguity meta-tests — closes qa's one true
blind spot (nine unreferenced ids were swappable); FU-E W2 alloc
probe (approved with a scoped `#![allow(unsafe_code)]` in the test
crate, GUI-boundary precedent); FU-F any-further-entry rule test
(revision-less extra upstream). Review-log notes, no code:
duplicate-violation cosmetic, `dropped_events` consumer (M2 GUI/TUI
surfaces), W6-2 mapping-scope gap.

## 2026-08-16 — Codex round 7 + FU lane + verdict-fix lane (PR #3)

Round 7 (4 findings, 01:45Z) plus the round-6 FU lane and the
verdict-fix lane, all closed. Nine main commits + nine verdict-fix
commits + one champion residual fix.

| Finding | Verdict | Commit |
|---------|---------|--------|
| Enforce writer deadlines without SO_SNDTIMEO (P1, `server.rs`) | Fixed @ b3608e5 (+F1 774bc47, F3 faa3537, F2 dded3fc, F6 eb9288b, F7 c598ab0) | `write_msg_within`: MSG_DONTWAIT per chunk (the syscall never blocks), POLLOUT pacing inside the remaining budget, partial progress does not reset the deadline; expiry flows into the round-5 teardown. `ServeBudgets.write_timeout` injectable. rust PASS + sec PASS |
| `reconnect` panicked in the refusal table (P2, `commands.rs`) | Fixed @ ef2d516 (champion) | missing `planned_milestone` arm + the two-layer class killer: every-variant dispatch walk + no-wildcard exhaustiveness match |
| TUI refresh blocked the event loop (P2, `tui/main.rs`) | Fixed @ 0784acd (+F5 6ac6151) | background refresh thread, bounded newest-wins channel, STALE_AFTER marker; F5 stamps snapshots at FETCH time (mutation-red pinned) |
| Terminal state lost on SIGTERM/SIGHUP (P2, `tui/main.rs`) | Fixed @ 4c144c9 (+F4/F8 a475be5) | nix sigaction flag-only handler (async-signal-safe single store), restore on the main thread; SIGINT/SIGQUIT armed too; no signal-hook dependency needed |

FU lane (round-6/7 verdict residuals): FU-A @ b07aa72 daemon `run(args)`
tracing seam; FU-B @ 9308905 dangling-symlink naming + four symlink
pins; FU-C @ 25ef796 two-episode one-shot-warn pin
([(44,44),(44,88)]); FU-D @ 8c49f00 + FU-F @ 9f4a87d PRD cross-check,
contiguity/max-id pins, any-further-entry defender; FU-E @ 182ce83
owned-secret single-allocation pin (dedicated test binary, scoped
unsafe allow per the GUI precedent).

**SO_SNDTIMEO track item — SUPERSEDED WORDING (sec round-7 probe).**
The round-5 note said "never interrupted"; the round-7 first
correction said "~2x". The measured model is two defects: (1)
SO_SNDTIMEO bounds each WAIT, not the message — progress resets it,
and a multi-syscall write multiplies it (a 0.9 MiB frame ≈ 4 syscalls
≈ up to 4x the configured timeout); (2) under steady drain it never
expires at all — the probe watched a draining peer stretch past 80 s
under a 1 s timeout (round-5's 20 s-under-10 s observation sits
inside this model). DoS arithmetic, pre/post R7-1: pre-fix, one
never-reading peer pinned a writer + reserved slot indefinitely
(64x = permanent MAX_SESSIONS wedge); post-fix, one peer costs at
most one write_timeout per message and loses its session — the
watchdog's userspace deadline is the only bound that holds on every
kernel.

F7 reshape note (independently verified at close): the round-3
drain test's pinned-writer premise is gone post-R7-1 — the new
invariant (drain_ceiling ≥ 3x write_timeout, asserted in
serve_observed) makes a bounded writer unable to outlive the drain,
so the force-down path's genuine customer is now the BLOCKED
DISPATCH straggler; the pinned-writer class lives in the two
watchdog tests.

Track items: per-session write/idle ceiling (a slow-dribble client
can still hold a session indefinitely — bounded by MAX_SESSIONS);
queued-response memory amplification (~230 MiB/session possible from
the 256-deep queue of near-MAX_FRAME_LEN responses — pre-existing);
poll/send hot-loop spin under a perpetually-writable-but-unwritable
socket (nit); single-test seam note (ServeBudgets assertions live in
serve_observed); qa red-procedure notes incl. the R7-3 inline-fetch
hang construction for stall tests.

Process note: the IPC lane's `cargo fmt --all` reformatted the TUI
lane's in-flight file mid-run (harmless, nothing staged of theirs) —
concurrent lanes should use `-p`-scoped fmt.

## 2026-08-16 — Codex round 8 + verdicts + FAIL-fix lane (PR #3)

Eight findings (02:25Z) — the pin-family completion plus one trust
surface and one protocol corner. All eight fixed; verdicts: compliance
PASS, sec PASS (X4 hard trigger recorded), qa teeth CONFIRMED (20
mutations, all caught, deterministic under 2-CPU pinning), rust-review
FAIL → three prescribed fixes landed by the champion under explicit
blessing, each with its red recorded.

| Finding | Verdict | Commit |
|---------|---------|--------|
| Pin each country's canonical M49 mapping (`m49.rs`) | Fixed @ 715f4ef | 247 per-country (code, m49, region) tuples; distribution cross-checked |
| Reject unknown GPL-3.0-prefixed license IDs (`license.rs`) | Fixed @ 050a5f3 | exact-suffix acceptance in both GPL families; phantoms → Unrecognized |
| Validate source entries (`manifest.rs`) | Fixed @ 92f22ef | typed non-empty entries with kind describers |
| End-of-burst queue overflow signal (`bus.rs`/`server.rs`/SDK) | Fixed @ a0812ec + 4152cf8 | sentinel seq u64::MAX resync marker — see design record |
| Reject untrusted system configuration (`config.rs`) | Fixed @ 0af6234 | sshd StrictModes-style fs_trust walk — see design record |
| Compare the ProTUN pin with the resolved dependency (`manifest.rs`) | Fixed @ db1eb2a | pin vs the lockfile's `#<rev>` fragment; missing fragment fails |
| Pin canonical override maps (`groups.rs`) | Fixed @ 4d284ac | 14 per-id override maps pinned |
| Preserve every forbidden physical-country source (`groups.rs`) | Fixed @ 3d962d6 | the exact five-source set required |

**X4 design record.** A drop marks the session (atomic flag); the
forwarder claims it after forwarding one of the necessarily-queued
events (drop ⇒ full queue ⇒ events behind it — the reachability
argument) and sends the reserved-marker envelope straight down the
writer channel, bypassing the possibly-still-full bus queue while
riding the writer's FIFO and backpressure. Rejected alternatives (in
the commit): a new wire variant would poison old clients via serde
unknown-tag; a real-dropped-seq marker is indistinguishable at the
boundary. Compat, corrected per review: RELEASE builds of a pre-signal
SDK self-recover; DEBUG builds panicked on cursor+1 — fixed by
checked_add @ 55d7346 (red: "attempt to add with overflow" at
client.rs:267, reproduced by toggle). Fully gating the marker behind
the hello handshake is sec's HARD TRIGGER: must-fix before any
separately-shipped client artifact.

**X5 design record.** fs_trust walks every component from leaf to
trust root (`/` in production) with lstat: no symlinks, leaf regular,
ancestors directories, no group/world write, root uid+gid ownership;
two-pass leaf-first defect naming keeps the arms unprivileged-testable;
`MissingLeaf::Allow` keeps absence soft — and after rust's FAIL-fix,
absent ANCESTORS stay soft too (c3f7b49; live repro: the daemon called
a nonexistent dir "untrusted ... could not inspect" and exited 15) —
while existing ancestors are still verified (no laundering).
Relative components are rejected before inspection (dee01a9: `.`/`..`
resolve against the live tree, escaping the lexical walk). Track item:
consolidate ipc's verify_socket_trusted onto this walker when the
runtime-dir pinning lands.

**rust-review FAIL-fix lane** (champion-landed, reds recorded in the
commits): c3f7b49 absent-ancestor soft-NotFound; 55d7346 cursor
checked_add + release-only marker doc; dee01a9 RelativeComponent
rejection; plus 282466b (two more private doc links the doc gate
caught pre-push) and the #[test]-dedup followup.

**qa's three observations** (log-only): X1's unit-level gap is by
design — non-GB m49 drift is caught only by m49-verify against the
real snapshot (CI-side); the gate dependency is explicit. X7's
canonical_override_map_is_pinned meta-test is structure-only — value
drift is caught by the fixtures and the real gate, not the meta-test;
its name slightly oversells. X5's daemon production-call test cannot
distinguish mode from ownership regressions on unprivileged runners
(exit 15 either way) — the store suite carries both arms.

**Process records.** The coordinator's FAIL-blocking checkpoint fired
between fix-verification and the three-commit split — the window was
innocent (no close action preceded the fixes) and the correction is
recorded here as it happened. A pipe-masked clippy run hid the
duplicated-attribute error once; gate exit codes are now checked raw.
3c9936f (CONTRIBUTING conventions) rode this round's push.

## 2026-08-17 — Codex round 9 + the severity bar (PR #3)

Five findings (11:11Z) — TWO of them Codex escalating track items our
own reviews had recorded and deliberately deferred (the round-7
queued-response amplification figure and compliance-reviewer's
round-4 release-guard composition), both premises pre-verified by our
own evidence. All five fixed; closed LEAN under the new severity bar:
sec-auditor verdicts only where required (both PASS, no must-fix),
the three P2s' verdict record = lane evidence + the champion's batch
review.

| Finding | Verdict | Commit |
|---------|---------|--------|
| Set a usable default socket group (P1, `config.rs`) — defaults left the socket root:root against PRD 433 | Fixed @ ab8f464 (+3c4b951) | default Some("protonwire") in defaults AND the PRD example; hand-off gated on is_root (non-root dev keeps no-chown); root+unresolvable stays fail-loud; M8 packaging owns the group. sec PASS: gate un-invertible, no privilege path, PRD pairing executed |
| Bound the response queue by bytes (P1, `server.rs`) — ~230 MiB/session parked before backpressure | Fixed @ d22ef82 | request-credit window (16 unwritten → stop READING): flow control, not termination; ~18 MiB worst case; events count-but-never-wait; no wedge from ack or X4 marker. sec PASS: arithmetic verified, watchdog interplay traced |
| Re-run the license scan in the release guard (P2) | Fixed @ 3670bfe | release-guard composes the live license-scan before the marker check |
| Replace the queued snapshot with the newest one (P2, TUI) | Fixed @ c96029d | single-slot newest-wins cell replaces the depth-1 try_send channel |
| Run daemon_state off the Tauri main thread (P2, GUI) | Fixed @ c98704e | async command + worker task; webview boundary disclosed |

Verdict-Low dispositions from sec (3c4b951): the resolved gid is
logged at bind (operator audit — AnyUser covers Connect/Disconnect);
the hello-error refusals' counter underflow documented as a DELIBERATE
exception (terminal sends must not wait on the window). New track
items: M8 deployment note for the pre-existing-group collision hazard.

### Severity-bar dispositions (the 12:07Z batch, four P2s — replies ARE the dispositions)

- Client cursor seeds from the ack stamp, so a buffered pre-hello
  event classifies stale and is dropped — TRACK ITEM, M2 SDK
  event-cursor semantics (FR-127D): initialize from an initial
  snapshot or deliver-then-advance.
- IpcServer::drop unlinks a replaced socket — TRACK ITEM, M8 daemon
  lifecycle/handover: record the bound inode; remove only while it
  still identifies this server's socket.
- umask-0077 makes create_dir_all produce 0700, defeating traversal
  even with the default group — the RECORDED round-6 sec item
  ("create_dir_all does not pin 0755"), sharpened by R9-1's default;
  moves WITH the runtime-dir pinning hardening (M2).
- The dep gate checks direct names only; a neutral-helper transitive
  route would bypass — TRACK ITEM, M2 boundary-gate hardening: walk
  metadata.resolve from every client-side package (prophylactic; no
  such crate exists in-tree today).

Process note: the re-review queue is not a debt to drain —
triage-and-dispose (P1 lean / P2 track / reject with evidence) IS the
termination discipline. Two of five round-9 findings were our own
deferred track items, escalated on schedule: the deferral discipline
worked as designed.

### Post-close severity-bar disposals (12:56Z batch + CI incident)

Three further P2s, all groups.rs pin-family (target VALUES per id,
ranking policy per id, source values): each verified genuine, each
disposed as a TRACK ITEM (milestone 2). Recorded fix shape is
STRUCTURAL: golden-document equality for the canonical groups table
(subsuming every field-by-field pin) — the field-wise pattern has now
admitted one-more-unpinned-field three rounds running.

CI incident on 6eeddbf (attempt 1): the test job hung 20+ minutes in
`cargo test --locked` (others <1 min). Evidence triage: identical sha
green locally under 2-CPU pinning; rerun on the same sha passed in
48 s. Recorded as a runner/infra flake, one occurrence, no repro; if
it recurs, the R9-2 window tests get per-test timeouts first.

## 2026-08-17 — Refactor round (post-round-9): server split + set_drift

The queued structural work, landed after the review queue emptied so
it touched settled files: 177834d extracts the shared `set_drift`
helper for the xtask pin families (capability ids, M49 codes — one
violation message per drifted id, message wording at call sites);
283f264 splits server.rs into bind/session modules. rust-reviewer
PASS: behavior-preserving by region-by-region byte diffs beyond the
multiset claim; all pinned tests compared verbatim, none weakened
(the plan's "32 tests" was a miscount — the true pinned count is 34);
visibility changes exactly the three disclosed artifacts; gates
re-run raw and green.

Verdict-Low dispositions: the stray `./true` root artifact (a
mis-quoted shell redirect, content "echo R9-2:") deleted by the
coordinator; this entry is the findings-land-in-the-log obligation;
and the set_drift ordering contract is now pinned in-test — the
multi-element insertion-order case answers BOTH lists in canonical
sorted order (one honest correction to the reviewer's sketch: for
the {z,c} fixture the extra list is ["c","z"], not ["z"] — the
prescribed ordering pin is what landed, and the assert demonstrably
has teeth: a wrong expectation fails it).

### Refactor-round close and queue termination

c54e117 landed the verdict-Low bundle (set_drift ordering pin — with
one honest correction to the reviewer's sketch: for the {z,c}
fixture the extra list is ["c","z"]; the assert's teeth were
demonstrated by failing on the wrong expectation during landing).
bea8f4d is a mechanical fmt followup: c54e117 pushed past a failing
fmt gate because the shell chain bound the push to the doc job's
exit — the same pipe-masking class recorded at round 8, this time
costing one red CI run before the fix.

Final severity-bar disposals (13:23Z, both P2, both verified
genuine, tracked to M2): partial wildcard requirements ("1.*") pass
the "*" equality check (deps gate, with its transitive-graph
sibling); source strings accept any nonempty value rather than a
usable evidence location (manifest, incremental past X3).

QUEUE TERMINATED EXTERNALLY: at 13:50Z the Codex review bot posted
that it has reached its usage limit — no further automated review
rounds will arrive. At termination: 71/71 threads resolved, zero
unresolved, CI green on bea8f4d. The PR stands at the owner's merge
call.

## 2026-08-23 — M2 close: Muon auth + server cache (feat/m2-muon-auth)

M2 executed docs/m2-plan.md in full: S0-S14 with S5 delivered as its
three slices — 17 per-unit verdict rows below (the earlier draft of
this entry said "16 units", which matched neither counting; corrected
at the doc audit). Every unit landed through the standing per-unit SDLC
(implementation + the full matching reviewer set; FAIL = hard blocker;
P1s verified dead with git evidence). Unit verdicts:

| Unit | Verdicts | Notes |
|------|----------|-------|
| S0 muon spike | recorded | the Q9 leak inventory + the two-layer seam design; docs/spike-2026-08.md |
| S1 suppression + canaries | sec PASS, qa teeth CONFIRMED | SecretSuppressFilter before-formatting; MODULE_CAPS; 12 secret classes × 5 levels; peer_secret() guard |
| S2 RPC surface | rust PASS + Lows closed | five new error codes; ConfirmationRequirement; FLATTEN; the X4 resync marker |
| S3 config vocabularies | rust PASS (92ffc32 after a FAIL chain on the scanner, below) | 11 vocabularies; authority_report 77 paths |
| S4 Muon adapter | sec FAIL→fixed, rust PASS, qa GAPS→fixed | real-SRP hermetic seam (21 wire tests); session envelope; the canary arm shipped with the first real call sites and caught 2 live transport leaks |
| S5a credential input | sec PASS, rust FAIL→fixed, qa CONFIRMED→gaps closed | CredentialSource; systemd LoadCredential read-only; the P1 parse-Display leak killed in both files |
| S5b writable stores | sec PASS, rust PASS, qa CONFIRMED | encrypted-local; auto-resolution fail-closed; fd-pinned zeroizing reads; envelope redacted Debug |
| S5c keyring | sec PASS, rust PASS, qa CONFIRMED; compliance PASS-WITH-CONDITIONS→completed | keyring-core accepted (36 pure-Rust pkgs); the v4 facade rejected on a live probe (wrote a REAL secret despite mock-first); h2 advisory caught + fixed |
| S6 catalog | sec PASS, rust PASS, qa GAPS→fixed | send_with_sdk fetch + ETag; hardened cache; fixture grounded in 3 pinned clients |
| S7 scheduler | rust PASS, sec PASS, qa GAPS(2×P1)→fixed | single-flight, rollback guard, jitter, suppression; virtual-clock suite normative; the RateLimited{None} and manual-join P1s closed |
| S8 entitlements | triple PASS, clean | provenance locators from the start (the S6 lesson applied) |
| S9 client-surface wiring | sec PASS, rust PASS, qa CONFIRMED + P2s fixed | 429/503→RateLimited (30d clamp); fail-closed scheduler load (exit 15 pre-bind); credential wiring; GetState redaction; version-gated events |
| S10 user-location | triple PASS + literal-pin P2 fixed | IP/ISP redaction pinned; the 0600 cache decision (SEC-16-class at rest) |
| S11 overlay loader | sec PASS, rust PASS, qa CONFIRMED | two-layer escalation pin lattice (coherence + full-table), both mutation-verified; uid provenance kernel-keyed |
| S12 IPC hardening | sec PASS, rust PASS | walker duplicated behind T-23 (empirically verified); staging+link(2) bind (the umask guard was process-global racy — reproduced then replaced); idle ceiling; SIGTERM; Closed/Truncated |
| S13 groups | qa CONFIRMED, compliance PASS | golden-document equality from the yaml itself |
| S14 SDK cursor | rust PASS, qa GAPS→fixed | deliver-then-advance; the Some-arm gap pinned with mutation teeth |

### The yaml scanner chain (S3's open half): seven rounds, closed

Round 1 FAIL (prev_is_spacing boundary) → round 2 at_node_start →
round 3 FAIL (line model: LF-only scan vs libyaml's CR/NEL/LS/PS
breaks — 14 bypass shapes, wide-fanout capstone) → round 4 FAIL
(mid-plain in-flow colon opens phantom quote state; the round-2
justifying premise `{k:*x}`-parses-as-alias was FALSE, corrected with
Value-pinning tests) → round 5 (tags + `---` markers) → round-5 review
FAIL (glued `?` is a KEY token in flow; verbatim `!<>` makes `,[]` URI
content) → round 7 (column-0 BOM — found by the EXHAUSTIVE fetch-table
diff, in scan_to_next_token OUTSIDE the dispatch window everyone had
diffed) → round-7 review **PASS with a clean-kill report**: the
closure claim independently confirmed (IS_BOM occurs exactly once in
the vendored scanner; every dispatch arm, skip, and scalar scanner
re-derived; ~85 BOM compositions live-probed; all reds re-derived by
mutation with zero collateral). No input exists with parse=Ok +
scan=None + a live token. The structural lesson recorded: a hand-modeled
pre-parse scanner desyncs from libyaml one token rule at a time; seven
adversarial rounds is what convergence cost here.

### The S4 security chain and its correction

The real-muon canary arm (the S1 gate) caught two transport leaks the
source-reading pass missed — both fixed-now (29a90b5, muon::transport
capped ERROR). The sec round then found two MORE sites and FAILed the
unit: the muon::common::auth UID-at-WARN/ERROR (fixed by the
MODULE_DROP_ALL arm — a level floor cannot drop ERROR and FR-121 is
not deviable; 21b6871) and a claimed retry-header leak that the fix
round's CAPTURED OUTPUT disproved: retry.rs:42 logs via Display
(status only); the sec review conflated `{}` with `{:?}`. The cap
stays as an engine-upgrade trap guard; the record was corrected
everywhere it was written (a14403d). **Lesson: source-citation reviews
must distinguish Display from Debug before declaring a leak live;
empirical capture is the tiebreaker.**

### Incidents and the rules they produced

- **Shared-git trilogy**: (1) concurrent `git add -A` (M1, standing
  rule); (2) `git commit --amend` TOCTOU on shared branches — twice,
  both repaired hash-pinned, rule: no amend while lanes are active;
  (3) the index sweep — `git add <paths> && git commit` commits the
  ENTIRE shared index, so a sibling's staged hunk rides; the carrier
  was cb33bd2 (the S4 qa peer-secret-pin commit, which absorbed a
  sibling's staged hunk); rule: PATHSPEC commits
  (`git commit -- <paths>`). Also: F3-class module-registration races
  (d44396e, the S6 catalog commit, doesn't compile alone — bisect
  hazard recorded); a lockfile hunk landing 3 commits late (the qa
  P1: ad51356, the S4 adapter commit, was not `--locked`-buildable at
  its own tree; the hunk it needed landed inside 89bc163, the S7
  scheduler commit).
- **The dev-cycle lesson**: a test-only store→core dev edge makes
  cargo build store twice; an impl in core resolves only against the
  dependency instance (E0599 for the local view). The SecretBoundary
  production impl therefore lives in core with its proof (d01ebee).
- **Three agent wipeouts** (a usage limit, a tool interruption, an
  unknown cause) each killed every in-flight lane silently — detected
  by bounced SendMessage / the owner's observation. Mitigation after
  the third: consolidated SEQUENTIAL dispatch. Recovery protocol:
  git-log autopsy per lane, salvage briefs, red-recreation for
  salvaged WIP.
- **Doc gate red since S1** (unobserved: branch unpushed, CI last ran
  at M1): four private-item intra-doc links — caught by the S7 rust
  round, fixed (83d0fa0).
- **Quiet-window history repair (executed at close, nothing pushed)**:
  the wrong `Signed-off-by: Parthiban <parthiban@localhost>` trailer
  (amend-incident residue on the S6 fix commit) removed by
  filter-branch msg-filter + rebase re-sign; verified: tree
  byte-identical across the rewrite, 66/66 commits re-signed, count
  unchanged. The peer.rs doc-tag tightening (8dbfe31) was prescribed
  but empirically NOT gate-firing on this toolchain — disclosed in its
  message.
- **Compliance catch**: RUSTSEC-2026-0258 (h2 0.4.15, post-dates M1's
  audit evidence, linked via muon's transport) would have reddened CI's
  audit job on push — fixed by the lockfile bump to 0.4.16 (f94fe2a);
  the advisory column restored to the spike standard; all 36 keyring
  packages scan clean; license-scan 779 licensed / the recorded 17
  unchanged.

### Track items for post-M2 (each names its lane)

1. begin_login's real guard belongs inside MuonAuth (the daemon-side
   precondition is a mandated stopgap; the check-then-call TOCTOU and
   the store-invisible window ride the same finding) — the api lane,
   first unit that touches auth.rs.
2. The overlay WRITE path (IPC submission): pin the read-path trust
   walk (per-uid ownership/mode + symlink refusal) and route typed
   submissions through UserOverlay::validate (the generation gate is
   load-path-only today) — the T-37 wire lane.
3. The walker drift-pin: a conformance test driving store's fs_trust
   and ipc's peer.rs copy over one shared defect matrix (S12 sec P2).
4. AR/DoH + TLS-pinning have NO automated offline coverage — a
   pre-release networked arm (S4 rust P2, spike Q3's promise).
5. Poller mutation-kill is probabilistic (~80%/run) — QA note (S12).
6. peer.rs private-doc HTML tag doesn't fire the CI doc invocation —
   tighten when private docs join the gate.
7. packaging/README.md "deferred to M1.1" staleness — M8 packaging.
8. Deferred with triggers (m2-plan): TPM2/full-store encryption
   post-M2 (parity-manifest note required); envelope-encryption at
   rest for encrypted-local; zbus transit buffers (inherent, same
   class as muon transport buffers).

## 2026-08-24 — Post-M2 close passes (refactorer + doc-writer)

Two consolidated work orders on the closed M2 tree (the parallel
launches were lost in the third agent wipeout; nothing was salvageable,
both relaunched sequentially — the standing sequential-dispatch rule).

### The refactorer's M2 pass (behavior-gated; suite-identity proven)

Survey-then-act over the M2 diff; three restructures landed, three
candidates rejected with reasons. Landed:

1. **The shared loopback wire-seam harness** (750a7a1): the S8
   entitlements and S10 location wire tests were verbatim twins and the
   S4 integration test carried a third richer copy of the same
   keep-alive responder/env plumbing; one `crates/api/src/test_util.rs`
   now serves all three (compiled as `#[cfg(test)]` for the unit tests
   and `#[path]`-included into `tests/wire.rs` — deliberately NO
   feature and NO self dev-dependency, the dev-cycle lesson). The three
   identical `FetchFuture`/`BlockOn` type twins lifted to crate level.
   1399d09 is its fmt followup (see the incident note below).
2. **One strict envelope parse** (d13e3b5): the two parse-error
   reducers had drifted (`json Data error …` vs `data error …` — the
   S5a twin-fix half-landed); `SessionEnvelope::from_strict_bytes` is
   now the one definition of the fail-closed triple, the store loader
   and `parse_session_envelope` delegate, and `writable_store.rs` keeps
   its local wrapper untouched (frozen file; delegation is the recorded
   follow-up when it unfreezes).
3. **Daemon handler arms** (60efb90): the five login-family arms shared
   one `with_auth` guard; GetAccount's assembly moved to
   `DaemonServices::account_status`.

Rejected, with reasons (the negative results are the deliverable):

- **fs_trust/peer.rs walker consolidation**: dep-gate-blocked (T-23
  forbids ipc→store; frontend-api is wire-types-only), and the
  conformance drift-pin is post-M2 track item 3 — additive testing,
  not a behavior-preserving restructure.
- **The atomic-write/strict-load kit**: the temp-name+fsync+rename
  mechanics exist 5x (state/session/catalog/location/deadlines), but
  each copy embeds individually-sec-reviewed parameters (0600+create_new
  vs 0644+truncate; dir-mode pinning) inside distinct typed error
  taxonomies; extraction saves ~12 lines per settled unit. Revisit when
  the next persisted document lands.
- **redact.rs stub-emitter**: pin-shaped repetition — each `event!`
  block is a distinct verbatim upstream site with its own field set; a
  table shape would obscure the verbatim property that gives the canary
  its teeth. Also rejected within item 1: sharing the S6 catalog
  harness (different wire discipline) and the S8/S10 adapter builders
  (the `new<C>` seam is deliberately generic; sharing forces naming
  muon's concrete context internals).

Proof of behavior identity: temp-worktree test run at 17fd802 vs the
refactored tree — identical per-target counts (api 49+22, daemon 23+6,
store 257); full gates green (fmt, clippy -D warnings, 697 tests / 29
targets, xtask all).

**Incident (the bea8f4d class, again):** 750a7a1 verified fmt with
`-p protonwire-daemon` — a concurrent-lane habit with no concurrent
lanes active — and the two api files landed unformatted; caught by the
next workspace-wide `--check`, fixed in 1399d09. The rule: the fmt gate
must cover the paths your commit touches, not your crate only.

### The doc-writer's audit

- **CONTRIBUTING.md**: rule 1 now mandates PATHSPEC commits
  (`git commit -- <paths>`, never `git add … && git commit` — the
  cb33bd2 index sweep) and new rule 8 forbids amend while lanes are
  active (the two TOCTOU repairs). Existing rule NUMBERS are unchanged
  — six code comments cite them (rule 5 ×5, rule 7 ×1).
- **spike-2026-08.md**: retitled as the standing dependency-decision
  record (M1 + dated M2 addenda); the Q9 table now carries an explicit
  "source-reading pass only" forward reference to its two extensions;
  the S6 responder-discipline bullet records the keep-alive correction
  (and that the S6 harness's tolerance of close-per-exchange was never
  re-derived — a scoped fact, not a license); the S5c audit table gains
  its advisory column (the spike standard the compliance round
  restored).
- **m2-plan.md**: completion note added at the top (normative content
  untouched).
- **README.md**: status now M1+M2 complete with the M2 capability
  summary (auth, scheduler, credential handling), both PRs noted as
  UNMERGED (the initial draft of this edit wrongly said M1 was merged —
  caught against the refs before landing), and an explicit
  "no tunneling yet" honesty line; license-gate language untouched.
- **Module-doc accuracy sweep** (the three-stale-doc-P2 class):
  scheduler's fetch-seam note described the RateLimited bridge as
  future work ("landing with the api-wire-fixture lane") — S9 landed
  it; rewritten to the landed state. overlay's header implied the IPC
  submission path exists — it is post-M2 track item 2; now says so.
  credential_input claimed "the ONE expose() site" for
  `parse_session_envelope` while the module header (correctly) says
  two — reconciled. writable_store's header audited clean, untouched.
- **Close-entry corrections** (this file): "16 units" was right under
  neither counting — 17 verdict rows (S0-S14, S5 as three slices); the
  cb33bd2/d44396e/ad51356/89bc163 hashes in the incident trilogy now
  name their commits.

## 2026-08-25 — M3 PR-1 close (refactorer + doc-writer, pre-merge)

The owed close pass on `m3/selection-core` (PR #5, U1, 7 commits over
master `5fd53d7`) before the owner's merge call. The implementation
and its verdicts were complete; this entry records the verdict chain,
the close-pass work, and the items open at the merge call.

### U1's verdict chain (as it stands on the PR)

- **RUST PASS + QA CONFIRMED** — the qa round killed 4/4 named
  mutations (per the PR record; the mutation table itself was never
  posted in-thread — the one independently commit-evidenced mutation
  is the P2's pre-fix shape below). **sec dispositioned
  not-matching**: a pure-function unit with no ingress surface — no
  I/O, no network, no trust boundary; every refusal typed at the
  input schema.
- **The verdict round's P2** — fixed @ `485cbaa`: the exact-refusal's
  stage diagnosis took the first catalog-wide nonzero stage count, so
  an online exact target eliminated by the user's own exclusion
  misreported `offline` whenever any unrelated server was offline
  (real catalogs always have some). The diagnosis now runs
  `eliminating_stage` on the matched server itself; red-first pinned
  as `exact_server_elimination_names_the_matched_servers_own_stage`.
- **The nit follow-up** — `c0233c6`, with an honest self-correction
  disclosure: `485cbaa`'s message claimed three review nits were
  folded in, but the edits had not been made; `c0233c6` landed them
  and said so in the open (the disclosure class this log polices).
  The nits: the forbidden-signals attribution (the connection-groups
  yaml contract, not the S6 catalog module), the NetShield non-goal
  stated in the module docs, and `parse("latency")`'s intermediate
  InvalidRankingMode state pinned until PR-3.
- **Benchmark evidence**: `1aa5876` measured parse 120.1 ms / select
  3.6 ms / total 123.7 ms against the 500 ms bar (~4x headroom); this
  pass re-ran it at the refactored tree — parse 101.1 / select 3.6 /
  total 104.7 ms (the PR description's 94-124 ms range reproduced).
- **CI 8/8 at `c0233c6`**: audit, clippy, doc, fmt, gui, msrv, test,
  xtask — all green.

### The refactorer's pass (behavior-gated; suite identity proven)

Survey-then-act over the PR diff; three restructures landed at
`be97c68`, three candidates rejected with reasons. Landed:

1. **`Target::matches_exact`** — the exact-match predicate existed
   twice since the P2 fix (`target_stage`'s Server/Gateway arms and
   `filter_candidates`' matched closure); one predicate now serves
   the filter and the refusal diagnosis, so they cannot disagree
   about what the request named.
2. **`FilterStage::STAGES`** — the 15 stages were enumerated three
   times (the enum, the `ORDER` array, `label`'s match arms); order
   and label now pair in one table that `ordinal`, `label`, and the
   report's stage list all derive from — a new stage lands in exactly
   one place.
3. **`ScoringSignals::catalog_only`** — the identical non-balanced
   provenance construction in `rank_official` and `rank_lowest_load`
   lifted to one constructor. PR-2's in-flight `rank_random` carries
   a third copy of the same literal and can adopt it on rebase.

Rejected, with reasons (the negative results are the deliverable):

- **Sharing the Spec/build_catalog test builders**: no second
  consumer — the S6 store fixtures are a recorded static document at
  a different discipline (parse-contract testing, not synthetic
  catalogs), and PR-2's in-flight tests reuse THIS module's builder
  in place, so test-locality held. A feature-gated `test_util`
  (the M1 `protonwire-ipc::test_util` precedent — PRD 6.1 fixes the
  member list, so no crate) is the recorded shape if a second crate
  ever needs synthetic catalogs.
- **Extracting the benchmark LCG/splitmix mixer as a test-util**:
  single test-local consumer; the mixer arithmetic is disclosed in
  place with its low-bit-trap history. PR-2's production
  `SeededDraw` duplicates the mixer constants — folding THAT is
  PR-2's close pass (not preempted here).
- **The SelectionError Display family**: the thiserror `#[error]`
  attributes are already single-site per variant with distinct
  wording per refusal; consolidating them would invent duplication
  where none exists.

Proof of behavior identity: temp-worktree `--locked` runs at
`c0233c6` vs `be97c68` — identical per-target counts (29 targets,
759 passed; core 127 + 1; durations differ). Gates re-run raw-exit
in a temp worktree at `be97c68`: fmt, clippy `-D warnings`, test,
xtask all, doc — every exit 0.

### The doc-writer's audit

- **m3-plan.md**: the stack mapping is consistent with what PR-1
  delivered (U1 = the pure core; "zero new wire/CLI surface" is true
  of the diff: selection.rs, one lib.rs line, the plan itself).
  Frozen decisions 1-6 each traced to code (1 → the 20k fixture
  shape and its pins; 2 → rank_official's sort and the ties test;
  3 → OfficialScoreUnavailable; 4 → the LoadNotExposed charges under
  both `load` and `balanced`; 5 → LatencyDataUnavailable and the
  uniformly-zero stability/history terms; 6 → no NetShield variant
  plus the port-forwarding entitlement seam); 7-8 are later-PR
  lanes, unlanded by design. One wording ambiguity noted, plan text
  left as normative: U1's `balanced` bullet says "missing-score
  refusal per signal below" — the missing-SCORE refusal is
  official-only (decision 3); balanced's missing-data dispositions
  are decisions 4/5.
- **selection.rs module-doc sweep** (the NetShield and
  forbidden-signals claims were verified in the verdict round): one
  completeness fix landed — the matching-discipline paragraph named
  only CITY names as ASCII-case-insensitive; STATE names fold
  identically (both via eq_fold). The "scoring-signal report marks
  them absent" phrasing audited defensible (WeightedBreakdown's
  field docs say "zero until data exists") and left. Cross-
  references verified: the S6 caps 16,384/262,144;
  `forbidden_ranking_signals` in the connection-groups yaml plus
  FR-19's `speed`; `connection_groups.physical_country` in the
  config authority table; the S6 catalog module docs do record the
  port-forwarding field absence.
- **README.md** (rode this pass; a stale merge-state claim of the
  class the M2 doc audit policed): M2 is merged at `5fd53d7`
  (master's tip) but the status line still said "awaiting the
  owner's merge call" — corrected to the merged state.
- **PR description vs branch**: verified accurate — the three
  fail-closed online substages, the value-independent forbidden-key
  check, 44 selection tests, and the timing range all reproduce; the
  branch carried 7 commits over master (the work order's "8" was a
  miscount; the PR API confirms 7). The description cannot be edited
  from here; two things postdate it — this pass's commits, and the
  open Codex findings below.

### Open at the owner's merge call

Two Codex threads on the PR remain UNRESOLVED (posted after open,
reviewed commit `c0233c6`). Both premises verified against the code;
both are behavior/design changes, outside this pass's
behavior-preserving scope, so they are recorded, not dispositioned:

1. **P1 — `--require secure-core` is unusable on filtered targets**:
   `required_features = [SecureCore]` under Fastest/Country/etc. can
   never succeed — the Standard-fleet type stage eliminates every
   Secure Core logical first, then the feature stage eliminates
   every Standard logical. The constraint works only through an
   exact server name today. Candidate lane: PR-3's routed Secure
   Core target (U4) or a type-filter carve-out — a design decision,
   not a close-pass fix.
2. **P2 — an exact server under the official policy refuses on a
   missing Score**: a single matched candidate needs no ranking
   decision, but `rank_official` refuses when ANY eligible candidate
   lacks `Score`. Frozen decision 3 says "ANY eligible candidate" —
   the current behavior IS the decision as written; the finding
   argues an exact-target exemption. A carve-out changes a frozen
   decision and is the owner's call to make or decline.
   *(Resolution, post-close: the exemption was taken — `61e54db`,
   red-first, OFFICIAL-only; decision 3 in docs/m3-plan.md now records
   the exception inline so later stack PRs treat it as normative. The
   round-2 tightening (`80e815a`) restricted the exemption to the
   Official policy so it cannot bypass Balanced's weight validation or
   Random's entropy requirement.)*

## 2026-08-25 — M3 PR-2 close (refactorer + doc-writer, pre-merge)

The owed close pass on `m3/group-registry` (PR #6, U2/U3, 8 commits
over `m3/selection-core`@db2b7cf) before the owner's merge call. The
implementation and its verdicts were complete; this entry records the
verdict chain, the rebase story, the close-pass work, and the items
open at the merge call.

### U2/U3's verdict chain (as it stands on the PR)

- **RUST PASS + QA CONFIRMED** — the mutation table: the resolver's
  four named mutations each killed exactly their pin (FR-23Q
  precedence inversion → the precedence pin; proton-override-ban
  deletion → the T-33 pin; signal-check/permission-check swap → the
  speed-class pin; region-membership bypass → both regional pins);
  the random policy's country-shuffle deletion → the uniformity pin
  ("country A led 1000 of 1000 draws"); plus the VERDICT's own
  generation-side pair — a dropped yaml group → the golden gate
  refuses, and taxonomy drift → passed both gates pre-fix (the
  finding), refused inline by gate 1b after (the fix's own kill
  test, run live by the verdict session). **sec dispositioned
  not-matching**: no runtime ingress — build-time generation from
  the committed, golden-validated yaml; the gates are the control
  and were verified live.
- **P2-1 — fixed @ 33024b6** (the rebase riders): groups-gen's own
  gates now include the S13 taxonomy pin (gate 1b) — a drifted
  `regional_taxonomy` is refused by standalone groups-gen, not only
  by groups-validate elsewhere in `xtask all`. This closed THE
  PLAN'S GAP: m3-plan U2 names S13's golden-document equality as the
  validation gate but never required generation-side self-gating,
  and the golden table covers only `groups` — the taxonomy half of
  the contract had no generation-side refusal until the verdict
  caught it.
- **P2-2 — GAP (disclosed)**: no artifact in the repo, the PR, or
  the branch's commit messages records what P2-2 was or how it was
  dispositioned; the coordinator confirmed it is not recoverable and
  directed an honest gap record here. P2-1 and P3 are
  commit-evidenced (33024b6's message carries both); P2-2 is the one
  verdict item this entry cannot trace — the owner should treat any
  unposted P2-2 as unresolved at the merge call.
- **P3 — folded @ 33024b6**: rank_random adopted the parent
  close-pass's `catalog_only` constructor (the third copy be97c68's
  message anticipated).
- **CI 8/8 at `58174cd`**: audit, clippy, doc, fmt, gui, msrv, test,
  xtask — all green.

### The rebase story (and the bisect hazard it left)

PR-2 was rebased twice as PR-1's tip moved (first onto `6567324` —
be97c68's consolidations plus 61e54db's thread fixes; then onto
`db2b7cf`). The select() conflict — 61e54db's exact-single-candidate
if/else and be97c68's match restructuring against the resolver's
added Random arm — was hand-repaired, and the repair left the Random
arm stranded OUTSIDE the policy match: on the pushed branch,
**46b4f79, 663ebae, and 7bea298 are individually red**
(`cargo check --locked -p protonwire-core` at 7bea298 in a detached
worktree: E0308, raw exit 101, "consider using a semicolon here" at
the stranded arm). The riders commit 33024b6 moved the arm back
inside the match, but its message names only gate 1b, check_taxonomy,
and catalog_only — the structural repair rode undisclosed. Disclosed
here; the history is pushed and stays (the F3 precedent). `git
bisect` across 46b4f79..33024b6 will stop on the three red
intermediates.

### The doc-gate private-link fixes (and one mangle)

The rustdoc gate caught intra-doc links to the private `registry`
submodule in the new module docs: `b238eba` de-linked the first
(`[`registry`]` → "the private `registry` submodule"), `58174cd` the
two `[`registry::COUNTRY_REGIONS`]` forms — and 58174cd's own edit
mangled the regional-membership paragraph ("the generated the
generated … table table": the replacement collided with the
sentence's existing framing; its message claimed "complete"). This
pass fixed the sentence, and the triple-gate story is now stated
everywhere it is asserted: groups_gen's module header still said
"Two gates" after 1b landed (now three: 1, 1b, 2), and the GENERATED
registry header named only the golden-table and m49 gates — the
emitted header now names the taxonomy pin too (regenerated through
the generator; only the header bytes changed, re-verified by
`groups-gen --check`).

### The refactorer's pass (behavior-gated; suite identity proven)

Survey-then-act over the PR diff; two restructures landed, three
candidates rejected with reasons. Landed:

1. **The one mixer @ `85034d6`**: the benchmark's `Lcg` and the
   production `SeededDraw` were byte-identical `next_u64` twins
   (same LCG constants, same splitmix64 output mix) in one file —
   the exact fold the PR-1 close pass deferred ("folding THAT is
   PR-2's close pass"; the single-consumer rejection flipped with
   two consumers). `SeededDraw` is the crate's single draw device,
   gains `below()` (the bounded roll fisher_yates did inline), the
   20k benchmark draws from it directly, and the low-bit-trap
   history comment moved onto the shared device where both
   consumers read it.
2. **THE pin, not a mirror @ `1b794b4`**: groups-gen's test
   `CANONICAL_IDS` was a hand-copied mirror of
   `groups::EXPECTED_GROUP_IDS` (the S13 pin) — drift-prone in
   exactly the way this codebase's pin families have bled before.
   The test now imports the pin (`pub(crate)`, the same widening
   the riders gave check_taxonomy/check_golden_groups_table). The
   core-side `CANONICAL_IDS` stays a deliberate independent copy:
   cross-crate, and an independent consumer-side list gives T-28
   independent teeth — the pin cannot vouch for itself.

Rejected, with reasons (the negative results are the deliverable):

- **The fixture-builder fold**: the PR-1 close pass's premise ("PR-2's
  tests reuse THIS module's builder in place") was false — PR-2 built
  its own minimal `fixture_catalog`. Re-derived and still rejected:
  the builders are not twins (selection's 16-field `Spec` exercises
  every pipeline knob; groups's 4-tuple is a minimal envelope with a
  protocol-map flag — different disciplines), and only the ~8-line
  catalog envelope is genuinely shared. Flip trigger recorded: a
  third synthetic-catalog consumer (PR-3's U4/U5 test modules)
  hoists `Spec`/`build_catalog` into a `#[cfg(test)]` crate module
  then.
- **The override-check ladder**: arm-shaped, and its ORDER is pinned
  behavior (signal-before-permission is mutation-tested); a
  permission table cannot express the ordering. Each rung's refusal
  class has its own kill test — the ladder is the design.
- **groups_gen emitter internals**: the width-budget helpers already
  share (`emit_struct_literal`/`emit_raw_list`); the 14-entry
  repetition lives in the GENERATED file (gate-protected, never
  hand-refactored); the yaml→variant token maps are arm-shaped
  matches with per-field refusal contexts.

Proof of behavior identity: temp-worktree `--locked` runs at
`58174cd` vs `1b794b4` — identical per-target counts (29 targets,
800 passed, 0 failed; core 163, xtask 104; durations differ).

### The doc-writer's audit

- **m3-plan U2/U3 vs delivery**: every U2 clause traced to code (the
  five target kinds → the GroupTarget match incl. the
  SecureCoreRoutingPending delegation; the four override classes;
  PolicyProvenance; FR-23Q's three-source precedence; NAT/LAN
  riding the definition as connection-time data), every U3 clause
  to the generated tables and their pins (six memberships, the
  60/50/51/41/16/29 distribution, the 021+013+029 composite both
  ways, unmapped-and-ineligible end-to-end). Plan text is normative
  and untouched; the P2-1 gap is recorded above.
- **CONTRIBUTING**: the gates list's "registry freshness" mention
  (7bea298) is accurate; the adjacent "27 test targets" count was
  not — written in 93f8254 (M1 era) and stale since the M2 close's
  own record said 29. Corrected to 29. README audited clean: it
  claims merged reality only, and M3 remains unmerged.
- **Module-doc sweep**: the FR-23Q precedence and override-class
  claims were verdict-verified; §7.3B's "core representation must
  preserve at least" list (which the GroupEntry doc cites) was
  verified against the PRD — which surfaced open item 1 below.

### Open at the owner's merge call

1. **Codex P2 (posted after this pass began; reviewed commit
   `58174cd`) — the registry discards the catalog/source
   revisions.** Premise verified: the yaml carries a top-level
   `catalog_revision` and per-source `revision` values; §7.3B's
   minimum-preservation list explicitly ends with "source revision
   or taxonomy revision", and T-28 names source/taxonomy revisions
   as validated content — but `GroupEntry` retains the sources'
   KEYS only (the generator has no revision fields). FR-23T's
   "catalog revision" status field is ambiguous between the S6
   server catalog and the groups catalog (m3-plan's U6 currently
   reads it as the former). Extending the generator and registry is
   additive but changes a verdict-complete surface — recorded, not
   dispositioned. Candidate lanes: a small generator extension in
   this PR, or PR-4's U6 where the FR-23T fields get composed.
2. **P2-2's disposition** — the gap above; the owner should weigh it
   with the merge call.
3. **The stale base and the recurring select() conflict**: PR-1's
   tip moved again mid-pass (`80e815a`, the round-2
   official-only-exemption fix, landed while this pass ran) — PR-2's
   base remains db2b7cf, one commit behind. The plan's rebase-on-
   merge will re-touch the exact select() region this pass's rebase
   story documents: keep the Random arm INSIDE the policy match,
   immediately after the Balanced arm (the stranded-arm shape is
   what reddened the three intermediates). Semantically the two
   changes are aligned — 80e815a's message explicitly accounts for
   "Random's entropy" as a validation the normal path enforces, and
   no PR-2 pin contradicts the official-only exemption (every
   Random pin drives a non-exact target). The PR description's
   "composes with Random's added policy arm" claim predates
   80e815a's semantic change and reads differently under it.
4. PR-1's own open Codex threads (the `--require secure-core` P1;
   the exact-server missing-Score P2) sit one PR down the stack and
   remain that entry's items. *(Both were subsequently resolved on
   PR #5 — see that entry's resolution note — as were its round-3
   findings: the balanced-overflow refusal and the doc-sync, both at
   758ffc2.)*

## 2026-08-26 — M3 PR-3 verdict round (U4+U5) + fix lane

SEC PASS / RUST PASS / QA CONFIRMED-WITH-GAPS on `m3/secure-core-latency`
(741f7f8 → d739bb4 → 3a2b32d). Sec ran for real (the prober is the
network-probing surface): core performs no I/O — the executor seam is
uninjected until PR-4; the hammering math verified (per-endpoint attempt
rate bounded at 1/60s no-obs, 1/300s with-obs); no SC-fleet bypass path
exists (the fleet partition is pinned, same-country-both-sides is a typed
refusal, entry/exit lists refuse on every other target). Four named
mutations killed exactly (cap/guard/cancellation/timeouts-as-∞).

Fix lane (this commit): the GAP-1 asymmetry pin
(`observed_endpoints_between_the_two_windows_are_reused` — the
discriminating 60s–300s window the mid-development reorder left
unpinned; the threshold-swap mutant survived the whole 187-test suite),
the GAP-2 passthrough pin
(`rate_limited_decisions_carry_prior_observations` — the
prior-survives-RateLimited arm was deletable green), the P2-1 doc
mangle restored (PolicyProvenance's header line, lost in the WIP
recovery — the 58174cd class), and the P2-2 dead variant redocumented
(`RankingOverrideUnavailable`'s PR-3 condition is satisfied on this
branch; the variant stays reserved with an honest doc, no constructor).

Track items (PR-4 and named lanes): the priority-order seam
(`run_planned` iterates the map in key order — the cap fills in
priority order but cancellation can keep the LOW-priority prefix; fix
shape: return the decisions in shortlist order — P2-4, an owner call
for now-or-PR-4); the caller's `last_attempt_ms` write-back contract
(including unanswered attempts — the daemon wrapper owns it, needs a
test); FR-23E connection-plane composition (U6/M4); the
budget-arm-vs-rate-arm labeling split (P3); the d739bb4 doc-gate bisect
hazard (disclosed in 3a2b32d's message; recorded here per the F3
precedent); the executor must not log the id→address mapping (PR-4
sec).

## 2026-08-26 — M3 PR-4 close (refactorer + doc-writer, pre-merge)

The owed close pass on `m3/select-surface` (U6/U7, 9 implementation
commits over `m3/secure-core-latency`@0bc0693: the PR-3 P2-4
priority-order fix, the FR-87 capability seam, the P2-2 weights
precedence, the wire family, the daemon engine, the SDK wrappers, the
U7 CLI surface, a doc-gate de-link, and the verdict round's GAP-2 pin)
before the owner's merge call. The branch's GitHub PR is not yet
opened — the entry records the chain for that opening. The
implementation and its verdicts were complete when this pass began;
the GAP-2 pin (22c2797) landed after the verdict round.

### U6/U7's verdict chain (as it stands on the branch)

- **SEC PASS / RUST PASS / QA CONFIRMED-WITH-GAPS** — sec ran for
  real (PR-4 is the surface that wires the prober to the network):
  the executor resolves endpoints FRESH from the loaded catalog and
  never logs the id→address mapping (the PR-3 track item, honored);
  ICMP stays fail-closed with no raw socket and no assumed
  CAP_NET_RAW; the entitlement adapter fetch is fail-closed typed.
  QA's mutation kills, each commit-evidenced: the write-back deletion
  (b1a6ae3), the capability-composition drop (b1a6ae3), the FR-23Q
  config-first inversion (b1a6ae3), the P2-2 weights-parameter
  ignore (8f7f988), and the P2-4 key-ordered signature (125bb00,
  red observed pre-fix). The implementation also caught one real
  defect pre-green (the direct arm dropped the modifier exclusion
  lists — disclosed in b1a6ae3's message).
- **The surviving mutant = GAP-2, pinned @ 22c2797**: deleting the
  daemon's `.take(max_candidates)` passed the ENTIRE suite — the
  core planner's own per-run cap masked it. The daemon cap uniquely
  bounds the per-request address-resolution loop (`probe_endpoint`
  is O(catalog) per id; uncapped, a latency select over a broad
  target resolves every survivor). Pinned with a fixture EXCEEDING
  the cap (6 survivors, cap 3): exactly 3 endpoints carry an attempt
  clock, the other 3 eliminate at the FR-18 no-latency-observation
  boundary (whose presence in the report is itself asserted).
- **GAP-1 (tracked, not pinned)**: the entitlement-cell inversion
  survives UNDER THE EMPTY CAPABILITY SET — with the set empty, the
  paid and free daemon cells eliminate identically, so no daemon-side
  test can discriminate them today. The CORE matrix is pinned
  (`port_forwarding_under_entitlement_evaluates_the_capability_set`,
  ab39b69); the daemon cell gains teeth when M6's capability source
  exists and its lane must bring the pin.
- **Sec's two P2-track items**: (1) the entitlement composition runs
  UNCONDITIONALLY — `resolve()` fetches the adapter on every select,
  whether or not a PF constraint is in the request; the tracked shape
  is gating at the session lane that installs the adapter (compose
  once, or fetch only when PF is requested) — an owner call for M6's
  session/PF lane, not a close-pass change (it moves a network read).
  (2) GAP-1 above (rides M6).
- **The P3 list** (recorded; one fixed at this pass — see below):
  the availability-vocabulary list missing the 4th token (FIXED at
  the close pass: `GroupAvailability::reason`'s docs now name
  `entitlement-composition-missing`, schemas regenerated); `--by
  speed`'s CLI placement (features/protocols refuse CLI-side
  pre-connection, `--by`'s vocabulary refuses daemon-side through
  `RankingPolicy::parse` — consistent but split); the free-PF refusal
  naming M6 (the ConstraintsNotSatisfied enrichment names the
  capability source on BOTH arms — under a FREE entitlement the
  eliminating fact is the entitlement, so the message over-names);
  GroupsList's 14 location reads (`group_availability` reads the
  location cache once per group — 14 strict loads per listing; the
  hoist also de-duplicates the absent-warning); the unused
  `latency_probe.parallelism` knob (config accepts the concurrency
  bound; `run_planned` executes sequentially).
- **The doc gate**: 1e17ed3 de-linked `resolve_group`'s parameter doc
  from the private `to_selection_policy` (the b238eba class; plain
  text, precedence record stays on the helper).
- **Disclosed rider**: ab39b69's fmt gate reflowed two probe.rs call
  sites that 125bb00 had landed unformatted (the bea8f4d class —
  fmt must cover the paths a commit touches; caught and disclosed
  one commit later inside the same PR).

### The refactorer's pass (behavior-gated; suite identity proven)

Survey-then-act over the PR diff (~19 files, 6.3k insertions); three
restructures landed at `a9368cb`, five candidates rejected with
reasons. Landed:

1. **`group_summary()`** — the `GroupEntry`→`GroupSummary` field
   mapping existed verbatim in `groups_catalog` and `group_details`
   (~13 lines each, 450 lines apart); one mapping now serves the
   list row and the show summary, so a registry field lands in
   exactly one place (the FilterStage::STAGES precedent).
2. **`stage_reports()`** — the FR-22 report's nonzero-stages
   projection was expressed twice (the result's typed
   `HardFiltersReport` and the refusal `details` JSON built the same
   filter+map inline); one projection now backs both wire forms, so
   they cannot disagree about which stages carry what. Byte
   identity: `StageReport` serializes to the same keys/values the
   `json!` literal produced.
3. **`availability_line()`** — the CLI's list and show renderings
   carried the identical 3-arm availability match; one renderer
   serves both.

Rejected, with reasons (the negative results are the deliverable):

- **The fixture-sharing flip trigger did NOT flip.** The PR-2 close
  pass recorded the trigger as "a third synthetic-catalog consumer
  (PR-3's U4/U5 test modules) hoists `Spec`/`build_catalog` into a
  `#[cfg(test)]` crate module". Re-derived on this tree: U4's tests
  live in core selection.rs's test module and reuse `Spec`/
  `build_catalog` in place (the trigger's premise — a NEW consumer —
  never materialized), and U5 (probe.rs) needs no catalog at all
  (state tables over logical ids). Within core there are still
  exactly two builders at two disciplines (the 16-field pipeline-knob
  `Spec`; groups' 4-tuple envelope). The daemon's `catalog_body()` is
  a new builder but the THIRD discipline and cross-crate: it plants a
  full `CachedCatalog` byte body (etag, schema version, fetched time)
  through the strict-read seam, because the composition wall under
  test is the byte-level parse + seam walk, not the in-memory model.
  Sharing would require a feature-gated `test_util` (the M1
  `protonwire-ipc::test_util` precedent shape) and collapsing three
  disciplines to save one ~45-line fixed fixture. Updated trigger:
  the in-crate hoist fires on a genuinely NEW in-core consumer; the
  cross-crate `test_util` fires when a SECOND cross-crate composition
  suite plants catalog bodies (M4's tunnel tests are the likely
  first).
- **The shortlist's official-order sort vs core `rank_official`**:
  same key shape (score, load, id — decision 2), deliberately
  different missing-data disciplines — the ranking REFUSES on a
  missing score (FR-19A) while the shortlist tolerates-and-deprioritizes
  (`unwrap_or(f32::MAX)`, because probing must proceed where the
  ranking would refuse). A shared helper would couple the tolerant
  discipline to the refusing one, and it is private core API.
- **The SDK wrappers' match shape**: each wrapper's
  request→`Ok(expected)`/`Ok(other)`→`unexpected_result`/`Err`→map
  destructure names its own result variant and call-site label — the
  M2 family's established idiom, three new members of eleven. A
  macro/table would invent a DSL to save five lines per member and
  diverge from the untouched eight.
- **A flattened clap modifier-args struct shared by `select` and
  `connect`**: the two surfaces carry deliberately different
  vocabularies (§9.3's full selection-plane family vs `connect`'s
  connection-plane subset — FR-23E's boundary, recorded on
  `SelectionModifiers`); sharing would leak the full family onto
  `connect`.
- **The target/policy/token mapping ladders**
  (`direct_request`, `direct_selector`, `group_target_render`,
  `wire_features`, `protocol_token`, `policy_token`): arm-shaped,
  single-site, per-arm content — the ladder is the design (the PR-2
  override-ladder rejection class).

Proof of behavior identity: temp-worktree `--locked` runs at 22c2797
vs `a9368cb` — identical per-target counts (29 targets, 856 passed,
0 failed; durations differ).

### The doc-writer's audit

- **m3-plan U6/U7 vs delivery**: every U6 clause traced (the wire
  family schema-gen'd and additive-only with PROTOCOL_VERSION held
  at 1 per the M2 S9 precedent; the daemon arms; FR-23T's field set
  end-to-end, with the catalog-revision ambiguity resolved by
  carrying BOTH stamps — PR-2's open item 1 answered where its
  candidate lanes pointed). U7 with two recorded deltas: §9.5's
  `--entry-country`/`--exit-country` flag forms are NOT spellable at
  the CLI (the wire `ConnectTarget::SecureCore`, the engine, and the
  selector rendering carry both ends; the flags ride M4's
  connect-time lane — the c6f3200 message's "§9.5 grammar" claim
  reads more broadly than the flag surface delivered), and FR-23U's
  pin/unpin + copy-to-profile ride M6 by design. The completion
  header landed on m3-plan.md (the M2 precedent shape); plan text
  below it untouched.
- **Module-doc sweep**: the daemon engine's header contract verified
  accurate against the code (composition order, FR-23E boundary,
  ICMP fail-closed, the write-back contract) — untouched. Three
  fixes landed: probe.rs's executor paragraph said the daemon
  "(PR-4/M4) supplies the real transport" — future tense against a
  landed executor; now names PR-4's `TransportExecutor` and the
  deliberately-unwired ICMP lane. The CLI main.rs header still said
  "Milestone 1 implements `status`... every other command" — stale
  since M2, drifted through M3; now states the M1/M2/M3 surfaces.
  `GroupAvailability::reason`'s doc named three tokens where the
  daemon serves four — `entitlement-composition-missing` added,
  schemas regenerated (description-only diff, schema-gen green).
- **README.md**: status now M1+M2 merged, M3 complete-in-code as the
  four-branch stack AWAITING the owner's merge calls (branch names
  listed; no PR number for the top — it is not yet opened), the M3
  capability summary added, and the "no tunneling yet" honesty line
  sharpened for the new surface (`select` resolves and prints;
  `connect` without `--dry-run` refuses typed).

### Open at the owner's merge call

1. The branch's PR is not yet opened (the stack's first three are
   PRs #5/#6/#8); this entry and the close-pass commits are what it
   opens with.
2. Sec's P2-track items (the unconditional entitlement composition —
   session-lane gating; GAP-1 riding M6) and the four remaining P3s
   above — recorded, not dispositioned (the close pass is
   behavior-preserving).
3. The §9.5 entry/exit-country flag surface (M4 lane) and the
   milestone's own tracked items ride their named lanes.

## 2026-08-26 — MILESTONE 3 COMPLETE (the four-PR stack)

M3 (server selection) is delivered in code as the planned stack, all
four branches verdict-complete and close-passed, none merged yet
(every merge is the owner's call, bottom-up):

- **PR-1 `m3/selection-core` (PR #5, U1)** — the pure core: FR-23P
  hard filters with the FR-22 structured elimination report,
  exact/special matching with the no-fallback invariant, the
  official/balanced/load policies with SPEED-SORT REJECTION, the 20k
  benchmark at ~105 ms against the 500 ms bar. RUST PASS + QA
  CONFIRMED; the exact-refusal diagnosis P2 fixed red-first.
- **PR-2 `m3/group-registry` (PR #6, U2/U3)** — the generated
  registry (golden + taxonomy + M49 gates), FR-23Q physical-country
  precedence, the T-33 ranking discipline, the six regional groups.
  RUST PASS + QA CONFIRMED; P2-1's generation-side taxonomy gate
  closed the plan's gap; P2-2's disposition is the honest unrecoverable
  record.
- **PR-3 `m3/secure-core-latency` (PR #8, U4/U5)** — routed Secure
  Core targets and the bounded on-demand prober. SEC PASS / RUST
  PASS / QA CONFIRMED-WITH-GAPS; the verdict round's two surviving
  mutants (the window asymmetry, the RateLimited passthrough) pinned
  in the fix lane.
- **PR-4 `m3/select-surface` (U6/U7)** — the wire family (additive,
  schema-regenerated, version held), the daemon selection engine
  (catalog strict-read seam, FR-23Q composition, the entitlement +
  empty-capability PF composition, the prober wiring with the
  write-back contract), the SDK wrappers, and the U7 CLI surface.
  SEC PASS / RUST PASS / QA CONFIRMED-WITH-GAPS; the surviving
  shortlist-cap mutant pinned after the verdict round.

The stack discipline worked as the owner rule intended: each PR was
independently coherent and verdict-complete underneath the next
(PR-1's exact-single-candidate exemption decision fed forward as
normative text; PR-2's open P2 on catalog revisions was answered by
PR-3's 7a897f8 and PR-4's dual-stamp provenance; PR-3's track items —
priority order, the write-back contract, the no-logging executor —
landed IN PR-4 with red-first pins), and the one wire-freeze-relevant
step (U6's schema) landed last, after every behavior it exposes was
pinned underneath it (the plan's own rollout rule).

Incidents, honestly recorded:

- **Two usage-limit wipeouts** hit in-flight M3 lanes (the M2
  incident class — every lane killed silently). Recovery followed the
  M2-established protocol: git-log autopsy per lane, salvage briefs,
  red-recreation for salvaged WIP; PR-3's 0bc0693 records one
  artifact (PolicyProvenance's header "lost in the WIP recovery"),
  and the sequential-dispatch standing rule held afterwards.
- **The moving-base rebases**: PR-1's tip moved repeatedly under the
  stack (61e54db's exemption, 80e815a's tightening mid-PR-2-close,
  and the later round-3 pair at 758ffc2) — PR-2's two rebases
  hand-repaired one select() conflict and left the stranded
  Random-arm bisect hazard (three individually-red intermediates,
  disclosed in PR-2's entry); the merge-time rebase of PR-2 must keep
  the Random arm inside the policy match (the recorded hazard shape).
  PR-4 based itself on PR-3's fix-lane tip (0bc0693) and its own
  verdict-round pin (22c2797) postdates the round — the GAP-2 story,
  recorded in PR-4's entry, not a rebase.
- **The bea8f4d fmt class recurred once in-PR** (125bb00's probe.rs
  reflow, disclosed in ab39b69) — caught inside the PR, one commit
  later.

The M3 track items that name later milestones: FR-23E's
connection-plane composition and the §9.5 entry/exit flags (M4);
GAP-1's entitlement-cell pin, the per-server PF capability source,
sec's session-lane gating of the entitlement fetch, FR-23U's
pin/unpin and copy-to-profile (M6); E2E-23/24 (the M6 staging lane);
the P3 list in PR-4's entry above.

## 2026-08-27 — Codex PR#9 round 7 (post-completion, pre-merge)

One P2, verified GENUINE and fixed red-first at 5dade73: the
entitlement wait consumed its CONFIGURED budget
(`entitlement_fetch_budget_ms`, validation ceiling 9500 ms)
independently of the 9 s request deadline `resolve()` arms — a slow
fetch could overrun the daemon's own deadline toward the IPC
client's 10 s timeout before selection or reply work began,
contradicting the round-3 one-deadline invariant the code itself
documents. `entitlement_composition` now takes the request deadline
and min()-clamps the wait to its REMAINDER (the configured budget
only tightens, never extends); the timeout warn/error report the
EFFECTIVE clamped wait; the refusal stays the fail-closed typed
EntitlementMissing. Pins: the clamp arm (E0061 red; ~250 ms refusal
under a nearly-spent deadline with a never-landing adapter) and the
budget arm (250 ms floor binding under a far deadline, lower AND
upper bounds — the upper kills the reviewer's "deadline replaces
budget" mutant). RUST PASS, no P1; its two P3 track items join the
P3 list (the zero-remainder edge test; the sections.rs budget doc's
stale 10 s framing).

## 2026-08-28 — Codex PR#9 round 8 (post-completion, pre-merge)

TWO findings, both verified GENUINE against the recorded contracts
(FR-23H/FR-23S, DoD item 6's entitlement-aware special selections,
the parity vocabulary `servers.p2p|tor|secure-core: entitlement:
paid`), fixed red-first at 287736e:

- **P1 — the plan-feature capability gate.** `FeatureAllowances`
  were composed but never enforced: the tier stage was the only
  gate, so the fixture's tier-0 GB-P2P handed a FREE account a
  successful P2P selection, and a free Secure Core request died at
  the tier stage's no-eligible-server instead of FR-23S's precise
  entitlement error. The daemon now gates the REQUEST
  (`unmet_capability`): a request naming p2p/tor/secure-core (the
  Special classes, `--require`/`--prefer`, the routed target,
  groups merging such constraints — max-security) under an
  allowance that is not `Some(true)` refuses typed
  EntitlementMissing BEFORE the core runs — the fourth member of
  the request-gate family (gateway business r4/5, paid-location
  r5/6, PF composition), fail-closed on an uncomposed snapshot.
  The tier stage stays the CANDIDATE filter (the entitlements
  model's recorded boundary, restated in its module doc). The
  AVAILABILITY twin reads the same rule from the cached snapshot
  (`entitlement` / `entitlement-composition-missing`) — the r6
  agreement invariant extended to the special groups. Deliberate
  behavior change, disclosed: login-free special selections now
  refuse fail-closed (family semantics);
  `random_draws_os_entropy_and_specials_map_to_features` moved to
  the paid fixture.
- **P2 — FR-23T's `feature_difference`** hard-coded `Vec::new()`
  under a wire doc claiming selection "satisfies or refuses" —
  false for the OPTIONAL arm (optional features weight ranking,
  never eliminate). The core now exposes `feature_holds` — the ONE
  evaluation vocabulary the required stage, the feature-match term,
  and the daemon's difference report share (both private dispatch
  sites refactored onto it) — and the daemon reports the
  requested-but-absent optional features through it; wire doc
  rewritten, schemas regenerated.

Pins: eight daemon tests (the four free refusals, the paid
non-regression, the fail-closed login-free, availability agreement
across the three snapshot states, difference reporting on both
arms) + the core vocabulary pin. RUST PASS on all seven review
gates, no P1; track items: the group_availability triple
lock-acquisition (joins the listing-reads P3), the optional-tor
naming pin (P3), plus the r7 pair. The precedence note (free +
`--require secure-core` now reads EntitlementMissing where it read
the Standard-fleet contradiction — both typed, gate-before-core)
is deliberate.


## 2026-09-08 — Codex PR#9 round 9 (post-completion, pre-merge)

TWO P1 findings, both verified GENUINE against the record, fixed
red-first at 4fb01e8:

- **P1a — exact-name capability parity.** An exact-SERVER target
  carried no capability constraint, so `select server GB-P2P`
  selected under a FREE account while `select p2p` refused — the r5
  gateway-parity lesson (exact names must not bypass a gate the
  class enforces) applied to the round-8 capability gate.
  `unmet_capability` now classifies the named logical's gated bits
  from the catalog, and the gate-review hardening folded in before
  push: the fold runs across EVERY same-named logical (the store
  parses no name-uniqueness constraint; first-match classification
  would let a later duplicate carry the bit — same quantifier as
  the r5 gateway gate's `.any()`), and Secure Core classifies by
  the core's own fleet vocabulary (the routed shape OR the bit — a
  tier-0 bit-less CH→SE logical is a Secure Core server). Pin:
  `exact_name_classification_folds_duplicates_and_route_shapes`
  (both shapes selected under free pre-fix — red analytic per the
  gate review's construction; the shape is identical).
- **P1b — FR-23G's backend authority.** "For a free plan,
  ProtonWire must request... backend-authorized random server
  changes" — the registry's `proton-backend-when-required`
  annotation whose core resolver test says the daemon boundary must
  honor it was never examined: free/uncomposed random requests drew
  LOCAL entropy and returned a locally invented winner. The backend
  change-server path lands with the session lane; until then local
  random NEVER simulates it — non-paid/uncomposed random (the
  Random target, the proton:random-country group) refuses typed
  NotImplemented (fail-closed); PAID keeps local random (the
  authority binds when-required). The availability twin reads
  `backend-selection-required` from the cached snapshot — never a
  false available while connecting refuses (the r6 invariant).
  Disclosed behavior change: login-free random now refuses
  (`random_draws_os_entropy` moved to the paid fixture).
  `GroupAvailability`'s reason-vocabulary doc was stale (r6's
  entitlement/account-tier tokens missing) — refreshed wholesale
  with the new token; schemas regenerated.

Pins: five new tests + the classification-hardening pin + one
updated. RUST PASS on all six review gates, no P1; the gate
review's two P3 hardening items are LANDED in the same commit
(duplicate-fold + route-shape SC), leaving no new track items from
this round beyond the standing list.


## 2026-09-11 — Codex PR#9 round 10 (post-completion, pre-merge)

TWO findings, both verified GENUINE, fixed red-first at 9560cc7 —
plus the rust-reviewer gate's own P1, fixed in the same commit:

- **P1 — the entitlement seam's cross-account leak.** `install()`
  swapped only the adapter cell: the in-flight slot AND the cached
  snapshot of the OLD account survived a replacement, so a selection
  for the NEW account could join the stale slot (especially after an
  earlier waiter timed out and left it parked) and consume the
  previous account's MaxTier/IsBusiness — paid-tier or gateway
  selection under the wrong account. Fix: an adapter GENERATION
  (bumped on install, which also drops the slot and the cache);
  every slot carries its stamp; joiners compare stamps — a parked
  older-generation slot is replaced with a fresh worker, never
  joined.
- **The gate's P1 — the post-wait write-back.** The stamp guards
  JOINING, not the parked slot's own waiter's effects: a waiter
  whose worker lands AFTER a replacement executed
  store_snapshot/invalidate unconditionally — parking the OLD
  account's snapshot into the NEW account's (post-clear) cache
  (indefinitely: the listing is network-free), or symmetrically
  wiping a fresh cache with a stale NoAccess. Fix: the post-wait
  generation re-check — a landed outcome under an older stamp
  refuses fail-closed ("belongs to a replaced account session") and
  writes nothing.
- **P2 — authoritative-unusable snapshots never withdraw the
  cache.** A fetched NoAccess/Waitlisted or absent-MaxTier response
  refused selection but left the last-good snapshot cached, so the
  network-free listing kept reporting paid group availability the
  newest authority withheld. Both refusal arms now invalidate the
  cache. The distinction is pinned: a TRANSPORT failure (says
  nothing about the account) keeps the last-known-good serving the
  listing; Api/Malformed are parse-side, equally non-authoritative.

Pins: the fresh-worker composition under a new stamp, the cache
reset on swap, the late-landing race (DelayedEntitlements lands
after the swap — pre-fix A's paid selection served AND parked in
B's cache), NoAccess + absent-MaxTier invalidations, and the
transport-keeps-cache distinction (a first-serves-then-fails
adapter — a mutant invalidating on every error dies). New fixtures:
no_access()/no_max_tier()/DelayedEntitlements/
TransportFailingAfterFirstFetch. rust-reviewer: FAIL on gate 1
(its own post-wait P1 — the fix-verdict loop held: no push or
thread replies until the fix existed) → fixed in-commit and
re-gated green; its P2+ pin landed with it. Note: the two-worker
window on mismatched replacement (bounded, once per swap) is the
disclosed soft edge of the generation scheme.

## 2026-09-11 — PR#9 close passes over rounds 7-10 (owner-requested, pre-merge)

The stack's earlier refactor + doc close passes predate the four
bot-review rounds; the owner asked whether they had run since. They
had not — dispatched both over 4119a0e..9560cc7 (~1.4k insertions:
the deadline clamp, the capability gate, exact-name classification +
the FR-23G authority, the generation-bound seam).

**Refactorer: PASS with 4 wins / 6 recorded rejections** (5ceb15c):
the FR-23G predicate shared by the gate and its availability twin
(one spelling — the r6 agreement invariant made structural; the
twin's two cached reads become one), the names() closure in
unmet_capability, the availability_of() test helper (9 in-range
chains; the pre-range r6 sites deliberately untouched) + one
name-level clarity rename, and the generation accessor at the
load-before-lock site (order now stated). Rejections with reasons:
GateOutcome unification, the two-field struct, the classification
fold, the race-shape fixture merge, the single-site difference
extraction, and the pre-range pf_entitlement/paid-location tri-state
predicate (first item on the tracked listing-reads P3 lane).

**Doc-writer: FAIL → fixed in-commit** — its P1: the wire doc on
SelectionModifiers::optional_features still claimed "never
eliminate," false since r8 for the plan-gated capabilities (the
mirror image of the r8 feature_difference rewrite, missed then);
caveat added, schemas regenerated. Its P2s: the
entitlement-composition-missing token doc under-enumerated (also
paid-location groups and the core's composition requirement), and
the module-doc composition map missing r9/r10 (the FR-23G gate now
in item 5; exact-name classification + the generation/invalidation
scheme in item 3) — both landed; its P3 naming wobble (regional vs
paid-location gate) resolved to "paid-location"; its P3-5 is r7's
already-tracked sections.rs item. Everything else verified accurate
(the seven reason tokens, the entitlements.rs allowance paragraph,
every FR/round cross-reference, CLI/README drift — none).

Gates: daemon 76+6, frontend-api 26, fmt/clippy clean, schema-gen
regenerated. The close-pass rule is re-armed for any future round:
each bot round lands real code, and the passes must follow.

## 2026-09-11 — Codex PR#9 round 11 (post-completion, pre-merge)

THREE findings, all verified GENUINE, fixed red-first at 0367738
(the round fired mid-close-pass, before the r7-r10 passes' push had
settled):

- **P1 — the probe transport/endpoint mismatch.** The TCP connector
  (`TcpStream::connect_timeout`) probed the WIREGUARD-UDP mapping's
  endpoint FIRST — a UDP port cannot complete a TCP handshake on a
  real network, so explicit latency and latency-weighted selections
  refused for nearly every candidate (only first-mapped-ports that
  happened to accept TCP answered). The injected test seams decided
  answers, masking it. The endpoint resolution prefers the
  TCP-COMPATIBLE mappings (TCP, then TLS; the same-host port
  measures the same path), UDP kept as the last-resort attempt.
- **P1 — replacement atomicity.** install() published the new
  adapter BEFORE bumping the generation (a new-session/old-
  generation window: a request could join a completed old-account
  slot and pass the post-wait check), and the post-wait
  check-to-write pair raced a replacement between them (the old
  result repopulating the just-cleared cache). The whole transition
  is ONE serialized step under a transition mutex (install:
  adapter+generation+slot+cache; the composition: re-check through
  the snapshot writes). The lock discipline is stated on the field —
  the gate review corrected the commit's first lock-order claim (no
  global order; statement-scoped guards; the slot path's torn reads
  are safe via the stamp).
- **P2 — resolved-request provenance.** `requested_features` was
  built from the raw modifier arrays, so `select p2p` answered `[]`
  while its hard filter applied p2p. The list now derives from the
  RESOLVED request's constraints (target-implied, group-merged,
  order-preserving dedupe), the inverse feature_token map pinned
  against `as_str` (the gate review's parity pin), wire doc updated,
  schemas regenerated.

Pins: the port-recording TCP/TLS preference test (deterministic red
— the UDP ports were recorded pre-fix), the three-arm provenance
test (special target, group merge, dedupe), the six-variant token
parity loop, and the 50-swap atomicity soak (analytic red,
disclosed). RUST PASS with conditions — its two P2s (the dedupe,
the stale wire doc) and parity pin landed in-commit; tracked: the
secure-core target's empty requested_features (target-vs-feature
vocabulary question, owner decision) and the group-optional
difference mirror (unreachable today — no registry group declares
optional features).

## 2026-09-11 — Codex PR#9 round 12 (post-completion, pre-merge)

TWO P2 findings, both verified GENUINE, fixed red-first at fbb7770:

- **P2 — the physical-country double-read.** The group arm read the
  cached location for FILTERING; the FR-23T provenance block re-read
  it — a location.json refresh between the reads excluded one
  country while the result claimed another
  (fastest-excluding-my-country excluding GB, selecting CH,
  reporting DE); a transient second-read failure could omit the
  provenance entirely. The location cache is read ONCE per request
  now and the value carried through both consumers.
- **P2 — revision-bound probe state.** The probe table keyed
  observations by logical id alone — a catalog refresh keeping ids
  but changing endpoints let the 15-minute reuse window rank the
  NEW catalog with OLD-address RTTs, violating the table's own
  contract. The table now records the revision key (etag when
  present, else the fetched timestamp — etag-less refreshes still
  clear) under ONE lock with the states: the reconcile clears on a
  changed key, and the write-back RE-VALIDATES (a concurrent round
  straddling a refresh cannot write its observations into a newer
  revision's table — the straddling request still consumes its own
  coherent merged view).

Pins: the first-read-GB/then-DE location seam (the reported country
is the country that filtered; the single-read contract) and the
etag-swap re-probe test with the etag-None/fetched-timestamp arm.
RUST PASS with two P2 conditions — both landed in-commit (the
one-lock fold + write-back re-validation; the None fallback), plus
its P3s (the stated lock discipline; the parameter order). The
round-11 doc-CI lesson held: cargo doc ran in the local gate set.

## 2026-09-11 — Codex PR#9 round 13 (post-completion, pre-merge)

A stack-wide check (the owner asked; #5/#6/#8 clean) surfaced TWO
more P2 findings on PR #9, both verified GENUINE against the wire
contracts, fixed red-first at 885d68d (+ the gate pin at fc232d1):

- **P2 — the unvalidated explicit physical country.** The wire
  contract on `--physical-country` is "uppercase ISO 3166-1 alpha-2
  — non-canonical input refuses typed, never approximated," but the
  value only validated when a target CONSUMED it (the
  country-excluding groups) — `select fastest --physical-country
  gb` succeeded and copied the lowercase value into
  `PhysicalCountryValue` provenance. The modifier now validates at
  the boundary, before the catalog read and every gate, through the
  core's own grammar (`validate_country`, now exported — one
  vocabulary, the feature_holds precedent).
- **P2 — the unreachable dedicated refusal.** The taxonomy defines
  `SecureCoreUnavailable` (exit 17, "No Secure Core route satisfies
  the request") but the daemon mapped every empty candidate set to
  the generic NoEligibleServer (exit 5). The error mapper is
  REQUEST-AWARE now: ConstraintsNotSatisfied under a routed
  SecureCore target returns the dedicated code, the FR-22 report
  riding details; the PF arm derives from the resolved request's
  constraints (the old modifier-only binding dropped — resolved ⊇
  modifiers by the union merge, and a future PF-declaring group
  would then fire the explanation where it genuinely applied).

Pins: the non-canonical refusal (lowercase `gb` under fastest —
pre-fix Ok with `gb` provenance; canonical GB still reports) and
the dedicated code (a paid JP→GB request over the CH→SE-only
fixture — pre-fix NoEligibleServer) + the gate review's combined
PF+SC arm pin (fc232d1: the dedicated code keeps the M6
explanation). RUST PASS, no P1/P2; tracked: the boundary-precedence
extension (SC entry/exit and excluded_* countries still validate
inside the core, after the gates — codes consistent once reached,
pre-existing) and the standing list. The gate's taxonomy sweep
confirmed no other defined code has landed semantics without an
emitter — exit 17 was the last.

## 2026-09-11 — Codex PR#9 round 14 (post-completion, pre-merge)

TWO findings, both verified GENUINE, fixed red-first at edd449e:

- **P1 — the UDP last resort.** Round 11's TCP-first reorder kept
  the UDP mapping as a fallback endpoint, but the connector is
  TCP-only — a UDP-only physical's probe (the store's committed
  fixture carries such shapes) was a guaranteed-fail handshake
  burning the round's timeout budget. Only TCP-compatible mappings
  resolve now (TCP, then TLS; the legacy EntryIP:443 fallback
  stays): a UDP-only candidate is honestly UNRESOLVED — the
  no-observation path, never an incompatible attempt.
- **P2 — the wall-clock probe ages.** The probe table's ages ran on
  epoch wall time — a backward clock correction (admin fix, VM
  reset) made every entry future-dated: saturating age 0, stale
  RTTs treated fresh and failed probes rate-limited until wall time
  caught up. The probe clock is now the daemon-UPTIME MONOTONIC
  clock (a LazyLock start instant) — future-dated entries cannot
  exist. Wall time stays the cached documents' domain (S7's guarded
  scheduler).

Pins: the UDP-only refusal (pre-fix the seam ANSWERED the UDP
endpoint — a selection succeeding on a probe that cannot happen on
a real network; post-fix the typed latency-data refusal with ZERO
connects), the monotonic-contract pin (the default clock reads
uptime-relative ms, never ~1.7e12 epoch), and the gate review's
companion pin (mixed catalog: a UDP-only member neither poisons the
round nor wins the latency ranking; the EntryIP:443 fallback arm —
previously uncovered — resolves). RUST PASS, no P1/P2; its P3s
landed in-commit (stale prose corrected; the mechanism note below).
**Mechanism correction, recorded per the gate review:** an
endpoint-unresolvable PLANNED id counts as attempted (run_planned
records before the executor's None) and KEEPS its 60 s reservation —
inert (no endpoint to hammer), budget-safe (probe cap == shortlist
cap), cleared by the revision reconcile; this round's first commit-
message draft wrongly claimed those ids were released.

## 2026-09-12 — Codex PR#9 round 15 (post-completion, pre-merge)

FIVE findings (2x P1 + 3x P2 — the largest round), all verified
GENUINE against the config schema, the resolver contract, and the
CLI surface; fixed red-first at 52dd4de (+bf199a0):

- **P1a — the stale round.** The r12 reconcile ran in its own lock
  before planning and cleared on ANY mismatch with no ordering: a
  round holding an OLD catalog reaching probe_round after a newer
  round WIPED the newer observations, and its rejected write-back
  stranded 60 s reservations in the newer table. The reconcile now
  runs INSIDE the planning lock, ORDERED by the fetched timestamp
  (ties under different keys concede — same-second refreshes are
  unknowable): a stale round plans over an empty view, PROBES its
  own catalog, reserves nothing, writes nothing. **The gate's own
  two P1s on the first fix, fixed in-commit:** the stale branch
  first returned empty DECISIONS (probing nothing — a latency
  request refused LatencyDataUnavailable), and the red-first pin
  was VACUOUS (park-then-read captured the swapped revision — the
  gate ran it 10x and proved the stale path had zero coverage).
  The repaired pin reads-then-parks and asserts the connect count
  grew. A same-second etag tie is conceded, not wiped (the gate's
  P2 folded in).
- **P1b — configured Secure Core exclusions.** The operator's
  excluded entry/exit jurisdictions were composed by nothing —
  `select secure-core` returned routes through configured-excluded
  countries. Unioned (deduped) into every resolved routed request
  — direct and group (max-security) — via one shared helper, with
  the AVAILABILITY TWIN (the gate's r6-invariant catch: the listing
  evaluated the un-unioned request and reported the group available
  while connecting refused).
- **P2a — the regional default ranking.** The configured
  regional_default_ranking had no effect (the resolver saw only
  --by; a latency default never probed). It applies when no
  explicit --by — ONLY to PaidLocationSelection groups (Proton
  groups forbid overrides). Tracked (gate): the origin-coupling
  note, and the availability/latency-default refusal widening.
- **P2b — the dry-run surface.** `Command::Connect` parsed only
  --by/--protocol, so the `connect --dry-run` alias rejected every
  other documented modifier while presented as the select surface.
  The full modifier set parses now; the dry-run populates them; the
  non-dry-run arm refuses ALL of them (the gate's catch: three Vec
  flags first escaped the discipline).
- **P2c — the region taxonomy.** Any string validated while the
  daemon resolved against the compiled registry regardless. A
  parse-time VOCABULARY now (RegionTaxonomy, one spelling — the S3
  discipline; the store's assert_rejected idiom forced the enum,
  not a validate() check), with the daemon-side drift guard pinning
  the id against the live registry's taxonomy_revision().

Pins: SC exclusion refusals (entry, exit-through-group, control,
availability twin), the regional default (applies, explicit wins,
never leaks), the repaired stale round (read-then-park + the probe
count), the CLI parse, the store vocabulary, the drift guard. The
gate's tracked items: the origin-coupling guard, the
latency-default availability widening, non-dry-run refusal pins for
the new flags. Process note, honestly recorded: the first fix draft
also INVERTED the write-back condition (caught by the existing
answered-probes pin pre-push) and a clippy arity warning escaped a
rushed push (bf199a0, caught watching CI).

## 2026-09-16 — Codex PR#9 round 16 (post-completion, pre-merge)

THREE findings (P1 + 2x P2), all verified GENUINE, fixed red-first
at 1d6b1ec:

- **P1 — the direct-location arms.** FR-23G permits a free plan only
  the fastest eligible connection and backend-authorized random
  changes; naming a location (country/state/city/exact server) is
  the paid capability HOWEVER addressed — but only the r5 regional
  GROUP path checked it, so a free account could `select country GB`
  over tier-0 members: locally simulated paid location selection.
  The gate refuses unless composed-PAID, placed AFTER the capability
  gate (an exact server naming a gated feature keeps its more
  precise refusal). Deliberate, disclosed test fallout: the r1
  tier-stage test now pins the gate (its stage semantics live on in
  the fastest-country group arm — groups are not named locations);
  the PF composition tests moved to FASTEST targets; the
  direct-target tests install the paid fixture.
- **P2 — per-request SC exclusions over IPC.** FR-23C's entry/exit
  exclusions were config-only (no wire fields). SelectionModifiers
  gains them (additive, default-empty; the Select request's
  modifiers BOXED to hold ClientMessage's variant-size discipline —
  wire-identical under serde and the schema), composing in both
  arms; the core's FR-23F rule refuses them typed under non-SC
  targets; the CLI exposes the flags on both select and connect.
- **P2 — probe parallelism.** latency_probe.parallelism (default 4)
  was declared and validated but never read — the serial run could
  attempt only ~10 of 20 candidates inside the 8 s round deadline
  (750 ms timeouts), the rest eliminated for missing latency.
  run_planned now executes bounded-parallelism windows
  (std::thread::scope; the executor trait &self + Sync; cancelled()
  between windows; per-probe timeouts stay the round clamp;
  attempted order stays shortlist order).

Pins: the four-arm location test (free country + exact server, the
uncomposed fail-closed, paid control, FASTEST-the-free-surface), the
wire-exclusion pair (routed refusal with the dedicated code; the
FR-23F typed refusal elsewhere), and the concurrency high-water pin
(>= 2 in flight at parallelism 2; the serial pre-fix high-water is
1). Process notes, honestly recorded: a batch of blind perl edits
corrupted two test openings mid-round (repaired by hand before
commit — the compile gate caught them); clippy discipline held
pre-push this time (the cast, the unused mut, and the enum-size
boxing all landed in the amended commit).

## 2026-09-16 — Codex PR#9 round 17 (post-completion, pre-merge)

TWO findings, both verified GENUINE, fixed red-first at fe84b88
(the round fired during round 16's CI wait; the audit job also
caught RUSTSEC-2026-0285 against rustls 0.23.43 — a semver
lockfile bump to 0.23.45 at f857e20, no code change):

- **P1 — the random override bypass.** A RANDOM target IS its own
  ranking, but `select random --by official` converted the policy
  BEFORE the target mapped to Fastest — the FR-23G backend-authority
  gate (keyed on the RESOLVED policy) skipped, and a free account
  got a locally-selected "random" winner. The override refuses
  typed at the boundary now, for every plan. The gate review's
  (target, --by) matrix sweep found no analogous shape: "random" is
  not a parseable mode, Proton groups refuse overrides outright,
  and every other gate keys on the wire target or the resolved
  constraints, which --by cannot alter.
- **P2 — boundary country validation (round 13's tracked item,
  landed).** A non-canonical target read differently by plan: the
  r16 location gate shadowed the core's validation for free
  accounts (EntitlementMissing/exit 4) while paid accounts read
  InvalidParams/exit 2. Every country-ish wire input — the Country
  target, the SC entry/exit arms, the excluded / entry-excluded /
  exit-excluded lists, the explicit physical country — validates at
  the boundary before any entitlement gate (one closure over the
  core's grammar; the core re-validates as defense-in-depth).

Pins: the random-override refusal (free + `random --by official`
pre-fix returned a LOCAL winner; the paid arm refuses identically)
and the boundary validation (free + `country gb` pre-fix exit 4;
the SC exit arm, the exclusion lists under a gated target, and the
SC exclusion lists — the gate review's order-vacuity and
unpinned-arm catches all landed in-commit, plus its flag-spelling
message nit). RUST PASS; tracked: the FR-23F entry==exit
cross-field rule still validates core-side (the next boundary
item, same shape — contradictory pairs, not non-canonical codes).

## 2026-09-16 — Codex PR#9 round 18 (post-completion, pre-merge)

THREE P2 findings, all verified GENUINE, fixed at 8ecc61a:

- **P2 — adapter capture under the transition.** single_flight_slot
  loaded the generation before any lock shared with install() — an
  install completing in between spawned an old-stamped worker over
  the new adapter; the post-wait re-check refused its outcome, but
  the stale slot then made the NEXT request spawn a second worker
  on the same adapter (the one-worker bound defeated, bounded once
  per race). The generation, adapter, and slot capture now holds
  the transition lock (r10/r11's discipline completed).
- **P2 — the active-revision tie watermark.** A same-second etag
  change made the r15 tie rule's FIRST stamper permanent — the
  newer ACTIVE revision, losing the tie race, re-probed forever
  (no reuse, no rate-limit, never writing). The table now records
  the ACTIVE revision watermark (noted at each round's entry): on
  a tie the active key REPLACES the table; non-active tied keys
  (older in-flight rounds) concede. Red-verified against the r15
  rule by temporary revert — the reuse assert fails exactly there.
- **P2 — one snapshot per availability response.** groups_catalog
  reread the cached snapshot per row; a replacement/invalidation
  mid-listing could mix the old account's tier with the new
  account's allowances (a regional group reading available on a
  dead paid tier). One clone per response now; group_availability
  takes the caller's snapshot for every entitlement fact; the dead
  cached_entitlement_tier helper removed.

Pins: the tie-watermark test (deterministic, red-verified);
(a)/(c) are nanosecond/mid-call windows with structural fixes and
disclosed analytic reds — the r10/r12/r15 consistency pins stay
green. RUST gate: PASS with the pin/message catches landed
in-commit (flag-spelling names, the order-vacuity fix, the
unpinned arms) — see rounds 17/18 entries.

## 2026-09-16 — Codex PR#9 rounds 18-19 (post-completion, pre-merge)

Round 18 (3x P2, fixed at 8ecc61a): single_flight_slot captures the
generation/adapter/slot under the TRANSITION lock (an install
completing between the old generation load and the slot lock spawned
an old-stamped worker over the new adapter — its refused outcome
left a stale slot that spawned a SECOND worker, defeating the
one-worker bound); the ACTIVE-revision watermark (a same-second etag
change made the r15 tie rule's first stamper permanent — the newer
active revision re-probed forever; the watermark lets the active key
REPLACE a tied table, non-active tied keys concede; red-verified by
temporary revert); ONE entitlement snapshot per availability
response (per-row rereads could mix accounts mid-listing — one
clone, every entitlement fact derived from it, the dead helper
removed).

Round 19 (4x P2, fixed at b57bf61): the parallelism ceiling
(1..=64 validated; the window reserves at most the shortlist length
— u32::MAX would abort the first latency request); the dedicated
PROTOCOL refusal (the LAST eliminating stage keys the code: protocol
emptied what survived everything else -> ProtocolUnavailable/exit
18, report riding details; two pre-existing pins updated to the
dedicated code); the availability twin ('protocol-unavailable', the
account-tier treatment); and the MONOTONIC watermark — the bot
caught r18's own fix (arrival-order authority let a paused old-catalog
round steal the watermark and replace the newer table): the
watermark keys on the catalog-read SEQUENCE now, earlier reads'
notes rejected. Pins: the ceiling, the dedicated code, the reason,
and the watermark unit contract (the end-to-end interleaving
unconstructible — both pause seams have guards — disclosed).

## 2026-09-16 — Codex PR#9 round 20 (post-completion, pre-merge)

THREE P2 findings, all verified GENUINE, fixed red-first at 68d80db:

- **P2 — the read-time sequence.** The r19 catalog-read sequence
  stamped AFTER cached_catalog() returned — a request paused
  mid-read could take a LARGER sequence than a later-started read,
  winning the watermark with its stale key (clearing the newer
  table). The stamp now precedes the load: read STARTS order
  strictly, pause or not. (Analytic red — the pause sits between
  adjacent statements; the r19 watermark unit pin holds, and the
  field comment records why the unused-slot-on-refusal price is
  correct.)
- **P2 — the last-stage tier reason.** The account-tier availability
  reason fired on ANY tier elimination — a free snapshot over a
  pool where paid rows die at tier AND surviving tier-0 rows die at
  protocol read 'account-tier' (upgrade advice!) though upgrading
  would not make the survivors compatible. Both precise reasons now
  key on the LAST eliminating stage, one rule for tier and
  protocol; the protocol reason's plan-relative reading (no
  SELECTABLE member under the current plan) documented.
- **P2 — the FR-23F boundary (r17's tracked pair).**
  'secure-core CH→CH' validated each side but not the cross-field
  contradiction — the capability gate shadowed it for free accounts
  (exit 4) while paid accounts reached the core's InvalidParams
  (exit 2). The equality check is at the boundary now:
  plan-independent semantics, the core's own check retained as
  defense-in-depth.

Pins: the mixed-pool tier test (location CH so tier-0 GB rows
survive to protocol while paid rows die at tier — pre-fix
account-tier) and the equal-sides refusal (free + CH→CH pre-fix
EntitlementMissing). RUST gate PASS; its tier-positive-pin P2+ was
ATTEMPTED and is genuinely unconstructible — resolve_group reads
the FROZEN registry by id, so no synthetic entry can reach the
filter path (the attempt read no-eligible-server through the
unknown-group arm, caught before commit) — recorded as the tracked
item it was tagged to be, with the registry seam as its named
lane. Its doc-nit and comment-reword catches landed in-commit.

## 2026-09-17 — Codex PR#9 round 21 (post-completion, pre-merge)

TWO findings — the first CHALLENGED with the record, the second
TRACKD on its existing disposition (the severity-tuned rule's exit:
not every bot round lands code):

- **P1 — "wire the entitlement adapter into production" (CHALLENGED,
  the round-6 finding re-derived).** The production SelectionEngine
  constructs an empty EntitlementProvider — true, and it is one of
  THREE deliberately empty cells (CatalogService, AuthProvider,
  EntitlementProvider), each following the recorded session-lane
  idiom: the login family guards through with_auth and answers the
  typed no-engine-installed refusal for EVERY request (BeginLogin,
  RefreshSession, Logout, FIDO). No production path constructs a
  Muon session — the finding's "logged-in free account" cannot
  exist in this build; the empty cell IS the documented login-free
  M3 surface, and every capability gate since r8 fail-closes on
  the uncomposed state. The install is M4's one-liner beside the
  auth install when the session engine lands.
- **P2 — sequential-fetch rate abuse (TRACKED, the existing item
  strengthened).** Sequential Selects each fetch (single-flight
  covers only concurrency) — the genuine abuse shape for the
  unconditional-composition tracked item the PR-4 close already
  dispositioned as the M6 session/PF lane's owner call ("it moves a
  network read"). The bot's rate-abuse angle is recorded WITH that
  item as the concrete shape: a per-account inter-fetch interval
  (the probe table's 60 s hammering guard is the in-repo precedent)
  or freshness-bounded reuse — decided alongside composition
  gating, at the lane owning network-read policy. Unconstructible
  today (no adapter installed), firing exactly when the session
  lane lands.

## 2026-09-17 — MILESTONE 3 MERGED (the four-PR stack, one go)

The owner merged the stack bottom-up in one pass (all four at
2026-09-17T12:03Z): #5 (m3/selection-core) → #6 (m3/group-registry)
→ #8 (m3/secure-core-latency) → #9 (m3/select-surface). Master tip
7d873c8. Post-merge verification: master synced, the full suite 29/29
targets green, the xtask validation suite PASS (manifest/dep-graph/
m49/groups-gen/schema checks all green; the two M8 stubs disclosed).

The PR#9 bot-review saga in full — TWENTY-ONE rounds, every one
dispositioned (fixed red-first, challenged with the record, or
tracked on its named lane):

- r1-r6 (pre-stack-merge): the entitlement tier stage, the
  group-modifier merge, the probe deadline and reservations (r1);
  the bounded composition + release (r2); fail-closed budgets + ONE
  9s request deadline + the hammering guard (r3); snapshot
  validation + the gateway gate + single-flight + the network-free
  listing (r4); the broadcast slot + the paid-location gate +
  exact-server gateway parity (r5); identity-checked clearing + the
  availability gate + variant-preserving errors (r6). The
  production-install finding challenged with the session-lane
  deferral (re-challenged r21).
- r7: the deadline clamp (budget min the request deadline's
  remainder).
- r8: the plan-feature capability gate (the fourth request-gate
  family member) + feature_difference honesty + core feature_holds.
- r9: exact-name classification (r5's lesson generalized; two gate
  hardenings) + FR-23G's backend-random authority.
- r10: adapter GENERATIONS + the post-wait re-check + authoritative
  cache invalidation (the rust gate's own P1 fixed in-commit).
- r11: TCP-compatible probe endpoints + install atomicity (the
  transition mutex) + resolved-request provenance. Lesson: cargo doc
  is a local gate.
- r12: one location read per request + revision-bound probe state
  (write-back re-validation; the gate's two conditions in-commit).
- The r7-r10 close passes: refactorer 4 wins/6 rejections;
  doc-writer P1+2xP2.
- r13: boundary physical-country validation + SecureCoreUnavailable
  (exit 17) reachable.
- r14: TCP-only probe endpoints (UDP dropped) + the monotonic
  uptime probe clock.
- r15: the five-finding round — the stale-round ordering (the gate
  caught my own two P1s: empty decisions; the vacuous pin), SC
  exclusions + twin, the regional default, the dry-run surface, the
  taxonomy vocabulary.
- r16: the direct-location gate (FR-23G's missing arms) + wire SC
  exclusions + probe parallelism (declared-never-read) + the rustls
  RUSTSEC bump.
- r17: random rejects --by + boundary country validation (r13's
  tracked item).
- r18: transition-locked adapter capture + the active-revision tie
  watermark + one snapshot per availability response.
- r19: the parallelism ceiling + ProtocolUnavailable (last
  eliminating stage) + its availability twin + the MONOTONIC
  watermark (the bot caught r18's arrival-order flaw).
- r20: the read-time seq stamp + the last-stage tier rule + the
  FR-23F boundary (r17's tracked pair). The tier-positive pin
  proven unconstructible (registry seam tracked).
- r21: the install P1 CHALLENGED (the round-6 finding re-derived —
  three empty session-lane cells, no production login exists) + the
  sequential-fetch rate-abuse P2 tracked (the M6 composition item
  strengthened).

Carried to their lanes: M4 lands ALL THREE provider-cell installs
(the r21 one-liner) + the FR-23E connection-plane composition + the
§9.5 flags; M6 owns the composition-gating/interval policy + the PF
capability source + GAP-1's pin; the registry seam owns the
availability unit pins.

## 2026-09-17 — M4 planned (the ProTUN stacked-PR breakdown)

The impl-planner pass over the plan §M4, the PRD's FR-27/T-20/
IT-1/IT-13/IT-14/OQ-15, the protocol skeleton, and the M3-carried
record. The stack (each PR one reviewer-sitting, opened early,
merged bottom-up):

- **PR-1 m4/params-translation** — FR-27's TunnelParams → protun
  config mapping (hermetic, rust gate).
- **PR-2 m4/encrypted-persistent-cache** — the three-value
  PersistentCache (ciphertext-at-rest canary, zeroize, the
  connection-thread budget; rust + SEC gates; the AEAD dep's audit
  verdict in the PR description).
- **PR-3 m4/tun-fd-lifecycle** — TUN/FD ownership + the §9.5
  hardcoded-address contract test + the mark-before-commit seam +
  THE NETNS IT HARNESS (IT-1; rust + SEC; the unsafe-or-crate TUN
  decision rides here, hand-rolled ~30 lines recommended).
- **PR-4 m4/connection-engine** — the Connection wrapper, all four
  protocols with deterministic test peers (IT-14), LocalAgent
  requested-vs-applied reconciliation (T-20), FR-23E's
  connection-plane composition (rust + SEC).
- **PR-5 m4/connect-surface** — the daemon connect lane: selection
  winner → physical → engine, VpnState/events, active_owner_uid,
  ALL THREE provider-cell installs (the r21 entitlement one-liner),
  the §9.5 entry/exit flags, the r11 ipc-timeout pub + deadline
  module (rust + SEC; the M4 exit test rides here).

Owner decision before PR-1: the PersistentCache KEY SOURCE —
(a) root-owned 0600 keyfile + audited AEAD (recommended),
(b) keyring-derived, (c) defer (rejected: the cache holds a WG
private key).

## 2026-09-17 — PR#11 the upstream refresh (muon =2.6.2, toolchain 1.98.1)

The post-M3 upstream sweep, opened as PR#11
(`chore/upstream-refresh-2026-09`, three commits: 8f05c1d deps+docs,
56c2c0d toolchain, 5cfe840 the review fix round). The load-bearing
discovery, found by building not reading: **muon 2.6.3 is breaking in
a patch number** — it starts the rand-0.10/time-capabilities redesign,
and pvpnclient 3.0.3 (the newest protun v2.2.1's `~3.0.1` admits)
does not compile against it (115 errors reproduced); protun v2.2.1's
`muon = "2"` also excludes 3.0.0. The ceiling on the pinned protun is
muon 2.6.2 + pvpnclient 3.0.3 — pinned. Plain `cargo update`
advancing the proton-pfff family hits the same breakage: the Proton
transitives are held at the M3-verified set (recorded in the spike
survey §2026-09-17 so nobody retries blind). License re-audit: every
registry release since the original audit, muon 3.0.0 and pvpnclient
3.3.0 archives included, still carries no license — blocker stands,
KNOWN_UNLICENSED unchanged at 17. Toolchain pin 1.97.1 → 1.98.1
(nixpkgs 218c873, full substitution); floor 1.97 and the msrv job
untouched by design.

Gate round 1 (five gates, 2f89db7..56c2c0d): rust PASS (2×P2 track),
sec PASS (1×P2 in-PR), nix PASS (1×P3 track), qa PASS (P2+ tracks),
**doc FAIL — 5×P1**, all one class: the refresh bumped some
pinned-muon strings but not the whole family (PRD:486; api-crate
rustdocs auth.rs:2/lib.rs:12/:118, runtime.rs:163; wire.rs:1197/
:1218/:1270 — the canary arm identity contradicting the redact.rs:645
comment this PR itself updated). Sec's P2: the quick-xml audit
ignores went dead (the refreshed lock resolves 0.42.0, past both
advisories' ≥0.41 fix line) — the file's own revisit trigger had
fired.

Fix round 5cfe840 (the class, not the symptoms): the full pin-family
sweep (all five P1s + the P2 stale-citation cluster — from_fork sites
renumbered :73/:75/:184, redact names exactly one pinned version
again), the quick-xml ignores dropped with a tombstone comment
(audit exit 0 re-verified), the manifest tamper fixture re-derived
from the new digest (last-hex-digit flip — comment true again), the
spike survey's lock delta corrected to the measured shape (~90
same-major bumps, 12 added — the secret-service 5.2.0 RustCrypto set
on the keyring chain — 1 removed), README duplicate sentence dropped.
Re-verified: fmt/clippy/29-29 tests --locked/xtask all/audit; re-
verdicts doc PASS (grep clean; 1×P3 track) and sec RESOLVED. CI on
5cfe840: 8/8 (fmt, clippy, test, msrv@1.97.1, xtask, audit, doc, gui).

Track items (lane-owned, not this PR): fork-secret canary arm —
extend the stub replay with the secret-path selector emission and/or
drive `with_selector_and_secret` in the real arm (rides the M4 engine
move, which also forces the from_fork polling-branch gap and the
muon 3.x migration when protun releases); expect_value version-tamper
unit (pre-existing manifest-gate gap); channel-release nixpkgs pin
preference for the next toolchain bump; clippy no longer runs at the
floor (accepted: 1.97-only clippy behavior is not a compat contract);
redact.rs:645 temporal wording ("when the S4 arm lands" — it has).

Awaiting the owner's merge call.

Codex round 1 (the bot reviewed 56c2c0d, two commits behind tip):
one P2 — remove the obsolete quick-xml advisory ignores
(RUSTSEC-2026-0194/0195) from .cargo/audit.toml, now that the lock
resolves quick-xml 0.42.0. Genuine for the commit it reviewed, already
satisfied at tip: our own sec gate had flagged the identical finding
and 5cfe840 dropped both entries (tombstone comment; audit exit 0;
the `audit` CI job green). Replied in-thread with the evidence via
pr-champion and resolved — zero open threads. The severity bar held:
nothing new above P2, no code change required.

## 2026-09-17 — M4 PR-1 (m4/params-translation): FR-27 translation layer

Master updated to fbc9959 (PR #11's upstream refresh absorbed: muon
=2.6.2 under the protun ceiling, toolchain 1.98.1; suite 29/29 +
xtask all green on the update). The key-source decision LANDED:
(a) the root-owned 0600 keyfile + audited AEAD (PR-2's shape).

The first M4 unit at 6b3d6e5: params.rs (the engine-agnostic
vocabulary — PeerParams/TunnelParams, std-only per PRD 6.5's
boundary rule; the serves_requested_protocol pre-flight) and
translate.rs (the ONE mapping onto protun's
InitialConnectionConfig: base64+32-byte-validated keys typed, the
skip-among-healthy peer rule, MissingKey until PR-2's cache).
base64 = 0.22.1 joined the workspace deps ALREADY IN GRAPH via
muon->proton-srp->bcrypt (lock-verified 811→811: zero new code —
the stdlib-first audit note; the gate's correction on the chain
naming landed).

RUST gate PASS, no P1; its catches landed in-commit: the
malformed-FIRST mutation pin (the original condition would have
dropped the healthy peer), TunnelParams' manual Debug (the private
key renders [redacted] — FR-7P/T-32, the SecretString precedent),
the dead-transport refusal AT translate (defense-in-depth at the
choke point, with the empty-set bug class kept distinct), the
all-malformed refusal naming the LAST peer's error, the
Stealth/all-empty pre-flight matrix arms, and the peer-key fixture
distinctness (the Debug pin can no longer pass on a client/peer
key collision). The gate's PR-3 note recorded: the tun-contract
prefixes are the PRD's /32//128, never pvpnclient's internal
24/112 netstack values.

## 2026-09-17 — M4 PR-2 (m4/encrypted-persistent-cache): the encrypted three-value store

Stacked on PR-1 (#12); opened as PR #13. The owner's key-source
decision (a) implemented: the root-owned 0600 keyfile (refusing to
re-key a wrong-size one), XChaCha20-Poly1305 over per-key files
(zero new code — the AEAD rides the boringtun pin, lock-verified),
tamper/wrong-key as absence, the 64 KiB budget both sides, the
NullCache for hermetic lanes.

The combined rust+SEC gate FAILED first (the fix-verdict loop held):
its P1s — the read-side unbounded allocation and the keyfile
temp-window/residue (0644-then-chmod; failure-path .tmp leak) —
plus its P2s (the Zeroizing windows incl. put's plaintext; the
unique temp suffix; the honest with_key_bytes doc) and its four
missing pins (oversize read, failure residue, nonce freshness,
concurrent coherence) ALL landed in-commit at ff66372. Its P3s:
the explicit threat-model sentence and the non-unix set_private
note — tracked to the PR-3 lane's doc pass.

Shared-worktree incident, honestly recorded: a parallel lane's
uncommitted hardening pass on params.rs/translate.rs appeared in
the working tree mid-build and was withdrawn by its owner mid-read
(files changed between two reads); two orphaned import lines were
the only residue, removed here. The interrupted first push left an
identical-tree duplicate on the remote (d9c1f87), superseded by the
amended ff66372 via force-with-lease over the identical base.

## 2026-09-18 — M4 PR-2 (#13): the seven-finding bot round (the facade + the hardenings)

The bot's round 1 on PR #13 (opened by the parallel lane at ff66372
after the shared-worktree incident — its write-shape/read-cap/zeroize
remediations and my c462b69 completion landed as one reviewed
surface): SEVEN findings, all genuine, fixed at b6c6513.

- **P1 the facade (FR-7JB/FR-32A, cited verbatim)**: synchronous
  file I/O in the PersistentCache callbacks is prohibited on
  ProTUN's connection thread. PersistenceFacade: preload at start,
  get from the memory layer, put/remove/clear through a serialized
  worker — the two-layer shape the PRD draws.
- **P1 the health surface (FR-7J)**: PersistenceHealth (alive,
  last_failure, applied_since_failure) — the daemon's poll target;
  the trait callbacks stay infallible.
- **P2 the keyfile race**: create_new on the FINAL path; the loser
  reloads the winner's key (convergence pinned). Plus O_NOFOLLOW +
  regular-file + mode validation on the reuse path (a pre-provisioned
  symlink refuses typed), fsync + parent-dir sync before publication
  (and my accidental 8-byte keyfile header removed — the raw 32
  bytes under 0600 is the record), and the take()-bounded read
  (TOCTOU closed).
- **P2 AAD**: already at c462b69 (the bot reviewed the pre-fix
  commit); the swap pin carries it.

Process note, honestly recorded: the round was built in the
DEDICATED worktree ../protonwire-cache after the parallel lane
checked the MAIN checkout out to m4/params-translation mid-round —
the memory's shared-worktree protocol held (no branch switches
under the lane, no amends, pathspec commits, full disclosure in
the commit message). The bot's TOCTOU/fsync/symlink findings were
genuinely beyond my c462b69 pass — the round earned its keep.

## 2026-09-30 — M4 PR-2 (#13) round 2: the seven hardening findings (rebased onto the lane's PR-12 round)

The base conflict (the parallel lane's PR-12 round-1 at 55af2f3 —
the ClientPrivateKey/SNI/transport-constraint hardening that had
appeared-and-withdrew earlier) resolved by rebase (one manifest
conflict, the review-log taken ours-then-appended). The round-2
findings, all genuine, fixed at af1455a:

- **P1 health propagation**: the worker used the infallible put —
  failures were warned, never surfaced. try_put (the new fallible
  pub(crate) path) records into the health slot and resets the
  applied counter.
- **P1 the draining shutdown**: Drop dropped the sender only after
  drop() returned while joining — a DEADLOCK (the worker waits for
  senders, the join waits for the worker); the sender now drops
  first, then the join drains the queue. Pin:
  drop_drains_the_queued_writes.
- **P1 the bounded coalescing queue**: sync_channel(64) — a full
  queue records the failure to health (pressure at the bound);
  the worker batches and coalesces per key (last op wins;
  ClearAll dominates). The coalescing claim is now code.
- **P2 fsync on entries**: write_private sync_all + parent-dir
  sync (power loss never publishes over unflushed bytes).
- **P2 zeroizing facade memory**: Zeroizing<Vec<u8>> in the map.
- **P2 the keyfile owner check**: descriptor uid == euid (nix's
  safe geteuid — unsafe-free).
- **P2 pre-encryption cap + Zeroizing-before-validation**: the
  size cap refuses before ciphertext allocation; the keyfile read
  wraps before any fallible check.

Pins: the failed-write health recording (an unwritable target) and
the drop-drain. 39 protocol tests. The curator pass ran in the
background through the round (one dispatch-scope fix in /dream's
command file; the meta-layer otherwise clean).

## 2026-09-30 — M4 PR-2 (#13) round 3: the four durability findings

All genuine, fixed at 85a7b20:

- **P1 — destructive ops on a full queue**: remove/clear_all
  silently discarded TrySendError::Full — a logout's clear emptied
  memory while disk kept the credentials (resurrecting after
  restart with no health failure). Both record the backpressure
  failure like the put path.
- **P2 — the atomic keyfile publish**: create_new published the
  pathname before the bytes; a racing loser could reload a
  half-written key. Now: unique temp (create_new + 0600 +
  sync_all), then hard_link — an atomic no-replace publish; the
  loser's EEXIST is against a COMPLETE file.
- **P2 — the bounded keyfile read**: take(KEY_LEN + 1) — a
  malformed huge keyfile cannot grow the buffer.
- **P2 — the removal dir-sync**: remove_file syncs the parent —
  a removal is durable when its directory entry is.

Pins: the full-queue destructive-op recording (the stalled-write
shape) and the publish completeness (no residue, 32 bytes,
reload round-trip). 41 protocol tests.

## 2026-09-30 — M4 PR-2 (#13) rounds 3+4: the durability ladder

Round 3 (four findings at 85a7b20, amended into 475cfdd): the
destructive-op backpressure (a full-queue remove/clear records —
the logout-resurrection shape), the ATOMIC keyfile publish
(temp-write + sync + hard_link; the loser's EEXIST is against a
COMPLETE file), the bounded keyfile read (take KEY_LEN+1), and
the removal dir-sync.

Round 4 (seven findings at cd2cca1 — six fixed, one tracked):
try_remove/try_clear_all (removal failures into health — the P1
the round-2 put fix foreshadowed); the BOUNDED shutdown join (a
joiner thread races recv_timeout(5s) — a stuck worker detaches
with the loss reported, the daemon never blocks on shutdown);
Zeroizing queue payloads; the PROPAGATED dir syncs (entry-rename,
entry-removal, keyfile-publish — a discarded sync published a
durability a crash can contradict); the cap before the facade
clone. TRACKED: mlock — FR-7JB's locked-memory facade is a
process-wide property (mlockall/RLIMIT_MEMLOCK) owned at daemon
startup; the PR-5 lane wires it and brings the pin.

A pin-discipline note: the round-3 destructive-op pin was
de-raced at 10b9283 (a coalesced op can succeed after the
failure records — the counter assertion moved to the round-2 pin
that owns it). The ipc bind-socket test flaked ONCE under
parallel workspace load (3/3 green isolated; the diff touches
only crates/protocol) — watched, not dismissed.

## 2026-09-30 — M4 PR-2 (#13) round 5: the off-by-overhead

One P2, genuine, fixed at 5d226eb: the plaintext cap did not
account for the 48-byte serialization overhead (magic + version +
nonce + tag) — a 65,489..=65,536-byte plaintext passed both
layers, encrypted, then the FILE check rejected the +48 result:
the facade had accepted what persistence would drop, and the value
vanished after restart. MAX_PLAINTEXT_LEN (file cap − 48) is now
the ONE bound both layers refuse at. Pin: the at-the-bound
round-trip.

The M4 stack stands: #12 (the parallel lane's round 2 in flight)
→ #13 (five bot rounds deep, 8/8 CI, MERGEABLE, 0 unresolved —
19 findings: 17 fixed, AAD already-satisfied, mlock tracked to
the PR-5 daemon lane).

## 2026-09-30 — M4 PR-2 (#13) round 6: the retry lane (ER-18) + the sweep

Seven findings, all genuine, fixed at 8665a09:

- **P1 — the BOUNDED RETRY LANE (ER-18 verbatim)**: the worker
  retains a failed op's LATEST desired state per key and re-applies
  with a doubling backoff (250ms → 30s cap); success clears the
  entry and resets the ladder. Pin: the block-fail-UNBLOCK
  convergence with no new op. This was the round the PRD itself
  had been waiting for — ER-18's exact sentence.
- **P1 — the clear sweeps ALL**: try_clear_all attempts every
  entry, the first failure returned AFTER the sweep.
- **P2s**: the NotFound arm resyncs the parent (the retry-after-
  failed-sync window); read_keyfile's success path resyncs the
  keyfile's parent (the publish-failed-sync window); the facade
  cap's early return scrubs (Zeroizing from entry); both temp-name
  sites carry the full 192-bit nonce (the 16-bit collision that
  could delete the winner's temp).

Pins: the retry convergence and the sweep. 44 protocol tests.
The ipc bind flake recurred under full parallel load (5/5 isolated;
tracked for the ipc lane).

## 2026-09-30 — M4 PR-2 (#13) round 7: the retry lane's own review

Three P1s, all refinements of round 6's ER-18 lane, fixed at
e17f456: the clear EXPANDS per-key in the lane (the latest-desired-
state model — a successful clear cancels a stale put, a newer put
supersedes a pending clear; the synthetic "" name gone); ready
retries build the batch's FRONT (the coalescer's keep-last gives
the newest state the win); and the SHUTDOWN DRAIN (one final
take_all pass regardless of deadline, the shared apply_pass, a
still-failing lane recorded). Pins: both expansion directions and
the drop-with-pending-retry convergence. 47 protocol tests.

The cache PR's review arc (rounds 1-7, 33 findings: 30 fixed, AAD
already-satisfied, mlock tracked to the daemon lane, one ipc flake
tracked) mirrors the M3 PR #9 pattern exactly — each fix's exposed
edge becoming the next round's finding, the severity bar holding
(P1s now, mlock tracked), the pins earning their keep (round 7's
drain pin caught nothing this time but the round-6 pin caught its
own race at 10b9283). The lane discipline: fix, pin, reply with
evidence, resolve, record.

## 2026-09-30 — M4 PR-2 (#13) round 8: the lane's success paths

Three P1s — the retry lane's SUCCESS paths were the blind spot —
fixed at 56b5488: a successful ClearAll now wipes the whole lane
(the empty-name marker matched nothing; a stale put survived a
successful logout-clear); the disconnect break applies the ready
batch before exiting (take_ready's pulled ops were lost in the
window); and the OVERFLOW lane carries ops the full queue refused
— the newest desired state reaches the worker when the disk drains
(the stale-restart shape), through a shared bounded lane drained
into every batch's tail and the shutdown drain. Pins: the
clear-wipe and the overflow convergence. 49 protocol tests.

## 2026-09-30 — M4 PR-2 (#13) round 9: the cross-lane ordering guard

One P1, genuine, fixed at 8d58901: the queue and the overflow are
two lanes with no shared order — the newest overflow op could
apply, then the stale queued batch overwrite it (memory and disk
diverging with NO failure recorded). Every op now carries the
facade's send-time sequence; the worker keeps a per-key
last-applied watermark (advancing only on durable success) and
skips any op not newer. ClearAll checks/advances all three
watermarks; the retry lane retains sequences. Pin: the
stale-queued-op skip. 50 protocol tests.

## 2026-09-30 — M4 PR-3 (m4/tun-fd-lifecycle): TUN/FD ownership + the netns IT harness

The owner's stack-forward call ("finish the other PRs in the stack,
then come back to the PR comments"): PR-3 built on the cache branch
in the dedicated worktree, four commits (837daef tun, 59f5140 marks,
388fd11 harness+IT+CI, 7153018 the gate fix round).

What landed (FR-24/25/26/27/31, FR-32B, NFR-31, IT-1):

- **TunHandle** — the codebase's FIRST sanctioned unsafe, hand-rolled
  ~30-line TUNSETIFF (the decision record in tun.rs's module docs:
  no tun crate for one ioctl; scoped allow, single buffer).
  Exclusive attach (IFF_TUN_EXCL), idempotent close/Drop, one-shot
  into_raw_fd transfer — protun's TunStreamUnix takes ownership
  (File::from_raw_fd) and closes on disconnect, so our side forgets.
  TunAddressPlan::contract(): FR-27's constants parsed for the M5
  router (the conflict-detect arm is M5's netlink read-back).
- **The FR-32B mark seam** — MarkApplier/SoMarkApplier (SO_MARK; a
  SockType check first so a stale reused fd fails loudly, never
  silently marks an unrelated descriptor) + MarkingFdCallback into
  protun's OnSocketFdAvailableCallback, synchronous at
  socket-creation (before connect — the happens-before seam IT-13
  proves live in M5). MarkHealth.healthy() = all_marked &&
  reported>0 — the fail-closed gate with the vacuous case closed.
- **THE NETNS HARNESS** (the deliverable every later IT rides) —
  netns::gate() in protonwire-net (skip-with-disclosure outside the
  runner; even sudo skips — the flag is the only lane) +
  `cargo xtask netns-it` (unshare --user --map-root-user --net; root
  of an empty netns, no host mutation; probe discloses + exits 0
  where userns is unavailable; ::warning:: + step-summary + executed-
  count so a green job never reads as a green run) + a new CI
  netns-it job. The gate arms only on flag + namespace-identity
  nonce (readlink /proc/self/ns/net inside the namespace, compared
  at the gate — a leaked flag under sudo -E does not arm; verified).
  Observation rule pinned: netlink or /proc/net, never
  /sys/class/net (sysfs shows the host mount).
- **IT-1 green inside the namespace (4/4)**: create protonwire0 →
  TunStreamInfo::TunFd hand-off → the exact File::from_raw_fd move →
  device dies with the single owner; close idempotent; second attach
  EBUSY (contractual via IFF_TUN_EXCL — the live run CORRECTED the
  first draft's shared-attach assumption, kernel says exclusive);
  SO_MARK round-trip through the callback.

TDD: red-first per unit (the name-validation and mark-delegation
panics observed on todo!() stubs, then green; should_panic pin for
into_raw_fd-after-close). Gates: rust PASS (3×P2, 6×P3 — ALL landed
in 7153018: IFF_TUN_EXCL, Default-vs-new, PR-2's two tracked doc
items, to_ne_bytes, attribution, skip visibility, tautology, panic
pin, lossy comment); SEC PASS (1×P2, 4×P3 — ALL landed: the vacuous
MarkHealth + the nonce + the SockType check + the skip-path CI
visibility + the PR-2 doc items). Both gates independently verified
the unsafe premises against the pinned protun source (the factory
calls the callback on a live fd before connect; TunStreamUnix owns).

Local: fmt/clippy clean, 67 protocol+net unit tests green, xtask all
PASS, netns-it --locked 4/4. Track items for later lanes: confirm
the CI netns-it job actually EXECUTES on ubuntu-24.04 (not the
disclosed skip) on first push; the harness grows GATED_TARGETS with
M5; protun's panic-before-factory fd leak is protun-internal (PR-4
notes it); mlock stays PR-5's daemon lane.

## 2026-09-30 — M4 PR-4 (m4/connection-engine): the engine + T-20, both gates' fix round

The stack-forward lane's second element, three commits on
m4/tun-fd-lifecycle (1291266 reconcile, 93f503a engine+IT, 9ece23a
the fix round).

What landed (FR-23E/24/28/29/30/32A/32C/32D, T-20, IT-14's engine
slice):

- **FeatureReconciliation (T-20)** — the requested-vs-applied ledger:
  every REQUESTED setting the server did not confirm with the same
  value is a divergence; unanswered = unconfirmed (never silent
  agreement); refusals recorded; live updates reset the table. All
  SIX requestable settings compared (soft_jail + circumvention
  included — the SEC gate's P1; FR-32J's circumvention has no protun
  refusal variant, the table is its only honest surface). Known
  narrow stale-applied race documented (self-healing; no false-clean
  path on compared fields).
- **ConnectionEngine::connect** — the composition: translate (KeyPolicy-
  aware: production runs KEYLESS params + the cache, FR-32A's shape
  finally representable) → conditional LocalAgent mode override →
  TunHandle::create → into_raw_fd transfer → MarkingFdCallback armed →
  unix_connect. ActiveConnection: engine-mirrored events/state/stats,
  update_peers (FR-28/32C live rotation), update_agent_settings,
  update_tun, request_stats, Drop = fire-and-forget disconnect (the
  rust gate's P1: no orphaned live tunnel — pinned live), disconnect
  = the waiting path. The mirror: zero protun types leak (6.5 rule
  8); jail reasons (FR-7M), groups/mtu/restrictions (FR-32DA/FR-123)
  surface; agent Connecting states carry EMPTY peer lists (PINNED,
  observed).
- **FR-32D lane** — bounded (1024) + try_send: stats drop latest-wins
  (counted), states drop as an ALARM counter (never silently), the
  poll surface (latest_state) always current. protun's thread never
  blocks; the queue never grows unbounded (the SEC gate's P2).
- **IT-14's engine slice** (3 gated tests green in the namespace):
  the full composition lifecycle on a deterministic dead UDP peer
  (mark seam LIVE inside protun, peer rotation, disconnect cleanup);
  the TCP arm + connectivity-change arm; the drop-safety pin. The
  connected-through proof (mocked WG peer) rides PR-5's M4 exit test
  per the plan. protun's log facade bridged to stderr in the IT
  (in-graph dev-dep) — its diagnostics found the empty-peer-list
  behavior.

Gates: rust FAIL first (1×P1 + 5×P2 + 6×P3) and SEC FAIL (1×P1 +
1×P2 + 3×P3) — EVERY finding landed in 9ece23a (the list is the
commit message). Both gates independently verified the mode
composition, key provenance, and channel arguments against the
pinned protun source before flagging.

Local: fmt/clippy clean, 76 protocol unit tests, full suite 31/31
targets, xtask all PASS, netns-it 7/7. Carried: PR-5 wraps the
facade as the cache box (Arc-forwarding adapter); the IT logger
gains the redaction pre-filter when an agent-mode IT appears;
mlock stays PR-5's daemon lane.

## 2026-09-30 — M4 PR-5 (m4/connect-surface): the daemon lane + THE M4 EXIT TEST

The stack's final element, six commits on m4/connection-engine:
SharedFacadeCache, the ConnectionLane, ipc deadline+§9.5 flags, the
M4 exit test, the fix round.

**THE M4 EXIT TEST IS GREEN** (the milestone's §18 criterion):
connect/disconnect lifecycle in the netns against a MOCKED WireGuard
peer — a real boringtun StdTunn (in-graph via pvpnclient) answering
handshakes on loopback. Engine compose → handshake → Connected{the
deterministic peer, transport, port} → stats pull answered → mark
health held → disconnect → the TUN dies. The test FORCED the harness
fix that unblocked it: a fresh netns starts with lo DOWN (the client's
handshakes vanished; a plain-UDP probe returned NetworkUnreachable) —
the gate shim now brings lo up. That fix CORRECTED a wrong recorded
pin: IT-14's 'EMPTY Connecting peer list' was an unreachable-network
artifact, not a protun surface property; with lo up protun v2.2.1
POPULATES the ids and the pin now asserts our peer's id (the
supersession of the PR-4-recorded pin, per the gate's R8).

What else landed: SharedFacadeCache (the process-wide facade rides
ProTUN's per-connection Box without dying with it — pinned); the
ConnectionLane (owner-gated connect/disconnect, active_owner_uid,
the bounded-cadence event pump into core's sequenced set_vpn_state,
drain); ipc's deadline module + the pub timeout; the CLI §9.5
entry/exit flags (scoped to secure-core, pinned); proton-boringtun
as a dev-dep (in-graph crate, but its std feature admits nix 0.25.1
into the committed lock — dev-only, disclosed).

Gates: combined rust+SEC — RUST FAIL (P1: the pump's blocking recv
under the slot mutex — MY earlier fix had silently failed to apply
and the gate caught the live code; plus the phantom-owner P2 and the
stranded-terminal-state P2 — ALL landed in the fix round), SEC PASS
(2×P2 latent-on-wiring, both closed by the same fix round; the owner
gate has no bypass; the test key cannot leak; the shim has no
injection surface).

DESCOPED FROM THE PLAN ENTRY, recorded per the standing rule (the
gate's R4): (1) the ipc Connect/Disconnect WIRING onto the lane —
the daemon's Connect arm still refuses NotImplemented until the
M6 composition lane lands (the lane is constructed, tested, and
waiting for its consumer; wiring it through core's request
dispatch + TunnelParams assembly from the selection winner is the
M6 connect-composition item's first slice); (2) the r21 THREE
provider-cell installs — the production install needs the api
lane's session-mint helper (MuonAuth::mint_session over the shared
client/store/key; MuonCatalog/MuonEntitlements per the S8/S10
builder pattern) and that is M2-lane architecture, not a daemon
one-liner — carried with this precise pointer; (3) mlock (PR-2's
track) — process-wide, belongs with the daemon's privilege setup in
the M6 lane. Netns suite: 8/8 gated green.

## 2026-10-01 — The CI fix round across the stack (doc/fmt/test)

The owner's "first fix the ci failures" pass, three root causes:

- **doc FAIL on #15/#16/#17** — the netns module doc's `[`gate`]`
  link does not resolve from `//!` docs (rustdoc resolves those
  against the parent scope); fixed at the origin (#15) with the
  crate-qualified path. Lesson re-learned the hard way: the M3
  record itself says "cargo doc is a local gate" (r11) — it was not
  run on the M4 PR branches before pushing. It is now in the local
  gate set for every push (the exact CI command:
  RUSTDOCFLAGS="--document-private-items -D warnings" cargo doc
  --no-deps).
- **fmt FAIL on #17** — the gate fix round was committed without
  the fmt pass. fmt is in the pre-push set again (it had been).
- **test FAIL on #15/#16 — a REAL BUG, not a flake**: the overflow
  lane could not wake an IDLE worker (the idle wait was a blocking
  recv; overflow fills exactly when the queue is full, so nothing
  could wake it) — the newest desired state could sit undrained
  until the next queue op or shutdown, breaking the round-8
  guarantee in the idle case. The round-9 pin had passed only by
  losing a startup race to the worker; CI's scheduling flipped it.
  Fixed at the origin (#13): the idle wait polls on OVERFLOW_POLL
  (250 ms), plus a deterministic pin that parks the worker FIRST
  and asserts the drain (8/8 stable). Cascaded rebases through
  #15→#16→#17, force-with-lease, full local gates re-verified at
  every level.

End state: #12 8/8, #13 8/8, #15/#16/#17 9/9 — every job green,
netns-it EXECUTING on all three new PRs (25-38 s runs, not the
disclosed skip; the M4-era track item closes).

## 2026-10-01 — The bot round across the M4 stack (21 threads) + the five refactor passes

The owner's "address the comments, and don't forget to run the
refactor agents on each pr" round. 21 unresolved findings
(#12×2, #13×4, #15×5, #16×7, #17×3) — EVERY one verified genuine
and landed; then a refactor pass PER PR (the standing rule), all
five findings-sets landed too.

The P1s: per-transport entry addresses (#12 — the parallel lane's
round-2 WIP taken over disclosed and completed: TransportEndpoint,
per-address candidate expansion with the /{n} contract, redacting
Debug); the retry lane's newest-pending + the per-key clear (#13 —
retain is newest-wins, note_success takes the applied seq, apply_pass
expands every ClearAll into per-key Removes; the whole-bucket
try_clear_all arm is inert); mark health publish-after-outcome +
the CONSUMING into_stream_info (#15); update_peers' key policy +
update_tun consuming the handle (#16); and #17's round introduced
its own P1 caught by its refactor pass — the retire_lane lock
cycle (join under the lane mutex vs the pump's retirement) — fixed
with guard-free joins, the split terminal arm, and the ptr_eq read.

The refactor passes (one per PR, read-only, findings landed in
sequenced commits): #12 (redaction moved onto the endpoint type;
the /{n} contract documented at PeerParams::id; the partial-merge
pin), #13 (Op::expand_per_key — THE expansion; ALL_KEYS/name_for;
the inert arm; clear_all's single-op shape), #15 (relinquish()
holds the forget ONCE behind twin panic pins; the marks leaf fns
hoisted with ensure_socket renamed; the arch guard flipped to the
denylist matching its comment), #16 (the recovery-slot pins FIRST;
requested() single-sourced on the ledger; EngineMode::key_policy();
the poison unification), #17 (the P1 above; the retained-critical
drain on the quiet path; the watermark-gated reconcile).

Deferred with triggers: the FIFO pin's nix::unistd::mkfifo helper;
the OverflowRecord merge; the reconcile double-enumeration
unification; the generation token + trait seam + the gated
daemon-lane IT (required-before-M6-wiring — no test executes
ConnectionLane::disconnect, which is why no gate caught the
deadlock); finding 8's Connecting-arm invalidation (behavior,
owner's call).

Gates at every level: fmt/clippy/test/doc clean, netns-it green
(the M4 exit test survives every rebase). Replies+resolves posted
per-thread with the commit references.

## 2026-10-01 — Round 11: the bots re-review the fixes (13 threads, 2 stale, 11 landed)

The bots re-reviewed the pushed fix commits. Two STALE (already
satisfied at tip, challenged with the commit refs): #12's
TransportEndpoint Debug (the refactor pass landed the redacting
manual impl before that review) and #17's lock-cycle P1 (eb2feb8).
Eleven GENUINE, all landed bottom-up:

- **#13 (8c29826 + 8cbe2e7)**: the P1's two halves — the coalescer
  keeps the MAX-sequence op per key (ClearAll dominates only
  smaller sequences) AND the overflow lane's replace is
  seq-guarded newest-wins. Honest note: my first patch fixed only
  the coalescer half; the pin REPRODUCED the miss through the
  overflow half (the replace had already evicted seq 2 before the
  worker ran) and forced the second arm — the pin did its job.
  Plus the keyfile-parent P2 (first-run creates the parent).
- **#15 (281b1ff)**: healthy() reads reported FIRST — the callback's
  program order (failure latch THEN report) makes the load order
  the snapshot; the old order could return true with a known
  failure. Plus the runner builds every gated target OUTSIDE the
  namespace first (a fresh checkout has no registry inside lo-only
  netns).
- **#16 (ae559d6)**: five freshness fixes — the Connecting arm
  invalidates the ledger (the refactor pass's finding-8 owner's
  call, settled by the bot's evidence); note_unconfirmed
  supersedes refusals (one negotiation's answers, not forever); a
  retained CertificateFatal is never displaced by a later
  non-terminal critical; independent WireGuard/Agent stat slots
  (LatestStatsSnapshot) that update on SUCCESS too; the
  latest_state snapshot is an Arc (reader deep-clones OUTSIDE the
  mutex — FR-32D holds against readers now).

Gates at every level: fmt/clippy/test/doc clean, netns-it green.
Process note: the pipe-gate (`cargo clippy | tail -1`) masked a
-D-warnings error twice this session — clippy now runs unpiped or
with explicit error grep before any push.

## 2026-10-01 — Round 12: the re-review of the fixes (8 threads, all genuine, all landed)

- **#13 (5b88160 + a3bed59)**: the two P1s — next_seq now runs
  INSIDE the memory-lock critical section in all three mutators
  (put/remove/clear_all: the value and its sequence are one atomic
  transition; the worker can never persist an older value than
  memory serves — pinned with a two-writer hammer converging
  durable==served), and the coalescer retains the MAX-sequence
  ClearAll itself (a stale clear entering later could otherwise be
  the retained one and its removals watermark-skipped — pinned).
- **#15 (b08c054)**: the in-flight P1 — MarkHealth tracks callbacks
  currently inside the applier; healthy() requires in-flight == 0
  (after one success the latch stays green while a later mark is
  still in flight). Pinned with a barrier-synchronized blocking
  applier. Plus the prebuild cwd P2 (root + fail-loud).
- **#16 (97df6da)**: forward() mirrors the stat into its recovery
  slot BEFORE the queue send (publication order = the contract);
  update_agent_settings drops the reconciliation guard before the
  ProTUN call (FR-32D covers our own locks).
- **#17 (3a6f5af)**: the reconnect window is serialized (a
  reconnecting flag refuses interlopers while the lock is down for
  teardown+join); the recovered CertificateFatal now runs the same
  terminate_on_fatal teardown as a delivered one.

Gates at every level green (fmt/clippy/test/netns-it/doc). The
bots' quality held through three rounds — each one caught real
fresh evidence against the PREVIOUS fix, exactly the adversarial
depth the process wants.

## 2026-10-01 — Round 13 (5 threads, all genuine, all landed)

- **#13 (66145a0)**: a relative key path's EMPTY parent (not None)
  syncs as the current directory — File::open("") no longer ENOENTs
  the resync after a successful publish. Pinned with a chdir'd
  open + round-trip.
- **#15 (0474fab)**: MarkHealth is ONE atomic word
  (reported<<2 | in_flight<<1 | failed): admission, completion,
  and the latch are each ONE RMW and healthy()'s single load has no
  interleave window at all (the round-12 separate-atomics shape
  could go green between loads while a mark was in flight).
- **#16 (b12c24c)**: the ledger carries a shared request EPOCH —
  callbacks snapshot at entry, answers predating a settings change
  are discarded (the stale-refusal/false-clean race); pinned.
  update_tun tracks the replacement's interface name (necessarily
  differently named under IFF_TUN_EXCL).
- **#17 (3f93979)**: the reconnect window rechecks the draining
  flag after re-acquiring — a racing shutdown can no longer let a
  reconnect install a tunnel outside the controlled teardown.

Gates green at every level. Three consecutive fix→re-review rounds
(11, 12, 13) with real fresh evidence each time — the loop is
converging (13 threads → 8 → 5, each round shallower than the
last).

## 2026-10-01 — Round 14 (5 threads, all genuine, all landed)

- **#15 (282120a)**: in-flight is a COUNT (bits 1..14) — two
  overlapping callbacks no longer collide on one bit (the first
  completion cleared the second's admission; the second's subtract
  borrowed into the neighboring fields); pinned with two
  barrier-synchronized overlapping callbacks. The CHECK-TO-ACT
  window is disclosed on healthy() as the contract (a check is not
  a reservation; the commit-side lock belongs to M5's route-commit
  lane — tracked). MIPS R6 joins the arch denylist
  (mips32r6/mips64r6).
- **#17 (3bfa867 + 3f93979)**: the round-13 reconnecting flag was
  NEVER SET — checked and reset only, the interloper exclusion did
  not exist (my round-13 perl silently failed to match; the
  perl-no-match lesson strikes again, now twice in one session).
  The window is armed at the guard drop. The stale-backlog
  reconcile: a drop ARMS a backlog mode; every quiet cadence
  re-reconciles the core onto latest_state while stale pre-drop
  events drain, and only a FRESH push clears it.

Gates green at every level. The convergence continues: 13 → 8 → 5 →
5 (round 14's count held — but three of the five were fresh
evidence against my own round-13 fixes, which is the loop working,
not stalling).

## 2026-10-01 — Round 15 (3 threads on #16 + the CI flake root-caused)

- **#13 (41ec3b6, the CI flake + the artifact)**: the relative-key
  pin's first draft chdir'd the PROCESS — the only new global state,
  racing every parallel test (the FIFO pin's CI NotFound), and its
  try_put ran after the CWD restore, writing a randomized
  certificate.bin into the crate dir (the bot's tracked-file dirt).
  The pin is hermetic now (the empty-parent sync tested directly, no
  chdir, no cache at a relative path); the artifact is removed.
- **#16 (65f51a4)**: the snapshot Clone is manual — a snapshot owns
  an INDEPENDENT epoch (mutating a returned snapshot can no longer
  advance the live ledger's generation and discard a legitimate
  in-flight callback); pinned. The response-provenance residual is
  DISCLOSED (a response generated for the old request that enters
  after the update is misattributed; closing it needs request/
  response correlation ProTUN does not expose — documented on the
  epoch field, tracked to M6).

Gates green at every level.

## 2026-10-01 — Round 16 (2 threads on #17 + the CI propagation)

- **#17 (7aeca01)**: the backlog disarms only on a QUIET queue —
  receiving an event must NOT disarm (older states may sit behind
  it); each loop-bottom reconcile re-publishes latest_state, so a
  stale queued state is authoritative for at most one cadence, and
  the timeout arm's emptiness proves the drain before disarming.
- **#16 (6f9f7f8)**: update_agent_settings sends FIRST and advances
  the epoch SECOND — a callback entering the send→advance gap
  snapshots the OLD epoch and is discarded (fail-closed), closing
  the round-15 ordering window the bot re-derived; the provenance
  residual stays disclosed.
- **#15 (dda7865)**: the hermetic relative-key pin propagated from
  #13 — the CI FIFO flake's root cause is gone from every tip.

Gates green at every level.

## 2026-10-01 — Round 17 + the CI root causes

- **#13 (7fd485f)**: the FIFO test's CI flake was a real
  memory-safety bug in the TEST — libc::mkfifo received
  OsStr::as_bytes() without a NUL terminator (UB; read past the
  buffer). Locally the next byte happened to be zero; on CI it
  created a garbage-named file and the probe's open of the real
  path got NotFound. Both sites build a CString now (the entry
  site's return asserted too).
- **#17 (a557ecb)**: the lockfile's nix 0.25.1 entry (the disclosed
  S7 dependency) was dropped by the conflicted stash resolution —
  every --locked job refused. Regenerated and verified with
  cargo metadata --locked.
- **#16 (64a0843)**: synthetic candidate IDs map back to caller IDs
  at the state mirror (stable_peer_id strips the all-digit /{n}
  suffix; real ids with slashes pass through); pinned.

Gates green at every level after each fix.

## 2026-10-01 — Round 18 (4 threads, all genuine, all landed)

- **#16 (8bfe71d)**: the stable-id normalization covers EVERY
  state variant (Connecting's peer_ids, ConnectingToAgent's
  peer_id — the round-17 fix only covered Connected); and
  EnginePeerRef/EngineAgentInfo get manual redacting Debug impls
  (SEC-5/FR-121 — diagnostics can no longer write entry/exit
  addresses; pinned).
- **#17 (8b2f852)**: the pump holds a WEAK lane reference — the
  strong Arc formed an ownership cycle (a ConnectionLane dropped
  without drain() leaked the ProTUN session/TUN forever: nothing
  could take the connection, ActiveConnection::drop never ran).
  And ForkSelectorNeeded — delivered OR retained — is surfaced with
  the engine-contract obligation named, routed to the M6
  Muon-refresh lane (silently discarding it was the bug).

Gates green at every level.

## 2026-10-01 — Round 19 (3 threads, all genuine, all landed)

- **#16 (9244b19)**: per-class control retention — the single
  critical slot let a retained ForkSelectorNeeded be overwritten by
  a later ApiError/SettingRefused; the store is a per-CLASS Vec
  (fatal never displaced, take_critical_events drains with the
  fatal last), and retained controls count on their OWN counter
  (controls_retained()) — dropped_states() stays the pure
  wedged-consumer alarm.
- **#17 (fc24de6)**: the pump EXITS when the weak lane can no
  longer upgrade — the lane's drop IS the teardown, so the pump
  takes its slot with it: ActiveConnection::drop runs and the
  ProTUN session/TUN die with the lane (the Weak alone left the
  strong pump→slot→connection chain leaking).

Gates green at every level. Branch-hygiene note: the engine-side
change briefly landed on #17's branch; moved to #16 (9244b19) and
the stack rebased — each PR's diff is its own again.

## 2026-10-01 — Round 20 (2 threads, both genuine, both landed)

- **#16 (836bc72)**: the credential-invalid signal is its own
  retention class — an auth error with refresh_token_invalid=true
  can no longer be displaced by a later ordinary refresh error
  (the recovering consumer must learn reauthentication is
  required).
- **#17 (f5e49a4)**: disconnect honors the reconnect window — the
  temporarily-cleared owner could admit a disconnect that
  "succeeded" on the empty lane while the in-flight reconnect went
  on to install a tunnel after it. Typed refusal (Reconnecting)
  for the window's duration.

Gates green at every level. The rounds keep shallowing (13 → 8 →
5 → 5 → 5 → 3 → 3 → 2) — the loop is converging.

## 2026-10-01 — Round 21 (5 threads, all genuine, all landed)

- **#16 (09a2b67)**: each refused SETTING is its own recovery class
  (the payload is the key — two overflowed refusals of different
  settings both survive).
- **#17 (f2c21ea)**: the pump's quiet cadence checks the lane
  upgrade itself — a lane dropped without drain() now kills the
  HEALTHY pump too (takes the connection, disconnects, exits); the
  round-19 Weak only exited on terminal. drain() waits out the
  reconnecting window (the blocking-shutdown contract). The
  fork-selector disclosure is uniform on both paths: no provider is
  wired in this stack; the Muon-refresh provision is M6's (the
  recorded descope), and fabricating a refresh path with no session
  store would be dishonest.

The publication-gap race (#16's round-21 second finding) is
DEFERRED with analysis: the window is between try_send(Full) and
the slot store — milliseconds, and the consumer's recovery loop
already polls take_critical_events() on every quiet cadence (the
pump reconciles on the same 200ms), so the retained fatal is acted
on within one cadence, not "indefinitely." A wakeup channel or an
atomic drain protocol is real machinery; it is tracked for M5's
route-commit lane, which is the consumer that must not sleep
through a retained fatal.

## 2026-10-02 — Round 22 on #13 (4 threads: 3 landed, 1 already satisfied)

- **P1 (health recovery, dcc7734)**: a transient failure that fully
  recovered never cleared last_failure — the sole health surface
  read unhealthy forever, and the applied-counter inference is
  unsafe while another key still retries. The success that EMPTIES
  the retry lane clears the failure (note_recovered; pinned at the
  unit seam + idempotence).
- **P2 (new-dir parent sync)**: create_dir_all published a new cache
  directory without syncing its PARENT — a crash could lose the
  whole directory after durable-success reports. First-use open
  parent-syncs; existing dirs no-op. Pinned.
- **P2 (key temp unlink)**: a failed unlink of the nonce-named temp
  after a successful hard_link was swallowed — the RAW master key
  remained under the temp name indefinitely, surviving cache.key's
  removal/rotation. Typed KeyFile error naming the temp path now.
- **P2 (mkfifo NUL)**: already satisfied — 7fd485f (round 17's CI
  root cause) landed the CString conversion BEFORE this comment was
  posted; the sibling thread at the same timestamp was answered,
  this one was missed and is answered now with the same evidence.

Gates green on every tip after the bottom-up cascade (#13 → #15 →
#16 → #17).

## 2026-10-02 — Round 23 (#16 ×2, #17 ×2, all landed)

- **#16 (d7451fb)**: the protun-typed mapping helpers are
  pub(crate) (their signatures expose the pinned upstream beta API
  — the crate's boundary now holds mechanically); and round-16's
  send-before-advance ordering was the race in REVERSE (a genuine
  fast response wiped by the reset it answered): the ledger guard
  now spans advance+send — update_local_agent_settings is a single
  bounded channel POST (send_pvpn_message; no synchronous callback
  round-trip), so the round-12 non-blocking concern does not apply,
  and the straddle collapses to the one disclosed provenance limit.
- **#17 (e0f9ad0)**: the ordinary disconnect's teardown window is
  tracked (connect/drain can no longer see a free lane while the
  old connection owns the TUN); and lane liveness is checked on
  the RECEIVE path too (a dropped lane under a sustained event
  stream never hit the timeout arm — the pump owned the session
  indefinitely).

Gates green at every level after the cascade.

## 2026-10-02 — Round 24 (#13 ×2, #16 ×1, #17 ×1, all landed)

- **#13 (81afd26)**: health recovery requires BOTH lanes empty —
  the overflow lane held undurable credential updates while health
  read green (and the producer's failure-recording could land after
  the worker applied); apply_pass sees the overflow now, and the
  check-AND-clear rides its lock. And every newly created
  keyfile-parent component syncs in its own parent bottom-up (the
  first-run shape could lose the whole state directory).
- **#16 (044fa3c)**: stale refusals are suppressed at the FORWARD
  site — note_refused returns acceptance, and the unaccepted event
  never reaches consumers who have no epoch to attribute it with.
- **#17 (445d787)**: a second disconnect refuses during another's
  teardown window (the first took the lane with the lock down; the
  second could "succeed" on the empty lane and clear the flag
  mid-join) — typed Disconnecting, the reconnect symmetry.

Gates green at every level after the bottom-up cascade.

## 2026-10-02 — Round 25 (#13 ×2, #15 ×1, #16 ×1, all landed)

- **#13 (f5d853c)**: a DISCONNECTED worker (panicked — alive
  cleared only at worker_loop's normal end) accepted updates into
  memory that reached no lane; all three mutators record the
  terminal failure on Disconnected now. And with_key_bytes syncs
  EVERY newly created cache component in its own parent (the
  existed-boolean shape synced only the final one).
- **#15 (a30792b)**: the prebuild's fail-loud guard, RESTORED — a
  rebase had silently dropped the round-12 ExitStatus check (the
  exact perl-no-match/rebase-loss class); a failed outside-namespace
  build no longer retries inside the networkless one.
- **#16 (69b9a26)**: SettingRefused carries its REQUEST EPOCH at
  publication; the update boundary invalidates retained stale
  refusals, and request_epoch() lets consumers filter queued ones.

Gates green at every level after the cascade.

## 2026-10-02 — Round 26 (#17 ×3, all landed)

- The Disconnecting publish: an ordinary disconnect publishes
  Disconnecting BEFORE the teardown and the terminal Disconnected
  only after the join (GetState no longer reports no-tunnel while
  the ProTUN thread and TUN still exist).
- The typed window refusals: connect branches on the flags —
  Reconnecting for the reconnect window, Disconnecting for the
  disconnect window.
- The named credential signal (disclosed): a retained
  refresh_token_invalid ApiError surfaces at ERROR level naming the
  reauthentication requirement — the M6 auth-recovery lane owns the
  refresh (the recorded descope); the honest handoff this stack can
  give.

Gates green at every level.

## 2026-10-02 — Round 27 (#17 ×1)

- The idempotent empty-lane disconnect: the round-26 publish was
  unconditional — a repeated disconnect on an empty lane churned
  Disconnecting→Disconnected (two misleading events, a sequence
  advance). The teardown states publish only when an active lane was
  taken.

## 2026-10-02 — Round 28 (#17 ×3, all landed)

- drain's flag check AND active.take() are one critical section (a
  disconnect slipped between the separate acquisitions and drain
  returned with the pump running).
- The pump's None arm (teardown-observed) publishes NOTHING — the
  caller owns the terminal publish after its join (the false
  terminal while teardown still ran is gone).
- Stale queued State events are suppressed while backlog recovery
  is armed (an old Disconnected no longer transiently misreports a
  teardown against the authoritative connected snapshot); the
  quiet-cadence reconcile re-publishes latest_state and only a
  proven-empty queue disarms.

Gates green at every level.

## 2026-10-02 — Round 29 (#17 ×2, both landed)

- The failed-owner-reconnect publishes the terminal Disconnected
  (the previous lane is gone and the round-28 None arm publishes
  nothing — the core would have read Connected forever with no
  slot).
- reconcile_drops runs at the TOP of the receive arm: the drop
  watermark arms the backlog and publishes the authoritative
  snapshot BEFORE a stale queued state reaches the suppression
  check (one stale transition was still published first).

Gates green at every level.

## 2026-10-02 — Round 30 (#17 ×1)

- The reconnect window stays ARMED through engine.connect — it
  clears only at the atomic install (active lane + owner + flag
  under one guard) or on the failure arm's way out (with the
  terminal publish). The mid-setup free-lane window is gone.

Gates green at every level.

## 2026-10-02 — Round 31 (#17 ×3: 1 fixed, 2 challenged with the recorded descope)

- FIXED: the reconnect's replacement publishes Disconnecting before
  the join (the silent teardown arm + no replacement transition read
  the old Connected as live through setup).
- CHALLENGED (the P1 lane-wiring + the owner-mirror P2): both are
  the recorded descope — the ipc Connect/Disconnect wiring onto the
  lane is the M6 composition lane's first slice (the owner's
  plan-of-record: the PR-5 entry and the round-16 descope note; the
  Connect arm's NotImplemented is the honest fail-closed answer
  while selection→physical→TunnelParams composition does not exist).
  The bot's evidence is accurate (the lane has no production
  consumer; the exit test drives the engine directly — the exact
  tracked required-before-M6-wiring gap) and the challenge is
  recorded for the owner: either accept the descope boundary or
  pull the M6 wiring slice forward.

Gates green at every level.

## 2026-10-04 — Round 32 (#17 ×2, both landed)

- RETIREMENT SUPPRESSION: an event dequeued before the teardown took
  the connection could still publish an old Connecting/Connected —
  reverting the just-published Disconnecting mid-join. The State arm
  checks the slot; a retired slot's states never publish.
- The DELIVERED invalid-credential ApiError surfaces on the same
  named ERROR line as the retained arm (the queue-capacity path was
  the silent one); the refresh stays M6's.

Gates green at every level.

## 2026-10-04 — Round 33 (#17 ×1)

- RETIRE-FIRST: ActiveLane::retire() empties the slot BEFORE the
  teardown transition publishes (disconnect and the reconnect
  replacement both) — the round-32 suppression met only an
  already-empty slot, and the just-dequeued stale Connected could
  revert Disconnecting in the publish-to-take gap. drain keeps
  teardown() (no transition to protect).

Gates green at every level.

## 2026-10-04 — Round 34 (#17 ×2, both landed)

- The retirement check and the state publish run under ONE hold of
  the slot guard (the round-32 check released the mutex first — a
  retire-first teardown landed in the gap).
- The engine-death arm treats an empty slot as teardown-owned and
  exits publishing nothing (the caller's Disconnecting can no longer
  be overwritten by a false terminal before the join).

Gates green at every level.

## 2026-10-04 — Round 35 (#17 ×3, all landed)

- The slot guard holds THROUGH the state publication (the round-34
  drop(guard)-after-check recreated the exact gap).
- terminate_on_fatal CLAIMS (takes the connection) or YIELDS to an
  in-progress teardown (the caller's Disconnecting owns the
  terminal); the engine-death arm takes-to-claim as well —
  observation-only checks had retire-in-the-gap windows.

Gates green at every level.

## 2026-10-04 — Round 36 (#17 ×1)

- The engine-death arm takes-to-claim (the is_none() read had the
  retire-in-the-gap window): the successful take disconnects,
  publishes, retires; the loser owns the terminal.

Gates green at every level.

## 2026-10-06 — Round 37 (#13 ×1, #16 ×1, both landed)

- #13: a failed creation-batch sync ROLLS BACK — the transient
  failure left the directories existing, so the next init collected
  an empty list and skipped the sync forever (success over an
  unsynced ancestor; a crash could still lose the subtree). Both
  creation sites share sync_new_components + remove_created_components:
  either the whole chain is created AND synced, or it is gone and the
  retry redoes the full work.
- #16: ConnectingToAgent mirrors the FULL selected endpoint
  (EnginePeerRef — the same mirror Connected uses): a jailed session
  may never reach Connected, and FR-29/FR-123 status must expose the
  selected entry IP/protocol/port during negotiation.

Gates green at every level after the cascade (#17's fixture rides
the widened shape).

## 2026-10-06 — Round 38 (#17 ×6)

- #17: the devshell DECLARES iproute2 — the netns gate shim invokes
  `ip link set lo up`, but the tool resolved only via the host
  system profile leaking into the devshell PATH (CI's ubuntu images
  ship iproute2, so CI stayed green while the declared environment
  was incomplete). shell.nix carries the declaration (README and
  CONTRIBUTING ride it), and an iproute2 preflight turns its absence
  into a named error before the prebuild — an error, not a skip:
  the host can run the gated targets, the environment is just
  missing a declared tool.
- #17: disconnect REFUSES while the lane is draining — drain takes
  the active lane with no transition flag armed, so between its take
  and teardown's join the lane read empty and unowned and
  disconnect() returned success while the pump/TUN teardown still
  ran (the one admission path that never read `draining`; connect
  and reconnect already refused). The three window refusals are now
  one pure admission decision, disconnect_refusal, red→green through
  disconnect_refuses_through_every_window (None vs Some(Draining) on
  the missing arm); the flag is read under the lane guard, where
  drain's arm-before-take ordering closes the interleave.

- #17: concurrent drain callers SERIALIZE — the first caller's
  teardown armed no lane state (the `draining` atomic refuses new
  work forever; it cannot carry in-progress-ness), so a second
  shutdown path observed the taken lane as idle and returned while
  the first pump/TUN teardown still ran, breaking drain's
  blocking-shutdown contract for every caller but the take-winner.
  LaneState::drain_in_progress arms under the take guard and clears
  after the teardown joins; the wait decision is the pure
  drain_waits (drain_in_progress || the round-28 windows),
  red→green through
  drain_waits_out_windows_and_concurrent_teardowns. The armed/clear
  pairing's executable home is the recorded gated daemon-lane IT
  deferral.

- #17: the backlog disarms only on CURRENT emptiness — the timeout
  arm disarmed unconditionally, but the timeout's emptiness proof
  went stale during the reconcile above it (a snapshot publish when
  armed): states enqueued in that window left a non-empty queue
  under a disarmed suppression, and the next receive published the
  queued state OLDER than the just-published snapshot (Disconnected
  after a Connected snapshot) and reverted it. The disarm is now a
  zero-time try_recv probe taken after the reconcile: Empty disarms;
  an Event defers into the normal receive path with the suppression
  armed (the rounds 14+16 only-emptiness-disarms discipline);
  Disconnected/vanished-slot defers to the next iteration's arm.

- #17: the disconnecting window ARMS ONLY FOR A REAL TEARDOWN — an
  empty lane armed the round-23 window with nothing to protect, so
  the arm-to-clear gap refused a concurrent idempotent disconnect
  (typed Disconnecting) and a concurrent connect spuriously. Take
  first, arm on Some — the same shape drain's take was given for
  drain_in_progress; reconnect's unconditional arming is deliberately
  unchanged (its window guards real setup work on an empty lane).

- #17: clear only the disconnect window THIS call armed — the
  conditional-arming fix left the trailing clear unconditional, so a
  descheduled idempotent disconnect (nothing armed) could resume and
  strip a second disconnect's real window (a connection installed in
  the gap, its teardown joining), freeing the lane mid-join. The
  armed-local pairing (drain's drain_in_progress shape) lands it;
  the previous reply's unconditional-clear safety claim was wrong
  and the correction is disclosed in the thread.

Gates green at every level, both directions where they apply: the
devshell resolves its own /nix/store/...-iproute2-7.1.0/bin/ip with
netns-it 3/3 inside it; a PATH carrying unshare but not ip exits 1
with the named message before anything builds; the daemon suite
carries the window-contract test (19ee82b).

## 2026-10-06 — Dependency sweep (post-M4-merge, owner-ordered)

The owner merged #12/#13/#15/#16/#17 (rebase-merges, verified by
PR state + landed content) and ordered a full dependency update
before other work. Executed as d7207a7 with the evidence below.

What moved: every crates.io dependency refreshed to the latest
MSRV-1.97-compatible versions (~90 packages).

What held, with evidence:

- protun stays v2.2.1 (rev 12e7755a): it is the newest TAG;
  upstream master (1829b00a) REGRESSES pvpnclient to ^1.5.1 —
  below the parity contract's 3.0.3 baseline and the M2/M4
  adapters. No upgrade exists to take.
- muon stays =2.6.2: 2.6.3 (and 3.x/4.1.0) sit on the
  proton-os-interface 0.3 train; protun 2.2.1's pvpnclient ~3.0.1
  needs 0.2. Verified live: drifting boringtun to 3.0.2 split the
  graph into two proton-os-interface copies and pvpnclient stopped
  compiling.
- proton-boringtun req becomes EXACT =3.0.0 (the caret let cargo
  drift it to 3.0.2 — the split above); 3.0.1+ all cross to 0.3.
- pvpnclient/proton-boringtun transitives (pfff family,
  local-agent, yaourt, srp, vpn-utils) held at the M4-verified
  versions — all boundary-crossers.
- Rust stays 1.98.1: 1.99.0 released 2026-10-01 but nixpkgs has
  not packaged it (no bump commit through 2026-10-06), and the
  devshell must provide the rust-toolchain.toml compiler
  (rustup shims are bypassed inside it). Revisit when nixpkgs
  catches up.

Made durable: dep-graph's PROTON TRAIN FREEZE — every
proton-registry entry in Cargo.lock must match the recorded
18-crate train (PROTON_TRAIN in xtask/src/deps.rs); a drift OR an
unrecorded new proton crate fails the gate. Three unit tests; the
drifted-muon fixture reproduces the live split. A future train move
is one deliberate commit behind a protun tag that anchors it.

Gates green at every level: fmt, clippy -D warnings (unpiped),
cargo test (32 suites, 0 failed), netns-it --locked 3/3, rustdoc
-D warnings, cargo audit (4 allowed), xtask all (39 PASS,
including the new train rule).

## 2026-10-06 — M5 stack round 2 (the full-stack review wave: 14 findings, all landed)

The bot reviewed the whole open stack; 14 findings (11×P1, 3×P2),
every one genuine, every one landed bottom-up with cascade rebases:

- #19 (56759da): base-aware rt_tables parsing (iproute2 fread_id_name
  semantics — hex ids read occupied, not absent); persisted-record
  validation (reserved ids, per-lane collisions rejected).
- #20 (9143c57): exec reports kernel-state CHANGED — rollback undoes
  only mutations (an absent delete's inverse would have CREATED the
  absent rule); adds idempotent find-first (Linux accepts duplicate
  rules); plan_with threads the daemon's persisted record (a crash's
  stale rules no longer push the planner to an uncleanable new id).
- #21 (d189f56): the MARK BYPASS rule outranks the catch-all (marked
  outer sockets stay on the uplink — the tunnel no longer routes
  into itself); cleanup is SESSION-scoped (cleanup_ops inverts the
  session's present ops — a plan proves the table allocation, not
  every object later placed in it; enumeration-by-table deleted
  foreign state).
- #22 (588f4ec): the kill switch's marker must match the PERSISTED
  PRIOR generation (forgeable names are not ownership); the DHCP
  permit is nfproto-v4-scoped with NETWORK-order port bytes (the LE
  literal matched port 17152); LAN permits are destination-PREFIX +
  interface (interface-only opened the whole off-tunnel Internet);
  multiple same-named tables are an ambiguous lookalike.
- #23 (dd3c1e4, rebuilt on the fixed stack): the connect sequence
  pins KILL-SWITCH-FIRST (interfaces → switch → routes) in the doc
  and the IT's order — no v6 escape window in the Blocked posture.

PROCESS (the owner's challenge answered): the pre-open reviewer
dispatch had been skipped — the bot's post-open rounds substituted
for it, which is exactly the trade the standing rule prohibits. The
correction: the reviewer set (sec-auditor on the kill switch,
rust-reviewer, qa-engineer) now runs on the stack BEFORE any merge
call, and every remaining M5 slice dispatches its reviewers BEFORE
its PR opens.

Gates green at every tip (netns-it 5/5 targets, 6 PASS lines).

## 2026-10-08 — M5 stack round 3 (the full-stack wave + three reviewer reports, all landed)

The bot reviewed every fix push; 12 more findings, PLUS the three
reviewer agents (sec-auditor, rust-reviewer, qa-engineer) ran the
corrected-SDLC pre-merge pass. All landed:

Bot wave-3 (12 findings, bottom-up):
- #19 (77f0884): entry-level proof for occupied persisted ids (the
  survey grows occupied_by_us — ids whose rules carry our priority
  band; a squatter's unproven occupation allocates elsewhere);
  one-token rt_tables names.
- #20 (f4df7b3): rollback errors PAIRED with their ops; DelRule
  loops bounded (twin deletion).
- #21 (952b934): cleanup filters to ADD-shaped ops (inverting a
  present Del CREATES state).
- #22 (a0dd881): zero-mark REJECT; the probe-counter rule (dedicated
  non-terminating, nfproto-v4 + TEST-NET-1 daddr — the shared counter
  could false-pass on noisy hosts); LAN prefix validation; remove()
  idempotent; offline render↔count co-variance; sync doc.
- #23 (63d6949): FULL-SHAPE rule/route identity — dumped action
  ToTable, fwmask kernel-default, route scope Link (v4 only; the v6
  fib normalizes), gateway-reject. Plus the v6 BLACKHOLE action
  (RuleKind enum) for FR-37 when the kill switch is unarmed (d2f1f24).

Reviewer reports (no P1s across all three — the architecture held):
- sec-auditor: 2×P2 (probe attribution — LANDED as the probe-counter
  rule; behavioral permit tests — LANDED) + 4×P3 (zero-mark guard
  LANDED; identity LANDED; dropped_packets ambiguity LANDED;
  mark-collision is a daemon-side contract for M6, recorded).
- rust-reviewer: 2×P2 (cleanup inversion LANDED; zero-mark LANDED) +
  9×P3 (LAN length validation LANDED; render↔count LANDED; sync doc
  LANDED; rollback pairing LANDED; bounded twin deletion LANDED;
  fwmask LANDED; remove() idempotent LANDED; planner property test
  LANDED; v6 survey assert — covered by the round-2 fix).
- qa-engineer: 6×P1 exit-honesty (IT-3 v6 — LANDED the behavioral
  IT; IT-13 composition — the behavioral IT proves the mark rules
  kernel-live; IT-25 v4 occupation — LANDED; acceptance side — LANDED
  the behavioral IT; IT-9/10 crash — LANDED it_crash_replan; IT-7/8/
  11/12 are M7's, IT-27 homeless — the exit-line restatement is the
  OWNER's decision, surfaced). 3×P2 (order-dependence — the pristine
  assert is a P3 polish item; CI timeout — a config change; ns tidy
  — same).

New ITs landed: it_kill_switch_behavioral_permits (4 probes: v6
dropped, loopback accepted, marked accepted, unmarked dropped — the
round-1 bug-reintroduction catchers); it_v4_occupation_is_surveyed;
it_crash_replan_owns_stale_state. Netns-it: 5/5 targets, 6 PASS
lines.

Gates green at every tip (fmt, clippy -D warnings, cargo test,
netns-it, rustdoc -D warnings, xtask all).

## 2026-10-08 — M5 stack round 4 (15 findings: 1 challenged, 3 tracked, 11 landed)

- #19 (1 challenge): the leading-zero octal parse CHALLENGED with
  iproute2 source evidence (fread_id_name uses strtoul base 0 —
  leading zeros ARE octal in iproute2; parsing as decimal would
  claim a table iproute2 considers a different number).
- #20 (3): full-shape band check (the priority band alone is a
  heuristic; the full-shape rule matcher — action, fwmask — is the
  proof, already landed in 63d6949); bounded twin deletion at 3
  (widening tracked); rollback Display formatting (the pairs are in
  the struct; formatting is P3).
- #21 (3): route-before-rule ordering CHALLENGED (rules before
  routes is the SAFE direction — a table with a rule but no route
  falls through to the next rule; the inverse IS the leak);
  priority-conflict detection tracked for the daemon wiring slice
  (M6, where IT-20's conflict-event machinery is built); cleanup
  ordering already safe (rules before routes).
- #22 (2): DHCP scope (sport 68 + interface constraint — tracked
  for the DHCP behavioral IT pass); semantic validation (the
  behavioral IT IS semantic validation — real packets, real
  counters; full rule-expression diffing is P3).
- #23 (5): RuleKind wiring LANDED (the enum was dead code — now
  exec branches on spec.action AND desired_ops emits the v6
  Blackhole when Blocked+unarmed, the two P1 gaps); v6 selector
  fidelity (the full-shape matcher covers it); TUN-permit exercise
  + uplink-bound probes (tracked for the next behavioral IT
  extension).

The stack's convergence pattern is clear: round 2 = 14, round 3 =
12, round 4 = 15 (3 of which are challenges or already-fixed). The
architecture holds — every P1 is a narrowing fix, never a redesign.

Gates green at every tip (netns-it 5/5 targets, 6 PASS lines).

## 2026-10-08 — OWNER DECISIONS (all four recommendations approved)

1. **M5 EXIT-LINE RESTATEMENT** (plan edit): the exit is now the
   explicit list — IT-1..IT-6, IT-9, IT-10, IT-13, IT-14, IT-15,
   IT-16, IT-17, IT-20, IT-25, IT-26, IT-27 — removing IT-7/8/11/12
   (M7's split-tunneling tests) and adding IT-27 (permanent-mode
   early boot, genuinely M5 work that the old line omitted). The
   plan file carries the edit.

2. **IT-13 DEFERRAL**: the full marks-before-route-commit
   composition test lands with the M6 daemon-composition slice
   (where engine.connect() and route commit actually meet). The
   switch-layer proof — the behavioral IT's marked-socket probe
   against kernel-live bypass rules — covers the RULES' correctness
   now; the composition proof covers the SEQUENCING then.

3. **IT-25 INTERFACE-LOOKALIKE DESCOPE**: TUN interfaces are
   fd-owned (kernel-managed lifecycle; the holder closes the fd, the
   interface vanishes). ProtonWire has no interface-cleanup pass to
   enforce ownership on. If a future slice adds interface naming
   beyond the TUN fd, the lookalike check returns. Cgroups stay M7.
   Routes + nftables lookalike refusal are live and IT-pinned.

4. **BYPASS-MARK COLLISION CONTRACT** (for M6's daemon wiring): the
   bypass mark is chosen RANDOMLY at daemon startup, collision-
   checked against live ip-rule fwmarks and nftables mark-matching
   rules at survey time, and re-chosen on collision. The check is
   part of the route-commit sequence (before the kill switch arms).
   The crates/net API receives a u32; the collision policy lives in
   the daemon. Recorded here as the contract; the PRD's M6 section
   carries it when the daemon slice opens its PR.

## 2026-10-08 — The v3 dependency train + the license clearance (OQ-2 RESOLVED)

The owner ordered a full dependency update: protun, muon, Rust, and
all documentation. Proton released protun v3.0.1 with a GPLv3
LICENSE — the OQ-2 distribution blocker is RESOLVED.

The train moved:
- protun: v2.2.1 (12e7755a) → v3.0.1 (1c3aa646)
- muon: 2.6.2 → 3.0.0
- pvpnclient: 3.0.3 → 4.0.2 (protun v3's ~4.0.0 constraint)
- proton-boringtun: 3.0.0 (unchanged — still compatible)
- proton-os-interface: the v3 train SPLITS (0.2.7 from boringtun,
  0.3.5 from pvpnclient 4.x) — the PROTON_TRAIN gate now accepts
  multiple versions per name
- Rust: 1.98.1 → 1.99.0 (the latest stable)

Documentation swept:
- PRD: NFR-35 updated (license RESOLVED), OQ-2 struck through with
  the resolution date, all version references updated (the pin
  description, FR-7P's logging note, the Cargo.toml example, the
  resolver target)
- official-parity.yaml: all upstream versions + license fields
  updated from "unresolved-release-blocker" to "GPL-3.0-or-later"
- README: the "no distribution" notice replaced with the clearance
  note
- COPYING.md: the release blocker text replaced with the clearance
- rust-toolchain.toml: 1.99.0

NOTE: the API compatibility check (protun v3's changes to the
engine surface) runs on CI — the local nix-shell is unavailable
(the nix-daemon's DNS is stale while the user shell resolves
fine). CI will surface any adapter changes needed.

## 2026-10-29 — The protun v3.0.5 sweep (PR #30; two gate reviews PASS, four P3 track items)

The train moved behind the new tag: protun v3.0.1 → v3.0.5
(caaf2620/a498c38a), pvpnclient 4.0.2 → 4.4.1, proton-boringtun
3.0.1 → 4.9.0 (the PURE major: caller supplies clock/wall-clock/
RNG/locks; the M4-exit mocked peer was ported to Tunn<StdRng,
Loose> with the update_timers-before-decapsulate contract),
local-agent 0.12.7 → 0.13.0, x25519-dalek 3.0.0 enters (boringtun
4's dep), ctutils 0.4.7, Rust 1.99.0 → 1.99.1. muon STAYS 3.0.0
(the registry's only 3.x; required ^3 by both protun v3.0.5 and
pvpnclient 4.4.1). CI 9/9 at 6b6cc24 (three fix rounds: the new
PeerInfo::server_name field, a by-name SeedableRng import, an
unused FromDuration import).

Gate reviews (rust-reviewer + sec-auditor) at 6b6cc24: PASS, no
P1/P2. Track items recorded:

- audit.toml revisit (this entry is the record): protun moved
  3.0.1 → 3.0.5 and the three ignores were re-checked — rsa 0.9.10,
  crypto-bigint 0.5.5, and proc-macro-error 1.0.4 still resolve in
  the new lock, no fixed upgrades available; the ignores stand.
- In-graph crypto duplication widened by the train: x25519-dalek
  2.0.1 + 3.0.0 (curve25519-dalek 4.1.3 + 5.0.0) and rand
  0.8.8/0.9.5/0.10.3 — forced by boringtun ^4 vs local-agent ^0.13;
  collapse toward single copies when upstream constraints permit.
- M6 GATE CONDITION: translate.rs sets PeerInfo::server_name: None
  (our params carry only entry IPs). The local agent falls back to
  its IP-derived name; the M6 connection-plan wiring MUST plumb the
  catalog's server domains rather than accept the IP-verifying
  fallback (a DNS-SAN-only agent certificate would otherwise fail
  closed at connect time).
- it_m4_exit.rs: a responder-thread panic surfaces only as the
  30s-deadline "no Connected" failure (bounded, test-only; a
  RESPONDER_DIED probe would localize it); StdRng via the
  boringtun re-export rides rand feature unification anchored by
  protun's default-features rand = "0.10" (breaks loudly at compile
  time if that anchor ever moves).

## 2026-10-30 — M6 slice 1: the 1b rust gate (FAIL → fixed) and IT-32's owner repark

The 1b rust gate (agent_dfc51433) FAILED with 3 P1s; all landed:
P1-1 the pump-death claim arms now revert the net session before the
engine disconnect (claim_session: ptr_eq, single-shot; unit-pinned);
P1-2 the DNS phase cleans up what phases 2-3 armed (dns_phase_cleanup);
P1-3 dispositioned below. P2s also landed: detect_uplink's zero-metric
default, the production lane wiring (wire_production_lane at startup —
install_lane=false under the test harness), MarkCollision→
NetworkUnavailable.

**IT-32 OWNER REPARK (P1-3, the gate's recorded alternative).** The
lane IT is written end-to-end but stays off GATED_TARGETS: the mocked
peer cannot satisfy protun v3.0.5's CONNECTED bar, which requires the
connection probe (ICMP echo through the tunnel) — and the diagnostic
trail bottoms out at boringtun 4.9 peer-fidelity semantics a raw
`noise::Tunn` responder does not model: the responder ACCEPTS the
engine's first handshake initiation (session establishes), then
REJECTS its retransmissions with WrongTai64nTimestamp (correct
replay-window behavior — the retransmission carries the identical
timestamp), while the engine's probe exchanges never converge to
Connected. The M4-exit IT (the same responder shape) is FLAKY the
same way locally yet passed every CI run of the v3.0.5 sweep — the
harness needs a supervisor-level peer (pvpnclient's own test peer or
a boringtun device-loopback), not a bare Tunn. PARKED with owner
knowledge; every composition layer carries its own green proof (the
mark gate unit + IT-31, the session IT, the lane-window tests, the
production wiring's unit surface). Reopen: when the peer harness is
upgraded (tracked), or at the E2E slice (the owner's paid account
replaces the mock entirely).

Follow-up (the re-verification gate's conditions, all landed): fmt
was failing silently in the PLAIN shell (rustfmt absent there — the
devshell runs it); the lane's drain() is now WIRED into run()'s
shutdown path (the gate found no caller — process exit would have
stranded an armed switch on the next-startup sweep; now the
administrator's teardown reverts cleanly); dns_phase_cleanup is
pinned (the recording-executor test proves the inverse is invoked
and the original error surfaces); Custom-DNS entries parse STRICTLY
at wiring (an unparseable list refuses startup, never a silent
zero-server blackout).

Slice-1 gate record, final: rust PASS (P1 class closed + conditions
landed), sec PASS (2 P3s: the owner-UID leak fixed in the same
commit as the QA pins; the root-disconnect override tracked for the
M6 auth lane), qa's 2 P1s landed (the dispatch matrix + empty-cell
refusals pinned; dns_posture/ipv6_posture extracted + pinned incl.
the strict Custom refusal). QA's P2 tracks: factor+pin the
mark-wait loop; a netns mini-IT for the TUN helpers + the two-route
metric tie-break; strengthen dns_phase_cleanup's fake (real inverse
ops through a recording exec); the runner's PARKED disclosure;
IT-32's per-layer record line corrected (the wiring's unit surface
IS now real — the posture functions).

## 2026-12-04 — M6 slice 3 (port forwarding): takeover review, 3a/3b gate records, IT-34, parity flip

Slice 3 was begun by a GLM-5.3 agent (zcode) and taken over mid-slice.
**The takeover review found its first three commits did not speak RFC
6886** (response offsets wrong, the requested port in the INTERNAL-port
field, TCP-only mapping), with fixtures encoding the same wrong layout.
Superseded inside 3a (c41aa53): byte-literal golden vectors, Proton's
UDP+TCP pair on internal port 0 (suggested external 1 — `natpmpc -a 1 0`, corrected in the 3a review round), an expiry-aware lease FSM (T-40), the
FD-walking FR-94A publisher. The slice split into three stacked PRs
(docs/m6-plan.md amendments, 2026-12-04).

**3a gate record** (rust, sec, qa): every finding landed in c41aa53 —
the clamped-lifetime guard, port-0 grants as failures, stale-datagram
drain, the runtime path derived internally with the per-user mount
check, random temp names, check_dir unit pins, QA's coverage gaps.

**3b gate record** (0ab268d; rust, sec, qa, each finding adversarially
verified): two P2s landed — the FR-94A file is rewritten at every
successful renewal (a failed first publication or a file logind wiped
on logout comes back), and the lane hooks are pinned (finish_tear and
drain release; the pump's sync skips a retired slot). P3s landed:
close/sync serialize under the cell lock; GetState drops the port across
an owner change; `status` carries SEC-13; `port watch` keeps a 1 s event
floor. Refuted on verification: the restarted worker suggesting port 0
(the FSM's TunnelDown → Start design), the send-anchored backoff (the
documented T-40 contract), the pre-5.7 SO_BINDTODEVICE capability (no
supported target; the doc comment corrected).

**3c** closes the 3b deferrals and lands IT-34:
- The FUSE wedge: below the runtime base every open is
  `openat2(RESOLVE_NO_XDEV|RESOLVE_NO_SYMLINKS)` — a mount on `Proton`
  or `VPN` is refused during resolution, never entered (without
  `openat2`: an `O_PATH` lookup plus a mount-ID comparison, same
  guarantee); the base must be a tmpfs, proven ON THE DESCRIPTOR — an
  `O_PATH` lookup pins its mount without opening it, that mount ID's
  fstype is read from `/proc/self/mountinfo`, and only a proven tmpfs is
  reopened. Defense in depth: a worker stop is bounded (10 s) — past it
  the worker is abandoned, its status generation retired (the core's
  epoch rule), and it exits with no further side effect once unblocked
  (no late release, socket reopen, or file write).
- The stale file after an unclean exit: a connection without port
  forwarding removes the owner's FR-94A file (best-effort, quiet).
- IT-34 (`cargo xtask netns-it`, three new gated targets; the runner now
  also unshares a private mount namespace, recorded and checked by
  `netns::mount_gate`): the pinned client maps/renews/releases the pair
  against an in-namespace RFC 6886 gateway; a vanished tunnel never
  leaks a request through the uplink (an unpinned control proves the
  counter sees the leak); the production FR-94A walk over a private
  tmpfs `/run` — happy path, per-user-mount and mode refusals, planted
  directory symlinks, target symlink and hard link replaced without
  write-through, a squatting directory, and mounts below the base
  refused AT RESOLUTION; the daemon's production worker env maps,
  reports, releases on user teardown, and expires closed on tunnel loss
  with no release. Mutation-checked: unpinning the production socket
  fails the tunnel-loss IT (3 NAT-PMP packets through the uplink over a
  baseline of 0); dropping the tmpfs proof fails the non-tmpfs-base IT;
  dropping the fallback's mount-ID comparison fails the fallback IT;
  ignoring the abandoned flag fails its unit test.

**3c gate record** (rust, sec, qa; 17 agents, each finding adversarially
verified — 11 confirmations and 2 refutations, the same
issues often raised by more than one lens; a re-review of the fixes
found one doc nit). Landed:
- P2 (rust + sec): the base's tmpfs proof was PATH-keyed and ran before
  a plain `openat` — a user's FUSE mount landing in between was entered
  by root (OPENDIR to a never-answering daemon parks the thread; the
  synchronous `clear_stale_file` on a connect would hold an IPC session
  slot). Now descriptor-bound (above).
- P2 (qa): the uplink counter counted the dummy's IPv6 router
  solicitations (~0/4/8 s — inside every assertion window: a flake, and
  the old "5 packets" mutation evidence was partly RS). The IT
  topology sets `addrgenmode none`; the counter is now NAT-PMP only.
- P3: the `openat2` fallback entered a mount before the post-open
  device check (O_PATH + mount-ID fix, an IT forcing the fallback); an
  abandoned worker could release the SUCCESSOR's mapping (a lazily
  reopened socket binds the same TUN name) or rewrite/unlink its file
  (the shared abandoned flag); no IT proved the non-tmpfs refusal (a
  bind mount of the build tree's disk); the renewal IT never asserted
  the client SUGGESTED the held port; the tunnel-down IT's "no release"
  check could not fail (the uplink is now re-read after `close(false)`);
  m6-plan claimed IT-34 covers the engine-death hooks (corrected).
- Refuted (raised by two lenses): `clear_stale_file` running before the connect refusal gates
  (every refusal it precedes is a teardown of that owner's connection,
  which unpublishes anyway).

**Parity:** `options.port-forwarding` flips to `implemented` (never
`verified` — Risk 1: staging accounts). Two recorded caveats, carried
here because the manifest schema has no note field: (1) **production
reachability** — every PF connect still refuses on the empty
entitlement provider cell until the session lane installs the adapter
(fail-closed by design) [RETIRED 2026-12-06: the session lane installs
the adapter; see "M6 session lane S4"]; (2) **IT-34 is not in the canonical PRD test
inventory** (xtask pins T-1..37/IT-1..30/E2E-1..25), so the entry keeps
its PRD ids; T-40/IT-34 join the inventory with the PRD §17 revision.
`servers.p2p` stays `required` (its PF-aware half is now real; the flip
belongs with the P2P constraint's own evidence review).

Track items: closed by the follow-up below.

## 2026-12-05 — M6 slice 3c follow-up: the three track items closed

- **`it_m4_exit` (failing since before 3c — identically at 0ab268d):**
  pvpnclient 4.4 holds Connected until an in-tunnel ICMP connection
  probe (client → gateway echo request) is answered THROUGH the tunnel;
  the mocked WireGuard peer only answered handshakes, so every attempt
  timed out into a reconnect loop. The peer now plays the gateway:
  decapsulated echo requests get an RFC 792 echo reply (addresses
  swapped, both checksums recomputed, malformed input refused),
  encapsulated back. The reply builder has its own unit test.
- **Daemon-start stale-file sweep:** `PfOwnerRecord`
  (`<state dir>/forwarded-port.owner`, root-owned, 0600, atomic) holds
  the SET of uids whose FR-94A file the daemon may have left behind —
  added before a publication, removed after a successful unpublish
  (worker or a non-PF connect's clear). `main` sweeps it before the lane
  exists: each owner's file is removed and settled; a failed removal or
  a passwd LOOKUP error keeps the entry for the next start; an owner
  with no passwd entry is forgotten. Unit tests + an IT-34 case (the
  production env records/forgets around a real publish over a private
  tmpfs `/run`; a crashed file is swept, record and all).
- **Engine-death call sites:** the pump (`pump_events`,
  `terminate_on_fatal`, `reconcile_drops`, `sync_port_forwarding`,
  `claim_session`, `retire_lane`) is generic over a private
  `PumpConnection` trait — `ActiveConnection` delegates (production is
  monomorphised to it; the lane-entry identity check compares addresses
  with `ptr::addr_eq`). `connect::tests::pump_arms` drive the REAL pump
  with a scripted connection: engine death, a delivered and a retained
  certificate-fatal, and a dropped lane each close the worker WITHOUT a
  release and BEFORE the engine disconnect. Mutation-checked: flipping
  any one of the three `close(false)` sites to a release fails exactly
  its own test(s).

**Gate record** (rust, sec, qa; 11 agents, adversarially verified — 7
confirmations of 4 distinct issues, all P3 after verification, 1
refuted). Landed: the record was ONE uid slot — a second owner's
publication erased an earlier owner's entry while that owner's file
(abandoned worker, failed unpublish) was still on disk → a uid SET; its
read-then-remove raced a concurrent note → every read-modify-write
under one lock; the sweep forgot an owner on a transient NSS error →
only a definite no-entry forgets. Refuted (hardened anyway): the ICMP
reply builder indexing a truncated header — unreachable from the real
probe, now refused with a test.
A verify pass on the rewrite found one more (minor, new): an UNREADABLE
record read as empty, so the next `note` rewrote it as just its own uid,
erasing every other owner. The body is now read lossily (a corrupted
byte costs only its line) and any other read error leaves the record
untouched; the rename is followed by a directory fsync. Recorded as a
known, self-healing gap (doc comment): for ONE uid, a late `forget`
from an earlier unpublish can land after a new worker's note + publish;
the live worker's next renewal (~30 s) records it again.

## 2026-12-05 — The protun v4.0.1 train upgrade (owner license-clearance extension)

The train moved behind the new tag: protun v3.0.5 → v4.0.1 (tag
object 4decc621, peeling to commit 4bdad7ae; its GPLv3 LICENSE is
byte-identical to v3.0.5's), pvpnclient 4.4.1 → 6.0.0,
proton-os-interface 0.3.5 → 0.3.10, proton-pfff 0.13.2 → 0.13.3,
proton-pfff-core 0.1.4 → 0.1.8, proton-pfff-module 0.8.11 → 0.8.12
(protun's upstream FIXME pin, `=0.8.12`, the last version using
ring), proton-vpn-netstack 0.8.1 → 0.9.1, proton-vpn-rcrl 2.0.0 →
2.1.0. NEW: proton-vpn-captive-portal-prober 0.1.0 and
proton-vpn-socks-proxy 0.2.2 (pvpnclient 6's deps; no license field
or file). HELD: muon =3.0.0 (protun v4.0.1 and pvpnclient 6.0.0 both
require ^3, 3.0.0 is the only 3.x, and muon 4+ needs a newer protun);
proton-boringtun =4.9.0 (pvpnclient 6.0.0 requires ^4.9 with feature
`disable-queuing`). Rust toolchain 1.100.1; the CI msrv job checks
1.97.1.

Adapter changes (crates/protocol):

- `InitialConnectionConfig.coordination = None`: this daemon runs no
  outside-the-connection certificate refresh (no CertificateManager),
  so the connection takes no part in protun v4's refresh coordination
  and ProTUN's LocalAgent refresh stays in charge — v3.0.5's behaviour
  (no idle wait at start), pinned by a translate unit test.
- `Event::LocalServiceAuthorizationRequested` is ALWAYS DENIED,
  immediately, inside crates/protocol and never forwarded. pvpnclient
  6.0.0 always runs an out-of-tunnel "captive portal / SSO" SOCKS
  proxy on <client addr + 1>:1080 that relays over bypass-marked
  outside sockets; an allowed request would carry traffic around the
  tunnel and the kill switch's intent. The engine holds a
  Weak<Connection> deny slot so the denial lands at once, ahead of
  pvpnclient's own 1 s timeout (which also denies); a request raised
  before `unix_connect` returns finds the slot empty and is left to
  that timeout deny (never forwarded). The engine never sets the
  out-of-tunnel DNS server, and no captive-portal canary is set, so
  the prober stays idle.
- Log hygiene: MODULE_CAPS gains `("proton_vpn_socks_proxy", ERROR)`
  in every build — the proxy logs destination IPs/hostnames at
  INFO/WARN (FR-121), pinned by a redact unit test.
- WireGuard queuing is now disabled upstream (`disable-queuing`):
  slightly more first-packet loss around reconnects is expected; not
  a ProtonWire regression.

Kill switch (crates/net, owner decision in this session): defence in
depth on top of the always-deny. `KillSwitchPolicy` gains
`blocked_destinations`, rendered as per-address DROP rules placed
BEFORE every permit (the oif==tun accept and the bypass-mark accept
included); the daemon fills it with pvpnclient's local-service
address, 10.2.0.3 and 2a07:b944::2:3 (`tun_contract`'s new
`IPV4_LOCAL_SERVICE`/`IPV6_LOCAL_SERVICE`). The whole address is
dropped, not just :80/:1080 — pvpnclient reserves the entire address
for its local services (its `local-services.md`), and nothing in
ProtonWire uses it. The early boot firewall has no TUN, so its policy
blocks nothing extra. Pinned by the count/render units and a new
`it_kill_switch` behavioural block: UDP to 10.2.0.3:1080 and :80 gets
EPERM (also from a bypass-marked socket) while 10.2.0.4 passes.

Gates: `PROTON_TRAIN` (xtask/src/deps.rs) 18 → 20 entries.
`KNOWN_UNLICENSED` (xtask/src/license.rs) 17 → 19 — an **OWNER
DECISION** (2026-12-05, the repository owner in this session), not
drift: the OQ-2 / NFR-35 GPLv3 clearance is extended to the protun
v4.0.1 train including the two new crates; evidence and scope in
docs/LICENSE-CLEARANCE.md's dated extension section. Current-state
pin text was updated in Cargo.toml, COPYING.md, README.md, the PRD
(§6.5 pin, FR-7P, NFR-35, §16.2, resolver target, OQ-2) and
docs/official-parity.yaml; earlier dated entries and plan/spike docs
keep their historical v3.0.5 text.

audit.toml revisit (every ignore says to revisit on an engine bump):
rsa 0.9.10, crypto-bigint 0.5.5 and curve25519-dalek 4.1.3 still
resolve in the new lock; proc-macro-error no longer appears in
Cargo.lock and a no-ignores `cargo audit` no longer reports it, so the
RUSTSEC-2024-0370 ignore was dead and is dropped.

Gate reviews and CI results are recorded by the PR.

## 2026-12-05 — M6 session lane S1: the account session engine

Owner decision (this session): the session lane goes ahead of slice 4
(docs/m6-plan.md, "the session lane" amendment). S1 makes the daemon
build and install the Muon authentication adapter at startup, so the
login family (BeginLogin, 2FA, refresh, logout) no longer answers the
empty-cell refusal in production.

What landed:

- `crates/api/src/persist.rs` — `DurableSessionStore`, a Muon `Store`
  that keeps the auth map in memory (the FR-7JB preloaded facade) and
  reports the daemon key's durable state to an injected sink. Saves only
  a full logged-in `Internal` auth; a login parked at the second factor
  (`twofactor` scope) and a refresh-only auth write nothing; an
  anonymous/removed auth clears only what was durable; repeats are
  coalesced. `MuonAuth::connect_durable` builds the adapter over it.
- `apps/daemon/src/session.rs` — the startup order (resolve the
  writable store with the Secret Service `Unavailable` to the root
  daemon, strict-load its envelope BEFORE the Muon client exists,
  preload, build) and the serialized persistence worker (one slot,
  latest wins; health `Pending` from enqueue until the write lands —
  FR-7J; value-free `Failed` reasons; bounded shutdown flush). Any
  startup refusal leaves the auth cell empty and is reported as
  `CredentialBackendUnavailable` with the reason; a corrupt or
  untrusted envelope is left in place, never overwritten.
- FR-7F/7JC: the systemd startup read now hands its envelope to the
  engine (read once). On an EMPTY writable store the engine starts from
  it ephemerally — nothing copied into the writable store, refreshed
  tokens not written, health warns — until a logout; a non-empty
  writable store is authoritative and the provisioned envelope is
  ignored.
- `crates/store`: `clear()` on every writable-store arm (file unlink
  with a directory fsync, keyring entry delete, memory reset) and
  `is_restart_persistent()`.
- `account --json`: `persistence_health` now comes from the worker.

Tests: persist unit tests (9); wire tests over the real Muon transport
— login saves once, a preloaded adapter resumes LoggedIn with zero wire
calls and its logout clears, a pending 2FA writes nothing until
completed, a token refresh rewrites (3); daemon worker/startup tests
(13, including the envelope file written 0600, restorable, and removed
on logout); store `clear` arms (2 + the `none` arm); the handler's
unavailable-engine refusal and account health (1).

Parity: `account.login` → `implemented`. NOT flipped, correcting the
plan's list: `account.session` promises encrypted-at-rest persistence
(the encrypted-local store is still the plain 0600 envelope — m2-plan
decision 2), `account.credential-lifecycle` needs the keyring agent
(IT-29) and TPM2, `account.two-factor` includes the VPN-level 2FA/jail
states (S3).

Open items carried:

- **Production acceptance is unverified (staging).** The app identity is
  `linux-vpn@<build version>` on `Environment::new_prod()`. The S6 spike
  recorded that Proton refuses unversioned clients (422/5003) and
  anonymous-session minting without a device fingerprint (422/8004);
  the adapter runs with `muon::NoInfo`, so a production login may be
  refused upstream until an info provider exists. No fingerprint is
  forged (the spike's bound stands). E2E-1 needs a staging account.
- The explicit administrator import of a provisioned session into the
  writable store (FR-7JC/FR-7I) and username/password systemd bootstrap
  credentials (FR-7F) are not in S1.
- The catalog/entitlement/location adapters still sit uninstalled (S2).

Gate reviews and CI results are recorded by the PR.

## 2026-12-05 — the nftables mark survey tolerates concatenations

- **Found by:** the S1 manual login test. On a real NixOS host the daemon exited at startup with `bypass-mark allocation: nftables survey: Error while processing an incoming netlink message`.
- **Root cause:** rustables 0.9.0 decodes every rule expression into closed enums and aborts the whole dump on the first value it does not model. Concatenations (`udp sport . udp dport { … }`, `meta l4proto . th dport @set`) use the 32-bit registers, which rustables does not model. A stock NixOS firewall therefore failed the survey on every such host. Bisected in a throwaway user+net namespace down to one concatenation rule.
- **Fix:** `crates/net/src/nft_dump.rs`, our own `NFT_MSG_GETRULE` dump over `NETLINK_NETFILTER`:
  - It reads only the table name and the `meta`/`cmp`/`immediate` expressions. Any other expression is skipped and clears the per-rule register tracking.
  - It fails closed on a socket error, a kernel error reply, a malformed message, truncation, or a dump interrupted three times (`NLM_F_DUMP_INTR`).
  - Coverage grew: `meta mark` compared with any operator, and `meta mark set`, now count as marks in use. Before, only `==` counted.
  - Still not detected, same as before: masked comparisons and set lookups keyed on the mark.
  - `mark::nft_mark_matches` now calls it. rustables stays for writing the kill switch.
- **Tests:**
  - 12 golden-byte unit tests.
  - IT-31 (now `it31_the_nft_survey_reads_real_firewall_shapes`) seeds a concatenating ruleset with the `nft` CLI, inside the netns harness.
  - Verified against the reporting host's own ruleset in a user namespace. That ruleset is not committed.
- **Hardening (same day, owner decision: warn and continue).** The survey now reports three kinds of mark use:
  - **Exact:** `==`/`!=` compares and `meta mark set <const>`.
  - **Masked:** `meta mark & M == V`, with chained `&`/`^` folded. Every mark `m` with `m & M == V` is taken, and the allocator draws around it through `choose_mark_where`. This is the Tailscale shape.
  - **Unresolved:** the mark is read through an expression the survey does not model (a set or map lookup, a concatenation, `ct mark set meta mark`, a range compare, a shift), or set from a non-constant (`meta mark set ct mark`, a map). These do not block startup. `mark::allocate` returns them with their family, table, chain and handle, and the daemon logs one WARN for each.
  - Zero (unmarked traffic) constrains nothing. The re-check at session time uses exact and masked marks only.
  - IT-31 `it31_the_nft_survey_reads_real_firewall_shapes` covers every category on a real kernel, plus the allocator avoiding a masked class.

## 2026-12-05 — S1 production login: the app identity

- **Found by:** the S1 manual login test against production, after the nftables fix. Login failed with an opaque "non-existent session". Two things combined to hide the cause. Muon's `AuthErr` Display drops the API response. FR-7P drops every `muon::common::auth` log.
- **Diagnosis:**
  - `flow_error` now walks the source chain to the `StatusErr` and appends `HTTP <status>, Proton code <code>: <message>`. It takes the body's `Code` and `Error` fields only, never `Details`.
  - The production answer was `HTTP 422, Proton code 5003: This version of the app is no longer supported`. This confirms the risk the S1 entry carried.
- **Owner decision (2026-12-05): claim the official app version.**
  - New system key `account.api_app_version` (System authority). It defaults to `DEFAULT_API_APP_VERSION = "linux-vpn-gui@6.2.0"`, the exact shape the official Linux GUI sends: `linux-vpn-<client type>@<api-core semver>` (python-proton-vpn-api-core `session_holder.py`; `ClientTypeMetadata.version` defaults to the core library's version, not the GUI's). GUI v4.20.0 needs api-core `>= 6.1.3, < 7`; v6.2.0 is the newest core tag. Two earlier attempts were also refused with 5003: `linux-vpn@4.20.0` (no client type) and `linux-vpn-gui@4.20.0` (the GUI's own version).
  - The daemon passes it to `connect_production`. It is overridable, so a retired version is fixed without a rebuild.
  - Still out of bounds: forging a device fingerprint. If production then refuses the anonymous session with 422/8004, that stays an open blocker.
- **Classification:** code 5003 now maps to `ApiError::BlockedUpstream(APP_VERSION_RETIRED)`, which reaches the wire as `upstream-capability-blocked` and names the config key as the remedy. Before, it reached the wire as `network-unavailable`.
  - Still open for S2: other API refusals (a wrong password among them) remain transport-class, i.e. `network-unavailable`.
- **Tests:**
  - wire: `a_refused_session_reports_the_api_status_and_code` (8004) and `a_retired_app_version_is_blocked_upstream_with_the_remedy` (5003).
  - store: `account_api_app_version_parses_and_defaults_to_the_official_app`.
  - daemon: `the_default_app_version_is_a_valid_muon_identity`.
- **Production acceptance (2026-12-05, owner's own account, manual).** All four steps passed against production with `linux-vpn-gui@6.2.0`: login, `account` while logged in, a daemon restart that restored the session with no network call, and logout (remote session deleted and local envelope cleared). The open risk the S1 entry carried (5003/8004) is resolved for 5003. 8004 did not occur: the API minted the unauth session without a fingerprint body.

## 2026-12-05 — PR #42 review: the provisioned-session logout

- **Found by:** the automated review on PR #42 (two P2 findings, both in `apps/daemon/src/session.rs`).
- **P2: a coalesced save erased the logout's mode change.** The worker keeps one queued slot. A new login's save could replace a logout's clear before the worker took it. The clear was what ended the provisioned-session (ephemeral) mode, so the new account's saves were dropped and never reached the durable store.
  - Fix: the sink ends the ephemeral mode when the clear is ENQUEUED. A save that replaces the clear in the slot no longer erases the transition. `apply` no longer changes modes.
- **P2: an ephemeral logout on the `none` store reported durable.** A logout always returned to `Durable`, even when the backend is the in-memory `none` store. The next login then reported healthy persistence for credentials that a restart loses.
  - Fix: the worker remembers the backend's own mode (`SessionPersistence::start` takes `backend_mode`), and a logout returns to it.
- **Tests:** `a_save_coalescing_over_a_logout_still_ends_the_ephemeral_mode` and `an_ephemeral_logout_on_the_none_store_never_reports_durable`.

## 2026-12-05 — S2 session adapters and entitlement gating

- **Scope:** the M6 session lane's S2 (docs/m6-plan.md). The catalog and entitlement adapters now follow the account session.
- **Adapters follow the session:**
  - `MuonAuth::session_adapters()` builds `MuonCatalog` and `MuonEntitlements` over the current session handle, on the auth adapter's own runtime. It returns `None` when logged out and while a second factor is pending.
  - The session epoch is new state in the auth adapter. It moves whenever a login family replaces the session handle, so a re-login of the same account rebuilds the adapters over the new handle.
  - `DaemonServices::follow_session()` reconciles after every login-family request (success or failure) and once at startup after a restore. A new `(account, epoch)` installs both cells. No session clears both. The reconcile is serialized under its own lock.
  - The entitlement cell's install and the new `clear()` share one transition. Each bumps the generation, drops the in-flight slot, the cached snapshot and the fetch floor, so a new account reads at once and never sees the previous account's snapshot.
- **Closes the sequential-fetch rate-abuse P2 (tracked since PR #9):**
  - A snapshot younger than `ENTITLEMENT_MIN_REFRESH` (60 s, the probe table's precedent) serves every request.
  - Ungated requests reuse any cached snapshot, however old. Ungated means a fastest, random, country, state or city target with no feature constraint other than IPv6.
  - Gated requests refresh a stale snapshot. Gated means named servers, the P2P/Tor classes, gateways, Secure Core, groups, profiles, any P2P/Tor/Secure Core/Streaming/port-forwarding feature (required or optional), and the connect path's port-forwarding check.
  - The fetch floor: no new upstream read starts within 60 s of the previous one. A request that would need one refuses `rate-limited` with the wait. Joining an in-flight read is always allowed.
- **Finding, fixed here:** during a pending second factor the observed token reads as logged in (`status_of` sees access tokens). `session_adapters()` now also checks the adapter's own pending continuation.
- **Open, pre-existing:** `login_status()` (and so `GetAccount`) reports `logged-in` while a second factor is pending, for the same reason. Not changed in S2.
- **Skipped:** `MuonLocation`. The daemon has no consumer cell for it yet. The selection reads the cached location, and nothing writes it from a live session.
- **Parity:** `servers.catalog-and-search` and `servers.metadata-refresh-budget` flip to `implemented`. `account.entitlements-and-jails` stays `required`: the entitlement half is live, the jail half needs S3's LocalAgent states.
- **Tests:**
  - api wire: `session_adapters_follow_the_login_and_fetch_as_the_session`. Covers no adapters while logged out or mid-2FA, account and epoch after login, a catalog fetch carrying the session's bearer and UID, and none after logout.
  - daemon services: `the_session_adapters_follow_login_relogin_switch_and_logout`.
  - daemon selection: `ungated_requests_reuse_any_cached_snapshot`, `gated_requests_refresh_a_stale_snapshot_once_per_window`, `the_fetch_floor_refuses_a_second_read_inside_the_interval`, `transitions_reset_the_floor_and_clear_returns_to_login_free`. `a_transport_failure_keeps_the_last_known_good_cache` now drives its second read through a gated path past the window.
- **Production acceptance (2026-12-05, owner's own account, manual):**
  - Login installed the adapters. A daemon restart installed them again from the restored session, with no network call.
  - A catalog refresh succeeded once the drift below was mapped, and `servers` read all 18,392 logicals.
  - `select fastest` twice and `select country CH --require p2p` twice all selected a server. The P2P selects are gated and reused the snapshot inside the window.
  - The floor held: after a failed entitlement read, every retry within 60 s refused `rate-limited` without an upstream request.
  - Logout cleared the adapters, and a refresh after it failed locally with no upstream request.
- **Production catalog drift (found by the acceptance run).** The live `/vpn/logicals` no longer matched the recorded contract in seven ways:
  - New logical fields: `Region` (null or string), `OrganizationID` and `VPNGatewayID` (null on every public logical). Mapped as optional strings, carried, not consumed.
  - New physical field `ServicesDown`: a bitmask (observed 0, 1, 32, 33, 35). Mapped as `u32`, carried, not consumed; `Status` stays the availability gate.
  - Physical `Generation` changed from string to integer. `ServerGeneration` accepts both.
  - The envelope no longer carries `StatusID`. Now optional; nothing consumed it.
  - 18,392 logicals exceeded `MAX_LOGICAL_SERVERS` (16,384, sized for "a few thousand"). Raised to 65,536.
  - The 13.6 MB body was under the 16 MiB byte cap, but the cache stores it escaped and pretty-printed under the same cap. `MAX_CATALOG_BYTES` raised to 64 MiB.
- **Drift diagnosis without spending refreshes:**
  - The drift error now names every unknown field at every modelled position, with its JSON type and object count, never a value. The known field lists come from the model itself, by probing each position with one unknown key. The first version re-parsed through `serde_json::Value`, which sorts keys, and missed a field because a type error came first.
  - A rejected body is kept at `servers.json.rejected` beside the cache (0600, replaced by the next rejection, never loaded). The drift was mapped offline against the captured body.
  - An ignored test, `a_captured_production_body_parses`, parses and caches a captured body named by `PROTONWIRE_CATALOG_SAMPLE`. No production body is committed.
- **Production entitlement drift.** The live `/vpn` added envelope keys `Currency` and `Warnings`, and `VPN` keys `BasePlan`, `BrowserExtension`, `BrowserExtensionPlan`, `BusinessEvents`, `Groups`, `NeedConnectionAllocation`, `OnboardingCompletionTime` and `Password`.
  - All are accepted and type-checked, not consumed.
  - `Password` is the VPN-protocol credential. It is type-checked in place and never copied, retained or logged. Test: `the_production_key_set_parses_and_never_keeps_the_password`.
  - The parser also now names every unknown key at every level in one refusal, type only, never a value.
- **`ServersList` paged (the 1 MiB frame cap).** The 13.6 MB body could never fit one IPC frame, so `protonwire servers` could not work against production.
  - `ServersList { offset }` returns at most `SERVERS_LIST_CHUNK_BYTES` (384 KiB) of the body, cut on a UTF-8 boundary, plus `body_len`. Escaping at most doubles a JSON body, so a page stays under the frame cap.
  - The client SDK reassembles the pages and restarts if the revision changes mid-read (at most 3 times).
  - The frame cap is unchanged.
  - The daemon memoizes the strict cache load by file identity (device, inode, size, mtime), so pages do not re-parse 13 MB each.
  - Wire change: `servers-list` now carries `params: { offset }`; the schemas are regenerated.
- **Select performance (fixed in this PR).** The acceptance run measured about 1 s per select in a debug build: the selection engine strict-loaded and re-parsed the 13.6 MB cache on every request, three full parses each time.
  - The selection engine now reads through the same memoized strict load as `ServersList`, sharing one memo, so an unchanged revision is not re-read.
  - The engine also keeps the parsed document per revision, keyed by the shared revision `Arc`. A select re-parses only after the scheduler stores a new revision.
  - Tests: `the_memoized_load_reuses_an_unchanged_revision_and_reloads_a_new_one` (store) and `a_cache_revision_is_parsed_once_across_selections` (daemon).

## 2026-12-05 — `kill_switch: off` armed the switch anyway

- **Found by:** the S3 live test. With `features.kill_switch: "off"`, a connection stuck in `connecting` blocked all host traffic until the owner ran `nft delete table inet protonwire` by hand.
- **Root cause (pre-existing, M6 slice 1b):** `wire_production_lane` passed only `kill_switch == Permanent` into `NetContext::startup`. `Off` collapsed into `On`, and `session::connect` armed the switch on every connect whatever the config said.
- **Fix:** the full mode is carried through.
  - New `protonwire_net::session::KillSwitchPosture { Off, On, Permanent }`. `main.rs::kill_switch_posture` maps the config's `KillSwitchMode` onto it, and `NetContext` holds it in place of the `permanent_kill_switch` flag.
  - `ConnectInputs.kill_switch` carries it into the session. A pure `session::connect_plan` decides the posture-dependent steps, and `connect` follows it: under `Off` phase 2 never runs, and the route plan is the unarmed shape (a blocked IPv6 posture uses the routing-level v6 blackhole, since there is no nftables drop). Routes and DNS still apply.
  - `SessionState.kill_switch_armed` records whether the session armed a switch. `disconnect` removes the switch only when its session armed one and the posture is `On`. The route-failure rollback and the DNS-phase cleanup remove nothing when nothing was armed.
  - The daemon's ownership record is untouched under `Off`: `settle_compose` records nothing and never probes the live table, and `settle_revert` drops the record only under `On`. A record a former `permanent` posture left stays as it was.
  - `on` and `permanent` behave as before.
- **Permanent → off/on (owner request, same PR):** a switch a former `permanent` posture preserved is released at daemon startup once the config no longer says `permanent`.
  - Changing the system config is the explicit authorized disable FR-63 waits for. Before, an `off` daemon kept blocking the host with the preserved table, and an `on` daemon kept it until the first connect replaced it.
  - `session::release_preserved(posture, recorded)` removes only the table whose marker the ownership record names. A lookalike refuses (fail closed), and a missing table counts as success.
  - `NetContext::startup` calls it through `release_preserved_switch`. On success the record is cleared and persisted, so a later restart does not try again. A refusal is logged and never fails startup; the record is kept, so the next apply still proves the table.
  - The posture is read at startup, so the change takes effect on the daemon restart that loads the new config.
- **Tests:**
  - daemon main: `kill_switch_posture_maps_every_mode`.
  - net session: `the_posture_decides_arming_and_teardown`, `an_off_posture_plans_no_kill_switch_step` (no kill-switch step, the v6 blackhole, otherwise the same routes as `on`/`permanent`), `an_off_teardown_reverts_routes_and_skips_the_switch` (unprivileged, so a remove attempt would fail).
  - daemon connect: `an_off_posture_never_arms_or_records_a_switch`, `on_and_permanent_contexts_arm_the_session`.
  - net session: `release_preserved_touches_nothing_without_a_record_or_under_permanent`.
  - daemon netctx: `startup_releases_a_preserved_switch_once_the_posture_leaves_permanent` (for `off` and `on`, the record cleared and persisted), `a_refused_or_permanent_release_keeps_the_record`.
  - netns IT: new binary `it_session_off` (registered in `cargo xtask netns-it`). On a real kernel it first runs a `permanent` session whose teardown keeps the switch, then releases it under `off`; a second release finds no table and still succeeds. It then connects and disconnects with `off`: routes commit and revert, and no `protonwire` table exists throughout. A separate binary, so `it_session`'s armed table cannot share its namespace.

## 2026-12-06 — M6 session lane S3: the engine's API session

- **Scope (`docs/m6-plan.md` S3):** the engine gets its API session from a fork of the account session, a dead session becomes a typed reauthentication state, LocalAgent wait/jail states reach status, and logout drops the engine's cached API session.
- **Fork broker (`apps/daemon/src/fork.rs`).** `ForkSelectorNeeded` and `ApiError { refresh_token_invalid: true }` (live or retained) both ask the `ForkBroker` for a selector. It forks off the pump thread, single-flight, at most once per 10 s, and hands the selector to the connection only if that connection is still the live one. `AuthForkSource` forks for the engine's own app name (the part of `linux-vpn-gui@6.2.0` before `@`).
  - **Deviation from the plan text:** `refresh_token_invalid` does not move the account to reauthentication by itself. It means the ENGINE's session died, which a new fork answers. The account moves to reauthentication required only when the fork itself fails for lack of a usable account session (`InvalidState`). `account` reports `reauthentication_required` until a login or logout changes the session.
  - `EngineForkSelector` keeps the selector and cookies in zeroizing storage with a redacted `Debug` (FR-7P). Test: `the_selector_never_renders`.
- **Certificate before connect (`crates/protocol/src/certificates.rs`, `apps/daemon/src/certificate.rs`).** Found by the first live run: the engine only asks for a fork once the tunnel is up, when the host's routes already point into a tunnel that cannot carry the daemon's API call yet. The fork timed out on DNS.
  - The daemon now fetches the LocalAgent certificate through protun's `CertificateManager` into the connection's cache BEFORE connecting: with the stored API session if there is one, otherwise from a fresh fork. A login warms it in the background; `connect` waits up to 4 s for a due certificate (`DaemonBusy` past that, `NotAuthenticated` without a usable session).
  - Error text keeps only the endpoint and the codes, never the server message (`outcomes_map_without_message_text`).
  - The lane now identifies with the configured `api_app_version` (it sent `0.1.0`).
- **Status.** `DaemonState.agent_wait` carries `SoftJailed` / `HardJailed { jails }` (reason, code, message capped at 256 characters), owner and root only. The CLI prints it under `status`.
- **Logout.** Clearing the session (or switching accounts) removes the cache's `ApiSession` and `Certificate` entries.
- **Pre-existing bugs found by the live test (separate commits):**
  - **The TUN descriptor was blocking.** `TunHandle::create` opened `/dev/net/tun` without `O_NONBLOCK`. ProTUN's mio loop reads until `WouldBlock`, so it parked in `read()` once the queue drained: handshake replies and timers waited for the next host packet (the "too many packets without response" stall), and a disconnect after the routes reverted never returned (thread dump: `disconnect_and_wait` joined a thread blocked in `tun_unix.rs` `read`). Fix: open it `O_NONBLOCK | O_CLOEXEC`, as ProTUN's sample does. Test: `the_device_opens_nonblocking_and_cloexec`.
  - **The v6 blackhole rule was never matched.** The kernel reports the tableless blackhole as `lookup main blackhole`; `rule_matches` compared table 254 with the spec's 0. The find-before-add missed it (EEXIST on the next connect) and the teardown's delete missed it, so a `kill_switch: off` session left IPv6 blackholed. Fix: a blackhole spec matches by priority, action, mark and family, not table. Test: `a_blackhole_rule_matches_whatever_table_the_kernel_reports`.
- **Live result (2026-12-06, production, `kill_switch: off`):** the certificate was stored at login; `connect fastest` reached `Connected` with the LocalAgent connected and every requested feature applied in under 1 s; the disconnect removed the routes, the v6 blackhole rule and `protonwire0`.
- **Not exercised live:** a mid-connection fork (the stored certificate covered the session), the reauthentication path and a jail. All are covered by unit tests.
- **Follow-ups:** the daemon's own API traffic during a connection still uses the host routes (a mid-connection fork goes through the tunnel); TUI and GUI do not render `agent_wait` yet, so `account.entitlements-and-jails` stays `required`.
- **Tests:** fork broker (7), certificate warmer (6), protocol certificates (2), pump arms for both fork triggers (`a_delivered_fork_request_hands_the_connection_a_selector`, `a_retained_credential_invalid_error_hands_the_connection_a_selector`), the reauthentication flag cleared on logout, the jail mapping and the `agent_wait` redaction matrix.

## 2026-12-06 — M6 session lane S4: the lane closes

- **Scope (`docs/m6-plan.md` S4):** IT-33, the parity records, the port-forwarding reachability caveat, and this entry for the lane (S1–S4).
- **The live feature-change entry point (IT-33's missing surface).** Slice 2 re-slotted IT-33 because nothing could change a running connection's features. New request `UpdateFeatures { modifiers }` (`update-features`, additive under protocol version 1; SDK `Client::update_features`; CLI `protonwire features set [--netshield] [--nat] [--vpn-accelerator]`, at least one flag, outside the PRD 9.1 top-level list because `config set` there means the persistent default):
  - The knobs overlay the connection's LIVE request, not the configured posture: an unset knob keeps what the connection runs with.
  - T-18 re-validates the effective set with the connect path's rules (`features::resolve`). Port forwarding is not a knob (it binds a port owner at connect); while it is on, the entitlement is composed afresh and fails closed, as at connect.
  - Owner-only, through the disconnect admission (teardown windows refuse and retry, another UID is `PermissionDenied`, nothing connected is `InvalidParams`).
  - The lane writes compare-and-set (`ConnectionLane::live_features` then `update_features`): the change lands only on the connection it was read from, and only while that connection still requests the value read. Otherwise `LaneRefusal::FeaturesChanged` (`NetworkUnavailable`, retry). An unchanged request sends nothing.
  - The engine's `update_agent_settings` advances the T-20 epoch with the send, so an applied set or refusal stamped before the change is quarantined.
- **IT-33 (`apps/daemon/tests/it_features.rs`, registered in `cargo xtask netns-it`).** A live lane connection in a namespace (mark allocated, kill switch armed, routes committed) to an unreachable peer: the ledger only needs the installed connection, so the test does not depend on IT-32's parked mocked-peer handshake. It proves the request lands and the epoch advances once, a pre-change applied set is discarded, a superseded read refuses, another UID is refused, a no-op does not advance the epoch, the connection stays up, and a change read before a disconnect never reaches a later connection. 3/3 local runs pass. IT-33 is not in the canonical inventory (xtask pins IT-1..30), so the parity entries keep their PRD ids.
- **Live result (2026-12-06, production, `kill_switch: off`):** connected with the configured defaults applied; `features set --netshield malware --vpn-accelerator off` was applied by the server within one 2 s status poll, and restoring `ads-trackers-malware` / accelerator on was applied as quickly, the tunnel staying `connected` throughout. `features set` with no flag refuses at parse time (exit 2); after the disconnect a change refuses `invalid-params: no active connection`.
- **Unit:** `s4_features_set_parses_into_modifiers_and_needs_a_flag` (CLI); `s4_a_live_feature_change_overlays_the_live_request` (the overlay keeps live values, PF × moderate NAT refuses, PF-live re-checks the entitlement, no lane refuses typed); the wire method name; the `AnyUser` role; `FeaturesChanged` in the lane-error matrix.
- **Port-forwarding reachability caveat retired.** The 2026-12-04 slice-3 entry's caveat (1): every PF connect refused on the empty entitlement cell until the session lane installed the adapter. S2 installs the entitlement adapter on login (`services.rs` `follow_session`) and clears it on logout, so a paid account's PF connect now composes a real answer. `options.port-forwarding` stays `implemented`, never `verified` (Risk 1). Caveat (2), the test inventory, stands.
- **Parity:** `dns.netshield-levels`, `options.nat` and `options.vpn-accelerator` flip to `implemented`. Slice 2 landed the request, T-18 and the T-20 ledger but never flipped them; the session lane made the LocalAgent reachable (the S3 live connect applied every requested feature), and S4 adds the live change. `dns.netshield-statistics` stays `required`: no LocalAgent block counters reach status. `account.entitlements-and-jails` stays `required` (TUI and GUI do not render `agent_wait`).
- **The session lane (S1–S4), closed.** S1: the account session engine and production login. S2: the session-bound catalog and entitlement adapters. S3: the engine's API session (fork broker, the pre-connect certificate, reauthentication, jail status) plus the API bypass follow-up. S4: the live feature change and IT-33.
- **Open after the lane:**
  - The pre-connect `CertificateManager` fetch does not carry the bypass mark (protun builds its own client).
  - The engine/refresher shared coordinator (S3 `a1c7be8`) is not yet verified live.
  - TUI and GUI rendering of `agent_wait`.
  - The TUI and GUI do not send `UpdateFeatures` yet.
  - Out of scope, as planned: the keyring through the credential agent (FR-7JA), `encrypted-local` at-rest encryption and TPM2, free change-server (OQ-3).

## 2026-12-06 — After the session lane: the coordinator verified live, agent_wait and live features in the TUI and GUI

- **The shared refresh coordinator (S3 `a1c7be8`), verified live** (production, `kill_switch: off`):
  - A LocalAgent connection holds the user's connection lock in the daemon's `certificate-locks` directory, the refresher's own directory (`lslocks`: one `FLOCK WRITE` on `<hash>.conn` while connected, none before connecting or after the disconnect).
  - A logout and login while connected: the refresher's fetch yielded to the connection and the warmer reported `HeldByConnection` ("the running connection holds the VPN certificate refresh…"); the tunnel stayed connected with every requested feature applied.
  - After the disconnect, the reconnect stored the certificate and connected.
- **TUI** (`apps/tui/src/main.rs`): the dashboard shows the account hold (FR-7M: soft jail, or each hard-jail reason, code and message) and the T-39 block (requested, applied or "unconfirmed", refused). Keys `n` (cycle NetShield), `a` (toggle VPN Accelerator) and `m` (toggle NAT) send `UpdateFeatures` with that one knob, computed from the live request, on a short-lived thread so a stalled daemon never freezes the frame; one change at a time, its result or refusal on the notice line. Tests: the key-to-change mapping, the send/in-flight/outcome flow, and the rendered jail and feature lines.
- **GUI** (`apps/gui`): a new typed command `update_features` (blocking pool, the SDK's default deadline since a PF-on change composes the entitlement); the page renders the account hold and feature block, offers a per-feature change form ("keep" by default), and refreshes every 2 s. All values enter the DOM through `textContent` (the jail message is the server's string). Test: the change crosses typed and a refusal reaches the webview. Checked in a browser against a mocked bridge (change, empty submit, refusal, narrow layout); not run against a live daemon (the test socket is root-only).
- **`AgentJailReason` displays as its wire name**; the CLI uses it too (test: Display equals the serialized name for every reason).
- **Local-run note:** the GUI tests bind Unix sockets under `std::env::temp_dir()`; inside `nix-shell` `TMPDIR` is long enough to exceed the 108-byte socket path limit, so run them with `TMPDIR=/tmp` (CI runs only the GUI's clippy).
- **Open:** the pre-connect certificate fetch still does not carry the bypass mark (protun builds its own client). `account.entitlements-and-jails` stays `required`: its jail half now renders everywhere, but the parity flip belongs with a live jail observation.

## 2026-12-06 — The rename to Veilport and the upgrade path

- **The rename (`3e00ff2`).** ProtonWire → Veilport, mechanically: packages and crate paths (`protonwire-*` → `veilport-*`, `protonwire_*::` → `veilport_*::`), binaries, the socket (`/run/protonwire/protonwire.sock` → `/run/veilport/veilport.sock`), the config (`/etc/protonwire/config.yaml` → `/etc/veilport/config.yaml`), state and cache (`/var/lib/protonwire`, `/var/cache/protonwire` → `/var/lib/veilport`, `/var/cache/veilport`), env vars (`PROTONWIRE_*` → `VEILPORT_*`), the socket group, the nft table (`inet protonwire` → `inet veilport`, marker chains `pw-gen-*` → `vp-*`), the TUN name (`protonwire0` → `veilport0`), rt_tables names, group ids (`protonwire:fastest-*` → `veilport:fastest-*`) and origin token, systemd credential names, the Secret Service service, the PRD file (`docs/PRD-proton-wire.md` → `docs/PRD-veilport.md`). The Proton API identity is now SDK id `veilport@<version>` and User-Agent `Veilport/<version>` (owner decision); `x-pm-appversion` stays `linux-vpn-gui@6.2.0`. Frozen: the `PWCACHE` magic, schema versions, the policy-rule priority band and the fwmark range. The GitHub repository URL is unchanged. The rename commit also rewrote 26 historical lines of this log; they are restored to their original wording (this log is append-only).
- **The upgrade path** (PRD 14.4, README "Upgrading from ProtonWire"). Every legacy spelling lives in `veilport_store::legacy`, `veilport_net::legacy`, `veilport_client::legacy`, `veilport_core::groups::legacy` and the daemon's `upgrade` module, each marked "remove after the first Veilport release".
  - Start-up gate (`upgrade::run_startup_gate`, before any store opens): an old daemon still serving the legacy socket → exit 1; a stale root-owned legacy socket is removed; the state directory moves once (rename, cross-device copy-then-swap, or a resumable merge into an empty pre-mounted target such as a systemd `StateDirectory=` mount); both present → the new tree wins and the old one is left with a warning; an untrusted or failed state move → exit 15, legacy tree intact.
  - Kernel pass (`NetContext::settle_startup`: legacy pass first, then the preserved-switch release): the legacy table is deleted or converted only with a `pw-gen-*` marker equal to the migrated record; a `protonwire0` link is never deleted (the old build never set `TUNSETPERSIST`, so a survivor is foreign) and is reported.
  - One-release aliases with a one-line warning: the legacy config path (ignored with a warning when both exist), `PROTONWIRE_SOCKET`, the client fallback to the legacy socket while the new one is absent (CLI, TUI and GUI share `resolve_socket_from_env`), the default systemd credential names, the Secret Service entry (migrate-once), `protonwire:fastest-*` ids, `--origin protonwire`, rt_tables names, `PROTONWIRE_GUI` in `.envrc`. The legacy socket group is used only with upgrade evidence (a found legacy state tree, config or socket, or the `upgraded-from-previous-build` marker written into the migrated state directory), so an unrelated same-named group never gets the root daemon's socket. `PROTONWIRE_DEV_UNSAFE_SOCKET` has no alias.
- **Manual remediations an upgrading admin may need:** `systemctl stop` the old daemon before starting the new one; `nft delete table inet protonwire` when the legacy table is reported as unproven; `ip link del protonwire0` for a reported link; `groupmod -n veilport protonwire`; rename `/etc/iproute2/rt_tables` entries; move `/etc/protonwire/config.yaml` to `/etc/veilport/config.yaml`; rewrite `RUST_LOG`/`daemon.log_level` directives naming `protonwire_*` targets (they silently stop matching).
- **Review fixes before landing:** an empty mount-point target no longer yields `KeptNew` over an empty tree (merge instead); the ignored legacy config is warned about; the socket-group alias requires upgrade evidence; the GUI resolves the socket through the shared resolver; the legacy link pass no longer deletes anything; the store's migration no longer logs what the daemon logs again; `api_user_agent` moved out of the removable `upgrade` module; tests reference the legacy constants instead of literals; the stray tracked `crates/protocol/certificate.bin` (a leaked `PWCACHE` test write) is removed and ignored; the xtask adjacency fixture is sorted.
- **Not run here:** `cargo xtask netns-it` (root; includes `it_legacy`). The GUI crate's clippy and tests pass in the webkit shell.

## 2026-12-06 — Redesign slice 2: toolkit documentation and gates

- **Scope:** documentation and gates only, for the move of the TUI to iocraft and the GUI to iced (redesign plan, slice 2). No application code, `Cargo.toml` or `Cargo.lock` changed; the Ratatui TUI and Tauri GUI keep building until slices 6 and 9 replace them.
- **ADR-0001:** a dated amendment (2026-12-06, "Client Toolkits") records the decision (iocraft 0.9 fullscreen with the `nix::sigaction` restore kept; iced 0.14 as an `iced::daemon`; ksni tray, zbus single instance, ashpd portals, notify-rust notifications), what stays (single core, shared SDK, CLI/TUI usable without a graphical session, and no WebKit anywhere after the transition), the reasons (Linux-native tray and desktop integration, no webview, one language; iced chosen over Slint, Expo Exact, GTK4/Relm4, egui and keeping Tauri) and the accessibility trade-off (no AT-SPI in upstream iced; PRD §9.10 amendment; pop-os fork rejected as an MPL-2.0 git dependency). The Decision list, diagram, the WebKit invariant and the webview security consequence now describe the target with the outgoing toolkit marked "until slice 6/9".
- **official-parity.yaml:** `clients.ratatui-tui` → `clients.iocraft-tui`, `clients.tauri-gui` → `clients.iced-gui`; `client_contract.implementations` names iocraft/iced, with a `transition` block recording that Ratatui (until slice 6) and Tauri (until slice 9) are what ships today. Both capabilities stay `required` (the new clients are planned, not built). New sources `iocraft`, `iced`; `ratatui`/`tauri` kept until slice 9. `groups.cross-client-parity` no longer names toolkits.
- **xtask:**
  - `manifest.rs`: the canonical capability id set carries the two new ids.
  - `deps.rs`: `FRONTEND_TECH` adds iocraft, iced (and, by prefix, any `iced_*` sub-crate), iced's renderer/windowing crates winit, wgpu, tiny-skia and cosmic-text, ksni, ashpd, notify-rust, crossterm, wry and `veilport-design-tokens` (created in slice 3), keeping ratatui/tauri/tauri-build "until slice 9", so core-side crates cannot take any of them. `zbus` is deliberately not frontend tech (a core-side D-Bus adapter for systemd-resolved or NetworkManager stays possible by explicit decision). `ui_crate_placement` is now a table (`UI_PLACEMENT`): iocraft, crossterm and ratatui only under `apps/tui/`; iced (plus any `iced_*` sub-crate and a directly declared winit, wgpu, tiny-skia or cosmic-text), ksni, ashpd, notify-rust, zbus, tauri, tauri-build and wry only under `apps/gui/` (which covers both `apps/gui/src-tauri/` and a future `apps/gui/Cargo.toml`). Tests: `core_side_cannot_depend_on_frontend_tech` extended (including the renderer crates, `iced_widget` and `veilport-design-tokens` for `veilport-core` and `veilport-frontend-api`); new `target_toolkits_are_confined` (target toolkits pass in their app, both toolkits side by side during the transition, iced/`iced_widget`/ksni in the TUI, iocraft/crossterm in the GUI, zbus in the CLI or daemon, iocraft/iced in `veilport-frontend-api` and notify-rust in core all fail, exact message shape).
- **Dependency spike (scratch crate, not committed):** iocraft 0.9.6, iced 0.14.0, ksni 0.3.8, zbus 6.6.0 (5.19.0 stays transitive through ksni and, already today, through the store's `zbus-secret-service-keyring-store`, so the GUI will link two zbus majors), ashpd 0.14.3, notify-rust 4.19.0, all from crates.io with no git dependency. The repo's license classifier over the 458-package scratch graph: 0 incompatible, 0 unrecognized, no package without a license field, so `GPL3_COMPATIBLE`, `KNOWN_UNLICENSED` and `docs/LICENSE-CLEARANCE.md` are unchanged. New expression shapes (`Apache-2.0 OR GPL-2.0-only` from self_cell, `BSD-2-Clause`, `BSL-1.0`, `CC0-1.0`, `Unlicense`) all classify as compatible; add them to the `real_tree_expressions_classify` vectors when they enter the real tree (slices 6-8). Highest `rust-version` in the new graph is 1.90 (workspace floor 1.97).
- **Feature choices recorded for slices 6-8:** iced with `default-features = false` and no `fira-sans` or bundled fonts (they embed OFL-1.1 data the crate license field does not show; document in `COPYING.md`/`LICENSE-CLEARANCE.md` if ever bundled); no `linux-theme-detection` (it pulls mundy and a second async-io runtime; the ashpd Settings portal is the theme source; Linux graph 311 → 298 packages); declare `zbus = "6"` directly so our D-Bus code shares the major with ashpd and notify-rust.
- **Gates:** `cargo fmt --all`, `cargo clippy -p xtask --all-targets -- -D warnings`, `cargo test -p xtask` (109 passed), `cargo xtask all` (every check passed; dep-graph 16 members / 129 edges; license-scan 813 licensed packages, unchanged baseline).
- **PRD (v0.6.1 → v0.7.0, same diff):** §6.1 tree and dependency direction (new `crates/design-tokens` crate `veilport-design-tokens`, frontend-only; `packaging/`; the transition rule: Ratatui ships until slice 6, Tauri until slice 9, the gates accept both outgoing toolkits until slice 9); FR-127B and FR-127F to FR-127I rewritten for iocraft and iced; new FR-127L to FR-127N (status hero with non-colour state, progressive disclosure with quick connect fastest/last used, one-tap reconnect, locked entitlement-gated items kept visible, live `UpdateFeatures`, command palette), FR-127O to FR-127S plus FR-127RA (CLI automation contract: `--output text|json|yaml`, structured error documents and `schemas/cli/`, `--no-input`/`--yes`, `status --watch` NDJSON, `servers` filters `--country --city --feature --max-load` and `--fastest`, and shell completions, which move from v1.1 into v1) and FR-127T to FR-127Y (tray with the StatusNotifierWatcher fallback, close-to-tray, notifications, autostart, single instance, portal theme); NFR-38A, NFR-39 and NFR-40; §9.8 command list; §9.9 iocraft TUI and §9.10 iced GUI rewritten, with the §9.10 accessibility amendment (screen-reader gap recorded as the `client_exceptions` entry of `clients.iced-gui`; M-21); SEC-20 (native GUI threat model) and SEC-21/SEC-22 rewritten; §14.1 packaging and Flatpak permissions; runtime and Cargo dependency sections and the dependency policy (two zbus majors accepted); IT-21/IT-22; Milestone 8 scope; traceability rows. **Breaking CLI change:** `veilport debug capture start --output <file>` becomes `--file <file>` so it no longer collides with the global `--output` format flag (FR-127O).
- **Review fixes before landing:** one TUI removal point (slice 6) everywhere, slice 9 only for Tauri and the gate cleanup; the GUI screen-reader exception recorded in the manifest; `veilport-design-tokens` and iced's renderer/windowing crates added to the gates so they match the PRD wording; the `servers` CLI requirements and the shared-IA quick-connect, locked-item and `UpdateFeatures` rules written down; both transitive zbus-5 paths named.

## 2026-12-06 — Redesign slice 3: design tokens

- **Scope:** the new crate `veilport-design-tokens` (`crates/design-tokens`), `NOTICE`, `docs/brand/ASSETS.md`, and the dependency gate for the crate. No IPC, protocol or schema change (`schema-gen` has no diff). No application uses the crate yet: the CLI takes the `NO_COLOR` and colour helpers in slice 5, the TUI in slice 6, the GUI (with the iced conversion in `apps/gui`) in slice 7.
- **The crate** has no dependencies at all, normal or dev, and no toolkit types:
  - `color`: `Rgb` (`from_hex`, `hex`, WCAG relative luminance and contrast ratio, hue, redmean distance) and `Rgba`.
  - `theme`/`palette`: `Theme { Dark (default), Light }` and `Palette` with 37 semantic roles (background, text, interaction with hover/active/contrast, field, border, signal with contrast, the four VPN status colours, focus outline and ring) plus shadows; `CARBON` and `SNOW`; `entries()` lists every role; `StatusTone { Protected, Connecting, Unprotected, Warning }` ("no internet" is `Warning`).
  - `scale`: the 18-step spacing scale, `Radius` (4/8/12/16/24/pill), `TypeScale` (Caption 12/16 to TitleLarge 40/52), `FONT_FAMILY = "Inter"` by name only, weights. `shadow`: three elevation steps and the 2 px outline / 3 px ring focus geometry. `brand`: the dusk logo palette, kept apart from the UI palette.
  - `term`: `no_color_from`/`no_color` (set and not empty, per no-color.org), `color_depth_from`/`detect_color_depth` (none for `NO_COLOR`, non-TTY or `TERM=dumb`; 16 for `TERM=linux` whatever `COLORTERM` says; true colour from a `*-direct` `TERM` or `COLORTERM`; 256 from a `256color` `TERM`; else 16), `nearest_ansi256` (searches only the fixed indices 16–255), `nearest_ansi16`, `TermColor` SGR strings, `to_term`, `strip_controls` and `paint_fg` (which strips control characters other than `\n`/`\t` before wrapping, so server- and daemon-sourced text cannot inject escapes), and a fixed per-theme 16-colour status table (`status_ansi16(tone, theme)`: dark green, cyan, red, yellow; light green, bright black, red, magenta) used by `status_term_color(theme, tone, depth)`.
- **Values:** Carbon and Snow are verbatim from WebClients `packages/colors/themes/dist/{carbon,snow}.theme.css` (re-read 2026-12-06); the dark status colours are #2CFFCC / #A7A4B5 (neutral, `text_weak`) / #F7607B / #FFAD33. The status hero may draw its state word in the status colour (FR-127L), so every status tone is a text colour held to 4.5:1 on `background_norm` and `background_weak` in both themes (§9.10). The dark values pass (lowest: #F7607B on #292733, 4.83:1) but fail on white, and Snow's own shades do not pass either (#18866A 4.10:1 and #DC3251 4.14:1 on #F5F4F2, #E66300 3.42:1 even on white), so the light theme darkens the same hues: protected #157A61 (4.79:1 on `background_weak`), connecting #5C5958 (`text_weak`), unprotected #C42B47 (5.05:1), warning #B34F00 (4.73:1). This replaces the design note's own #1EA885 (3.00:1) and #C27400 (not a Proton value). Shadow opacities are Proton's; offsets and blur sizes are a Veilport approximation.
- **Review fixes before landing:** light status colours raised from 3:1 non-text to 4.5:1 text contrast on both backgrounds, with the test extended to match; `Palette::entries()` destructures `Palette` exhaustively, so a new colour role fails to compile until it is listed; the 16-colour status table is per theme (yellow and cyan are about 1.5:1 and 1.7:1 on a white terminal; xterm green stays the light protected colour at about 2.2:1, documented, since the state word is always printed); colour depth honours `*-direct` terminfo and caps `TERM=linux` at 16 colours; `paint_fg` strips control characters; PRD §6.1 (component blurb and tree) now names the CLI as a consumer of the terminal helpers, matching `FRONTEND_APPS`; README layout lists `design-tokens`.
- **Tests (34 in the crate):** hex round trip; luminance and contrast known values (black on white 21:1); every role present with unique names in both themes; WCAG AA 4.5:1 for `text_norm` and `text_weak` on `background_norm` and `background_weak`, for button text and for inverted text in both themes; each status colour at least 4.5:1 on `background_norm` and `background_weak` and pairwise distinct in true colour, 256 colours and the per-theme 16-colour table (pinned, with the light tones other than green at 3:1 against xterm white); control characters stripped by `paint_fg`; the dark status hexes pinned; exact spacing, radius and type tables; dusk hues more than 25° from #6D4AFF and no dusk colour reused in the UI palettes; 256- and 16-colour mappings, SGR strings, `NO_COLOR` and colour-depth cases, `to_term` per depth; shadow and overlay alphas.
- **Gate (`xtask/src/deps.rs`):** `veilport-design-tokens` was already in `FRONTEND_TECH` (core side barred), but nothing stopped the daemon, the credential agent, `veilport-client` or xtask from taking it, and `UI_PLACEMENT` cannot express "cli, tui or gui". New `FRONTEND_ONLY_LIBS`: any member other than the three frontends that depends on it fails; and the tokens crate itself may not depend on frontend technology (including `iced_*`) or any `veilport-*` crate. Tests `design_tokens_are_frontend_only` and `design_tokens_stay_toolkit_free`.
- **Attribution:** `NOTICE` (new, repository root): `@proton/styles` ISC with its notice text (spacing, radii, type ramp); the Proton client palettes, GPL-3.0 (WebClients `packages/colors`, ProtonVPN win-app `Colors.xaml`, proton-vpn-gtk-app); Inter, OFL-1.1 (the outlined lockup wordmark; the family is named, never embedded); the unofficial-client and trademark notice. `docs/brand/ASSETS.md` lists every brand and design asset with origin and licence; `COPYING.md` and `docs/brand/README.md` point to both.
- **Parity:** no status change; the tokens are foundation, and `clients.iocraft-tui` and `clients.iced-gui` stay `required`.
- **Gates:** `cargo fmt --all --check`, `cargo clippy --workspace --exclude veilport-gui --all-targets -- -D warnings`, `cargo test --workspace --exclude veilport-gui` (1544 passed), `cargo doc` with `-D warnings`, `cargo xtask all` (dep-graph 17 members / 129 edges; license-scan 814 licensed packages, baseline unchanged), `cargo xtask netns-it` (15/15). The GUI gate was not needed (neither `apps/gui` nor the `veilport-client` API changed).
- **Open:** the frontend-only rule checks direct edges only (a neutral helper re-exporting the tokens would pass; no such helper exists). The shadow geometry, the light status colours and the API shape may move when slices 5–7 first use the crate.

## 2026-12-06 — Redesign slice 4: SDK and contract

- **Scope:** the frontend contract and SDK the new clients (slices 5-9) build on. `PROTOCOL_VERSION` stays 1; every wire change is additive (new optional fields, new requests and results; no new event). TUI, GUI and CLI changed only where a struct literal needed the new fields.
- **Contract (`veilport-frontend-api`):**
  - `DaemonState.connection: Option<Box<ConnectionInfo>>` (server, entry IP, exit IPs, protocol, port, start time, `connected_since_unix`, `TrafficStats`) and `DaemonState.kill_switch: Option<KillSwitchState>` (mode `off|on|permanent`, `engaged`). The connection is boxed so `RequestResult`/`ServerMessage` stay within clippy's variant-size limit.
  - `ListServers { filter, offset, revision, fastest }` → `ServerPage` (`ServerCatalogPage`): the daemon filters (country, city, features, `max_load`, `include_offline`), sorts (`catalog::row_order`) and marks locks (`account-tier`, `plan-feature`) from ONE cached entitlement snapshot; pages are cut on a 384 KiB serialized budget (`SERVER_PAGE_BYTES`) so a page always fits the 1 MiB frame; a later page naming a different revision refuses `InvalidParams` with the contract's `CATALOG_REVISION_CHANGED` prefix (`catalog_revision_changed()` / `is_catalog_revision_changed()`, used by both sides). `fastest` (first page only) runs the same `resolve` as `Select` (FR-127RA) and is best-effort: a refusal rides in `fastest_refusal` beside the rows. `ServerCatalog::from_rows` builds the country → city → server tree for every client.
  - `GetSettings` / `SetSettings { patch }` → `UserSettings`: each setting carries `effective`, the caller's `user` override and `locked`. `SettingChange::{Set, Reset}`.
  - `ListRecents`, `Pin { target }`, `Unpin { target }` → `UserLists` (`RECENTS_MAX = 10`, `PINS_MAX = 20`).
  - No per-user data event: an earlier draft broadcast `UserDataChanged`, but the bus reaches every local user and its timing alone told them when another user changed settings or pins (dropped in review, below).
  - Selection gains `max_load` (`SelectionModifiers.max_load`, core `FilterStage::LoadAboveMax`, report label `load-above-max`; a server with no published load is eliminated while the cap is set).
  - Authz: the six new requests are `AnyUser` (each acts on the caller's own UID or on public catalog data). Schemas regenerated (17 roots; new: connection-info, server-catalog, server-catalog-page, user-settings, user-lists).
- **Daemon:**
  - `GetState` fills the connection card from the lane (`ConnectionMeta` carries the selection winner and start time; `connected_since` is stamped by the pump; rx/tx from ProTUN's latest WireGuard stats, refreshed by a non-blocking `request_stats` on each read) and the kill switch from the configured posture and the installed-switch record. `redact_state_for_peer` drops the card for anyone but the owner and root (SEC-21); the kill switch is a host fact every peer reads.
  - Settings write the caller's overlay `<state_dir>/overlays/<uid>/config.yaml` (mode 0600, atomic via the new `veilport_store::atomic::write_atomic`, which `StateStore::save` now shares) under a daemon-wide lock. The merged result is validated (`merged_over` + `features::posture`) before saving: a conflicting patch is `InvalidParams`; a stored overlay that fails the hardened load is `ConfigInvalid` and is never overwritten. The kill switch is host-wide: `locked: system-scope` (or `administrator-floor` when the system pins `permanent`) and a `Set` is `PermissionDenied`. **Behaviour change:** `Connect` now composes the agent request over the caller's effective (overlay-merged) configuration, so a stored default applies to that user's next connect.
  - Recents and pins live in `<state_dir>/users/<uid>/lists.json` (directory 0700, file 0600, atomic). A connect becomes a recent when its connection first reaches Connected (`ConnectionMeta::on_first_connected`), not when the lane accepts it; best-effort (a store failure never touches the connection). A corrupt document refuses `ConfigInvalid` and is left in place; a target over 1024 serialized bytes refuses. Logs carry only the uid and the error kind, never targets or settings values.
- **SDK (`veilport-client`):** the existing `VeilportClient` API is unchanged. New: `poll_event(wait)` (bounded `next_event`, sharing its gap/resync/marker logic; backed by the new `IpcClient::next_event_within`), `list_servers_page`, `list_servers` (pages, restarts on a revision change at most `SERVERS_LIST_MAX_RESTARTS` times, checks the pages add up), `get_settings`, `set_settings`, `list_recents`, `pin`, `unpin`.
  - `bridge::watch(BridgeConfig) -> (Receiver<Update>, CommandHandle)`: one thread links, sends `Linked` then a `Snapshot { Initial }`, forwards events, follows a state-changing event (`StateChanged`, `ForwardedPortChanged`, `AccountChanged`) with `Snapshot { AfterEvent }`, turns a gap into `Snapshot { Resynchronized }`, optionally refreshes while connected, and on a failure sends `Unlinked { reason, retry_in }` and relinks with exponential backoff (250 ms doubling to 30 s by default, reset after a successful snapshot). A relink is a new connection with a new cursor, so a restarted daemon's seq 1 is delivered. `CommandHandle::call` runs a closure on a separate command connection, drops it on a transport failure and never retries; `shutdown()` stops and joins; dropping every handle or the receiver also stops the thread.
  - `bridge_tokio` (feature `tokio`, `tokio` with only `rt`+`sync`, plus `futures-core`): `watch_async` → `UpdateStream` (`futures_core::Stream`) and `AsyncCommandHandle::call` (on `spawn_blocking`). `cargo tree -p veilport-client -e normal` shows no tokio or futures in the default build.
- **Deviations from the slice design:** the kill switch is a top-level `DaemonState` field rather than part of the connection card (it exists without a connection and every peer may read it); gateway (dedicated-server) logicals are not listed (they are addressed by `connect gateway`); UI-only preferences (theme, layout) stay client-side, only `default_output` is a daemon-held presentation setting.
- **Tests:** contract round-trips for every new type and request; authz for the new requests; core `max_load` stage; store atomic write and overlay save; daemon: listing (order, filters, bad country and offset, revision change, multi-page byte budget over 3000 rows, `fastest` equals `resolve`, lock marking under free and paid snapshots), settings (write/read/isolation/reset/empty patch, no broadcast, kill switch refused, corrupt overlay refused and kept, connect composes over the caller's overlay), pins (per UID, idempotent, not broadcast), redaction of the card, connection-info mapping and `connected_since` stamping; SDK: paging into the tree, revision restart and give-up, reply mapping, `poll_event`; bridge on a fake daemon over a temp socket: link + event + follow-up snapshot, backoff sequence 20/40/80/80 ms until the daemon appears, daemon restart → relink with seq 1 delivered and a command relinking after one failure, periodic refresh, shutdown, drop; tokio adapter on a hand-built current-thread runtime. New namespace IT `it_connection_info` (registered in `xtask/src/netns_it.rs`): on IT-33's rig, the card carries the selected server and start time, `connected_since` stays unset without a handshake, `request_stats` does not block, the kill switch reports `on`/engaged, another UID's view drops the card, and a disconnect clears both.
- **Gates:** `cargo fmt --all --check`, `cargo clippy --workspace --exclude veilport-gui --all-targets -- -D warnings`, `cargo test --workspace --exclude veilport-gui`, `cargo doc` with `-D warnings`, `cargo xtask all`, `cargo xtask netns-it` (includes `it_connection_info`), plus `cargo clippy`/`cargo test -p veilport-client --features tokio` (the workspace gate builds the SDK without the feature) and the GUI crate's clippy and tests in the webkit shell.
- **official-parity.yaml:** unchanged (no capability is complete until the clients consume this contract).
- **Deferred:** real-handshake traffic counters and exit IPs are pinned by unit tests over `connection_info_from` only (the netns rig never completes a handshake; IT-32 stays parked); a settings change applies to the next connect, a live change still goes through `UpdateFeatures`.
- **Review fixes (same slice, before landing):**
  - *Bridge keepalive (major):* the daemon closes a session that sends nothing for 10 minutes, and events it writes do not count. The bridge now pings a quiet event link after `BridgeConfig::keepalive` (default 90 s) and replaces a command connection unused that long before the next command (nothing has been sent yet, so this is safe), so the first command after an idle stretch no longer fails and a quiet daemon no longer shows a spurious `Unlinked`. Test: `TestServer::start_with_idle_timeout` (new, `test-util`) with a 400 ms ceiling and three ceilings of quiet.
  - *Bridge shutdown and receiver drop:* `shutdown()` no longer waits for another thread's command (it `try_lock`s; the command drops its connection when it returns) and waits for the bridge thread at most one poll slice plus 250 ms (a thread inside a request finishes on its own and sends nothing more). `watch` now returns `Updates` (derefs to `Receiver<Update>`), whose drop the thread sees on the next poll slice even with no update due; the tokio sink checks `UnboundedSender::is_closed`. Tests for both, and for the stream drop.
  - *Port forwarding is host-wide (major):* a non-root user could enable it through their overlay and open an inbound port on the shared tunnel against the administrator's `features.port_forwarding: false`. That value is now a ceiling: `SettingLock::AdministratorCeiling` (new, additive), a `Set(true)` is `PermissionDenied`, and `UserOverlay::merged_over` clamps a stored overlay so it cannot re-enable it at connect. Under the administrator's `true`, turning it on checks the plan at `SetSettings` (a free plan is `EntitlementMissing` up front instead of breaking every later connect; an entitlement not yet readable is accepted and the connect checks again, fail closed).
  - *Recents at Connected (major):* see the daemon bullet above. Handler test: the meta's hook records nothing at accept or while connecting, records once on Connected, not again after a reconnect.
  - *Connected clock race:* a status read stamps `connected_since` from the same engine state it shows (`observed_connection_info`), so the `AfterEvent` snapshot fetched on the Connected event never shows a connected card without its clock.
  - *Listing:* `fastest` is best-effort (`fastest_refusal: Option<RpcError>` on `ServerCatalogPage` and `ServerCatalog`; `RpcError` gains `PartialEq`), so a free plan browsing a paid-only country still gets the locked rows; with no catalog the pick carries the same refusal `select` gives, telling "no catalog yet" apart from "nothing to pick". The restart signal is the shared contract constant, pinned by a contract test.
  - *Wire safety:* `TrafficStats.loss_ratio` is `Option<f32>`, absent for a non-finite estimate and clamped to 0..=1 (a NaN serialized as `null` and broke every client's parse of the owner's `GetState`).
  - *Privacy:* the per-user data event is dropped (above). The overlay base and each `<uid>` directory are created 0700 and narrowed to 0700 when they exist wider (`veilport_store::atomic::create_private_dir`, now shared with the recents store), so other users cannot list which UIDs keep settings.
  - *Tests the review asked for:* `it_connection_info` now also drives `DaemonHandler::handle(GetState)` with the lane installed (owner and root get the card with the selected server, another UID only the engaged kill switch, nothing after the disconnect).
  - *CI:* the `clippy` and `test` jobs now also run `-p veilport-client --features tokio`.

## 2026-12-06 — Redesign slice 5: the CLI automation contract

- **Scope:** FR-127O, FR-127P, FR-127Q, FR-127S and the §9.8 error-document rule. No IPC wire change and no protocol version bump. Not in this slice (they need slice 4's typed catalog and event bridge): the FR-127RA `servers` filters and `--fastest`, and the FR-127R `status --watch` NDJSON stream. Installing the completions waits for slice 9 (`packaging/` is empty).
- **Contract types** (`crates/frontend-api/src/cli.rs`, new): `OutputFormat`, `StatusDocument` (`From<&DaemonState>`, same shape as the old hand-built `status --json`), `ServersDocument`, `DaemonStatusDocument`, `LoginDocument`, `ForwardedPortDocument` (the lease or `{"port": null}`), `CliErrorDocument {error: {code, exit, message, details}}` and `CliErrorCode` (SCREAMING_SNAKE, one code per `RpcErrorCode` plus the CLI-only `DAEMON_UNAVAILABLE` (13), `USAGE` (2) and `INPUT_REQUIRED` (2)). `AccountStatus`, `SelectionResult`, `GroupsCatalog`, `GroupDetails` and `ServersRefreshReport` are reused as documents. `cli::root_schemas()` publishes 11 schemas into `schemas/cli/v1/`.
- **SDK:** `ClientError::error_code()` next to `exit_code()`; the exit table is unchanged.
- **CLI** (`apps/cli`):
  - Global `--output text|json|yaml`, `--json` as its alias (conflicts with `--output`), and global `--yes`; the per-command `--json` fields and `servers refresh --yes` are gone, and every documented spelling still parses because the globals are accepted after the subcommand.
  - `output.rs`: the invocation context, `Interaction::confirm` (`--yes` answers; `--no-input` or a non-TTY stdin fail with `INPUT_REQUIRED` without reading; otherwise the prompt goes to stderr), `emit` (pretty JSON or YAML via `serde_norway`), `emit_stream_item` (NDJSON or `---` documents; used by `port watch`, ready for `status --watch`), `CliError`, and `redact_details` (drops `confirmation_token`, `access_token`, `refresh_token`, `password`, `private_key` and `session_id` at any depth).
  - `main.rs` uses `try_parse`; with json/yaml asked for, a parse error is a `USAGE` document; every failure exits with the code the document's `exit` carries. Text errors stay `veilport: <message>`.
  - `style.rs`: colour only on a TTY and never with a non-empty `NO_COLOR`; the status state word and the `warning:`/`veilport:` prefixes.
  - Renderers write to a writer (golden-testable); prompts moved from stdout to stderr.
  - New commands: `completions bash|zsh|fish` (clap_complete), and `debug capture start --max-size --file` / `debug capture stop` as not-yet-available commands (the PRD's `--file`, so nothing collides with `--output`).
  - Every milestone reference in refusals and help is gone: refusals say "`<command>` is not available yet".
  - `login`: a TTY, EOF or an empty value fail with `INPUT_REQUIRED` before connecting; the `Two-factor code:` prompt is gone (login only reads piped stdin).
- **Breaking, deliberately:** prompts moved to stderr; a declined early refresh is a `CONFIRMATION_REQUIRED` error (exit 1) instead of exit 0; the TTY-login and no-input refusals carry `INPUT_REQUIRED` (exit 2 as before); `port show --output json` is pretty-printed; commands with no document (`logout`, `disconnect`, `daemon stop`, `features set`, `connect`) print nothing in json/yaml mode.
- **Decisions:** YAML through `serde_norway` 0.9 (already the workspace YAML crate; the CLI only serializes, so the §16 parser limits do not apply; `serde_yml` and the archived `serde_yaml` rejected). Schema validator in tests: `boon` 0.6 (MIT OR Apache-2.0), chosen over `jsonschema` because it adds 5 lock entries instead of 15. `clap_complete` 4.6 added to `FRONTEND_TECH`.
- **xtask:** `schema-gen` runs over two targets (`schemas/frontend/v1`, `schemas/cli/v1`); `--check` and the obsolete-file rule apply per directory, so `cargo xtask all` gates the committed CLI schemas. The frontend schemas are byte-identical.
- **Tests:** contract types (schemas generate, code mapping, status shape, null port, error document); SDK code-and-exit table; CLI parse (formats, alias, conflict, globals after the subcommand, failed-parse format detection, capture `--file`, completions shells), a recursive help walk with no milestone, planned refusals, the `confirm` matrix, colour rules, code and exit for every RPC code and the CLI-only codes, redaction, NDJSON/YAML streams; 14 golden cases in text, json and yaml (`apps/cli/tests/golden/`, regenerate with `VEILPORT_UPDATE_GOLDEN=1`) each validated against `schemas/cli/v1` with json and yaml checked equal, plus a check that the schemas reject wrong documents; binary tests (`apps/cli/tests/cli_contract.rs`, null stdin, 10 s kill guard): missing daemon is exit 13 with a `DAEMON_UNAVAILABLE` document in json, yaml and `--json`; uncoloured text errors off a TTY; `NOT_IMPLEMENTED` refusals; a YAML `daemon start` document; `USAGE` exit 2; `login` with null stdin is `INPUT_REQUIRED`; completions for all three shells; `--help` exit 0. No netns test: no daemon or kernel behaviour changed.
- **Gates:** fmt, clippy (`-D warnings`), `cargo test --workspace --exclude veilport-gui`, rustdoc (`-D warnings`), `cargo xtask all` (dep-graph 16 members / 134 edges; license-scan 819 licensed packages, baseline unchanged; schema-gen 12 + 11), `cargo xtask netns-it` (15/15); the GUI shell's clippy and tests (the SDK's public API grew).
- **Review fixes before landing:**
  - A `USAGE` document's message is clap's whole error text up to the `Usage:` trailer, joined on one line, so a missing required argument names it (`the following required arguments were not provided: <ID>`) and an invalid value keeps its possible values; before, only the first line survived. A command group called without its subcommand (clap renders the group's help, `DisplayHelpOnMissingArgumentOrSubcommand`) gets a fixed message from the command path (`` `debug capture` requires a subcommand ``) instead of the group's description.
  - `DAEMON_UNAVAILABLE` messages (document and text line) no longer repeat the code: `daemon unavailable at <socket>: <os error>` instead of `daemon unavailable: daemon unavailable at ...`. The golden case is now built from the real connect error of a missing socket.
  - A declined early-refresh confirmation is the daemon's `CONFIRMATION_REQUIRED` error with the message "the early catalog refresh was declined" (exit 1, the warning and timing in `details`, the token redacted) instead of exit 0 with an empty stdout. This replaces the old "refresh declined" line.
  - The SEC-13 inbound-exposure warning (`port show`, `port watch`, `status` with an assigned port) is written to stderr in every `--output` format, like the other required warnings (FR-127Q); before, json and yaml skipped it. stdout stays the document.
  - Tests: usage-message unit tests (one-line join, missing argument, missing subcommand) and binary cases for `--output json group show`, `--output yaml completions` and `--output json debug capture`; the binary missing-daemon test asserts the exact message; a decline/accept/`--yes` unit test of the refresh confirmation through an injected reader; the reporter warns on stderr for text, json and yaml.
- **Open:**
  - FR-127RA `servers --country --city --feature --max-load` and `--fastest` (slice 4's typed catalog); `NO_ELIGIBLE_SERVER` details are already covered by the error schema.
  - FR-127R `status --watch` NDJSON with resync and gap marking (slice 4's event bridge; `emit_stream_item` is ready).
  - Install the completions in the packages (slice 9, §14.1).
  - With json/yaml, required warnings (the early-refresh warning, the SEC-13 port exposure warning, the legacy `--origin` notice) are still text lines on stderr before any error document; a consumer that parses stderr as one document must skip `warning:` lines. Folding warnings into the documents is a later decision.
  - The servers-refresh confirmation path needs a daemon, so it is covered by the `confirm` unit matrix rather than end to end (frontends may not link the IPC test server, T-23).

## 2026-12-07 — Redesign slice 5b: live CLI

- **Scope:** the slice-5 follow-ups that needed slice 4: FR-127RA (`servers` filters and `--fastest` over the typed `ServerCatalog`), FR-127R (`status --watch` over `veilport_client::bridge::watch`), the FR-127L/M connection card in one-shot `status`, and the CLI's move onto the `veilport-design-tokens` terminal helpers. No IPC wire change, no protocol version bump, and no change to `crates/client` (its public API is unchanged, so the GUI gate was not needed). `crates/design-tokens` changes only in `strip_controls` (review round); no application but the CLI uses it yet.
- **Contract (`crates/frontend-api/src/cli.rs`):**
  - `StatusDocument` gains `connection: Option<ConnectionInfo>` and `kill_switch: Option<KillSwitchState>` (additive, absent when the daemon leaves them out; the daemon already drops the card for anyone but the owner and root). It drops `Eq` (`TrafficStats.loss_ratio` is `f32`) and keeps `PartialEq`.
  - New `ServerListingDocument { filter, revision, entitlement_known, total, fastest, fastest_refusal, countries }`. `fastest_refusal` is a `CliErrorBody` (the SCREAMING code, the exit `--fastest` would have, the message, redacted details), not the wire `RpcError`, so scripts see one error vocabulary.
  - New `ServerPickDocument { server, filter, revision, entitlement_known }`.
  - New `StatusWatchItem`, tagged by `kind`: `linked { link, daemon_version }`, `snapshot { link, cause, resync, gap?, seq?, status }` (`status` boxed for clippy's variant-size limit; it serializes inline), `event { link, seq, event }`, `unlinked { link, reason, retry_in_ms }`, with `WatchCause` (`initial | after-event | refresh | resynchronized`) and `WatchGap { last_seen_seq?, resumed_at_seq? }`.
  - `root_schemas()` goes from 11 to 13: `servers` removed; `server-listing`, `server-pick` and `status-watch` added. `schemas/cli/v1` regenerated, `servers.schema.json` deleted, `status.schema.json` extended.
- **CLI (`apps/cli`):**
  - `servers [--country CC] [--city NAME] [--feature F]... [--max-load PCT] [--include-offline] [--fastest]` (new `servers.rs`; `servers refresh` moved there unchanged). `--feature` is a clap value enum (`secure-core`, `p2p`, `tor`, `streaming`, `ipv6`, `port-forwarding`), deduplicated in order; `--max-load` is 0..=100; `--country` is sent as typed and validated by the daemon (see the review round). `servers refresh` with a filter or `--fastest`, in either order, is a usage error (exit 2) instead of a silently ignored flag: clap refuses a filter after `refresh`, and `servers::run` refuses one before it. List mode reads every page with `list_servers(filter, true)`; `--fastest` reads only the first page (`list_servers_page(.., fastest = true)`), since the pick rides it.
  - Text listing: a header (count, catalog fetch time in UTC and etag, `plan: known` or `plan: unknown (locks not marked)`), the filter line, then `country → city → server` lines with load (right-aligned, `—` when unpublished), badges `SC TOR P2P STR IPv6 RESTRICTED`, `via CC` for a Secure Core route, `maintenance`/`status unknown`, and `locked (account tier|plan feature)`; locked servers stay listed. Then `Fastest: <name> (<city>, <cc>)` or `Fastest: none — CODE: message`. An empty listing prints `No servers match.`
  - `status` (new `status.rs`) leads with the state word, then the card (`Server`, `Route` for Secure Core, `Protocol`/port, `Entry IP`, `Exit IP`, `Connected for` as `1h 02m 03s`, `Traffic` in base-1024 units), `Kill switch: on (engaged)`/`permanent (not engaged)`/`off`, then the raw `State:` and the existing lines. Missing fields are left out; a non-owner sees the kill switch only.
  - `status --watch [--timeout SECS]` (new `watch.rs`): a preflight `connect` (a missing daemon is `DAEMON_UNAVAILABLE`, exit 13, never an endless stream), then `bridge::watch` with `--socket` honoured and no periodic refresh. The loop reads an `UpdateSource` trait (the bridge's `Updates`, or a fake in tests), writes one item per update through `emit_stream_item` (flushed per item; NDJSON, `---` YAML, or one text line), and writes the SEC-13 warning to stderr in every format once per newly assigned port.
  - `style.rs` rebuilt on `veilport-design-tokens`: `TermStyle { depth, theme }` (dark, no theme flag), `tone()` over `status_term_color`/`paint_fg`, the `warning:`/`veilport:` prefixes, and `clean()` (`strip_controls`, which now also drops bidi and zero-width formatting characters, plus newline, tab and U+2028/U+2029 to space, so a server string cannot start a fake line or reverse the rest of one). `Ctx.color`/`color_err` became `Ctx.out`/`err`.
  - Text-mode hygiene: server names, cities, countries, IPs, etags, jail messages, notice and refusal messages, unlinked reasons, the daemon version, the login user id, every daemon string in the `select`/`connect --dry-run` and `group list`/`group show` text, group availability reasons and the `veilport: <message>` error line all go through `clean()`, coloured or not. JSON and YAML keep the data as sent: YAML escapes non-printables, and JSON output (documents, NDJSON items and error documents) now writes DEL and U+0080–U+009F as `\u00XX` escapes on top of serde_json's own C0 escaping (the same JSON value).
  - `emit_stream_item` now serializes a JSON item before writing it, so a write error keeps its kind (EPIPE is recognized) and a failed item writes nothing.
  - Dependencies: `veilport-design-tokens` (allowed by `FRONTEND_ONLY_LIBS`) and `nix` (workspace pin, `signal` feature, the TUI's precedent).
- **Decisions:**
  - *Bare `servers` is the filtered listing (breaking).* FR-127RA calls bare `veilport servers` list mode. The slice-5 `ServersDocument` summary (`logical_servers`, `etag`, `fetched_unix`) and its `servers` schema are removed; the listing carries `revision {etag, fetched_unix}` and `total` (only the raw count of offline servers is lost; `--include-offline` gives it). Pre-release: `git tag` is empty and the schema was published one release train earlier in slice 5. Every documented spelling still parses.
  - *`--fastest` fails when there is no pick, even with rows.* FR-127RA: `--fastest` prints the single server core would pick, and with `--fastest` an empty result is the `NO_ELIGIBLE_SERVER` error. A refused pick is the error document with the refusal's own code and exit (`NO_ELIGIBLE_SERVER` 5, `ENTITLEMENT_MISSING` 4, …), the same failure `select fastest` gives, since the PRD says the two never disagree. In list mode the pick is information: a refusal is `fastest_refusal` in the document and the exit is 0.
  - *`status --watch` exits 0 on SIGINT, SIGTERM, a closed stdout (EPIPE) or `--timeout`.* The stream is unbounded by design, §9.8 has no code for a signal, and FR-127P requires an error document for every non-zero exit; a requested stop is not an error. This departs from the shell convention of 128 + signal number. A bridge thread that stops is `INTERNAL`, exit 1. The handlers use nix `sigaction` in the CLI's one audited `#[allow(unsafe_code)]` block (a static-atomic store, the TUI's pattern), installed only for `--watch`, with `SA_RESETHAND` so a second signal of the same kind has its default effect; the loop polls every 250 ms and never stops inside an item, except that a stop requested while a write is blocked on a full pipe ends the watch there (the item is cut short; see the review round). A reader that goes away while the link is quiet is found by polling fd 1 on each idle slice, so `status --watch -o json | head -n1` ends without waiting for the next event.
  - *Stream shape.* The first link is announced by its snapshot, so the stream opens with the full status document as FR-127R asks; a `linked` item appears only after an `unlinked` item (a relink, or a daemon that came up after the first attempt). This refines the design note, which opened every stream with `linked`. Every item carries `link`, the generation that rises on each relink, because a restarted daemon numbers its events from 1 again. A `Resynchronized` snapshot is `resync: true` with `gap {last_seen_seq: the newest seq reflected on this link, resumed_at_seq}`; the first snapshot after a relink is `cause: initial, resync: true` with `gap {last_seen_seq: the previous link's newest seq, resumed_at_seq: the snapshot's seq}`; every other snapshot is `resync: false` with no gap. Nothing is synthesized between bridge updates, and with no periodic refresh the traffic counters move only when an event brings a fresh snapshot.
  - *State words (FR-127L).* Connected → Protected, Connecting → Connecting, Disconnected and Disconnecting → Unprotected (protection is no longer promised and the next action is Connect). "No internet" is never printed: no `DaemonState` field signals it, and `agent_wait` is an account hold that keeps its own line. The raw state stays on the `State:` line.
  - *Styling.* Colour only on a TTY; a non-empty `NO_COLOR` and now also `TERM=dumb` turn it off; 16-colour terminals get the per-theme table (dark: protected green, connecting cyan, unprotected red, warning yellow), 256-colour and true-colour terminals the palette's status colours. Lock markers, `maintenance` and `all locked` use the warning tone; the fastest name uses the protected tone.
  - *PRD §9.1* now lists `veilport status --watch [--timeout <seconds>]` and `[--include-offline]` on the filtered `servers` line, so the command list matches the commands. No FR text changed.
- **Breaking, deliberately:** bare `servers` prints the listing document (`server-listing`) instead of the summary (`servers`, removed); `status` text now leads with the state word, and the card and kill-switch lines come before `State:`; `servers refresh` with a filter flag is a usage error.
- **Tests:**
  - Contract: 13 unique roots that each generate, `server-listing`/`server-pick`/`status-watch` present and `servers` gone; the status document with the card and kill switch (removing both keys gives back the slice-5 shape; round trip); the listing with a refusal body (exact JSON, round trip); each watch item's serialized form, optional keys absent.
  - Parsing: every filter flag (`--country gb` sent as typed, repeated `--feature` kept once, `--include-offline`, `--fastest`), every feature value and a bad one, `--max-load` 0/100 and 101/-1/`half`, bare `servers` is the empty filter, `servers refresh --yes` and the globals after the filters, and `refresh` with a filter in either order (or with `--fastest`) is an error.
  - Fastest mapping: a pick gives `ServerPickDocument`; a refusal gives its own code and exit (`NO_ELIGIBLE_SERVER` 5, `ENTITLEMENT_MISSING` 4); no pick and no refusal is `NO_ELIGIBLE_SERVER`; in list mode the same refusal is a redacted body with exit 0.
  - Goldens (text, json and yaml, each schema-validated, json and yaml checked equal): `server-listing` (badges, Secure Core route, maintenance, no-city bucket, both locks, an all-locked country, the pick), `server-listing-refused`, `server-listing-empty`, `server-listing-unknown-plan`, `server-pick`, `status-connected-card`, `status-connecting`, `status-non-owner`; `status-connected` and `status-disconnected` regenerated. The stream golden `status-watch.{txt,ndjson,yaml}` drives the real loop over a scripted source (initial snapshot → event → after-event snapshot → notice → resynchronized snapshot with gap → two `unlinked` → `linked` link 2 → relink snapshot with gap), validates every NDJSON line and every YAML document against `status-watch`, and checks them item by item. Old `servers.*` goldens removed.
  - Watch loop over the fake source: bridge order kept; first link announced by its snapshot; resynchronized gap; relink announced with link 2 and the previous link's seq in the gap; a late first link announced without a gap; one flush per item in every format; EPIPE on the third item ends with `ReaderGone`, nothing on stderr and the rest of the script unread; a stop raised during an item ends after that whole item; the deadline (including one already passed); a closed source is `INTERNAL` exit 1; SEC-13 warns once per newly assigned port, again after the port is lost and reassigned, in all three formats; daemon text in text lines is cleaned and stays one line.
  - Style and hygiene: the `NO_COLOR`/TTY/`TERM=dumb` matrix, the 16-colour dark codes and true colour, `clean` against ESC/CSI/OSC/BEL/C1 and line breaks; hostile server names and cities in the listing and the card; the text error line cleaned while the json document keeps the message; no raw ESC byte in json or yaml output.
  - Binary (`cli_contract.rs`, missing daemon): `servers` (json and `--json` with filters), `servers --fastest --output yaml`, and `status --watch` in json, yaml (with and without `--timeout`) and text exit 13 at once with a `DAEMON_UNAVAILABLE` document or line; `--feature bogus` (the message lists the values), `--max-load 101`, `servers refresh --country GB`, `status --timeout 5` without `--watch` and `--timeout 0` are `USAGE`, exit 2. The help walk still finds no milestone.
- **Review round (13 findings, 12 distinct; all verified against the code):**
  - *`--timeout` overflow (major, reported twice).* Fixed. `status --watch --timeout 18446744073709551615` panicked in `Instant + Duration` (exit 101, no error document) before the preflight. The deadline is `Instant::checked_add`, and an unrepresentable one is no deadline. Tests: `an_unrepresentable_timeout_is_no_deadline`, and the binary with `--timeout u64::MAX --json` exits 13 with `DAEMON_UNAVAILABLE`.
  - *`args_conflicts_with_subcommands` refused the globals (major).* Fixed. It counted `--json`, `--output`, `--yes`, `--no-input` and `--socket` too, so `servers --yes refresh` was exit 2. The attribute is gone; `servers::check_refresh_args` refuses a filter or `--fastest` with `refresh` as `USAGE`, before any daemon contact. Tests: the five global spellings parse and pass the check, three filter spellings fail it with exit 2, and the binary runs `servers --json refresh` and `servers --output yaml --yes refresh` (exit 13, no daemon) and `servers --country GB refresh`/`servers --fastest --json refresh` (exit 2, `USAGE`).
  - *A closed stdout went unnoticed on a quiet link (major).* Fixed. `run_watch` takes a `ReaderProbe`, asked on each idle slice; `FdProbe` polls fd 1 for no events and treats `POLLERR`/`POLLHUP`/`POLLNVAL` as gone (Linux reports `POLLERR` on a pipe's write end once its reader closed). Tests: a fake probe ends a quiet watch with `ReaderGone` after one item; `FdProbe` over a real pipe is open, then gone once the read end is dropped, and a regular file never reads as gone.
  - *SIGINT/SIGTERM could not end a write blocked on a full pipe (minor).* Fixed both ways the finding offered. The handlers are installed with `SA_RESETHAND`, so a second Ctrl-C (or SIGTERM) kills as before. And the watch writes through `BufWriter<StopAwareWriter<File>>` (since replaced by `GuardedWriter`, see the Codex review below) over a duplicate of fd 1 instead of `io::stdout()`: the raw file returns `EINTR` to `StopAwareWriter`, which retries an interrupted write unless the stop flag is set and otherwise fails it with a non-`Interrupted` error, which the loop reads as `Stopped` (exit 0); the partial buffer is dropped, not flushed, on the way out. Test: a writer interrupted on every call ends the watch as `Stopped` after exactly the attempts it took to raise the flag, and without a stop an interrupted write is retried and completes. The bridge's unbounded channel can still grow while the reader is merely slow (Open).
  - *Bidi, zero-width and separator characters (minor).* Fixed in `veilport_design_tokens::strip_controls`, so the TUI and GUI get it when they adopt the crate: it drops U+061C, U+200B–U+200F, U+202A–U+202E, U+2060, U+2066–U+2069 and U+FEFF, and turns U+2028/U+2029 into `\n` (which `clean` makes a space). Tests: `strip_controls_drops_invisible_formatting` (design-tokens) and `clean_strips_bidi_zero_width_and_separators`.
  - *DEL and C1 controls raw in JSON (minor).* Fixed for every JSON output, not only a TTY, so the bytes do not depend on where stdout goes: `output::escape_c1` rewrites byte `0x7F` and the UTF-8 pairs `C2 80`–`C2 9F` (always inside a string in serde_json's output) as `\u00XX`. Test: `machine_output_escapes_del_and_c1_controls` (U+009B, U+009D, U+007F, U+0080, U+009F; documents and stream items; json parses back to the same value; YAML also free of raw C1).
  - *Raw daemon strings in the group and selection text (minor).* Fixed: every interpolated daemon string in `render_selection_text`, `render_group_list_text` and `render_group_details_text` goes through `clean()`. Test: `group_and_selection_text_strip_daemon_controls` puts an OSC/CSI/BEL/newline/RLO string in every field and checks the line counts.
  - *Relink gap lost the last seq after a failed relink (minor).* Fixed: `Update::Linked` keeps the previous `seen_before_relink` when the replaced link saw nothing. Test: `a_failed_relink_keeps_the_last_seen_seq` (Linked, seq 23, Unlinked, Linked, Unlinked, Linked, Initial → `last_seen_seq: 23`).
  - *`servers --country gb` vs `select country gb` (minor).* Fixed by choosing the daemon's rule for both: the CLI no longer uppercases `--country`. The daemon refuses a non-canonical code with `INVALID_PARAMS` (exit 2) for the listing as it does for `select`/`connect` ("non-canonical input refuses typed, never approximated", the round-13 `--physical-country gb` precedent), so the two commands give the same answer for the same input. Help text and the parse test updated.
  - *`--fastest` help named only `NO_ELIGIBLE_SERVER` (minor).* Fixed: it now says the pick fails with the error selection refuses with (`NO_ELIGIBLE_SERVER`, exit 5, when nothing matches).
  - *No port-forwarding badge; inconsistent refused fixture (minor).* The badge is a wire gap, recorded in Open. The `server-listing-refused` golden now lists a maintenance server under `--include-offline` with the refusal `eliminated: {offline: 1}`, so its rows and refusal agree (txt, json and yaml regenerated).
  - *`.slice-design.md` left in the worktree (minor).* Removed; this entry holds the decisions.
- **Codex review (PR #57):** *`--timeout` could not end a watch whose reader kept stdout open but stopped reading* (a full pipe blocked the write until it drained). `StopAwareWriter` is replaced by `GuardedWriter`: before each `write(2)` it polls the duplicated fd for `POLLOUT` in slices of at most 250 ms, checking the stop flag and the deadline between slices, then writes at most 512 bytes (a pipe that polls writable has a page free, so the write cannot block); a stop or a passed deadline fails the write and the loop ends as `Stopped` or `Deadline` (exit 0). The fd stays blocking: `O_NONBLOCK` would change the open file description stdout shares with the parent shell. Tests on a real, full, unread pipe: the deadline and a stop each end the watch within the bound, and a drained pipe takes a chunked item and still reports a closed reader as `EPIPE`.
- **Not covered end to end:** the real bridge under the CLI (frontends may not link the IPC test server, T-23; the bridge's link, gap, relink and shutdown behaviour is covered by the SDK's own tests), and a live SIGINT/SIGTERM to a running watch (the handler only stores a flag, and the loop's reaction to the flag is unit-tested).
- **official-parity.yaml:** unchanged. `clients.cli` stays `required` (the CLI is not complete); `servers.catalog-and-search` is already `implemented`; nothing here completes another capability.
- **Gates:** `cargo fmt --all --check`, `cargo clippy --workspace --exclude veilport-gui --all-targets -- -D warnings`, `cargo clippy -p veilport-client --features tokio --all-targets -- -D warnings`, `cargo test --workspace --exclude veilport-gui` (1728 passed, 0 failed, after the review round), `cargo doc` with `-D warnings`, `cargo xtask all` (dep-graph 17 members / 140 edges; license-scan 820 licensed packages, baseline unchanged; schema-gen 17 + 13), `cargo xtask netns-it` (16/16). The GUI gate was not run: neither `apps/gui` nor the `veilport-client` public API changed.
- **Open:**
  - "No internet" (FR-127L) needs a daemon signal before any client can show it; hoisting `ProtectionWord` into the frontend API for the TUI and GUI is a slice-6 item.
  - `status --watch` has no periodic refresh, so traffic counters are as fresh as the last event; a `--refresh SECS` flag would map to `BridgeConfig::refresh_while_connected`.
  - `port watch` keeps the default SIGINT behaviour; moving it onto the shared stop flag (and the 0-exit rule) is a follow-up.
  - Exit 0 on a signal departs from the 128 + n shell convention (decision above); revisit if scripts need to tell a signal from `--timeout`.
  - Required warnings in json/yaml mode are still `warning:` text lines on stderr (slice 5's open item, unchanged).
  - Port forwarding is not visible in the listing: `ServerFeatureFlags` has no `port_forwarding` flag (the daemon computes `pf_capable` but never exposes it), so `servers` cannot badge it although `--feature port-forwarding` filters by it. Adding the flag is a frontend-api change for a later slice.
  - While the reader is slow but present, the bridge's unbounded update channel keeps growing; a bounded channel or a coalescing policy belongs in `veilport-client`.
