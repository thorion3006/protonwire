//! Daemon-side plumbing shared by `main` and tests: the event-sink bridge,
//! the request handler that couples core to the admin stop flag, the M2
//! S11 per-UID configuration consult
//! ([`DaemonHandler::effective_config_for`]), and the automatic
//! catalog-refresh driver
//! ([`automatic_refresh_driver`]/[`spawn_automatic_refresh_driver`]).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use veilport_core::DaemonCore;
use veilport_core::scheduler::ManualOutcome;
use veilport_frontend_api::{Request, RequestResult, RpcError, RpcErrorCode};
use veilport_ipc::{EventBus, RequestHandler, SessionContext};

use std::path::{Path, PathBuf};

pub mod certificate;
pub mod connect;
/// M6 slice 2: the LocalAgent feature posture — the `features`
/// config section as the agent request, the per-connection modifier
/// overlay, and T-18's incompatibility rules on the effective set.
pub mod features;
pub mod fork;
/// M6 slice 1b: the daemon's net context — the startup-allocated
/// bypass mark, the uplink survey, the kill-switch generation
/// counter.
pub mod netctx;
// M6 slice 3b: the per-connection NAT-PMP worker (FR-90..94A).
pub mod port_forward;
pub mod services;
// M6 session lane S1: the account session engine and its persistence
// worker (FR-7A..7JC).
pub mod session;
/// Redesign slice 4: per-user persistent defaults over the per-UID
/// overlay.
pub mod settings;
pub mod upgrade;
/// Redesign slice 4: per-UID recent and pinned targets.
pub mod user_data;

pub use services::DaemonServices;

/// The Proton-facing User-Agent of the LocalAgent session and the
/// certificate fetch (the owner decision: `Veilport/<version>`). A
/// permanent production value — NOT part of the removable upgrade path.
#[must_use]
pub fn api_user_agent() -> String {
    format!("Veilport/{}", env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod user_agent_tests {
    #[test]
    fn the_user_agent_is_veilport_with_the_crate_version() {
        assert_eq!(
            super::api_user_agent(),
            format!("Veilport/{}", env!("CARGO_PKG_VERSION"))
        );
        assert!(!super::api_user_agent().contains(' '));
    }
}

/// The U6 selection engine (M3 PR-4): the `Select`/`GroupsList`/
/// `GroupShow` composition surface.
pub mod selection;

/// Resolves where the IPC server binds (Codex PR review finding 4):
/// the `--socket-dir` CLI override wins, then the config document's
/// `daemon.socket_path` (split into directory and name), then the default
/// `ConfigPaths` location. Pure so the precedence is unit-testable —
/// `main` only wires it into
/// [`veilport_ipc::server::IpcServer::bind_with_group`] (with
/// `daemon.socket_group` alongside, pr-champion WO-7).
pub fn resolve_bind_location(
    cli_socket_dir: Option<&Path>,
    config_socket_path: Option<&str>,
    default_dir: &Path,
    default_name: &str,
) -> (PathBuf, String) {
    if let Some(dir) = cli_socket_dir {
        return (dir.to_path_buf(), default_name.to_owned());
    }
    if let Some(path) = config_socket_path {
        let path = Path::new(path);
        let dir = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(default_name);
        return (dir.to_path_buf(), name.to_owned());
    }
    (default_dir.to_path_buf(), default_name.to_owned())
}
/// Bridges core events to the IPC event bus.
pub struct BusSink(pub Arc<EventBus>);

impl veilport_core::EventSink for BusSink {
    fn publish(&self, event: veilport_frontend_api::EventEnvelope) {
        self.0
            .publish(veilport_frontend_api::ServerMessage::Event(event));
    }
}

/// Serves core requests plus the admin shutdown path.
pub struct DaemonHandler {
    /// The authoritative state machine.
    pub core: Arc<DaemonCore>,
    /// Set when an administrator requests shutdown; the serve loop exits.
    pub stop: Arc<AtomicBool>,
    /// Event fan-out shared with sessions.
    pub bus: Arc<EventBus>,
    /// The S9 service surface (scheduler, catalog bridge) — constructed
    /// strictly at startup; fail-closed, so every handler can rely on
    /// it existing.
    pub services: Arc<DaemonServices>,
}

impl RequestHandler for DaemonHandler {
    fn daemon_version(&self) -> &str {
        self.core.version()
    }

    fn latest_event_seq(&self) -> u64 {
        self.core.latest_event_seq()
    }

    fn handle(&self, ctx: &SessionContext, request: Request) -> Result<RequestResult, RpcError> {
        match request {
            Request::Shutdown => {
                // authz already restricted this to administrator peers.
                tracing::info!(uid = ctx.peer.uid, "administrator requested shutdown");
                self.stop.store(true, Ordering::SeqCst);
                Ok(RequestResult::Acknowledged)
            }
            // S2's redaction decision (PRD 6.3): the full-state snapshot
            // hides the active owner's UID from every peer that is
            // neither the owner nor root — null active_owner_uid.
            Request::GetState => {
                let lane = self.services.lane.current();
                // M6 3b (the sec gate's P3): the forwarded port lives in
                // the core, the owner in the lane — two locks. The owner is
                // read on BOTH sides of the snapshot; an ownership change
                // in between drops the port (it may belong to either).
                let owner_before = lane.as_ref().and_then(|lane| lane.active_owner_uid());
                let mut state = self.core.state();
                // The CONNECTED lane's owner (the bot round's P2):
                // ownership lives in the lane, not the core — overlay
                // it BEFORE the per-peer redaction so the owner (and
                // root) see it and everyone else sees null. The T-39
                // features block rides the same overlay: the lane's
                // reconciliation ledger, mapped onto the wire.
                if let Some(lane) = lane {
                    state.active_owner_uid = lane.active_owner_uid();
                    if state.active_owner_uid != owner_before {
                        state.forwarded_port = None;
                    }
                    state.features = lane
                        .reconciliation_snapshot()
                        .map(|ledger| features_state_to_wire(&ledger));
                    // The jail carries its own connection's owner: it
                    // is shown only when that owner is the one the
                    // redaction below decides on (an ownership change
                    // in between drops it).
                    state.agent_wait = lane.agent_wait_snapshot().and_then(|snapshot| {
                        agent_wait_for_owner(snapshot, state.active_owner_uid)
                    });
                    // Slice 4 (FR-127M): the connection card (owner and
                    // root only — the redaction below) and the host's
                    // kill switch (every peer). The stats pull is
                    // non-blocking: this snapshot carries the newest
                    // sample, the next one the fresher reply.
                    state.connection = lane.connection_info().map(Box::new);
                    if state.connection.is_some() {
                        lane.request_stats();
                    }
                    state.kill_switch = Some(lane.kill_switch_state());
                    // The card belongs to the connection whose owner the
                    // redaction decides on: an ownership change since
                    // the first read drops it (the forwarded-port rule).
                    if lane.active_owner_uid() != state.active_owner_uid {
                        state.connection = None;
                    }
                }
                redact_state_for_peer(&mut state, ctx.peer.uid);
                Ok(RequestResult::State { state })
            }
            // (d) The interactive credential source's IPC feed: the
            // value crosses the daemon boundary straight into guarded
            // peer-secret storage (zeroizing, never the scrub
            // registry) keyed by its short name — bounded to the
            // documented vocabulary at the store (the S9 sec P2).
            Request::SubmitCredential { name, value } => {
                self.services
                    .credentials
                    .submit(&name, veilport_core::redact::peer_secret(value.expose()))
                    .map_err(|detail| RpcError::new(RpcErrorCode::InvalidParams, detail))?;
                Ok(RequestResult::Acknowledged)
            }
            // FR-7H's snapshot behind `account --json`: facts only,
            // never a fabricated field.
            Request::GetAccount => {
                let account = self.services.account_status()?;
                Ok(RequestResult::Account { account })
            }
            // M3 U6 (FR-23T): the selection query — the cached catalog
            // strict-load, the S8 entitlement + PF capability
            // composition, FR-23Q's physical-country sources, the
            // bounded on-demand prober, and the pure core, composed
            // into the provenance-carrying result. Read-only: no
            // tunnel state, no events.
            Request::Select { target, modifiers } => self
                .services
                .selection
                .resolve(&target, &modifiers)
                .map(|result| RequestResult::Selected { result }),
            // M6 1b: THE CONNECT COMPOSITION — the effective feature
            // request (M6 slice 2: the configured posture + the
            // per-connect modifiers, T-18-validated first), selection
            // resolves the target, the catalog join builds the tunnel
            // params (the winner's online keyed physicals, Domains
            // riding as server_name), and the lane composes engine ∘
            // net session (marks health-gated before the kill switch
            // arms, IT-13). The IPC-authenticated UID is the lane's
            // owner identity.
            Request::Connect { target, modifiers } => {
                let lane = self.services.lane.current().ok_or_else(no_lane_installed)?;
                // Slice 4: the peer's persistent defaults apply — their
                // per-UID overlay merged over the system document (an
                // overlay that fails a check refuses ConfigInvalid,
                // fail-closed, never a silent system-only connect).
                let config = self.effective_config_for(ctx, &self.services.overlay_base)?;
                let settings = self.effective_agent_settings(&config, modifiers.as_ref())?;
                // FR-87: a port-forwarding request selects ONLY a
                // PF-capable server (the constraint rides selection's
                // required-feature stage — an incapable target refuses
                // typed with the elimination report, never a silent
                // connect that cannot forward).
                let winner = self
                    .services
                    .selection
                    .resolve(&target, &connect_selection_modifiers(&settings))?;
                let params = self.services.selection.tunnel_params(&winner.winner.id)?;
                // M6 S3: the LocalAgent certificate is stored BEFORE the
                // lane touches routes or the firewall — a connection
                // that would have to fetch it through its own
                // not-yet-usable tunnel strands the host (the S3 live
                // test). A missing certificate refuses typed.
                // The approval is bound to the account session it
                // checked: the lane refuses it if that session changes
                // before the routes go in.
                let approval = self
                    .services
                    .certificates
                    .ensure(certificate::CONNECT_CERTIFICATE_WAIT)
                    .map_err(certificate_failure_to_rpc)?;
                let meta = self.connection_meta(
                    ctx.peer.uid,
                    &target,
                    connected_server(&winner.winner),
                    connect::now_unix(),
                );
                lane.connect_approved(ctx.peer.uid, &params, settings, approval, meta)
                    .map_err(lane_error_to_rpc)?;
                Ok(RequestResult::Acknowledged)
            }
            // Slice 4 (NFR-40, FR-127RA): the typed server listing.
            Request::ListServers {
                filter,
                offset,
                revision,
                fastest,
            } => self
                .services
                .selection
                .catalog_page(&filter, offset, revision.as_ref(), fastest)
                .map(|page| RequestResult::ServerPage { page }),
            // Slice 4: the peer's persistent defaults (their overlay).
            Request::GetSettings => {
                let overlay = self.load_overlay(ctx)?;
                settings::user_settings(&self.services.config, overlay.as_ref())
                    .map(|settings| RequestResult::Settings { settings })
            }
            Request::SetSettings { patch } => {
                let _serialized = self
                    .services
                    .settings_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let current = self.load_overlay(ctx)?;
                if patch.is_empty() {
                    return settings::user_settings(&self.services.config, current.as_ref())
                        .map(|settings| RequestResult::Settings { settings });
                }
                let overlay =
                    settings::apply_patch(&self.services.config, current, &patch, || {
                        self.services.selection.port_forwarding_entitlement()
                    })?;
                overlay
                    .save_for_uid(&self.services.overlay_base, ctx.peer.uid)
                    .map_err(|error| {
                        tracing::warn!(uid = ctx.peer.uid, "could not store the user's settings");
                        RpcError::new(
                            RpcErrorCode::Internal,
                            format!("could not store the settings: {error}"),
                        )
                    })?;
                settings::user_settings(&self.services.config, Some(&overlay))
                    .map(|settings| RequestResult::Settings { settings })
            }
            // Slice 4: the peer's recents and pins.
            Request::ListRecents => self
                .services
                .user_data
                .load(ctx.peer.uid)
                .map(|lists| RequestResult::UserLists { lists }),
            Request::Pin { target } => {
                let (lists, _changed) = self.services.user_data.pin(ctx.peer.uid, &target)?;
                Ok(RequestResult::UserLists { lists })
            }
            Request::Unpin { target } => {
                let (lists, _changed) = self.services.user_data.unpin(ctx.peer.uid, &target)?;
                Ok(RequestResult::UserLists { lists })
            }
            // M6 S4 (IT-33): a mid-session feature change. The knobs
            // overlay the LIVE request, T-18 re-validates the effective
            // set, and the lane writes it compare-and-set onto the
            // connection it was read from; the engine advances the
            // T-20 epoch with the send.
            Request::UpdateFeatures { modifiers } => {
                let lane = self.services.lane.current().ok_or_else(no_lane_installed)?;
                let live = lane
                    .live_features(ctx.peer.uid)
                    .map_err(|refusal| lane_error_to_rpc(refusal.into()))?;
                let settings = self.live_agent_settings(live.requested(), &modifiers)?;
                lane.update_features(ctx.peer.uid, &live, settings)
                    .map_err(|refusal| lane_error_to_rpc(refusal.into()))?;
                Ok(RequestResult::Acknowledged)
            }
            // M6 1b: disconnect — the owner gate and the teardown
            // windows are the lane's; a no-active-connection
            // disconnect is its idempotent success.
            Request::Disconnect => {
                let lane = self.services.lane.current().ok_or_else(no_lane_installed)?;
                lane.disconnect(ctx.peer.uid)
                    .map_err(|refusal| lane_error_to_rpc(connect::LaneError::Refused(refusal)))?;
                Ok(RequestResult::Acknowledged)
            }
            // M3 U6 (FR-23I/U): the registry-served group catalog with
            // FR-23S availability — no network, no client-side preset
            // lists.
            Request::GroupsList => self
                .services
                .selection
                .groups_catalog()
                .map(|catalog| RequestResult::Groups { catalog }),
            Request::GroupShow { id } => self
                .services
                .selection
                .group_details(&id)
                .map(|group| RequestResult::Group { group }),
            // FR-10: serve the cached revision verbatim — no upstream
            // request. An absent cache is the legitimate nothing-yet
            // state (all-None fields); a PRESENT cache that fails the
            // strict load fails closed.
            Request::ServersList { offset } => match self.services.cached_catalog() {
                Ok(Some(cached)) => Ok(RequestResult::Servers {
                    etag: cached.etag.clone(),
                    fetched_unix: Some(cached.fetched_unix),
                    body: Some(services::servers_page(&cached.body, offset)?.to_owned()),
                    body_len: Some(cached.body.len() as u64),
                }),
                Ok(None) => Ok(RequestResult::Servers {
                    etag: None,
                    fetched_unix: None,
                    body: None,
                    body_len: None,
                }),
                Err(error) => Err(RpcError::new(
                    RpcErrorCode::ConfigInvalid,
                    format!("cached catalog failed the strict load: {error}"),
                )),
            },
            // FR-11/FR-13I through the single-flight scheduler: eligible
            // refreshes run, early ones demand the warned confirmation,
            // and an active suppression outranks even a confirmed retry
            // (ER-16 — the refusal code carries the pacing facts).
            Request::ServersRefresh { confirmation_token } => {
                match self
                    .services
                    .scheduler
                    .refresh_manual(confirmation_token.as_deref())
                {
                    ManualOutcome::Refreshed(report) => Ok(RequestResult::ServersRefreshed {
                        report: services::refresh_report_to_wire(report),
                    }),
                    ManualOutcome::ConfirmationRequired(requirement) => {
                        Err(RpcError::confirmation_required(
                            "the server list is still fresh; confirm to refresh now anyway",
                            requirement,
                        ))
                    }
                    ManualOutcome::Suppressed { until_unix } => Err(RpcError::new(
                        RpcErrorCode::RateLimited,
                        format!(
                            "a rate-limit suppression is active until Unix time {until_unix}; \
                             no path may bypass it (ER-16)"
                        ),
                    )),
                    ManualOutcome::Unavailable => Err(RpcError::new(
                        RpcErrorCode::Internal,
                        "the confirmation ceremony is unavailable (CSPRNG failure); \
                         no early manual refresh is possible",
                    )),
                }
            }
            // The login family: through the auth provider cell. An
            // empty cell (the engine wiring is the session lane's) is
            // a typed NotImplemented — never a fabricated login state.
            // The five arms share the guard via `with_auth`.
            Request::BeginLogin { username, password } => self.with_auth(|auth| {
                let step =
                    services::begin_login_guarded(auth, username.expose(), password.expose())
                        .map_err(services::api_error_to_rpc)?;
                Ok(RequestResult::LoginStep {
                    step: services::login_step_to_wire(step),
                })
            }),
            Request::SubmitTwoFactor { code } => self.with_auth(|auth| {
                let step = auth
                    .submit_two_factor(code.expose())
                    .map_err(services::api_error_to_rpc)?;
                Ok(RequestResult::LoginStep {
                    step: services::login_step_to_wire(step),
                })
            }),
            Request::SubmitFidoPayload {
                client_data,
                authenticator_data,
                signature,
                credential_id,
            } => self.with_auth(|auth| {
                let payload = veilport_api::Fido2Payload {
                    client_data: client_data.expose().to_owned(),
                    authenticator_data: authenticator_data.expose().to_owned(),
                    signature: signature.expose().to_owned(),
                    credential_id,
                };
                let step = auth
                    .submit_fido_payload(&payload)
                    .map_err(services::api_error_to_rpc)?;
                Ok(RequestResult::LoginStep {
                    step: services::login_step_to_wire(step),
                })
            }),
            Request::RefreshSession => self.with_auth(|auth| {
                let status = auth.refresh().map_err(services::api_error_to_rpc)?;
                Ok(RequestResult::LoginStatus {
                    status: services::login_status_to_wire(status),
                })
            }),
            Request::Logout => self.with_auth(|auth| {
                // FR-4: best-effort remote teardown, guaranteed
                // local credential removal (Muon's logout is
                // infallible by design; a transport failure is
                // reported but the local state is the adapter's).
                auth.logout().map_err(services::api_error_to_rpc)?;
                Ok(RequestResult::Acknowledged)
            }),
            other => self.core.handle_request(ctx.peer.uid, other),
        }
    }

    fn event_bus(&self) -> &EventBus {
        &self.bus
    }
}

impl DaemonHandler {
    /// M6 slice 2: THIS connection's agent request — the configured
    /// feature posture overlaid by the connect modifiers (PRD 9.3's
    /// `--netshield` / `--nat` / `--vpn-accelerator`), validated on
    /// the effective set (T-18). Runs BEFORE selection or the lane
    /// compose: an impossible combination or an unproven entitlement
    /// refuses typed and nothing starts.
    ///
    /// The port-forwarding entitlement is composed only when port
    /// forwarding is effectively ON, so the default connect path never
    /// waits on an entitlement read.
    ///
    /// `config` is the requesting peer's EFFECTIVE configuration (slice
    /// 4: their per-UID overlay merged over the system document).
    fn effective_agent_settings(
        &self,
        config: &veilport_store::config::SystemConfig,
        modifiers: Option<&veilport_frontend_api::ConnectModifiers>,
    ) -> Result<veilport_protocol::engine::EngineAgentSettings, RpcError> {
        use crate::features::PortForwardingEntitlement;
        let base = crate::features::posture(config).map_err(|error| error.to_rpc())?;
        let port_forwarding = if base.port_forwarding == Some(true) {
            self.services.selection.port_forwarding_entitlement()?
        } else {
            PortForwardingEntitlement::Unchecked
        };
        crate::features::resolve(base, modifiers, config.dns.mode, port_forwarding)
            .map_err(|error| error.to_rpc())
    }

    /// M6 S4: a mid-session change's request — the modifiers overlaid
    /// on the connection's LIVE request (not the configured posture: a
    /// knob the change leaves unset keeps what the connection runs
    /// with), validated by the same T-18 rules as a connect. Port
    /// forwarding is the live value; while it is on, the entitlement is
    /// composed afresh (fail closed, as at connect), so a PF connection
    /// whose plan can no longer be verified refuses the change.
    fn live_agent_settings(
        &self,
        live: veilport_protocol::engine::EngineAgentSettings,
        modifiers: &veilport_frontend_api::ConnectModifiers,
    ) -> Result<veilport_protocol::engine::EngineAgentSettings, RpcError> {
        use crate::features::PortForwardingEntitlement;
        let port_forwarding = if live.port_forwarding == Some(true) {
            self.services.selection.port_forwarding_entitlement()?
        } else {
            PortForwardingEntitlement::Unchecked
        };
        crate::features::resolve(
            live,
            Some(modifiers),
            self.services.config.dns.mode,
            port_forwarding,
        )
        .map_err(|error| error.to_rpc())
    }

    /// What the lane records about `uid`'s connect to `target` (slice 4,
    /// FR-127M): the selected server and the start time for the status
    /// card, and the recents record, made when the connection first
    /// reaches Connected. A connect that never connects (a dead server,
    /// a handshake the user gave up on) is not a recent, so the quick
    /// connect's "last used" target is one that worked. Best-effort: a
    /// store failure is logged by the store (uid and kind only) and
    /// never touches the connection.
    fn connection_meta(
        &self,
        uid: u32,
        target: &veilport_frontend_api::ConnectTarget,
        server: veilport_frontend_api::ConnectedServer,
        started: u64,
    ) -> connect::ConnectionMeta {
        let user_data = Arc::clone(&self.services.user_data);
        let target = target.clone();
        let recent = server.clone();
        connect::ConnectionMeta::new(server, started).on_first_connected(move |connected_at| {
            let _ = user_data.record_connect(uid, &target, Some(recent), connected_at);
        })
    }

    /// The requesting peer's overlay document (slice 4), keyed by the
    /// kernel-provided UID. A present document that fails the hardened
    /// load is `ConfigInvalid` (fail closed).
    fn load_overlay(
        &self,
        ctx: &SessionContext,
    ) -> Result<Option<veilport_store::config::UserOverlay>, RpcError> {
        veilport_store::config::UserOverlay::load_for_uid(&self.services.overlay_base, ctx.peer.uid)
            .map_err(|error| RpcError::new(RpcErrorCode::ConfigInvalid, error.to_string()))
    }

    /// Runs `call` against the installed auth adapter — the login
    /// family's shared empty-cell guard: no adapter installed (the
    /// engine wiring is the session lane's) is the typed
    /// [`no_engine_installed`] refusal, never a fabricated login state.
    fn with_auth<T>(
        &self,
        call: impl FnOnce(&dyn veilport_api::AuthenticationApi) -> Result<T, RpcError>,
    ) -> Result<T, RpcError> {
        match self.services.auth.current() {
            Some(auth) => {
                let outcome = call(auth.as_ref());
                // Every login-family request may have changed the
                // session (login, logout, a refresh that found it
                // revoked): the data adapters follow, success or not.
                self.services.follow_session();
                outcome
            }
            None => Err(match self.services.session.unavailable_reason() {
                Some(reason) => engine_unavailable(&reason),
                None => no_engine_installed(),
            }),
        }
    }
}

/// The login family's refusal when the session engine was configured
/// but could not start (a refused writable store, an unrestorable
/// session): the reason is value-free and names what to repair.
fn engine_unavailable(reason: &str) -> RpcError {
    RpcError::new(
        RpcErrorCode::CredentialBackendUnavailable,
        format!("the account session engine is unavailable: {reason}"),
    )
}

/// The login family's empty-cell refusal: no session engine was
/// installed in this process (production startup installs it — see
/// `session::start`; harness runs without production wiring do not).
/// The family answers typed instead of fabricating a state.
fn no_engine_installed() -> RpcError {
    RpcError::new(
        RpcErrorCode::NotImplemented,
        "the account session engine is not installed in this daemon process",
    )
}

/// The connect family's empty-cell refusal: the lane installs at
/// startup, after the NetContext's mark allocation — before that the
/// family answers typed, never guessing.
fn no_lane_installed() -> RpcError {
    RpcError::new(
        RpcErrorCode::NotImplemented,
        "the connection lane is not installed yet (daemon startup wires it \
         after allocating the bypass mark)",
    )
}

/// Maps a missing LocalAgent certificate onto the wire (M6 S3).
fn certificate_failure_to_rpc(failure: certificate::CertificateFailure) -> RpcError {
    use certificate::CertificateFailure;
    let code = match &failure {
        CertificateFailure::NotLoggedIn | CertificateFailure::ReauthenticationRequired => {
            RpcErrorCode::NotAuthenticated
        }
        CertificateFailure::Pending
        | CertificateFailure::HeldByConnection
        | CertificateFailure::SessionChanged => RpcErrorCode::DaemonBusy,
        CertificateFailure::Failed(_) => RpcErrorCode::TunnelFailed,
    };
    RpcError::new(code, failure.to_string())
}

/// Maps the lane's refusals and failures onto the wire's error
/// vocabulary: the owner gate is PERMISSION, the teardown windows are
/// TEMPORARY (the client retries), and the engine/session failures
/// name their own layer (TunnelFailed / KillSwitchFailed /
/// DnsConfigFailed by the session's phase).
fn lane_error_to_rpc(error: connect::LaneError) -> RpcError {
    match error {
        connect::LaneError::Refused(connect::LaneRefusal::NotOwner { .. }) => RpcError::new(
            RpcErrorCode::PermissionDenied,
            // Least disclosure (the sec gate's P3): GetState already
            // redacts the owner's UID from non-owners — the refusal
            // matches it; only the FACT of another owner surfaces.
            "another user owns the active connection",
        ),
        connect::LaneError::Refused(
            refusal @ (connect::LaneRefusal::Draining
            | connect::LaneRefusal::Reconnecting
            | connect::LaneRefusal::Disconnecting
            | connect::LaneRefusal::SessionChanged
            | connect::LaneRefusal::FeaturesChanged),
        ) => RpcError::new(RpcErrorCode::NetworkUnavailable, refusal.to_string()),
        // A feature change with nothing connected (the idempotent
        // no-active-connection disconnect is an Ok at the lane and
        // never reaches here).
        connect::LaneError::Refused(connect::LaneRefusal::NoActiveConnection) => {
            RpcError::new(RpcErrorCode::InvalidParams, "no active connection")
        }
        connect::LaneError::Engine(error) => {
            RpcError::new(RpcErrorCode::TunnelFailed, error.to_string())
        }
        connect::LaneError::Net(error) => {
            let code = match &error {
                connect::SessionError::KillSwitch(_) => RpcErrorCode::KillSwitchFailed,
                connect::SessionError::Dns(_) => RpcErrorCode::DnsConfigFailed,
                // A mark COLLISION is retryable — the daemon's next
                // attempt draws a fresh mark (the 2026-10-08 owner
                // decision's re-choose loop), so the client reads
                // NetworkUnavailable, not a tunnel failure.
                connect::SessionError::MarkCollision { .. } => RpcErrorCode::NetworkUnavailable,
                _ => RpcErrorCode::TunnelFailed,
            };
            RpcError::new(code, error.to_string())
        }
    }
}

/// T-39: the reconciliation ledger onto the wire — requested, what
/// the server APPLIED (`None` = unconfirmed), and the explicit
/// refusals. Pure so the mapping is unit-pinned without an engine.
fn features_state_to_wire(
    ledger: &veilport_protocol::FeatureReconciliation,
) -> veilport_frontend_api::FeaturesState {
    use veilport_frontend_api::{AgentFeatures, FeatureSetting, NetshieldLevel};

    let netshield = |level: veilport_protocol::engine::EngineNetshield| match level {
        veilport_protocol::engine::EngineNetshield::None => NetshieldLevel::Off,
        veilport_protocol::engine::EngineNetshield::MalwareFilter => NetshieldLevel::Malware,
        veilport_protocol::engine::EngineNetshield::AdsAndMalwareFilter => {
            NetshieldLevel::AdsTrackersMalware
        }
        veilport_protocol::engine::EngineNetshield::AdultAndAdsAndMalwareFilter => {
            NetshieldLevel::AdultAdsTrackersMalware
        }
    };
    let features = |settings: veilport_protocol::engine::EngineAgentSettings| AgentFeatures {
        netshield_level: settings.netshield_level.map(netshield),
        split_tcp: settings.split_tcp,
        random_nat: settings.random_nat,
        port_forwarding: settings.port_forwarding,
        soft_jail: settings.soft_jail,
        circumvention_routing: settings.circumvention_routing,
    };
    let setting = |ty: veilport_protocol::engine::EngineSettingType| match ty {
        veilport_protocol::engine::EngineSettingType::Netshield => FeatureSetting::Netshield,
        veilport_protocol::engine::EngineSettingType::SplitTcp => FeatureSetting::SplitTcp,
        veilport_protocol::engine::EngineSettingType::RandomNat => FeatureSetting::RandomNat,
        veilport_protocol::engine::EngineSettingType::PortForwarding => {
            FeatureSetting::PortForwarding
        }
        veilport_protocol::engine::EngineSettingType::SafeMode => FeatureSetting::SafeMode,
        veilport_protocol::engine::EngineSettingType::CircumventionRouting => {
            FeatureSetting::CircumventionRouting
        }
        veilport_protocol::engine::EngineSettingType::Bouncing => FeatureSetting::Bouncing,
    };
    veilport_frontend_api::FeaturesState {
        requested: features(ledger.requested()),
        applied: ledger.applied().map(features),
        refused: ledger.refused().iter().copied().map(setting).collect(),
    }
}

/// The jail a snapshot read, mapped for the wire ONLY when the
/// connection it belongs to is owned by `owner` (the owner the
/// state reports and the redaction decides on).
fn agent_wait_for_owner(
    (wait_owner, wait): (Option<u32>, veilport_protocol::engine::EngineAgentWait),
    owner: Option<u32>,
) -> Option<veilport_frontend_api::AgentWaitState> {
    (wait_owner == owner).then(|| agent_wait_to_wire(&wait))
}

/// The longest server jail message status carries (characters).
const JAIL_MESSAGE_MAX_CHARS: usize = 256;

/// Maps the engine's LocalAgent wait onto the wire (M6 S3, FR-7M). The
/// server's jail message is untrusted display text: control characters
/// are dropped and it is bounded to `JAIL_MESSAGE_MAX_CHARS` characters.
pub fn agent_wait_to_wire(
    wait: &veilport_protocol::engine::EngineAgentWait,
) -> veilport_frontend_api::AgentWaitState {
    use veilport_frontend_api::{AgentJail, AgentJailReason, AgentWaitState};
    use veilport_protocol::engine::{EngineAgentWait, EngineJailReason};
    match wait {
        EngineAgentWait::SoftJailed => AgentWaitState::SoftJailed,
        EngineAgentWait::HardJailed { jails } => AgentWaitState::HardJailed {
            jails: jails
                .iter()
                .map(|jail| AgentJail {
                    reason: match jail.reason {
                        EngineJailReason::BadUserBehavior => AgentJailReason::BadUserBehavior,
                        EngineJailReason::DisabledUser => AgentJailReason::DisabledUser,
                        EngineJailReason::LowPlan => AgentJailReason::LowPlan,
                        EngineJailReason::Need2FA => AgentJailReason::Need2fa,
                        EngineJailReason::PendingInvoice => AgentJailReason::PendingInvoice,
                        EngineJailReason::SessionOverLimit => AgentJailReason::SessionOverLimit,
                        EngineJailReason::WaitingClientChallengeReply => {
                            AgentJailReason::WaitingClientChallengeReply
                        }
                        EngineJailReason::Internal => AgentJailReason::Internal,
                        EngineJailReason::Other => AgentJailReason::Other,
                    },
                    code: jail.code,
                    message: jail
                        .message
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(JAIL_MESSAGE_MAX_CHARS)
                        .collect(),
                })
                .collect(),
        },
    }
}
/// S2's GetState redaction decision (PRD 6.3, the round-1 finding-9
/// close-out): a peer that is neither the active connection owner nor
/// root sees `active_owner_uid: null` — the owner's identity is not
/// cross-user observable. Pure so the decision matrix is unit-testable;
/// the handler wiring is type-checked (no daemon-side test can record
/// an owner yet — the M4 engine owns that transition — so the pure
/// matrix is the enforceable pin, the `config_socket_group`
/// pass-through precedent).
pub fn redact_state_for_peer(state: &mut veilport_frontend_api::DaemonState, peer_uid: u32) {
    // M6 3b (FR-92, SEC-13): the forwarded port is the owner's — an
    // inbound reachability fact about THEIR session. Only the owner and
    // root read it; with no known owner, only root does.
    let owner_or_root = peer_uid == 0 || state.active_owner_uid == Some(peer_uid);
    if !owner_or_root {
        state.forwarded_port = None;
        // M6 S3: the jail state is a fact about the owner's account.
        state.agent_wait = None;
        // Slice 4 (SEC-21): addresses and traffic are the owner's
        // connection data. The kill switch stays: a host fact.
        state.connection = None;
    }
    if let Some(owner) = state.active_owner_uid
        && peer_uid != owner
        && peer_uid != 0
    {
        state.active_owner_uid = None;
    }
}

/// The connection card's server from the selection winner (slice 4).
fn connected_server(
    winner: &veilport_frontend_api::SelectedServer,
) -> veilport_frontend_api::ConnectedServer {
    veilport_frontend_api::ConnectedServer {
        id: winner.id.clone(),
        name: winner.name.clone(),
        entry_country: winner.entry_country.clone(),
        exit_country: winner.exit_country.clone(),
        city: winner.city.clone(),
        tier: winner.tier,
    }
}

/// M6 3b (FR-87): the selection modifiers a Connect resolves its target
/// under — the effective agent settings' port-forwarding request becomes
/// a REQUIRED port-forwarding feature, so only a PF-capable server wins.
fn connect_selection_modifiers(
    settings: &veilport_protocol::engine::EngineAgentSettings,
) -> veilport_frontend_api::SelectionModifiers {
    let mut modifiers = veilport_frontend_api::SelectionModifiers::default();
    if settings.port_forwarding == Some(true) {
        modifiers
            .required_features
            .push(veilport_frontend_api::SelectionFeature::PortForwarding);
    }
    modifiers
}

/// The M2 S11 / T-37 consult surface, implemented on the handler so
/// every config-derived answer for a peer goes through one door. The
/// plan's granularity: S11 lands the loader and this daemon-side seam;
/// the request-handler integration rides with the overlay IPC wire
/// surface (the S2 lane's `Request` family — the client's typed-overlay
/// submission per PRD section 10), whose handlers call this method.
impl DaemonHandler {
    /// The effective configuration for the REQUESTING peer: the system
    /// document with the peer's per-UID overlay merged over it per the
    /// authority classes (system fields untouched by construction;
    /// present per-user fields applied; the permanent kill-switch floor
    /// enforced; cross-field rules re-validated on the merged document).
    ///
    /// UID provenance (SEC-27): the overlay is keyed by
    /// `ctx.peer.uid` — the kernel-provided Unix peer credential read at
    /// connection time. There is NO client-supplied uid in the consult
    /// (none exists on this wire), and the store derives the document
    /// path from the raw integer
    /// (`veilport_store::config::overlay_path`), so a peer cannot name
    /// another UID's document — it can only be answered by its own.
    ///
    /// `overlay_base` is the daemon-owned overlay tree (production:
    /// `veilport_store::config::PRODUCTION_OVERLAY_BASE`); a missing
    /// document for the peer is the no-overlay state and yields the
    /// system document unchanged. A PRESENT document that fails any
    /// check — a system-authority key, the anchor policy, schema drift,
    /// or a cross-field violation against the system values — is the
    /// typed [`RpcErrorCode::ConfigInvalid`] refusal: the caller answers
    /// fail-closed, never from a silently half-applied policy and never
    /// from an unnotified system-only fallback.
    pub fn effective_config_for(
        &self,
        ctx: &SessionContext,
        overlay_base: &Path,
    ) -> Result<veilport_store::config::SystemConfig, RpcError> {
        veilport_store::config::effective_config(
            self.services.config.as_ref(),
            overlay_base,
            ctx.peer.uid,
        )
        .map_err(|error| RpcError::new(RpcErrorCode::ConfigInvalid, error.to_string()))
    }
}

/// The longest the automatic-refresh driver ever sleeps without
/// re-checking the stop flag: stop latency stays sub-second no matter
/// how far out the next window is.
pub const DRIVER_STOP_POLL_SLICE: std::time::Duration = std::time::Duration::from_millis(500);

/// Drives the scheduler's AUTOMATIC refresh door (FR-12/FR-13C): a
/// stop-aware loop that sleeps to the next eligibility
/// (`Scheduler::next_due_unix`; `None`
/// is the FR-13F bootstrap — never fetched, due immediately) and calls
/// `Scheduler::refresh_automatic` when
/// the window opens. Constructing the scheduler services no window by
/// itself: without this loop the first-boot due window is never
/// fetched and persisted deadlines are never honored when they become
/// due — catalog freshness would depend entirely on a user issuing
/// `ServersRefresh` (the Codex PR#4 P1).
///
/// Determinism seams: `now_unix` and `sleep_for` are injected — the
/// scheduler's own policy decisions stay on ITS clock; the driver only
/// decides how long to wait. Waits are sliced at
/// [`DRIVER_STOP_POLL_SLICE`] so a stop request is honored promptly
/// mid-wait. Every refresh outcome is logged (a rate-limited or failed
/// window names its reason; the suppression the scheduler minted is
/// honored by `Scheduler::refresh_automatic` itself).
pub fn automatic_refresh_driver(
    scheduler: &veilport_core::scheduler::Scheduler,
    stop: &AtomicBool,
    mut now_unix: impl FnMut() -> u64,
    mut sleep_for: impl FnMut(std::time::Duration),
) {
    use veilport_core::scheduler::AutomaticOutcome;
    use veilport_core::scheduler::RefreshOutcome;

    while !stop.load(Ordering::SeqCst) {
        // None = the FR-13F bootstrap: due immediately.
        let wait_secs = scheduler
            .next_due_unix()
            .map_or(0, |due| due.saturating_sub(now_unix()));
        if wait_secs > 0 {
            // Sleep to the deadline in stop-responsive slices,
            // RE-DERIVING the remaining wait from the wall clock after
            // every slice (Codex PR#4 round 2, P2): a forward clock
            // correction, or a suspend/resume where the monotonic sleep
            // clock does not advance, must not leave an already-due
            // refresh asleep for the originally computed duration.
            while !stop.load(Ordering::SeqCst) {
                let remaining = scheduler
                    .next_due_unix()
                    .map_or(0, |due| due.saturating_sub(now_unix()));
                if remaining == 0 {
                    break;
                }
                let slice = std::time::Duration::from_secs(remaining).min(DRIVER_STOP_POLL_SLICE);
                sleep_for(slice);
            }
            continue;
        }
        match scheduler.refresh_automatic() {
            AutomaticOutcome::Due(report) => match report.outcome {
                RefreshOutcome::Changed { etag, .. } => tracing::info!(
                    etag = ?etag,
                    next_eligible_unix = report.next_eligible_unix,
                    "automatic catalog refresh: new revision"
                ),
                RefreshOutcome::NotModified => tracing::info!(
                    next_eligible_unix = report.next_eligible_unix,
                    "automatic catalog refresh: revision unchanged"
                ),
                RefreshOutcome::RateLimited {
                    retry_after_seconds,
                } => tracing::warn!(
                    ?retry_after_seconds,
                    suppression_until_unix = ?report.suppression_until_unix,
                    "automatic catalog refresh rate-limited (the scheduler's suppression is honored)"
                ),
                RefreshOutcome::Failed { reason } => tracing::warn!(
                    reason,
                    next_eligible_unix = report.next_eligible_unix,
                    "automatic catalog refresh failed"
                ),
            },
            // Raced a lead from the manual door; the window re-armed —
            // the next iteration recomputes from next_due_unix.
            AutomaticOutcome::NotDue { next_eligible_unix } => tracing::trace!(
                next_eligible_unix,
                "automatic refresh arrived before its window; re-armed"
            ),
        }
    }
}

/// Spawns the production automatic-refresh driver: the real wall clock,
/// real sleeps, stop-flag responsive. `main` joins the handle after
/// `serve` returns, so the daemon never exits with a live refresh in
/// flight.
///
/// # Panics
/// Only if the OS refuses the thread spawn (resource exhaustion at
/// startup — the same fail-loud posture as the bind).
pub fn spawn_automatic_refresh_driver(
    scheduler: Arc<veilport_core::scheduler::Scheduler>,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    use veilport_core::scheduler::Clock as _;
    use veilport_core::scheduler::SystemClock;

    std::thread::Builder::new()
        .name("catalog-auto-refresh".to_owned())
        .spawn(move || {
            let clock = SystemClock;
            automatic_refresh_driver(
                scheduler.as_ref(),
                stop.as_ref(),
                || clock.now_unix(),
                std::thread::sleep,
            )
        })
        .expect("spawn the automatic catalog-refresh driver")
}

#[cfg(test)]
mod tests {
    use super::*;
    use veilport_frontend_api::RpcErrorCode;
    use veilport_frontend_api::ServersRefreshOutcome;
    use veilport_store::config::SystemConfig;
    use veilport_store::paths::ConfigPaths;

    /// A handler over a first-boot services instance: an all-absent
    /// temp cache tree (the FR-13F bootstrap scheduler, no cached
    /// catalog) over the hermetic trust root — passes on every runner.
    /// The directory is unique PER CALL: a test that triggers a refresh
    /// makes the scheduler save (creating the tree), and a later call
    /// re-constructing over an existing non-root-owned tree would fail
    /// the walk's ownership pass by design.
    fn handler_with_config(config: SystemConfig) -> (DaemonHandler, Arc<AtomicBool>) {
        static CALL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "veilport-daemon-handler-{}-{}",
            std::process::id(),
            CALL.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = ConfigPaths::rooted(&dir);
        let services = Arc::new(
            DaemonServices::build_with_trust_root(Arc::new(config), &paths, &dir)
                .expect("first-boot services construct"),
        );
        let stop = Arc::new(AtomicBool::new(false));
        let core = Arc::new(DaemonCore::new(
            "0.1.0-test",
            Arc::new(SystemConfig::default()),
            Arc::new(BusSink(Arc::new(EventBus::new()))),
        ));
        let handler = DaemonHandler {
            core,
            stop: Arc::clone(&stop),
            bus: Arc::new(EventBus::new()),
            services,
        };
        (handler, stop)
    }

    /// The default handler: default system configuration.
    fn handler() -> (DaemonHandler, Arc<AtomicBool>) {
        handler_with_config(SystemConfig::default())
    }

    fn admin_ctx() -> SessionContext {
        SessionContext {
            peer: veilport_ipc::PeerCredentials {
                uid: 0,
                gid: 0,
                pid: None,
            },
            client: veilport_frontend_api::ClientInfo {
                name: "test".into(),
                version: "0".into(),
                surface: veilport_frontend_api::ClientSurface::Other,
            },
        }
    }

    #[test]
    fn admin_shutdown_sets_stop_flag_and_acknowledges() {
        let (handler, stop) = handler();
        assert!(!stop.load(Ordering::SeqCst));
        match handler.handle(&admin_ctx(), Request::Shutdown).unwrap() {
            RequestResult::Acknowledged => {}
            other => panic!("unexpected result: {other:?}"),
        }
        assert!(stop.load(Ordering::SeqCst));
    }

    #[test]
    fn other_requests_delegate_to_core() {
        let (handler, _) = handler();
        // Ping succeeds through the core delegation.
        match handler
            .handle(&admin_ctx(), Request::Ping { nonce: "n".into() })
            .unwrap()
        {
            RequestResult::Pong { nonce } => assert_eq!(nonce, "n"),
            other => panic!("unexpected result: {other:?}"),
        }
        // Disconnect without an installed lane (the test handler never
        // wires one) is the connect family's typed empty-cell refusal
        // (M6 1b) — core's arm is the defensive backstop only.
        let err = handler
            .handle(&admin_ctx(), Request::Disconnect)
            .unwrap_err();
        assert_eq!(err.code, RpcErrorCode::NotImplemented);
        assert!(err.message.contains("connection lane is not installed"));
    }

    /// M6 1b (the qa gate's P1-1): the Connect arm's empty-cell
    /// refusal, and the full lane_error_to_rpc matrix — the pure
    /// mapping from the lane's vocabulary onto the wire's codes.
    #[test]
    fn m6_connect_without_a_lane_refuses_typed() {
        let (handler, _) = handler();
        let err = handler
            .handle(
                &admin_ctx(),
                Request::Connect {
                    target: veilport_frontend_api::ConnectTarget::Fastest,
                    modifiers: None,
                },
            )
            .unwrap_err();
        assert_eq!(err.code, RpcErrorCode::NotImplemented);
        assert!(err.message.contains("connection lane is not installed"));
    }

    #[test]
    fn m6_lane_errors_map_onto_the_wire_vocabulary() {
        use connect::LaneError::Refused;
        // The owner gate is PERMISSION — and the owner's UID does NOT
        // leak (the sec gate's P3: GetState redacts it; the refusal
        // matches that least-disclosure decision).
        let error = lane_error_to_rpc(Refused(connect::LaneRefusal::NotOwner { owner: 4242 }));
        assert_eq!(error.code, RpcErrorCode::PermissionDenied);
        assert!(
            !error.message.contains("4242"),
            "the owner UID must not leak: {}",
            error.message
        );
        // The teardown windows are TEMPORARY (the client retries).
        for refusal in [
            connect::LaneRefusal::Draining,
            connect::LaneRefusal::Reconnecting,
            connect::LaneRefusal::Disconnecting,
            connect::LaneRefusal::FeaturesChanged,
        ] {
            let code = lane_error_to_rpc(Refused(refusal)).code;
            assert_eq!(code, RpcErrorCode::NetworkUnavailable);
        }
        assert_eq!(
            lane_error_to_rpc(Refused(connect::LaneRefusal::NoActiveConnection)).code,
            RpcErrorCode::InvalidParams
        );
        // The session's phases name their own layer; a mark COLLISION
        // is retryable (the daemon re-draws), not a tunnel failure.
        let phase =
            |error: connect::SessionError| lane_error_to_rpc(connect::LaneError::Net(error)).code;
        assert_eq!(
            phase(connect::SessionError::KillSwitch(
                veilport_net::kill_switch::KillSwitchError::Lookalike
            )),
            RpcErrorCode::KillSwitchFailed
        );
        assert_eq!(
            phase(connect::SessionError::Dns(
                veilport_net::dns::DnsError::Resolvectl("x".to_owned())
            )),
            RpcErrorCode::DnsConfigFailed
        );
        assert_eq!(
            phase(connect::SessionError::MarkCollision { mark: 7 }),
            RpcErrorCode::NetworkUnavailable
        );
        assert_eq!(
            phase(connect::SessionError::Plan("x".to_owned())),
            RpcErrorCode::TunnelFailed
        );
    }

    /// M6 slice 2 (T-39): the reconciliation ledger onto the wire —
    /// requested, applied (None while unconfirmed), and the explicit
    /// refusals, with every NetShield level mapped. Built through the
    /// ledger's OWN transitions (note_requested/note_applied/
    /// note_refused with the live epoch), so the pin exercises the
    /// same state machine the engine drives.
    #[test]
    fn m6_features_state_maps_the_reconciliation_ledger() {
        use veilport_frontend_api::{FeatureSetting, NetshieldLevel};
        use veilport_protocol::FeatureReconciliation;
        use veilport_protocol::engine::{EngineAgentSettings, EngineNetshield, EngineSettingType};

        let request = EngineAgentSettings {
            netshield_level: Some(EngineNetshield::AdsAndMalwareFilter),
            split_tcp: Some(true),
            random_nat: Some(false),
            port_forwarding: Some(false),
            ..Default::default()
        };
        let mut ledger = FeatureReconciliation::new(request);
        // Unconfirmed: applied is None, nothing refused.
        let wire = features_state_to_wire(&ledger);
        assert_eq!(
            wire.requested.netshield_level,
            Some(NetshieldLevel::AdsTrackersMalware)
        );
        assert_eq!(wire.requested.split_tcp, Some(true));
        assert_eq!(wire.requested.random_nat, Some(false));
        assert!(wire.applied.is_none(), "unconfirmed reads as None");
        assert!(wire.refused.is_empty());
        // The server applies (same epoch) but refuses NAT-PMP.
        let epoch = ledger
            .epoch_handle()
            .load(std::sync::atomic::Ordering::SeqCst);
        ledger.note_applied(request, epoch);
        ledger.note_refused(EngineSettingType::PortForwarding, epoch);
        let wire = features_state_to_wire(&ledger);
        let applied = wire.applied.expect("confirmed applied set");
        assert_eq!(
            applied.netshield_level,
            Some(NetshieldLevel::AdsTrackersMalware)
        );
        assert_eq!(applied.split_tcp, Some(true));
        assert_eq!(wire.refused, vec![FeatureSetting::PortForwarding]);
        // A new request supersedes: applied back to unconfirmed,
        // refusals cleared, the new level maps.
        ledger.note_requested(EngineAgentSettings {
            netshield_level: Some(EngineNetshield::AdultAndAdsAndMalwareFilter),
            ..Default::default()
        });
        let wire = features_state_to_wire(&ledger);
        assert!(
            wire.applied.is_none(),
            "a new request supersedes the applied set"
        );
        assert!(wire.refused.is_empty(), "superseded refusals clear");
        assert_eq!(
            wire.requested.netshield_level,
            Some(NetshieldLevel::AdultAdsTrackersMalware)
        );
        // The remaining levels map (the full matrix).
        for (engine, wire_level) in [
            (EngineNetshield::None, NetshieldLevel::Off),
            (EngineNetshield::MalwareFilter, NetshieldLevel::Malware),
            (
                EngineNetshield::AdsAndMalwareFilter,
                NetshieldLevel::AdsTrackersMalware,
            ),
            (
                EngineNetshield::AdultAndAdsAndMalwareFilter,
                NetshieldLevel::AdultAdsTrackersMalware,
            ),
        ] {
            ledger.note_requested(EngineAgentSettings {
                netshield_level: Some(engine),
                ..Default::default()
            });
            assert_eq!(
                features_state_to_wire(&ledger).requested.netshield_level,
                Some(wire_level),
                "{engine:?}"
            );
        }
    }

    /// T-39's GetState shape: without an installed lane the features
    /// block is ABSENT (the additive-optional wire rule), never a
    /// fabricated empty set.
    #[test]
    fn m6_get_state_without_a_lane_omits_the_features_block() {
        let (handler, _) = handler();
        match handler.handle(&admin_ctx(), Request::GetState).unwrap() {
            RequestResult::State { state } => {
                assert!(state.features.is_none());
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    /// M6 slice 2 (T-18): the handler's effective agent request — the
    /// configured posture overlaid by the connect modifiers, validated
    /// BEFORE anything composes (an impossible combination or an
    /// unproven entitlement never reaches selection or the lane).
    #[test]
    fn m6_connect_modifiers_resolve_to_the_effective_agent_request() {
        use crate::selection::tests::FakeEntitlements;
        use veilport_frontend_api::{ConnectModifiers, NatMode, NetshieldLevel};
        use veilport_protocol::engine::EngineNetshield;

        // No modifiers: the configured posture (the shipped defaults).
        let (handler, _) = handler();
        let settings = handler
            .effective_agent_settings(&handler.services.config, None)
            .unwrap();
        assert_eq!(
            settings.netshield_level,
            Some(EngineNetshield::AdsAndMalwareFilter)
        );
        assert_eq!(settings.split_tcp, Some(true));
        assert_eq!(settings.random_nat, Some(false));

        // The modifiers override their own knobs.
        let settings = handler
            .effective_agent_settings(
                &handler.services.config,
                Some(&ConnectModifiers {
                    netshield: Some(NetshieldLevel::Off),
                    nat: Some(NatMode::Moderate),
                    vpn_accelerator: Some(false),
                }),
            )
            .unwrap();
        assert_eq!(settings.netshield_level, Some(EngineNetshield::None));
        assert_eq!(settings.random_nat, Some(true));
        assert_eq!(settings.split_tcp, Some(false));

        // Port forwarding configured ON with NO entitlement adapter
        // (the test handler installs none): fail closed.
        let mut config = SystemConfig::default();
        config.features.port_forwarding = true;
        let (handler, _) = handler_with_config(config);
        let error = handler
            .effective_agent_settings(&handler.services.config, None)
            .unwrap_err();
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        assert!(error.message.contains("cannot be verified"), "{error}");

        // `--nat moderate` against that config refuses on the
        // COMBINATION (InvalidParams — the caller's parameters), and
        // it refuses before any entitlement read is attempted.
        let error = handler
            .effective_agent_settings(
                &handler.services.config,
                Some(&ConnectModifiers {
                    nat: Some(NatMode::Moderate),
                    ..Default::default()
                }),
            )
            .unwrap_err();
        assert_eq!(error.code, RpcErrorCode::InvalidParams);

        // A paid entitlement proves it; a free one refuses on the plan.
        handler
            .services
            .selection
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        assert_eq!(
            handler
                .effective_agent_settings(&handler.services.config, None)
                .unwrap()
                .port_forwarding,
            Some(true)
        );
        let (handler, _) = handler_with_config({
            let mut config = SystemConfig::default();
            config.features.port_forwarding = true;
            config
        });
        handler
            .services
            .selection
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let error = handler
            .effective_agent_settings(&handler.services.config, None)
            .unwrap_err();
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        assert!(error.message.contains("does not include"), "{error}");
    }

    /// M6 S4 (IT-33's resolver half): a mid-session change overlays the
    /// connection's LIVE request, not the configured posture, and T-18
    /// refuses an impossible result. With nothing connected the request
    /// refuses on the empty lane cell.
    #[test]
    fn s4_a_live_feature_change_overlays_the_live_request() {
        use crate::selection::tests::FakeEntitlements;
        use veilport_frontend_api::{ConnectModifiers, NatMode, NetshieldLevel};
        use veilport_protocol::engine::{EngineAgentSettings, EngineNetshield};

        let (handler, _) = handler();
        let error = handler
            .handle(
                &admin_ctx(),
                Request::UpdateFeatures {
                    modifiers: ConnectModifiers::default(),
                },
            )
            .unwrap_err();
        assert_eq!(error.code, RpcErrorCode::NotImplemented);
        assert!(error.message.contains("connection lane is not installed"));

        // The connection runs with NetShield off and the accelerator
        // off (a connect's modifiers); the change sets only NAT. The
        // other knobs keep their LIVE values, not the configured ones
        // (the shipped defaults have both on).
        let live = EngineAgentSettings {
            netshield_level: Some(EngineNetshield::None),
            split_tcp: Some(false),
            random_nat: Some(false),
            port_forwarding: Some(false),
            ..Default::default()
        };
        let settings = handler
            .live_agent_settings(
                live,
                &ConnectModifiers {
                    nat: Some(NatMode::Moderate),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            settings,
            EngineAgentSettings {
                random_nat: Some(true),
                ..live
            }
        );

        // Port forwarding is live: moderate NAT refuses on the
        // combination, and a NetShield change is checked against the
        // entitlement afresh (fail closed with no adapter).
        let live = EngineAgentSettings {
            port_forwarding: Some(true),
            ..live
        };
        let error = handler
            .live_agent_settings(
                live,
                &ConnectModifiers {
                    nat: Some(NatMode::Moderate),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert_eq!(error.code, RpcErrorCode::InvalidParams);
        let netshield = ConnectModifiers {
            netshield: Some(NetshieldLevel::Malware),
            ..Default::default()
        };
        let error = handler.live_agent_settings(live, &netshield).unwrap_err();
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        handler
            .services
            .selection
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let settings = handler.live_agent_settings(live, &netshield).unwrap();
        assert_eq!(
            settings.netshield_level,
            Some(EngineNetshield::MalwareFilter)
        );
        assert_eq!(settings.port_forwarding, Some(true));
    }

    /// M3 U6: the selection surface dispatches through the handler
    /// into the engine — an empty cache is the engine's typed
    /// no-catalog refusal (never core's NotImplemented wildcard), and
    /// the groups surface serves the registry (14 entries, revisions
    /// stamped) with no catalog cached at all.
    #[test]
    fn u6_selection_surface_dispatches_into_the_engine() {
        let (handler, _) = handler();
        let err = handler
            .handle(
                &admin_ctx(),
                Request::Select {
                    target: veilport_frontend_api::ConnectTarget::Fastest,
                    modifiers: Default::default(),
                },
            )
            .unwrap_err();
        assert_eq!(
            err.code,
            RpcErrorCode::NoEligibleServer,
            "the engine's no-catalog refusal, not a NotImplemented: {err}"
        );
        assert!(err.message.contains("no server catalog is cached"));

        match handler.handle(&admin_ctx(), Request::GroupsList).unwrap() {
            RequestResult::Groups { catalog } => {
                assert_eq!(catalog.groups.len(), 14);
                assert!(!catalog.catalog_revision.is_empty());
                assert!(
                    catalog
                        .groups
                        .iter()
                        .all(|group| group.availability.reason.as_deref() == Some("no-catalog"))
                );
            }
            other => panic!("unexpected result: {other:?}"),
        }

        let err = handler
            .handle(
                &admin_ctx(),
                Request::GroupShow {
                    id: "proton:no-such-group".into(),
                },
            )
            .unwrap_err();
        assert_eq!(err.code, RpcErrorCode::InvalidParams);
    }

    /// FR-10: `ServersList` on the first boot is the all-None reply — no
    /// upstream request, no fabricated facts.
    #[test]
    fn servers_list_with_no_cache_answers_all_none() {
        let (handler, _) = handler();
        match handler
            .handle(&admin_ctx(), Request::ServersList { offset: 0 })
            .unwrap()
        {
            RequestResult::Servers {
                etag,
                fetched_unix,
                body,
                body_len,
            } => {
                assert_eq!(etag, None);
                assert_eq!(fetched_unix, None);
                assert_eq!(body, None);
                assert_eq!(body_len, None);
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    /// The manual refresh door through the handler: the bootstrap window
    /// is due, so the refresh runs; with an empty provider cell the
    /// bridge reports the typed no-adapter transport failure (never a
    /// fabricated success), and the refusal-shaped outcome rides the
    /// wire report.
    #[test]
    fn servers_refresh_runs_the_bootstrap_window_and_reports_the_bridge_failure() {
        let (handler, _) = handler();
        match handler
            .handle(
                &admin_ctx(),
                Request::ServersRefresh {
                    confirmation_token: None,
                },
            )
            .unwrap()
        {
            RequestResult::ServersRefreshed { report } => {
                assert!(!report.coalesced);
                match &report.outcome {
                    ServersRefreshOutcome::Failed { reason } => assert!(
                        reason.contains("no catalog adapter installed"),
                        "the empty-cell refusal must be reported verbatim: {reason}"
                    ),
                    other => panic!("the empty cell must fail the refresh: {other:?}"),
                }
                // The failed attempt still paces: eligibility moved out
                // by at least the three-hour floor.
                assert!(report.suppression_until_unix.is_none());
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    /// S9 (c) at the handler: BeginLogin runs the daemon-side
    /// precondition sequence against the installed adapter — a
    /// logged-in session refuses with the invalid-state semantics
    /// (wire: InvalidParams) and the credentials never reach the
    /// adapter; the empty cell is the typed NotImplemented.
    #[test]
    fn begin_login_refuses_an_occupied_flow_through_the_handler() {
        use crate::services::testkit::FakeAuth;
        use veilport_api::LoginStatus;
        use veilport_frontend_api::{RpcErrorCode, SecretParam};

        let (handler, _) = handler();
        // Empty cell: typed refusal, never a fabricated state.
        let err = handler
            .handle(
                &admin_ctx(),
                Request::BeginLogin {
                    username: SecretParam::new("u"),
                    password: SecretParam::new("p"),
                },
            )
            .unwrap_err();
        assert_eq!(err.code, RpcErrorCode::NotImplemented);

        // Installed adapter with a live session: the guard refuses
        // before the adapter's begin_login.
        handler
            .services
            .auth
            .install(std::sync::Arc::new(FakeAuth::new(LoginStatus::LoggedIn)));
        let err = handler
            .handle(
                &admin_ctx(),
                Request::BeginLogin {
                    username: SecretParam::new("u"),
                    password: SecretParam::new("p"),
                },
            )
            .unwrap_err();
        assert_eq!(
            err.code,
            RpcErrorCode::InvalidParams,
            "the invalid-state refusal maps onto the wire code the \
             BeginLogin doc records: {err}"
        );
    }

    /// S9 (e), the redaction decision matrix (the pure pin — the
    /// handler wiring is type-checked; no daemon test can record an
    /// owner before the M4 engine transition): the owner and root see
    /// the owner's UID, every other peer sees null, and a null owner
    /// (no connection) stays null for everyone.
    #[test]
    fn get_state_redacts_the_owner_uid_for_non_owner_non_root_peers() {
        use veilport_frontend_api::{DaemonState, NetworkIntegration, VpnState};

        fn state_with_owner(owner: Option<u32>) -> DaemonState {
            DaemonState {
                forwarded_port: None,
                agent_wait: None,
                protocol_version: 1,
                daemon_version: "t".into(),
                vpn_state: VpnState::Disconnected,
                network_integration: NetworkIntegration::Auto,
                active_owner_uid: owner,
                latest_event_seq: Some(0),
                features: None,
                connection: None,
                kill_switch: None,
            }
        }

        // The owner sees its own UID.
        let mut state = state_with_owner(Some(1000));
        redact_state_for_peer(&mut state, 1000);
        assert_eq!(state.active_owner_uid, Some(1000));
        // Root sees it too (PRD 6.3: the administrator is not redacted).
        let mut state = state_with_owner(Some(1000));
        redact_state_for_peer(&mut state, 0);
        assert_eq!(state.active_owner_uid, Some(1000));
        // Any other peer sees null.
        let mut state = state_with_owner(Some(1000));
        redact_state_for_peer(&mut state, 1001);
        assert_eq!(
            state.active_owner_uid, None,
            "the owner's UID is cross-user invisible"
        );
        // No owner recorded: null for everyone (nothing to leak, and
        // the redaction must not fabricate one).
        let mut state = state_with_owner(None);
        redact_state_for_peer(&mut state, 4242);
        assert_eq!(state.active_owner_uid, None);
    }

    /// M6 3b (FR-92, SEC-13): the forwarded port is visible to the
    /// owner and root only; with no recorded owner, to root only.
    #[test]
    fn get_state_redacts_the_forwarded_port_for_non_owner_non_root_peers() {
        use veilport_frontend_api::{
            DaemonState, ForwardedPortPhase, ForwardedPortState, NetworkIntegration, VpnState,
        };

        fn state_with(owner: Option<u32>) -> DaemonState {
            DaemonState {
                forwarded_port: Some(ForwardedPortState {
                    phase: ForwardedPortPhase::Active,
                    port: Some(41234),
                    renew_at_unix: Some(30),
                    expires_at_unix: Some(60),
                    failures: 0,
                }),
                protocol_version: 1,
                daemon_version: "t".into(),
                vpn_state: VpnState::Connected,
                network_integration: NetworkIntegration::Auto,
                active_owner_uid: owner,
                latest_event_seq: Some(0),
                features: None,
                connection: Some(Box::new(veilport_frontend_api::ConnectionInfo {
                    server: veilport_frontend_api::ConnectedServer {
                        id: "id-CH#10".into(),
                        name: "CH#10".into(),
                        entry_country: "CH".into(),
                        exit_country: "CH".into(),
                        city: None,
                        tier: 2,
                    },
                    entry_ip: Some("192.0.2.10".into()),
                    exit_ips: vec!["198.51.100.7".into()],
                    protocol: None,
                    port: Some(51820),
                    started_unix: 10,
                    connected_since_unix: Some(12),
                    stats: None,
                })),
                kill_switch: Some(veilport_frontend_api::KillSwitchState {
                    mode: veilport_frontend_api::KillSwitchMode::On,
                    engaged: true,
                }),
                agent_wait: Some(veilport_frontend_api::AgentWaitState::SoftJailed),
            }
        }
        for (owner, peer, visible) in [
            (Some(1000), 1000, true),
            (Some(1000), 0, true),
            (Some(1000), 1001, false),
            (None, 4242, false),
            (None, 0, true),
        ] {
            let mut state = state_with(owner);
            redact_state_for_peer(&mut state, peer);
            assert_eq!(
                state.forwarded_port.is_some(),
                visible,
                "owner {owner:?}, peer {peer}"
            );
            assert_eq!(
                state.agent_wait.is_some(),
                visible,
                "the jail state follows the same rule: owner {owner:?}, peer {peer}"
            );
            assert_eq!(
                state.connection.is_some(),
                visible,
                "slice 4: the connection card follows the same rule: owner {owner:?}, peer {peer}"
            );
            assert!(
                state.kill_switch.is_some(),
                "the kill switch is a host fact every peer reads"
            );
        }
    }

    /// M6 S3 (the Codex P2): a jail is shown only with the owner of its
    /// own connection; an ownership change between the reads drops it.
    #[test]
    fn a_jail_pairs_only_with_its_own_connection_owner() {
        use veilport_protocol::engine::EngineAgentWait;
        assert!(
            agent_wait_for_owner((Some(1000), EngineAgentWait::SoftJailed), Some(1000)).is_some()
        );
        assert!(
            agent_wait_for_owner((Some(1001), EngineAgentWait::SoftJailed), Some(1000)).is_none()
        );
        assert!(agent_wait_for_owner((None, EngineAgentWait::SoftJailed), Some(1000)).is_none());
    }

    /// M6 S3 (FR-7M): a hard jail maps reason by reason, and the
    /// server's message loses control characters and is bounded.
    #[test]
    fn a_hard_jail_maps_onto_the_wire_with_a_sanitized_message() {
        use veilport_frontend_api::{AgentJailReason, AgentWaitState};
        use veilport_protocol::engine::{EngineAgentJail, EngineAgentWait, EngineJailReason};
        let wait = EngineAgentWait::HardJailed {
            jails: vec![EngineAgentJail {
                reason: EngineJailReason::PendingInvoice,
                code: 86_151,
                message: format!("pay\u{1b}[31m now\n{}", "x".repeat(1000)),
            }],
        };
        let AgentWaitState::HardJailed { jails } = agent_wait_to_wire(&wait) else {
            panic!("a hard jail stays hard");
        };
        assert_eq!(jails[0].reason, AgentJailReason::PendingInvoice);
        assert_eq!(jails[0].code, 86_151);
        assert!(jails[0].message.starts_with("pay[31m now"));
        assert!(!jails[0].message.chars().any(char::is_control));
        assert_eq!(jails[0].message.chars().count(), JAIL_MESSAGE_MAX_CHARS);
        assert_eq!(
            agent_wait_to_wire(&EngineAgentWait::SoftJailed),
            AgentWaitState::SoftJailed
        );
    }

    /// M6 3b (FR-87): a port-forwarding request REQUIRES a PF-capable
    /// server at selection; without one, no feature constraint rides.
    #[test]
    fn a_port_forwarding_connect_requires_a_capable_server() {
        use veilport_frontend_api::SelectionFeature;
        use veilport_protocol::engine::EngineAgentSettings;
        let pf = |port_forwarding| EngineAgentSettings {
            port_forwarding,
            ..Default::default()
        };
        assert_eq!(
            connect_selection_modifiers(&pf(Some(true))).required_features,
            vec![SelectionFeature::PortForwarding]
        );
        for off in [Some(false), None] {
            assert_eq!(
                connect_selection_modifiers(&pf(off)),
                veilport_frontend_api::SelectionModifiers::default()
            );
        }
    }

    /// (d)+(e) through the handler: SubmitCredential lands the guarded
    /// value in the interactive store (served back through the real
    /// source's read), and GetAccount reports the interactive source
    /// with the config's writable-store facts — persistence_health
    /// absent (no session engine runs in this harness; never fabricated). GetState answers with
    /// the redaction applied (a null owner is a no-op here; the
    /// decision matrix is pinned above).
    #[test]
    fn submit_credential_and_get_account_round_trip_the_facts() {
        use veilport_frontend_api::{CredentialSourceStatus, RequestResult, SecretParam};

        let (handler, _) = handler();
        match handler
            .handle(
                &admin_ctx(),
                Request::SubmitCredential {
                    name: "session".into(),
                    value: SecretParam::new("the-value"),
                },
            )
            .unwrap()
        {
            RequestResult::Acknowledged => {}
            other => panic!("unexpected result: {other:?}"),
        }
        // The submitted value serves through the real source's read
        // path (the interactive provider the source was resolved over).
        let served = handler
            .services
            .credential_input
            .source
            .read("session")
            .expect("the submitted value serves");
        assert_eq!(served.expose(), "the-value");

        match handler.handle(&admin_ctx(), Request::GetAccount).unwrap() {
            RequestResult::Account { account } => {
                assert_eq!(
                    account.login_status,
                    veilport_frontend_api::SessionStatus::LoggedOut,
                    "no engine installed: no session exists (never fabricated)"
                );
                assert_eq!(
                    account.credential_source,
                    CredentialSourceStatus::Interactive,
                    "the default config source is interactive"
                );
                assert_eq!(account.writable_store.declared, "auto");
                assert!(!account.writable_store.priority.is_empty());
                assert_eq!(
                    account.persistence_health, None,
                    "no session engine in this harness: never fabricated"
                );
            }
            other => panic!("unexpected result: {other:?}"),
        }
        assert!(matches!(
            handler.handle(&admin_ctx(), Request::GetState).unwrap(),
            RequestResult::State { .. }
        ));
    }

    /// M6 session lane S1: an engine that could not start answers the
    /// login family with its value-free reason (CredentialBackend-
    /// Unavailable), and a running engine's worker health reaches
    /// `account --json`.
    #[test]
    fn the_session_engine_state_reaches_the_login_family_and_the_account() {
        use veilport_frontend_api::{PersistenceHealth, RequestResult, RpcErrorCode, SecretParam};

        let (handler, _) = handler();
        handler
            .services
            .session
            .mark_unavailable("no writable session store: keyring unavailable".to_owned());
        let err = handler
            .handle(
                &admin_ctx(),
                Request::BeginLogin {
                    username: SecretParam::new("u"),
                    password: SecretParam::new("p"),
                },
            )
            .unwrap_err();
        assert_eq!(err.code, RpcErrorCode::CredentialBackendUnavailable);
        assert!(
            err.message.contains("keyring unavailable"),
            "{}",
            err.message
        );

        let persistence = crate::session::SessionPersistence::start(
            std::sync::Arc::new(
                veilport_store::writable_store::ResolvedWritableStore::Memory(
                    veilport_store::writable_store::MemorySessionStore::default(),
                ),
            ),
            None,
            crate::session::PersistenceMode::NotRestartPersistent,
            crate::session::PersistenceMode::NotRestartPersistent,
            false,
        );
        handler
            .services
            .session
            .install(std::sync::Arc::clone(&persistence));
        match handler.handle(&admin_ctx(), Request::GetAccount).unwrap() {
            RequestResult::Account { account } => assert!(
                matches!(
                    account.persistence_health,
                    Some(PersistenceHealth::Unhealthy { ref reason }) if reason.contains("FR-7EA")
                ),
                "{:?}",
                account.persistence_health
            ),
            other => panic!("unexpected result: {other:?}"),
        }
        persistence.shutdown(std::time::Duration::from_secs(5));
    }

    /// S9 sec P2: the credential store is BOUNDED to the proto's
    /// documented short-name vocabulary — unbounded names × frame-sized
    /// values × no eviction was a memory-exhaustion lever against the
    /// root daemon from any socket-group peer (the M1 finding-10
    /// class). An out-of-vocabulary name is a typed InvalidParams, the
    /// store never sees it.
    #[test]
    fn submit_credential_rejects_names_outside_the_vocabulary() {
        use veilport_frontend_api::{RequestResult, SecretParam};

        let (handler, _) = handler();
        for junk in ["arbitrary-junk", "session ", "", "x".repeat(512).as_str()] {
            let err = handler
                .handle(
                    &admin_ctx(),
                    Request::SubmitCredential {
                        name: junk.into(),
                        value: SecretParam::new("v"),
                    },
                )
                .expect_err("an out-of-vocabulary name must be refused");
            assert_eq!(
                err.code,
                veilport_frontend_api::RpcErrorCode::InvalidParams,
                "name {junk:?}"
            );
        }
        // The store itself stayed empty — the bound holds at the
        // asset, not just the handler.
        assert!(
            handler.services.credentials.is_empty(),
            "refused submissions must not occupy store entries"
        );
        // The three documented names still land.
        for good in ["session", "username", "password"] {
            match handler
                .handle(
                    &admin_ctx(),
                    Request::SubmitCredential {
                        name: good.into(),
                        value: SecretParam::new("v"),
                    },
                )
                .unwrap()
            {
                RequestResult::Acknowledged => {}
                other => panic!("unexpected result for {good:?}: {other:?}"),
            }
        }
    }

    // ------------------------------------------------------------------
    // M2 S11 / T-37: the daemon-side consult seam. Red-evidence class:
    // COMPILE-RED (disclosed) — `DaemonHandler::effective_config_for`
    // did not exist on this commit's parent. The store-side behaviors
    // (authority refusal, anchors, merge semantics, the permanent
    // kill-switch floor) carry the behavioral reds in the store suite;
    // these tests pin the DAEMON's half: the consult is keyed by the
    // requesting peer's credential, per-UID isolation at the handler,
    // the typed ConfigInvalid mapping, and the floor through the seam.
    // ------------------------------------------------------------------

    /// A session context for an arbitrary peer uid (the admin fixture
    /// above is just uid 0).
    fn peer_ctx(uid: u32) -> SessionContext {
        SessionContext {
            peer: veilport_ipc::PeerCredentials {
                uid,
                gid: 1000,
                pid: None,
            },
            client: veilport_frontend_api::ClientInfo {
                name: "test".into(),
                version: "0".into(),
                surface: veilport_frontend_api::ClientSurface::Other,
            },
        }
    }

    /// A unique scratch directory for one test's overlay base (the
    /// crate's `main.rs` test idiom — the daemon keeps `tempfile` out of
    /// its dev-dependencies).
    fn temp_base(tag: &str) -> std::path::PathBuf {
        static CALL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "veilport-daemon-s11-{tag}-{}-{}",
            std::process::id(),
            CALL.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Plants one overlay document for `uid` under `base`.
    fn plant_overlay(base: &Path, uid: u32, document: &str) {
        let dir = base.join(uid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.yaml"), document).unwrap();
    }

    /// The no-overlay default at the seam: with no document for the
    /// requesting peer, the effective config IS the system document the
    /// services were built over — nothing fabricated, nothing dropped.
    #[test]
    fn effective_config_without_an_overlay_is_the_system_document() {
        let (handler, _) = handler();
        let base = temp_base("none");
        let effective = handler
            .effective_config_for(&peer_ctx(4242), &base.join("absent"))
            .expect("no overlay must consult cleanly");
        assert_eq!(
            serde_json::to_value(&effective).unwrap(),
            serde_json::to_value(SystemConfig::default()).unwrap(),
            "the effective config must be the system document, value for value"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// UID provenance + isolation at the consult point: the same handler
    /// and overlay base answer DIFFERENT effective documents for
    /// different peer credentials — each peer's overlay is keyed by the
    /// kernel-provided `ctx.peer.uid` (the consult signature carries no
    /// client-supplied uid; none exists on this wire). One peer's
    /// overlay is invisible to the other.
    #[test]
    fn effective_config_applies_the_requesting_peers_overlay_and_isolates_uids() {
        let (handler, _) = handler();
        let base = temp_base("iso");
        // uid 1000 lowers the kill switch; uid 1001 raises netshield's
        // level. Each document is only visible to its own credential.
        plant_overlay(
            &base,
            1000,
            "schema_version: 2\nfeatures:\n  kill_switch: off\n",
        );
        plant_overlay(
            &base,
            1001,
            "schema_version: 2\nfeatures:\n  netshield: malware\n",
        );

        let for_1000 = handler
            .effective_config_for(&peer_ctx(1000), &base)
            .unwrap();
        assert_eq!(
            for_1000.features.kill_switch,
            veilport_store::config::KillSwitchMode::Off,
            "uid 1000's overlay must apply"
        );
        assert_eq!(
            for_1000.features.netshield,
            veilport_store::config::NetShieldLevel::AdsTrackersMalware,
            "uid 1001's overlay must NOT leak into uid 1000's answer"
        );

        let for_1001 = handler
            .effective_config_for(&peer_ctx(1001), &base)
            .unwrap();
        assert_eq!(
            for_1001.features.netshield,
            veilport_store::config::NetShieldLevel::Malware,
            "uid 1001's overlay must apply"
        );
        assert_eq!(
            for_1001.features.kill_switch,
            veilport_store::config::KillSwitchMode::On,
            "uid 1000's overlay must NOT leak into uid 1001's answer"
        );

        // A peer with no document gets the system defaults.
        let for_4242 = handler
            .effective_config_for(&peer_ctx(4242), &base)
            .unwrap();
        assert_eq!(
            for_4242.features.kill_switch,
            veilport_store::config::KillSwitchMode::On
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The daemon-side revalidation surface (T-37): a hostile overlay —
    /// one attempting a system-authority key — is answered with the
    /// typed ConfigInvalid refusal naming the key, never a silent
    /// system-only fallback the requesting user did not author.
    #[test]
    fn effective_config_refuses_a_system_authority_overlay_with_config_invalid() {
        let (handler, _) = handler();
        let base = temp_base("refuse");
        plant_overlay(
            &base,
            1000,
            "schema_version: 2\ndaemon:\n  log_level: debug\n",
        );
        let err = handler
            .effective_config_for(&peer_ctx(1000), &base)
            .expect_err("a system-authority key must be refused at the consult");
        assert_eq!(err.code, RpcErrorCode::ConfigInvalid);
        assert!(
            err.message.contains("daemon"),
            "the refusal must name the refused key: {}",
            err.message
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The administrator floor through the seam: a daemon whose system
    /// document pins `kill_switch: permanent` hands EVERY peer a
    /// permanent kill switch, whatever the peer's overlay requests.
    #[test]
    fn effective_config_enforces_the_permanent_kill_switch_floor() {
        let mut config = SystemConfig::default();
        config.features.kill_switch = veilport_store::config::KillSwitchMode::Permanent;
        let (handler, _) = handler_with_config(config);
        let base = temp_base("floor");
        plant_overlay(
            &base,
            1000,
            "schema_version: 2\nfeatures:\n  kill_switch: off\n",
        );
        let effective = handler
            .effective_config_for(&peer_ctx(1000), &base)
            .unwrap();
        assert_eq!(
            effective.features.kill_switch,
            veilport_store::config::KillSwitchMode::Permanent,
            "the admin's permanent floor must outrank the peer's request"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    // ------------------------------------------------------------------
    // Redesign slice 4: settings, recents and pins, and the listing
    // through the handler.
    // ------------------------------------------------------------------

    fn settings_of(handler: &DaemonHandler, uid: u32, request: Request) -> UserSettingsResult {
        handler
            .handle(&peer_ctx(uid), request)
            .map(|result| match result {
                RequestResult::Settings { settings } => settings,
                other => panic!("unexpected result: {other:?}"),
            })
    }

    type UserSettingsResult = Result<veilport_frontend_api::UserSettings, RpcError>;

    fn set(patch: veilport_frontend_api::SettingsPatch) -> Request {
        Request::SetSettings { patch }
    }

    /// Set writes the caller's overlay (mode 0600), Get reads it back,
    /// another UID never sees it, and Reset removes the override.
    #[test]
    fn settings_write_the_callers_overlay_and_reset_removes_it() {
        use std::os::unix::fs::PermissionsExt;
        use veilport_frontend_api::{NetshieldLevel, SettingChange, SettingsPatch};
        let (handler, _) = handler();
        let before = handler.latest_event_seq();
        let settings = settings_of(
            &handler,
            1000,
            set(SettingsPatch {
                netshield: Some(SettingChange::Set {
                    value: NetshieldLevel::Off,
                }),
                ..SettingsPatch::default()
            }),
        )
        .expect("the set applies");
        assert_eq!(settings.features.netshield.user, Some(NetshieldLevel::Off));
        assert_eq!(settings.features.netshield.effective, NetshieldLevel::Off);
        assert_eq!(
            handler.latest_event_seq(),
            before,
            "a user's data changes are not broadcast (the bus reaches every user)"
        );
        let path = handler
            .services
            .overlay_base
            .join("1000")
            .join("config.yaml");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let read = settings_of(&handler, 1000, Request::GetSettings).unwrap();
        assert_eq!(read, settings);
        let other = settings_of(&handler, 1001, Request::GetSettings).unwrap();
        assert_eq!(other.features.netshield.user, None, "UIDs are isolated");
        assert_ne!(other.features.netshield.effective, NetshieldLevel::Off);

        // An empty patch changes nothing and publishes nothing.
        let seq = handler.latest_event_seq();
        let same = settings_of(&handler, 1000, set(SettingsPatch::default())).unwrap();
        assert_eq!(same, settings);
        assert_eq!(handler.latest_event_seq(), seq);

        let reset = settings_of(
            &handler,
            1000,
            set(SettingsPatch {
                netshield: Some(SettingChange::Reset),
                ..SettingsPatch::default()
            }),
        )
        .unwrap();
        assert_eq!(reset.features.netshield.user, None);
        assert_eq!(
            reset.features.netshield.effective,
            other.features.netshield.effective
        );
    }

    /// The kill switch is host-wide: a user cannot set it.
    #[test]
    fn settings_refuse_the_host_wide_kill_switch() {
        use veilport_frontend_api::{KillSwitchMode, SettingChange, SettingsPatch};
        let (handler, _) = handler();
        let error = settings_of(
            &handler,
            1000,
            set(SettingsPatch {
                kill_switch: Some(SettingChange::Set {
                    value: KillSwitchMode::Off,
                }),
                ..SettingsPatch::default()
            }),
        )
        .unwrap_err();
        assert_eq!(error.code, RpcErrorCode::PermissionDenied);
        assert!(
            !handler
                .services
                .overlay_base
                .join("1000")
                .join("config.yaml")
                .exists(),
            "a refused patch writes nothing"
        );
        let settings = settings_of(&handler, 1000, Request::GetSettings).unwrap();
        assert!(settings.features.kill_switch.locked.is_some());
    }

    /// A stored overlay that fails the hardened load refuses
    /// ConfigInvalid on read and write, and the write never replaces it.
    #[test]
    fn a_corrupt_overlay_refuses_and_is_never_overwritten() {
        use veilport_frontend_api::{SettingChange, SettingsPatch};
        let (handler, _) = handler();
        let path = handler
            .services
            .overlay_base
            .join("1000")
            .join("config.yaml");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"features: [not, a, map\n").unwrap();
        let error = settings_of(&handler, 1000, Request::GetSettings).unwrap_err();
        assert_eq!(error.code, RpcErrorCode::ConfigInvalid);
        let error = settings_of(
            &handler,
            1000,
            set(SettingsPatch {
                vpn_accelerator: Some(SettingChange::Set { value: false }),
                ..SettingsPatch::default()
            }),
        )
        .unwrap_err();
        assert_eq!(error.code, RpcErrorCode::ConfigInvalid);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"features: [not, a, map\n",
            "the corrupt document is left for the user to inspect"
        );
    }

    /// Connect's agent request is composed over the caller's effective
    /// configuration: their overlay applies to them and nobody else.
    #[test]
    fn connect_composes_over_the_callers_overlay() {
        use veilport_frontend_api::{NetshieldLevel, SettingChange, SettingsPatch};
        use veilport_protocol::engine::EngineNetshield;
        let (handler, _) = handler();
        settings_of(
            &handler,
            1000,
            set(SettingsPatch {
                netshield: Some(SettingChange::Set {
                    value: NetshieldLevel::Off,
                }),
                ..SettingsPatch::default()
            }),
        )
        .unwrap();
        let agent = |uid: u32| {
            let config = handler
                .effective_config_for(&peer_ctx(uid), &handler.services.overlay_base)
                .unwrap();
            handler.effective_agent_settings(&config, None).unwrap()
        };
        assert_eq!(agent(1000).netshield_level, Some(EngineNetshield::None));
        assert_eq!(
            agent(1001).netshield_level,
            Some(EngineNetshield::AdsAndMalwareFilter)
        );
    }

    /// Pins are per UID; pinning twice and unpinning an absent target
    /// change nothing. Nothing is published: the event bus reaches every
    /// local user, and its timing alone would tell them when this user
    /// pinned something.
    #[test]
    fn pins_are_per_user_and_idempotent() {
        use veilport_frontend_api::ConnectTarget;
        let (handler, _) = handler();
        let lists =
            |uid: u32, request: Request| match handler.handle(&peer_ctx(uid), request).unwrap() {
                RequestResult::UserLists { lists } => lists,
                other => panic!("unexpected result: {other:?}"),
            };
        let target = ConnectTarget::Country {
            country: "CH".into(),
        };
        let empty = lists(1000, Request::ListRecents);
        assert!(empty.recents.is_empty() && empty.pinned.is_empty());

        let seq = handler.latest_event_seq();
        let pinned = lists(
            1000,
            Request::Pin {
                target: target.clone(),
            },
        );
        assert_eq!(pinned.pinned, vec![target.clone()]);
        let after_pin = handler.latest_event_seq();
        assert_eq!(after_pin, seq, "a pin is not broadcast");
        let again = lists(
            1000,
            Request::Pin {
                target: target.clone(),
            },
        );
        assert_eq!(again.pinned, vec![target.clone()]);
        assert_eq!(handler.latest_event_seq(), after_pin, "no change, no event");

        assert!(lists(1001, Request::ListRecents).pinned.is_empty());
        let unpinned = lists(
            1000,
            Request::Unpin {
                target: target.clone(),
            },
        );
        assert!(unpinned.pinned.is_empty());
        let seq = handler.latest_event_seq();
        lists(1000, Request::Unpin { target });
        assert_eq!(handler.latest_event_seq(), seq);
    }

    /// Port forwarding opens an inbound port on the host's shared
    /// tunnel: under the administrator's `features.port_forwarding:
    /// false` no user can turn it on (reported locked, refused, and an
    /// overlay written before cannot re-enable it at connect).
    #[test]
    fn settings_keep_the_administrators_port_forwarding_ceiling() {
        use veilport_frontend_api::{SettingChange, SettingLock, SettingsPatch};
        let (handler, _) = handler();
        let settings = settings_of(&handler, 1001, Request::GetSettings).unwrap();
        assert_eq!(
            settings.features.port_forwarding.locked,
            Some(SettingLock::AdministratorCeiling)
        );
        let error = settings_of(
            &handler,
            1001,
            set(SettingsPatch {
                port_forwarding: Some(SettingChange::Set { value: true }),
                ..SettingsPatch::default()
            }),
        )
        .unwrap_err();
        assert_eq!(error.code, RpcErrorCode::PermissionDenied);
        // Turning it off stays allowed.
        settings_of(
            &handler,
            1001,
            set(SettingsPatch {
                port_forwarding: Some(SettingChange::Set { value: false }),
                ..SettingsPatch::default()
            }),
        )
        .expect("lowering is allowed");

        // An overlay stored before (or by hand) cannot raise it.
        let base = temp_base("pf-ceiling");
        plant_overlay(
            &base,
            1001,
            "schema_version: 2\nfeatures:\n  port_forwarding: true\n",
        );
        let config = handler
            .effective_config_for(&peer_ctx(1001), &base)
            .unwrap();
        assert!(!config.features.port_forwarding);
        assert_eq!(
            handler
                .effective_agent_settings(&config, None)
                .unwrap()
                .port_forwarding,
            Some(false),
            "the connect request carries no port forwarding"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Under the administrator's allowance, turning port forwarding on
    /// checks the plan up front: a free plan is refused at SetSettings
    /// (EntitlementMissing) instead of breaking every later connect.
    #[test]
    fn settings_refuse_port_forwarding_the_plan_does_not_include() {
        use crate::selection::tests::FakeEntitlements;
        use veilport_frontend_api::{SettingChange, SettingsPatch};
        let allowing = || {
            let mut config = SystemConfig::default();
            config.features.port_forwarding = true;
            config
        };
        let turn_on = || {
            set(SettingsPatch {
                port_forwarding: Some(SettingChange::Set { value: true }),
                ..SettingsPatch::default()
            })
        };
        let (handler, _) = handler_with_config(allowing());
        handler
            .services
            .selection
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let error = settings_of(&handler, 1000, turn_on()).unwrap_err();
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        assert!(
            !handler
                .services
                .overlay_base
                .join("1000")
                .join("config.yaml")
                .exists(),
            "a refused patch writes nothing"
        );

        let (handler, _) = handler_with_config(allowing());
        handler
            .services
            .selection
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let settings = settings_of(&handler, 1000, turn_on()).expect("a paid plan may");
        assert_eq!(settings.features.port_forwarding.user, Some(true));
        assert_eq!(settings.features.port_forwarding.locked, None);
    }

    /// The recents record rides the connection: nothing at accept, the
    /// target once the connection first reaches Connected, and not
    /// again after an engine-internal reconnect.
    #[test]
    fn a_connect_becomes_a_recent_only_once_it_connects() {
        use veilport_frontend_api::{ConnectTarget, ConnectedServer};
        let (handler, _) = handler();
        let recents = |uid: u32| match handler
            .handle(&peer_ctx(uid), Request::ListRecents)
            .unwrap()
        {
            RequestResult::UserLists { lists } => lists.recents,
            other => panic!("unexpected result: {other:?}"),
        };
        let target = ConnectTarget::Country {
            country: "JP".into(),
        };
        let server = ConnectedServer {
            id: "id-JP#1".into(),
            name: "JP#1".into(),
            entry_country: "JP".into(),
            exit_country: "JP".into(),
            city: None,
            tier: 2,
        };
        let meta = handler.connection_meta(1000, &target, server.clone(), 100);
        assert!(
            recents(1000).is_empty(),
            "an accepted connect is not a recent"
        );
        meta.observe(false, 101);
        assert!(
            recents(1000).is_empty(),
            "nor is a connect that is still trying"
        );
        meta.observe(true, 105);
        let listed = recents(1000);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].target, target);
        assert_eq!(listed[0].server.as_ref(), Some(&server));
        assert!(recents(1001).is_empty(), "the owner's list only");
        meta.observe(false, 110);
        meta.observe(true, 120);
        assert_eq!(recents(1000).len(), 1);
    }

    /// The listing through the handler: a first-boot daemon (no cached
    /// catalog) answers an empty page, and a bad country refuses typed.
    #[test]
    fn list_servers_serves_through_the_handler() {
        use veilport_frontend_api::ServerFilter;
        let (handler, _) = handler();
        match handler
            .handle(
                &peer_ctx(1000),
                Request::ListServers {
                    filter: ServerFilter::default(),
                    offset: 0,
                    revision: None,
                    fastest: false,
                },
            )
            .unwrap()
        {
            RequestResult::ServerPage { page } => {
                assert!(page.rows.is_empty());
                assert!(page.revision.is_none());
            }
            other => panic!("unexpected result: {other:?}"),
        }
        let error = handler
            .handle(
                &peer_ctx(1000),
                Request::ListServers {
                    filter: ServerFilter {
                        country: Some("Switzerland".into()),
                        ..ServerFilter::default()
                    },
                    offset: 0,
                    revision: None,
                    fastest: false,
                },
            )
            .unwrap_err();
        assert_eq!(error.code, RpcErrorCode::InvalidParams);
    }
}

#[cfg(test)]
mod bind_location_tests {
    use super::*;
    use std::path::{Path, PathBuf};

    /// Codex PR review finding 4 (P2): the documented `daemon.socket_path`
    /// config value was accepted and validated but never applied — binding
    /// always used ConfigPaths/--socket-dir. Precedence under test:
    /// CLI --socket-dir > config daemon.socket_path > default location.
    #[test]
    fn socket_bind_location_precedence() {
        let default_dir = Path::new("/run/veilport");
        let default_name = "veilport.sock";

        // CLI flag wins over everything, including the config value.
        assert_eq!(
            resolve_bind_location(
                Some(Path::new("/run/test-cli")),
                Some("/custom/daemon.sock"),
                default_dir,
                default_name,
            ),
            (PathBuf::from("/run/test-cli"), "veilport.sock".to_owned())
        );

        // Config value wins over the default when no CLI flag is given.
        assert_eq!(
            resolve_bind_location(None, Some("/var/run/alt.sock"), default_dir, default_name),
            (PathBuf::from("/var/run"), "alt.sock".to_owned())
        );

        // Bare name: relative to the working directory, not the default dir.
        assert_eq!(
            resolve_bind_location(None, Some("relative.sock"), default_dir, default_name),
            (PathBuf::from("."), "relative.sock".to_owned())
        );

        // Nothing configured: the documented default.
        assert_eq!(
            resolve_bind_location(None, None, default_dir, default_name),
            (PathBuf::from("/run/veilport"), "veilport.sock".to_owned())
        );
    }
}

/// The automatic-refresh driver suite (the Codex PR#4 P1): the loop
/// that services the scheduler's AUTOMATIC door — construction alone
/// never fetched a window.
#[cfg(test)]
mod driver_tests {
    use super::*;
    use crate::services::testkit::FakeCatalog;
    use veilport_api::CatalogFetch;
    use veilport_store::config::SystemConfig;
    use veilport_store::paths::ConfigPaths;

    /// A first-boot scheduler over the hermetic root with a counting,
    /// always-`NotModified` adapter installed. Returns the services
    /// and a shared event log the adapter and the sleep seam both
    /// append to — the driver's ordering observable (`fetch` entries
    /// vs `sleep` entries, in arrival order).
    fn driven_first_boot() -> (Arc<DaemonServices>, Arc<std::sync::Mutex<Vec<String>>>) {
        static DRIVER_CALL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "veilport-daemon-driver-{}-{}",
            std::process::id(),
            DRIVER_CALL.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = ConfigPaths::rooted(&dir);
        let services = Arc::new(
            DaemonServices::build_with_trust_root(Arc::new(SystemConfig::default()), &paths, &dir)
                .expect("first-boot services construct"),
        );
        let events: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let sink = Arc::clone(&events);
        services
            .catalog
            .install(Arc::new(FakeCatalog::always(move || {
                sink.lock()
                    .expect("driver event log")
                    .push("fetch".to_owned());
                Ok(CatalogFetch::NotModified)
            })));
        (services, events)
    }

    /// The bootstrap window is serviced AUTOMATICALLY: a first-boot
    /// scheduler (next_due `None` — never fetched, FR-13F) must be
    /// fetched by the driver without any manual `ServersRefresh`, and
    /// the driver must then WAIT for the next window (a capped slice)
    /// rather than spin — the stop flag ends it mid-wait.
    #[test]
    fn the_driver_services_the_bootstrap_window_then_waits_for_the_next_one() {
        let (services, events) = driven_first_boot();
        let stop = Arc::new(AtomicBool::new(false));

        // The sleep seam: record every requested slice; the FIRST one
        // (the wait for the next window) also raises the stop flag —
        // the driver must exit from inside a wait.
        let stop_flag = Arc::clone(&stop);
        let log_sink = Arc::clone(&events);
        let mut first_wait = true;
        let sleep_for = move |slice: std::time::Duration| {
            assert!(
                slice <= DRIVER_STOP_POLL_SLICE,
                "every requested slice is stop-poll capped: {slice:?}"
            );
            log_sink
                .lock()
                .expect("driver event log")
                .push(format!("sleep:{}ms", slice.as_millis()));
            if std::mem::take(&mut first_wait) {
                stop_flag.store(true, Ordering::SeqCst);
            }
        };

        automatic_refresh_driver(&services.scheduler, &stop, || 1_771_000_000, sleep_for);

        let log = events.lock().expect("driver event log").clone();
        assert!(
            log.first().is_some_and(|entry| entry == "fetch"),
            "the bootstrap window must be fetched BEFORE any waiting (the \
             finding's core: construction alone services nothing): {log:?}"
        );
        assert!(
            log.iter().any(|entry| entry.starts_with("sleep:")),
            "after the bootstrap fetch the driver must WAIT for the next \
             window (no hot loop around the refresh door): {log:?}"
        );
        // And the scheduler's window advanced: the next due is the
        // three-hour floor out (or further), never still-open.
        let due = services
            .scheduler
            .next_due_unix()
            .expect("a completed refresh arms the next window");
        assert!(due > 1_771_000_000, "the next window must be in the future");
    }

    /// Codex PR#4 round 2 (P2): the wait is RE-DERIVED from the wall
    /// clock after every sleep slice — a forward clock correction must
    /// wake an already-due refresh instead of sleeping out the
    /// originally computed duration (the pre-fix inner loop consumed a
    /// one-shot `remaining` to zero, blind to the clock).
    #[test]
    fn the_driver_wakes_when_the_wall_clock_jumps_past_the_deadline() {
        use std::sync::atomic::AtomicU64;
        use veilport_core::scheduler::{Clock, FetchOutcome, Scheduler, SchedulerConfig};
        use veilport_store::deadlines::{DeadlineStore, SchedulerDeadlines};

        struct SharedWall(Arc<AtomicU64>);
        impl Clock for SharedWall {
            fn now_unix(&self) -> u64 {
                self.0.load(Ordering::SeqCst)
            }
            fn monotonic_ms(&self) -> u64 {
                0
            }
        }

        let t0 = 1_771_000_000u64;
        // Beyond the crash-re-derivation floor (last_request + 3h):
        // the seeded next_eligible must DOMINATE, or the floor governs
        // the wait instead of the jump target.
        let far_future = t0 + 10_800 + 600;
        let wall = Arc::new(AtomicU64::new(t0));
        static DRIVER_CALL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "veilport-daemon-clockjump-{}-{}",
            std::process::id(),
            DRIVER_CALL.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fetches = Arc::new(AtomicU64::new(0));
        let fetch_counter = Arc::clone(&fetches);
        let fetch = Arc::new(move |_etag: Option<&str>| {
            fetch_counter.fetch_add(1, Ordering::SeqCst);
            Ok::<_, veilport_core::scheduler::FetchFailure>(FetchOutcome::NotModified)
        });
        let scheduler = Scheduler::new(
            SchedulerConfig::new(10_800, 0, true).expect("valid config"),
            Arc::new(SharedWall(Arc::clone(&wall))),
            fetch,
            DeadlineStore::new(dir.join("deadlines.json")),
            SchedulerDeadlines {
                last_request_unix: Some(t0),
                last_success_unix: Some(t0),
                next_eligible_unix: Some(far_future),
                ..SchedulerDeadlines::default()
            },
            None,
        );
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let wall_for_sleep = Arc::clone(&wall);
        let mut sleeps = 0u32;
        let sleep_for = move |_slice: std::time::Duration| {
            sleeps += 1;
            if sleeps == 1 {
                // The clock corrects forward PAST the deadline while
                // the very first slice "runs" (suspend/resume or NTP).
                wall_for_sleep.store(far_future + 1, Ordering::SeqCst);
            } else {
                // The post-fetch wait: end the driver.
                stop_flag.store(true, Ordering::SeqCst);
            }
        };

        automatic_refresh_driver(&scheduler, &stop, || wall.load(Ordering::SeqCst), sleep_for);

        assert_eq!(
            fetches.load(Ordering::SeqCst),
            1,
            "the forward clock jump must wake the driver to service the now-due window"
        );
        assert!(
            sleeps <= 2,
            "the wait must re-derive from the wall clock, not consume the one-shot duration \
             ({sleeps} slices)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The ordering pin: when the window is NOT due, the driver waits
    /// first and fetches nothing — the automatic door can never jump
    /// its own deadline (FR-12's floor is the scheduler's to enforce;
    /// the driver must not route around it).
    #[test]
    fn the_driver_never_fetches_before_its_window_opens() {
        let (services, events) = driven_first_boot();
        // A manual bootstrap refresh makes the next window ~3 h out on
        // the REAL clock the scheduler used.
        use veilport_core::scheduler::ManualOutcome;
        assert!(matches!(
            services.scheduler.refresh_manual(None),
            ManualOutcome::Refreshed(_)
        ));
        let fetched_before = events
            .lock()
            .expect("driver event log")
            .iter()
            .filter(|entry| *entry == "fetch")
            .count();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let mut first_wait = true;
        let sleep_for = move |_slice: std::time::Duration| {
            if std::mem::take(&mut first_wait) {
                stop_flag.store(true, Ordering::SeqCst);
            }
        };
        // The scheduler's deadlines ride the real clock; now must read
        // the same one or every window looks due. A snapshot reading
        // stays before the armed window — the not-due arm under test.
        let base = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("the wall clock is past the epoch")
            .as_secs();
        automatic_refresh_driver(&services.scheduler, &stop, || base, sleep_for);

        let fetched_after = events
            .lock()
            .expect("driver event log")
            .iter()
            .filter(|entry| *entry == "fetch")
            .count();
        assert_eq!(
            fetched_before, fetched_after,
            "a not-yet-due window must not be fetched — the driver waits"
        );
    }
}
