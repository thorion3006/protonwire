//! Shared unprivileged client SDK (PRD FR-127C/D, ADR-0001).
//!
//! Every first-party client (CLI, TUI, GUI) talks to the daemon exclusively
//! through this crate. It provides typed requests, event subscriptions with
//! missed-event detection, automatic full-state resynchronization, and a
//! stable error surface that maps onto the PRD 9.8 exit codes.
//!
//! This crate must never link ProTUN, Muon, `veilport-core`, the network
//! adapters, or secure storage — `cargo xtask dep-graph` enforces that.

use std::path::{Path, PathBuf};

use veilport_frontend_api::cli::CliErrorCode;
use veilport_frontend_api::{
    ClientInfo, ClientSurface, ConnectModifiers, ConnectTarget, DaemonState, EVENT_SEQ_RESYNC_NOW,
    EventEnvelope, Request, RequestResult, RpcError, RpcErrorCode,
};
use veilport_ipc::{ConnectError, IpcClient, RequestError, SecurityChecks};

pub mod bridge;
#[cfg(feature = "tokio")]
pub mod bridge_tokio;
pub mod legacy;

/// Re-export so clients never need a direct veilport-ipc dependency.
pub use veilport_ipc::SecurityChecks as IpcSecurityChecks;

/// Default production socket path (PRD 6.3).
pub const DEFAULT_SOCKET_PATH: &str = "/run/veilport/veilport.sock";

/// Environment variable overriding the daemon socket path.
pub const SOCKET_ENV: &str = "VEILPORT_SOCKET";

/// Environment variable that disables the root-socket trust checks for
/// development sockets. Honored **only in debug builds**; release builds
/// always perform the full checks.
pub const DEV_UNSAFE_SOCKET_ENV: &str = "VEILPORT_DEV_UNSAFE_SOCKET";

/// Errors surfaced to clients.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The daemon could not be reached.
    #[error("daemon unavailable: {0}")]
    DaemonUnavailable(#[from] ConnectError),
    /// The daemon returned a structured RPC error.
    #[error(transparent)]
    Rpc(RpcError),
    /// A local I/O failure on the client socket.
    #[error("connection to daemon failed: {0}")]
    Io(#[from] std::io::Error),
}

impl ClientError {
    /// The PRD 9.8 exit code for this error.
    pub fn exit_code(&self) -> u8 {
        match self {
            ClientError::DaemonUnavailable(_) => 13,
            ClientError::Rpc(rpc) => rpc_exit_code(rpc.code),
            ClientError::Io(_) => 13,
        }
    }

    /// The stable CLI error code for this error (PRD FR-127P). It sits
    /// next to [`ClientError::exit_code`] so the code table and the exit
    /// table are read and changed together.
    pub fn error_code(&self) -> CliErrorCode {
        match self {
            ClientError::DaemonUnavailable(_) | ClientError::Io(_) => {
                CliErrorCode::DaemonUnavailable
            }
            ClientError::Rpc(rpc) => CliErrorCode::from(rpc.code),
        }
    }
}

/// Maps RPC codes onto the PRD 9.8 exit-code table.
pub fn rpc_exit_code(code: RpcErrorCode) -> u8 {
    use RpcErrorCode as C;
    match code {
        C::NotImplemented | C::UnsupportedProtocol | C::DaemonBusy | C::Internal => 1,
        C::InvalidParams => 2,
        C::PermissionDenied => 14,
        C::NotAuthenticated => 3,
        C::EntitlementMissing => 4,
        C::NoEligibleServer => 5,
        C::NetworkUnavailable => 6,
        C::TunnelFailed => 7,
        C::KillSwitchFailed => 8,
        C::DnsConfigFailed => 9,
        C::FirewallFailed => 10,
        C::SplitTunnelFailed => 11,
        C::PortForwardingFailed => 12,
        C::ConfigInvalid => 15,
        C::CredentialBackendUnavailable => 16,
        C::SecureCoreUnavailable => 17,
        C::ProtocolUnavailable => 18,
        // M2 S2 additions: PRD 9.8 has no dedicated slots for the
        // auth/refresh failure modes, so they map to the general error
        // until the S9 client surface assigns any it owns; persistence
        // unhealthy IS the credential-backend slot's semantics.
        C::UpstreamCapabilityBlocked
        | C::UnsupportedChallenge
        | C::ConfirmationRequired
        | C::RateLimited => 1,
        C::CredentialPersistenceUnhealthy => 16,
    }
}

/// What the SDK hands to a client's event loop.
#[derive(Debug)]
pub enum ClientEvent {
    /// A daemon event, in order and gap-free since the last delivery.
    Event(EventEnvelope),
    /// Events were missed (daemon restart or slow consumer); a fresh
    /// full-state snapshot was fetched and is included. The daemon's
    /// reserved overflow marker — a burst that ended on a drop while this
    /// client lagged (X4) — surfaces here too, with no gap event involved.
    Resynchronized {
        /// The state after resynchronization.
        state: DaemonState,
        /// First sequence number after the gap.
        resumed_at_seq: u64,
    },
}

/// How many times [`VeilportClient::servers_list`] restarts a paged read
/// when the catalog revision changes under it.
pub const SERVERS_LIST_MAX_RESTARTS: usize = 3;

/// The cached server catalog as served by
/// [`VeilportClient::servers_list`] (FR-10: the raw upstream body
/// byte-for-byte, never rewritten). Every field is `None` when nothing
/// is cached yet — the daemon never fabricates a catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServersSnapshot {
    /// The cached revision's `ETag`, for diagnostics.
    pub etag: Option<String>,
    /// When this revision was fetched (Unix seconds).
    pub fetched_unix: Option<u64>,
    /// The raw catalog JSON body, byte-for-byte as cached.
    pub body: Option<String>,
}

/// A connected client session with the daemon.
pub struct VeilportClient {
    ipc: IpcClient,
    /// The cursor: the seq of the last event actually DELIVERED to the
    /// client's stream (or, after a resync, the seq the snapshot covers).
    /// `None` until the first delivery — the hello stamp is NOT a
    /// delivery, so it never seeds this (S14, FR-127D: the session
    /// subscribes before the stamp is read, and events buffered in that
    /// window sit at or below the stamp; a stamp-seeded cursor classified
    /// them stale and silently dropped them).
    last_seq: Option<u64>,
    /// The hello ack's `latest_event_seq` — the daemon's newest seq at
    /// handshake time. Not a delivery; it is the FLOOR for gap detection
    /// until the first delivery initializes the cursor: a first forwarded
    /// seq already beyond `stamp + 1` means events between the stamp and
    /// it were lost before this client subscribed, which is the same
    /// miss the stamp exists to detect.
    hello_seq: u64,
    surface: ClientSurface,
    name: &'static str,
    version: &'static str,
}

/// Maps an IPC transport failure onto the client error surface: a broken
/// or unresponsive daemon connection is exit 13 (PRD 9.8), with a
/// reconnect instruction, not a generic exit 1.
fn transport_failure(message: String) -> ClientError {
    ClientError::Io(std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        message,
    ))
}

/// The M2 SDK surface's shared mapping: a request-level failure is
/// either the daemon's structured RPC refusal (surfaced verbatim) or a
/// transport failure (exit 13).
fn map_request_error(error: RequestError) -> ClientError {
    match error {
        RequestError::Rpc(rpc) => ClientError::Rpc(rpc),
        RequestError::Transport(message) => transport_failure(message),
    }
}

/// The M2 SDK surface's shared "the daemon answered the wrong shape"
/// refusal — the SDK's method contracts are typed; a mismatched reply
/// is an internal daemon error, never a guess.
fn unexpected_result(what: &str, result: RequestResult) -> ClientError {
    ClientError::Rpc(RpcError::new(
        RpcErrorCode::Internal,
        format!("unexpected {what} result: {result:?}"),
    ))
}

impl VeilportClient {
    /// Connects with production defaults: the socket from
    /// [`resolve_socket_from_env`] (`VEILPORT_SOCKET`, the deprecated
    /// [`legacy::LEGACY_SOCKET_ENV`], or [`DEFAULT_SOCKET_PATH`]), with strict trust
    /// checks.
    ///
    /// [`DEV_UNSAFE_SOCKET_ENV`] relaxes the trust checks only in debug
    /// builds (`cfg!(debug_assertions)`); release builds always verify the
    /// root-owned socket and root daemon peer. Tests and tooling that need
    /// the relaxation in release builds pass
    /// [`IpcSecurityChecks::dev_unchecked()`] explicitly via
    /// [`VeilportClient::connect_to`].
    pub fn connect_default(surface: ClientSurface) -> Result<Self, ClientError> {
        connect_with_socket_override(None, surface)
    }

    /// Connects to an explicit socket with explicit checks (tests, tooling).
    pub fn connect_to(
        path: &Path,
        surface: ClientSurface,
        checks: SecurityChecks,
    ) -> Result<Self, ClientError> {
        let (name, version) = client_identity();
        let info = ClientInfo {
            name: name.into(),
            version: version.into(),
            surface,
        };
        let ipc = IpcClient::connect(path, &info, checks)?;
        // S14 (FR-127D): the cursor does NOT seed from the ack stamp.
        // The daemon's session subscribes to the event bus BEFORE the
        // stamp is read, so events buffered in that window are forwarded
        // at or below the stamp — a stamp-seeded cursor classified them
        // stale on arrival and silently dropped them. Deliver-then-
        // advance instead: the cursor stays uninitialized until the first
        // delivery; the stamp is kept only as the gap-detection floor
        // (see [`VeilportClient::next_event`]).
        let hello_seq = ipc.hello().latest_event_seq;
        Ok(Self {
            ipc,
            last_seq: None,
            hello_seq,
            surface,
            name,
            version,
        })
    }

    /// Which client surface this session identifies as.
    pub fn surface(&self) -> ClientSurface {
        self.surface
    }

    /// Daemon version from the handshake.
    pub fn daemon_version(&self) -> &str {
        &self.ipc.hello().daemon_version
    }

    /// Overrides the request timeout (tests use short values).
    pub fn set_request_timeout(&mut self, timeout: std::time::Duration) {
        self.ipc.set_timeout(timeout);
    }

    /// Liveness probe.
    pub fn ping(&mut self) -> Result<String, ClientError> {
        match self.ipc.request(Request::Ping {
            nonce: "ping".into(),
        }) {
            Ok(RequestResult::Pong { nonce }) => Ok(nonce),
            Ok(other) => Err(ClientError::Rpc(RpcError::new(
                RpcErrorCode::Internal,
                format!("unexpected ping result: {other:?}"),
            ))),
            Err(RequestError::Rpc(rpc)) => Err(ClientError::Rpc(rpc)),
            Err(RequestError::Transport(message)) => Err(transport_failure(message)),
        }
    }

    /// Full-state snapshot.
    pub fn state(&mut self) -> Result<DaemonState, ClientError> {
        match self.ipc.request(Request::GetState) {
            Ok(RequestResult::State { state }) => Ok(state),
            Ok(other) => Err(ClientError::Rpc(RpcError::new(
                RpcErrorCode::Internal,
                format!("unexpected state result: {other:?}"),
            ))),
            Err(RequestError::Rpc(rpc)) => Err(ClientError::Rpc(rpc)),
            Err(RequestError::Transport(message)) => Err(transport_failure(message)),
        }
    }

    /// Requests a connection with the configured feature defaults.
    pub fn connect_vpn(&mut self, target: ConnectTarget) -> Result<(), ClientError> {
        self.ack(Request::Connect {
            target,
            modifiers: None,
        })
    }

    /// Requests a connection with per-connection feature overrides
    /// (M6 slice 2: PRD 9.3's `--netshield` / `--nat` /
    /// `--vpn-accelerator`). The daemon validates the EFFECTIVE set
    /// against T-18's incompatibility rules and refuses typed — the
    /// modifier never silently changes another knob. An all-`None`
    /// set is no override: it is sent as absent.
    pub fn connect_vpn_with_modifiers(
        &mut self,
        target: ConnectTarget,
        modifiers: ConnectModifiers,
    ) -> Result<(), ClientError> {
        self.ack(Request::Connect {
            target,
            modifiers: (!modifiers.is_empty()).then_some(modifiers),
        })
    }

    /// Changes the active connection's features mid-session (M6 S4):
    /// each set knob overrides the connection's LIVE value, the daemon
    /// re-validates the whole set (T-18) and refuses typed, and only
    /// the connection's owner may change it.
    pub fn update_features(&mut self, modifiers: ConnectModifiers) -> Result<(), ClientError> {
        self.ack(Request::UpdateFeatures { modifiers })
    }

    /// Requests a disconnect (Milestone 4 implements it server-side).
    pub fn disconnect_vpn(&mut self) -> Result<(), ClientError> {
        self.ack(Request::Disconnect)
    }

    /// Requests a daemon shutdown. The daemon serves this only to
    /// administrator (UID 0) peers; other callers receive a
    /// `PermissionDenied` RPC error.
    pub fn shutdown_daemon(&mut self) -> Result<(), ClientError> {
        self.ack(Request::Shutdown)
    }

    // --- The M2 servers/account/credential surface (S9's wire family,
    // exposed through the SDK — the one client surface every first-party
    // frontend consumes) ---------------------------------------------

    /// Serves the cached server catalog (FR-9/FR-10): the revision the
    /// daemon reads strictly from its cache — no upstream request, no
    /// fabrication; every field `None` when nothing is cached yet.
    ///
    /// The body arrives in pages (it exceeds one IPC frame); this
    /// reassembles them. A page from a different revision (a refresh
    /// landed mid-read) restarts the read, at most
    /// [`SERVERS_LIST_MAX_RESTARTS`] times.
    pub fn servers_list(&mut self) -> Result<ServersSnapshot, ClientError> {
        let protocol = |detail: &str| {
            ClientError::Rpc(RpcError::new(
                RpcErrorCode::Internal,
                format!("servers list paging: {detail}"),
            ))
        };
        'restart: for _ in 0..SERVERS_LIST_MAX_RESTARTS {
            let mut body = String::new();
            let mut revision: Option<(Option<String>, Option<u64>)> = None;
            loop {
                let offset = u64::try_from(body.len()).map_err(|_| protocol("offset overflow"))?;
                let (etag, fetched_unix, page, body_len) = match self
                    .ipc
                    .request(Request::ServersList { offset })
                {
                    Ok(RequestResult::Servers {
                        etag,
                        fetched_unix,
                        body,
                        body_len,
                    }) => (etag, fetched_unix, body, body_len),
                    Ok(other) => return Err(unexpected_result("servers list", other)),
                    Err(error) => {
                        let error = map_request_error(error);
                        // A refresh landing between pages can leave this
                        // offset past the new body's end or inside a
                        // character: the daemon refuses it, and the read
                        // restarts like any other revision change.
                        if offset > 0
                            && matches!(&error, ClientError::Rpc(rpc) if rpc.code == RpcErrorCode::InvalidParams)
                        {
                            continue 'restart;
                        }
                        return Err(error);
                    }
                };
                let this = (etag.clone(), fetched_unix);
                match &revision {
                    None => revision = Some(this),
                    Some(first) if *first != this => continue 'restart,
                    Some(_) => {}
                }
                let (Some(page), Some(total)) = (page, body_len) else {
                    if offset == 0 {
                        // Nothing cached.
                        return Ok(ServersSnapshot {
                            etag,
                            fetched_unix,
                            body: None,
                        });
                    }
                    continue 'restart; // the cache vanished mid-read
                };
                if page.is_empty() && offset < total {
                    return Err(protocol("an empty page before the end"));
                }
                body.push_str(&page);
                let read = u64::try_from(body.len()).map_err(|_| protocol("length overflow"))?;
                if read > total {
                    return Err(protocol("pages exceed the announced length"));
                }
                if read == total {
                    return Ok(ServersSnapshot {
                        etag,
                        fetched_unix,
                        body: Some(body),
                    });
                }
            }
        }
        Err(protocol(
            "the catalog changed on every attempt; retry once the refresh settles",
        ))
    }

    /// Refreshes the server catalog through the single-flight scheduler
    /// (FR-11/FR-13I). An early refresh is refused with
    /// [`RpcErrorCode::ConfirmationRequired`]; the caller surfaces the
    /// carried warning and replays the single-use
    /// `confirmation_token` (see
    /// `veilport_frontend_api::ConfirmationRequirement::from_error`).
    /// An active suppression refuses even a confirmed request (ER-16).
    pub fn servers_refresh(
        &mut self,
        confirmation_token: Option<&str>,
    ) -> Result<veilport_frontend_api::ServersRefreshReport, ClientError> {
        match self.ipc.request(Request::ServersRefresh {
            confirmation_token: confirmation_token.map(str::to_owned),
        }) {
            Ok(RequestResult::ServersRefreshed { report }) => Ok(report),
            Ok(other) => Err(unexpected_result("servers refresh", other)),
            Err(error) => Err(map_request_error(error)),
        }
    }

    /// Begins SRP username/password login (PRD 7.1). The daemon
    /// refuses with `InvalidParams` when a session or pending
    /// second-factor challenge already exists.
    pub fn begin_login(
        &mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<veilport_frontend_api::LoginOutcome, ClientError> {
        self.login_step(Request::BeginLogin {
            username: veilport_frontend_api::SecretParam::new(username),
            password: veilport_frontend_api::SecretParam::new(password),
        })
    }

    /// Continues a login paused at the 2FA step with a TOTP code.
    pub fn submit_two_factor(
        &mut self,
        code: impl Into<String>,
    ) -> Result<veilport_frontend_api::LoginOutcome, ClientError> {
        self.login_step(Request::SubmitTwoFactor {
            code: veilport_frontend_api::SecretParam::new(code),
        })
    }

    /// Continues a login paused at the 2FA step with an assembled
    /// WebAuthn/FIDO2 assertion (base64 fields as on the wire).
    pub fn submit_fido_payload(
        &mut self,
        client_data: impl Into<String>,
        authenticator_data: impl Into<String>,
        signature: impl Into<String>,
        credential_id: Vec<u8>,
    ) -> Result<veilport_frontend_api::LoginOutcome, ClientError> {
        self.login_step(Request::SubmitFidoPayload {
            client_data: veilport_frontend_api::SecretParam::new(client_data),
            authenticator_data: veilport_frontend_api::SecretParam::new(authenticator_data),
            signature: veilport_frontend_api::SecretParam::new(signature),
            credential_id,
        })
    }

    /// Forces a session token refresh (FR-3); returns the
    /// post-refresh status.
    pub fn refresh_session(&mut self) -> Result<veilport_frontend_api::SessionStatus, ClientError> {
        match self.ipc.request(Request::RefreshSession) {
            Ok(RequestResult::LoginStatus { status }) => Ok(status),
            Ok(other) => Err(unexpected_result("session refresh", other)),
            Err(error) => Err(map_request_error(error)),
        }
    }

    /// Logs out: best-effort remote teardown, guaranteed local
    /// credential removal (FR-4).
    pub fn logout(&mut self) -> Result<(), ClientError> {
        self.ack(Request::Logout)
    }

    /// Submits one credential value for the INTERACTIVE input source
    /// (FR-7F): the short-name vocabulary is `session`, `username`,
    /// `password`; the value lands in the daemon's zeroizing input
    /// store.
    pub fn submit_credential(
        &mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), ClientError> {
        self.ack(Request::SubmitCredential {
            name: name.into(),
            value: veilport_frontend_api::SecretParam::new(value),
        })
    }

    /// The account snapshot behind `account --json` (FR-7H): login
    /// status, credential input source, writable store, persistence
    /// health when reported — facts only, never a secret.
    pub fn get_account(&mut self) -> Result<veilport_frontend_api::AccountStatus, ClientError> {
        match self.ipc.request(Request::GetAccount) {
            Ok(RequestResult::Account { account }) => Ok(account),
            Ok(other) => Err(unexpected_result("account", other)),
            Err(error) => Err(map_request_error(error)),
        }
    }

    // --- The M3 selection/groups surface (U6's wire family, exposed
    // through the SDK — the surface every first-party frontend
    // consumes for `select` and `group`; U7's CLI is the first
    // consumer) -----------------------------------------------------

    /// Resolves a selection WITHOUT connecting (FR-23U's resolution
    /// results through the shared client contract): the daemon
    /// composes the cached catalog, the entitlement seams, FR-23Q's
    /// physical-country sources, and the bounded prober, and answers
    /// with the full FR-23T provenance set. Refusals arrive as the
    /// typed RPC errors (exit 5's no-eligible-server family carries
    /// the FR-22 report in `details`).
    pub fn select(
        &mut self,
        target: ConnectTarget,
        modifiers: veilport_frontend_api::SelectionModifiers,
    ) -> Result<Box<veilport_frontend_api::SelectionResult>, ClientError> {
        match self.ipc.request(Request::Select {
            target,
            modifiers: Box::new(modifiers),
        }) {
            Ok(RequestResult::Selected { result }) => Ok(result),
            Ok(other) => Err(unexpected_result("select", other)),
            Err(error) => Err(map_request_error(error)),
        }
    }

    /// The built-in connection-group catalog (FR-23I/U): the registry
    /// over the wire with per-group FR-23S availability — no network
    /// request, no client-side preset lists.
    pub fn groups_list(&mut self) -> Result<veilport_frontend_api::GroupsCatalog, ClientError> {
        match self.ipc.request(Request::GroupsList) {
            Ok(RequestResult::Groups { catalog }) => Ok(catalog),
            Ok(other) => Err(unexpected_result("groups list", other)),
            Err(error) => Err(map_request_error(error)),
        }
    }

    /// One group's full definition (`group show`); unknown ids are the
    /// typed InvalidParams refusal.
    pub fn group_show(
        &mut self,
        id: &str,
    ) -> Result<Box<veilport_frontend_api::GroupDetails>, ClientError> {
        match self.ipc.request(Request::GroupShow { id: id.to_owned() }) {
            Ok(RequestResult::Group { group }) => Ok(group),
            Ok(other) => Err(unexpected_result("group show", other)),
            Err(error) => Err(map_request_error(error)),
        }
    }

    // --- Redesign slice 4: the typed listing, settings, recents and
    // pins -----------------------------------------------------------

    /// One page of the typed server listing (NFR-40). Most callers want
    /// [`VeilportClient::list_servers`], which pages for them.
    pub fn list_servers_page(
        &mut self,
        filter: veilport_frontend_api::ServerFilter,
        offset: u64,
        revision: Option<veilport_frontend_api::CatalogRevision>,
        fastest: bool,
    ) -> Result<Box<veilport_frontend_api::ServerCatalogPage>, ClientError> {
        match self.ipc.request(Request::ListServers {
            filter,
            offset,
            revision,
            fastest,
        }) {
            Ok(RequestResult::ServerPage { page }) => Ok(page),
            Ok(other) => Err(unexpected_result("server listing", other)),
            Err(error) => Err(map_request_error(error)),
        }
    }

    /// The whole filtered server listing as a country → city → server
    /// tree (NFR-40). The daemon filters, sorts and marks the rows;
    /// this reads every page and builds the tree with
    /// [`veilport_frontend_api::ServerCatalog::from_rows`], so every
    /// client groups servers the same way. A refresh that lands
    /// mid-read restarts the read, at most [`SERVERS_LIST_MAX_RESTARTS`]
    /// times. `fastest` asks for the server `select` would pick under
    /// the same filters; the pick is best-effort: when selection refuses
    /// it, the rows still come back and `fastest_refusal` says why.
    pub fn list_servers(
        &mut self,
        filter: veilport_frontend_api::ServerFilter,
        fastest: bool,
    ) -> Result<veilport_frontend_api::ServerCatalog, ClientError> {
        let protocol = |detail: &str| {
            ClientError::Rpc(RpcError::new(
                RpcErrorCode::Internal,
                format!("server listing paging: {detail}"),
            ))
        };
        'restart: for _ in 0..SERVERS_LIST_MAX_RESTARTS {
            let first = self.list_servers_page(filter.clone(), 0, None, fastest)?;
            let revision = first.revision.clone();
            let entitlement_known = first.entitlement_known;
            let pick = first.fastest.clone();
            let refusal = first.fastest_refusal.clone();
            let total = first.total_rows;
            let mut next = first.next_offset;
            let mut rows = first.rows;
            while let Some(offset) = next {
                if offset != rows.len() as u64 {
                    return Err(protocol("a page did not continue where the last ended"));
                }
                let page =
                    match self.list_servers_page(filter.clone(), offset, revision.clone(), false) {
                        Ok(page) => page,
                        Err(ClientError::Rpc(error)) if is_revision_change(&error) => {
                            continue 'restart;
                        }
                        Err(error) => return Err(error),
                    };
                if page.revision != revision {
                    continue 'restart;
                }
                if page.rows.is_empty() && page.next_offset.is_some() {
                    return Err(protocol("an empty page that is not the last"));
                }
                rows.extend(page.rows);
                next = page.next_offset;
            }
            if rows.len() as u64 != total {
                return Err(protocol("the pages do not add up to the listing"));
            }
            let mut catalog = veilport_frontend_api::ServerCatalog::from_rows(
                revision,
                entitlement_known,
                pick,
                rows,
            );
            catalog.fastest_refusal = refusal;
            return Ok(catalog);
        }
        Err(protocol(
            "the catalog kept changing while it was read; try again",
        ))
    }

    /// The caller's persistent defaults: each with its effective value,
    /// the caller's own override and any lock.
    pub fn get_settings(&mut self) -> Result<veilport_frontend_api::UserSettings, ClientError> {
        self.settings(Request::GetSettings)
    }

    /// Changes the caller's persistent defaults and answers with the
    /// result. Only the named settings change; a refused patch changes
    /// nothing.
    pub fn set_settings(
        &mut self,
        patch: veilport_frontend_api::SettingsPatch,
    ) -> Result<veilport_frontend_api::UserSettings, ClientError> {
        self.settings(Request::SetSettings { patch })
    }

    fn settings(
        &mut self,
        request: Request,
    ) -> Result<veilport_frontend_api::UserSettings, ClientError> {
        match self.ipc.request(request) {
            Ok(RequestResult::Settings { settings }) => Ok(settings),
            Ok(other) => Err(unexpected_result("settings", other)),
            Err(error) => Err(map_request_error(error)),
        }
    }

    /// The caller's recent connections (newest first) and pins.
    pub fn list_recents(&mut self) -> Result<veilport_frontend_api::UserLists, ClientError> {
        self.user_lists(Request::ListRecents)
    }

    /// Pins a target for the caller; pinning it again changes nothing.
    pub fn pin(
        &mut self,
        target: ConnectTarget,
    ) -> Result<veilport_frontend_api::UserLists, ClientError> {
        self.user_lists(Request::Pin { target })
    }

    /// Unpins a target; unpinning one that is not pinned changes
    /// nothing.
    pub fn unpin(
        &mut self,
        target: ConnectTarget,
    ) -> Result<veilport_frontend_api::UserLists, ClientError> {
        self.user_lists(Request::Unpin { target })
    }

    fn user_lists(
        &mut self,
        request: Request,
    ) -> Result<veilport_frontend_api::UserLists, ClientError> {
        match self.ipc.request(request) {
            Ok(RequestResult::UserLists { lists }) => Ok(lists),
            Ok(other) => Err(unexpected_result("recents", other)),
            Err(error) => Err(map_request_error(error)),
        }
    }

    /// The login family's shared result mapping.
    fn login_step(
        &mut self,
        request: Request,
    ) -> Result<veilport_frontend_api::LoginOutcome, ClientError> {
        match self.ipc.request(request) {
            Ok(RequestResult::LoginStep { step }) => Ok(step),
            Ok(other) => Err(unexpected_result("login", other)),
            Err(error) => Err(map_request_error(error)),
        }
    }

    fn ack(&mut self, request: Request) -> Result<(), ClientError> {
        match self.ipc.request(request) {
            Ok(RequestResult::Acknowledged) => Ok(()),
            Ok(other) => Err(ClientError::Rpc(RpcError::new(
                RpcErrorCode::Internal,
                format!("unexpected acknowledgement result: {other:?}"),
            ))),
            Err(RequestError::Rpc(rpc)) => Err(ClientError::Rpc(rpc)),
            Err(RequestError::Transport(message)) => Err(transport_failure(message)),
        }
    }

    /// Blocks for the next event; transparently resynchronizes after a
    /// sequence gap and returns [`ClientEvent::Resynchronized`] instead of
    /// silently losing state (PRD FR-127D). Stale or duplicate sequence
    /// numbers (daemon restart, reordering) are skipped without rewinding
    /// the cursor (rust-review finding 9).
    ///
    /// The cursor advances ONLY on a delivery (or a loud snapshot
    /// resync) — deliver-then-advance (S14, FR-127D): until the first
    /// delivery initializes it, the hello stamp acts as the gap-detection
    /// floor and nothing else. A first forwarded seq at or below
    /// `stamp + 1` is DELIVERED — the daemon's session subscribes before
    /// the stamp is read, so pre-hello-buffered events legitimately sit
    /// at or below the stamp, and the pre-fix stamp-seeded cursor
    /// silently dropped exactly those. A first seq beyond `stamp + 1`
    /// means events between the stamp and it were lost before this
    /// client subscribed — the same miss the stamp exists to detect —
    /// and resynchronizes.
    ///
    /// The snapshot is paired with its own sequence (Codex PR review round
    /// 2, finding 1): `GetState` is a separate request, so events published
    /// while it was in flight are already reflected in the returned state.
    /// The cursor advances to the snapshot's stamped sequence (falling back
    /// to the gap event on daemons that do not stamp), and buffered events
    /// the snapshot covers are dropped — replaying them after the newer
    /// snapshot would regress the client's view.
    ///
    /// Ordering caveat for callers composing this with
    /// [`VeilportClient::state`]: pre-hello-window events — delivered
    /// first by the rule above — may predate a snapshot `state()` fetched
    /// before the window drained. The snapshot reflects the daemon's
    /// CURRENT state, so it is strictly newer than those buffered events;
    /// applying them onto it would regress the view. Callers using both
    /// surfaces should compare each event's seq against
    /// `state.latest_event_seq` and skip what the snapshot already covers.
    ///
    /// The daemon's reserved marker envelope (seq
    /// [`EVENT_SEQ_RESYNC_NOW`], X4) is intercepted BEFORE the gap logic
    /// and never delivered as an event: it is the daemon's explicit
    /// end-of-burst overflow signal — events were dropped while this
    /// client lagged and no later seq is coming to reveal the gap — so it
    /// triggers the same resynchronization immediately. The marker's seq
    /// must never enter the cursor: it is unmatchable by design, and a
    /// cursor holding it would swallow or gap-trigger on every subsequent
    /// real event.
    pub fn next_event(&mut self) -> Result<ClientEvent, ClientError> {
        loop {
            let envelope = self.ipc.next_event()?;
            if let Some(event) = self.classify(envelope)? {
                return Ok(event);
            }
        }
    }

    /// [`VeilportClient::next_event`] bounded by `wait` (redesign slice
    /// 4): `Ok(None)` when no event arrived in time, so an event loop
    /// can also notice a shutdown request. The gap detection,
    /// resynchronization and marker handling are exactly
    /// [`VeilportClient::next_event`]'s. A stale event is skipped and
    /// the wait starts again.
    pub fn poll_event(
        &mut self,
        wait: std::time::Duration,
    ) -> Result<Option<ClientEvent>, ClientError> {
        loop {
            let envelope = match self.ipc.next_event_within(wait) {
                Ok(envelope) => envelope,
                Err(error) if error.kind() == std::io::ErrorKind::TimedOut => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            if let Some(event) = self.classify(envelope)? {
                return Ok(Some(event));
            }
        }
    }

    /// The cursor logic [`VeilportClient::next_event`] documents: the
    /// event to hand over, a resynchronization, or `None` for a stale
    /// or duplicate seq the caller skips.
    fn classify(&mut self, envelope: EventEnvelope) -> Result<Option<ClientEvent>, ClientError> {
        if envelope.seq == EVENT_SEQ_RESYNC_NOW {
            // No gap seq exists for the marker — the daemon did not
            // say WHICH events were dropped, only that some were. The
            // snapshot's stamp is the cursor (the fallback keeps the
            // current cursor on an unstamped daemon instead of
            // rewinding it into a spurious-gap state).
            return self.resynchronize(None).map(Some);
        }
        let expected = match self.last_seq {
            Some(last) => match last.checked_add(1) {
                Some(next) => next,
                // checked_add (rust-review round 8): a pre-signal SDK
                // that stored the reserved marker's seq sits at
                // u64::MAX; overflow means resynchronize — no SDK
                // build panics on cursor arithmetic.
                None => return self.resynchronize(None).map(Some),
            },
            None => {
                // S14 deliver-then-advance: the first delivery
                // initializes the cursor, whatever its seq — the
                // hello stamp is a floor, not a delivery, so a
                // pre-hello-buffered event at or below it is
                // delivered instead of classified stale. Only a
                // first seq beyond the floor (stamp + 1, checked —
                // a stamp AT the reserved marker value cannot be
                // exceeded by any real seq, so overflow means the
                // gap branch is vacuously false) resynchronizes.
                if self
                    .hello_seq
                    .checked_add(1)
                    .is_some_and(|floor| envelope.seq > floor)
                {
                    return self.resynchronize(Some(envelope.seq)).map(Some);
                }
                self.last_seq = Some(envelope.seq);
                return Ok(Some(ClientEvent::Event(envelope)));
            }
        };
        if envelope.seq > expected {
            return self.resynchronize(Some(envelope.seq)).map(Some);
        }
        if envelope.seq < expected {
            // Already seen: drop it and keep waiting. Delivering it
            // would rewind the cursor and make the next genuine event
            // look like a gap.
            return Ok(None);
        }
        self.last_seq = Some(envelope.seq);
        Ok(Some(ClientEvent::Event(envelope)))
    }

    /// The shared resynchronization tail (PRD FR-127D): fetch a fresh
    /// snapshot, advance the cursor past everything it covers, drop the
    /// buffered events it already reflects, and report the recovery.
    ///
    /// `gap_seq` is the seq that revealed the miss — the first event after
    /// the gap, or `None` for the daemon's reserved marker, which carries
    /// no real seq by construction. The cursor lands on the snapshot's
    /// stamp (falling back to the revealing seq, or the current cursor
    /// for the marker path), floored at that fallback so a lagging stamp
    /// can never rewind the cursor below what the client has seen.
    fn resynchronize(&mut self, gap_seq: Option<u64>) -> Result<ClientEvent, ClientError> {
        let state = self.state()?;
        let fallback = gap_seq.unwrap_or_else(|| self.last_seq.unwrap_or(0));
        let cursor = state.latest_event_seq.unwrap_or(fallback).max(fallback);
        self.ipc.discard_events_through(cursor);
        self.last_seq = Some(cursor);
        Ok(ClientEvent::Resynchronized {
            state,
            resumed_at_seq: cursor,
        })
    }

    /// Identity reported by the SDK in the hello handshake.
    pub fn client_identity(&self) -> (&'static str, &'static str, ClientSurface) {
        (self.name, self.version, self.surface)
    }
}

/// Whether a listing refusal says the catalog changed between pages
/// (the contract's [`veilport_frontend_api::CATALOG_REVISION_CHANGED`]),
/// so the read restarts.
fn is_revision_change(error: &RpcError) -> bool {
    veilport_frontend_api::is_catalog_revision_changed(error)
}

fn client_identity() -> (&'static str, &'static str) {
    ("veilport-client", env!("CARGO_PKG_VERSION"))
}

/// The single trust-check policy (refactorer step 3): the development
/// bypass requires BOTH a debug build and the env flag; release builds
/// always run strict checks. Pure so the policy is unit-testable —
/// edition 2024 makes `std::env::set_var` unsafe and the workspace denies
/// `unsafe_code`, so the env read stays in the caller.
pub fn checks_for(dev_flag: Option<&str>, debug_build: bool) -> IpcSecurityChecks {
    if debug_build && dev_flag == Some("1") {
        IpcSecurityChecks::dev_unchecked()
    } else {
        IpcSecurityChecks::strict()
    }
}

/// Resolves the trust checks from [`DEV_UNSAFE_SOCKET_ENV`] for the
/// current build. Honored in debug builds only.
pub fn security_checks_from_env() -> IpcSecurityChecks {
    checks_for(
        std::env::var(DEV_UNSAFE_SOCKET_ENV).ok().as_deref(),
        cfg!(debug_assertions),
    )
}

/// Where a resolved daemon socket path came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketSource {
    /// The explicit `--socket` flag.
    Flag,
    /// [`SOCKET_ENV`] (`VEILPORT_SOCKET`).
    Env,
    /// The deprecated [`legacy::LEGACY_SOCKET_ENV`] alias. Remove after
    /// the first Veilport release.
    LegacyEnv,
    /// [`DEFAULT_SOCKET_PATH`].
    Default,
    /// The pre-rename [`legacy::LEGACY_DEFAULT_SOCKET_PATH`], used because
    /// the new default did not exist. Remove after the first Veilport
    /// release.
    LegacyDefault,
}

/// A resolved daemon socket path plus its provenance (so a caller can
/// surface the deprecation notice where its terminal allows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSocket {
    /// The socket to dial.
    pub path: PathBuf,
    /// Which input chose it.
    pub source: SocketSource,
}

impl ResolvedSocket {
    /// The one-line deprecation notice when a legacy spelling chose the
    /// path, else `None`. Names env vars and paths only — never a value
    /// that could be secret.
    #[must_use]
    pub fn deprecation_notice(&self) -> Option<String> {
        match self.source {
            SocketSource::LegacyEnv => Some(format!(
                "{} is deprecated and will stop working after this release; set {} instead",
                legacy::LEGACY_SOCKET_ENV,
                SOCKET_ENV
            )),
            SocketSource::LegacyDefault => Some(format!(
                "{DEFAULT_SOCKET_PATH} not found; using the pre-rename daemon socket {} (an \
                 older daemon is still running — restart it to finish the upgrade)",
                legacy::LEGACY_DEFAULT_SOCKET_PATH
            )),
            SocketSource::Flag | SocketSource::Env | SocketSource::Default => None,
        }
    }

    /// The one-release fallback for a partial upgrade: when the path came
    /// from the default and the new default is absent (`probe` reports
    /// `NotFound` — ENOENT, e.g. `/run/veilport` was never created) while
    /// the pre-rename socket exists, dial the pre-rename socket so a new
    /// client can still reach (and stop) an old daemon. Any other probe
    /// error keeps the new default (the connect then reports it). An
    /// explicit flag or env value is never second-guessed. The usual trust
    /// checks still apply to whichever path is dialed.
    ///
    /// `probe` is `std::fs::symlink_metadata`-shaped so tests can fake
    /// the filesystem.
    #[must_use]
    pub fn with_legacy_default_fallback<T>(
        self,
        probe: impl Fn(&Path) -> std::io::Result<T>,
    ) -> Self {
        if self.source != SocketSource::Default {
            return self;
        }
        let new_missing =
            matches!(probe(&self.path), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
        let legacy_path = Path::new(legacy::LEGACY_DEFAULT_SOCKET_PATH);
        if new_missing && probe(legacy_path).is_ok() {
            Self {
                path: legacy_path.to_owned(),
                source: SocketSource::LegacyDefault,
            }
        } else {
            self
        }
    }
}

/// Resolves the daemon socket path and its provenance (Codex PR review
/// finding 6, plus the rename alias): `--socket` > `VEILPORT_SOCKET` >
/// [`legacy::LEGACY_SOCKET_ENV`] (deprecated) > [`DEFAULT_SOCKET_PATH`]. Pure so the
/// precedence is unit-testable — the env read stays in
/// [`resolve_socket_from_env`] because edition 2024 makes `set_var` unsafe
/// and the workspace denies `unsafe_code` (same seam as [`checks_for`]).
#[must_use]
pub fn resolve_socket(
    socket: Option<&Path>,
    env: Option<&str>,
    legacy_env: Option<&str>,
) -> ResolvedSocket {
    let (path, source) = match (socket, env, legacy_env) {
        (Some(path), _, _) => (path.to_owned(), SocketSource::Flag),
        (None, Some(env), _) => (PathBuf::from(env), SocketSource::Env),
        (None, None, Some(legacy)) => (PathBuf::from(legacy), SocketSource::LegacyEnv),
        (None, None, None) => (PathBuf::from(DEFAULT_SOCKET_PATH), SocketSource::Default),
    };
    ResolvedSocket { path, source }
}

/// Resolves the daemon socket path from the flag (CLI `--socket`, TUI
/// `--socket`; GUI passes `None`) and the process environment, then applies
/// the one-release legacy-default fallback against the real filesystem.
/// Silent: surface [`ResolvedSocket::deprecation_notice`] yourself, or use
/// [`announce_socket_deprecation`]. This is THE resolver CLI, TUI and GUI
/// share.
#[must_use]
pub fn resolve_socket_from_env(socket: Option<&Path>) -> ResolvedSocket {
    resolve_socket(
        socket,
        std::env::var(SOCKET_ENV).ok().as_deref(),
        std::env::var(legacy::LEGACY_SOCKET_ENV).ok().as_deref(),
    )
    .with_legacy_default_fallback(|path: &Path| std::fs::symlink_metadata(path))
}

/// Resolves the daemon socket path ignoring the deprecated alias env var:
/// `socket` > `env_override` > [`DEFAULT_SOCKET_PATH`]. Kept for callers
/// that pass an already-chosen env value; new code uses
/// [`resolve_socket_from_env`] (or [`resolve_socket`] in tests).
#[must_use]
pub fn resolve_socket_path(socket: Option<&Path>, env_override: Option<&str>) -> PathBuf {
    resolve_socket(socket, env_override, None).path
}

static SOCKET_NOTICE: std::sync::Once = std::sync::Once::new();

/// Prints `resolved`'s deprecation notice (if any) to stderr, at most
/// once per process — every later call is a no-op, even with a different
/// `resolved`. A full-screen client (the TUI) calls this BEFORE entering
/// the alternate screen; that latches the notice so connects made while
/// the terminal is in raw mode never write to stderr.
pub fn announce_socket_deprecation(resolved: &ResolvedSocket) {
    SOCKET_NOTICE.call_once(|| {
        if let Some(notice) = resolved.deprecation_notice() {
            eprintln!("warning: {notice}");
        }
    });
}

/// Connects with an optional socket override and the SDK check policy.
///
/// This is the connection entry point apps should use: it resolves the
/// socket through [`resolve_socket_from_env`] (flag > `VEILPORT_SOCKET` >
/// deprecated [`legacy::LEGACY_SOCKET_ENV`] > default, with the one-release
/// pre-rename default fallback), prints any deprecation notice once per
/// process ([`announce_socket_deprecation`]), and applies the
/// (debug-only) bypass, so clients never assemble the policy themselves.
pub fn connect_with_socket_override(
    socket: Option<&Path>,
    surface: ClientSurface,
) -> Result<VeilportClient, ClientError> {
    let resolved = resolve_socket_from_env(socket);
    announce_socket_deprecation(&resolved);
    VeilportClient::connect_to(&resolved.path, surface, security_checks_from_env())
}

#[cfg(test)]
mod checks_tests {
    use super::*;

    /// The trust-bypass policy, pinned across its full input space so the
    /// three former copies (SDK, CLI, TUI) cannot drift apart again
    /// (refactorer step 3).
    #[test]
    fn dev_bypass_requires_both_debug_build_and_flag() {
        let cases = [
            (Some("1"), true, false), // debug + flag → bypass
            (Some("1"), false, true), // release + flag → strict
            (None, true, true),       // debug, no flag → strict
            (Some("0"), true, true),  // wrong flag value → strict
            (Some("2"), true, true),  // any non-"1" → strict
            (None, false, true),      // release, nothing → strict
        ];
        for (flag, debug, expect_strict) in cases {
            let checks = checks_for(flag, debug);
            assert_eq!(
                checks.require_root_socket, expect_strict,
                "flag={flag:?} debug={debug}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use veilport_frontend_api::{
        Event, NetworkIntegration, NoticeLevel, PROTOCOL_VERSION, ServerMessage, VpnState,
    };
    use veilport_ipc::EventBus;

    struct PublishingHandler {
        bus: EventBus,
        seq: AtomicU64,
    }

    impl veilport_ipc::RequestHandler for PublishingHandler {
        fn daemon_version(&self) -> &str {
            "test-daemon"
        }
        fn latest_event_seq(&self) -> u64 {
            self.seq.load(Ordering::SeqCst)
        }
        fn handle(
            &self,
            _ctx: &veilport_ipc::SessionContext,
            request: Request,
        ) -> Result<RequestResult, RpcError> {
            match request {
                Request::Ping { nonce } => Ok(RequestResult::Pong { nonce }),
                Request::GetState => Ok(RequestResult::State {
                    state: DaemonState {
                        connection: None,
                        kill_switch: None,
                        forwarded_port: None,
                        agent_wait: None,
                        protocol_version: PROTOCOL_VERSION,
                        daemon_version: "test-daemon".into(),
                        vpn_state: VpnState::Disconnected,
                        network_integration: NetworkIntegration::Auto,
                        active_owner_uid: None,
                        latest_event_seq: Some(self.seq.load(Ordering::SeqCst)),
                        features: None,
                    },
                }),
                // Connect bumps the sequence twice but publishes only the
                // second event, simulating a lost event to exercise the
                // client's gap detection.
                Request::Connect { .. } => {
                    let lost = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
                    let used = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
                    debug_assert_eq!(used, lost + 1);
                    self.bus.publish(ServerMessage::Event(EventEnvelope {
                        seq: used,
                        event: Event::StateChanged {
                            from: VpnState::Disconnected,
                            to: VpnState::Connecting,
                        },
                    }));
                    Ok(RequestResult::Acknowledged)
                }
                // The M2 servers/account/credential surface: scripted
                // replies for the SDK wrapper suite. The refresh arm
                // REFUSES without a token and answers with the report
                // when one is replayed — the ceremony's wire shape.
                // Paged in 5-byte pages, so the SDK must reassemble.
                Request::ServersList { offset } => {
                    let body = "{\"Code\":1000}";
                    let start = usize::try_from(offset).unwrap().min(body.len());
                    let end = (start + 5).min(body.len());
                    Ok(RequestResult::Servers {
                        etag: Some("\"rev-7\"".into()),
                        fetched_unix: Some(1_771_000_000),
                        body: Some(body[start..end].to_owned()),
                        body_len: Some(body.len() as u64),
                    })
                }
                Request::ServersRefresh { confirmation_token } => match confirmation_token {
                    None => Err(RpcError::confirmation_required(
                        "the server list is still fresh",
                        veilport_frontend_api::ConfirmationRequirement {
                            catalog_age_seconds: 120,
                            last_request_unix: Some(1_771_000_000),
                            next_eligible_unix: 1_771_010_800,
                            warning: "still fresh".into(),
                            confirmation_token: "token-1".into(),
                        },
                    )),
                    Some(token) => Ok(RequestResult::ServersRefreshed {
                        report: veilport_frontend_api::ServersRefreshReport {
                            outcome: veilport_frontend_api::ServersRefreshOutcome::Changed {
                                etag: Some("\"rev-8\"".into()),
                            },
                            coalesced: false,
                            next_eligible_unix: 1_771_020_000,
                            suppression_until_unix: None,
                        },
                    })
                    .inspect(|_| {
                        assert_eq!(token, "token-1", "the replayed token rides the wire");
                    }),
                },
                Request::GetAccount => Ok(RequestResult::Account {
                    account: veilport_frontend_api::AccountStatus {
                        login_status: veilport_frontend_api::SessionStatus::LoggedOut,
                        credential_source:
                            veilport_frontend_api::CredentialSourceStatus::Interactive,
                        writable_store: veilport_frontend_api::WritableStoreStatus {
                            declared: "auto".into(),
                            priority: vec![],
                        },
                        persistence_health: None,
                        reauthentication_required: false,
                    },
                }),
                Request::SubmitCredential { .. } | Request::Logout => {
                    Ok(RequestResult::Acknowledged)
                }
                // The M3 selection/groups surface: scripted replies for
                // the SDK wrapper suite — one group-bearing Selected
                // result (the FR-23T shape), the registry catalog, and
                // the show arm's typed unknown-group refusal.
                Request::Select { .. } => Ok(RequestResult::Selected {
                    result: Box::new(veilport_frontend_api::SelectionResult {
                        catalog: veilport_frontend_api::SelectionCatalogProvenance {
                            server_catalog_etag: Some("\"rev-9\"".into()),
                            server_catalog_fetched_unix: Some(1_771_000_000),
                            group_catalog_revision: Some("groups-rev-1".into()),
                        },
                        group: Some(veilport_frontend_api::GroupProvenance {
                            group_id: "veilport:fastest-europe".into(),
                            origin: "veilport".into(),
                            policy_provenance: "catalog-default".into(),
                        }),
                        selector: veilport_frontend_api::ResolvedSelector {
                            target: "group".into(),
                            detail: Some("veilport:fastest-europe".into()),
                            policy: "official".into(),
                        },
                        hard_filters: veilport_frontend_api::HardFiltersReport {
                            considered: 20,
                            survivors: 1,
                            stages: vec![veilport_frontend_api::StageReport {
                                stage: "target-geography".into(),
                                eliminated: 19,
                            }],
                        },
                        physical_country: None,
                        winner: veilport_frontend_api::SelectedServer {
                            id: "id-CH#10".into(),
                            name: "CH#10".into(),
                            entry_country: "CH".into(),
                            exit_country: "CH".into(),
                            city: Some("Zurich".into()),
                            tier: 2,
                            signals: veilport_frontend_api::WinnerSignals {
                                provenance: "catalog-only".into(),
                                proton_score: Some(1.42),
                                load: Some(42),
                                latency_ms: None,
                                weighted: None,
                            },
                        },
                        requested_features: Vec::new(),
                        feature_difference: Vec::new(),
                    }),
                }),
                Request::GroupsList => Ok(RequestResult::Groups {
                    catalog: veilport_frontend_api::GroupsCatalog {
                        catalog_revision: "groups-rev-1".into(),
                        taxonomy_revision: "un-m49-six-continent-view".into(),
                        groups: vec![veilport_frontend_api::GroupSummary {
                            id: "proton:fastest-country".into(),
                            label: "Fastest country".into(),
                            origin: "proton".into(),
                            definition_source: "proton-api".into(),
                            entitlement: "plan-dependent".into(),
                            ranking_policy: "proton-score".into(),
                            allowed_ranking_overrides: Vec::new(),
                            availability: veilport_frontend_api::GroupAvailability {
                                available: true,
                                reason: None,
                            },
                        }],
                    },
                }),
                Request::GroupShow { id } => {
                    if id == "proton:fastest-country" {
                        Ok(RequestResult::Group {
                            group: Box::new(veilport_frontend_api::GroupDetails {
                                summary: veilport_frontend_api::GroupSummary {
                                    id: "proton:fastest-country".into(),
                                    label: "Fastest country".into(),
                                    origin: "proton".into(),
                                    definition_source: "proton-api".into(),
                                    entitlement: "plan-dependent".into(),
                                    ranking_policy: "proton-score".into(),
                                    allowed_ranking_overrides: Vec::new(),
                                    availability: veilport_frontend_api::GroupAvailability {
                                        available: true,
                                        reason: None,
                                    },
                                },
                                immutable: true,
                                connection_type: Some("standard".into()),
                                target: "fastest".into(),
                                target_detail: None,
                                protocol_override: None,
                                connection_overrides: Vec::new(),
                                selection_authority: None,
                                sources: vec!["proton-api".into()],
                            }),
                        })
                    } else {
                        Err(RpcError::new(
                            RpcErrorCode::InvalidParams,
                            format!("unknown group `{id}`: not part of the canonical catalog"),
                        ))
                    }
                }
                Request::BeginLogin { username, .. } => Ok(RequestResult::LoginStep {
                    step: veilport_frontend_api::LoginOutcome::Session {
                        user_id: format!("{}-ok", username.expose()),
                        session_id: "s1".into(),
                    },
                }),
                other => Err(RpcError::new(
                    RpcErrorCode::NotImplemented,
                    format!("{other:?}"),
                )),
            }
        }
        fn event_bus(&self) -> &EventBus {
            &self.bus
        }
    }

    fn spawn_server(
        dir: &tempfile::TempDir,
    ) -> (veilport_ipc::test_util::TestServer, Arc<PublishingHandler>) {
        let handler = Arc::new(PublishingHandler {
            bus: EventBus::new(),
            seq: AtomicU64::new(0),
        });
        let server = veilport_ipc::test_util::TestServer::start(
            dir.path(),
            "sdk.sock",
            Arc::clone(&handler),
        )
        .expect("test server binds");
        (server, handler)
    }

    fn dev_client(path: &Path) -> VeilportClient {
        VeilportClient::connect_to(path, ClientSurface::Other, SecurityChecks::dev_unchecked())
            .unwrap()
    }

    #[test]
    fn ping_and_state_work_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let (server, _handler) = spawn_server(&dir);
        let path = server.socket_path().to_owned();
        let mut client = dev_client(&path);
        assert_eq!(client.ping().unwrap(), "ping");
        assert_eq!(client.state().unwrap().daemon_version, "test-daemon");
        assert_eq!(client.daemon_version(), "test-daemon");
    }

    // --- The M2 SDK wrappers (the S9 wire family, client-side) ---------

    #[test]
    fn servers_list_round_trips_the_cached_revision() {
        let dir = tempfile::tempdir().unwrap();
        let (server, _handler) = spawn_server(&dir);
        let mut client = dev_client(server.socket_path());
        let snapshot = client.servers_list().unwrap();
        assert_eq!(snapshot.etag.as_deref(), Some("\"rev-7\""));
        assert_eq!(snapshot.fetched_unix, Some(1_771_000_000));
        assert_eq!(snapshot.body.as_deref(), Some("{\"Code\":1000}"));
    }

    /// PR #43 review: a refresh landing between pages can leave the next
    /// offset past the new, shorter body; the daemon refuses it with
    /// InvalidParams, and the read restarts instead of failing.
    #[test]
    fn a_refresh_between_pages_that_invalidates_the_offset_restarts_the_read() {
        #[derive(Default)]
        struct RefreshingHandler {
            bus: EventBus,
            pages_served: AtomicU64,
        }
        impl veilport_ipc::RequestHandler for RefreshingHandler {
            fn daemon_version(&self) -> &str {
                "refreshing-daemon"
            }
            fn latest_event_seq(&self) -> u64 {
                0
            }
            fn handle(
                &self,
                _ctx: &veilport_ipc::SessionContext,
                request: Request,
            ) -> Result<RequestResult, RpcError> {
                let Request::ServersList { offset } = request else {
                    return Err(RpcError::new(RpcErrorCode::NotImplemented, "unused"));
                };
                // The first page comes from a 10-byte revision; a refresh
                // then replaces it with a 3-byte one.
                let (etag, body) = if self.pages_served.fetch_add(1, Ordering::SeqCst) == 0 {
                    ("\"rev-1\"", "0123456789")
                } else {
                    ("\"rev-2\"", "xyz")
                };
                let start = usize::try_from(offset).unwrap();
                if start > body.len() {
                    return Err(RpcError::new(RpcErrorCode::InvalidParams, "past the end"));
                }
                let end = (start + 4).min(body.len());
                Ok(RequestResult::Servers {
                    etag: Some(etag.into()),
                    fetched_unix: Some(1),
                    body: Some(body[start..end].to_owned()),
                    body_len: Some(body.len() as u64),
                })
            }
            fn event_bus(&self) -> &EventBus {
                &self.bus
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let server = veilport_ipc::test_util::TestServer::start(
            dir.path(),
            "sdk.sock",
            Arc::new(RefreshingHandler::default()),
        )
        .expect("test server binds");
        let mut client = dev_client(server.socket_path());
        let snapshot = client
            .servers_list()
            .expect("the read restarts and completes");
        assert_eq!(snapshot.etag.as_deref(), Some("\"rev-2\""));
        assert_eq!(snapshot.body.as_deref(), Some("xyz"));
    }

    #[test]
    fn a_confirmation_required_refusal_carries_its_requirement_and_the_token_replays() {
        let dir = tempfile::tempdir().unwrap();
        let (server, _handler) = spawn_server(&dir);
        let mut client = dev_client(server.socket_path());
        // The unconfirmed refresh: a typed refusal whose requirement
        // envelope the SDK surfaces verbatim (the ceremony's input).
        let err = client.servers_refresh(None).unwrap_err();
        let ClientError::Rpc(rpc) = &err else {
            panic!("the early-refresh refusal is an RPC error: {err}");
        };
        assert_eq!(rpc.code, RpcErrorCode::ConfirmationRequired);
        let requirement = veilport_frontend_api::ConfirmationRequirement::from_error(rpc)
            .expect("the refusal carries its typed requirement");
        assert_eq!(requirement.catalog_age_seconds, 120);
        assert_eq!(requirement.next_eligible_unix, 1_771_010_800);
        assert_eq!(requirement.confirmation_token, "token-1");
        // The confirmed replay: the single-use token rides the wire and
        // the report comes back.
        let report = client
            .servers_refresh(Some(&requirement.confirmation_token))
            .unwrap();
        assert_eq!(
            report.outcome,
            veilport_frontend_api::ServersRefreshOutcome::Changed {
                etag: Some("\"rev-8\"".into())
            }
        );
        // A non-ceremony code extracts no requirement (never guesses).
        let plain = RpcError::new(RpcErrorCode::NotImplemented, "x");
        assert!(veilport_frontend_api::ConfirmationRequirement::from_error(&plain).is_none());
    }

    #[test]
    fn get_account_returns_the_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let (server, _handler) = spawn_server(&dir);
        let mut client = dev_client(server.socket_path());
        let account = client.get_account().unwrap();
        assert_eq!(
            account.login_status,
            veilport_frontend_api::SessionStatus::LoggedOut
        );
        assert_eq!(
            account.credential_source,
            veilport_frontend_api::CredentialSourceStatus::Interactive
        );
        assert_eq!(account.persistence_health, None);
    }

    #[test]
    fn the_login_family_and_credential_acknowledgements_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let (server, _handler) = spawn_server(&dir);
        let mut client = dev_client(server.socket_path());
        // begin_login: the secret params cross and the typed step
        // returns (the fixture echoes the username — proof the value
        // arrived, while SecretParam's Debug stays redacted).
        let step = client.begin_login("user@example", "hunter2").unwrap();
        assert_eq!(
            step,
            veilport_frontend_api::LoginOutcome::Session {
                user_id: "user@example-ok".into(),
                session_id: "s1".into(),
            }
        );
        client.logout().unwrap();
        client
            .submit_credential("session", "envelope-bytes")
            .unwrap();
    }

    /// The M3 selection/groups wrappers: the typed results round-trip
    /// through the SDK (the FR-23T provenance set verbatim, the
    /// registry catalog, the show arm's typed refusal), and a
    /// no-eligible-server refusal surfaces as the RPC error whose
    /// exit code is 5 (PRD 9.8).
    #[test]
    fn the_selection_and_groups_wrappers_round_trip() {
        use veilport_frontend_api::{
            ConnectTarget, SelectionFeature, SelectionModifiers, SelectionProtocol,
        };
        let dir = tempfile::tempdir().unwrap();
        let (server, _handler) = spawn_server(&dir);
        let mut client = dev_client(server.socket_path());

        let result = client
            .select(
                ConnectTarget::Group {
                    group_id: "veilport:fastest-europe".into(),
                },
                SelectionModifiers {
                    by: Some("latency".into()),
                    physical_country: Some("GB".into()),
                    excluded_countries: vec!["US".into()],
                    excluded_states: Vec::new(),
                    excluded_cities: Vec::new(),
                    excluded_servers: Vec::new(),
                    excluded_entry_countries: Vec::new(),
                    excluded_exit_countries: Vec::new(),
                    required_features: vec![SelectionFeature::PortForwarding],
                    optional_features: vec![SelectionFeature::P2p],
                    required_protocol: Some(SelectionProtocol::Stealth),
                    max_load: None,
                },
            )
            .unwrap();
        assert_eq!(
            result.catalog.server_catalog_etag.as_deref(),
            Some("\"rev-9\"")
        );
        assert_eq!(
            result.catalog.group_catalog_revision.as_deref(),
            Some("groups-rev-1")
        );
        assert_eq!(
            result.group.as_ref().unwrap().group_id,
            "veilport:fastest-europe"
        );
        assert_eq!(result.winner.name, "CH#10");
        assert_eq!(result.winner.signals.provenance, "catalog-only");

        let catalog = client.groups_list().unwrap();
        assert_eq!(catalog.catalog_revision, "groups-rev-1");
        assert_eq!(catalog.groups.len(), 1);
        assert_eq!(catalog.groups[0].id, "proton:fastest-country");
        assert!(catalog.groups[0].availability.available);

        let details = client.group_show("proton:fastest-country").unwrap();
        assert_eq!(details.summary.id, "proton:fastest-country");
        assert!(details.immutable);

        let err = client.group_show("nope").unwrap_err();
        let ClientError::Rpc(rpc) = &err else {
            panic!("the unknown group is an RPC refusal: {err}")
        };
        assert_eq!(rpc.code, RpcErrorCode::InvalidParams);

        // The no-eligible-server family maps to exit 5 (the fixture's
        // wildcard NotImplemented arm proves the mapping direction).
        let err = client.disconnect_vpn().unwrap_err();
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn not_implemented_maps_to_exit_code_one() {
        let dir = tempfile::tempdir().unwrap();
        let (server, _handler) = spawn_server(&dir);
        let path = server.socket_path().to_owned();
        let mut client = dev_client(&path);
        let err = client.disconnect_vpn().unwrap_err();
        assert_eq!(err.exit_code(), 1);
        assert!(matches!(err, ClientError::Rpc(rpc) if rpc.code == RpcErrorCode::NotImplemented));
    }

    #[test]
    fn sequence_gap_triggers_resync() {
        let dir = tempfile::tempdir().unwrap();
        let (server, handler) = spawn_server(&dir);
        let path = server.socket_path().to_owned();
        let mut client = dev_client(&path);
        client.connect_vpn(ConnectTarget::Fastest).unwrap();
        // Events 1 (skipped arrival by design) and 2 are in flight; the
        // client sees 2 first because 1 was "lost" — expect a resync.
        match client.next_event().unwrap() {
            ClientEvent::Resynchronized {
                state,
                resumed_at_seq,
            } => {
                assert_eq!(resumed_at_seq, 2);
                assert_eq!(state.daemon_version, "test-daemon");
            }
            ClientEvent::Event(envelope) => {
                panic!("expected resync, got event {:?}", envelope.event);
            }
        }
        // After the gap is absorbed, subsequent events flow normally.
        handler.bus.publish(ServerMessage::Event(EventEnvelope {
            seq: 3,
            event: Event::Notice {
                level: NoticeLevel::Info,
                message: "steady".into(),
            },
        }));
        match client.next_event().unwrap() {
            ClientEvent::Event(envelope) => assert_eq!(envelope.seq, 3),
            ClientEvent::Resynchronized { .. } => panic!("unexpected resync"),
        }
    }

    /// QA S14 round (P2-1, mutation C): the Some-arm mid-stream gap
    /// branch had zero post-S14 coverage — every gap fixture entered
    /// through the None arm (a FIRST delivery beyond the hello floor) or
    /// the reserved overflow marker, so deleting the Some-arm resync
    /// passed the whole suite. Here the cursor is seeded by contiguous
    /// deliveries first (1..=3, each exactly the expected next seq), and
    /// only then does a gap arrive: seq 5 with NO marker after the
    /// client was left expecting 4. The Some arm must fire — a LOUD
    /// resync, never a silent delivery of the gap event as contiguous.
    /// Mutation evidence: deleting the `envelope.seq > expected` resync
    /// turns the second phase into exactly that silent delivery and this
    /// test red; recorded in the fix commit's message.
    #[test]
    fn mid_stream_gap_after_seeding_resyncs_loudly() {
        let dir = tempfile::tempdir().unwrap();
        let (server, handler) = spawn_server(&dir);
        let path = server.socket_path().to_owned();
        let mut client = dev_client(&path);
        // Handshake stamps seq 0, so the client expects event 1 next.

        // Seed the cursor with contiguous deliveries: events 1, 2, 3.
        for seq in 1..=3u64 {
            handler.seq.store(seq, Ordering::SeqCst);
            handler.bus.publish(ServerMessage::Event(EventEnvelope {
                seq,
                event: Event::Notice {
                    level: NoticeLevel::Info,
                    message: format!("contiguous {seq}"),
                },
            }));
            match client.next_event().unwrap() {
                ClientEvent::Event(envelope) => assert_eq!(envelope.seq, seq),
                ClientEvent::Resynchronized { .. } => {
                    panic!("contiguous event {seq} must deliver, not resync")
                }
            }
        }

        // The mid-stream gap: event 4 is never published; 5 arrives with
        // no marker while the cursor holds Some(3), so expected = 4 and
        // 5 > expected — the Some arm.
        handler.seq.store(5, Ordering::SeqCst);
        handler.bus.publish(ServerMessage::Event(EventEnvelope {
            seq: 5,
            event: Event::Notice {
                level: NoticeLevel::Info,
                message: "gap event".into(),
            },
        }));
        match client.next_event().unwrap() {
            ClientEvent::Resynchronized {
                state,
                resumed_at_seq,
            } => {
                // The resync snapshot is stamped 5 (the daemon's newest
                // seq), so the cursor lands ON the gap event's seq: the
                // client has seen up to 5 through the snapshot.
                assert_eq!(resumed_at_seq, 5);
                assert_eq!(state.latest_event_seq, Some(5));
            }
            ClientEvent::Event(envelope) => panic!(
                "the mid-stream gap event {} was delivered as contiguous — \
                 a lost event vanished silently (Some-arm resync deleted?)",
                envelope.seq
            ),
        }

        // Exactly once per the resync contract: the gap event 5 is
        // accounted for by the snapshot and never replayed as an Event,
        // and the next delivery is the first event BEYOND the snapshot —
        // a cursor left anywhere else would either resync again or
        // swallow 6 as stale.
        handler.seq.store(6, Ordering::SeqCst);
        handler.bus.publish(ServerMessage::Event(EventEnvelope {
            seq: 6,
            event: Event::Notice {
                level: NoticeLevel::Info,
                message: "after the gap".into(),
            },
        }));
        match client.next_event().unwrap() {
            ClientEvent::Event(envelope) => assert_eq!(envelope.seq, 6),
            ClientEvent::Resynchronized { .. } => panic!("unexpected second resync"),
        }
    }

    /// rust-review round 8 (Medium): a pre-signal SDK that stored the
    /// reserved marker's seq leaves the cursor at u64::MAX; the next
    /// normal event then hit `last + 1` — a debug panic one add away.
    /// checked_add turns the overflow into a resynchronization.
    #[test]
    fn poisoned_cursor_resynchronizes_instead_of_panicking() {
        let dir = tempfile::tempdir().unwrap();
        let (server, handler) = spawn_server(&dir);
        let path = server.socket_path().to_owned();
        let mut client = dev_client(&path);
        client.last_seq = Some(u64::MAX);
        handler.bus.publish(ServerMessage::Event(EventEnvelope {
            seq: 7,
            event: Event::Notice {
                level: NoticeLevel::Info,
                message: "after poison".into(),
            },
        }));
        match client.next_event().unwrap() {
            ClientEvent::Resynchronized { resumed_at_seq, .. } => {
                assert_eq!(resumed_at_seq, u64::MAX);
            }
            ClientEvent::Event(envelope) => panic!(
                "expected a resync from the poisoned cursor, got event {}",
                envelope.seq
            ),
        }
    }

    /// X4 (round 8): when a burst of events overflows the daemon-side
    /// session queue (the round-1 retain-on-Full design) and the burst
    /// ENDS there, the drop is invisible — no later seq arrives, so the
    /// client's gap detection never fires and it holds stale state
    /// indefinitely. The daemon must signal the overflow WITHOUT a
    /// subsequent real publish: the client below never reads during the
    /// burst (so the session's queue provably fills and drops), the burst
    /// then stops, and after a grace period the client's `next_event`
    /// must surface a resynchronization on its own — a bounded watchdog
    /// turns the pre-fix indefinite silence into a failure.
    #[test]
    fn end_of_burst_overflow_reaches_the_client_without_a_later_publish() {
        use std::time::{Duration, Instant};

        // Sized so the burst provably overflows every buffer on the fan-out
        // path while the client is not reading: socket send buffer (~MiBs at
        // the most per message below) + writer channel (256) + session queue
        // (256). 32 KiB payloads keep the socket-buffer share of the
        // capacity at a handful-hundred messages on any default Linux
        // wmem, so 1024 events cannot fit and the tail is dropped.
        const PAYLOAD: usize = 32 * 1024;
        const BURST: u64 = 1024;
        // Generous overall watchdog: the green path only has to drain what
        // was buffered (tens of MiB in-process), but a loaded CI machine
        // gets room; the RED failure mode is the watchdog tripping after
        // the client has gone silent past its own per-call timeouts.
        const WATCHDOG: Duration = Duration::from_secs(20);

        let dir = tempfile::tempdir().unwrap();
        let (server, handler) = spawn_server(&dir);
        let path = server.socket_path().to_owned();
        let mut client = dev_client(&path);
        // Short per-call timeout so an idle (pre-fix) `next_event` returns
        // TimedOut quickly instead of blocking the watchdog out; still
        // enough for the resync's GetState to read past the backlog.
        client.set_request_timeout(Duration::from_millis(500));

        // The burst: publish while the client is NOT reading. The session
        // queue fills, the tail is dropped, the burst stops there.
        let notice = "x".repeat(PAYLOAD);
        for seq in 1..=BURST {
            handler.seq.store(seq, Ordering::SeqCst);
            handler.bus.publish(ServerMessage::Event(EventEnvelope {
                seq,
                event: Event::Notice {
                    level: NoticeLevel::Info,
                    message: notice.clone(),
                },
            }));
        }
        assert_eq!(
            handler.seq.load(Ordering::SeqCst),
            BURST,
            "fixture sanity: the daemon's newest seq is the burst end"
        );
        // Grace: let the forwarder/writer settle into their blocked state
        // before the client starts draining.
        std::thread::sleep(Duration::from_millis(200));

        // No further publish happens below until the client has learned.
        let deadline = Instant::now() + WATCHDOG;
        let mut delivered = 0u64;
        let mut recovery = None;
        while recovery.is_none() {
            assert!(
                Instant::now() < deadline,
                "client never learned the end-of-burst overflow: {delivered} \
                 events delivered, then silence — the drop is invisible \
                 without a later publish (X4)"
            );
            match client.next_event() {
                Ok(ClientEvent::Event(_)) => delivered += 1,
                Ok(resync @ ClientEvent::Resynchronized { .. }) => recovery = Some(resync),
                Err(ClientError::Io(io))
                    if io.kind() == std::io::ErrorKind::TimedOut
                        || io.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    continue; // "no event yet": re-poll inside the watchdog
                }
                Err(other) => panic!("unexpected failure while draining: {other}"),
            }
        }
        // The recovery was self-sufficed: the snapshot is stamped with the
        // burst's END — the seq of events the client provably never saw.
        match recovery.expect("the watchdog loop only exits with a recovery") {
            ClientEvent::Resynchronized {
                state,
                resumed_at_seq,
            } => {
                assert_eq!(resumed_at_seq, BURST);
                assert_eq!(state.latest_event_seq, Some(BURST));
            }
            ClientEvent::Event(envelope) => {
                panic!("expected a resync, got event {:?}", envelope.event)
            }
        }
        assert!(
            delivered < BURST,
            "the burst tail was dropped, so the client cannot have seen every \
             event; {delivered} were delivered before the signal"
        );

        // Post-recovery checks — after the client has learned, NOT triggers
        // for it: the overflowed session kept its subscription...
        assert_eq!(
            handler.bus.session_count(),
            1,
            "retain-on-Full: the overflowed session must stay subscribed"
        );
        // ...the cursor is a real seq (not poisoned by the signal), so the
        // next genuine event flows without another resync.
        handler.seq.store(BURST + 1, Ordering::SeqCst);
        handler.bus.publish(ServerMessage::Event(EventEnvelope {
            seq: BURST + 1,
            event: Event::Notice {
                level: NoticeLevel::Info,
                message: "after recovery".into(),
            },
        }));
        match client.next_event().unwrap() {
            ClientEvent::Event(envelope) => assert_eq!(envelope.seq, BURST + 1),
            ClientEvent::Resynchronized { .. } => {
                panic!("post-recovery events must flow without another resync")
            }
        }
    }

    /// Regression (rust-review finding 9): a stale or duplicate sequence
    /// number must be skipped, never delivered and never allowed to rewind
    /// the cursor (a rewind makes the next genuine event look like a gap
    /// and triggers a spurious resync).
    #[test]
    fn stale_events_are_skipped_without_rewinding() {
        let dir = tempfile::tempdir().unwrap();
        let (server, handler) = spawn_server(&dir);
        let path = server.socket_path().to_owned();
        let mut client = dev_client(&path);

        let publish = |seq: u64, message: &str| {
            handler.bus.publish(ServerMessage::Event(EventEnvelope {
                seq,
                event: Event::Notice {
                    level: NoticeLevel::Info,
                    message: message.into(),
                },
            }));
        };

        publish(1, "fresh");
        match client.next_event().unwrap() {
            ClientEvent::Event(envelope) => assert_eq!(envelope.seq, 1),
            ClientEvent::Resynchronized { .. } => panic!("unexpected resync"),
        }

        // A stale duplicate (already-seen seq) arrives, then a fresh event.
        publish(1, "stale duplicate");
        publish(2, "fresh after stale");
        match client.next_event().unwrap() {
            ClientEvent::Event(envelope) => {
                assert_eq!(envelope.seq, 2, "stale event must be skipped");
                let notice = match envelope.event {
                    Event::Notice { message, .. } => message,
                    other => panic!("expected notice, got {other:?}"),
                };
                assert_eq!(notice, "fresh after stale");
            }
            ClientEvent::Resynchronized { .. } => panic!("stale event must not trigger resync"),
        }
    }

    /// FR-127D / round-9 severity-bar disposition (M2 S14): the session
    /// subscribes to the event bus at ACCEPT — before the hello ack's
    /// `latest_event_seq` stamp is read — so events published in that
    /// window are BOTH buffered for the client AND at or below the stamp.
    /// The pre-fix cursor seeded itself from the stamp (`Some(stamp)`),
    /// so every pre-hello-buffered event classified as stale on arrival
    /// and was silently discarded: the daemon forwarded it, the client's
    /// event stream never saw it, and `next_event` went on waiting as if
    /// nothing had happened.
    ///
    /// The handler reproduces the window deterministically: the real
    /// server stamps the ack from `latest_event_seq()` (session.rs), so
    /// publishing INSIDE that call guarantees the events are queued (the
    /// session subscribed at accept, long before hello) before the stamp
    /// is read by the same call. The hello gate holds them until after
    /// the ack (WO-5), so the wire order is ack first, then the window's
    /// events — exactly the pre-hello-buffered shape.
    struct PreHelloWindowHandler {
        bus: EventBus,
        /// `(seq, message)` pairs published inside the stamp call, in
        /// order. The reserved marker seq may appear among them to
        /// interleave an X4 signal into the window.
        window: &'static [(u64, &'static str)],
    }

    impl PreHelloWindowHandler {
        /// The daemon's newest REAL seq — side-effect free, so GetState
        /// can stamp without re-publishing. The marker's reserved MAX
        /// never models the daemon's progress and is excluded.
        fn stamp(&self) -> u64 {
            self.window
                .iter()
                .map(|&(seq, _)| seq)
                .filter(|&seq| seq != EVENT_SEQ_RESYNC_NOW)
                .max()
                .unwrap_or(0)
        }
    }

    impl veilport_ipc::RequestHandler for PreHelloWindowHandler {
        fn daemon_version(&self) -> &str {
            "test-daemon"
        }
        fn latest_event_seq(&self) -> u64 {
            for &(seq, message) in self.window {
                self.bus.publish(ServerMessage::Event(EventEnvelope {
                    seq,
                    event: Event::Notice {
                        level: NoticeLevel::Info,
                        message: message.into(),
                    },
                }));
            }
            self.stamp()
        }
        fn handle(
            &self,
            _ctx: &veilport_ipc::SessionContext,
            request: Request,
        ) -> Result<RequestResult, RpcError> {
            match request {
                Request::Ping { nonce } => Ok(RequestResult::Pong { nonce }),
                Request::GetState => Ok(RequestResult::State {
                    state: DaemonState {
                        connection: None,
                        kill_switch: None,
                        forwarded_port: None,
                        agent_wait: None,
                        protocol_version: PROTOCOL_VERSION,
                        daemon_version: "test-daemon".into(),
                        vpn_state: VpnState::Disconnected,
                        network_integration: NetworkIntegration::Auto,
                        active_owner_uid: None,
                        latest_event_seq: Some(self.stamp()),
                        features: None,
                    },
                }),
                other => Err(RpcError::new(
                    RpcErrorCode::NotImplemented,
                    format!("{other:?}"),
                )),
            }
        }
        fn event_bus(&self) -> &EventBus {
            &self.bus
        }
    }

    /// S14 deliver-then-advance pin (the exactly-once invariant, part 1 —
    /// the pre-hello window): EVERY event the daemon forwarded reaches
    /// the client's event stream exactly once. Here events 1 and 2 are
    /// forwarded while both sit at or below the ack stamp 2 — the
    /// pre-fix code silently dropped both and then blocked on an empty
    /// queue until timeout.
    #[test]
    fn pre_hello_buffered_events_are_delivered_not_dropped() {
        let window: &'static [(u64, &'static str)] = &[(1, "buffered one"), (2, "buffered two")];
        let dir = tempfile::tempdir().unwrap();
        let handler = Arc::new(PreHelloWindowHandler {
            bus: EventBus::new(),
            window,
        });
        let server = veilport_ipc::test_util::TestServer::start(
            dir.path(),
            "pre-hello.sock",
            Arc::clone(&handler),
        )
        .expect("test server binds");
        let path = server.socket_path().to_owned();
        let mut client = dev_client(&path);
        // Short timeout so the pre-fix silent drop fails fast instead of
        // hanging: both forwarded events are swallowed as "stale" and
        // `next_event` is left waiting on an empty stream.
        client.set_request_timeout(std::time::Duration::from_millis(300));

        for (seq, message) in window {
            match client.next_event().unwrap() {
                ClientEvent::Event(envelope) => {
                    assert_eq!(envelope.seq, *seq);
                    match envelope.event {
                        Event::Notice { message: got, .. } => assert_eq!(got, *message),
                        other => panic!("expected notice, got {other:?}"),
                    }
                }
                ClientEvent::Resynchronized { .. } => {
                    panic!("a pre-hello-buffered event is not a gap: seq {seq}")
                }
            }
        }

        // Beyond the stamp the stream continues gap-free — the seeded
        // state must not manufacture a spurious resync either.
        handler.bus.publish(ServerMessage::Event(EventEnvelope {
            seq: 3,
            event: Event::Notice {
                level: NoticeLevel::Info,
                message: "after the stamp".into(),
            },
        }));
        match client.next_event().unwrap() {
            ClientEvent::Event(envelope) => assert_eq!(envelope.seq, 3),
            ClientEvent::Resynchronized { .. } => panic!("unexpected resync"),
        }
    }

    /// S14 pin (the exactly-once invariant, part 2 — a marker
    /// interleaving): the daemon's reserved X4 marker inside the
    /// pre-hello window must be intercepted BEFORE any cursor
    /// arithmetic — in the pinned scenario the cursor holds a DELIVERED
    /// seq (1) below the snapshot stamp (2). The marker never reaches
    /// the stream as an Event, its unmatchable seq never enters the
    /// cursor, and the recovery is LOUD: a resync whose snapshot
    /// accounts for the window's remaining buffered events, so nothing
    /// the daemon forwarded vanishes silently. (The interception itself
    /// is cursor-state-independent — the reserved-seq check precedes the
    /// cursor match — but an earlier draft of this comment claimed the
    /// pin covered the marker arriving "while the cursor is still
    /// uninitialized". It does not, and that state is
    /// production-unreachable: the forwarder emits the marker only
    /// AFTER forwarding a real event (session.rs `forward_events`), and
    /// the writer's FIFO hands the SDK that real event — initializing
    /// the cursor, by delivery or by the floor resync — before the
    /// marker. Claim corrected in the S14 review round per the round-2
    /// precedent.)
    #[test]
    fn marker_interleaved_in_the_pre_hello_window_resyncs_loudly() {
        let window: &'static [(u64, &'static str)] = &[
            (1, "buffered one"),
            (
                EVENT_SEQ_RESYNC_NOW,
                "event queue overflowed; resynchronize",
            ),
            (2, "buffered two"),
        ];
        let dir = tempfile::tempdir().unwrap();
        let handler = Arc::new(PreHelloWindowHandler {
            bus: EventBus::new(),
            window,
        });
        let server = veilport_ipc::test_util::TestServer::start(
            dir.path(),
            "pre-hello-marker.sock",
            Arc::clone(&handler),
        )
        .expect("test server binds");
        let path = server.socket_path().to_owned();
        let mut client = dev_client(&path);
        client.set_request_timeout(std::time::Duration::from_millis(300));

        // The window opens with a real delivery: event 1 initializes the
        // cursor (deliver-then-advance), even though it sits below the
        // stamp 2.
        match client.next_event().unwrap() {
            ClientEvent::Event(envelope) => assert_eq!(envelope.seq, 1),
            ClientEvent::Resynchronized { .. } => {
                panic!("the first forwarded event must be delivered, not resynced past")
            }
        }

        // The interleaved marker: a loud resync, never an Event, with the
        // cursor landing on the snapshot's stamp 2 — the reserved seq
        // must not poison it.
        match client.next_event().unwrap() {
            ClientEvent::Resynchronized {
                state,
                resumed_at_seq,
            } => {
                assert_eq!(
                    resumed_at_seq, 2,
                    "the marker's reserved seq must never enter the cursor"
                );
                assert_eq!(state.latest_event_seq, Some(2));
            }
            ClientEvent::Event(envelope) => {
                panic!("the reserved marker surfaced as an event: {envelope:?}")
            }
        }

        // Buffered event 2 was discarded as snapshot-covered by the loud
        // resync above; the first event BEYOND the stamp flows with no
        // spurious gap — proving the cursor holds the real seq 2, not MAX.
        handler.bus.publish(ServerMessage::Event(EventEnvelope {
            seq: 3,
            event: Event::Notice {
                level: NoticeLevel::Info,
                message: "after the marker".into(),
            },
        }));
        match client.next_event().unwrap() {
            ClientEvent::Event(envelope) => assert_eq!(envelope.seq, 3),
            ClientEvent::Resynchronized { .. } => panic!("unexpected resync after the marker"),
        }
    }

    /// Codex PR review round 2, finding 1 (P2): the resync snapshot is a
    /// SEPARATE `GetState` request, so events published while it is in
    /// flight are already reflected in the snapshot the response carries.
    /// Pre-fix, the SDK reset its cursor to the gap event's sequence and
    /// replayed those buffered older events AFTER the newer snapshot —
    /// regressing the client's displayed state. The daemon now stamps the
    /// snapshot with its own sequence; the SDK must advance the cursor to
    /// that stamp and drop buffered events the snapshot already covers.
    #[test]
    fn resync_snapshot_advances_the_cursor_to_its_own_sequence() {
        /// Mirrors the production race deterministically: the GetState
        /// handler publishes further events BEFORE answering, so the
        /// snapshot is always newer than the gap event that triggered it.
        struct RacyStateHandler {
            bus: EventBus,
            seq: AtomicU64,
        }

        impl veilport_ipc::RequestHandler for RacyStateHandler {
            fn daemon_version(&self) -> &str {
                "test-daemon"
            }
            fn latest_event_seq(&self) -> u64 {
                self.seq.load(Ordering::SeqCst)
            }
            fn handle(
                &self,
                _ctx: &veilport_ipc::SessionContext,
                request: Request,
            ) -> Result<RequestResult, RpcError> {
                match request {
                    Request::Ping { nonce } => Ok(RequestResult::Pong { nonce }),
                    Request::GetState => {
                        // Events 3 and 4 land WHILE the snapshot request is
                        // being served; the daemon state (stamped 4) already
                        // includes them.
                        for seq in [3u64, 4] {
                            self.seq.store(seq, Ordering::SeqCst);
                            self.bus.publish(ServerMessage::Event(EventEnvelope {
                                seq,
                                event: Event::Notice {
                                    level: NoticeLevel::Info,
                                    message: format!("event {seq}"),
                                },
                            }));
                        }
                        Ok(RequestResult::State {
                            state: DaemonState {
                                connection: None,
                                kill_switch: None,
                                forwarded_port: None,
                                agent_wait: None,
                                protocol_version: PROTOCOL_VERSION,
                                daemon_version: "test-daemon".into(),
                                vpn_state: VpnState::Disconnected,
                                network_integration: NetworkIntegration::Auto,
                                active_owner_uid: None,
                                latest_event_seq: Some(self.seq.load(Ordering::SeqCst)),
                                features: None,
                            },
                        })
                    }
                    other => Err(RpcError::new(
                        RpcErrorCode::NotImplemented,
                        format!("{other:?}"),
                    )),
                }
            }
            fn event_bus(&self) -> &EventBus {
                &self.bus
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let handler = Arc::new(RacyStateHandler {
            bus: EventBus::new(),
            seq: AtomicU64::new(0),
        });
        let server = veilport_ipc::test_util::TestServer::start(
            dir.path(),
            "racy.sock",
            Arc::clone(&handler),
        )
        .expect("test server binds");
        let path = server.socket_path().to_owned();
        let mut client = dev_client(&path);
        // Handshake reports seq 0, so the client expects event 1 next.

        // Event 1 is lost; event 2 arrives first and triggers the resync.
        handler.seq.store(2, Ordering::SeqCst);
        handler.bus.publish(ServerMessage::Event(EventEnvelope {
            seq: 2,
            event: Event::Notice {
                level: NoticeLevel::Info,
                message: "gap event".into(),
            },
        }));

        match client.next_event().unwrap() {
            ClientEvent::Resynchronized { resumed_at_seq, .. } => assert_eq!(
                resumed_at_seq, 4,
                "the cursor must advance to the snapshot's stamped sequence, \
                 not the gap event's 2"
            ),
            ClientEvent::Event(envelope) => {
                panic!("expected resync, got event {:?}", envelope.event)
            }
        }

        // Events 3 and 4 (already reflected in the snapshot) must never be
        // delivered after it; the next delivery is the first event BEYOND
        // the snapshot.
        handler.seq.store(5, Ordering::SeqCst);
        handler.bus.publish(ServerMessage::Event(EventEnvelope {
            seq: 5,
            event: Event::Notice {
                level: NoticeLevel::Info,
                message: "after snapshot".into(),
            },
        }));
        match client.next_event().unwrap() {
            ClientEvent::Event(envelope) => assert_eq!(
                envelope.seq, 5,
                "snapshot-covered events 3/4 must be suppressed, not replayed"
            ),
            ClientEvent::Resynchronized { .. } => panic!("unexpected second resync"),
        }
    }

    /// QA mutation gap (item G1): daemons that predate the snapshot stamp
    /// (or any None-stamping daemon) must still resynchronize through the
    /// gap-event fallback — `latest_event_seq.unwrap_or(envelope.seq)`.
    /// The mutation `unwrap_or(u64::MAX)` passed the whole suite because
    /// no test exercised the None branch end-to-end; the cursor would
    /// have jumped to MAX and swallowed every subsequent event as stale.
    #[test]
    fn legacy_daemon_without_a_stamp_resyncs_via_the_gap_event() {
        /// Mirrors a pre-stamp daemon: the snapshot carries no sequence.
        struct LegacyStateHandler {
            bus: EventBus,
        }
        impl veilport_ipc::RequestHandler for LegacyStateHandler {
            fn daemon_version(&self) -> &str {
                "legacy-daemon"
            }
            fn latest_event_seq(&self) -> u64 {
                0
            }
            fn handle(
                &self,
                _ctx: &veilport_ipc::SessionContext,
                request: Request,
            ) -> Result<RequestResult, RpcError> {
                match request {
                    Request::Ping { nonce } => Ok(RequestResult::Pong { nonce }),
                    Request::GetState => Ok(RequestResult::State {
                        state: DaemonState {
                            connection: None,
                            kill_switch: None,
                            forwarded_port: None,
                            agent_wait: None,
                            protocol_version: PROTOCOL_VERSION,
                            daemon_version: "legacy-daemon".into(),
                            vpn_state: VpnState::Disconnected,
                            network_integration: NetworkIntegration::Auto,
                            active_owner_uid: None,
                            // The legacy wire shape: no stamp on the wire.
                            latest_event_seq: None,
                            features: None,
                        },
                    }),
                    other => Err(RpcError::new(
                        RpcErrorCode::NotImplemented,
                        format!("{other:?}"),
                    )),
                }
            }
            fn event_bus(&self) -> &EventBus {
                &self.bus
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let handler = Arc::new(LegacyStateHandler {
            bus: EventBus::new(),
        });
        let server = veilport_ipc::test_util::TestServer::start(
            dir.path(),
            "legacy.sock",
            Arc::clone(&handler),
        )
        .expect("test server binds");
        let path = server.socket_path().to_owned();
        let mut client = dev_client(&path);
        // Handshake reports seq 0, so the client expects event 1 next.

        // Event 1 is lost; event 2 arrives first and triggers the resync
        // against an unstamped snapshot.
        handler.bus.publish(ServerMessage::Event(EventEnvelope {
            seq: 2,
            event: Event::Notice {
                level: NoticeLevel::Info,
                message: "gap on a legacy daemon".into(),
            },
        }));
        match client.next_event().unwrap() {
            ClientEvent::Resynchronized {
                state,
                resumed_at_seq,
            } => {
                // The fallback cursor is the gap event's own sequence —
                // not u64::MAX, not the handshake's 0.
                assert_eq!(
                    resumed_at_seq, 2,
                    "an unstamped snapshot must fall back to the gap event"
                );
                assert_eq!(state.latest_event_seq, None);
                assert_eq!(state.daemon_version, "legacy-daemon");
            }
            ClientEvent::Event(envelope) => {
                panic!("expected resync, got event {:?}", envelope.event)
            }
        }

        // The cursor landed on 2, so event 3 flows normally afterwards —
        // a MAX cursor would have swallowed it as stale forever.
        handler.bus.publish(ServerMessage::Event(EventEnvelope {
            seq: 3,
            event: Event::Notice {
                level: NoticeLevel::Info,
                message: "after legacy resync".into(),
            },
        }));
        match client.next_event().unwrap() {
            ClientEvent::Event(envelope) => assert_eq!(envelope.seq, 3),
            ClientEvent::Resynchronized { .. } => panic!("unexpected second resync"),
        }
    }

    /// QA mutation gap (item G4): when the snapshot's stamp LAGS the gap
    /// event (a daemon that stamped before later events were published),
    /// the cursor must take the max of the two — dropping the `.max()`
    /// passed the suite because every existing fixture stamped at or
    /// above the gap event. Here the daemon stamps 2 while the gap event
    /// is 4 and a covered event 3 lands mid-request: the cursor must be
    /// 4, and event 3 must never replay after the snapshot.
    #[test]
    fn resync_cursor_takes_the_max_when_the_stamp_lags_the_gap() {
        /// Publishes event 3 while serving GetState, then answers with a
        /// stale stamp of 2 — a snapshot that lags what it was racing.
        struct LaggingStampHandler {
            bus: EventBus,
        }
        impl veilport_ipc::RequestHandler for LaggingStampHandler {
            fn daemon_version(&self) -> &str {
                "lagging-daemon"
            }
            fn latest_event_seq(&self) -> u64 {
                0
            }
            fn handle(
                &self,
                _ctx: &veilport_ipc::SessionContext,
                request: Request,
            ) -> Result<RequestResult, RpcError> {
                match request {
                    Request::Ping { nonce } => Ok(RequestResult::Pong { nonce }),
                    Request::GetState => {
                        self.bus.publish(ServerMessage::Event(EventEnvelope {
                            seq: 3,
                            event: Event::Notice {
                                level: NoticeLevel::Info,
                                message: "buffered mid-request".into(),
                            },
                        }));
                        Ok(RequestResult::State {
                            state: DaemonState {
                                connection: None,
                                kill_switch: None,
                                forwarded_port: None,
                                agent_wait: None,
                                protocol_version: PROTOCOL_VERSION,
                                daemon_version: "lagging-daemon".into(),
                                vpn_state: VpnState::Disconnected,
                                network_integration: NetworkIntegration::Auto,
                                active_owner_uid: None,
                                latest_event_seq: Some(2),
                                features: None,
                            },
                        })
                    }
                    other => Err(RpcError::new(
                        RpcErrorCode::NotImplemented,
                        format!("{other:?}"),
                    )),
                }
            }
            fn event_bus(&self) -> &EventBus {
                &self.bus
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let handler = Arc::new(LaggingStampHandler {
            bus: EventBus::new(),
        });
        let server = veilport_ipc::test_util::TestServer::start(
            dir.path(),
            "lagging.sock",
            Arc::clone(&handler),
        )
        .expect("test server binds");
        let path = server.socket_path().to_owned();
        let mut client = dev_client(&path);
        // Handshake reports seq 0, so the client expects event 1 next.

        // Events 1-3 are lost; event 4 arrives first and triggers the
        // resync, during which event 3 is published and buffered while the
        // snapshot comes back stamped 2.
        handler.bus.publish(ServerMessage::Event(EventEnvelope {
            seq: 4,
            event: Event::Notice {
                level: NoticeLevel::Info,
                message: "gap event".into(),
            },
        }));
        match client.next_event().unwrap() {
            ClientEvent::Resynchronized { resumed_at_seq, .. } => assert_eq!(
                resumed_at_seq, 4,
                "the cursor must take max(stamp 2, gap 4) — a stamp-only \
                 cursor would rewind below the gap event the client saw"
            ),
            ClientEvent::Event(envelope) => {
                panic!("expected resync, got event {:?}", envelope.event)
            }
        }

        // Buffered event 3 (below the cursor) must never replay; the next
        // delivery is the first event BEYOND the cursor.
        handler.bus.publish(ServerMessage::Event(EventEnvelope {
            seq: 5,
            event: Event::Notice {
                level: NoticeLevel::Info,
                message: "after the lagging stamp".into(),
            },
        }));
        match client.next_event().unwrap() {
            ClientEvent::Event(envelope) => assert_eq!(
                envelope.seq, 5,
                "a covered event replayed after the snapshot — the cursor \
                 fell back to the lagging stamp"
            ),
            ClientEvent::Resynchronized { .. } => panic!("unexpected second resync"),
        }
    }

    #[test]
    fn missing_daemon_maps_to_exit_thirteen() {
        let err = VeilportClient::connect_to(
            Path::new("/nonexistent/veilport.sock"),
            ClientSurface::Cli,
            IpcSecurityChecks::dev_unchecked(),
        )
        .err()
        .expect("connect must fail without a daemon");
        assert_eq!(err.exit_code(), 13);
    }

    /// Rust-review findings 4+5 (M1.1 redesign): a daemon that completes
    /// the handshake but never answers a request is a TRANSPORT failure —
    /// exit 13 (daemon unavailable), not exit 1 (generic) — and after such
    /// a failure the client must fail fast with a reconnect instruction
    /// instead of silently retrying a desynchronized stream.
    #[test]
    fn unresponsive_daemon_is_transport_failure_and_poisons_the_client() {
        use std::os::unix::net::UnixListener;
        use std::time::Instant;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("silent.sock");
        let listener = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            // Complete the handshake, then swallow every request forever.
            let _ =
                veilport_ipc::frame::read_msg::<_, veilport_frontend_api::ClientMessage>(&mut peer);
            let _ = veilport_ipc::frame::write_msg(
                &mut peer,
                &ServerMessage::HelloAck(veilport_frontend_api::HelloAck {
                    protocol_version: 1,
                    daemon_version: "silent".into(),
                    latest_event_seq: 0,
                }),
            );
            while veilport_ipc::frame::read_msg::<_, veilport_frontend_api::ClientMessage>(
                &mut peer,
            )
            .is_ok()
            {}
        });

        let mut client = VeilportClient::connect_to(
            &path,
            ClientSurface::Other,
            IpcSecurityChecks::dev_unchecked(),
        )
        .unwrap();
        client.set_request_timeout(std::time::Duration::from_millis(150));

        let started = Instant::now();
        let err = client.state().expect_err("silent daemon must fail");
        assert_eq!(
            err.exit_code(),
            13,
            "transport failure is daemon-unavailable"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(5));

        // The poisoned client fails fast on the next call.
        let started = Instant::now();
        let err = client.state().expect_err("poisoned client must fail");
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(err.exit_code(), 13);
        assert!(
            err.to_string().to_lowercase().contains("reconnect"),
            "poisoned error should instruct a reconnect, got: {err}"
        );
    }

    /// The full RPC-code → exit-code table against PRD 9.8, so a silent
    /// mapping rot fails here instead of in a user's script.
    #[test]
    fn rpc_exit_code_table_matches_prd_9_8() {
        use RpcErrorCode as C;
        let table = [
            (C::NotImplemented, 1u8),
            (C::InvalidParams, 2),
            (C::NotAuthenticated, 3),
            (C::EntitlementMissing, 4),
            (C::NoEligibleServer, 5),
            (C::NetworkUnavailable, 6),
            (C::TunnelFailed, 7),
            (C::KillSwitchFailed, 8),
            (C::DnsConfigFailed, 9),
            (C::FirewallFailed, 10),
            (C::SplitTunnelFailed, 11),
            (C::PortForwardingFailed, 12),
            (C::DaemonBusy, 1),
            (C::UnsupportedProtocol, 1),
            (C::ConfigInvalid, 15),
            (C::CredentialBackendUnavailable, 16),
            (C::SecureCoreUnavailable, 17),
            (C::ProtocolUnavailable, 18),
            // M2 S2 additions: PRD 9.8 has no dedicated slots for the
            // auth/refresh failure modes, so they map to the general
            // error until the S9 client surface assigns any it owns;
            // persistence-unhealthy IS the credential-backend slot.
            (C::UpstreamCapabilityBlocked, 1),
            (C::UnsupportedChallenge, 1),
            (C::ConfirmationRequired, 1),
            (C::RateLimited, 1),
            (C::CredentialPersistenceUnhealthy, 16),
            (C::Internal, 1),
            (C::PermissionDenied, 14),
        ];
        for (code, expected) in table {
            assert_eq!(
                rpc_exit_code(code),
                expected,
                "wrong exit code for {code:?}"
            );
            // FR-127P: the error code travels with the exit code.
            let error = ClientError::Rpc(RpcError::new(code, "x"));
            assert_eq!(error.exit_code(), expected);
            assert_eq!(error.error_code(), CliErrorCode::from(code));
        }
        let io = ClientError::Io(std::io::Error::other("gone"));
        assert_eq!(io.error_code(), CliErrorCode::DaemonUnavailable);
        assert_eq!(io.exit_code(), 13);
    }

    /// M6 slice 2: the connect modifiers ride the request verbatim,
    /// and a modifier-free connect sends NO modifiers field at all
    /// (the additive-optional wire rule — never an empty object that
    /// an older daemon would have to interpret).
    #[test]
    fn connect_modifiers_ride_the_request_verbatim() {
        use veilport_frontend_api::{ConnectModifiers, NatMode, NetshieldLevel};

        #[derive(Default)]
        struct RecordingHandler {
            bus: EventBus,
            seen: std::sync::Mutex<Vec<Request>>,
        }
        impl veilport_ipc::RequestHandler for RecordingHandler {
            fn daemon_version(&self) -> &str {
                "recording-daemon"
            }
            fn latest_event_seq(&self) -> u64 {
                0
            }
            fn handle(
                &self,
                _ctx: &veilport_ipc::SessionContext,
                request: Request,
            ) -> Result<RequestResult, RpcError> {
                match request {
                    Request::Ping { nonce } => Ok(RequestResult::Pong { nonce }),
                    Request::Connect { .. } => {
                        self.seen.lock().unwrap().push(request);
                        Ok(RequestResult::Acknowledged)
                    }
                    other => Err(RpcError::new(
                        RpcErrorCode::NotImplemented,
                        format!("{other:?}"),
                    )),
                }
            }
            fn event_bus(&self) -> &EventBus {
                &self.bus
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let handler = Arc::new(RecordingHandler::default());
        let server = veilport_ipc::test_util::TestServer::start(
            dir.path(),
            "modifiers.sock",
            Arc::clone(&handler),
        )
        .expect("test server binds");
        let path = server.socket_path().to_owned();
        let mut client = dev_client(&path);

        let modifiers = ConnectModifiers {
            netshield: Some(NetshieldLevel::Off),
            nat: Some(NatMode::Moderate),
            vpn_accelerator: Some(false),
        };
        client
            .connect_vpn_with_modifiers(ConnectTarget::Fastest, modifiers.clone())
            .unwrap();
        client.connect_vpn(ConnectTarget::Fastest).unwrap();
        // An all-`None` modifier set is NO override — sent as absent.
        client
            .connect_vpn_with_modifiers(ConnectTarget::Fastest, ConnectModifiers::default())
            .unwrap();

        let seen = handler.seen.lock().unwrap();
        let modifiers_of = |request: &Request| match request {
            Request::Connect { modifiers, .. } => modifiers.clone(),
            other => panic!("expected Connect, got {other:?}"),
        };
        assert_eq!(modifiers_of(&seen[0]), Some(modifiers));
        assert_eq!(modifiers_of(&seen[1]), None);
        assert_eq!(modifiers_of(&seen[2]), None);
    }
}

#[cfg(test)]
mod socket_resolution_tests {
    use super::*;

    /// Codex PR review finding 6 (P2): an explicit --socket must WIN over
    /// VEILPORT_SOCKET. The pre-fix branch resolved the environment first,
    /// so `daemon stop --socket /run/veilport-test.sock` with the env set
    /// acted on a different daemon than the one named on the command line —
    /// contradicting the CLI help, where the env is only part of the default.
    /// Pure fn (env passed in) because edition 2024 makes set_var unsafe and
    /// the workspace denies unsafe_code — same seam pattern as checks_for.
    #[test]
    fn explicit_socket_beats_environment_beats_default() {
        assert_eq!(
            resolve_socket_path(Some(Path::new("/run/explicit.sock")), Some("/run/env.sock")),
            PathBuf::from("/run/explicit.sock")
        );
        assert_eq!(
            resolve_socket_path(None, Some("/run/env.sock")),
            PathBuf::from("/run/env.sock")
        );
        assert_eq!(
            resolve_socket_path(Some(Path::new("/run/explicit.sock")), None),
            PathBuf::from("/run/explicit.sock")
        );
        assert_eq!(
            resolve_socket_path(None, None),
            PathBuf::from(DEFAULT_SOCKET_PATH)
        );
    }

    /// The rename alias: --socket > VEILPORT_SOCKET > the deprecated
    /// `legacy::LEGACY_SOCKET_ENV` > default, across the full presence
    /// space.
    #[test]
    fn rename_alias_precedence_over_every_input_combination() {
        let flag = Some(Path::new("/run/flag.sock"));
        // (flag, VEILPORT_SOCKET, legacy env, expected path, expected source)
        type Case<'a> = (
            Option<&'a Path>,
            Option<&'a str>,
            Option<&'a str>,
            &'a str,
            SocketSource,
        );
        let cases: [Case<'_>; 8] = [
            (
                flag,
                Some("/new"),
                Some("/old"),
                "/run/flag.sock",
                SocketSource::Flag,
            ),
            (
                flag,
                None,
                Some("/old"),
                "/run/flag.sock",
                SocketSource::Flag,
            ),
            (
                flag,
                Some("/new"),
                None,
                "/run/flag.sock",
                SocketSource::Flag,
            ),
            (flag, None, None, "/run/flag.sock", SocketSource::Flag),
            (None, Some("/new"), Some("/old"), "/new", SocketSource::Env),
            (None, Some("/new"), None, "/new", SocketSource::Env),
            (None, None, Some("/old"), "/old", SocketSource::LegacyEnv),
            (None, None, None, DEFAULT_SOCKET_PATH, SocketSource::Default),
        ];
        for (flag, env, legacy_env, path, source) in cases {
            let resolved = resolve_socket(flag, env, legacy_env);
            assert_eq!(
                resolved,
                ResolvedSocket {
                    path: PathBuf::from(path),
                    source
                },
                "flag={flag:?} env={env:?} legacy={legacy_env:?}"
            );
        }
        // The legacy-unaware wrapper never reads the alias.
        assert_eq!(
            resolve_socket_path(None, None),
            PathBuf::from(DEFAULT_SOCKET_PATH)
        );
    }

    #[test]
    fn only_legacy_sources_carry_a_one_line_deprecation_notice() {
        let notice = resolve_socket(None, None, Some("/old"))
            .deprecation_notice()
            .expect("the alias env warns");
        assert!(notice.contains(legacy::LEGACY_SOCKET_ENV) && notice.contains(SOCKET_ENV));
        assert!(
            !notice.contains("/old"),
            "the notice names the variable, not its value"
        );
        assert!(!notice.contains('\n'));
        let fallback = ResolvedSocket {
            path: PathBuf::from(legacy::LEGACY_DEFAULT_SOCKET_PATH),
            source: SocketSource::LegacyDefault,
        };
        let notice = fallback.deprecation_notice().expect("the fallback warns");
        assert!(notice.contains(legacy::LEGACY_DEFAULT_SOCKET_PATH) && !notice.contains('\n'));
        for resolved in [
            resolve_socket(Some(Path::new("/f")), None, Some("/old")),
            resolve_socket(None, Some("/new"), Some("/old")),
            resolve_socket(None, None, None),
        ] {
            assert_eq!(resolved.deprecation_notice(), None, "{resolved:?}");
        }
    }

    fn fake_fs(present: &'static [&'static str]) -> impl Fn(&Path) -> std::io::Result<()> {
        move |path| {
            if present.iter().any(|p| Path::new(p) == path) {
                Ok(())
            } else {
                Err(std::io::ErrorKind::NotFound.into())
            }
        }
    }

    #[test]
    fn missing_new_default_falls_back_to_an_existing_legacy_socket() {
        let resolved = resolve_socket(None, None, None)
            .with_legacy_default_fallback(fake_fs(&[legacy::LEGACY_DEFAULT_SOCKET_PATH]));
        assert_eq!(
            resolved,
            ResolvedSocket {
                path: PathBuf::from(legacy::LEGACY_DEFAULT_SOCKET_PATH),
                source: SocketSource::LegacyDefault,
            }
        );
    }

    #[test]
    fn present_new_default_wins_over_the_legacy_socket() {
        let resolved = resolve_socket(None, None, None).with_legacy_default_fallback(fake_fs(&[
            DEFAULT_SOCKET_PATH,
            legacy::LEGACY_DEFAULT_SOCKET_PATH,
        ]));
        assert_eq!(resolved.source, SocketSource::Default);
        assert_eq!(resolved.path, PathBuf::from(DEFAULT_SOCKET_PATH));
    }

    #[test]
    fn neither_socket_present_keeps_the_new_default() {
        let resolved = resolve_socket(None, None, None).with_legacy_default_fallback(fake_fs(&[]));
        assert_eq!(resolved.source, SocketSource::Default);
        assert_eq!(resolved.path, PathBuf::from(DEFAULT_SOCKET_PATH));
    }

    #[test]
    fn a_non_enoent_probe_error_does_not_fall_back() {
        // EACCES on the new default is not "absent": dial it and let the
        // connect report the real error rather than silently using another
        // daemon's socket.
        let probe = |path: &Path| -> std::io::Result<()> {
            if path == Path::new(DEFAULT_SOCKET_PATH) {
                Err(std::io::ErrorKind::PermissionDenied.into())
            } else {
                Ok(())
            }
        };
        let resolved = resolve_socket(None, None, None).with_legacy_default_fallback(probe);
        assert_eq!(resolved.source, SocketSource::Default);
    }

    #[test]
    fn explicit_choices_never_fall_back() {
        let only_legacy = fake_fs(&[legacy::LEGACY_DEFAULT_SOCKET_PATH]);
        for resolved in [
            resolve_socket(Some(Path::new("/missing/flag.sock")), None, None),
            resolve_socket(None, Some("/missing/env.sock"), None),
            resolve_socket(None, None, Some("/missing/old-env.sock")),
        ] {
            let after = resolved.clone().with_legacy_default_fallback(&only_legacy);
            assert_eq!(after, resolved);
        }
    }
}

/// Redesign slice 4: the listing, recents and pins wrappers, and the
/// bounded event poll, against a scripted daemon.
#[cfg(test)]
mod slice4_tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::time::Duration;
    use veilport_frontend_api::{
        CatalogRevision, ServerCatalogPage, ServerEntry, ServerFeatureFlags, ServerFilter,
        ServerStatus, UserLists,
    };
    use veilport_ipc::EventBus;

    fn row(name: &str, country: &str, load: u8) -> ServerEntry {
        ServerEntry {
            id: format!("id-{name}"),
            name: name.into(),
            entry_country: country.into(),
            exit_country: country.into(),
            city: Some("City".into()),
            state: None,
            load: Some(load),
            tier: 0,
            features: ServerFeatureFlags::default(),
            status: ServerStatus::Online,
            locked: None,
        }
    }

    /// Serves five rows two per page. The first `revision_changes`
    /// later-page reads refuse with `catalog-revision-changed`.
    struct Lister {
        bus: EventBus,
        revision_changes: AtomicUsize,
        first_pages: AtomicUsize,
        pinned: std::sync::Mutex<Vec<ConnectTarget>>,
        seq: AtomicU64,
    }

    impl Lister {
        fn new(revision_changes: usize) -> Arc<Self> {
            Arc::new(Self {
                bus: EventBus::new(),
                revision_changes: AtomicUsize::new(revision_changes),
                first_pages: AtomicUsize::new(0),
                pinned: std::sync::Mutex::new(Vec::new()),
                seq: AtomicU64::new(0),
            })
        }
    }

    fn rows() -> Vec<ServerEntry> {
        vec![
            row("SE#1", "SE", 5),
            row("CH#2", "CH", 40),
            row("CH#1", "CH", 10),
            row("GB#1", "GB", 20),
            row("GB#2", "GB", 30),
        ]
    }

    impl veilport_ipc::RequestHandler for Lister {
        fn daemon_version(&self) -> &str {
            "lister"
        }
        fn latest_event_seq(&self) -> u64 {
            self.seq.load(Ordering::SeqCst)
        }
        fn event_bus(&self) -> &EventBus {
            &self.bus
        }
        fn handle(
            &self,
            _ctx: &veilport_ipc::SessionContext,
            request: Request,
        ) -> Result<RequestResult, RpcError> {
            match request {
                Request::ListServers {
                    offset,
                    revision,
                    fastest,
                    ..
                } => {
                    let current = CatalogRevision {
                        etag: Some("\"r\"".into()),
                        fetched_unix: 7,
                    };
                    if offset == 0 {
                        self.first_pages.fetch_add(1, Ordering::SeqCst);
                    } else {
                        assert_eq!(revision.as_ref(), Some(&current), "later pages name it");
                        let left = self.revision_changes.load(Ordering::SeqCst);
                        if left > 0 {
                            self.revision_changes.store(left - 1, Ordering::SeqCst);
                            return Err(veilport_frontend_api::catalog_revision_changed());
                        }
                    }
                    let all = rows();
                    let start = usize::try_from(offset).unwrap();
                    let end = (start + 2).min(all.len());
                    Ok(RequestResult::ServerPage {
                        page: Box::new(ServerCatalogPage {
                            revision: Some(current),
                            entitlement_known: true,
                            rows: all[start..end].to_vec(),
                            next_offset: (end < all.len()).then_some(end as u64),
                            total_rows: all.len() as u64,
                            fastest: None,
                            // The pick is refused here, as for a
                            // free plan in a paid-only country.
                            fastest_refusal: fastest.then(|| {
                                RpcError::new(RpcErrorCode::NoEligibleServer, "nothing eligible")
                            }),
                        }),
                    })
                }
                Request::ListRecents => Ok(RequestResult::UserLists {
                    lists: UserLists {
                        recents: Vec::new(),
                        pinned: self.pinned.lock().unwrap().clone(),
                    },
                }),
                Request::Pin { target } => {
                    let mut pinned = self.pinned.lock().unwrap();
                    if !pinned.contains(&target) {
                        pinned.push(target);
                    }
                    Ok(RequestResult::UserLists {
                        lists: UserLists {
                            recents: Vec::new(),
                            pinned: pinned.clone(),
                        },
                    })
                }
                Request::Unpin { target } => {
                    let mut pinned = self.pinned.lock().unwrap();
                    pinned.retain(|kept| *kept != target);
                    Ok(RequestResult::UserLists {
                        lists: UserLists {
                            recents: Vec::new(),
                            pinned: pinned.clone(),
                        },
                    })
                }
                Request::GetSettings => Err(RpcError::new(
                    RpcErrorCode::ConfigInvalid,
                    "the stored overlay is invalid",
                )),
                other => Err(RpcError::new(
                    RpcErrorCode::NotImplemented,
                    format!("{other:?}"),
                )),
            }
        }
    }

    fn linked(
        handler: Arc<Lister>,
    ) -> (
        tempfile::TempDir,
        veilport_ipc::test_util::TestServer,
        VeilportClient,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let server =
            veilport_ipc::test_util::TestServer::start(dir.path(), "s.sock", handler).unwrap();
        let client = VeilportClient::connect_to(
            server.socket_path(),
            ClientSurface::Other,
            IpcSecurityChecks::dev_unchecked(),
        )
        .unwrap();
        (dir, server, client)
    }

    #[test]
    fn list_servers_reads_every_page_into_the_tree() {
        let (_dir, _server, mut client) = linked(Lister::new(0));
        let catalog = client.list_servers(ServerFilter::default(), false).unwrap();
        let codes: Vec<&str> = catalog.countries.iter().map(|c| c.code.as_str()).collect();
        assert_eq!(codes, ["CH", "GB", "SE"]);
        assert_eq!(catalog.servers().count(), 5);
        let ch = &catalog.countries[0];
        assert_eq!(ch.server_count, 2);
        assert_eq!(ch.min_load, Some(10));
        assert_eq!(ch.cities[0].servers[0].name, "CH#1", "lowest load first");
        assert!(catalog.entitlement_known);
        assert_eq!(catalog.revision.unwrap().fetched_unix, 7);
    }

    /// A refused fastest pick does not cost the rows: the listing
    /// comes back with the typed refusal beside it.
    #[test]
    fn list_servers_keeps_the_rows_when_the_fastest_pick_is_refused() {
        let (_dir, _server, mut client) = linked(Lister::new(0));
        let catalog = client.list_servers(ServerFilter::default(), true).unwrap();
        assert_eq!(catalog.servers().count(), 5);
        assert_eq!(catalog.fastest, None);
        assert_eq!(
            catalog.fastest_refusal.map(|refusal| refusal.code),
            Some(RpcErrorCode::NoEligibleServer)
        );
        let plain = client.list_servers(ServerFilter::default(), false).unwrap();
        assert_eq!(plain.fastest_refusal, None);
    }

    #[test]
    fn list_servers_restarts_when_the_catalog_changes_mid_read() {
        let handler = Lister::new(1);
        let (_dir, _server, mut client) = linked(Arc::clone(&handler));
        let catalog = client.list_servers(ServerFilter::default(), false).unwrap();
        assert_eq!(catalog.servers().count(), 5);
        assert_eq!(handler.first_pages.load(Ordering::SeqCst), 2, "one restart");

        let handler = Lister::new(usize::MAX);
        let (_dir, _server, mut client) = linked(Arc::clone(&handler));
        let error = client
            .list_servers(ServerFilter::default(), false)
            .unwrap_err();
        assert!(error.to_string().contains("kept changing"), "{error}");
        assert_eq!(
            handler.first_pages.load(Ordering::SeqCst),
            SERVERS_LIST_MAX_RESTARTS
        );
    }

    #[test]
    fn pins_and_settings_map_their_replies() {
        let (_dir, _server, mut client) = linked(Lister::new(0));
        let target = ConnectTarget::Country {
            country: "CH".into(),
        };
        assert_eq!(
            client.pin(target.clone()).unwrap().pinned,
            vec![target.clone()]
        );
        assert_eq!(client.list_recents().unwrap().pinned, vec![target.clone()]);
        assert!(client.unpin(target).unwrap().pinned.is_empty());
        let error = client.get_settings().unwrap_err();
        assert_eq!(
            error.exit_code(),
            15,
            "ConfigInvalid is the config exit code"
        );
    }

    #[test]
    fn poll_event_times_out_with_none_and_delivers_events() {
        let handler = Lister::new(0);
        let (_dir, _server, mut client) = linked(Arc::clone(&handler));
        assert!(
            client
                .poll_event(Duration::from_millis(30))
                .unwrap()
                .is_none()
        );
        handler.seq.store(1, Ordering::SeqCst);
        handler
            .bus
            .publish(veilport_frontend_api::ServerMessage::Event(EventEnvelope {
                seq: 1,
                event: veilport_frontend_api::Event::AccountChanged,
            }));
        match client.poll_event(Duration::from_secs(5)).unwrap() {
            Some(ClientEvent::Event(envelope)) => assert_eq!(envelope.seq, 1),
            other => panic!("expected the event, got {other:?}"),
        }
    }
}
