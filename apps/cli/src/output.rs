//! The CLI automation contract (PRD FR-127O, FR-127P, FR-127Q): the output
//! format, colour and input rules of one invocation, document emission,
//! and the structured error document.
//!
//! stdout carries only the command's document (or its text rendering);
//! prompts, warnings and errors go to stderr. With `--output json|yaml`
//! an error is one [`CliErrorDocument`] on stderr whose `exit` equals the
//! process exit code.

use std::io::{self, Write};

use serde::Serialize;
use veilport_client::ClientError;
use veilport_frontend_api::cli::{CliErrorBody, CliErrorCode, CliErrorDocument, OutputFormat};

use crate::style::{TermStyle, clean};

/// What one invocation may print and ask.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ctx {
    /// The `--output` format.
    pub format: OutputFormat,
    /// How stdout is styled (colour only on a capable TTY without
    /// `NO_COLOR`).
    pub out: TermStyle,
    /// How stderr is styled.
    pub err: TermStyle,
    /// The input rules.
    pub interaction: Interaction,
}

impl Ctx {
    /// Text output with no colour and no prompts: the test default.
    #[cfg(test)]
    pub(crate) fn plain() -> Self {
        Self {
            format: OutputFormat::Text,
            out: TermStyle::plain(),
            err: TermStyle::plain(),
            interaction: Interaction {
                no_input: true,
                yes: false,
                stdin_tty: false,
            },
        }
    }

    /// Whether the format is a machine document (json or yaml).
    pub(crate) fn structured(&self) -> bool {
        self.format != OutputFormat::Text
    }

    /// Writes `warning: {message}` to stderr, in every format. The
    /// message may carry daemon text, so it is cleaned.
    pub(crate) fn warn(&self, message: &str) {
        let _ = writeln!(
            io::stderr().lock(),
            "{} {}",
            self.err.warning_prefix(),
            clean(message)
        );
    }
}

/// The input rules of FR-127Q.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Interaction {
    /// `--no-input`: never prompt.
    pub no_input: bool,
    /// `--yes`: answer every confirmation with yes.
    pub yes: bool,
    /// Whether stdin is a terminal; the CLI never prompts when it is not.
    pub stdin_tty: bool,
}

impl Interaction {
    /// Asks a yes/no `question` on `err`. `--yes` answers yes without
    /// asking. With `--no-input`, or when stdin is not a TTY, nothing is
    /// read and the call fails with `INPUT_REQUIRED` instead of blocking.
    /// The caller prints any required warning before calling this, so the
    /// warning appears whatever the answer path.
    pub(crate) fn confirm(
        &self,
        question: &str,
        err: &mut dyn Write,
        read: &mut dyn FnMut() -> io::Result<String>,
    ) -> Result<bool, CliError> {
        if self.yes {
            return Ok(true);
        }
        if self.no_input || !self.stdin_tty {
            let why = if self.no_input {
                "--no-input forbids the prompt"
            } else {
                "stdin is not a terminal"
            };
            return Err(CliError::InputRequired(format!(
                "{question} needs a confirmation and {why}; pass --yes to confirm"
            )));
        }
        write!(err, "{question} [y/N] ").map_err(CliError::Output)?;
        err.flush().map_err(CliError::Output)?;
        let answer = read().map_err(CliError::Output)?;
        let answer = answer.trim();
        Ok(answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"))
    }
}

/// Every way a command can fail, with its stable code and exit status.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CliError {
    /// A daemon, RPC or socket error from the SDK.
    #[error(transparent)]
    Client(#[from] ClientError),
    /// Input or a confirmation was needed but prompting was not allowed.
    #[error("{0}")]
    InputRequired(String),
    /// The command line was invalid.
    #[error("{0}")]
    Usage(String),
    /// Writing the output failed (a closed pipe, a full disk).
    #[error("cannot write output: {0}")]
    Output(io::Error),
}

impl CliError {
    /// The stable error code (FR-127P).
    pub(crate) fn error_code(&self) -> CliErrorCode {
        match self {
            CliError::Client(error) => error.error_code(),
            CliError::InputRequired(_) => CliErrorCode::InputRequired,
            CliError::Usage(_) => CliErrorCode::Usage,
            CliError::Output(_) => CliErrorCode::Internal,
        }
    }

    /// The process exit code (PRD §9.8).
    pub(crate) fn exit_code(&self) -> u8 {
        match self {
            CliError::Client(error) => error.exit_code(),
            CliError::InputRequired(_) | CliError::Usage(_) => 2,
            CliError::Output(_) => 1,
        }
    }

    /// The human message of the error document, without the code prefix
    /// that `Display` adds, since the code has its own field: the RPC
    /// message, or the connect error (which already says the daemon is
    /// unavailable and names the socket).
    pub(crate) fn message(&self) -> String {
        match self {
            CliError::Client(ClientError::Rpc(rpc)) => rpc.message.clone(),
            CliError::Client(ClientError::DaemonUnavailable(inner)) => inner.to_string(),
            other => other.to_string(),
        }
    }

    /// The structured error document, with redacted details.
    pub(crate) fn document(&self) -> CliErrorDocument {
        let details = match self {
            CliError::Client(ClientError::Rpc(rpc)) => rpc.details.clone().map(redact_details),
            _ => None,
        };
        CliErrorDocument {
            error: CliErrorBody {
                code: self.error_code(),
                exit: self.exit_code(),
                message: self.message(),
                details,
            },
        }
    }
}

impl From<io::Error> for CliError {
    fn from(error: io::Error) -> Self {
        CliError::Output(error)
    }
}

/// Keys whose values never reach an error document, at any depth. The
/// daemon already redacts its messages; this is a second layer for the
/// structured details, which a script may log.
const REDACTED_KEYS: &[&str] = &[
    "confirmation_token",
    "access_token",
    "refresh_token",
    "password",
    "private_key",
    "session_id",
];

/// `details` with every [`REDACTED_KEYS`] entry removed, recursively.
pub(crate) fn redact_details(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.into_iter()
                .filter(|(key, _)| !REDACTED_KEYS.contains(&key.as_str()))
                .map(|(key, value)| (key, redact_details(value)))
                .collect(),
        ),
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(redact_details).collect())
        }
        other => other,
    }
}

/// Writes one document: the text rendering, pretty JSON, or YAML.
pub(crate) fn emit<T: Serialize>(
    format: OutputFormat,
    out: &mut dyn Write,
    document: &T,
    text: impl FnOnce(&mut dyn Write, &T) -> io::Result<()>,
) -> io::Result<()> {
    match format {
        OutputFormat::Text => text(out, document),
        OutputFormat::Json => {
            let json = serde_json::to_vec_pretty(document).map_err(io::Error::other)?;
            out.write_all(&escape_c1(json))?;
            writeln!(out)
        }
        OutputFormat::Yaml => {
            let yaml = serde_norway::to_string(document).map_err(io::Error::other)?;
            out.write_all(yaml.as_bytes())
        }
    }
}

/// Serialized JSON with DEL (U+007F) and the C1 controls (U+0080–U+009F)
/// written as `\u00XX` escapes. serde_json escapes only U+0000–U+001F,
/// so a server name carrying U+009B (CSI) or U+009D (OSC) would otherwise
/// reach a terminal that acts on decoded C1 controls (`servers --json`
/// read on a terminal). The result is the same JSON value.
///
/// Every byte outside ASCII in serde_json's output is inside a string, and
/// in valid UTF-8 the pair `0xC2 0x80..=0x9F` is exactly U+0080–U+009F
/// (`0xC2` is always a lead byte), so a byte scan is exact.
pub(crate) fn escape_c1(json: Vec<u8>) -> Vec<u8> {
    if !json.iter().any(|&b| b == 0x7f || b == 0xc2) {
        return json;
    }
    let mut escaped = Vec::with_capacity(json.len() + 16);
    let mut bytes = json.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            0x7f => escaped.extend_from_slice(b"\\u007f"),
            0xc2 if bytes
                .peek()
                .is_some_and(|next| (0x80..=0x9f).contains(next)) =>
            {
                let code = bytes.next().unwrap_or_default();
                escaped.extend_from_slice(format!("\\u{code:04x}").as_bytes());
            }
            other => escaped.push(other),
        }
    }
    escaped
}

/// Writes one item of a stream: a compact JSON line (NDJSON), or one YAML
/// document opened by `---`. Flushes, so a reader sees each item as it
/// happens. A machine item is serialized before anything is written, so
/// a write error (a closed pipe) keeps its own kind and a serialization
/// error writes nothing.
pub(crate) fn emit_stream_item<T: Serialize>(
    format: OutputFormat,
    out: &mut dyn Write,
    document: &T,
    text: impl FnOnce(&mut dyn Write, &T) -> io::Result<()>,
) -> io::Result<()> {
    match format {
        OutputFormat::Text => text(out, document)?,
        OutputFormat::Json => {
            let mut line = escape_c1(serde_json::to_vec(document).map_err(io::Error::other)?);
            line.push(b'\n');
            out.write_all(&line)?;
        }
        OutputFormat::Yaml => {
            let yaml = serde_norway::to_string(document).map_err(io::Error::other)?;
            writeln!(out, "---")?;
            out.write_all(yaml.as_bytes())?;
        }
    }
    out.flush()
}

/// Writes `error` to `err`: `veilport: {message}` in text mode, the error
/// document in json and yaml mode. The text line is cleaned of control
/// characters: an RPC message is daemon text.
pub(crate) fn report_error(
    format: OutputFormat,
    style: TermStyle,
    error: &CliError,
    err: &mut dyn Write,
) -> io::Result<()> {
    match format {
        OutputFormat::Text => {
            // The connect error already says the daemon is unavailable;
            // `Display` would repeat it.
            let text = match error {
                CliError::Client(ClientError::DaemonUnavailable(_)) => error.message(),
                other => other.to_string(),
            };
            writeln!(err, "{} {}", style.error_prefix(), clean(&text))
        }
        structured => emit(structured, err, &error.document(), |_, _| Ok(())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veilport_frontend_api::{RpcError, RpcErrorCode};

    const MATRIX: [(bool, bool, bool); 8] = [
        (false, false, false),
        (false, false, true),
        (false, true, false),
        (false, true, true),
        (true, false, false),
        (true, false, true),
        (true, true, false),
        (true, true, true),
    ];

    /// FR-127Q: `--yes` always answers; otherwise a prompt happens only on
    /// a TTY without `--no-input`, and nothing is read when it may not.
    #[test]
    fn confirm_follows_the_input_rules() {
        for (yes, no_input, stdin_tty) in MATRIX {
            let interaction = Interaction {
                no_input,
                yes,
                stdin_tty,
            };
            let mut err = Vec::new();
            let mut reads = 0;
            let outcome = interaction.confirm("Refresh now?", &mut err, &mut || {
                reads += 1;
                Ok("y".into())
            });
            let label = format!("yes={yes} no_input={no_input} tty={stdin_tty}");
            if yes {
                assert!(outcome.unwrap(), "{label}");
                assert_eq!(reads, 0, "{label}: --yes never reads");
                assert!(err.is_empty(), "{label}: --yes never prompts");
            } else if no_input || !stdin_tty {
                let error = outcome.expect_err(&label);
                assert_eq!(error.error_code(), CliErrorCode::InputRequired, "{label}");
                assert_eq!(error.exit_code(), 2, "{label}");
                assert!(error.to_string().contains("--yes"), "{label}: {error}");
                assert_eq!(reads, 0, "{label}: nothing is read");
                assert!(err.is_empty(), "{label}: no prompt");
            } else {
                assert!(outcome.unwrap(), "{label}");
                assert_eq!(reads, 1, "{label}");
                assert_eq!(String::from_utf8(err).unwrap(), "Refresh now? [y/N] ");
            }
        }
    }

    #[test]
    fn an_interactive_confirm_accepts_only_yes() {
        let interaction = Interaction {
            no_input: false,
            yes: false,
            stdin_tty: true,
        };
        for (answer, expected) in [
            ("y", true),
            ("Y", true),
            ("yes", true),
            (" y \n", true),
            ("", false),
            ("n", false),
            ("yep", false),
        ] {
            let outcome = interaction
                .confirm("Go?", &mut Vec::new(), &mut || Ok(answer.into()))
                .unwrap();
            assert_eq!(outcome, expected, "{answer:?}");
        }
    }

    /// FR-127P: every RPC code maps to its stable code string, and the
    /// document's `exit` is the SDK's PRD 9.8 exit code.
    #[test]
    fn every_rpc_error_has_a_code_and_the_sdk_exit() {
        use RpcErrorCode as C;
        for code in [
            C::NotImplemented,
            C::InvalidParams,
            C::UnsupportedProtocol,
            C::PermissionDenied,
            C::NotAuthenticated,
            C::EntitlementMissing,
            C::NoEligibleServer,
            C::NetworkUnavailable,
            C::TunnelFailed,
            C::KillSwitchFailed,
            C::DnsConfigFailed,
            C::FirewallFailed,
            C::SplitTunnelFailed,
            C::PortForwardingFailed,
            C::DaemonBusy,
            C::ConfigInvalid,
            C::CredentialBackendUnavailable,
            C::SecureCoreUnavailable,
            C::ProtocolUnavailable,
            C::UpstreamCapabilityBlocked,
            C::UnsupportedChallenge,
            C::ConfirmationRequired,
            C::RateLimited,
            C::CredentialPersistenceUnhealthy,
            C::Internal,
        ] {
            let error = CliError::from(ClientError::Rpc(RpcError::new(code, "m")));
            let document = error.document();
            assert_eq!(document.error.code, CliErrorCode::from(code));
            assert_eq!(
                document.error.exit,
                veilport_client::rpc_exit_code(code),
                "{code:?}"
            );
            assert_eq!(document.error.exit, error.exit_code());
            assert_eq!(document.error.message, "m");
        }
    }

    #[test]
    fn the_cli_only_codes_have_their_exits() {
        let unavailable = CliError::from(ClientError::Io(io::Error::other("refused")));
        assert_eq!(unavailable.error_code(), CliErrorCode::DaemonUnavailable);
        assert_eq!(unavailable.exit_code(), 13);
        let input = CliError::InputRequired("x".into());
        assert_eq!(
            (input.error_code(), input.exit_code()),
            (CliErrorCode::InputRequired, 2)
        );
        let usage = CliError::Usage("x".into());
        assert_eq!(
            (usage.error_code(), usage.exit_code()),
            (CliErrorCode::Usage, 2)
        );
        let output = CliError::from(io::Error::from(io::ErrorKind::BrokenPipe));
        assert_eq!(
            (output.error_code(), output.exit_code()),
            (CliErrorCode::Internal, 1)
        );
    }

    /// Tokens and secrets never reach a document, at any depth; the §12.3
    /// `constraints` and `eliminated` facts stay.
    #[test]
    fn details_are_redacted() {
        let details = serde_json::json!({
            "warning": "early refresh",
            "confirmation_token": "tok",
            "constraints": {"country": "GB", "nested": {"refresh_token": "r", "keep": 1}},
            "eliminated": {"offline": 2},
            "list": [{"password": "p", "access_token": "a", "ok": true}],
            "private_key": "k",
            "session_id": "s",
        });
        let redacted = redact_details(details);
        assert_eq!(
            redacted,
            serde_json::json!({
                "warning": "early refresh",
                "constraints": {"country": "GB", "nested": {"keep": 1}},
                "eliminated": {"offline": 2},
                "list": [{"ok": true}],
            })
        );
        let mut rpc = RpcError::new(RpcErrorCode::ConfirmationRequired, "confirm");
        rpc.details = Some(serde_json::json!({"confirmation_token": "tok", "warning": "w"}));
        let document = CliError::from(ClientError::Rpc(rpc)).document();
        assert_eq!(
            document.error.details,
            Some(serde_json::json!({"warning": "w"}))
        );
    }

    #[test]
    fn the_text_error_is_one_prefixed_line() {
        let error = CliError::InputRequired("needs input".into());
        let mut err = Vec::new();
        report_error(OutputFormat::Text, TermStyle::plain(), &error, &mut err).unwrap();
        assert_eq!(String::from_utf8(err).unwrap(), "veilport: needs input\n");
        let mut err = Vec::new();
        let ansi16 = TermStyle::with_depth(veilport_design_tokens::ColorDepth::Ansi16);
        report_error(OutputFormat::Text, ansi16, &error, &mut err).unwrap();
        assert!(
            String::from_utf8(err)
                .unwrap()
                .starts_with("\x1b[31mveilport:")
        );
    }

    /// An RPC message is daemon text: the text line carries no control
    /// characters and stays one line, while the json document keeps the
    /// message as sent (serde escapes it).
    #[test]
    fn the_text_error_line_is_cleaned_of_daemon_controls() {
        let error = CliError::from(ClientError::Rpc(RpcError::new(
            RpcErrorCode::NoEligibleServer,
            "no \x1b[2Jserver\nveilport: spoofed",
        )));
        let mut err = Vec::new();
        report_error(OutputFormat::Text, TermStyle::plain(), &error, &mut err).unwrap();
        let line = String::from_utf8(err).unwrap();
        assert_eq!(line.matches('\n').count(), 1, "{line:?}");
        assert!(!line.contains('\x1b'), "{line:?}");
        let mut err = Vec::new();
        report_error(OutputFormat::Json, TermStyle::plain(), &error, &mut err).unwrap();
        assert!(!err.contains(&0x1b), "json escapes control characters");
        let document: serde_json::Value = serde_json::from_slice(&err).unwrap();
        assert_eq!(
            document["error"]["message"],
            "no \x1b[2Jserver\nveilport: spoofed"
        );
    }

    /// Review finding: serde_json writes DEL and the C1 controls raw, so
    /// U+009B (CSI) or U+009D (OSC) in a server name reached a terminal
    /// reading `servers --json` or a watch stream. JSON now escapes them
    /// (the value is unchanged); YAML already does.
    #[test]
    fn machine_output_escapes_del_and_c1_controls() {
        let value = serde_json::json!({
            "name": "UK#1\u{9b}31m\u{9d}0;t\u{7f}",
            "city": "Zürich ¡ \u{80}\u{9f}\u{a0}",
        });
        let raw_c1 = |bytes: &[u8]| {
            bytes.contains(&0x7f)
                || bytes
                    .windows(2)
                    .any(|w| w[0] == 0xc2 && (0x80..=0x9f).contains(&w[1]))
        };
        for format in [OutputFormat::Json, OutputFormat::Yaml] {
            let mut document = Vec::new();
            emit(format, &mut document, &value, |_, _| Ok(())).unwrap();
            let mut item = Vec::new();
            emit_stream_item(format, &mut item, &value, |_, _| Ok(())).unwrap();
            for out in [&document, &item] {
                assert!(!raw_c1(out), "{format:?}: {}", String::from_utf8_lossy(out));
            }
            if format == OutputFormat::Json {
                let back: serde_json::Value = serde_json::from_slice(&document).unwrap();
                assert_eq!(back, value, "the same JSON value");
                let back: serde_json::Value = serde_json::from_slice(&item).unwrap();
                assert_eq!(back, value);
                let text = String::from_utf8(item).unwrap();
                assert!(text.contains(r"UK#1\u009b31m\u009d0;t\u007f"), "{text}");
                assert!(text.contains("Zürich ¡ \\u0080\\u009f\u{a0}"), "{text}");
            }
        }
    }

    #[test]
    fn stream_items_are_ndjson_lines_or_yaml_documents() {
        let item = serde_json::json!({"port": 1});
        let mut out = Vec::new();
        emit_stream_item(OutputFormat::Json, &mut out, &item, |_, _| Ok(())).unwrap();
        emit_stream_item(OutputFormat::Json, &mut out, &item, |_, _| Ok(())).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\"port\":1}\n{\"port\":1}\n"
        );
        let mut out = Vec::new();
        emit_stream_item(OutputFormat::Yaml, &mut out, &item, |_, _| Ok(())).unwrap();
        emit_stream_item(OutputFormat::Yaml, &mut out, &item, |_, _| Ok(())).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "---\nport: 1\n---\nport: 1\n"
        );
        let mut out = Vec::new();
        emit_stream_item(OutputFormat::Text, &mut out, &item, |w, d| {
            writeln!(w, "port {}", d["port"])
        })
        .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "port 1\n");
    }
}
