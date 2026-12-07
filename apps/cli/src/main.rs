//! `veilport` — the CLI (PRD 9.1, FR-127E).
//!
//! Implemented surfaces: `status` and the `status --watch` stream
//! ([`watch`]), `--version`, the `daemon status`/`stop` lifecycle
//! (`daemon start` defers to the systemd unit), the login family
//! (`login`/`logout`), `account`, `servers` with its filters, `--fastest`
//! and paced refresh ([`servers`]), `credentials status`, the selection
//! plane (`select <target>`, `group [list|show]`, `connect <target>
//! --dry-run`), `connect`, `disconnect`, `features set`, `port`, and
//! `completions`. Every other command in the tree is present and refuses
//! with "not available yet", so the command grammar is stable.
//!
//! The automation contract (FR-127O to FR-127S) lives in [`output`]: the
//! global `--output text|json|yaml` (with `--json` as an alias), structured
//! error documents on stderr, `--no-input` and `--yes`, and TTY-only colour
//! that honours `NO_COLOR` ([`style`], over the shared design tokens).

mod commands;
mod output;
mod port;
mod servers;
mod status;
mod style;
mod target;
mod watch;

#[cfg(test)]
mod golden_tests;

use std::ffi::OsString;
use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use clap::{Parser, ValueEnum};
use commands::Command;

use output::{CliError, Ctx, Interaction};
use veilport_client::{ClientError, VeilportClient};
use veilport_frontend_api::cli::OutputFormat;

/// The `--output` values (the clap mirror of [`OutputFormat`], which
/// lives in the frontend API and so cannot derive clap traits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum OutputArg {
    /// Human text (the default).
    Text,
    /// One JSON document; streams are NDJSON.
    Json,
    /// One YAML document; streams are `---`-separated.
    Yaml,
}

impl From<OutputArg> for OutputFormat {
    fn from(arg: OutputArg) -> Self {
        match arg {
            OutputArg::Text => OutputFormat::Text,
            OutputArg::Json => OutputFormat::Json,
            OutputArg::Yaml => OutputFormat::Yaml,
        }
    }
}

/// Global options shared by every subcommand.
#[derive(Debug, Parser)]
#[command(
    name = "veilport",
    version,
    about = "Veilport — unofficial Proton VPN client for Linux (not affiliated with Proton AG)",
    after_help = "With --output json or yaml, stdout carries only the command's document and \
                  errors are one structured document on stderr. Commands that report nothing \
                  (logout, disconnect, daemon stop, features set, connect) print nothing in \
                  those formats; the exit code is the result."
)]
pub(crate) struct Cli {
    // The deprecated spellings in this help text go with the client
    // SDK's `legacy` module after the first Veilport release.
    /// Daemon socket path (default: $VEILPORT_SOCKET, else the deprecated
    /// $PROTONWIRE_SOCKET, else /run/veilport/veilport.sock, falling back to
    /// the pre-rename /run/protonwire/protonwire.sock while only that one
    /// exists).
    #[arg(long, global = true)]
    socket: Option<PathBuf>,

    /// Output format (FR-127O).
    #[arg(long, global = true, value_enum, value_name = "FORMAT")]
    output: Option<OutputArg>,

    /// Alias for `--output json`.
    #[arg(long, global = true, conflicts_with = "output")]
    json: bool,

    /// Never prompt; fail with INPUT_REQUIRED instead of asking (FR-127E,
    /// FR-127Q). The CLI never prompts when stdin is not a terminal either.
    #[arg(long, global = true)]
    no_input: bool,

    /// Answer confirmations with yes. Required warnings are still printed
    /// to stderr (FR-127Q).
    #[arg(long, global = true)]
    yes: bool,

    #[command(subcommand)]
    command: Command,
}

impl Cli {
    /// The effective output format.
    pub(crate) fn format(&self) -> OutputFormat {
        if self.json {
            OutputFormat::Json
        } else {
            self.output.map_or(OutputFormat::Text, OutputFormat::from)
        }
    }
}

fn main() {
    let args: Vec<OsString> = std::env::args_os().collect();
    let cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(error) => exit_on_parse_error(error, &args),
    };
    let ctx = Ctx {
        format: cli.format(),
        out: style::TermStyle::detect(std::io::stdout().is_terminal()),
        err: style::TermStyle::detect(std::io::stderr().is_terminal()),
        interaction: Interaction {
            no_input: cli.no_input,
            yes: cli.yes,
            stdin_tty: std::io::stdin().is_terminal(),
        },
    };
    let code = match commands::run(&cli.command, cli.socket.as_deref(), &ctx) {
        Ok(()) => 0,
        Err(error) => {
            let _ = std::io::stdout().flush();
            let _ =
                output::report_error(ctx.format, ctx.err, &error, &mut std::io::stderr().lock());
            error.exit_code()
        }
    };
    let _ = std::io::stdout().flush();
    std::process::exit(i32::from(code));
}

/// Help and version exit 0 through clap. Any other parse error exits 2: as
/// a `USAGE` document when the command line asked for json or yaml, and
/// as clap's own message otherwise.
fn exit_on_parse_error(error: clap::Error, args: &[OsString]) -> ! {
    use clap::error::ErrorKind;
    if matches!(
        error.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    ) {
        error.exit();
    }
    match requested_format(args) {
        Some(format) => {
            let usage = CliError::Usage(usage_message(&error, args));
            let _ = output::report_error(
                format,
                style::TermStyle::plain(),
                &usage,
                &mut std::io::stderr().lock(),
            );
            std::process::exit(i32::from(usage.exit_code()));
        }
        None => error.exit(),
    }
}

/// The message of a `USAGE` document. A command group called without its
/// subcommand gets a fixed message naming the group (clap renders the
/// group's help there, not an error). Any other error is clap's message
/// without its `error: ` prefix, with every line up to the `Usage:` and
/// `For more information` trailer joined, so the missing argument names
/// or possible values on later lines are kept.
fn usage_message(error: &clap::Error, args: &[OsString]) -> String {
    use clap::error::ErrorKind;
    if error.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
        let path = subcommand_path(args);
        return if path.is_empty() {
            "a subcommand is required".to_owned()
        } else {
            format!("`{path}` requires a subcommand")
        };
    }
    let rendered = error.to_string();
    let lines: Vec<&str> = rendered
        .lines()
        .take_while(|line| !line.starts_with("Usage:") && !line.starts_with("For more information"))
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let message = lines.join(" ");
    match message.strip_prefix("error: ") {
        Some(rest) => rest.to_owned(),
        None => message,
    }
}

/// The subcommand path a command line names (`debug capture`), found by
/// walking the command tree: flags are skipped, and the walk stops at
/// `--` or at the first word that is not a subcommand of the current one.
/// Words that are not subcommands (option values, operands) are skipped
/// until a subcommand matches, so `--output json debug` still finds
/// `debug`.
fn subcommand_path(args: &[OsString]) -> String {
    use clap::CommandFactory as _;
    let root = Cli::command();
    let mut current = &root;
    let mut path = Vec::new();
    for arg in args.iter().skip(1).map(|arg| arg.to_string_lossy()) {
        if arg == "--" {
            break;
        }
        if arg.starts_with('-') {
            continue;
        }
        if let Some(sub) = current.find_subcommand(arg.as_ref()) {
            path.push(sub.get_name().to_owned());
            current = sub;
        }
    }
    path.join(" ")
}

/// The structured format named on a command line that failed to parse, if
/// any (`--json`, `--output json|yaml`, `--output=json|yaml`). Arguments
/// after `--` are operands, not flags.
fn requested_format(args: &[OsString]) -> Option<OutputFormat> {
    let mut args = args.iter().skip(1).map(|arg| arg.to_string_lossy());
    while let Some(arg) = args.next() {
        let value = match arg.as_ref() {
            "--" => return None,
            "--json" => return Some(OutputFormat::Json),
            "--output" => args.next().map(|value| value.into_owned()),
            other => other.strip_prefix("--output=").map(str::to_owned),
        };
        match value.as_deref() {
            Some("json") => return Some(OutputFormat::Json),
            Some("yaml") => return Some(OutputFormat::Yaml),
            _ => {}
        }
    }
    None
}

/// Connects a client honoring the socket override, or the SDK defaults.
/// The trust-check policy (including the debug-only bypass) lives in the
/// SDK, not here (refactorer step 3).
pub(crate) fn connect(socket: Option<&Path>) -> Result<VeilportClient, ClientError> {
    veilport_client::connect_with_socket_override(socket, veilport_frontend_api::ClientSurface::Cli)
}

#[cfg(test)]
mod contract_parse_tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("veilport").chain(args.iter().copied()))
    }

    fn os(args: &[&str]) -> Vec<OsString> {
        std::iter::once("veilport")
            .chain(args.iter().copied())
            .map(OsString::from)
            .collect()
    }

    #[test]
    fn output_takes_each_format_and_json_is_an_alias() {
        assert_eq!(parse(&["status"]).unwrap().format(), OutputFormat::Text);
        for (value, format) in [
            ("text", OutputFormat::Text),
            ("json", OutputFormat::Json),
            ("yaml", OutputFormat::Yaml),
        ] {
            let cli = parse(&["--output", value, "status"]).unwrap();
            assert_eq!(cli.format(), format, "{value}");
            let cli = parse(&["status", &format!("--output={value}")]).unwrap();
            assert_eq!(cli.format(), format, "{value} after the subcommand");
        }
        assert_eq!(
            parse(&["--json", "status"]).unwrap().format(),
            OutputFormat::Json
        );
        assert_eq!(
            parse(&["status", "--json"]).unwrap().format(),
            OutputFormat::Json
        );
        assert!(parse(&["--output", "xml", "status"]).is_err());
    }

    #[test]
    fn json_and_output_together_are_a_conflict() {
        for args in [
            &["--json", "--output", "yaml", "status"][..],
            &["status", "--output", "text", "--json"][..],
        ] {
            let error = parse(args).expect_err("--json conflicts with --output");
            assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn global_flags_parse_after_the_subcommand() {
        let cli = parse(&["servers", "refresh", "--yes", "--no-input"]).unwrap();
        assert!(cli.yes && cli.no_input);
        let cli = parse(&[
            "group",
            "show",
            "proton:fastest-country",
            "--output",
            "yaml",
        ])
        .unwrap();
        assert_eq!(cli.format(), OutputFormat::Yaml);
        let cli = parse(&["port", "watch", "--json", "--timeout", "3"]).unwrap();
        assert_eq!(cli.format(), OutputFormat::Json);
    }

    #[test]
    fn a_failed_parse_still_finds_the_requested_format() {
        assert_eq!(
            requested_format(&os(&["--json", "--bogus"])),
            Some(OutputFormat::Json)
        );
        assert_eq!(
            requested_format(&os(&["status", "--output", "yaml", "--bogus"])),
            Some(OutputFormat::Yaml)
        );
        assert_eq!(
            requested_format(&os(&["--output=json", "nope"])),
            Some(OutputFormat::Json)
        );
        assert_eq!(
            requested_format(&os(&["--output", "text", "--bogus"])),
            None
        );
        assert_eq!(requested_format(&os(&["--bogus"])), None);
        assert_eq!(requested_format(&os(&["select", "--", "--json"])), None);
    }

    fn usage(args: &[&str]) -> String {
        usage_message(&parse(args).unwrap_err(), &os(args))
    }

    #[test]
    fn the_usage_message_is_clap_error_on_one_line() {
        let message = usage(&["--bogus"]);
        assert_eq!(message, "unexpected argument '--bogus' found");
        let message = usage(&["status", "--output", "bogus"]);
        assert_eq!(
            message,
            "invalid value 'bogus' for '--output <FORMAT>' [possible values: text, json, yaml]"
        );
    }

    /// The argument names clap prints on the lines after the first are
    /// kept, so the document says what is missing.
    #[test]
    fn a_missing_argument_is_named_in_the_usage_message() {
        let message = usage(&["--output", "json", "group", "show"]);
        assert_eq!(
            message,
            "the following required arguments were not provided: <ID>"
        );
        let message = usage(&["--output", "yaml", "completions"]);
        assert!(message.contains("<SHELL>"), "{message}");
        assert!(!message.contains('\n'), "{message}");
        assert!(!message.contains("Usage:"), "{message}");
    }

    /// A group without its subcommand is a usage error naming the group,
    /// not the group's description from its help text.
    #[test]
    fn a_missing_subcommand_names_the_group() {
        let args = ["--output", "json", "debug", "capture"];
        let error = parse(&args).unwrap_err();
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
        assert_eq!(usage(&args), "`debug capture` requires a subcommand");
        assert_eq!(
            subcommand_path(&os(&["--socket", "/s", "group", "--", "x"])),
            "group"
        );
        assert_eq!(subcommand_path(&os(&["--json"])), "");
    }

    #[test]
    fn completions_parse_for_each_shell_only() {
        for shell in ["bash", "zsh", "fish"] {
            let cli = parse(&["completions", shell]).unwrap();
            assert!(
                matches!(cli.command, Command::Completions { .. }),
                "{shell}"
            );
        }
        assert!(parse(&["completions", "powershell"]).is_err());
        assert!(parse(&["completions"]).is_err());
    }

    /// The PRD's capture flag is `--file`, so it never collides with the
    /// global `--output`.
    #[test]
    fn debug_capture_takes_file_not_output() {
        let cli = parse(&[
            "debug",
            "capture",
            "start",
            "--max-size",
            "64MiB",
            "--file",
            "capture.pcap",
        ])
        .unwrap();
        match cli.command {
            Command::Debug {
                sub:
                    Some(commands::DebugSub::Capture {
                        sub: commands::CaptureSub::Start { max_size, file },
                    }),
            } => {
                assert_eq!(max_size.as_deref(), Some("64MiB"));
                assert_eq!(file, PathBuf::from("capture.pcap"));
            }
            other => panic!("expected debug capture start, got {other:?}"),
        }
        assert!(parse(&["debug", "capture", "stop"]).is_ok());
        let cli = parse(&[
            "debug", "capture", "start", "--file", "c.pcap", "--output", "json",
        ])
        .expect("--output stays the global format flag");
        assert_eq!(cli.format(), OutputFormat::Json);
    }

    /// No help text anywhere names a milestone: refusals and help say
    /// "not available yet" instead.
    #[test]
    fn no_help_text_mentions_a_milestone() {
        use clap::CommandFactory;
        fn walk(command: &mut clap::Command, path: &str, found: &mut Vec<String>) {
            let help = command.render_long_help().to_string();
            for word in help.split(|c: char| !c.is_ascii_alphanumeric()) {
                let milestone = word.eq_ignore_ascii_case("milestone")
                    || (word.len() >= 2
                        && word.starts_with('M')
                        && word[1..].chars().all(|c| c.is_ascii_digit()));
                if milestone {
                    found.push(format!("{path}: {word}"));
                }
            }
            for sub in command.get_subcommands_mut() {
                let name = format!("{path} {}", sub.get_name());
                walk(sub, &name, found);
            }
        }
        let mut found = Vec::new();
        let mut command = Cli::command();
        command.build();
        walk(&mut command, "veilport", &mut found);
        assert!(found.is_empty(), "milestone references in help: {found:?}");
    }
}

#[cfg(test)]
mod parse_tests {
    use super::*;
    use clap::Parser;
    use commands::Command;

    /// Codex PR review finding 7 (P2): trailing_var_arg on the Connect
    /// target swallowed every token after the first target word — including
    /// `--by latency` — so the documented invocation
    /// `veilport connect country GB --by latency` failed parsing.
    #[test]
    fn connect_options_after_target_words_parse() {
        let cli = Cli::try_parse_from([
            "veilport",
            "connect",
            "country",
            "GB",
            "--by",
            "latency",
            "--protocol",
            "stealth",
            "--dry-run",
            "--json",
        ])
        .expect("options after target words must parse");
        assert!(cli.json, "the global --json parses after the target");
        match cli.command {
            Command::Connect {
                target,
                by,
                protocol,
                dry_run,
                ..
            } => {
                assert_eq!(target, ["country", "GB"]);
                assert_eq!(by.as_deref(), Some("latency"));
                assert_eq!(protocol.as_deref(), Some("stealth"));
                assert!(dry_run);
            }
            other => panic!("expected Connect, got {other:?}"),
        }
    }

    /// The multi-word target grammar still parses without any options.
    #[test]
    fn connect_bare_multiword_target_still_parses() {
        let cli = Cli::try_parse_from(["veilport", "connect", "server", "UK#42"])
            .expect("bare multi-word target must parse");
        match cli.command {
            Command::Connect { target, by, .. } => {
                assert_eq!(target, ["server", "UK#42"]);
                assert_eq!(by, None);
            }
            other => panic!("expected Connect, got {other:?}"),
        }
    }

    /// Review finding: PRD documents `veilport servers refresh [--yes]`
    /// (~789-790, ~2059), but `refresh` was a positional SetTrue flag, so
    /// clap's debug asserts panicked on parse — the documented invocation
    /// crashed instead of reaching the command. `--yes` is global now
    /// (FR-127Q) and still parses in the documented position.
    #[test]
    fn servers_refresh_parses_as_documented_subcommand() {
        let cli = Cli::try_parse_from(["veilport", "servers", "refresh"])
            .expect("`servers refresh` must parse (PRD 9.4)");
        assert!(!cli.yes);
        match cli.command {
            Command::Servers {
                sub: Some(commands::ServersSub::Refresh),
                ..
            } => {}
            other => panic!("expected Servers refresh, got {other:?}"),
        }

        let cli = Cli::try_parse_from(["veilport", "servers", "refresh", "--yes"])
            .expect("`servers refresh --yes` must parse (PRD 9.4)");
        assert!(cli.yes, "--yes must be accepted");
        match cli.command {
            Command::Servers {
                sub: Some(commands::ServersSub::Refresh),
                ..
            } => {}
            other => panic!("expected Servers refresh, got {other:?}"),
        }
    }

    /// The bare `servers` listing keeps parsing, subcommand or not.
    #[test]
    fn bare_servers_still_parses() {
        let cli = Cli::try_parse_from(["veilport", "servers"]).expect("bare `servers` must parse");
        match cli.command {
            Command::Servers {
                sub: None,
                fastest: false,
                ..
            } => {}
            other => panic!("expected bare Servers, got {other:?}"),
        }
    }

    /// Select keeps the same target grammar; an unknown option must not
    /// be swallowed by it. (`--json` is a REAL option since M3 — the
    /// pin's original arm — so the unknown-option shape carries it.)
    #[test]
    fn select_target_stops_at_flags() {
        let err = Cli::try_parse_from(["veilport", "select", "fastest", "--nonsense"]);
        assert!(
            err.is_err(),
            "unknown select options must not become target words"
        );
    }

    /// The M3 U7 grammar (PRD §7.3: `veilport select fastest
    /// --dry-run --json`, plus §9.3's selection-plane modifiers and the
    /// §7.3B group subcommands): everything the work order's surface
    /// names must parse.
    #[test]
    fn the_u7_grammar_parses() {
        let cli = Cli::try_parse_from(["veilport", "select", "fastest", "--dry-run", "--json"])
            .expect("the PRD's documented invocation must parse");
        assert!(cli.json);
        match cli.command {
            Command::Select {
                target, dry_run, ..
            } => {
                assert_eq!(target, ["fastest"]);
                assert!(dry_run);
            }
            other => panic!("expected Select, got {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "veilport",
            "select",
            "country",
            "GB",
            "--by",
            "latency",
            "--physical-country",
            "DE",
            "--exclude-country",
            "US",
            "--exclude-city",
            "London",
            "--require",
            "p2p",
            "--protocol",
            "wireguard-udp",
        ])
        .expect("the full selection-plane modifier family parses");
        match cli.command {
            Command::Select {
                target,
                by,
                physical_country,
                exclude_countries,
                exclude_cities,
                require,
                protocol,
                ..
            } => {
                assert_eq!(target, ["country", "GB"]);
                assert_eq!(by.as_deref(), Some("latency"));
                assert_eq!(physical_country.as_deref(), Some("DE"));
                assert_eq!(exclude_countries, ["US"]);
                assert_eq!(exclude_cities, ["London"]);
                assert_eq!(require, ["p2p"]);
                assert_eq!(protocol.as_deref(), Some("wireguard-udp"));
            }
            other => panic!("expected Select, got {other:?}"),
        }

        // The group subcommands (§7.3B): list with an origin filter,
        // show with an id; the bare `group` is the list.
        let cli = Cli::try_parse_from(["veilport", "group", "list", "--origin", "proton"])
            .expect("`group list --origin proton` must parse (PRD §7.3B)");
        match cli.command {
            Command::Group {
                sub: Some(commands::GroupSub::List { origin, .. }),
            } => assert_eq!(origin.as_deref(), Some("proton")),
            other => panic!("expected Group list, got {other:?}"),
        }
        let cli = Cli::try_parse_from(["veilport", "group", "show", "proton:anti-censorship"])
            .expect("`group show <id>` must parse (PRD §7.3B)");
        match cli.command {
            Command::Group {
                sub: Some(commands::GroupSub::Show { id, .. }),
            } => assert_eq!(id, "proton:anti-censorship"),
            other => panic!("expected Group show, got {other:?}"),
        }
        let cli =
            Cli::try_parse_from(["veilport", "group"]).expect("bare `group` is the list (PRD 9.1)");
        match cli.command {
            Command::Group { sub: None } => {}
            other => panic!("expected bare Group, got {other:?}"),
        }

        // `connect <target> --dry-run [--by ...]` shares the surface.
        let cli = Cli::try_parse_from([
            "veilport",
            "connect",
            "country",
            "GB",
            "--by",
            "latency",
            "--dry-run",
        ])
        .expect("`connect ... --dry-run` must parse");
        match cli.command {
            Command::Connect {
                target,
                by,
                dry_run,
                ..
            } => {
                assert_eq!(target, ["country", "GB"]);
                assert_eq!(by.as_deref(), Some("latency"));
                assert!(dry_run);
            }
            other => panic!("expected Connect, got {other:?}"),
        }
    }
}
