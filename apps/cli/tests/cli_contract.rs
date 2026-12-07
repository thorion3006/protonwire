//! Binary tests of the CLI automation contract (PRD FR-127O to FR-127S):
//! exit codes, structured error documents on stderr, no prompts on a
//! non-TTY stdin, colour rules, and completions.
//!
//! Every run has stdin set to null and is killed after 10 s, so a command
//! that blocked on input would fail here instead of hanging the suite. No
//! daemon runs: the socket path never exists.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const KILL_AFTER: Duration = Duration::from_secs(10);

fn missing_socket() -> PathBuf {
    std::env::temp_dir().join(format!(
        "veilport-cli-contract-missing-{}.sock",
        std::process::id()
    ))
}

/// Runs the CLI with null stdin, no colour override, and the kill guard.
fn run(args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_veilport"))
        .args(args)
        .env_remove("NO_COLOR")
        .env_remove("VEILPORT_SOCKET")
        .env_remove("PROTONWIRE_SOCKET")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the CLI binary starts");
    // Drain both pipes while waiting, so a large output (a completion
    // script) never fills a pipe and stalls the child.
    let drain = |mut pipe: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            pipe.read_to_end(&mut bytes).expect("read pipe");
            bytes
        })
    };
    let stdout = drain(Box::new(child.stdout.take().unwrap()));
    let stderr = drain(Box::new(child.stderr.take().unwrap()));
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            return Output {
                status,
                stdout: stdout.join().unwrap(),
                stderr: stderr.join().unwrap(),
            };
        }
        if started.elapsed() > KILL_AFTER {
            let _ = child.kill();
            panic!("`veilport {}` blocked for more than 10 s", args.join(" "));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Runs a command against the missing socket.
fn run_missing(args: &[&str]) -> Output {
    let socket = missing_socket();
    let mut full = vec!["--socket", socket.to_str().unwrap()];
    full.extend_from_slice(args);
    run(&full)
}

fn validate(schema: &str, instance: &serde_json::Value) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/cli/v1")
        .join(format!("{schema}.schema.json"));
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let url = format!("file:///veilport/schemas/cli/v1/{schema}.schema.json");
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    compiler.add_resource(&url, value).unwrap();
    let index = compiler.compile(&url, &mut schemas).unwrap();
    if let Err(error) = schemas.validate(instance, index) {
        panic!("not a valid {schema} document: {error}\n{instance:#}");
    }
}

/// Parses stderr as one error document (json or yaml), validates it, and
/// checks that its `exit` is the real exit code.
fn error_document(output: &Output, yaml: bool) -> serde_json::Value {
    let stderr = String::from_utf8(output.stderr.clone()).unwrap();
    let document: serde_json::Value = if yaml {
        serde_norway::from_str(&stderr).unwrap_or_else(|e| panic!("{e}: {stderr}"))
    } else {
        serde_json::from_str(&stderr).unwrap_or_else(|e| panic!("{e}: {stderr}"))
    };
    validate("error", &document);
    assert_eq!(
        document["error"]["exit"].as_i64(),
        output.status.code().map(i64::from),
        "the document's exit is the process exit code"
    );
    document
}

#[test]
fn a_missing_daemon_is_exit_13_with_a_daemon_unavailable_document() {
    for (args, yaml) in [
        (&["--output", "json", "status"][..], false),
        (&["--output", "yaml", "status"][..], true),
        (&["status", "--json"][..], false),
        (&["--output", "json", "daemon", "status"][..], false),
    ] {
        let output = run_missing(args);
        assert_eq!(output.status.code(), Some(13), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}: stdout stays empty");
        let document = error_document(&output, yaml);
        assert_eq!(document["error"]["code"], "DAEMON_UNAVAILABLE");
        // The code has its own field: the message does not repeat it.
        assert_eq!(
            document["error"]["message"],
            format!(
                "daemon unavailable at {}: No such file or directory (os error 2)",
                missing_socket().display()
            ),
            "{args:?}"
        );
    }
}

/// Slice 5b: the listing, the pick and the watch stream fail fast with
/// the same document when the daemon is missing; the watch never hangs
/// waiting for a daemon that is not there.
#[test]
fn the_live_commands_fail_fast_without_a_daemon() {
    for (args, yaml) in [
        (&["servers", "--output", "json"][..], false),
        (
            &["servers", "--country", "gb", "--feature", "p2p", "--json"][..],
            false,
        ),
        (&["servers", "--fastest", "--output", "yaml"][..], true),
        (
            &["status", "--watch", "--output", "json", "--timeout", "1"][..],
            false,
        ),
        (&["status", "--watch", "--output", "yaml"][..], true),
        // Review finding: `--timeout u64::MAX` overflowed the deadline and
        // panicked (exit 101, no document) before the preflight.
        (
            &[
                "status",
                "--watch",
                "--timeout",
                "18446744073709551615",
                "--json",
            ][..],
            false,
        ),
        // Review finding: a global flag between `servers` and `refresh`
        // was a usage error; it parses and reaches the daemon.
        (&["servers", "--json", "refresh"][..], false),
        (
            &["servers", "--output", "yaml", "--yes", "refresh"][..],
            true,
        ),
    ] {
        let output = run_missing(args);
        assert_eq!(output.status.code(), Some(13), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}: stdout stays empty");
        let document = error_document(&output, yaml);
        assert_eq!(document["error"]["code"], "DAEMON_UNAVAILABLE", "{args:?}");
    }
    let output = run_missing(&["status", "--watch"]);
    assert_eq!(output.status.code(), Some(13));
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .starts_with("veilport: daemon unavailable at ")
    );
}

/// Bad filter values and misplaced flags are usage errors (exit 2), before
/// any daemon is contacted.
#[test]
fn bad_filters_and_watch_flags_are_usage_errors() {
    for args in [
        &["servers", "--feature", "bogus", "--output", "json"][..],
        &["servers", "--max-load", "101", "--output", "json"][..],
        &["servers", "refresh", "--country", "GB", "--output", "json"][..],
        &["servers", "--country", "GB", "refresh", "--output", "json"][..],
        &["servers", "--fastest", "--json", "refresh"][..],
        &["status", "--timeout", "5", "--output", "json"][..],
        &["status", "--watch", "--timeout", "0", "--output", "json"][..],
    ] {
        let output = run_missing(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let document = error_document(&output, false);
        assert_eq!(document["error"]["code"], "USAGE", "{args:?}");
    }
    let output = run_missing(&["servers", "--feature", "bogus", "--output", "json"]);
    let document = error_document(&output, false);
    let message = document["error"]["message"].as_str().unwrap();
    assert!(message.contains("port-forwarding"), "{message}");
}

/// Text errors are one prefixed line on stderr, uncoloured because stderr
/// is not a TTY even with `NO_COLOR` unset.
#[test]
fn text_errors_are_plain_lines_without_colour_off_a_tty() {
    let output = run_missing(&["status"]);
    assert_eq!(output.status.code(), Some(13));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.starts_with("veilport: "), "{stderr}");
    assert!(
        !stderr.contains('\x1b'),
        "no ANSI codes off a TTY: {stderr:?}"
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn a_planned_command_is_not_implemented_and_names_no_milestone() {
    let output = run_missing(&["--output", "json", "protocols"]);
    assert_eq!(output.status.code(), Some(1));
    let document = error_document(&output, false);
    assert_eq!(document["error"]["code"], "NOT_IMPLEMENTED");
    let message = document["error"]["message"].as_str().unwrap();
    assert!(message.contains("not available yet"), "{message}");
    assert!(!message.to_lowercase().contains("milestone"), "{message}");

    let output = run_missing(&[
        "debug", "capture", "start", "--file", "c.pcap", "--output", "json",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let document = error_document(&output, false);
    assert_eq!(
        document["error"]["message"],
        "`debug capture start` is not available yet"
    );
}

#[test]
fn daemon_start_refuses_with_a_yaml_document() {
    let output = run_missing(&["--output", "yaml", "daemon", "start"]);
    assert_eq!(output.status.code(), Some(1));
    let document = error_document(&output, true);
    assert_eq!(document["error"]["code"], "NOT_IMPLEMENTED");
    assert!(
        !document["error"]["message"]
            .as_str()
            .unwrap()
            .contains("milestone")
    );
}

#[test]
fn a_usage_error_is_exit_2_and_a_usage_document() {
    for (args, yaml) in [
        (&["--output", "json", "--bogus"][..], false),
        (&["status", "--bogus", "--output=yaml"][..], true),
        (&["--json", "--output", "yaml", "status"][..], false),
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let document = error_document(&output, yaml);
        assert_eq!(document["error"]["code"], "USAGE", "{args:?}");
    }
    // A missing argument or subcommand: the message says what is missing.
    for (args, yaml, needle) in [
        (&["--output", "json", "group", "show"][..], false, "<ID>"),
        (&["--output", "yaml", "completions"][..], true, "<SHELL>"),
        (
            &["--output", "json", "debug", "capture"][..],
            false,
            "`debug capture` requires a subcommand",
        ),
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let document = error_document(&output, yaml);
        assert_eq!(document["error"]["code"], "USAGE", "{args:?}");
        let message = document["error"]["message"].as_str().unwrap();
        assert!(message.contains(needle), "{args:?}: {message}");
    }
    // Without a structured format, clap's own message and exit 2.
    let output = run(&["--bogus"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("--bogus")
    );
}

/// FR-127Q: login with nothing on stdin refuses at once with
/// INPUT_REQUIRED, before contacting the daemon (the missing socket would
/// otherwise give exit 13).
#[test]
fn login_with_null_stdin_is_input_required() {
    for (args, yaml) in [
        (&["--output", "json", "login"][..], false),
        (&["--output", "yaml", "--no-input", "login"][..], true),
    ] {
        let output = run_missing(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let document = error_document(&output, yaml);
        assert_eq!(document["error"]["code"], "INPUT_REQUIRED");
    }
}

#[test]
fn completions_print_a_script_for_each_shell() {
    for (shell, marker) in [
        ("bash", "complete -F"),
        ("zsh", "#compdef veilport"),
        ("fish", "complete -c veilport"),
    ] {
        let output = run(&["completions", shell]);
        assert_eq!(output.status.code(), Some(0), "{shell}");
        let script = String::from_utf8(output.stdout).unwrap();
        assert!(script.contains(marker), "{shell}: {marker} missing");
        assert!(
            script.contains("--output"),
            "{shell}: global flags complete"
        );
        assert!(output.stderr.is_empty(), "{shell}");
    }
}

#[test]
fn help_exits_0_and_names_no_milestone() {
    let output = run(&["--help"]);
    assert_eq!(output.status.code(), Some(0));
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("--output"));
    assert!(!help.to_lowercase().contains("milestone"), "{help}");
    // Help is not an error, even when json was asked for.
    let output = run(&["--json", "--help"]);
    assert_eq!(output.status.code(), Some(0));
}
