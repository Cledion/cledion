//! `cledion-audit`: the audit kit's command-line tool over `cledion-engine` (see `SKILL.md`).

mod acl;
mod cli;
mod commands;
mod config;
mod envelope;
mod failure;
mod folder;
#[cfg(test)]
mod golden;
mod memory;
mod probe;
// On Windows only the moved-aside race runs: the links' parts are left unused there.
#[cfg(test)]
#[cfg_attr(not(unix), allow(dead_code))]
mod race;
mod records;
mod retry;
pub mod schemas;

pub use commands::quoted;
pub use folder::PREDICTIONS_FILES;

use std::ffi::OsString;
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

use clap::Parser as _;
use serde_json::{json, Value};

use crate::cli::Cli;
use crate::envelope::{envelope, Ended};
use crate::failure::{Failure, EXIT_INTERRUPTED, EXIT_UNEXPECTED, EXIT_USAGE};

/// What a command did: its result for `--json`, and the lines it prints without it.
pub struct Done {
    pub result: Value,
    pub lines: Vec<String>,
}

/// How this run reports, for the paths that end it early (a panic).
struct Run {
    json: bool,
    command: String,
    argv: Vec<String>,
}

static RUN: OnceLock<Run> = OnceLock::new();
/// Set by the one path that ends the run: the command (Ctrl-C stops it) or a panic.
static ENDED: AtomicBool = AtomicBool::new(false);
/// The thread that claimed the end.
static ENDER: OnceLock<std::thread::ThreadId> = OnceLock::new();

fn claim_the_end() -> bool {
    let won = !ENDED.swap(true, Ordering::SeqCst);
    if won {
        let _ = ENDER.set(std::thread::current().id());
    }
    won
}

fn print_envelope(run: &Run, ended: Ended<'_>) {
    let v = envelope(&run.command, &run.argv, ended);
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{v}");
    let _ = out.flush();
}

fn print_failure(run: &Run, failed: Ended<'_>) {
    if run.json {
        print_envelope(run, failed);
    }
}

/// A command's own stop. Each gives its reason, a bug the command caught too: `unexpected error
/// (<kind>)`, with the kind in `error.type`.
fn stopped<'a>(failure: &'a Failure, reason: &'a str) -> Ended<'a> {
    let kind = match failure {
        Failure::Unexpected { kind } => Some(*kind),
        _ => None,
    };
    Ended::Failed {
        exit: failure.exit(),
        code: failure.code(),
        kind,
        reason: Some(reason),
        details: failure.details(),
    }
}

/// A crash, with no reason of its own: a panic, or a runtime that cannot start (`kind` `panic` or
/// `runtime`). The envelope's `error.message` says what exit 4 means, and `lines` is empty.
fn crashed(kind: &str) -> Ended<'_> {
    Ended::Failed {
        exit: EXIT_UNEXPECTED,
        code: "",
        kind: Some(kind),
        reason: None,
        details: None,
    }
}

/// Ctrl-C, with no reason of its own: `error.message` says what exit 130 means, and `lines` is
/// empty.
fn interrupted() -> Ended<'static> {
    Ended::Failed {
        exit: EXIT_INTERRUPTED,
        code: "interrupted",
        kind: None,
        reason: None,
        details: None,
    }
}

/// The words before `--`, where `--json` is a flag; after it, it is an operand.
fn flags_end(words: &[String]) -> usize {
    words.iter().position(|w| w == "--").unwrap_or(words.len())
}

/// The arguments without the `--json` flag, as the envelope's `argv` writes them.
fn without_json(words: &[String]) -> Vec<String> {
    let end = flags_end(words);
    words
        .iter()
        .enumerate()
        .filter(|(i, w)| *i >= end || *w != "--json")
        .map(|(_, w)| without_user_info(w))
        .collect()
}

/// A word with the user information of an address in it (`user:secret@`) replaced by `***@`,
/// so a token given in a `--git` address is never echoed.
fn without_user_info(word: &str) -> String {
    let Some(at) = word.find("://") else {
        return word.to_string();
    };
    let start = at + 3;
    let authority_end = word[start..]
        .find(['/', '?', '#'])
        .map_or(word.len(), |i| start + i);
    match word[start..authority_end].rfind('@') {
        Some(i) => format!("{}***{}", &word[..start], &word[start + i..]),
        None => word.to_string(),
    }
}

/// Clap's error on one line: its first lines, up to the blank line before its tips or usage. A
/// missing option, which clap puts on the line after the first, is named too.
fn clap_reason(text: &str) -> String {
    text.lines()
        .take_while(|line| !line.trim().is_empty() && !line.starts_with("Usage:"))
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The command named in words clap could not run.
fn command_word(argv: &[String]) -> String {
    let mut words = argv.iter();
    while let Some(w) = words.next() {
        if w == "--dir" {
            words.next();
        } else if !w.starts_with('-') {
            return w.clone();
        }
    }
    String::new()
}

/// Help or the version asked for: printed, or in the envelope with exit 0.
fn printed(e: &clap::Error, json: bool, argv: Vec<String>) -> i32 {
    if !json {
        let _ = e.print();
        return 0;
    }
    let run = Run {
        json,
        command: command_word(&argv),
        argv,
    };
    if e.kind() == clap::error::ErrorKind::DisplayVersion {
        let result = json!({
            "version": env!("CARGO_PKG_VERSION"),
            "platform": std::env::consts::OS,
            "machine": std::env::consts::ARCH,
        });
        print_envelope(&run, Ended::Done(&result));
    } else {
        let lines: Vec<String> = e.to_string().lines().map(str::to_string).collect();
        print_envelope(&run, Ended::Printed(&lines));
    }
    0
}

/// Runs the tool on `args` (the program's name first), once a process, and returns its exit.
pub fn run(args: Vec<OsString>) -> i32 {
    let words: Vec<String> = args
        .iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let argv = without_json(&words);

    let cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(e) => {
            let json = words[..flags_end(&words)].iter().any(|w| w == "--json");
            use clap::error::ErrorKind;
            if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                return printed(&e, json, argv);
            }
            let _ = e.print();
            let reason = clap_reason(&e.to_string());
            let command = command_word(&argv);
            print_failure(
                &Run {
                    json,
                    command,
                    argv,
                },
                Ended::Failed {
                    exit: EXIT_USAGE,
                    code: "usage",
                    kind: None,
                    reason: Some(&reason),
                    details: None,
                },
            );
            return EXIT_USAGE;
        }
    };
    if RUN
        .set(Run {
            json: cli.json,
            command: cli.command.name().to_string(),
            argv,
        })
        .is_err()
    {
        return EXIT_UNEXPECTED;
    }
    let Some(run) = RUN.get() else {
        return EXIT_UNEXPECTED;
    };
    std::panic::set_hook(Box::new(|_| {
        if !claim_the_end() {
            if ENDER.get() == Some(&std::thread::current().id()) {
                // The thread ending the run panicked while it reported (a stderr with no
                // reader): no other path will end the process.
                std::process::exit(EXIT_UNEXPECTED);
            }
            // The command ended the run first (its work done, or stopped by Ctrl-C): that path
            // prints the one envelope and sets the exit code, so this thread waits for it.
            loop {
                std::thread::park();
            }
        }
        if let Some(run) = RUN.get() {
            eprintln!("cledion-audit {}: unexpected (panic)", run.command);
            print_failure(run, crashed("panic"));
        }
        std::process::exit(EXIT_UNEXPECTED);
    }));

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => {
            eprintln!("cledion-audit: unexpected (runtime)");
            print_failure(run, crashed("runtime"));
            return EXIT_UNEXPECTED;
        }
    };
    // Ctrl-C. `read` and `probe` stop softly: the first Ctrl-C asks the work to stop at its next
    // safe point (between files, batches of rows or pages) and returns, or drops work awaiting a
    // source's answer where it waits; the store's connection is closed before this function
    // returns 130. A second Ctrl-C ends the process at once with 130, as the first does for every
    // other command, whose work has no safe point to stop at.
    let soft = matches!(run.command.as_str(), "read" | "probe");
    let stop = std::sync::Arc::new(tokio::sync::Notify::new());
    let asked = stop.clone();
    runtime.spawn(async move {
        if soft && tokio::signal::ctrl_c().await.is_ok() {
            cledion_traces::interrupt::ask();
            asked.notify_one();
        }
        if tokio::signal::ctrl_c().await.is_ok() && claim_the_end() {
            if let Some(run) = RUN.get() {
                eprintln!("cledion-audit {}: interrupted", run.command);
                print_failure(run, interrupted());
            }
            std::process::exit(EXIT_INTERRUPTED);
        }
    });
    let outcome = runtime.block_on(async {
        tokio::select! {
            outcome = commands::dispatch(&cli) => Some(outcome),
            () = stop.notified() => None,
        }
    });
    if !claim_the_end() {
        // A panic on another thread, or a Ctrl-C that ends the process, ended the run first: it
        // prints the one envelope and exits.
        loop {
            std::thread::park();
        }
    }
    if cledion_traces::interrupt::asked() {
        drop(outcome);
        eprintln!("cledion-audit {}: interrupted", run.command);
        print_failure(run, interrupted());
        return EXIT_INTERRUPTED;
    }
    let Some(outcome) = outcome else {
        return EXIT_UNEXPECTED;
    };
    match outcome {
        Ok(done) => {
            let mut out = std::io::stdout().lock();
            if run.json {
                let v = envelope(&run.command, &run.argv, Ended::Done(&done.result));
                let _ = writeln!(out, "{v}");
            } else {
                for line in &done.lines {
                    let _ = writeln!(out, "{line}");
                }
            }
            let _ = out.flush();
            0
        }
        Err(failure) => {
            let reason = failure.to_string();
            eprintln!(
                "cledion-audit {}: {}: {reason}",
                run.command,
                failure.code()
            );
            print_failure(run, stopped(&failure, &reason));
            failure.exit()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(w: &[&str]) -> Vec<String> {
        w.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_command_word_skips_the_folder_given_with_dir() {
        assert_eq!(
            command_word(&words(&["--dir", "/a", "map", "--help"])),
            "map"
        );
        assert_eq!(command_word(&words(&["--version", "--dir", "/a"])), "");
    }

    #[test]
    fn json_after_the_separator_is_an_operand_and_stays_in_argv() {
        let given = words(&["init", "--json", "--name", "A", "--", "--json"]);
        assert_eq!(
            without_json(&given),
            words(&["init", "--name", "A", "--", "--json"])
        );
    }

    #[test]
    fn user_information_in_an_address_is_never_echoed() {
        assert_eq!(
            without_user_info("https://tok:pw@git.example.test/a@b.git"),
            "https://***@git.example.test/a@b.git"
        );
        assert_eq!(
            without_user_info("--git=https://tok@git.example.test"),
            "--git=https://***@git.example.test"
        );
        assert_eq!(
            without_user_info("https://git.example.test/a.git"),
            "https://git.example.test/a.git"
        );
        assert_eq!(without_user_info("git@host:a.git"), "git@host:a.git");
    }

    #[test]
    fn only_a_crash_or_an_interrupt_stops_without_a_reason() {
        // A bug a command catches still gives its reason, in the message and the lines.
        let failure = Failure::Unexpected { kind: "json" };
        let reason = failure.to_string();
        let v = envelope("map", &[], stopped(&failure, &reason));
        assert_eq!(v["exit"], 4);
        assert_eq!(v["error"]["code"], "unexpected");
        assert_eq!(v["error"]["type"], "json");
        assert_eq!(v["error"]["message"], "unexpected error (json)");
        assert_eq!(v["lines"], json!(["unexpected error (json)"]));

        // A panic, a runtime that cannot start and Ctrl-C have none: the message says what the
        // exit means, and the lines are empty.
        let bug = "an unexpected error (a bug)";
        for (ended, exit, kind, means) in [
            (crashed("panic"), 4, json!("panic"), bug),
            (crashed("runtime"), 4, json!("runtime"), bug),
            (interrupted(), 130, Value::Null, "interrupted (Ctrl-C)"),
        ] {
            let v = envelope("map", &[], ended);
            assert_eq!(v["exit"], exit, "{v}");
            assert_eq!(v["error"]["type"], kind, "{v}");
            assert_eq!(v["lines"], json!([]), "{v}");
            let message = v["error"]["message"].as_str().unwrap_or_default();
            assert!(message.starts_with(means), "{v}");
        }
    }
}
