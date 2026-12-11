//! One module per command; `dispatch` holds the folder, its settings and the store once.

mod answers;
mod card;
mod close;
mod facts;
mod freeze;
mod init;
mod map;
mod model;
mod money;
mod outbox;
mod probe;
mod read;
mod report;
mod review;
mod scan;
mod scanned;
mod settle;
mod verdict;

use std::path::{Path, PathBuf};

use cledion_audit::money::MoneyDefaults;
use cledion_engine::{Engine, LabellingView};

use crate::cli::{AnswersCommand, CardCommand, Cli, Command, SettleCommand};
use crate::config::{AuditConfig, Content, CONTENT_NONE_SETTING};
use crate::failure::{cannot_read, refused, Failure, Outcome};
use crate::folder::{no_link_in_path, open_as_checked, path_id, present, swapped, AuditDir};
use crate::Done;

#[cfg(test)]
pub use map::html as map_page;

/// An audit folder held for one command, with its settings read.
pub struct Audit {
    pub folder: AuditDir,
    pub config: AuditConfig,
}

impl Audit {
    fn open(dir: &Path) -> Outcome<Audit> {
        let folder = AuditDir::open(dir)?;
        let config = folder.config()?;
        Ok(Audit { folder, config })
    }

    fn engine(&self) -> Outcome<Engine> {
        self.folder.engine(&self.config)
    }
}

pub async fn dispatch(cli: &Cli) -> Outcome<Done> {
    let dir = cli.dir.clone().unwrap_or_else(|| PathBuf::from("."));
    let offline = cli.offline;
    match &cli.command {
        Command::Init(args) => return init::run(cli.dir.as_deref(), args),
        Command::Close(args) => return close::run(&dir, args),
        Command::Report => return report::run(&dir),
        _ => {}
    }
    let audit = Audit::open(&dir)?;
    if let Some(why) = needs_content(&cli.command) {
        content_needed(&audit.config, why)?;
    }
    match &cli.command {
        Command::Probe => return probe::run(&audit, offline),
        Command::Scan(args) => return scan::run(&audit, offline, args).await,
        Command::Outbox => return outbox::run(&audit),
        Command::Review => {
            let engine = audit.engine()?;
            return review::run(audit, engine).await;
        }
        _ => {}
    }
    let engine = audit.engine()?;
    match &cli.command {
        Command::Read(args) => read::run(&audit, &engine, offline, args).await,
        Command::Map => map::run(&audit, &engine),
        Command::Money => money::run(&audit, &engine),
        Command::Card(CardCommand::Draft(args)) => {
            card::draft(&audit, &engine, offline, args).await
        }
        Command::Card(CardCommand::Show(args)) => card::show(&engine, &args.process),
        Command::Card(CardCommand::Confirm(args)) => card::confirm(&audit, &engine, args),
        Command::Freeze(args) => freeze::run(&audit, &engine, args),
        Command::Answers(AnswersCommand::Import(args)) => answers::import(&audit, &engine, args),
        Command::Settle(SettleCommand::Queue(args)) => settle::queue(&audit, &engine, args),
        Command::Settle(SettleCommand::Import(args)) => settle::import(&audit, &engine, args),
        Command::Verdict(args) => verdict::run(&audit, &engine, args),
        Command::Init(_)
        | Command::Close(_)
        | Command::Report
        | Command::Review
        | Command::Probe
        | Command::Scan(_)
        | Command::Outbox => Err(Failure::Unexpected { kind: "dispatch" }),
    }
}

/// Why a command needs the calls' content (a trace test set's cases or their answers), if it does.
fn needs_content(command: &Command) -> Option<&'static str> {
    match command {
        Command::Freeze(_) => {
            Some("freeze writes a trace test set of the calls' inputs and answers")
        }
        Command::Outbox => Some("outbox shows the cases of the trace test sets that would leave"),
        Command::Answers(AnswersCommand::Import(_)) => {
            Some("answers import stores answers to a trace test set's cases")
        }
        Command::Settle(SettleCommand::Queue(_)) => {
            Some("settle queue writes the cases' inputs and answers for people to settle")
        }
        Command::Settle(SettleCommand::Import(_)) => {
            Some("settle import stores people's answers to the cases")
        }
        Command::Verdict(args) if args.file.is_none() => {
            Some("verdict copies a trace test set's cases into its exchange folder")
        }
        _ => None,
    }
}

/// Refuses, under `content = "none"`, what needs the calls' content; `why` says what that is.
pub fn content_needed(config: &AuditConfig, why: &str) -> Outcome<()> {
    if config.content == Content::None {
        return Err(refused(
            "content_not_stored",
            format!("{why}; {CONTENT_NONE_SETTING}: nothing is read or written"),
        ));
    }
    Ok(())
}

/// `<dir>/money-defaults.json` when the company put one there, else the bundled file, with the
/// name the report prints for it.
pub fn money_defaults(folder: &AuditDir) -> Outcome<(MoneyDefaults, String)> {
    let (read, name) = match optional(folder, MONEY_DEFAULTS_FILE, MONEY_DEFAULTS_FILE)? {
        Some(bytes) => (
            cledion_audit::money::defaults::parse(&utf8_json(bytes)),
            MONEY_DEFAULTS_FILE.to_owned(),
        ),
        None => (
            cledion_audit::money::defaults::bundled(),
            "bundled".to_owned(),
        ),
    };
    read.map(|d| (d, name))
        .map_err(|e| refused(e.code(), e.to_string()))
}

const MONEY_DEFAULTS_FILE: &str = "money-defaults.json";
/// The largest file of the folder the report and the money read, the map's two files apart.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// The largest `map/map.json` or `map/money.json` the report and the money read. A measurable
/// process adds about 22 KB to the map and 17 KB to the money file, so at the map's cap of
/// 1,000 processes the larger, the map, is about 22 MB; this leaves it room for longer names,
/// and stays a size a laptop reads at once.
const MAX_MAP_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// An optional file of the folder, `rel` in it: `None` when nothing is there. A link in any part
/// of its path is refused before its absence is taken, and anything there is read through the
/// link-checked reader.
pub fn optional(folder: &AuditDir, rel: &str, what: &str) -> Outcome<Option<Vec<u8>>> {
    optional_up_to(folder, rel, what, MAX_FILE_BYTES)
}

/// `map/map.json` or `map/money.json`, as [`optional`] reads a file, up to their own limit.
pub fn optional_map_file(folder: &AuditDir, rel: &str) -> Outcome<Option<Vec<u8>>> {
    optional_up_to(folder, rel, rel, MAX_MAP_FILE_BYTES)
}

fn optional_up_to(folder: &AuditDir, rel: &str, what: &str, max: u64) -> Outcome<Option<Vec<u8>>> {
    folder.no_link_on_the_way(rel)?;
    let path = folder.path(rel);
    if present(&path)?.is_none() {
        return Ok(None);
    }
    read_given(&path, max, what).map(Some)
}

/// A process the store knows: its key and its own name for its kept files.
pub struct Process {
    pub key: String,
    pub slug: String,
}

/// A process's file name: its label, then its key's SHA-256 start, so no two processes share one.
pub fn process_slug(key: &str) -> String {
    use sha2::{Digest as _, Sha256};
    let label = cledion_traces::process_label(key);
    let hash = hex::encode(Sha256::digest(key.as_bytes()));
    format!(
        "{}-{}",
        cledion_engine::slug(&label, "process"),
        &hash[..32]
    )
}

/// `given` as a key (`prompt:invoice-extract`) or as the label of one process in the window.
pub fn process(engine: &Engine, given: &str) -> Outcome<Process> {
    let of = |key: &str| Process {
        key: key.to_string(),
        slug: process_slug(key),
    };
    let inventory = engine.inventory(None)?;
    if let Some(p) = inventory.processes.iter().find(|p| p.key == given) {
        return Ok(of(&p.key));
    }
    let by_label: Vec<_> = inventory
        .processes
        .iter()
        .filter(|p| p.label == given)
        .collect();
    match by_label.as_slice() {
        [one] => Ok(of(&one.key)),
        [] if given.contains(':')
            && (engine.card(given)?.is_some() || !engine.test_sets(given)?.is_empty()) =>
        {
            Ok(of(given))
        }
        [] => Err(refused(
            "process_unknown",
            "no process of that key or label in the window: see cledion-audit map",
        )),
        _ => Err(refused(
            "process_ambiguous",
            "more than one process has that label: give its key",
        )),
    }
}

/// The newest answers imported for a process.
pub fn newest_answers(engine: &Engine, p: &Process) -> Outcome<LabellingView> {
    let summary = engine
        .labellings(&p.key)?
        .into_iter()
        .next()
        .ok_or_else(|| {
            refused(
                "no_answers",
                "no answers are imported for this process: run answers import",
            )
        })?;
    Ok(engine.labelling(&summary.id)?)
}

/// Writes a frozen set under `testsets/<process>/`, every folder and file owner-only.
pub fn export_test_set(
    folder: &AuditDir,
    engine: &Engine,
    p: &Process,
    set_id: &str,
) -> Outcome<PathBuf> {
    let dir = folder.testsets(&p.slug);
    folder.make_dirs(&dir)?;
    let exported = engine.export_test_set(set_id, &dir)?;
    folder.make_private(&dir)?;
    Ok(exported)
}

/// Reads a file the person gives, under `cap` bytes; a link on its path or a folder is refused.
pub fn read_given(path: &Path, cap: u64, what: &str) -> Outcome<Vec<u8>> {
    use std::io::Read as _;
    no_link_in_path(path)?;
    let meta = std::fs::symlink_metadata(path).map_err(cannot_read(what))?;
    if !meta.file_type().is_file() {
        return Err(refused(
            "read_failed",
            format!("{what} is not a regular file"),
        ));
    }
    let checked = path_id(path).map_err(cannot_read(what))?;
    let mut read = std::fs::OpenOptions::new();
    read.read(true);
    let Some((file, _)) = open_as_checked(path, checked, &read).map_err(cannot_read(what))? else {
        return Err(swapped(&path.display().to_string()));
    };
    let mut bytes = Vec::new();
    file.take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(cannot_read(what))?;
    if bytes.len() as u64 > cap {
        return Err(refused("file_too_large", format!("{what} is too large")));
    }
    Ok(bytes)
}

/// A JSON file's bytes as UTF-8, as Windows PowerShell 5.1 may have saved them: a UTF-8
/// byte-order mark (`Set-Content -Encoding utf8`) is dropped, and UTF-16 with its mark
/// (`Out-File`) is converted. Any other bytes come back as they are, for the reader's own check.
pub fn utf8_json(bytes: Vec<u8>) -> Vec<u8> {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return rest.to_vec();
    }
    let big_endian = match bytes.get(..2) {
        Some([0xFF, 0xFE]) => false,
        Some([0xFE, 0xFF]) => true,
        _ => return bytes,
    };
    let units: Vec<u16> = bytes[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| {
            if big_endian {
                u16::from_be_bytes(pair)
            } else {
                u16::from_le_bytes(pair)
            }
        })
        .collect();
    match String::from_utf16(&units) {
        Ok(text) if bytes.len().is_multiple_of(2) => text.into_bytes(),
        _ => bytes,
    }
}

/// A JSON file the person gives, as [`read_given`] reads it, in UTF-8 ([`utf8_json`]).
pub fn read_json_given(path: &Path, cap: u64, what: &str) -> Outcome<Vec<u8>> {
    read_given(path, cap, what).map(utf8_json)
}

/// `word` as one word of this platform's shell, quoted when it needs to be.
pub fn quoted(word: &str) -> String {
    quoted_for(word, cfg!(windows))
}

/// `word` as one word for a POSIX shell, or for Windows' Command Prompt and the argument rules
/// of its programs, where single quotes are ordinary characters. Command Prompt still expands
/// `%NAME%` inside double quotes.
fn quoted_for(word: &str, windows: bool) -> String {
    let safe = if windows { "-_./:=@+,\\" } else { "-_./:=@%+," };
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || safe.contains(c));
    if plain {
        return word.to_string();
    }
    if !windows {
        return format!("'{}'", word.replace('\'', "'\\''"));
    }
    // Backslashes count only before a quote: doubled there and at the end, and a quote escaped.
    let mut out = String::from('"');
    let mut slashes = 0;
    for c in word.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(2 * slashes + 1));
                out.push('"');
                slashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(slashes));
                out.push(c);
                slashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(2 * slashes));
    out.push('"');
    out
}

/// A number of dollars as the map and the lines print it.
pub fn usd(v: Option<f64>) -> String {
    v.map_or_else(|| "no cost known".to_string(), |v| format!("${v:.2}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_saved_with_a_byte_order_mark_or_as_utf16_reads_as_utf8() {
        let text = "{\"task\": \"Prüfe\"}";
        let with_mark = [&[0xEF, 0xBB, 0xBF][..], text.as_bytes()].concat();
        assert_eq!(utf8_json(with_mark), text.as_bytes());
        let mut le = vec![0xFF, 0xFE];
        let mut be = vec![0xFE, 0xFF];
        for unit in text.encode_utf16() {
            le.extend(unit.to_le_bytes());
            be.extend(unit.to_be_bytes());
        }
        assert_eq!(utf8_json(le.clone()), text.as_bytes());
        assert_eq!(utf8_json(be), text.as_bytes());
        // Bytes that are not whole UTF-16 come back as they are, for the reader to refuse.
        le.push(0x00);
        assert_eq!(utf8_json(le.clone()), le);
        assert_eq!(utf8_json(text.as_bytes().to_vec()), text.as_bytes());
    }

    #[test]
    fn processes_whose_labels_read_alike_get_their_own_names() {
        let a = process_slug("prompt:invoice-extract");
        let b = process_slug("name:invoice-extract");
        let c = process_slug("prompt:Invoice Extract");
        assert!(a.starts_with("invoice-extract-") && b.starts_with("invoice-extract-"));
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_eq!(a, process_slug("prompt:invoice-extract"), "stable");
        assert!(process_slug("prompt:../..").starts_with("process-"));
    }

    #[test]
    fn two_keys_whose_hashes_share_their_first_32_bits_get_their_own_names() {
        let a = process_slug("prompt:CoLLIsIonTestEXample");
        let b = process_slug("prompt:coLLisIoNteStEXAmple");
        assert!(a.starts_with("collisiontestexample-ec444722"), "{a}");
        assert_ne!(a, b);
    }

    #[test]
    fn a_word_with_spaces_or_quotes_is_quoted_for_the_shell() {
        let posix = |w: &str| quoted_for(w, false);
        assert_eq!(posix("prompt:invoice-extract"), "prompt:invoice-extract");
        assert_eq!(posix("Unnamed prompt a1b2"), "'Unnamed prompt a1b2'");
        assert_eq!(posix("it's"), "'it'\\''s'");
        assert_eq!(posix("C:\\Audits\\spring"), "'C:\\Audits\\spring'");
    }

    #[test]
    fn a_word_for_command_prompt_is_quoted_with_double_quotes() {
        let windows = |w: &str| quoted_for(w, true);
        assert_eq!(windows("prompt:invoice-extract"), "prompt:invoice-extract");
        assert_eq!(
            windows("C:\\Audits\\spring\\verdict.json"),
            "C:\\Audits\\spring\\verdict.json"
        );
        assert_eq!(
            windows("C:\\Audit folders\\spring audit"),
            "\"C:\\Audit folders\\spring audit\""
        );
        assert_eq!(windows("it's"), "\"it's\"");
        assert_eq!(windows("C:\\a b\\"), "\"C:\\a b\\\\\"");
        assert_eq!(windows("say \"hi\\\""), "\"say \\\"hi\\\\\\\"\"");
        assert_eq!(windows(""), "\"\"");
    }
}
