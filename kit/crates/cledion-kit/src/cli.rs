//! The command line: every command takes `--dir`, `--json` and `--offline`; none waits for input.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::config::{Content, Privacy, DEFAULT_REGION};

#[derive(Debug, Parser)]
#[command(
    name = "cledion-audit",
    version,
    about = "Audit a company's AI processes on this computer: it scans the company's code, reads \
        its traces if it has any, then maps and reports each process.",
    after_help = "Every command takes --json (one JSON object on stdout) and --offline (no \
        network call at all); nothing waits for input.\nExit codes: 0 done, 1 refused, 2 usage, \
        4 unexpected, 130 interrupted."
)]
pub struct Cli {
    /// The audit folder (default: the current folder).
    #[arg(long, global = true, value_name = "DIR")]
    pub dir: Option<PathBuf>,
    /// Print one JSON object on stdout (the envelope cledion.cli.v1).
    #[arg(long, global = true)]
    pub json: bool,
    /// Make no network call: API sources are skipped and a model is never asked.
    #[arg(long, global = true)]
    pub offline: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Make an audit folder: audit.toml, the key and the encrypted store.
    Init(InitArgs),
    /// Read each source's traces of the window into the store (resumable).
    Read(ReadArgs),
    /// Say per source which fields its traces carry and which switch fills a missing one.
    Probe,
    /// Write map/map.json and map/map.html: the AI processes found in the window, their flags and
    /// the ranking of what to measure with each one's estimated outcome.
    Map,
    /// A process card: draft it, show it, confirm it from a filled file.
    #[command(subcommand)]
    Card(CardCommand),
    /// Freeze a process's test set and write it under testsets/<process>/.
    Freeze(FreezeArgs),
    /// List every file that would leave: size, SHA-256, cases and a few redacted samples.
    Outbox,
    /// Answers back from the measuring job.
    #[command(subcommand)]
    Answers(AnswersCommand),
    /// Settle the cases the answers disagree on: a blind queue out, two people's answers in.
    #[command(subcommand)]
    Settle(SettleCommand),
    /// Run `cledion verdict` on a process's exchange folder and import the verdict.
    Verdict(VerdictArgs),
    /// Price each measurable process with the money model and write map/money.json.
    Money,
    /// Write report/report.json, report/report.html and report/report.pdf.
    Report,
    /// Serve the review page on 127.0.0.1 (a random port, a one-time address per person) until
    /// Ctrl-C or its idle timeout: the processes, the cards, and settling the cases blind.
    Review,
    /// Read a repository's code: every AI call, the processes, what can move by rules (and,
    /// with --understand, what the company's own model reads in each); writes scan/<name>.json.sealed.
    Scan(ScanArgs),
    /// Delete the store and the key, keep what the company keeps, write deletion-record.json.
    Close(CloseArgs),
}

impl Command {
    /// The command and its action, as the envelope's `command` writes it.
    pub fn name(&self) -> &'static str {
        match self {
            Command::Init(_) => "init",
            Command::Read(_) => "read",
            Command::Probe => "probe",
            Command::Map => "map",
            Command::Card(CardCommand::Draft(_)) => "card draft",
            Command::Card(CardCommand::Show(_)) => "card show",
            Command::Card(CardCommand::Confirm(_)) => "card confirm",
            Command::Freeze(_) => "freeze",
            Command::Outbox => "outbox",
            Command::Answers(AnswersCommand::Import(_)) => "answers import",
            Command::Settle(SettleCommand::Queue(_)) => "settle queue",
            Command::Settle(SettleCommand::Import(_)) => "settle import",
            Command::Verdict(_) => "verdict",
            Command::Money => "money",
            Command::Report => "report",
            Command::Review => "review",
            Command::Scan(_) => "scan",
            Command::Close(_) => "close",
        }
    }
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// The folder to make (or --dir).
    pub folder: Option<PathBuf>,
    /// The audit's name (the store's workspace and the report's header).
    #[arg(long)]
    pub name: String,
    /// Days of traces the audit reads, ending at the clock or at --window-end.
    #[arg(long, default_value_t = 30)]
    pub window_days: i64,
    /// End the window here (RFC 3339) instead of at the clock.
    #[arg(long)]
    pub window_end: Option<String>,
    #[arg(long, value_enum, default_value_t = Privacy::Strict)]
    pub privacy: Privacy,
    /// Whether prompt and answer content is stored, as the company chooses: redacted (redacted
    /// prompt and answer content, encrypted, at the privacy level) or none (counts, models,
    /// costs, times and status, and a keyed fingerprint of each input to count repeats, deleted
    /// at close).
    #[arg(long, value_enum, default_value_t = Content::default())]
    pub content: Content,
    /// Where the measuring job runs.
    #[arg(long, default_value = DEFAULT_REGION)]
    pub region: String,
}

#[derive(Debug, Args)]
pub struct ReadArgs {
    /// Forget where this API source's next pull resumes (its number in audit.toml, from 1), then
    /// read: the way out when every pull is refused as too long. The reset's time and the point
    /// it cleared are shown, since traces in between may never be read.
    #[arg(long, value_name = "SOURCE")]
    pub reset_resume: Option<usize>,
}

#[derive(Debug, Args)]
pub struct ProcessArg {
    /// The process: its key (prompt:invoice-extract) or its label (invoice-extract).
    #[arg(long)]
    pub process: String,
}

#[derive(Debug, Subcommand)]
pub enum CardCommand {
    /// Draft the card with a model, or write a blank one to fill by hand (--template).
    Draft(CardDraftArgs),
    /// Show the stored card.
    Show(ProcessArg),
    /// Save the filled card file and confirm it; writes cards/<process>.json.
    Confirm(CardConfirmArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ProviderArg {
    Anthropic,
    Openai,
    Ollama,
    OpenaiCompatible,
}

#[derive(Debug, Args)]
pub struct CardDraftArgs {
    #[command(flatten)]
    pub process: ProcessArg,
    /// A blank card to fill by hand: no model is asked.
    #[arg(
        long,
        conflicts_with_all = [
            "provider", "model", "base_url", "key_env", "model_timeout", "yes", "plan"
        ]
    )]
    pub template: bool,
    /// The model's provider (with --model).
    #[arg(
        long,
        value_enum,
        required_unless_present = "template",
        requires = "model"
    )]
    pub provider: Option<ProviderArg>,
    #[arg(long)]
    pub model: Option<String>,
    /// The provider's address, for ollama or an OpenAI-compatible server: https on any host, or
    /// http on 127.0.0.1 or localhost. Ollama's is the server's root, without /v1 (default:
    /// http://127.0.0.1:11434); an OpenAI-compatible server's is the root, with or without /v1.
    #[arg(long)]
    pub base_url: Option<String>,
    /// The variable holding the model's key (default ANTHROPIC_API_KEY or OPENAI_API_KEY;
    /// openai-compatible reads OPENAI_API_KEY when it is set, and sends no key when it is not).
    #[arg(long)]
    pub key_env: Option<String>,
    #[arg(long, value_name = "SECONDS", help = MODEL_TIMEOUT_HELP, value_parser = seconds())]
    pub model_timeout: Option<u64>,
    /// Confirm the model call whose tokens and cost the run prints first.
    #[arg(long)]
    pub yes: bool,
    /// The plan's hash the preview printed: with --yes, the draft sends only a plan with this
    /// hash.
    #[arg(long, value_name = "HASH", value_parser = plan_hash)]
    pub plan: Option<String>,
    /// Replace a draft file that is there already, with any edits a person made in it, and a
    /// confirmed card: a model's draft turns it back into a draft. With a model, --replace is
    /// part of the plan the person approves.
    #[arg(long)]
    pub replace: bool,
}

#[derive(Debug, Args)]
pub struct CardConfirmArgs {
    #[command(flatten)]
    pub process: ProcessArg,
    /// The filled card file (what card draft wrote, edited).
    #[arg(long)]
    pub file: PathBuf,
}

#[derive(Debug, Args)]
pub struct FreezeArgs {
    #[command(flatten)]
    pub process: ProcessArg,
    /// Weeks of the newest cases to cut (default: the fewest that hold 300 cases).
    #[arg(long)]
    pub weeks: Option<u32>,
}

#[derive(Debug, Subcommand)]
pub enum AnswersCommand {
    /// Import a predictions folder; its test set is found by hash.
    Import(AnswersImportArgs),
}

#[derive(Debug, Args)]
pub struct AnswersImportArgs {
    #[command(flatten)]
    pub process: ProcessArg,
    /// The folder holding predictions.json and predictions.jsonl.
    #[arg(long)]
    pub from: PathBuf,
    /// The measuring job's deletion record, kept as measuring-job/deletion-record.json.
    #[arg(long)]
    pub deletion_record: Option<PathBuf>,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    ValueEnum,
    serde::Serialize,
    serde::Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum PassArg {
    First,
    Second,
}

#[derive(Debug, Subcommand)]
pub enum SettleCommand {
    /// Write the blind queue of the newest answers to a file for one person.
    Queue(SettleQueueArgs),
    /// Read filled queue files; writes labels/<process>/ once both people are done.
    Import(SettleImportArgs),
}

#[derive(Debug, Args)]
pub struct SettleQueueArgs {
    #[command(flatten)]
    pub process: ProcessArg,
    /// The first person settles every case, the second the two-person cases.
    #[arg(long, value_enum, default_value_t = PassArg::First)]
    pub pass: PassArg,
    /// Where to write it (default settle/<process>-<pass>.json in the audit folder).
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct SettleImportArgs {
    /// A filled queue file; give it once per person.
    #[arg(long, required = true)]
    pub file: Vec<PathBuf>,
}

#[derive(Debug, Args)]
pub struct VerdictArgs {
    #[command(flatten)]
    pub process: ProcessArg,
    /// Import this verdict file instead of running cledion verdict.
    #[arg(long, conflicts_with_all = ["margin", "bar"])]
    pub file: Option<PathBuf>,
    /// The card's margin, passed to cledion verdict.
    #[arg(long, required_unless_present = "file", value_parser = finite)]
    pub margin: Option<f64>,
    /// Gate 2's bar for the live system, passed to cledion verdict.
    #[arg(long, required_unless_present = "file", value_parser = finite)]
    pub bar: Option<f64>,
}

/// A finite number: with `NaN` or an infinity, cledion verdict's gates always pass or always fail.
fn finite(text: &str) -> Result<f64, String> {
    match text.parse::<f64>() {
        Ok(value) if value.is_finite() => Ok(value),
        Ok(_) => Err("give a finite number".to_string()),
        Err(e) => Err(e.to_string()),
    }
}

/// `scan --model`'s help: each provider's default model (a test keeps it to `default_model`).
const MODEL_HELP: &str = "The model (default: claude-sonnet-5-5 for anthropic, gpt-6.2-sol for \
     openai, qwen3.5:4b for ollama, which must have it: ollama pull qwen3.5:4b; for \
     openai-compatible, the name the server serves)";

/// `--model-timeout`'s help, the same for every command that calls a model.
const MODEL_TIMEOUT_HELP: &str = "Seconds the model may take to answer one request (default: 120 \
     for anthropic and openai, 600 for ollama and openai-compatible); one not answered in time is \
     asked once more";

/// Whole seconds, from 1 to a day.
fn seconds() -> clap::builder::RangedU64ValueParser<u64> {
    clap::value_parser!(u64).range(1..=86_400)
}

/// A plan's hash as `scan --understand` prints it: 64 hex characters.
fn plan_hash(text: &str) -> Result<String, String> {
    if text.len() == 64 && text.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(text.to_ascii_lowercase())
    } else {
        Err("give the 64 hex characters the preview printed after --plan".to_string())
    }
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// The repository's folder, read where it is and never written to (or --git).
    #[arg(required_unless_present = "git", conflicts_with = "git")]
    pub folder: Option<PathBuf>,
    /// Clone the repository with the system git (depth 1, no tags, no hooks, no submodules)
    /// into repos/<name> in the audit folder; close removes it.
    #[arg(long, value_name = "URL")]
    pub git: Option<String>,
    /// The scan's name: its file, scan/<name>.json.sealed, and its repository in the map and the
    /// report (default: the folder's name, or the last part of the --git address). Letters,
    /// digits, '.', '-' and '_'; any other character becomes '-'. A scan of another source under
    /// a name an earlier scan holds is refused (scan_name_taken), and so is a scan of a source
    /// another scan file holds under another name (scan_source_taken).
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Read the test folders and files too.
    #[arg(long)]
    pub include_tests: bool,
    /// Ask the company's own model to read each process (with --provider; needs --yes and the
    /// plan's hash, --plan).
    #[arg(long, requires = "provider")]
    pub understand: bool,
    /// The model's provider, for --understand.
    #[arg(long, value_enum, requires = "understand")]
    pub provider: Option<ProviderArg>,
    #[arg(long, requires = "understand", help = MODEL_HELP)]
    pub model: Option<String>,
    /// The provider's address, for ollama or an OpenAI-compatible server: https on any host, or
    /// http on 127.0.0.1 or localhost. Ollama's is the server's root, without /v1 (default:
    /// http://127.0.0.1:11434); an OpenAI-compatible server's is the root, with or without /v1.
    #[arg(long, requires = "understand")]
    pub base_url: Option<String>,
    /// The variable holding the model's key (default ANTHROPIC_API_KEY or OPENAI_API_KEY;
    /// openai-compatible reads OPENAI_API_KEY when it is set, and sends no key when it is not).
    #[arg(long, requires = "understand")]
    pub key_env: Option<String>,
    #[arg(
        long,
        value_name = "SECONDS",
        requires = "understand",
        help = MODEL_TIMEOUT_HELP,
        value_parser = seconds()
    )]
    pub model_timeout: Option<u64>,
    /// The most processes a model reads in one run; the rest are marked over the cap.
    #[arg(long, default_value_t = 200)]
    pub max_processes: usize,
    /// Confirm the model calls whose count, tokens and cost the run prints first.
    #[arg(long)]
    pub yes: bool,
    /// The plan's hash the preview printed: with --yes, the run sends only a plan with this hash.
    #[arg(long, value_name = "HASH", requires = "understand", value_parser = plan_hash)]
    pub plan: Option<String>,
    /// A JSON file an agent wrote, `{"calls": [...], "no_calls": [...]}`: the calls it read, and
    /// the leads it read as no model call. Each entry is checked, and one that fails a check is
    /// listed in `additions_rejected`.
    #[arg(long, value_name = "FILE")]
    pub add: Option<PathBuf>,
    /// Leave out the files and folders a pattern matches (repeatable): a pattern with no `/`
    /// matches a name (`*.min.js`, `fixtures`), one with a `/` the path from the repository's
    /// root (`web/public/**`); `*` is any run but `/`, `**/` whole folders, a final `**` any
    /// run. A file left out is read for nothing: not a manifest, not a prompt file.
    #[arg(long, value_name = "GLOB")]
    pub exclude: Vec<String>,
}

#[derive(Debug, Args)]
pub struct CloseArgs {
    /// Confirm: the store and the key are deleted for good.
    #[arg(long)]
    pub yes: bool,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::*;

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn the_models_help_names_each_providers_default() {
        use cledion_llm::ProviderKind;
        for kind in [
            ProviderKind::Anthropic,
            ProviderKind::OpenAi,
            ProviderKind::Ollama,
        ] {
            let model = cledion_llm::default_model(kind);
            assert!(MODEL_HELP.contains(model), "{kind:?}: {model}");
        }
    }

    #[test]
    fn every_command_takes_dir_json_and_offline() {
        for args in [
            vec!["read"],
            vec!["card", "show", "--process", "p"],
            vec!["close", "--yes"],
            vec!["money"],
            vec!["scan", "repo"],
        ] {
            let mut full = vec!["cledion-audit"];
            full.extend(&args);
            full.extend(["--dir", "x", "--json", "--offline"]);
            let cli = Cli::try_parse_from(&full).unwrap();
            assert!(cli.json && cli.offline);
            assert_eq!(cli.dir.as_deref(), Some(std::path::Path::new("x")));
        }
    }

    #[test]
    fn a_finite_margin_and_bar_go_through_unchanged_and_a_file_needs_neither() {
        let cli = Cli::try_parse_from([
            "cledion-audit",
            "verdict",
            "--process",
            "p",
            "--margin",
            "0.03",
            "--bar=-0.5",
        ])
        .unwrap();
        let Command::Verdict(args) = cli.command else {
            panic!("a verdict");
        };
        assert_eq!((args.margin, args.bar), (Some(0.03), Some(-0.5)));
        let file = [
            "cledion-audit",
            "verdict",
            "--process",
            "p",
            "--file",
            "v.json",
        ];
        assert!(Cli::try_parse_from(file).is_ok());
    }

    #[test]
    fn a_draft_needs_a_model_or_the_template() {
        let parse = |a: &[&str]| {
            let mut full = vec!["cledion-audit", "card", "draft", "--process", "p"];
            full.extend(a);
            Cli::try_parse_from(full).map(|_| ())
        };
        assert!(parse(&["--template"]).is_ok());
        assert!(parse(&["--provider", "anthropic", "--model", "m"]).is_ok());
        assert!(parse(&[]).is_err());
        assert!(parse(&["--template", "--provider", "anthropic", "--model", "m"]).is_err());
    }

    #[test]
    fn a_plans_hash_is_64_hex_characters_given_with_understand() {
        let hash = "AB".repeat(32);
        let parse = |a: &[&str]| {
            let mut full = vec!["cledion-audit", "scan", "repo"];
            full.extend(a);
            Cli::try_parse_from(full)
        };
        let with_plan = |plan: &str| {
            let mut a = vec!["--understand", "--provider", "ollama", "--yes", "--plan"];
            a.push(plan);
            parse(&a)
        };
        let Command::Scan(args) = with_plan(&hash).unwrap().command else {
            panic!("a scan");
        };
        assert_eq!(args.plan, Some("ab".repeat(32)));
        assert!(with_plan("abc").is_err());
        assert!(with_plan(&"g".repeat(64)).is_err());
        assert!(parse(&["--plan", &hash]).is_err());
    }
}
