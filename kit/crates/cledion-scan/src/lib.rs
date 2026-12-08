//! Reads a repository's Python, JavaScript and TypeScript with tree-sitter, finds every call to
//! an AI library, groups the calls into processes, and decides by rules which process can move
//! to a small model.
//!
//! Nothing here runs code from the repository, follows a link, or writes anywhere: the caller
//! writes the [`model::ScanFile`]. Errors and counts carry codes, never a string from the code.

pub mod analyze;
pub mod catalog;
pub mod graph;
pub mod model;
pub mod rules;
pub mod slice;
pub mod syntax;
pub mod tracer;
pub mod understand;
pub mod walk;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use cledion_llm::{Provider, Usage};
use cledion_redact::PrivacyLevel;

use analyze::{
    Analyzer, CallRef, FileOut, FuncDef, LabelOf, SchemaDef, SchemaEval, SchemaKind, SiteOut,
};
use graph::{Caller, Defs, Files, FnId};
use model::{
    AnswerShape, CallSite, Counts, KeyPlace, Process, ReadStatus, ScanFile, TracerStep,
    UnderstandingRun, Wrapper, SCAN_KIND, SCAN_VERSION,
};
use slice::Piece;
use syntax::{ParseFail, Parsers};
use walk::{read_text, Lang, SourceFile};

/// How long one file may take to parse before it is left out as `parse_timeout`.
pub const PARSE_LIMIT: Duration = Duration::from_secs(5);
/// A worker's stack: the analysis walks deep trees recursively.
const STACK_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("the folder cannot be read")]
    Unreadable,
    #[error("a grammar could not be loaded")]
    Grammar,
}

impl ScanError {
    pub fn code(&self) -> &'static str {
        match self {
            ScanError::Unreadable => "scan_folder_unreadable",
            ScanError::Grammar => "scan_grammar",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Options {
    pub include_tests: bool,
    pub parse_limit: Duration,
    pub threads: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            include_tests: false,
            parse_limit: PARSE_LIMIT,
            threads: std::thread::available_parallelism().map_or(2, |n| n.get().min(8)),
        }
    }
}

/// A scan, with what the slices need beside the file. The slices are built only when a model
/// reads the processes, and never stored.
pub struct Scanned {
    pub file: ScanFile,
    /// For each process, the pieces of code its slice is made of, in order.
    pub pieces: Vec<Vec<Piece>>,
    /// How many places name each model literal.
    pub model_places: rules::ModelPlaces,
}

/// One file's findings, with its language.
struct Read {
    rel: String,
    lang: Lang,
    out: FileOut,
}

/// Runs `job` on every file, on `threads` workers with their own parsers.
fn each_file<T: Send>(
    files: &[SourceFile],
    threads: usize,
    job: impl Fn(&mut Parsers, &SourceFile) -> T + Sync,
) -> Result<Vec<T>, ScanError> {
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, T)>> = Mutex::new(Vec::with_capacity(files.len()));
    let failed = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..threads.max(1) {
            let spawned = std::thread::Builder::new()
                .stack_size(STACK_BYTES)
                .spawn_scoped(s, || {
                    let Ok(mut parsers) = Parsers::new() else {
                        failed.fetch_add(1, Ordering::Relaxed);
                        return;
                    };
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(f) = files.get(i) else { break };
                        mine.push((i, job(&mut parsers, f)));
                    }
                    if let Ok(mut r) = results.lock() {
                        r.extend(mine);
                    }
                });
            if spawned.is_err() {
                failed.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    if failed.load(Ordering::Relaxed) > 0 {
        return Err(ScanError::Grammar);
    }
    let mut r = results.into_inner().map_err(|_| ScanError::Grammar)?;
    r.sort_by_key(|(i, _)| *i);
    Ok(r.into_iter().map(|(_, t)| t).collect())
}

enum FileResult {
    Read(Box<Read>),
    LeftOut(&'static str),
}

/// Scans the folder `root`. `repository` is its name for the file; `scanned_at` the time.
pub fn scan(
    root: &Path,
    repository: &str,
    scanned_at: String,
    opts: &Options,
    cx: &rules::Context<'_>,
) -> Result<Scanned, ScanError> {
    let walked = walk::walk(root, opts.include_tests).map_err(|_| ScanError::Unreadable)?;
    let mut counts: Counts = walked.counts.clone();
    let limit = opts.parse_limit;

    // Pass 1: every file, its calls, functions, schemas and keys.
    let results = each_file(&walked.files, opts.threads, |parsers, f| {
        let src = match read_text(&f.abs) {
            Ok(s) => s,
            Err(reason) => return FileResult::LeftOut(reason),
        };
        let tree = match parsers.parse(f.lang, &src, limit) {
            Ok(t) => t,
            Err(ParseFail::Timeout) => return FileResult::LeftOut("parse_timeout"),
            Err(ParseFail::Language) => return FileResult::LeftOut("grammar"),
        };
        let out = Analyzer::new(f.lang, &src, &f.rel, &tree).run();
        FileResult::Read(Box::new(Read {
            rel: f.rel.clone(),
            lang: f.lang,
            out,
        }))
    })?;
    let mut reads: Vec<Read> = Vec::new();
    for r in results {
        match r {
            FileResult::Read(r) => {
                *counts
                    .files_by_language
                    .entry(r.lang.counted_as().to_string())
                    .or_insert(0) += 1;
                counts.scanned += 1;
                reads.push(*r);
            }
            FileResult::LeftOut(reason) => {
                *counts.left_out_files.entry(reason.to_string()).or_insert(0) += 1;
            }
        }
    }

    // The schemas of the whole repository, by name.
    let mut schemas: HashMap<&str, Vec<(&str, &SchemaDef)>> = HashMap::new();
    for r in &reads {
        for s in &r.out.schemas {
            schemas
                .entry(s.name.as_str())
                .or_default()
                .push((r.rel.as_str(), s));
        }
    }

    // The call sites, in file and line order.
    let mut sites: Vec<SiteOut> = Vec::new();
    for r in &reads {
        let mut mine: Vec<SiteOut> = r.out.sites.clone();
        mine.sort_by_key(|s| (s.site.line, s.call_lines.1));
        for s in &mut mine {
            complete_schema(s, &r.rel, &schemas);
        }
        sites.extend(mine);
    }
    let schema_lines: Vec<Option<(String, (u32, u32))>> = sites
        .iter()
        .map(|s| {
            let name = s.schema_name.as_deref()?;
            let found = find_schema(name, &s.site.path, &schemas)?;
            Some((found.0.to_string(), found.1.lines))
        })
        .collect();

    // Pass 2: who calls the functions that make the calls, then who calls those.
    let files = Files::new(reads.iter().map(|r| (r.rel.as_str(), r.lang)));
    let defs = Defs::new(
        reads
            .iter()
            .flat_map(|r| r.out.functions.iter().map(move |d| (r.rel.as_str(), d))),
    );
    let mut sites_of: BTreeMap<FnId, Vec<u32>> = BTreeMap::new();
    for (i, s) in sites.iter().enumerate() {
        sites_of
            .entry(FnId {
                path: s.site.path.clone(),
                function: s.site.function.clone(),
            })
            .or_default()
            .push(i as u32);
    }
    let level1: HashSet<FnId> = sites_of
        .keys()
        .filter(|f| f.function != "<module>")
        .cloned()
        .collect();
    let mut callers_of = find_callers(&walked.files, opts, &files, &defs, &level1)?;
    let level2: HashSet<FnId> = callers_of
        .iter()
        .filter(|(_, c)| c.len() >= 2)
        .flat_map(|(_, c)| c.iter().map(|x| x.at.clone()))
        .filter(|f| f.function != "<module>" && !callers_of.contains_key(f))
        .collect();
    if !level2.is_empty() {
        for (k, v) in find_callers(&walked.files, opts, &files, &defs, &level2)? {
            callers_of.entry(k).or_insert(v);
        }
    }
    let g = graph::build(&sites_of, &callers_of);

    // The processes and the pieces of their slices.
    let mut processes = Vec::new();
    let mut pieces = Vec::new();
    for (at, found) in &g.processes {
        let mut caller_lines: Vec<u32> = found.callers.iter().map(|c| c.line).collect();
        caller_lines.sort_unstable();
        caller_lines.dedup();
        processes.push(Process {
            key: at.key(),
            path: at.path.clone(),
            function: at.function.clone(),
            call_sites: found.sites.clone(),
            via_wrapper: found.via_wrapper.as_ref().map(FnId::key),
            caller_lines,
            approximate: found.approximate,
            read_status: ReadStatus::NotReadByAModel,
            read_error: None,
            reading: None,
            slice_cut: Vec::new(),
            disagrees: Vec::new(),
            outcome: model::Outcome {
                decision: model::Decision::TestFirst,
                reasons: Vec::new(),
                candidate: None,
            },
            problems: Vec::new(),
        });
        pieces.push(slice_pieces(&sites, &schema_lines, found));
    }
    let wrappers = g
        .wrappers
        .iter()
        .map(|w| Wrapper {
            key: w.at.key(),
            path: w.at.path.clone(),
            function: w.at.function.clone(),
            level: w.level,
            callers: w.callers,
            listed: w.listed,
        })
        .collect();

    let mut key_places: Vec<KeyPlace> = reads
        .iter()
        .flat_map(|r| r.out.keys.iter().cloned())
        .collect();
    key_places.sort_by(|a, b| (&a.path, a.line, &a.kind).cmp(&(&b.path, b.line, &b.kind)));
    key_places.dedup();

    let mut model_places = rules::ModelPlaces::new();
    for r in &reads {
        let mut seen: HashSet<(&str, u32)> = HashSet::new();
        for (m, l) in &r.out.model_literals {
            if seen.insert((m.as_str(), *l)) {
                *model_places.entry(m.clone()).or_insert(0) += 1;
            }
        }
    }

    let python_files: Vec<tracer::PythonFile<'_>> = reads
        .iter()
        .filter(|r| r.lang.is_python())
        .map(|r| tracer::PythonFile {
            rel: &r.rel,
            main_guard: r.out.main_guard,
            web_app: r.out.web_app,
        })
        .collect();
    let has_js = reads.iter().any(|r| !r.lang.is_python());
    let tracer = TracerStep {
        python: tracer::python(&python_files),
        node: tracer::node(root, &walked.package_jsons, has_js),
    };

    let mut scanned = Scanned {
        file: ScanFile {
            schema_version: SCAN_VERSION.to_string(),
            kind: SCAN_KIND.to_string(),
            repository: repository.to_string(),
            commit: commit(root),
            scanned_at,
            counts,
            call_sites: sites.into_iter().map(|s| s.site).collect(),
            processes,
            wrappers,
            key_places,
            tracer,
            understanding: None,
        },
        pieces,
        model_places,
    };
    decide_all(&mut scanned, cx);
    Ok(scanned)
}

/// Fills a call's answer from a schema defined elsewhere in the repository.
fn complete_schema(s: &mut SiteOut, rel: &str, schemas: &HashMap<&str, Vec<(&str, &SchemaDef)>>) {
    let Some(SchemaEval::Named(name)) = s.schema.clone() else {
        return;
    };
    if let Some(e) = name.strip_prefix("enum:") {
        if let Some((
            _,
            SchemaDef {
                kind: SchemaKind::Enum { members },
                ..
            },
        )) = find_schema(e, rel, schemas)
        {
            s.site.answer.labels = Some(*members);
        }
        return;
    }
    let Some((_, def)) = find_schema(&name, rel, schemas) else {
        return;
    };
    match &def.kind {
        SchemaKind::Model { fields, label } => {
            let labels = match label {
                Some(LabelOf::Count(k)) => Some(Some(*k)),
                Some(LabelOf::Enum(e)) => Some(match find_schema(e, rel, schemas) {
                    Some((
                        _,
                        SchemaDef {
                            kind: SchemaKind::Enum { members },
                            ..
                        },
                    )) => Some(*members),
                    _ => None,
                }),
                None => None,
            };
            match labels {
                Some(k) if *fields == 1 => {
                    s.site.answer.shape = AnswerShape::Label;
                    s.site.answer.fields = Some(1);
                    s.site.answer.labels = k;
                }
                _ => {
                    if s.site.answer.shape == AnswerShape::Label {
                        // A label mime type with a class: the class decides.
                        s.site.answer.shape = AnswerShape::Json;
                    }
                    s.site.answer.fields = Some(*fields);
                }
            }
        }
        SchemaKind::Enum { members } => {
            s.site.answer.shape = AnswerShape::Label;
            s.site.answer.fields = Some(1);
            s.site.answer.labels = Some(*members);
        }
    }
}

/// A schema by name: the one in the same file, else the only one in the repository.
fn find_schema<'a>(
    name: &str,
    rel: &str,
    schemas: &HashMap<&str, Vec<(&'a str, &'a SchemaDef)>>,
) -> Option<(&'a str, &'a SchemaDef)> {
    let all = schemas.get(name)?;
    if let Some(same) = all.iter().find(|(p, _)| *p == rel) {
        return Some(*same);
    }
    match all.as_slice() {
        [one] => Some(*one),
        _ => None,
    }
}

/// The callers of `targets`, read from the files that name one of them.
fn find_callers(
    all: &[SourceFile],
    opts: &Options,
    files: &Files,
    defs: &Defs,
    targets: &HashSet<FnId>,
) -> Result<HashMap<FnId, Vec<Caller>>, ScanError> {
    let names: HashSet<String> = targets
        .iter()
        .map(|f| {
            f.function
                .rsplit('.')
                .next()
                .unwrap_or(&f.function)
                .to_string()
        })
        .collect();
    if names.is_empty() {
        return Ok(HashMap::new());
    }
    let limit = opts.parse_limit;
    let found = each_file(all, opts.threads, |parsers, f| -> Vec<(String, CallRef)> {
        let Ok(src) = read_text(&f.abs) else {
            return Vec::new();
        };
        let names_one = src
            .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
            .any(|word| !word.is_empty() && names.contains(word));
        if !names_one {
            return Vec::new();
        }
        let Ok(tree) = parsers.parse(f.lang, &src, limit) else {
            return Vec::new();
        };
        Analyzer::new(f.lang, &src, &f.rel, &tree)
            .calls_to(&names)
            .into_iter()
            .map(|c| (f.rel.clone(), c))
            .collect()
    })?;
    let mut out: HashMap<FnId, Vec<Caller>> = HashMap::new();
    for (rel, r) in found.into_iter().flatten() {
        let Some(t) = graph::target(files, defs, &rel, &r) else {
            continue;
        };
        if !targets.contains(&t) {
            continue;
        }
        out.entry(t).or_default().push(Caller {
            at: FnId {
                path: rel,
                function: r.function,
            },
            line: r.line,
            end_line: r.end_line,
            func_lines: r.func_lines,
            use_lines: r.use_lines,
        });
    }
    for v in out.values_mut() {
        v.sort_by(|a, b| (&a.at, a.line).cmp(&(&b.at, b.line)));
    }
    Ok(out)
}

/// The pieces of a process's slice, most needed first: the functions that make the calls, the
/// prompt files, the schemas, the callers' call lines, then the lines that use the answer.
fn slice_pieces(
    sites: &[SiteOut],
    schema_lines: &[Option<(String, (u32, u32))>],
    found: &graph::ProcessFound,
) -> Vec<Piece> {
    let mut out = Vec::new();
    for i in &found.sites {
        let s = &sites[*i as usize];
        out.push(Piece {
            path: s.site.path.clone(),
            from: s.func_lines.0,
            to: s.func_lines.1,
            what: "function",
        });
    }
    for i in &found.sites {
        let s = &sites[*i as usize];
        if let Some((from, to)) = s.prompt_lines {
            out.push(Piece {
                path: s.site.path.clone(),
                from,
                to,
                what: "prompt",
            });
        }
        let dir = s.site.path.rsplit_once('/').map_or("", |(d, _)| d);
        for p in &s.prompt_files {
            let p = p.trim_start_matches("./");
            let candidates = [
                p.to_string(),
                if dir.is_empty() {
                    p.to_string()
                } else {
                    format!("{dir}/{p}")
                },
            ];
            for c in candidates {
                if slice::inside(&c) {
                    out.push(Piece {
                        path: c,
                        from: 1,
                        to: u32::MAX,
                        what: "prompt file",
                    });
                }
            }
        }
        if let Some((path, (from, to))) = &schema_lines[*i as usize] {
            out.push(Piece {
                path: path.clone(),
                from: *from,
                to: *to,
                what: "schema",
            });
        }
    }
    for c in &found.callers {
        out.push(Piece {
            path: c.at.path.clone(),
            from: c.line.saturating_sub(3).max(c.func_lines.0),
            to: c.end_line,
            what: "caller",
        });
    }
    for i in &found.sites {
        let s = &sites[*i as usize];
        for l in &s.use_lines {
            out.push(Piece {
                path: s.site.path.clone(),
                from: *l,
                to: *l,
                what: "use of the answer",
            });
        }
    }
    for c in &found.callers {
        for l in &c.use_lines {
            out.push(Piece {
                path: c.at.path.clone(),
                from: *l,
                to: *l,
                what: "use of the answer",
            });
        }
    }
    out
}

/// The commit `.git/HEAD` names, directly or through its ref, when it is there. Nothing in
/// the repository is run.
pub fn commit(root: &Path) -> Option<String> {
    let git = root.join(".git");
    let head = read_small(&git.join("HEAD"))?;
    let head = head.trim();
    let hex =
        |s: &str| (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit());
    if hex(head) {
        return Some(head.to_ascii_lowercase());
    }
    let name = head.strip_prefix("ref: ")?.trim();
    if !name.starts_with("refs/") || name.split('/').any(|p| p.is_empty() || p == "..") {
        return None;
    }
    if let Some(id) = read_small(&git.join(name)) {
        let id = id.trim();
        if hex(id) {
            return Some(id.to_ascii_lowercase());
        }
    }
    let packed = read_small(&git.join("packed-refs"))?;
    packed.lines().find_map(|l| {
        let (id, r) = l.split_once(' ')?;
        (r.trim() == name && hex(id)).then(|| id.to_ascii_lowercase())
    })
}

fn read_small(path: &Path) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 1024 * 1024 {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

fn sites_of<'a>(file: &'a ScanFile, p: &Process) -> Vec<&'a CallSite> {
    p.call_sites
        .iter()
        .filter_map(|i| file.call_sites.get(*i as usize))
        .collect()
}

/// Decides every process from its code facts and its reading, if any.
pub fn decide_all(scanned: &mut Scanned, cx: &rules::Context<'_>) {
    let file = &scanned.file;
    let mut decided = Vec::with_capacity(file.processes.len());
    for p in &file.processes {
        let sites = sites_of(file, p);
        let reading = p.reading.as_ref();
        let mut disagrees = match reading {
            Some(r) => rules::disagreements(&sites, r),
            None => Vec::new(),
        };
        let outcome = rules::decide(cx, &sites, reading, &disagrees);
        let problems = rules::problems(
            cx,
            &sites,
            reading,
            &file.key_places,
            &scanned.model_places,
            &p.path,
        );
        // Problems are listed beside the outcome; a disagreement on one does not decide it.
        if let Some(r) = reading {
            disagrees.extend(rules::problem_disagreements(&problems, r));
        }
        decided.push((disagrees, outcome, problems));
    }
    for (p, (disagrees, outcome, problems)) in scanned.file.processes.iter_mut().zip(decided) {
        p.disagrees = disagrees;
        p.outcome = outcome;
        p.problems = problems;
    }
}

/// What reading the processes will take, before any call.
pub struct Plan {
    /// Process index and its request, for the processes under the cap.
    pub requests: Vec<(usize, cledion_llm::JsonRequest)>,
    /// For each request, in the same order: the lines its slice holds (path, first, last).
    pub shown: Vec<Vec<(String, u32, u32)>>,
    /// For each request, in the same order: the files it sends, each with its size in bytes.
    pub files: Vec<Vec<(String, u64)>>,
    pub over_the_cap: Vec<usize>,
    /// What was cut from each slice, and the files refused, with their reasons.
    pub slice_cuts: Vec<(usize, Vec<String>)>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// At the model's list price; `None` when the price table does not hold it.
    pub cost_usd: Option<f64>,
}

/// Builds the requests: the slices are read, masked and capped here, and live in the plan only.
pub fn plan(
    scanned: &Scanned,
    root: &Path,
    level: PrivacyLevel,
    model: &str,
    max_processes: usize,
) -> Plan {
    let mut plan = Plan {
        requests: Vec::new(),
        shown: Vec::new(),
        files: Vec::new(),
        over_the_cap: Vec::new(),
        slice_cuts: Vec::new(),
        input_tokens: 0,
        output_tokens: 0,
        cost_usd: None,
    };
    for (i, p) in scanned.file.processes.iter().enumerate() {
        if plan.requests.len() >= max_processes {
            plan.over_the_cap.push(i);
            continue;
        }
        let s = slice::build(root, &scanned.pieces[i], level, slice::CAP_TOKENS);
        let sites = sites_of(&scanned.file, p);
        let req = understand::request(&p.key, &sites, &s);
        let (tin, tout) = understand::expected_tokens(&req);
        plan.input_tokens += tin;
        plan.output_tokens += tout;
        let mut cut = s.cut;
        cut.extend(s.skipped);
        plan.slice_cuts.push((i, cut));
        plan.shown.push(s.shown);
        plan.files.push(s.files);
        plan.requests.push((i, req));
    }
    plan.cost_usd = cost(model, plan.input_tokens, plan.output_tokens);
    plan
}

fn cost(model: &str, input: u64, output: u64) -> Option<f64> {
    cledion_llm::estimate_cost_usd(
        model,
        Usage {
            input_tokens: u32::try_from(input).unwrap_or(u32::MAX),
            output_tokens: u32::try_from(output).unwrap_or(u32::MAX),
        },
    )
}

/// Reads each process of the plan, one request each, then decides again with the readings.
pub async fn understand(
    scanned: &mut Scanned,
    plan: Plan,
    provider: &dyn Provider,
    cx: &rules::Context<'_>,
) {
    let mut used = Usage::default();
    let mut read = 0u32;
    for i in &plan.over_the_cap {
        scanned.file.processes[*i].read_status = ReadStatus::OverTheCap;
    }
    for (i, cut) in plan.slice_cuts {
        scanned.file.processes[i].slice_cut = cut;
    }
    for ((i, req), shown) in plan.requests.into_iter().zip(plan.shown) {
        let (outcome, usage) = understand::read(provider, &req, &shown).await;
        drop(req);
        used += usage;
        let p = &mut scanned.file.processes[i];
        match outcome {
            understand::Outcome::Read(r) => {
                p.read_status = ReadStatus::Read;
                p.reading = Some(r);
                read += 1;
            }
            understand::Outcome::Invalid => p.read_status = ReadStatus::AnswerInvalid,
            understand::Outcome::Failed(code) => {
                p.read_status = ReadStatus::CallFailed;
                p.read_error = Some(code.to_string());
            }
        }
    }
    let model = provider.model().to_string();
    scanned.file.understanding = Some(UnderstandingRun {
        provider: provider.kind().as_str().to_string(),
        cost_usd: cost(
            &model,
            u64::from(used.input_tokens),
            u64::from(used.output_tokens),
        ),
        model,
        processes_read: read,
        input_tokens: u64::from(used.input_tokens),
        output_tokens: u64::from(used.output_tokens),
    });
    decide_all(scanned, cx);
}

/// The functions one file defines, for tests and tools.
pub fn functions_of(out: &FileOut) -> &[FuncDef] {
    &out.functions
}
