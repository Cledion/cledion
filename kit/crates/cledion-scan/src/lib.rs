//! Reads a repository's Python, JavaScript and TypeScript with tree-sitter, finds every call to
//! an AI library, groups the calls into processes, and decides by rules which process can move
//! to a small model.
//!
//! Nothing here runs code from the repository, follows a link, or writes anywhere: the caller
//! writes the [`model::ScanFile`]. Errors and counts carry codes, never a string from the code.

pub mod analyze;
pub mod calls;
pub mod catalog;
pub mod flags;
pub mod graph;
pub mod keys;
pub mod leads;
pub mod model;
pub mod rules;
pub mod slice;
pub mod syntax;
pub mod tracer;
pub mod understand;
pub mod walk;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use cledion_llm::{Provider, Usage};
use cledion_redact::PrivacyLevel;

use analyze::{
    Analyzer, CallRef, FileOut, FuncDef, LabelOf, LeadOut, PointedCall, SchemaDef, SchemaEval,
    SchemaKind, SiteOut,
};
use graph::{Caller, Defs, Files, FnId};
use model::{
    Addition, AdditionList, AdditionWarning, AdditionWarningCode, AnswerShape, CallSite, Counts,
    FileLeftOut, FoundBy, KeyPlace, Lead, LeadCounts, LeadState, NoCall, Process, ReadStatus,
    RejectedAddition, RejectionCode, ScanFile, ScanWarning, TracerStep, UnderstandingRun,
    WarningCode, Wrapper, SCAN_KIND, SCAN_VERSION,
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
    /// An agent's pointers to calls the catalog does not know (`--add`), each checked.
    pub additions: Vec<Addition>,
    /// The leads an agent read as no model call (`--add`'s `no_calls`), each checked.
    pub no_calls: Vec<NoCall>,
    /// `--exclude` patterns: files and folders left out as `excluded`.
    pub exclude: Vec<String>,
    /// The steps the reading of one file may take after its parse (each node walked and each
    /// step of resolving a name counts one); past them, the file is left out as
    /// `analysis_limit`. A count, not a time: the result is the same on any machine and load.
    pub analysis_steps: u64,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            include_tests: false,
            parse_limit: PARSE_LIMIT,
            threads: std::thread::available_parallelism().map_or(2, |n| n.get().min(8)),
            additions: Vec::new(),
            no_calls: Vec::new(),
            exclude: Vec::new(),
            analysis_steps: ANALYSIS_STEPS,
        }
    }
}

/// The steps the reading of one file may take after its parse.
pub const ANALYSIS_STEPS: u64 = 20_000_000;
/// The most files `files_left_out` names.
const MAX_NAMED_LEFT_OUT: usize = 1000;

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
    /// The lines `no_calls` entries name in this file, as written, trimmed at both ends.
    lines: HashMap<u32, String>,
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
    /// Left out, with the reason and the file's path; `named` for a reason of the scan's own,
    /// which `files_left_out` names.
    LeftOut {
        reason: &'static str,
        path: String,
        named: bool,
    },
}

impl FileResult {
    fn left_out(reason: &'static str, f: &SourceFile, named: bool) -> FileResult {
        FileResult::LeftOut {
            reason,
            path: f.rel.clone(),
            named,
        }
    }
}

/// Scans the folder `root`. `repository` is its name for the file; `scanned_at` the time.
pub fn scan(
    root: &Path,
    repository: &str,
    scanned_at: String,
    opts: &Options,
    cx: &rules::Context<'_>,
) -> Result<Scanned, ScanError> {
    let walked =
        walk::walk(root, opts.include_tests, &opts.exclude).map_err(|_| ScanError::Unreadable)?;
    let mut counts: Counts = walked.counts.clone();
    let mut left_out: Vec<FileLeftOut> = walked
        .named
        .iter()
        .map(|(path, reason)| FileLeftOut {
            path: path.clone(),
            reason: reason.to_string(),
        })
        .collect();
    let limit = opts.parse_limit;
    let mut rejected: Vec<RejectedAddition> = Vec::new();
    // Each file's job gets its own `--add` entries, and never reads another file for them.
    let pointed = pointed_by_path(&opts.additions, &mut rejected);
    let mut no_call_lines: HashMap<&str, Vec<u32>> = HashMap::new();
    for e in &opts.no_calls {
        no_call_lines
            .entry(e.path.as_str())
            .or_default()
            .push(e.line);
    }

    // Pass 1: every file, its calls, functions, schemas, keys and leads.
    let results = each_file(&walked.files, opts.threads, |parsers, f| {
        let src = match read_text(&f.abs) {
            Ok(s) => s,
            Err(reason) => return FileResult::left_out(reason, f, false),
        };
        let tree = match parsers.parse(f.lang, &src, limit) {
            Ok(t) => t,
            Err(ParseFail::Timeout) => return FileResult::left_out("parse_timeout", f, true),
            Err(ParseFail::Language) => return FileResult::left_out("grammar", f, false),
        };
        let mine = pointed.get(f.rel.as_str()).map_or(&[][..], Vec::as_slice);
        let out = Analyzer::new(f.lang, &src, &f.rel, &tree)
            .with_pointed(mine)
            .with_steps(opts.analysis_steps)
            .run();
        if out.over_steps {
            return FileResult::left_out("analysis_limit", f, true);
        }
        let lines = no_call_lines
            .get(f.rel.as_str())
            .map(|wanted| line_texts(&src, wanted))
            .unwrap_or_default();
        FileResult::Read(Box::new(Read {
            rel: f.rel.clone(),
            lang: f.lang,
            out,
            lines,
        }))
    })?;
    let mut reads: Vec<Read> = Vec::new();
    // Why each file walked but not read was left out, for the `--add` entries in it.
    let mut not_read: HashMap<String, &'static str> = HashMap::new();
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
            FileResult::LeftOut {
                reason,
                path,
                named,
            } => {
                *counts.left_out_files.entry(reason.to_string()).or_insert(0) += 1;
                if named {
                    left_out.push(FileLeftOut {
                        path: path.clone(),
                        reason: reason.to_string(),
                    });
                }
                not_read.insert(path, reason);
            }
        }
    }
    left_out.sort_by(|a, b| a.path.cmp(&b.path));
    left_out.truncate(MAX_NAMED_LEFT_OUT);
    let why_left_out = |path: &str| -> Option<&'static str> {
        not_read
            .get(path)
            .copied()
            .or_else(|| walked.left_out_reason(path))
    };
    let scripts: Vec<&str> = reads
        .iter()
        .filter(|r| !r.lang.is_python())
        .map(|r| r.rel.as_str())
        .collect();
    let files = Files::new(reads.iter().map(|r| (r.rel.as_str(), r.lang)))
        .with_aliases(path_aliases(root, &scripts, &opts.exclude));

    // A client made at the top of one module and imported into others: the files that import
    // one are read again, the imported name read as that client.
    let clients_of = shared_clients(&reads, &files);
    if !clients_of.is_empty() {
        let again: Vec<SourceFile> = walked
            .files
            .iter()
            .filter(|f| clients_of.contains_key(&f.rel))
            .cloned()
            .collect();
        let redone = each_file(&again, opts.threads, |parsers, f| -> Option<FileOut> {
            let src = read_text(&f.abs).ok()?;
            let tree = parsers.parse(f.lang, &src, limit).ok()?;
            let mine = pointed.get(f.rel.as_str()).map_or(&[][..], Vec::as_slice);
            let out = Analyzer::new(f.lang, &src, &f.rel, &tree)
                .with_pointed(mine)
                .with_clients(&clients_of[&f.rel])
                .with_steps(opts.analysis_steps)
                .run();
            // Past its steps the second reading is not whole: the first one stays.
            (!out.over_steps).then_some(out)
        })?;
        let at: HashMap<&str, usize> = reads
            .iter()
            .enumerate()
            .map(|(i, r)| (r.rel.as_str(), i))
            .collect();
        let mut outs: Vec<(usize, FileOut)> = Vec::new();
        for (f, out) in again.iter().zip(redone) {
            if let (Some(i), Some(out)) = (at.get(f.rel.as_str()), out) {
                outs.push((*i, out));
            }
        }
        for (i, out) in outs {
            reads[i].out = out;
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

    // The `--add` entries after pass 1: each is matched, then its leads are checked. A rejected
    // entry's site is dropped; the run goes on.
    let (mut accepted, naming) = check_pointed(
        &reads,
        &files,
        &pointed,
        &opts.additions,
        &why_left_out,
        &mut rejected,
    );
    let no_calls = check_no_calls(&reads, &opts.no_calls, &why_left_out, &mut rejected);
    let defs = Defs::new(
        reads
            .iter()
            .flat_map(|r| r.out.functions.iter().map(move |d| (r.rel.as_str(), d))),
    );
    // Only the files the first pass read: a file left out is never parsed again.
    let at_read: HashSet<&str> = reads.iter().map(|r| r.rel.as_str()).collect();
    let read_files: Vec<SourceFile> = walked
        .files
        .iter()
        .filter(|f| at_read.contains(f.rel.as_str()))
        .cloned()
        .collect();

    // The sites and pass 2, once more without the entries that reach a call the scan found.
    let mut second = false;
    let (sites, schema_lines, sites_of, callers_of) = loop {
        // The call sites, in file and line order.
        let mut sites: Vec<SiteOut> = Vec::new();
        for r in &reads {
            let mut mine: Vec<SiteOut> = r
                .out
                .sites
                .iter()
                .filter(|s| s.from_addition.is_none_or(|i| accepted.contains(&i)))
                .cloned()
                .collect();
            // Entries on one call each made a site: the call keeps one, an accepted entry's, and
            // first one naming an import of its library: an address alone never says what the
            // call is.
            one_site_per_call(&mut mine, |s| {
                s.from_addition
                    .map(|i| u8::from(accepted.contains(&i)) + u8::from(naming.contains(&i)))
            });
            mine.sort_by_key(|s| (s.site.line, s.call_lines.1));
            // A refused or second entry's site is gone: count the calls again.
            count_calls_in_functions(&mut mine);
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
        let mut callers_of = find_callers(&read_files, opts, &files, &defs, &level1)?;
        // Up from there: through a function called from one place to the helper several
        // call, and the callers of a wrapper's callers.
        let mut asked = level1.clone();
        for _ in 0..=graph::MAX_UP {
            let next = graph::to_ask(&sites_of, &callers_of, &asked);
            if next.is_empty() {
                break;
            }
            asked.extend(next.iter().cloned());
            for (k, v) in find_callers(&read_files, opts, &files, &defs, &next)? {
                callers_of.entry(k).or_insert(v);
            }
        }
        // For the check of the entries only, never the graph: every function that leads, through
        // any number of calls, to a found call, so that an entry on a call of one is seen to
        // reach it. Only when an entry added a site.
        let doubled = if sites.iter().any(|s| s.from_addition.is_some()) {
            let (reach, chain) = reaching(&sites, &sites_of, &callers_of, |targets| {
                find_callers(&read_files, opts, &files, &defs, targets)
            })?;
            already_counted(&sites, &callers_of, &chain, &reach)
        } else {
            Vec::new()
        };
        if second || doubled.is_empty() {
            break (sites, schema_lines, sites_of, callers_of);
        }
        // An entry on a call of a function whose model call the scan found would count that call
        // twice: refused, naming the call, with every entry on the same call.
        for (at, counted) in doubled {
            let Some(first) = sites[at].from_addition else {
                continue;
            };
            let same_call = |a: &Addition| {
                let b = &opts.additions[first];
                a.path == b.path
                    && a.line == b.line
                    && analyze::callee_key(&a.call) == analyze::callee_key(&b.call)
            };
            for (i, a) in opts.additions.iter().enumerate() {
                if same_call(a) && accepted.remove(&i) {
                    rejected.push(RejectedAddition {
                        index: u32::try_from(i).unwrap_or(u32::MAX),
                        path: echo(&a.path),
                        line: a.line,
                        code: RejectionCode::AlreadyCounted,
                        list: AdditionList::Calls,
                        counted: Some(counted.clone()),
                        left_out: None,
                    });
                }
            }
        }
        second = true;
    };
    rejected.sort_by_key(|r| (r.list, r.index));
    let warned = method_warnings(&reads, &opts.additions, &accepted);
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
        pieces.push(slice_pieces(&sites, &schema_lines, found, &opts.exclude));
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

    let leads = leads_of(
        &reads,
        &sites,
        (&opts.additions, &accepted),
        (&opts.no_calls, &no_calls),
    );
    counts.leads = lead_counts(&leads);
    let warnings = warnings_of(&leads, sites.is_empty(), &counts.not_scanned);

    // A model id counts once per place it is written, among the sites kept.
    let mut model_places = rules::ModelPlaces::new();
    let mut seen: HashSet<(&str, &str, u32)> = HashSet::new();
    for s in &sites {
        if let (Some(m), Some(l)) = (&s.model_literal, s.model_line) {
            if seen.insert((s.site.path.as_str(), m.as_str(), l)) {
                *model_places.entry(m.clone()).or_insert(0) += 1;
            }
        }
    }

    let read_paths: HashSet<&str> = reads.iter().map(|r| r.rel.as_str()).collect();
    // The modules the console scripts of each `pyproject.toml` name.
    let scripts: HashSet<String> = walked
        .pyprojects
        .iter()
        .filter_map(|rel| Some((rel, read_text(&root.join(rel)).ok()?)))
        .flat_map(|(rel, text)| tracer::console_scripts(rel, &text, &|p| read_paths.contains(p)))
        .collect();
    let python_files: Vec<tracer::PythonFile<'_>> = reads
        .iter()
        .filter(|r| r.lang.is_python())
        .map(|r| tracer::PythonFile {
            rel: &r.rel,
            main_guard: r.out.main_guard,
            web_app: r.out.web_app,
            script: scripts.contains(&r.rel),
        })
        .collect();
    // The libraries the advice follows: each call's, and each lead's, with the provider a call's
    // client class or a LangChain provider package names (a class's own provider, not the one
    // its base URL names: the calls go through that class's SDK). A call an `--add` entry points
    // at whose callee makes a raw HTTP request is no SDK's call.
    let uses: Vec<tracer::Use<'_>> = sites
        .iter()
        .flat_map(|s| {
            let raw = s
                .from_addition
                .and_then(|i| opts.additions.get(i))
                .is_some_and(|a| tracer::raw_http_call(&a.call));
            s.class_providers.iter().map(move |p| tracer::Use {
                path: &s.site.path,
                library: &s.site.library,
                provider: Some(p.as_str()),
                call: true,
                address: false,
                raw,
            })
        })
        .chain(reads.iter().flat_map(|r| {
            r.out.leads.iter().map(move |l| tracer::Use {
                path: &r.rel,
                library: l.library,
                provider: l.provider,
                // The scan finds no call of a library whose calls the catalog does not list, nor
                // a raw HTTP call to a provider's address: the import, or the address, stands for
                // one. A key variable's read or a model base type is only a lead to follow.
                call: l.kind == model::LeadKind::ProviderUrl
                    || (l.kind == model::LeadKind::Import && !catalog::calls_read(l.library)),
                address: l.kind == model::LeadKind::ProviderUrl,
                raw: false,
            })
        }))
        .collect();
    // The tracing the app may already have, by language.
    let already = |python: bool| -> Vec<&str> {
        let mut tools: Vec<&str> = reads
            .iter()
            .filter(|r| r.lang.is_python() == python)
            .flat_map(|r| r.out.tracing.iter().copied())
            .collect();
        tools.sort_unstable();
        tools.dedup();
        tools
    };
    let starts = tracer::starts(root, &walked.procfiles, &|p| read_paths.contains(p));
    let several = starts.len() > 1;
    let tracer = TracerStep {
        python: tracer::python(&python_files, &uses, several, &already(true)),
        node: tracer::node(
            root,
            &walked.package_jsons,
            &uses,
            several,
            &already(false),
            // A build folder the walk left out because a `.gitignore` lists it.
            &|p| matches!(walked.left_out_reason(p), Some("build" | "dist")),
        ),
        starts,
    };

    let mut scanned = Scanned {
        file: ScanFile {
            schema_version: SCAN_VERSION.to_string(),
            kind: SCAN_KIND.to_string(),
            repository: repository.to_string(),
            // The caller knows where the code came from (a folder or a clone) and sets it.
            scanned_from: None,
            commit: commit(root),
            scanned_at,
            counts,
            call_sites: sites.into_iter().map(|s| s.site).collect(),
            processes,
            wrappers,
            key_places,
            leads,
            additions_rejected: rejected,
            additions_warned: warned,
            warnings,
            tracer,
            understanding: None,
            files_left_out: left_out,
        },
        pieces,
        model_places,
    };
    decide_all(&mut scanned, cx);
    Ok(scanned)
}

fn reject(rejected: &mut Vec<RejectedAddition>, index: usize, a: &Addition, code: RejectionCode) {
    rejected.push(RejectedAddition {
        index: u32::try_from(index).unwrap_or(u32::MAX),
        path: echo(&a.path),
        line: a.line,
        code,
        list: AdditionList::Calls,
        counted: None,
        left_out: None,
    });
}

/// The SDK methods an entry for a provider's address may name for the endpoint it posts to,
/// whatever its library's own client takes: the OpenAI-style endpoints, Anthropic's messages and
/// Gemini's `generateContent`.
fn endpoint_method(method: &str) -> bool {
    let openai = catalog::library_read("openai").is_some_and(|r| catalog::model_method(&r, method));
    openai || matches!(method, "messages.create" | "models.generate_content")
}

/// The accepted call entries whose method the catalog does not know reaches a model for their
/// library: kept, each with a `method_unknown` warning naming the methods it knows. An entry
/// whose leads are all provider addresses may name the endpoint's method with no warning.
fn method_warnings(
    reads: &[Read],
    additions: &[Addition],
    accepted: &HashSet<usize>,
) -> Vec<AdditionWarning> {
    let mut out = Vec::new();
    let mut indices: Vec<usize> = accepted.iter().copied().collect();
    indices.sort_unstable();
    for i in indices {
        let a = &additions[i];
        let Some(read) = catalog::library_read(&a.library) else {
            continue;
        };
        if catalog::model_method(&read, &a.method) {
            continue;
        }
        let addresses_only = !a.explains.is_empty()
            && a.explains.iter().all(|r| {
                lead_ref(r).is_some_and(|(path, line)| {
                    reads.iter().filter(|f| f.rel == path).any(|f| {
                        f.out
                            .leads
                            .iter()
                            .any(|l| l.line == line && l.kind == model::LeadKind::ProviderUrl)
                    })
                })
            });
        if addresses_only && endpoint_method(&a.method) {
            continue;
        }
        out.push(AdditionWarning {
            index: u32::try_from(i).unwrap_or(u32::MAX),
            path: echo(&a.path),
            line: a.line,
            code: AdditionWarningCode::MethodUnknown,
            methods: catalog::model_methods(&read),
        });
    }
    out
}

/// The longest reason a `no_calls` entry may give, in characters.
const MAX_REASON_CHARS: usize = 200;

/// A `no_calls` entry's reason: one line of 1 to 200 characters once trimmed, no control
/// character in it.
fn reason_valid(reason: &str) -> bool {
    let r = reason.trim();
    !r.is_empty() && r.chars().count() <= MAX_REASON_CHARS && !r.chars().any(char::is_control)
}

/// The lines `wanted` of `src` as written, trimmed at both ends. Lines end at `\n`, as the parser
/// counts them; a CRLF line's `\r` goes with the trimming.
fn line_texts(src: &str, wanted: &[u32]) -> HashMap<u32, String> {
    let wanted: HashSet<u32> = wanted.iter().copied().collect();
    let last = wanted.iter().copied().max().unwrap_or(0);
    src.split('\n')
        .take(last as usize)
        .enumerate()
        .filter_map(|(i, text)| {
            let n = u32::try_from(i + 1).ok()?;
            wanted.contains(&n).then(|| (n, text.trim().to_string()))
        })
        .collect()
}

/// After pass 1, each `no_calls` entry on its own: `reason_invalid` when its reason is not one
/// short line, `not_walked` when its file was not read (with why, when the scan left it out),
/// `lead_not_found` when no lead is on its line, `line_changed` when the line, trimmed, is not
/// its `text`, and `library_mismatch` when no lead on the line is of its library. The accepted
/// entries' indices.
fn check_no_calls(
    reads: &[Read],
    no_calls: &[NoCall],
    why_left_out: &dyn Fn(&str) -> Option<&'static str>,
    rejected: &mut Vec<RejectedAddition>,
) -> HashSet<usize> {
    let by_path: HashMap<&str, &Read> = reads.iter().map(|r| (r.rel.as_str(), r)).collect();
    let mut accepted = HashSet::new();
    for (i, e) in no_calls.iter().enumerate() {
        let checked = if !reason_valid(&e.reason) {
            Err(RejectionCode::ReasonInvalid)
        } else if let Some(r) = by_path.get(e.path.as_str()) {
            let here: Vec<&LeadOut> = r.out.leads.iter().filter(|l| l.line == e.line).collect();
            if here.is_empty() {
                Err(RejectionCode::LeadNotFound)
            } else if r.lines.get(&e.line).map(String::as_str) != Some(e.text.trim()) {
                Err(RejectionCode::LineChanged)
            } else if !here.iter().any(|l| l.library == e.library) {
                Err(RejectionCode::LibraryMismatch)
            } else {
                Ok(())
            }
        } else {
            Err(RejectionCode::NotWalked)
        };
        match checked {
            Ok(()) => {
                accepted.insert(i);
            }
            Err(code) => rejected.push(RejectedAddition {
                index: u32::try_from(i).unwrap_or(u32::MAX),
                path: echo(&e.path),
                line: e.line,
                code,
                list: AdditionList::NoCalls,
                counted: None,
                left_out: left_out_of(code, &e.path, why_left_out),
            }),
        }
    }
    accepted
}

/// For a `not_walked` refusal, why the scan left the entry's file out, when it found the file.
fn left_out_of(
    code: RejectionCode,
    path: &str,
    why_left_out: &dyn Fn(&str) -> Option<&'static str>,
) -> Option<String> {
    (code == RejectionCode::NotWalked)
        .then(|| why_left_out(path).map(str::to_string))
        .flatten()
}

/// A refused entry's text as the scan writes it back: no control characters, at most 200
/// characters.
fn echo(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(200).collect()
}

/// One site per call (by its bytes) among the sites `of` ranks (the others stay as they are):
/// the first of the highest rank.
fn one_site_per_call(sites: &mut Vec<SiteOut>, of: impl Fn(&SiteOut) -> Option<u8>) {
    let mut keep: HashMap<(usize, usize), (usize, u8)> = HashMap::new();
    for (k, s) in sites.iter().enumerate() {
        let Some(rank) = of(s) else {
            continue;
        };
        let kept = keep.entry((s.call_byte, s.call_end)).or_insert((k, rank));
        if rank > kept.1 {
            *kept = (k, rank);
        }
    }
    let mut k = 0;
    sites.retain(|s| {
        let here = keep.get(&(s.call_byte, s.call_end)).map(|(j, _)| *j);
        let stays = of(s).is_none() || here == Some(k);
        k += 1;
        stays
    });
}

/// Each site's `calls_in_function`: the calls kept in its function.
fn count_calls_in_functions(sites: &mut [SiteOut]) {
    let per_function = analyze::calls_per_function(sites.iter());
    for s in sites.iter_mut() {
        s.site.facts.calls_in_function = per_function[&s.site.function];
    }
}

/// A method name: 1 to 64 characters of letters, digits, `_` and `.`.
fn method_valid(method: &str) -> bool {
    (1..=64).contains(&method.len())
        && method
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
}

/// The `--add` entries whose library and method are valid, by path; the others are rejected.
fn pointed_by_path(
    additions: &[Addition],
    rejected: &mut Vec<RejectedAddition>,
) -> HashMap<String, Vec<(usize, PointedCall)>> {
    let mut out: HashMap<String, Vec<(usize, PointedCall)>> = HashMap::new();
    for (i, a) in additions.iter().enumerate() {
        let reasoned = a.reason.as_deref().is_some_and(reason_valid);
        // A package the catalog does not know (`chromadb`, `semantic-kernel`), or `other` for a
        // raw call to a provider outside it: kept with its reason, never priced.
        let (read, package) = match catalog::library_read(&a.library) {
            Some(read) => (read, None),
            None if reasoned && package_valid(&a.library) => (
                catalog::LibraryRead {
                    family: catalog::Family::OpenAi,
                    library: "other",
                    provider: Some("unknown"),
                    priced: false,
                },
                (a.library != "other").then(|| a.library.clone()),
            ),
            None => {
                reject(rejected, i, a, RejectionCode::LibraryUnknown);
                continue;
            }
        };
        if !method_valid(&a.method) {
            reject(rejected, i, a, RejectionCode::MethodInvalid);
            continue;
        }
        if a.reason.as_deref().is_some_and(|r| !reason_valid(r)) {
            reject(rejected, i, a, RejectionCode::ReasonInvalid);
            continue;
        }
        out.entry(a.path.clone()).or_default().push((
            i,
            PointedCall {
                line: a.line,
                call: analyze::callee_key(&a.call),
                family: read.family,
                library: read.library,
                provider: read.provider,
                method: a.method.clone(),
                priced: read.priced,
                reason: a.reason.as_deref().map(|r| r.trim().to_string()),
                package,
                without_lead: a.explains.is_empty(),
            },
        ));
    }
    out
}

/// A library name as an entry may give one the catalog does not know: 1 to 100 characters of
/// letters, digits, `@`, `/`, `.`, `_` and `-`.
fn package_valid(name: &str) -> bool {
    (1..=100).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '/' | '.' | '_' | '-'))
}

/// A lead reference, `path:line`.
fn lead_ref(r: &str) -> Option<(&str, u32)> {
    let (path, line) = r.rsplit_once(':')?;
    Some((path, line.parse().ok()?))
}

/// Whether an entry of `library` may explain `lead`: one of its own library, or, for a framework
/// (LangChain, LlamaIndex, litellm, the AI SDK), a lead of a provider it wraps.
fn library_explains(library: &str, lead: &LeadOut) -> bool {
    if lead.library == library {
        return true;
    }
    let wrapper = catalog::library_read(library).is_some_and(|r| catalog::framework(r.family));
    let provider =
        catalog::library_read(lead.library).is_none_or(|r| !catalog::framework(r.family));
    wrapper && provider
}

/// The files each file of the repository imports, resolved: where an entry's leads may be. In
/// Python a name taken from a package may be one of its modules (`from app import conf`, `from .
/// import conf`): that module's file is in reach too.
fn reach_of(reads: &[Read], files: &Files) -> HashMap<String, HashSet<String>> {
    reads
        .iter()
        .map(|r| {
            let mut imported = HashSet::new();
            for (_, module, member) in &r.out.imported_names {
                imported.extend(files.resolve(&r.rel, module));
                if let (true, Some(m)) = (r.lang.is_python(), member) {
                    let sub = if module.chars().all(|c| c == '.') {
                        format!("{module}{m}")
                    } else {
                        format!("{module}.{m}")
                    };
                    imported.extend(files.resolve(&r.rel, &sub));
                }
            }
            (r.rel.clone(), imported)
        })
        .collect()
}

/// Every reference must be a lead in the call's file or a file it imports (`reach`), and one of
/// them a lead the entry's library may explain. An entry that names no lead must give a reason:
/// its call is kept without a lead, never priced.
fn explains_check(
    a: &Addition,
    leads: &[(&str, &LeadOut)],
    reach: Option<&HashSet<String>>,
) -> Result<(), RejectionCode> {
    if a.explains.is_empty() {
        return if a.reason.as_deref().is_some_and(reason_valid) {
            Ok(())
        } else {
            Err(RejectionCode::LeadNotFound)
        };
    }
    let mut of_library = false;
    for r in &a.explains {
        let (path, line) = lead_ref(r).ok_or(RejectionCode::LeadNotFound)?;
        let here: Vec<&LeadOut> = leads
            .iter()
            .filter(|(p, l)| *p == path && l.line == line)
            .map(|(_, l)| *l)
            .collect();
        if here.is_empty() {
            return Err(RejectionCode::LeadNotFound);
        }
        if path != a.path && !reach.is_some_and(|f| f.contains(path)) {
            return Err(RejectionCode::LeadOutOfReach);
        }
        of_library |= here.iter().any(|l| library_explains(&a.library, l));
    }
    if of_library {
        Ok(())
    } else {
        Err(RejectionCode::LibraryMismatch)
    }
}

/// When the catalog knows the call an entry points at, the entry's library must be of the family
/// the catalog read the call as.
fn family_check(
    found: Option<catalog::Family>,
    p: &PointedCall,
    a: &Addition,
    leads: &[(&str, &LeadOut)],
) -> Result<(), RejectionCode> {
    match found {
        Some(family) if family != p.family && family_binds(a, leads) => {
            Err(RejectionCode::LibraryMismatch)
        }
        _ => Ok(()),
    }
}

/// Whether an entry on a call of another family is refused: not when every lead of its library it
/// names is a provider's address, which may configure another library's client. An import it
/// names would be explained through a call of another library, so it binds the entry.
fn family_binds(a: &Addition, leads: &[(&str, &LeadOut)]) -> bool {
    let mut mine = a
        .explains
        .iter()
        .filter_map(|r| lead_ref(r))
        .flat_map(|(path, line)| {
            leads
                .iter()
                .filter(move |(p, l)| *p == path && l.line == line && l.library == a.library)
        })
        .peekable();
    mine.peek().is_none() || mine.any(|(_, l)| l.kind != model::LeadKind::ProviderUrl)
}

/// One call is one library. On a call the catalog does not know, the first accepted entry that
/// names an import of its library says which; a later one of another family is refused
/// `library_mismatch`, as on a call the catalog knows as another family's. An entry naming only
/// addresses neither says the call's library nor is held to it.
fn one_family_per_call(
    pointed: &HashMap<String, Vec<(usize, PointedCall)>>,
    additions: &[Addition],
    known: &HashMap<usize, catalog::Family>,
    leads: &[(&str, &LeadOut)],
    accepted: &mut HashSet<usize>,
    rejected: &mut Vec<RejectedAddition>,
) {
    for entries in pointed.values() {
        // The entries of a file, in their order in the file given.
        let mut first: HashMap<(u32, &str), catalog::Family> = HashMap::new();
        for (i, p) in entries {
            if !accepted.contains(i)
                || known.contains_key(i)
                || !family_binds(&additions[*i], leads)
            {
                continue;
            }
            let family = *first.entry((p.line, p.call.as_str())).or_insert(p.family);
            if family != p.family {
                accepted.remove(i);
                reject(rejected, *i, &additions[*i], RejectionCode::LibraryMismatch);
            }
        }
    }
}

/// After pass 1: an entry in a file not read is `not_walked` (with why, when the scan left the
/// file out), one nothing matched is `no_matching_call`, one whose line, trimmed, is not its
/// `text` is `line_changed`, and a matched one must explain leads in its file or a file it
/// imports, one of them a lead its library may explain, and be of the call's family: the
/// catalog's, or on a call it does not know, that of the first accepted entry naming an import.
/// The accepted entries' indices, and those of the accepted entries that name an import of their
/// library.
fn check_pointed(
    reads: &[Read],
    files: &Files,
    pointed: &HashMap<String, Vec<(usize, PointedCall)>>,
    additions: &[Addition],
    why_left_out: &dyn Fn(&str) -> Option<&'static str>,
    rejected: &mut Vec<RejectedAddition>,
) -> (HashSet<usize>, HashSet<usize>) {
    let reach = if pointed.is_empty() {
        HashMap::new()
    } else {
        reach_of(reads, files)
    };
    let read_paths: HashSet<&str> = reads.iter().map(|r| r.rel.as_str()).collect();
    let matched: HashSet<usize> = reads
        .iter()
        .flat_map(|r| r.out.pointed.iter().map(|(i, _)| *i))
        .collect();
    let lines: HashMap<usize, &str> = reads
        .iter()
        .flat_map(|r| r.out.pointed_lines.iter().map(|(i, t)| (*i, t.as_str())))
        .collect();
    let families: HashMap<usize, catalog::Family> = reads
        .iter()
        .flat_map(|r| r.out.scan_families.iter().copied())
        .collect();
    let leads: Vec<(&str, &LeadOut)> = reads
        .iter()
        .flat_map(|r| r.out.leads.iter().map(move |l| (r.rel.as_str(), l)))
        .collect();
    let mut accepted = HashSet::new();
    for (path, entries) in pointed {
        for (i, p) in entries {
            let a = &additions[*i];
            let checked = if !read_paths.contains(path.as_str()) {
                Err(RejectionCode::NotWalked)
            } else if !matched.contains(i) {
                Err(RejectionCode::NoMatchingCall)
            } else if lines.get(i) != Some(&a.text.trim()) {
                Err(RejectionCode::LineChanged)
            } else {
                explains_check(a, &leads, reach.get(path.as_str()))
                    .and_then(|()| family_check(families.get(i).copied(), p, a, &leads))
            };
            match checked {
                Ok(()) => {
                    accepted.insert(*i);
                }
                Err(code) => {
                    reject(rejected, *i, a, code);
                    if let Some(r) = rejected.last_mut() {
                        r.left_out = left_out_of(code, path, why_left_out);
                    }
                }
            }
        }
    }
    one_family_per_call(
        pointed,
        additions,
        &families,
        &leads,
        &mut accepted,
        rejected,
    );
    let naming = accepted
        .iter()
        .copied()
        .filter(|i| family_binds(&additions[*i], &leads))
        .collect();
    (accepted, naming)
}

/// Each function's callers, as pass 2 finds them.
type CallersOf = HashMap<FnId, Vec<Caller>>;

/// The first call the scan found in function `f`, if any.
fn found_site<'a>(
    sites: &'a [SiteOut],
    sites_of: &BTreeMap<FnId, Vec<u32>>,
    f: &FnId,
) -> Option<&'a CallSite> {
    sites_of
        .get(f)?
        .iter()
        .map(|i| &sites[*i as usize].site)
        .find(|s| s.found_by == FoundBy::Scan)
}

/// Every function that leads, through any number of calls, to a call the scan found, with that
/// call as `path:line`; and the callers looked up for it beyond `callers_of`, by `find`. For the
/// check of the entries only, never the process graph. Each function's callers are looked up at
/// most once, so the passes are at most the chain's depth, each under the per-file steps.
fn reaching(
    sites: &[SiteOut],
    sites_of: &BTreeMap<FnId, Vec<u32>>,
    callers_of: &CallersOf,
    mut find: impl FnMut(&HashSet<FnId>) -> Result<CallersOf, ScanError>,
) -> Result<(HashMap<FnId, String>, CallersOf), ScanError> {
    let mut reach: HashMap<FnId, String> = sites_of
        .keys()
        .filter_map(|f| {
            found_site(sites, sites_of, f).map(|s| (f.clone(), format!("{}:{}", s.path, s.line)))
        })
        .collect();
    let mut chain: CallersOf = HashMap::new();
    let mut searched: HashSet<FnId> = HashSet::new();
    loop {
        // Up the callers known, until no function joins.
        let mut grew = true;
        while grew {
            grew = false;
            for (callee, callers) in callers_of.iter().chain(chain.iter()) {
                let Some(found) = reach.get(callee).cloned() else {
                    continue;
                };
                for c in callers {
                    if c.at.function != "<module>" && !reach.contains_key(&c.at) {
                        reach.insert(c.at.clone(), found.clone());
                        grew = true;
                    }
                }
            }
        }
        // The functions whose callers are not known yet, each looked up once.
        let frontier: HashSet<FnId> = reach
            .keys()
            .filter(|f| {
                f.function != "<module>"
                    && !callers_of.contains_key(*f)
                    && !chain.contains_key(*f)
                    && !searched.contains(*f)
            })
            .cloned()
            .collect();
        if frontier.is_empty() {
            break;
        }
        searched.extend(frontier.iter().cloned());
        for (k, v) in find(&frontier)? {
            chain.entry(k).or_insert(v);
        }
    }
    Ok((reach, chain))
}

/// The sites an accepted `--add` entry made on a call of a function that leads, through any
/// number of calls, to a call the scan found (`reach`): each site's index, and the found call
/// as `path:line`. The call is the one the entry points at, by its bytes: another call on its
/// line (an argument's) is not it.
fn already_counted(
    sites: &[SiteOut],
    callers_of: &HashMap<FnId, Vec<Caller>>,
    chain: &HashMap<FnId, Vec<Caller>>,
    reach: &HashMap<FnId, String>,
) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (at, s) in sites.iter().enumerate() {
        if s.from_addition.is_none() {
            continue;
        }
        let reached = callers_of
            .iter()
            .chain(chain.iter())
            .find_map(|(target, callers)| {
                callers
                    .iter()
                    .any(|c| c.at.path == s.site.path && c.call_bytes == (s.call_byte, s.call_end))
                    .then(|| reach.get(target))
                    .flatten()
            });
        if let Some(found) = reached {
            out.push((at, found.clone()));
        }
    }
    out
}

/// A call the scan found has the lead's library, in the lead's file or on a client the lead's
/// file made and another file imported; for a key variable's lead, a call to its provider does
/// too (`ChatOpenAI` given `OPENAI_API_KEY`).
fn scan_explains(path: &str, lead: &LeadOut, sites: &[SiteOut]) -> bool {
    sites.iter().any(|s| scan_site_explains(path, lead, s))
}

/// Whether a call the scan found explains the lead (see [`scan_explains`]).
fn scan_site_explains(path: &str, lead: &LeadOut, s: &SiteOut) -> bool {
    let provider = (lead.kind == model::LeadKind::KeyVariable)
        .then(|| catalog::library_provider(lead.library))
        .flatten();
    s.site.found_by == FoundBy::Scan
        && (s.site.path == path || s.client_from.as_deref() == Some(path))
        && (s.site.library == lead.library || provider == Some(s.site.provider.as_str()))
}

/// A call an accepted `--add` entry found explains the leads of its own library in its file, as
/// a call the scan found does. (A framework's provider leads it explains only by naming them.)
fn agent_site_explains(path: &str, lead: &LeadOut, sites: &[SiteOut]) -> bool {
    sites.iter().any(|s| agent_call_explains(path, lead, s))
}

/// Whether a call an entry found explains the lead (see [`agent_site_explains`]).
fn agent_call_explains(path: &str, lead: &LeadOut, s: &SiteOut) -> bool {
    s.site.found_by == FoundBy::Agent && s.site.path == path && s.site.library == lead.library
}

/// Whether the lead is priced: as its library is, and, when calls explain it, only when each of
/// them is, as a switch's site is priced only when each binding is. The calls that explain it are
/// those found in its file (or through a client made there) by the scan or by an entry, unless it
/// is an address, and those whose accepted entry names it.
fn lead_priced(
    path: &str,
    lead: &LeadOut,
    sites: &[SiteOut],
    (additions, accepted): (&[Addition], &HashSet<usize>),
) -> bool {
    let named = |s: &SiteOut| {
        s.from_addition.is_some_and(|i| {
            accepted.contains(&i)
                && additions.get(i).is_some_and(|a| {
                    library_explains(&a.library, lead)
                        && a.explains
                            .iter()
                            .any(|r| lead_ref(r) == Some((path, lead.line)))
                })
        })
    };
    lead.priced
        && sites
            .iter()
            .filter(|s| {
                (explained_by_path(lead)
                    && (scan_site_explains(path, lead, s) || agent_call_explains(path, lead, s)))
                    || named(s)
            })
            .all(|s| s.site.priced)
}

/// For each file, the names it imports from another file of the repository that makes an AI
/// client (or function) of them at its top level, or a function that returns one (a factory):
/// local name → the client as made there, with what its constructor says of a timeout (unseen
/// for a factory's). A whole-module import (`require("./m")`) takes the module's default export.
fn shared_clients(
    reads: &[Read],
    files: &Files,
) -> HashMap<String, HashMap<String, analyze::SharedClient>> {
    let makers = Makers {
        made: reads
            .iter()
            .filter(|r| !r.out.exports.is_empty() || !r.out.factories.is_empty())
            .map(|r| (r.rel.as_str(), &r.out))
            .collect(),
        passed: reads
            .iter()
            .filter(|r| !r.out.re_exports.is_empty())
            .map(|r| (r.rel.as_str(), r.out.re_exports.as_slice()))
            .collect(),
    };
    let mut out: HashMap<String, HashMap<String, analyze::SharedClient>> = HashMap::new();
    if makers.made.is_empty() {
        return out;
    }
    for r in reads {
        for (local, module, member) in &r.out.imported_names {
            let Some(target) = files.resolve(&r.rel, module) else {
                continue;
            };
            if target == r.rel {
                continue;
            }
            let wanted = member.as_deref().unwrap_or("default");
            let Some(shared) = makers.made_in(files, target, wanted, MAX_RE_EXPORTS) else {
                continue;
            };
            out.entry(r.rel.clone())
                .or_default()
                .insert(local.clone(), shared);
        }
    }
    out
}

/// The largest `tsconfig.json` read for its path aliases.
const MAX_CONFIG_BYTES: u64 = 1 << 20;

/// The path aliases (`compilerOptions.paths`) of the `tsconfig.json`, else `jsconfig.json`, in
/// each folder above a JavaScript or TypeScript file read: never through a link, never one over
/// 1 MiB, and never one `--exclude` leaves out.
fn path_aliases(root: &Path, scripts: &[&str], exclude: &[String]) -> Vec<graph::PathAliases> {
    let mut dirs: BTreeSet<&str> = BTreeSet::new();
    for rel in scripts {
        let mut dir = rel.rsplit_once('/').map_or("", |(d, _)| d);
        // A folder already met has had its own folders met too.
        while dirs.insert(dir) && !dir.is_empty() {
            dir = dir.rsplit_once('/').map_or("", |(d, _)| d);
        }
    }
    let mut out = Vec::new();
    for dir in dirs {
        for name in ["tsconfig.json", "jsconfig.json"] {
            let rel = if dir.is_empty() {
                name.to_string()
            } else {
                format!("{dir}/{name}")
            };
            if walk::excluded_path(exclude, &rel) {
                continue;
            }
            let path = root.join(&rel);
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_file() || meta.len() > MAX_CONFIG_BYTES {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            if let Some(aliases) = graph::PathAliases::read(dir, &text) {
                out.push(aliases);
                break;
            }
        }
    }
    out
}

/// How many re-exports deep a name is followed to the module that makes its client.
const MAX_RE_EXPORTS: u32 = 3;

/// The files of the repository that make clients (exports or factories), and the names each
/// file re-exports from another module.
struct Makers<'a> {
    made: HashMap<&'a str, &'a FileOut>,
    passed: HashMap<&'a str, &'a [(String, String, String)]>,
}

impl Makers<'_> {
    /// The client the name `wanted` stands for in `file`: one the file makes (an export, or a
    /// factory), else one a module it re-exports that name from makes (`export { x } from
    /// "./m"`, `export { x as y } from`, `export * from`, which never passes a default), at
    /// most `depth` re-exports deep.
    fn made_in(
        &self,
        files: &Files,
        file: String,
        wanted: &str,
        depth: u32,
    ) -> Option<analyze::SharedClient> {
        if let Some(made) = self.made.get(file.as_str()) {
            let named = |list: &[(String, String)]| {
                list.iter()
                    .find(|(name, _)| name == wanted)
                    .map(|(_, path)| path.clone())
            };
            if let Some(path) = named(&made.exports) {
                let timeout = made
                    .export_timeouts
                    .iter()
                    .find(|(name, _)| name == wanted)
                    .map_or_else(analyze::ClientTimeout::unseen, |(_, t)| *t);
                return Some(analyze::SharedClient {
                    path,
                    file,
                    timeout,
                    factory: false,
                });
            }
            if let Some(path) = named(&made.factories) {
                return Some(analyze::SharedClient {
                    path,
                    file,
                    timeout: analyze::ClientTimeout::unseen(),
                    factory: true,
                });
            }
        }
        if depth == 0 {
            return None;
        }
        let passed = self.passed.get(file.as_str()).copied().unwrap_or_default();
        for (name, module, member) in passed {
            let inner = match name.as_str() {
                "*" if wanted != "default" => wanted,
                n if n == wanted => member.as_str(),
                _ => continue,
            };
            let Some(next) = files.resolve(&file, module) else {
                continue;
            };
            if next == file {
                continue;
            }
            if let Some(found) = self.made_in(files, next, inner, depth - 1) {
                return Some(found);
            }
        }
        None
    }
}

/// An accepted `--add` entry of the lead's library names it.
fn agent_explains(
    path: &str,
    lead: &LeadOut,
    additions: &[Addition],
    accepted: &HashSet<usize>,
) -> bool {
    accepted.iter().any(|i| {
        let a = &additions[*i];
        library_explains(&a.library, lead)
            && a.explains
                .iter()
                .any(|r| lead_ref(r) == Some((path, lead.line)))
    })
}

/// Whether a call found in the lead's file can explain it, the file's path being all that ties
/// them. Not an address: a file may use the SDK and also post to a provider's address by hand,
/// so an address is explained only by an `--add` entry that names it.
fn explained_by_path(lead: &LeadOut) -> bool {
    lead.kind != model::LeadKind::ProviderUrl
}

/// Every lead, with what explains it, by path, line and library: a call the scan found, then an
/// accepted call entry, then an accepted `no_calls` entry, whose reason the lead keeps.
fn leads_of(
    reads: &[Read],
    sites: &[SiteOut],
    (additions, accepted): (&[Addition], &HashSet<usize>),
    (no_calls, read_as_none): (&[NoCall], &HashSet<usize>),
) -> Vec<Lead> {
    // The first accepted `no_calls` entry for each place and library.
    let mut reasons: HashMap<(&str, u32, &str), &str> = HashMap::new();
    for (i, e) in no_calls.iter().enumerate() {
        if read_as_none.contains(&i) {
            reasons
                .entry((e.path.as_str(), e.line, e.library.as_str()))
                .or_insert(e.reason.trim());
        }
    }
    let mut out = Vec::new();
    for r in reads {
        for l in &r.out.leads {
            let mut no_call = None;
            let state = if explained_by_path(l) && scan_explains(&r.rel, l, sites) {
                LeadState::ExplainedByScan
            } else if agent_explains(&r.rel, l, additions, accepted)
                || (explained_by_path(l) && agent_site_explains(&r.rel, l, sites))
            {
                LeadState::ExplainedByAgent
            } else if let Some(reason) = reasons.get(&(r.rel.as_str(), l.line, l.library)) {
                no_call = Some(reason.to_string());
                LeadState::ExplainedByAgent
            } else {
                LeadState::NotExplained
            };
            out.push(Lead {
                path: r.rel.clone(),
                line: l.line,
                library: l.library.to_string(),
                priced: lead_priced(&r.rel, l, sites, (additions, accepted)),
                state,
                kind: l.kind,
                no_call,
            });
        }
    }
    let key = |l: &Lead| (l.path.clone(), l.line, l.library.clone(), l.kind);
    out.sort_by_key(key);
    out.dedup_by(|a, b| key(a) == key(b));
    out
}

/// The leads by state.
fn lead_counts(leads: &[Lead]) -> LeadCounts {
    let count = |s: LeadState| leads.iter().filter(|l| l.state == s).count() as u64;
    LeadCounts {
        explained_by_scan: count(LeadState::ExplainedByScan),
        explained_by_agent: count(LeadState::ExplainedByAgent),
        not_explained: count(LeadState::NotExplained),
    }
}

/// The files of languages the scan does not read, by language, most first: their number, and
/// each language with its files (`Go 3800, C# 12`).
fn languages_not_read(not_scanned: &BTreeMap<String, u64>) -> (u64, String) {
    let mut by_language: BTreeMap<&str, u64> = BTreeMap::new();
    for (ext, n) in not_scanned {
        *by_language.entry(walk::language_named(ext)).or_insert(0) += n;
    }
    let mut listed: Vec<(&str, u64)> = by_language.into_iter().collect();
    listed.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let total = listed.iter().map(|(_, n)| n).sum();
    let named = listed
        .iter()
        .map(|(language, n)| format!("{language} {n}"))
        .collect::<Vec<_>>()
        .join(", ");
    (total, named)
}

/// What a reader of the JSON must know before trusting the calls listed: leads left
/// unexplained, files in languages the scan does not read, and a zero that may hide calls.
fn warnings_of(
    leads: &[Lead],
    no_call: bool,
    not_scanned: &BTreeMap<String, u64>,
) -> Vec<ScanWarning> {
    let mut out = Vec::new();
    let unexplained = lead_counts(leads).not_explained;
    if unexplained > 0 {
        out.push(ScanWarning {
            code: WarningCode::LeadsNotExplained,
            message: format!(
                "{unexplained} places that name an AI library are not explained by a call: a \
                 call may hide behind each until it is read (kit/AGENTS.md, \"Checking a scan\")"
            ),
        });
    }
    let (other, named) = languages_not_read(not_scanned);
    let files = if other == 1 {
        "1 file is".to_string()
    } else {
        format!("{other} files are")
    };
    // Only a lead left unread can hide a call: one a `no_calls` entry read as no model call, or a
    // call entry explains, leaves the zero as it is.
    if no_call && (unexplained > 0 || other > 0) {
        let mut why = Vec::new();
        if unexplained > 0 {
            why.push("AI libraries are imported".to_string());
        }
        if other > 0 {
            why.push(format!(
                "{files} in languages this scan does not read ({named})"
            ));
        }
        out.push(ScanWarning {
            code: WarningCode::ZeroNotTrustworthy,
            message: format!(
                "No AI call was found, but {}: this zero is not trustworthy until those are \
                 read (kit/AGENTS.md, \"Checking a scan\")",
                why.join(", and ")
            ),
        });
    }
    if other > 0 {
        out.push(ScanWarning {
            code: WarningCode::LanguagesNotRead,
            message: format!(
                "{files} in languages this scan does not read ({named}): a call in \
                 them is neither found nor counted, so the calls listed are those of the \
                 Python, JavaScript and TypeScript files only"
            ),
        });
    }
    out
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
        // Past its steps, the callers found before them are kept: the same on every run.
        Analyzer::new(f.lang, &src, &f.rel, &tree)
            .with_steps(opts.analysis_steps)
            .calls_to(&names)
            .into_iter()
            .map(|c| (f.rel.clone(), c))
            .collect()
    })?;
    let mut out: HashMap<FnId, Vec<Caller>> = HashMap::new();
    for (rel, r) in found.into_iter().flatten() {
        for t in graph::targets_of(files, defs, &rel, &r, targets) {
            out.entry(t).or_default().push(Caller {
                at: FnId {
                    path: rel.clone(),
                    function: r.function.clone(),
                },
                line: r.line,
                end_line: r.end_line,
                call_bytes: r.call_bytes,
                func_lines: r.func_lines,
                use_lines: r.use_lines.clone(),
            });
        }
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
    exclude: &[String],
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
            // A prompt file `--exclude` leaves out, by itself or by its folder, is never read.
            for c in candidates {
                if slice::inside(&c) && !walk::excluded_path(exclude, &c) {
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
    /// The audit's privacy level: the slices are masked at it, and the model's readings cleaned.
    pub level: PrivacyLevel,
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
        level,
    };
    for (i, p) in scanned.file.processes.iter().enumerate() {
        if plan.requests.len() >= max_processes {
            plan.over_the_cap.push(i);
            continue;
        }
        let s = slice::build(root, &scanned.pieces[i], level, slice::CAP_TOKENS);
        let sites = sites_of(&scanned.file, p);
        let req = understand::request(&p.key, &sites, &s, level);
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
    let sent = u32::try_from(plan.requests.len()).unwrap_or(u32::MAX);
    let mut invalid = 0u32;
    let mut failed: BTreeMap<String, u32> = BTreeMap::new();
    for i in &plan.over_the_cap {
        scanned.file.processes[*i].read_status = ReadStatus::OverTheCap;
    }
    for (i, cut) in plan.slice_cuts {
        scanned.file.processes[i].slice_cut = cut;
    }
    // Ollama's context, as the plan states it: without the model's length, that the model holds it
    // was not checked; without a count of the prompt, a cut cannot be seen.
    let unchecked = plan
        .requests
        .iter()
        .any(|(_, r)| r.context.is_some_and(|c| c.length.is_none()));
    let mut uncounted = 0u32;
    for ((i, req), shown) in plan.requests.into_iter().zip(plan.shown) {
        let (outcome, usage) = understand::read(provider, &req, &shown, plan.level).await;
        let planned = req.context.is_some();
        drop(req);
        used += usage;
        let p = &mut scanned.file.processes[i];
        match outcome {
            understand::Outcome::Read(r) => {
                p.read_status = ReadStatus::Read;
                p.reading = Some(r);
                read += 1;
                if planned && usage.input_tokens == 0 {
                    uncounted += 1;
                }
            }
            understand::Outcome::Invalid => {
                p.read_status = ReadStatus::AnswerInvalid;
                invalid += 1;
            }
            understand::Outcome::Failed(code) => {
                p.read_status = ReadStatus::CallFailed;
                p.read_error = Some(code.to_string());
                *failed.entry(code.to_string()).or_insert(0) += 1;
            }
        }
    }
    let model = provider.model().to_string();
    let run = UnderstandingRun {
        provider: provider.kind().name().to_string(),
        cost_usd: cost(
            &model,
            u64::from(used.input_tokens),
            u64::from(used.output_tokens),
        ),
        model,
        processes_read: read,
        input_tokens: u64::from(used.input_tokens),
        output_tokens: u64::from(used.output_tokens),
        // The caller, which knows the address and the plan approved, fills these.
        address: None,
        plan: None,
        processes_sent: sent,
        answers_invalid: invalid,
        calls_failed: failed,
    };
    let failures = run.failures();
    if !failures.is_empty() {
        scanned.file.warnings.push(ScanWarning {
            code: WarningCode::ModelReadsFailed,
            message: format!(
                "the model read {read} of {sent} processes sent: {failures}. Each process's \
                 read_status and read_error say which; the others keep the code facts alone \
                 (kit/AGENTS.md, \"Every error code\")"
            ),
        });
    }
    if unchecked && read > 0 {
        scanned.file.warnings.push(ScanWarning {
            code: WarningCode::ContextUnchecked,
            message: format!(
                "ollama did not give the model's context length (it is asked without the key): \
                 that the model holds the context each request asked for was not checked, and a \
                 request ollama cut was found only if its count of the prompt was under {}% of \
                 the estimate. The readings are kept",
                cledion_llm::CUT_SHARE_UNCHECKED
            ),
        });
    }
    if uncounted > 0 {
        scanned.file.warnings.push(ScanWarning {
            code: WarningCode::PromptUncounted,
            message: format!(
                "ollama gave no prompt count for {uncounted} of the {read} processes read: \
                 whether it cut them could not be checked. Their readings are kept"
            ),
        });
    }
    scanned.file.understanding = Some(run);
    decide_all(scanned, cx);
}

/// The functions one file defines, for tests and tools.
pub fn functions_of(out: &FileOut) -> &[FuncDef] {
    &out.functions
}
