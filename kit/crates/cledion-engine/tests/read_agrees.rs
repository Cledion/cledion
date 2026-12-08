//! The engine stores what the probe counts. For every file format the engine imports, the probe's
//! counts over the files (`cledion_traces::probe`) are compared with the same counts over the rows
//! `Engine::import_trace_files` stored: calls, errors and every field but the cost (the engine
//! prices a call the source left without one, and the probe counts only what the source
//! recorded). Then each stored call is compared with what the shared reader (`read_files`) gave
//! for it: start, latency, prompt version and tokens, and the groups by user, session and split.
//! That half checks that the store keeps what the reader read; it does not compare two readers.
//! Groups are keyed hashes under each reader's own key, so their shapes are compared: how many
//! calls each group holds.

mod support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use cledion_engine::{http_client, Engine, FileImport};
use cledion_traces::probe::{self, Probe};
use cledion_traces::{read_files, FileSource, Pseudonymiser, SourceKind, TraceRow};
use support::{open_store, KEY_HEX};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../cledion-traces/tests/fixtures")
}

fn stored_rows(store: &Path) -> Vec<TraceRow> {
    let conn = open_store(store);
    let mut stmt = conn
        .prepare(
            "SELECT external_trace_id, external_span_id, process_key, prompt_name, \
             prompt_version, span_name, provider, model, system_text, input_json, tools_json, \
             output_json, tokens_in, tokens_out, cost_usd, latency_ms, status, split_group, \
             user_group, session_group, redaction_count, started_at FROM trace",
        )
        .expect("query");
    stmt.query_map([], |r| {
        Ok(TraceRow {
            external_trace_id: r.get(0)?,
            external_span_id: r.get(1)?,
            process_key: r.get(2)?,
            prompt_name: r.get(3)?,
            prompt_version: r.get(4)?,
            span_name: r.get(5)?,
            provider: r.get(6)?,
            model: r.get(7)?,
            system_text: r.get(8)?,
            input_json: r.get(9)?,
            tools_json: r.get(10)?,
            output_json: r.get(11)?,
            tokens_in: r.get(12)?,
            cache_read_tokens: None,
            cache_write_tokens: None,
            tokens_out: r.get(13)?,
            cost_usd: r.get(14)?,
            latency_ms: r.get(15)?,
            is_error: r.get::<_, String>(16)? == "error",
            split_group: r.get(17)?,
            user_group: r.get(18)?,
            session_group: r.get(19)?,
            redaction_count: r.get(20)?,
            started_at: r.get(21)?,
        })
    })
    .expect("rows")
    .collect::<Result<_, _>>()
    .expect("read rows")
}

/// What one call says, whatever key hashed its ids.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CallValues {
    started_at: String,
    latency_ms: Option<i64>,
    prompt_version: Option<String>,
    tokens_in: Option<i64>,
    tokens_out: Option<i64>,
}

impl CallValues {
    fn of(r: &TraceRow) -> Self {
        Self {
            started_at: r.started_at.clone(),
            latency_ms: r.latency_ms,
            prompt_version: r.prompt_version.clone(),
            tokens_in: r.tokens_in,
            tokens_out: r.tokens_out,
        }
    }
}

/// How many calls each group holds, largest first, for user, session and split groups.
fn group_shapes(rows: &[TraceRow]) -> [Vec<usize>; 3] {
    std::array::from_fn(|i| {
        let mut sizes: BTreeMap<&str, usize> = BTreeMap::new();
        for r in rows {
            let group = [&r.user_group, &r.session_group, &r.split_group][i];
            if let Some(g) = group.as_deref() {
                *sizes.entry(g).or_default() += 1;
            }
        }
        let mut shape: Vec<usize> = sizes.into_values().collect();
        shape.sort_unstable_by(|a, b| b.cmp(a));
        shape
    })
}

fn agree(kind: &str, path: &Path, probe: Probe) -> Vec<String> {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let engine = Engine::open(
        &store,
        KEY_HEX,
        http_client().expect("client"),
        cledion_engine::StoredContent::Redacted,
    )
    .expect("open");
    engine.ensure_workspace("Agreement").expect("workspace");
    engine
        .import_trace_files(&FileImport {
            kind: kind.into(),
            source_id: None,
            name: kind.into(),
            path: path.to_path_buf(),
            consent: true,
        })
        .expect("import");
    let level = engine.privacy().expect("privacy level");
    drop(engine);
    let rows = stored_rows(&store);
    let in_store = probe::of_rows(probe.source, probe.files, rows.len(), &rows);
    let mut wrong = Vec::new();
    let mut check = |what: &str, probed: usize, stored: usize| {
        if probed != stored {
            wrong.push(format!(
                "{kind} {path:?}: {what}: probe {probed}, store {stored}"
            ));
        }
    };
    check("calls", probe.calls, in_store.calls);
    check("errors", probe.errors, in_store.errors);
    for field in probe::FIELDS.iter().filter(|f| **f != "cost") {
        let present = |p: &Probe| p.field(field).expect("field").present;
        check(field, present(&probe), present(&in_store));
    }

    let source = SourceKind::from_db(kind)
        .and_then(|k| FileSource::of_kind(k, path))
        .expect("a file kind");
    let read = read_files(&source, &Pseudonymiser::new([9; 32]), level)
        .expect("read")
        .rows;
    let mut read_calls: Vec<CallValues> = read.iter().map(CallValues::of).collect();
    let mut stored_calls: Vec<CallValues> = rows.iter().map(CallValues::of).collect();
    read_calls.sort();
    stored_calls.sort();
    if read_calls != stored_calls {
        wrong.push(format!(
            "{kind} {path:?}: start, latency, prompt version or tokens differ"
        ));
    }
    if group_shapes(&read) != group_shapes(&rows) {
        wrong.push(format!("{kind} {path:?}: the groups differ"));
    }
    wrong
}

#[test]
fn the_engine_stores_what_the_probe_counts_for_every_file_format_it_imports() {
    let synthetic = fixtures().join("synthetic");
    let collector = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../capture/tests/fixtures/collector-traces.jsonl");
    let mut wrong = Vec::new();
    for (kind, path) in [
        ("otel", synthetic.join("otel")),
        ("otel", fixtures().join("otel-logs")),
        ("otel", collector),
        ("bedrock", synthetic.join("bedrock")),
        ("vertex", synthetic.join("vertex")),
    ] {
        let probed = match kind {
            "otel" => probe::otel(&path),
            "bedrock" => probe::bedrock(&path),
            _ => probe::vertex(&path),
        }
        .expect("probe");
        assert!(probed.calls > 0, "{path:?}");
        wrong.extend(agree(kind, &path, probed));
    }
    assert!(
        wrong.is_empty(),
        "{} disagreements:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
