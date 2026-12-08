//! With no content stored (`audit.toml`'s `content = "none"`), every read leaves the trace's
//! instructions, input, tools and output null, keeps every count, model, cost, time and status,
//! and the inventory and the money model come out the same as with redacted content stored.

mod support;

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use cledion_audit::money::{evaluate_process, Basis, Goals, Load, ProcessInput, Workload};
use cledion_db::types::PrivacyLevel;
use cledion_db::{
    Db, Inventory, NewRead, NewTraceSource, ReadStatus, TraceSourceRow, Writer,
    FINGERPRINT_BACKFILL_BATCH,
};
use cledion_engine::{
    http_client, ApiSource, Clock, Engine, EngineError, FileImport, Pull, PullProgress,
    StoredContent,
};
use cledion_traces::TraceRow;
use serde_json::{json, Value};
use support::{open_store, open_store_with, KEY_HEX};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const CONTENT: [&str; 5] = [
    "system_text",
    "input_json",
    "tools_json",
    "output_json",
    "outcome_json",
];
const KEPT: [&str; 13] = [
    "process_key",
    "prompt_name",
    "prompt_version",
    "span_name",
    "provider",
    "model",
    "tokens_in",
    "tokens_out",
    "cost_usd",
    "latency_ms",
    "status",
    "started_at",
    "input_hmac",
];
const OTHER_KEY: &str = "9a8b7c6d5e4f30211203f4e5d6c7b8a99a8b7c6d5e4f30211203f4e5d6c7b8a9";

fn engine(store: &Path, content: StoredContent) -> Engine {
    engine_with(store, KEY_HEX, content)
}

fn engine_with(store: &Path, key_hex: &str, content: StoredContent) -> Engine {
    let engine = Engine::open(store, key_hex, http_client().expect("client"), content)
        .expect("open")
        .with_clock(Clock::Fixed(support::now()));
    engine.ensure_workspace("No content").expect("workspace");
    engine
}

fn import(engine: &Engine, kind: &str, path: &Path) {
    engine
        .import_trace_files(&FileImport {
            kind: kind.into(),
            source_id: None,
            name: kind.into(),
            path: path.to_path_buf(),
            consent: true,
        })
        .expect("import");
}

/// Per column, how many rows hold a value, and the kept columns' values in a stable order.
fn columns(store: &Path) -> (HashMap<&'static str, i64>, Vec<Vec<Option<String>>>) {
    let conn = open_store(store);
    let mut counts = HashMap::new();
    for c in CONTENT.iter().chain(&KEPT) {
        let n: i64 = conn
            .query_row(&format!("SELECT count({c}) FROM trace"), [], |r| r.get(0))
            .expect("count");
        counts.insert(*c, n);
    }
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {} FROM trace ORDER BY external_span_id",
            KEPT.map(|c| format!("CAST({c} AS TEXT)")).join(", ")
        ))
        .expect("query");
    let kept = stmt
        .query_map([], |r| {
            (0..KEPT.len())
                .map(|i| r.get::<_, Option<String>>(i))
                .collect::<Result<Vec<_>, _>>()
        })
        .expect("rows")
        .collect::<Result<Vec<_>, _>>()
        .expect("read rows");
    (counts, kept)
}

fn rows(store: &Path) -> i64 {
    open_store(store)
        .query_row("SELECT count(*) FROM trace", [], |r| r.get(0))
        .expect("count")
}

fn file_formats(tmp: &Path) -> Vec<(&'static str, PathBuf)> {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../cledion-traces/tests/fixtures");
    let synthetic = fixtures.join("synthetic");
    let golden = tmp.join("golden-otel");
    std::fs::create_dir_all(&golden).expect("dir");
    support::write_otel(&golden);
    vec![
        ("otel", synthetic.join("otel")),
        ("otel", fixtures.join("otel-logs")),
        ("otel", PathBuf::from(support::CAPTURE)),
        ("otel", golden),
        ("bedrock", synthetic.join("bedrock")),
        ("vertex", synthetic.join("vertex")),
    ]
}

#[test]
fn every_file_format_read_with_no_content_stores_none_and_keeps_the_rest() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for (i, (kind, path)) in file_formats(tmp.path()).into_iter().enumerate() {
        let none = tmp.path().join(format!("none-{i}.db"));
        let redacted = tmp.path().join(format!("redacted-{i}.db"));
        import(&engine(&none, StoredContent::None), kind, &path);
        import(&engine(&redacted, StoredContent::Redacted), kind, &path);
        let (none_counts, none_kept) = columns(&none);
        let (redacted_counts, redacted_kept) = columns(&redacted);
        assert!(rows(&none) > 0, "{path:?}");
        for c in CONTENT {
            assert_eq!(none_counts[c], 0, "{c} stored from {path:?}");
        }
        assert!(
            redacted_counts["input_json"] > 0,
            "the redacted read stores content from {path:?}"
        );
        assert_eq!(
            none_kept, redacted_kept,
            "every count, model, cost, time and status is kept from {path:?}"
        );
    }
}

fn observation(id: &str, at: &str) -> Value {
    json!({
        "id": id, "traceId": format!("tr-{id}"), "type": "GENERATION",
        "startTime": at, "name": "extract-invoice", "level": "DEFAULT",
        "input": {"messages": [{"role": "user", "content": "Invoice 118 from Supplier 7"}]},
        "output": {"invoice_number": "118"},
        "model": "claude-sonnet-5-5", "inputUsage": 800.0, "outputUsage": 60.0,
        "totalCost": 0.003, "promptName": "invoice-extract", "promptVersion": 3
    })
}

fn langfuse_keys() -> HashMap<String, String> {
    HashMap::from([
        ("public_key".to_string(), "pk-lf-t".to_string()),
        ("secret_key".to_string(), "sk-lf-t".to_string()),
    ])
}

async fn add_source(engine: &Engine, server: &MockServer) -> TraceSourceRow {
    let checked = engine
        .check_api_source(&ApiSource {
            kind: "langfuse".into(),
            name: String::new(),
            base_url: server.uri(),
            keys: langfuse_keys(),
            consent: true,
        })
        .await
        .expect("check");
    engine
        .insert_api_source(&checked, Some("LANGFUSE_PUBLIC_KEY,LANGFUSE_SECRET_KEY"))
        .expect("insert")
}

async fn pull(store: &Path, content: StoredContent, server: &MockServer) {
    let engine = engine(store, content);
    let keys = langfuse_keys();
    let row = add_source(&engine, server).await;
    let row = engine
        .start_pull(&row.id)
        .expect("start")
        .expect("not pulling");
    let pulled = engine.pull_api_source(&row, &keys, |_| {}).await;
    engine
        .finish_pull(&row, pulled.as_ref().err().map(|e| e.code()))
        .expect("finish");
    assert_eq!(pulled.expect("pull").inserted, 2);
}

/// The source answers every page with `status`, and two observations when it is 200.
async fn answer(server: &MockServer, status: u16) {
    Mock::given(method("GET"))
        .and(path("/api/public/v2/observations"))
        .respond_with(ResponseTemplate::new(status).set_body_json(json!({
            "data": [
                observation("o1", "2026-11-30T10:00:00Z"),
                observation("o2", "2026-11-30T11:00:00Z"),
            ],
            "meta": {"cursor": null}
        })))
        .mount(server)
        .await;
}

#[tokio::test]
async fn an_api_source_pulled_with_no_content_stores_none() {
    let server = MockServer::start().await;
    answer(&server, 200).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let (none, redacted) = (tmp.path().join("none.db"), tmp.path().join("redacted.db"));
    pull(&none, StoredContent::None, &server).await;
    pull(&redacted, StoredContent::Redacted, &server).await;
    let (none_counts, none_kept) = columns(&none);
    let (redacted_counts, redacted_kept) = columns(&redacted);
    for c in CONTENT {
        assert_eq!(none_counts[c], 0, "{c} stored by the pull");
    }
    assert_eq!(redacted_counts["input_json"], 2);
    assert_eq!(none_kept, redacted_kept);
    let pulled = engine(&none, StoredContent::None);
    let level: PrivacyLevel = pulled.db().settings().expect("settings").privacy_level;
    let records = pulled.read_records().expect("records");
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(
        (
            records[0].privacy_level,
            records[0].content,
            records[0].status,
            records[0].rows
        ),
        (level, StoredContent::None, ReadStatus::Done, 2)
    );
}

#[tokio::test]
async fn a_pull_that_fails_under_none_clears_nothing() {
    let server = MockServer::start().await;
    answer(&server, 200).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    pull(&store, StoredContent::Redacted, &server).await;
    server.reset().await;
    answer(&server, 503).await;
    let engine = engine(&store, StoredContent::None);
    let row = engine.trace_sources().expect("sources").remove(0);
    let row = engine
        .start_pull(&row.id)
        .expect("start")
        .expect("not pulling");
    let pulled = engine.pull_api_source(&row, &langfuse_keys(), |_| {}).await;
    engine
        .finish_pull(&row, pulled.as_ref().err().map(|e| e.code()))
        .expect("finish");
    assert!(pulled.is_err(), "{pulled:?}");
    let (counts, _) = columns(&store);
    assert_eq!(
        counts["input_json"], 2,
        "the earlier rows keep their content"
    );
    let records: Vec<_> = engine
        .read_records()
        .expect("records")
        .into_iter()
        .map(|r| (r.content, r.status, r.cleared))
        .collect();
    assert_eq!(
        records,
        [
            (StoredContent::Redacted, ReadStatus::Done, 0),
            (StoredContent::None, ReadStatus::Failed, 0)
        ]
    );
}

/// A page of `data`, with `cursor` naming the next one.
fn page_of(data: Vec<Value>, cursor: Option<&str>) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({"data": data, "meta": {"cursor": cursor}}))
}

/// The page requests of pulls the source has received (a check asks for one row, a pull for
/// a thousand).
async fn pages_requested(server: &MockServer) -> usize {
    server.received_requests().await.map_or(0, |requests| {
        requests
            .iter()
            .filter(|r| {
                r.url
                    .query_pairs()
                    .any(|(k, v)| k == "limit" && v == "1000")
            })
            .count()
    })
}

/// How long a take-over test waits for a page request: far longer than the fixtures' delays.
const PAGE_WAIT: Duration = Duration::from_secs(10);

/// Drives `pull` until `server` has received `pages` page requests. Fails with the pull's result
/// if it ends first, and once [`PAGE_WAIT`] has passed.
async fn wait_for_pages<F>(server: &MockServer, pages: usize, mut pull: Pin<&mut F>)
where
    F: Future<Output = Result<PullProgress, EngineError>>,
{
    let deadline = tokio::time::Instant::now() + PAGE_WAIT;
    while pages_requested(server).await < pages {
        tokio::select! {
            ended = &mut pull => panic!("the pull ended before page request {pages}: {ended:?}"),
            () = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no page request {pages} within {PAGE_WAIT:?}; the pull is still running"
        );
    }
}

/// Runs `stale`'s pull of `source`, and has `newer` take it over once the source has received
/// `pages` page requests, while the last of them is still unanswered. Returns how the stale
/// pull ended.
async fn taken_over_in_flight(
    stale: &Engine,
    newer: &Engine,
    source: &TraceSourceRow,
    server: &MockServer,
    pages: usize,
) -> EngineError {
    let old = stale
        .start_pull(&source.id)
        .expect("start")
        .expect("not pulling");
    let keys = langfuse_keys();
    let pull = stale.pull_api_source(&old, &keys, |_| {});
    tokio::pin!(pull);
    wait_for_pages(server, pages, pull.as_mut()).await;
    newer
        .start_pull(&source.id)
        .expect("take over")
        .expect("taken over");
    pull.await.expect_err("the stale pull fails")
}

#[tokio::test]
async fn a_pull_taken_over_while_its_page_is_in_flight_clears_and_inserts_nothing() {
    let server = MockServer::start().await;
    answer(&server, 200).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    pull(&store, StoredContent::Redacted, &server).await;
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/api/public/v2/observations"))
        .respond_with(
            page_of(vec![observation("o3", "2026-11-30T12:00:00Z")], None)
                .set_delay(Duration::from_millis(500)),
        )
        .mount(&server)
        .await;
    let stale = engine(&store, StoredContent::None);
    let newer = engine(&store, StoredContent::Redacted);
    let source = stale.trace_sources().expect("sources").remove(0);
    let e = taken_over_in_flight(&stale, &newer, &source, &server, 1).await;
    assert_eq!(e.code(), "PULL_TAKEN_OVER");
    let stored: Vec<(String, bool)> = newer
        .source_traces(&source.id)
        .expect("rows")
        .into_iter()
        .map(|r| (r.external_span_id, r.input_json.is_some()))
        .collect();
    assert_eq!(
        stored,
        [("o1".to_string(), true), ("o2".to_string(), true)],
        "the pull taken over cleared and inserted nothing"
    );
    assert_eq!(
        reads(&newer),
        [(StoredContent::Redacted, ReadStatus::Done, 0, 2)],
        "the pull taken over before its first write records no read"
    );
}

/// Each read's content, status, rows cleared and rows, oldest first.
fn reads(engine: &Engine) -> Vec<(StoredContent, ReadStatus, u64, u64)> {
    engine
        .read_records()
        .expect("records")
        .into_iter()
        .map(|r| (r.content, r.status, r.cleared, r.rows))
        .collect()
}

/// Runs `stale`'s pull of `source` with its first page held, while `newer` takes the pull over
/// and completes and finishes a pull of its own from the source's other answers. The stale pull
/// is polled again only then, so its page meets no live claim. Returns how the stale pull ended.
async fn stale_page_lands_after_a_newer_pull(
    stale: &Engine,
    newer: &Engine,
    source: &TraceSourceRow,
    server: &MockServer,
) -> EngineError {
    Mock::given(method("GET"))
        .and(path("/api/public/v2/observations"))
        .and(query_param("limit", "1000"))
        .respond_with(
            page_of(vec![observation("o3", "2026-11-30T12:00:00Z")], None)
                .set_delay(Duration::from_millis(1_500)),
        )
        .up_to_n_times(1)
        .with_priority(1)
        .mount(server)
        .await;
    let earlier = pages_requested(server).await;
    let old = stale
        .start_pull(&source.id)
        .expect("start")
        .expect("not pulling");
    let keys = langfuse_keys();
    let pull = stale.pull_api_source(&old, &keys, |_| {});
    tokio::pin!(pull);
    wait_for_pages(server, earlier + 1, pull.as_mut()).await;
    let row = newer
        .start_pull(&source.id)
        .expect("take over")
        .expect("taken over");
    newer
        .pull_api_source(&row, &keys, |_| {})
        .await
        .expect("the newer pull");
    newer.finish_pull(&row, None).expect("finish");
    pull.await.expect_err("the stale pull fails")
}

#[tokio::test]
async fn a_pull_that_lost_its_source_records_no_read_after_the_newer_one() {
    let server = MockServer::start().await;
    answer(&server, 200).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let stale = engine(&store, StoredContent::None);
    let newer = engine(&store, StoredContent::Redacted);
    let source = add_source(&stale, &server).await;
    let e = stale_page_lands_after_a_newer_pull(&stale, &newer, &source, &server).await;
    assert_eq!(e.code(), "PULL_TAKEN_OVER");
    assert_eq!(
        reads(&newer),
        [(StoredContent::Redacted, ReadStatus::Done, 0, 2)],
        "the source's last read is the newer one"
    );
}

#[tokio::test]
async fn a_stale_redacted_page_after_a_take_over_under_none_stores_nothing() {
    let server = MockServer::start().await;
    answer(&server, 200).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    pull(&store, StoredContent::Redacted, &server).await;
    let stale = engine(&store, StoredContent::Redacted);
    let newer = engine(&store, StoredContent::None);
    let source = stale.trace_sources().expect("sources").remove(0);
    let e = stale_page_lands_after_a_newer_pull(&stale, &newer, &source, &server).await;
    assert_eq!(e.code(), "PULL_TAKEN_OVER");
    let stored: Vec<(String, bool)> = newer
        .source_traces(&source.id)
        .expect("rows")
        .into_iter()
        .map(|r| (r.external_span_id, r.input_json.is_some()))
        .collect();
    assert_eq!(
        stored,
        [("o1".to_string(), false), ("o2".to_string(), false)],
        "the stale page is not stored, and the newer read cleared the rest"
    );
}

/// A pull under none of a new source in `store`, taken over between its first page and its
/// second. Returns the engine that took it over, and the source.
async fn taken_over_between_pages(store: &Path) -> (Engine, TraceSourceRow) {
    let server = two_pages_the_second_held().await;
    let stale = engine(store, StoredContent::None);
    let source = add_source(&stale, &server).await;
    let newer = engine(store, StoredContent::None);
    let e = taken_over_in_flight(&stale, &newer, &source, &server, 2).await;
    assert_eq!(e.code(), "PULL_TAKEN_OVER");
    (newer, source)
}

#[tokio::test]
async fn a_pull_taken_over_between_pages_stores_nothing_of_the_page_in_flight() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (newer, source) = taken_over_between_pages(&tmp.path().join("store.db")).await;
    let spans: Vec<String> = newer
        .source_traces(&source.id)
        .expect("rows")
        .into_iter()
        .map(|r| r.external_span_id)
        .collect();
    assert_eq!(spans, ["o3"], "the page in flight is not stored");
}

#[tokio::test]
async fn a_read_taken_over_is_marked_abandoned_with_the_rows_it_committed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (newer, _) = taken_over_between_pages(&tmp.path().join("store.db")).await;
    assert_eq!(
        reads(&newer),
        [(StoredContent::None, ReadStatus::Abandoned, 0, 1)]
    );
}

#[tokio::test]
async fn a_pull_whose_engine_claims_its_source_again_writes_no_late_page() {
    let server = two_pages_the_second_held().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let a = engine(&store, StoredContent::None);
    let source = add_source(&a, &server).await;
    let b = engine(&store, StoredContent::None);
    let first = a
        .start_pull(&source.id)
        .expect("start")
        .expect("not pulling");
    let keys = langfuse_keys();
    let pull = a.pull_api_source(&first, &keys, |_| {});
    tokio::pin!(pull);
    wait_for_pages(&server, 2, pull.as_mut()).await;
    b.start_pull(&source.id)
        .expect("take over")
        .expect("taken over");
    a.start_pull(&source.id)
        .expect("claim again")
        .expect("claimed again");
    let pulled = pull.await;
    assert_eq!(
        pulled.as_ref().err().map(|e| e.code()),
        Some("PULL_TAKEN_OVER"),
        "the first pull's late page: {pulled:?}"
    );
    assert_eq!(
        reads(&a),
        [(StoredContent::None, ReadStatus::Abandoned, 0, 1)],
        "the first read stays abandoned"
    );
}

#[tokio::test]
async fn a_pull_begun_after_its_engine_claimed_the_source_again_is_refused_and_writes_nothing() {
    let server = MockServer::start().await;
    answer(&server, 200).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let a = engine(&store, StoredContent::Redacted);
    let source = add_source(&a, &server).await;
    let b = engine(&store, StoredContent::Redacted);
    let first = a
        .start_pull(&source.id)
        .expect("start")
        .expect("not pulling");
    b.start_pull(&source.id)
        .expect("take over")
        .expect("taken over");
    a.start_pull(&source.id)
        .expect("claim again")
        .expect("claimed again");
    let pulled = a.pull_api_source(&first, &langfuse_keys(), |_| {}).await;
    assert_eq!(
        pulled.as_ref().err().map(|e| e.code()),
        Some("PULL_TAKEN_OVER"),
        "the first pull, begun under the second claim: {pulled:?}"
    );
    assert_eq!(
        (rows(&store), reads(&a)),
        (0, Vec::new()),
        "nothing written"
    );
}

#[tokio::test]
async fn a_pull_finished_after_its_engine_claimed_the_source_again_leaves_the_second_under_way() {
    let server = MockServer::start().await;
    answer(&server, 200).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let a = engine(&store, StoredContent::Redacted);
    let source = add_source(&a, &server).await;
    let b = engine(&store, StoredContent::Redacted);
    let first = a
        .start_pull(&source.id)
        .expect("start")
        .expect("not pulling");
    b.start_pull(&source.id)
        .expect("take over")
        .expect("taken over");
    let second = a
        .start_pull(&source.id)
        .expect("claim again")
        .expect("claimed again");
    let finished = a.finish_pull(&first, Some("PULL_TAKEN_OVER"));
    assert_eq!(
        finished.as_ref().err().map(|e| e.code()),
        Some("PULL_TAKEN_OVER"),
        "the first pull's finish: {finished:?}"
    );
    let row = a.trace_source(&source.id).expect("source");
    assert_eq!(
        (row.status.as_str(), row.error_code),
        ("pulling", None),
        "the second pull stays under way with its status"
    );
    a.pull_api_source(&second, &langfuse_keys(), |_| {})
        .await
        .expect("the second pull");
    a.finish_pull(&second, None).expect("finish");
    assert_eq!(a.trace_source(&source.id).expect("source").status, "ok");
}

#[tokio::test]
async fn a_source_deleted_while_its_page_is_in_flight_ends_the_pull_taken_over() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/public/v2/observations"))
        .respond_with(
            page_of(vec![observation("o3", "2026-11-30T12:00:00Z")], None)
                .set_delay(Duration::from_millis(500)),
        )
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let engine = engine(&store, StoredContent::Redacted);
    let source = add_source(&engine, &server).await;
    let row = engine
        .start_pull(&source.id)
        .expect("start")
        .expect("not pulling");
    let keys = langfuse_keys();
    let pull = engine.pull_api_source(&row, &keys, |_| {});
    tokio::pin!(pull);
    wait_for_pages(&server, 1, pull.as_mut()).await;
    engine.delete_trace_source(&source.id).expect("delete");
    let pulled = pull.await;
    assert_eq!(
        pulled.as_ref().err().map(|e| e.code()),
        Some("PULL_TAKEN_OVER"),
        "{pulled:?}"
    );
    assert_eq!(rows(&store), 0);
}

#[tokio::test]
async fn a_pull_taken_over_while_a_later_page_fails_reports_the_take_over() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/public/v2/observations"))
        .and(query_param("cursor", "c2"))
        .respond_with(ResponseTemplate::new(503).set_delay(Duration::from_millis(500)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/public/v2/observations"))
        .respond_with(page_of(
            vec![observation("o3", "2026-11-30T12:00:00Z")],
            Some("c2"),
        ))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let stale = engine(&store, StoredContent::Redacted);
    let source = add_source(&stale, &server).await;
    let newer = engine(&store, StoredContent::Redacted);
    let e = taken_over_in_flight(&stale, &newer, &source, &server, 2).await;
    assert_eq!(e.code(), "PULL_TAKEN_OVER", "{e:?}");
}

#[tokio::test]
async fn a_pull_finished_from_its_progress_callback_leaves_its_read_under_way() {
    let server = two_pages_the_second_held().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let engine = engine(&store, StoredContent::Redacted);
    let source = add_source(&engine, &server).await;
    let row = engine
        .start_pull(&source.id)
        .expect("start")
        .expect("not pulling");
    let mut finished: Option<Result<(), String>> = None;
    let pulled = engine
        .pull_api_source(&row, &langfuse_keys(), |_| {
            if finished.is_none() {
                finished = Some(
                    engine
                        .finish_pull(&row, None)
                        .map_err(|e| e.code().to_string()),
                );
            }
        })
        .await;
    assert_eq!(finished, Some(Ok(())), "finished after the first page");
    assert_eq!(
        pulled.as_ref().err().map(|e| e.code()),
        Some("PULL_TAKEN_OVER"),
        "{pulled:?}"
    );
    assert_eq!(
        reads(&engine),
        [(StoredContent::Redacted, ReadStatus::Reading, 0, 1)],
        "the read is not ended once its claim is gone"
    );
}

/// Has `store` refuse a pull's final transaction: its write of the resume point fails.
const FAIL_THE_RESUME_POINT: &str = "CREATE TRIGGER fail_the_resume_point \
    BEFORE UPDATE OF pulled_until ON trace_source WHEN NEW.status = 'pulling' BEGIN \
    SELECT RAISE(ABORT, 'injected'); END;";

#[tokio::test]
async fn a_pull_whose_final_transaction_fails_ends_its_read_failed() {
    let server = MockServer::start().await;
    answer(&server, 200).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let engine = engine(&store, StoredContent::Redacted);
    let source = add_source(&engine, &server).await;
    open_store(&store)
        .execute_batch(FAIL_THE_RESUME_POINT)
        .expect("trigger");
    let pull = engine
        .start_pull(&source.id)
        .expect("start")
        .expect("not pulling");
    let pulled = engine
        .pull_api_source(&pull, &langfuse_keys(), |_| {})
        .await;
    engine
        .finish_pull(&pull, pulled.as_ref().err().map(|e| e.code()))
        .expect("finish");
    assert_eq!(
        pulled.as_ref().err().map(|e| e.code()),
        Some("DB_SQLITE"),
        "{pulled:?}"
    );
    assert_eq!(
        reads(&engine),
        [(StoredContent::Redacted, ReadStatus::Failed, 0, 2)],
        "the read ends failed, not under way"
    );
}

#[tokio::test]
async fn a_handle_used_by_another_engine_is_refused_and_writes_nothing() {
    let server = MockServer::start().await;
    answer(&server, 200).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let a = engine(&store, StoredContent::None);
    let source = add_source(&a, &server).await;
    let b = engine(&store, StoredContent::Redacted);
    let pull = a
        .start_pull(&source.id)
        .expect("start")
        .expect("not pulling");
    let pulled = b.pull_api_source(&pull, &langfuse_keys(), |_| {}).await;
    let finished = b.finish_pull(&pull, None);
    assert_eq!(
        (
            pulled.as_ref().err().map(|e| e.code()),
            finished.as_ref().err().map(|e| e.code())
        ),
        (Some("PULL_TAKEN_OVER"), Some("PULL_TAKEN_OVER")),
        "{pulled:?} {finished:?}"
    );
    assert_eq!(
        (rows(&store), reads(&a)),
        (0, Vec::new()),
        "nothing written"
    );
    assert_eq!(
        a.trace_source(&source.id).expect("source").status,
        "pulling"
    );
    a.pull_api_source(&pull, &langfuse_keys(), |_| {})
        .await
        .expect("the pull on its own engine");
    a.finish_pull(&pull, None).expect("finish");
    assert_eq!(reads(&a), [(StoredContent::None, ReadStatus::Done, 0, 2)]);
}

#[tokio::test]
async fn a_handle_whose_successor_finished_is_refused_taken_over_and_writes_nothing() {
    let server = MockServer::start().await;
    answer(&server, 200).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let a = engine(&store, StoredContent::Redacted);
    let source = add_source(&a, &server).await;
    let b = engine(&store, StoredContent::Redacted);
    let old = a
        .start_pull(&source.id)
        .expect("start")
        .expect("not pulling");
    let newer = b
        .start_pull(&source.id)
        .expect("take over")
        .expect("taken over");
    b.pull_api_source(&newer, &langfuse_keys(), |_| {})
        .await
        .expect("the successor's pull");
    b.finish_pull(&newer, None).expect("finish");
    let before = (rows(&store), reads(&b));
    let pulled = a.pull_api_source(&old, &langfuse_keys(), |_| {}).await;
    let finished = a.finish_pull(&old, Some("SOURCE_STATUS"));
    assert_eq!(
        (
            pulled.as_ref().err().map(|e| e.code()),
            finished.as_ref().err().map(|e| e.code())
        ),
        (Some("PULL_TAKEN_OVER"), Some("PULL_TAKEN_OVER")),
        "{pulled:?} {finished:?}"
    );
    assert_eq!((rows(&store), reads(&b)), before, "nothing written");
    let row = b.trace_source(&source.id).expect("source");
    assert_eq!((row.status.as_str(), row.error_code), ("ok", None));
}

#[tokio::test]
async fn a_source_deleted_before_its_first_page_ends_the_pull_taken_over() {
    let server = MockServer::start().await;
    answer(&server, 200).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let engine = engine(&store, StoredContent::Redacted);
    let source = add_source(&engine, &server).await;
    let pull = engine
        .start_pull(&source.id)
        .expect("start")
        .expect("not pulling");
    engine.delete_trace_source(&source.id).expect("delete");
    let pulled = engine
        .pull_api_source(&pull, &langfuse_keys(), |_| {})
        .await;
    let finished = engine.finish_pull(&pull, pulled.as_ref().err().map(|e| e.code()));
    assert_eq!(
        (
            pulled.as_ref().err().map(|e| e.code()),
            finished.as_ref().err().map(|e| e.code())
        ),
        (Some("PULL_TAKEN_OVER"), Some("PULL_TAKEN_OVER")),
        "{pulled:?} {finished:?}"
    );
    assert_eq!(
        (rows(&store), reads(&engine)),
        (0, Vec::new()),
        "nothing written"
    );
    assert_eq!(pages_requested(&server).await, 0, "no page was requested");
}

#[tokio::test]
async fn a_source_deleted_before_its_pull_is_finished_ends_it_taken_over() {
    let server = MockServer::start().await;
    answer(&server, 200).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let engine = engine(&store, StoredContent::Redacted);
    let source = add_source(&engine, &server).await;
    let pull = engine
        .start_pull(&source.id)
        .expect("start")
        .expect("not pulling");
    engine
        .pull_api_source(&pull, &langfuse_keys(), |_| {})
        .await
        .expect("the pull");
    engine.delete_trace_source(&source.id).expect("delete");
    let finished = engine.finish_pull(&pull, None);
    assert_eq!(
        finished.as_ref().err().map(|e| e.code()),
        Some("PULL_TAKEN_OVER"),
        "{finished:?}"
    );
    assert_eq!(
        (rows(&store), engine.trace_sources().expect("sources").len()),
        (0, 0),
        "nothing written"
    );
}

/// Has `store` refuse a start's write of where the pull begins, after its claim committed.
const FAIL_THE_START: &str = "CREATE TRIGGER fail_the_start \
    BEFORE UPDATE OF pull_cursor ON trace_source WHEN NEW.pull_cursor IS NOT NULL BEGIN \
    SELECT RAISE(ABORT, 'injected'); END;";

#[tokio::test]
async fn a_start_whose_cursor_write_fails_leaves_no_claim_and_a_retry_starts() {
    let server = MockServer::start().await;
    answer(&server, 200).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let engine = engine(&store, StoredContent::Redacted);
    let source = add_source(&engine, &server).await;
    open_store(&store)
        .execute_batch(FAIL_THE_START)
        .expect("trigger");
    let started = engine.start_pull(&source.id);
    assert_eq!(
        started.as_ref().err().map(|e| e.code()),
        Some("DB_SQLITE"),
        "{started:?}"
    );
    assert_ne!(
        engine.trace_source(&source.id).expect("source").status,
        "pulling",
        "the claim is released"
    );
    open_store(&store)
        .execute_batch("DROP TRIGGER fail_the_start")
        .expect("drop the trigger");
    let retry = engine.start_pull(&source.id).expect("retry");
    assert!(retry.is_some(), "the same engine starts the pull again");
}

/// Where each pull of `server`'s source began (its first page's `fromStartTime`), in order.
async fn pull_starts(server: &MockServer) -> Vec<String> {
    let requests = server.received_requests().await.unwrap_or_default();
    requests
        .iter()
        .filter(|r| {
            let pairs: Vec<_> = r.url.query_pairs().collect();
            pairs.iter().any(|(k, v)| k == "limit" && v == "1000")
                && !pairs.iter().any(|(k, _)| k == "cursor")
        })
        .filter_map(|r| {
            r.url
                .query_pairs()
                .find(|(k, _)| k == "fromStartTime")
                .map(|(_, v)| v.to_string())
        })
        .collect()
}

#[tokio::test]
async fn a_take_over_before_the_final_transaction_leaves_the_window_to_the_successor() {
    let server = MockServer::start().await;
    answer(&server, 200).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let stale = engine(&store, StoredContent::Redacted);
    let source = add_source(&stale, &server).await;
    let successor = engine(&store, StoredContent::Redacted);
    let row = stale
        .start_pull(&source.id)
        .expect("start")
        .expect("not pulling");
    let mut taken: Option<Pull> = None;
    // The source sends one page, so the take-over commits after the last page is stored.
    let pulled = stale
        .pull_api_source(&row, &langfuse_keys(), |_| {
            if taken.is_none() {
                taken = successor.start_pull(&source.id).expect("take over");
            }
        })
        .await;
    assert_eq!(
        pulled.as_ref().err().map(|e| e.code()),
        Some("PULL_TAKEN_OVER"),
        "{pulled:?}"
    );
    assert_eq!(
        stale.trace_source(&source.id).expect("source").pulled_until,
        None,
        "the resume point is not written"
    );
    assert_eq!(
        reads(&stale),
        [(StoredContent::Redacted, ReadStatus::Abandoned, 0, 2)],
        "the read is not ended done"
    );
    let taken = taken.expect("taken over");
    successor
        .pull_api_source(&taken, &langfuse_keys(), |_| {})
        .await
        .expect("the successor's pull");
    let starts = pull_starts(&server).await;
    assert_eq!(starts.len(), 2, "{starts:?}");
    assert_eq!(starts[1], starts[0], "the successor reads the window again");
}

#[tokio::test]
async fn a_take_over_wait_fails_within_its_deadline_when_the_pull_fails_before_its_page() {
    let server = MockServer::start().await;
    answer(&server, 200).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let stale = engine(&store, StoredContent::None);
    let newer = engine(&store, StoredContent::None);
    let source = add_source(&stale, &server).await;
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("a free port");
    open_store(&store)
        .execute(
            "UPDATE trace_source SET base_url = ?1",
            [format!("http://{closed}")],
        )
        .expect("a source no request reaches");
    let waited = tokio::time::timeout(
        PAGE_WAIT + Duration::from_secs(5),
        tokio::spawn(async move {
            taken_over_in_flight(&stale, &newer, &source, &server, 1).await;
        }),
    )
    .await;
    let Ok(joined) = waited else {
        panic!("the wait for a page request outlived {PAGE_WAIT:?}: it has no deadline");
    };
    let failure = joined.expect_err("the wait fails").into_panic();
    let message = failure
        .downcast_ref::<String>()
        .cloned()
        .unwrap_or_default();
    assert!(
        message.starts_with("the pull ended before page request 1: Err("),
        "{message}"
    );
}

/// A source whose pulls get a first page (o3) at once, and a second (o4) after half a second.
async fn two_pages_the_second_held() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/public/v2/observations"))
        .and(query_param("cursor", "c2"))
        .respond_with(
            page_of(vec![observation("o4", "2026-11-30T09:00:00Z")], None)
                .set_delay(Duration::from_millis(500)),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/public/v2/observations"))
        .respond_with(page_of(
            vec![observation("o3", "2026-11-30T12:00:00Z")],
            Some("c2"),
        ))
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn a_read_under_way_when_another_engine_opens_the_store_ends_done() {
    let server = two_pages_the_second_held().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let live = engine(&store, StoredContent::Redacted);
    let source = add_source(&live, &server).await;
    let row = live
        .start_pull(&source.id)
        .expect("start")
        .expect("not pulling");
    let keys = langfuse_keys();
    let pull = live.pull_api_source(&row, &keys, |_| {});
    tokio::pin!(pull);
    wait_for_pages(&server, 2, pull.as_mut()).await;
    drop(engine(&store, StoredContent::Redacted));
    let statuses: Vec<ReadStatus> = live
        .read_records()
        .expect("records")
        .into_iter()
        .map(|r| r.status)
        .collect();
    assert_eq!(
        statuses,
        [ReadStatus::Reading],
        "a look while the pull runs shows it under way"
    );
    assert_eq!(pull.await.expect("the live pull").inserted, 2);
    live.finish_pull(&row, None).expect("finish");
    assert_eq!(
        reads(&live),
        [(StoredContent::Redacted, ReadStatus::Done, 0, 2)],
        "the live read is not marked abandoned"
    );
}

#[test]
fn a_file_import_under_way_when_another_engine_opens_the_store_stays_reading_and_ends_done() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let live = engine(&store, StoredContent::Redacted);
    let source = file_source(&live);
    let fingerprint = |text: &str| live.fingerprint(text);
    let read = NewRead {
        id: "read-live",
        level: PrivacyLevel::Standard,
        content: StoredContent::Redacted,
    };
    let rows: Vec<TraceRow> = (0..2).map(stored_row).collect();
    live.db()
        .begin_read(&source, &read, &rows, None, &fingerprint)
        .expect("first write")
        .expect("not a pull");
    drop(engine(&store, StoredContent::Redacted));
    assert_eq!(
        reads(&live),
        [(StoredContent::Redacted, ReadStatus::Reading, 0, 2)],
        "a look while the import runs shows it under way"
    );
    live.db()
        .end_read_record("read-live", ReadStatus::Done, None)
        .expect("end");
    assert_eq!(
        reads(&live),
        [(StoredContent::Redacted, ReadStatus::Done, 0, 2)]
    );
}

#[test]
fn a_read_that_changes_nothing_leaves_the_rows_with_the_read_that_wrote_them() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let engine = engine(&store, StoredContent::None);
    let (kind, path) = file_formats(tmp.path()).remove(0);
    import(&engine, kind, &path);
    let source = engine.trace_sources().expect("sources").remove(0);
    let again = engine
        .import_trace_files(&FileImport {
            kind: kind.into(),
            source_id: Some(source.id),
            name: kind.into(),
            path,
            consent: true,
        })
        .expect("import again");
    assert_eq!((again.inserted, again.cleared), (0, 0));
    let records = engine.read_records().expect("records");
    assert_eq!(records.len(), 2, "{records:?}");
    assert_eq!(
        (records[0].rows, records[1].rows),
        (u64::try_from(rows(&store)).expect("rows"), 0),
        "{records:?}"
    );
    let read_ids: Vec<Option<String>> = open_store(&store)
        .prepare("SELECT DISTINCT read_id FROM trace")
        .expect("query")
        .query_map([], |r| r.get(0))
        .expect("rows")
        .collect::<Result<_, _>>()
        .expect("read ids");
    assert_eq!(read_ids, [Some(records[0].id.clone())]);
}

/// The money model on each process of the inventory, as the store's numbers give it.
fn money(inventory: &Inventory) -> String {
    let defaults = cledion_audit::money::defaults::bundled().expect("defaults");
    let out: Vec<Value> = inventory
        .processes
        .iter()
        .map(|p| {
            let input = ProcessInput {
                process_key: p.key.clone(),
                basis: Basis::Estimated,
                today_usd_month: p.monthly_cost_usd.unwrap_or(0.0),
                requests_month: p.requests_per_day * 30.0,
                input_tokens: p.tokens_in_avg.unwrap_or(0.0),
                output_tokens: p.tokens_out_avg.unwrap_or(0.0),
                today_p95_ms: p.latency_p95_ms.map(|v| v as f64),
                today_ttft_ms: None,
                workload: Workload::Online(Load::PeakRps(p.requests_per_day / 8_640.0)),
                goals: Goals::default(),
                throughput: None,
                one_time_usd: None,
            };
            match evaluate_process(input, "qwen3.5-4b", false, None, &defaults) {
                Ok(m) => serde_json::to_value(&m).expect("money json"),
                Err(e) => json!({"error": e.code()}),
            }
        })
        .collect();
    serde_json::to_string_pretty(&out).expect("json")
}

#[test]
fn the_inventory_and_the_money_are_the_same_with_and_without_content() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut outputs = Vec::new();
    for content in [StoredContent::None, StoredContent::Redacted] {
        let store = tmp.path().join(format!("{content:?}.db"));
        let engine = engine(&store, content);
        for (kind, path) in file_formats(tmp.path()) {
            import(&engine, kind, &path);
        }
        let inventory = engine.inventory(Some(365)).expect("inventory");
        assert!(
            inventory.processes.iter().any(|p| p.duplicate_rate > 0.0),
            "the fixtures repeat inputs, so the comparison covers the repeats"
        );
        let money = money(&inventory);
        assert!(money.contains("\"cases\": {"), "a process is priced");
        outputs.push((
            serde_json::to_string_pretty(&inventory).expect("json"),
            money,
        ));
    }
    assert!(outputs[0].0 == outputs[1].0, "the inventory differs");
    assert!(outputs[0].1 == outputs[1].1, "the money differs");
}

#[test]
fn each_read_records_the_level_and_the_content_it_used() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let engine = engine(&store, StoredContent::None);
    engine
        .set_privacy(cledion_redact::PrivacyLevel::Standard)
        .expect("level");
    let (kind, path) = file_formats(tmp.path()).remove(0);
    import(&engine, kind, &path);
    engine
        .set_privacy(cledion_redact::PrivacyLevel::Strict)
        .expect("level");
    let records = engine.read_records().expect("records");
    assert_eq!(records.len(), 1);
    assert_eq!(
        (records[0].privacy_level, records[0].content),
        (PrivacyLevel::Standard, StoredContent::None)
    );
}

fn by_span(store: &Path, key_hex: &str, column: &str) -> BTreeMap<String, Option<String>> {
    let conn = open_store_with(store, key_hex);
    let mut stmt = conn
        .prepare(&format!("SELECT external_span_id, {column} FROM trace"))
        .expect("query");
    let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("rows")
        .collect::<Result<_, _>>()
        .expect("read rows");
    rows
}

#[test]
fn an_input_fingerprint_is_keyed_by_the_store() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (kind, path) = file_formats(tmp.path()).remove(0);
    let (none, other, redacted) = (
        tmp.path().join("none.db"),
        tmp.path().join("other.db"),
        tmp.path().join("redacted.db"),
    );
    import(&engine(&none, StoredContent::None), kind, &path);
    import(
        &engine_with(&other, OTHER_KEY, StoredContent::None),
        kind,
        &path,
    );
    import(&engine(&redacted, StoredContent::Redacted), kind, &path);
    let kept = by_span(&none, KEY_HEX, "input_hmac");
    let elsewhere = by_span(&other, OTHER_KEY, "input_hmac");
    let inputs = by_span(&redacted, KEY_HEX, "input_json");
    let mut checked = 0;
    for (span, input) in &inputs {
        let Some(input) = input else { continue };
        let value = kept[span].clone().expect("a fingerprint under none");
        assert_ne!(
            value,
            cledion_traces::sha256_hex(input),
            "plain SHA-256 of {span}"
        );
        checked += 1;
    }
    assert!(checked > 0);
    for value in kept.values().flatten() {
        assert!(
            !elsewhere.values().flatten().any(|v| v == value),
            "two stores give one value for one input"
        );
    }
}

#[test]
fn rows_without_a_fingerprint_get_one_when_the_store_opens() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let (kind, path) = file_formats(tmp.path()).remove(0);
    import(&engine(&store, StoredContent::Redacted), kind, &path);
    open_store(&store)
        .execute("UPDATE trace SET input_hmac = NULL", [])
        .expect("as before migration 0016");
    drop(engine(&store, StoredContent::Redacted));
    let (inputs, fingerprints): (i64, i64) = open_store(&store)
        .query_row(
            "SELECT count(input_json), count(input_hmac) FROM trace",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("count");
    assert!(inputs > 0);
    assert_eq!(
        fingerprints, inputs,
        "every stored input has its fingerprint"
    );
}

fn fingerprinted(store: &Path) -> i64 {
    open_store(store)
        .query_row("SELECT count(input_hmac) FROM trace", [], |r| r.get(0))
        .expect("count")
}

fn stored_row(i: usize) -> TraceRow {
    TraceRow {
        external_trace_id: format!("t-{i}"),
        external_span_id: format!("s-{i}"),
        process_key: Some("name:ticket-route".into()),
        prompt_name: None,
        prompt_version: None,
        span_name: None,
        provider: Some("anthropic".into()),
        model: Some("claude-haiku-5".into()),
        system_text: None,
        input_json: Some(format!("{{\"ticket\":{}}}", i % 50)),
        tools_json: None,
        output_json: None,
        tokens_in: Some(400),
        cache_read_tokens: None,
        cache_write_tokens: None,
        tokens_out: Some(8),
        cost_usd: Some(0.001),
        latency_ms: Some(600),
        is_error: false,
        split_group: None,
        user_group: None,
        session_group: None,
        redaction_count: 0,
        started_at: "2026-11-29T10:00:00Z".into(),
    }
}

#[test]
fn a_store_above_one_backfill_batch_is_backfilled_whole_a_batch_at_a_time() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let engine = engine(&store, StoredContent::Redacted);
    let source = file_source(&engine);
    let total = FINGERPRINT_BACKFILL_BATCH + 7;
    let rows: Vec<TraceRow> = (0..total).map(stored_row).collect();
    store_rows(&engine, &source, &rows);
    open_store(&store)
        .execute("UPDATE trace SET input_hmac = NULL", [])
        .expect("as before migration 0016");
    let calls = Cell::new(0);
    let written_before_next_batch = Cell::new(None);
    let filled = engine
        .db()
        .backfill_input_fingerprints(&|text| {
            calls.set(calls.get() + 1);
            if calls.get() == FINGERPRINT_BACKFILL_BATCH + 1 {
                written_before_next_batch.set(Some(fingerprinted(&store)));
            }
            engine.fingerprint(text)
        })
        .expect("backfill");
    assert_eq!(filled, total);
    assert_eq!(fingerprinted(&store), i64::try_from(total).expect("total"));
    assert_eq!(
        written_before_next_batch.get(),
        Some(i64::try_from(FINGERPRINT_BACKFILL_BATCH).expect("batch")),
        "one batch is written before the next is read"
    );
}

#[test]
fn a_backfill_batch_holds_against_another_connection_s_write() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let engine = engine(&store, StoredContent::Redacted);
    let source = file_source(&engine);
    let rows: Vec<TraceRow> = (0..5).map(stored_row).collect();
    store_rows(&engine, &source, &rows);
    open_store(&store)
        .execute("UPDATE trace SET input_hmac = NULL", [])
        .expect("as before migration 0016");
    let other = open_store(&store);
    other.busy_timeout(Duration::ZERO).expect("no wait");
    let other_wrote = Cell::new(None);
    let filled = engine.db().backfill_input_fingerprints(&|text| {
        if other_wrote.get().is_none() {
            let wrote = other.execute("UPDATE trace_source SET name = name || ' (renamed)'", []);
            other_wrote.set(Some(wrote.is_ok()));
        }
        engine.fingerprint(text)
    });
    assert_eq!(
        filled.as_ref().ok(),
        Some(&rows.len()),
        "{filled:?}; the other connection committed its write: {:?}",
        other_wrote.get()
    );
    assert_eq!(fingerprinted(&store), 5, "every row is filled");
}

/// A file source in the store `engine` holds, for rows written straight to the store.
fn file_source(engine: &Engine) -> String {
    let ws = engine
        .db()
        .settings()
        .expect("settings")
        .active_workspace_id;
    engine
        .db()
        .insert_trace_source(&NewTraceSource {
            workspace_id: ws.as_deref(),
            kind: "otel",
            name: "otel export",
            base_url: None,
            keychain_ref: None,
            consent_sha256: "ab",
        })
        .expect("source")
}

/// Stores `rows` with their content for `source`, outside any read, as a plain writer does.
fn store_rows(engine: &Engine, source: &str, rows: &[TraceRow]) {
    let fingerprint = |text: &str| engine.fingerprint(text);
    engine
        .db()
        .insert_traces(
            source,
            rows,
            StoredContent::Redacted,
            &Writer {
                read_id: None,
                fingerprint: &fingerprint,
            },
        )
        .expect("insert");
}

#[test]
fn a_legacy_row_reached_through_engine_new_is_counted_as_a_repeat() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let first = engine(&store, StoredContent::Redacted);
    let source = file_source(&first);
    let rows: Vec<TraceRow> = (0..4)
        .map(|i| TraceRow {
            input_json: Some(format!("{{\"ticket\":{}}}", i % 2)),
            ..stored_row(i)
        })
        .collect();
    store_rows(&first, &source, &rows);
    drop(first);
    open_store(&store)
        .execute("UPDATE trace SET input_hmac = NULL", [])
        .expect("as before migration 0016");
    let key = support::master_key(KEY_HEX);
    let db = Db::open(&store, &key.db_key_hex()).expect("open");
    let engine = Engine::new(
        Arc::new(db),
        &key,
        http_client().expect("client"),
        StoredContent::Redacted,
    )
    .expect("engine")
    .with_clock(Clock::Fixed(support::now()));
    let inventory = engine.inventory(Some(365)).expect("inventory");
    assert_eq!(
        inventory.processes[0].duplicate_rate, 0.5,
        "two of the four calls repeat an input"
    );
}

#[test]
fn a_read_interrupted_after_its_first_write_is_marked_abandoned_at_the_next_read_of_its_source() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = tmp.path().join("store.db");
    let first = engine(&store, StoredContent::None);
    let source = file_source(&first);
    let fingerprint = |text: &str| first.fingerprint(text);
    let earlier: Vec<TraceRow> = (0..3).map(stored_row).collect();
    store_rows(&first, &source, &earlier);
    let read = NewRead {
        id: "read-cut-short",
        level: PrivacyLevel::Standard,
        content: StoredContent::None,
    };
    let rows: Vec<TraceRow> = (3..5).map(stored_row).collect();
    let written = first
        .db()
        .begin_read(&source, &read, &rows, None, &fingerprint)
        .expect("first write")
        .expect("not a pull");
    assert_eq!((written.inserted, written.cleared), (2, 3));
    // The process stops here, before the read ends.
    drop(first);
    let status = || -> String {
        open_store(&store)
            .query_row(
                "SELECT status FROM read_record WHERE id = 'read-cut-short'",
                [],
                |r| r.get(0),
            )
            .expect("status")
    };
    assert_eq!(status(), "reading");
    let reopened = engine(&store, StoredContent::None);
    assert_eq!(status(), "reading", "an open marks no read abandoned");
    let next = NewRead {
        id: "read-next",
        level: PrivacyLevel::Standard,
        content: StoredContent::Redacted,
    };
    let fingerprint = |text: &str| reopened.fingerprint(text);
    reopened
        .db()
        .begin_read(&source, &next, &[], None, &fingerprint)
        .expect("the next read")
        .expect("not a pull");
    assert_eq!(status(), "abandoned");
    let record = reopened
        .read_records()
        .expect("records")
        .into_iter()
        .find(|r| r.id == "read-cut-short")
        .expect("its record");
    assert_eq!(
        (record.cleared, record.rows),
        (3, 5),
        "it keeps what it had committed"
    );
}
