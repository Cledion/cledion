//! Ids the redactor would change reach the store as keyed hashes, so two calls whose ids it masks
//! alike stay two calls under the store's `INSERT OR IGNORE` on (source, span id).

use cledion_engine::{http_client, Engine, FileImport};
use serde_json::json;

const KEY_HEX: &str = "4c4b1f1e6a0d2b9c8e7f6a5b4c3d2e1f00112233445566778899aabbccddeeff";

#[test]
fn two_request_ids_the_redactor_masks_alike_stay_two_calls_in_the_store() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let engine = Engine::open(
        &tmp.path().join("store.db"),
        KEY_HEX,
        http_client().expect("client"),
        cledion_engine::StoredContent::Redacted,
    )
    .expect("open");
    engine.ensure_workspace("Link ids").expect("workspace");
    let ids = ["4111111111111111", "4012888888881881"];
    let lines: String = ids
        .iter()
        .map(|id| {
            let row = json!({"logging_time": "2026-11-30 12:00:01 UTC", "request_id": id,
                "model": "publishers/google/models/gemini-3.8-flash",
                "full_request": {"contents": [{"role": "user", "parts": [{"text": "Invoice or offer?"}]}],
                    "labels": {"prompt_name": "doc-type"}}});
            format!("{row}\n")
        })
        .collect();
    let dir = tmp.path().join("vertex");
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(dir.join("logs.jsonl"), lines).expect("write");

    let summary = engine
        .import_trace_files(&FileImport {
            kind: "vertex".into(),
            source_id: None,
            name: "Vertex".into(),
            path: dir,
            consent: true,
        })
        .expect("import");
    assert_eq!((summary.calls, summary.inserted), (2, 2));
    let stored = engine
        .db()
        .process_traces("prompt:doc-type")
        .expect("traces");
    assert_eq!(stored.len(), 2);
    for t in &stored {
        assert!(
            t.external_span_id.starts_with("h:"),
            "{}",
            t.external_span_id
        );
        assert!(ids.iter().all(|id| !t.external_span_id.contains(id)));
        assert_eq!(t.external_trace_id, t.external_span_id);
    }
    assert_ne!(stored[0].external_span_id, stored[1].external_span_id);
}
