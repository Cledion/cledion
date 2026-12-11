//! A nested pair of call spans (a call two tracers recorded) read in two reads, as a read while
//! the app is still writing leaves it: the inner span first, then the outer one appended to the
//! same file. The store keeps one call, a later read fills what only the outer span carries, and
//! a plain read again changes nothing. A span an SDK sent again after its export timed out, which
//! the collector writes again, is one call too.

mod support;

use serde_json::{json, Value};
use support::{off, open_engine, path_source, Audit, WINDOW_END};

const KEY: &str = "3e9b1d7c5a4f2e0d8c6b4a29170f5e3d1c2b4a69788f0e1d2c3b4a5968778695";

/// One trace request with one `chat` span: `span` under `parent`, with both counts and no content.
fn line(span: &str, parent: &str) -> String {
    call_line(span, parent, Some(100), None)
}

/// One trace request with one `chat` span on a priced model, `span` under `parent`: 1000 input
/// tokens, `output` output tokens when given, and, when given, `asked` as its prompt, with a
/// reply.
fn call_line(span: &str, parent: &str, output: Option<i64>, asked: Option<&str>) -> String {
    let attr = |key: &str, value: Value| json!({"key": key, "value": value});
    let mut attributes = vec![
        attr("gen_ai.operation.name", json!({"stringValue": "chat"})),
        attr(
            "gen_ai.request.model",
            json!({"stringValue": "gpt-5.6-terra"}),
        ),
        attr("gen_ai.usage.input_tokens", json!({"intValue": "1000"})),
    ];
    if let Some(n) = output {
        attributes.push(attr(
            "gen_ai.usage.output_tokens",
            json!({"intValue": n.to_string()}),
        ));
    }
    if let Some(text) = asked {
        let input = json!([{"role": "user", "parts": [{"type": "text", "content": text}]}]);
        let reply = json!([{"role": "assistant", "parts": [{"type": "text", "content": "Done."}],
            "finish_reason": "stop"}]);
        attributes.push(attr(
            "gen_ai.input.messages",
            json!({"stringValue": input.to_string()}),
        ));
        attributes.push(attr(
            "gen_ai.output.messages",
            json!({"stringValue": reply.to_string()}),
        ));
    }
    json!({"resourceSpans": [{
        "resource": {"attributes": [
            {"key": "service.name", "value": {"stringValue": "reply-writer"}}
        ]},
        "scopeSpans": [{"scope": {"name": "synthetic"}, "spans": [{
            "traceId": "7e0000000000000000000000000000b2",
            "spanId": span,
            "parentSpanId": parent,
            "name": "chat gpt-5.6-terra",
            "kind": 3,
            "startTimeUnixNano": "1795132800000000000",
            "endTimeUnixNano": "1795132801000000000",
            "attributes": attributes
        }]}]
    }]})
    .to_string()
        + "\n"
}

/// A fake key, built at run time so no key-shaped text is committed.
fn fake_key() -> String {
    format!("sk-fill{}", ["Kp", "3v", "Qy", "7n"].concat().repeat(6))
}

#[test]
fn a_nested_pair_read_in_two_reads_is_one_call() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::with_key(&tmp.path().join("audit"), KEY);
    audit.ok(&["init", "--name", "Re-read", "--window-end", WINDOW_END]);
    let folder = tmp.path().join("traces");
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("traces.jsonl");
    std::fs::write(&file, line("00000000000000b1", "00000000000000b0")).unwrap();
    audit.append_config(&path_source("otel", &folder, None));

    let first = audit.ok(&off(&["read"]));
    assert_eq!(first["traces_in_window"], 1, "{first}");

    // The outer span, written after its inner one, reaches the file later.
    let mut text = std::fs::read_to_string(&file).unwrap();
    text.push_str(&line("00000000000000b0", ""));
    std::fs::write(&file, text).unwrap();
    let again = audit.ok(&off(&["read"]));
    assert_eq!(again["traces_in_window"], 1, "{again}");
    assert_eq!(again["sources"][0]["inserted"], 0, "{again}");

    // A plain read again changes nothing.
    let third = audit.ok(&off(&["read"]));
    assert_eq!(third["traces_in_window"], 1, "{third}");
}

/// An OpenTelemetry SDK whose export timed out sends the same batch again, and the collector writes
/// it again: the same span (trace id, span id and content) twice in one file and once more in a
/// file rotated beside it. It is read as one call, and its money is counted once.
#[test]
fn a_span_sent_again_after_a_timeout_is_one_call_and_its_money_counted_once() {
    let tmp = tempfile::tempdir().unwrap();
    let call = call_line(
        "00000000000000d1",
        "",
        Some(100),
        Some("Summarise invoice B-7."),
    );
    let read = |name: &str, files: &[(&str, String)]| {
        let folder = tmp.path().join(format!("{name}-traces"));
        std::fs::create_dir_all(&folder).unwrap();
        for (file, text) in files {
            std::fs::write(folder.join(file), text).unwrap();
        }
        let audit = Audit::with_key(&tmp.path().join(name), KEY);
        audit.ok(&["init", "--name", name, "--window-end", WINDOW_END]);
        audit.append_config(&path_source("otel", &folder, None));
        let out = audit.ok(&off(&["read"]));
        let cost = audit.ok(&off(&["map"]))["processes"][0]["monthly_cost_usd"].clone();
        (out, cost)
    };
    let (once, once_cost) = read("Once", &[("traces.jsonl", call.clone())]);
    let (again, again_cost) = read(
        "Again",
        &[
            ("traces.jsonl", format!("{call}{call}")),
            ("traces-2026-12-05T10-00-00.000-size.jsonl", call.clone()),
        ],
    );
    assert_eq!(once["traces_in_window"], 1, "{once}");
    assert_eq!(again["traces_in_window"], 1, "{again}");
    assert_eq!(again["sources"][0]["inserted"], 1, "{again}");
    assert!(once_cost.is_number(), "{once_cost}");
    assert_eq!(again_cost, once_cost);
}

/// The inner span carries the input count only and no content; the outer one both counts and
/// the content, with a key in the prompt. Read in two reads, the call ends as one read of the
/// whole file stores it: the outer span's count and content filled in, the key masked at the
/// read's level and counted, and the same cost on the map.
#[test]
fn a_split_read_fills_what_only_the_outer_span_carries_masked() {
    let tmp = tempfile::tempdir().unwrap();
    let key = fake_key();
    let asked = format!("Refund order B-7. My key is {key} if you need it.");
    let inner = call_line("00000000000000c1", "00000000000000c0", None, None);
    let outer = call_line("00000000000000c0", "", Some(100), Some(&asked));
    let folder = tmp.path().join("traces");
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("traces.jsonl");

    let split = Audit::with_key(&tmp.path().join("split"), KEY);
    split.ok(&["init", "--name", "Split", "--window-end", WINDOW_END]);
    split.append_config(&path_source("otel", &folder, None));
    std::fs::write(&file, &inner).unwrap();
    split.ok(&off(&["read"]));
    std::fs::write(&file, format!("{inner}{outer}")).unwrap();
    let again = split.ok(&off(&["read"]));
    assert_eq!(again["traces_in_window"], 1, "{again}");
    assert_eq!(
        again["sources"][0]["inserted"], 0,
        "a filled call is not new: {again}"
    );

    let whole = Audit::with_key(&tmp.path().join("whole"), KEY);
    whole.ok(&["init", "--name", "Whole", "--window-end", WINDOW_END]);
    whole.append_config(&path_source("otel", &folder, None));
    whole.ok(&off(&["read"]));

    let stored = |audit: &Audit, name: &str| {
        let engine = open_engine(audit, KEY, name);
        let sources = engine.trace_sources().unwrap();
        let mut rows = engine.source_traces(&sources[0].id).unwrap();
        assert_eq!(rows.len(), 1);
        rows.remove(0)
    };
    let (filled, once) = (stored(&split, "Split"), stored(&whole, "Whole"));
    assert_eq!(
        (filled.tokens_in, filled.tokens_out),
        (Some(1000), Some(100))
    );
    let input = filled
        .input_json
        .as_deref()
        .expect("the outer span's prompt");
    assert!(!input.contains(&key), "the key is masked: {input}");
    assert!(input.contains("[API_KEY]"), "{input}");
    assert_eq!(
        (&filled.input_json, &filled.output_json),
        (&once.input_json, &once.output_json)
    );
    assert!(once.redaction_count >= 1);
    assert_eq!(filled.redaction_count, once.redaction_count);
    let cost = |audit: &Audit| audit.ok(&off(&["map"]))["processes"][0]["monthly_cost_usd"].clone();
    let one_read = cost(&whole);
    assert!(one_read.is_number(), "{one_read}");
    assert_eq!(cost(&split), one_read);

    // A plain read again is not new, and changes nothing.
    let third = split.ok(&off(&["read"]));
    assert_eq!(third["sources"][0]["inserted"], 0, "{third}");
    assert_eq!(stored(&split, "Split"), filled);
}
