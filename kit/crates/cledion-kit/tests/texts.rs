//! What a person reads from the tool, checked against what it means: the scan's summary of a
//! process no model read, the note under `money`'s figure, each process's cost a month on every
//! page, the outbox's previews, and `probe` counting the content `read` stores.

mod support;

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use support::{file_source, off, path_source, Audit, WINDOW_END};

const DOCS: &str = "name:doc-type-classify";

/// An audit of the quick start's synthetic exports, read.
fn quick_start(dir: &Path) -> Audit {
    let audit = Audit::new(&dir.join("audit"));
    audit.ok(&[
        "init",
        "--name",
        "Synthetic audit",
        "--window-end",
        WINDOW_END,
    ]);
    for kind in ["otel", "bedrock", "vertex"] {
        audit.append_config(&file_source(kind, kind));
    }
    audit.ok(&off(&["read"]));
    audit
}

/// A repository of one Python file whose one function calls OpenAI.
fn one_call_repo(dir: &Path) -> PathBuf {
    let root = dir.join("repo");
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::write(
        root.join("app/ask.py"),
        "from openai import OpenAI\n\nclient = OpenAI()\n\n\ndef ask(text):\n    return \
         client.chat.completions.create(model=\"gpt-5.6-luna\", messages=[{\"role\": \"user\", \
         \"content\": text}])\n",
    )
    .unwrap();
    root
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[track_caller]
fn cents(got: &Value, want: f64, what: &str) {
    let got = got.as_f64().unwrap_or_else(|| panic!("{what}: {got}"));
    assert_eq!(
        (got * 100.0).round(),
        (want * 100.0).round(),
        "{what}: {got} != {want}"
    );
}

#[test]
fn a_process_no_model_read_is_said_to_be_not_described_rather_than_to_use_no_model() {
    let tmp = tempfile::tempdir().unwrap();
    let root = one_call_repo(tmp.path());
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "Scan audit"]);
    let printed = audit.printed(&off(&["scan", root.to_str().unwrap()]));
    assert!(
        printed.contains(
            "\n  what it does: not described: no model read the code (`scan --understand` \
             describes it)\n"
        ),
        "{printed}"
    );
    assert!(!printed.contains("not read by a model"), "{printed}");
}

#[test]
fn money_names_the_scan_only_when_the_audit_folder_holds_one() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = quick_start(tmp.path());
    audit.ok(&off(&["map"]));
    let without = audit.printed(&off(&["money"]));
    assert!(!without.contains("scan"), "no scan was run: {without}");
    assert_eq!(
        without.lines().nth(1),
        Some(
            "the figure covers only the calls read from traces: a process that records none is \
             not in it"
        ),
        "{without}"
    );

    let root = one_call_repo(tmp.path());
    audit.ok(&off(&["scan", root.to_str().unwrap()]));
    let with = audit.printed(&off(&["money"]));
    assert_eq!(
        with.lines().nth(1),
        Some(
            "the figure covers only the calls read from traces: put a tracer in each process the \
             scan lists"
        ),
        "{with}"
    );
}

/// Every cost a month (`$23.92`, a numeric cell) in the page's table rows that name `key`.
fn row_costs(page: &str, key: &str) -> Vec<String> {
    let cell = format!("<td>{key}</td>");
    page.lines()
        .filter(|l| l.starts_with("<tr>") && l.contains(&cell))
        .flat_map(|l| {
            l.split("<td class=\"n\">")
                .skip(1)
                .filter_map(|c| c.split("</td>").next())
                .filter(|c| c.starts_with('$'))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect()
}

#[test]
fn one_process_has_one_cost_a_month_on_every_page_each_with_its_basis() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = quick_start(tmp.path());
    let printed = audit.printed(&off(&["map"]));
    let mapped = audit.ok(&off(&["map"]));
    audit.ok(&off(&["money"]));
    audit.ok(&off(&["report"]));

    // The money model's cost of today for the process: the figure every page shows.
    let money = read_json(&audit.path("map/money.json"));
    let priced = &money["processes"][0];
    assert_eq!(priced["process_key"], DOCS, "{money}");
    let chosen = &priced["candidates"][priced["chosen"].as_u64().unwrap() as usize];
    let today = chosen["assumptions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["key"] == "today_usd_month")
        .unwrap()["value"]
        .as_f64()
        .unwrap();
    let shown = format!("${today:.2}");
    let basis = "730 hours";

    // `map`'s line and its JSON.
    let line = printed
        .lines()
        .find(|l| l.trim_start().starts_with(DOCS))
        .unwrap();
    assert!(
        line.contains(&format!("  {shown} a month ({basis}")),
        "{line}"
    );
    assert_eq!(mapped["month_hours"], json!(730.0), "{mapped}");
    let row = mapped["processes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["key"] == DOCS)
        .unwrap();
    cents(&row["monthly_cost_usd"], today, "map's result");

    // The map's page: the processes table and the ranking show the one figure, and say its basis.
    let page = std::fs::read_to_string(audit.path("map/map.html")).unwrap();
    let costs = row_costs(&page, DOCS);
    assert_eq!(costs, [shown.clone(), shown.clone()], "{page}");
    assert!(page.contains(&format!("Cost a month ({basis})")), "{page}");

    // The report: its map row, its money section and its pages name the same month.
    let report = read_json(&audit.path("report/report.json"));
    let row = report["map"]["processes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["process_key"] == DOCS)
        .unwrap();
    // The cost of the calls with a known price, as the map counts it: the calls without one are
    // counted, never priced at the average.
    cents(&row["monthly_cost_usd"], today, "the report's map row");
    let money_row = report["money"]["processes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["process_key"] == DOCS)
        .unwrap();
    cents(&money_row["today_usd_month"], today, "the report's money");
    let summary = report["summary"]["lines"][0].as_str().unwrap();
    assert!(summary.contains(basis), "{summary}");
    let html = std::fs::read_to_string(audit.path("report/report.html")).unwrap();
    assert!(html.contains(&format!("Cost a month ({basis})")), "{html}");
    assert!(!html.contains("30 days at the window"), "{html}");
}

#[test]
fn each_outbox_preview_is_one_line() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = quick_start(tmp.path());
    let draft = audit.ok(&off(&["card", "draft", "--process", DOCS, "--template"]));
    let card = support::fill_card(&audit, draft["file"].as_str().unwrap(), "label");
    audit.ok(&off(&[
        "card",
        "confirm",
        "--process",
        DOCS,
        "--file",
        card.to_str().unwrap(),
    ]));
    audit.ok(&off(&["freeze", "--process", DOCS]));
    let result = audit.ok(&off(&["outbox"]));
    let printed = audit.printed(&off(&["outbox"]));
    let samples = result["samples"].as_array().unwrap();
    assert_eq!(samples.len(), 3, "{result}");
    // One line for each preview, whatever warnings the outbox prints beside them.
    let lines: Vec<&str> = printed
        .lines()
        .filter(|l| l.starts_with("sample "))
        .collect();
    assert_eq!(lines.len(), samples.len(), "{printed}");
    for (line, s) in lines.iter().zip(samples) {
        let input = s["input"].as_str().unwrap();
        assert!(
            input.contains('\n'),
            "the synthetic inputs hold line breaks"
        );
        assert_eq!(
            *line,
            format!(
                "sample {} ({}): {}",
                s["case_id"].as_str().unwrap(),
                s["file"].as_str().unwrap(),
                input.replace('\n', "\\n")
            )
        );
    }
}

/// An attribute in OTLP JSON.
fn kv(key: &str, value: Value) -> Value {
    json!({"key": key, "value": value})
}

/// 28 Nov 2026 09:00:00 UTC, plus `ms`, in nanoseconds as OTLP JSON writes them.
fn at(ms: u64) -> String {
    (1_795_856_400_000_000_000u64 + ms * 1_000_000).to_string()
}

/// A Node app's OpenAI call as its instrumentation exports it: a span with counts only in
/// `traces.jsonl`, and the prompt and the reply as log records in `logs.jsonl`.
fn node_export(dir: &Path) -> PathBuf {
    let folder = dir.join("node-export");
    std::fs::create_dir_all(&folder).unwrap();
    let (trace, span) = ("5b8efff798038103d269b633813fc60c", "eee19b7ec3c1b174");
    let resource =
        json!({"attributes": [kv("service.name", json!({"stringValue": "ticket-router"}))]});
    let scope = json!({"name": "@opentelemetry/instrumentation-openai", "version": "0.24.1"});
    let traces = json!({"resourceSpans": [{"resource": resource, "scopeSpans": [{
        "scope": scope,
        "spans": [{
            "traceId": trace, "spanId": span, "name": "chat gpt-4o-mini", "kind": 3,
            "startTimeUnixNano": at(0), "endTimeUnixNano": at(500),
            "attributes": [
                kv("gen_ai.operation.name", json!({"stringValue": "chat"})),
                kv("gen_ai.provider.name", json!({"stringValue": "openai"})),
                kv("gen_ai.request.model", json!({"stringValue": "gpt-4o-mini"})),
                kv("gen_ai.usage.input_tokens", json!({"intValue": "12"})),
                kv("gen_ai.usage.output_tokens", json!({"intValue": "3"})),
            ],
            "status": {}
        }]
    }]}]});
    let content = |text: &str| json!({"kvlistValue": {"values": [kv("content", json!({"stringValue": text}))]}});
    let choice = json!({"kvlistValue": {"values": [
        kv("index", json!({"intValue": "0"})),
        kv("finish_reason", json!({"stringValue": "stop"})),
        kv("message", content("In transit.")),
    ]}});
    let logs = json!({"resourceLogs": [{"resource": resource, "scopeLogs": [{
        "scope": scope,
        "logRecords": [
            {"timeUnixNano": at(1), "traceId": trace, "spanId": span,
             "eventName": "gen_ai.user.message", "body": content("Where is parcel 7?"),
             "attributes": []},
            {"timeUnixNano": at(400), "traceId": trace, "spanId": span,
             "eventName": "gen_ai.choice", "body": choice, "attributes": []},
        ]
    }]}]});
    std::fs::write(folder.join("traces.jsonl"), format!("{traces}\n")).unwrap();
    std::fs::write(folder.join("logs.jsonl"), format!("{logs}\n")).unwrap();
    folder
}

#[test]
fn probe_counts_the_content_nodes_log_records_carry_as_read_stores_it() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = node_export(tmp.path());
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "Node audit", "--window-end", WINDOW_END]);
    audit.append_config(&path_source("otel", &folder, None));

    let probed = audit.ok(&off(&["probe"]));
    let probe = &probed["sources"][0]["probe"];
    assert_eq!(probe["calls"], 1, "{probed}");
    for name in ["input", "output"] {
        let field = probe["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["field"] == name)
            .unwrap();
        assert_eq!(
            (&field["present"], &field["missing"], &field["fix"]),
            (&json!(1), &json!(0), &Value::Null),
            "{name}: {probed}"
        );
    }
    let printed = audit.printed(&off(&["probe"]));
    assert!(
        !printed.contains("to fill it: turn on message content"),
        "{printed}"
    );

    let read = audit.ok(&off(&["read"]));
    assert_eq!(read["calls_with_content"], 1, "{read}");
}

/// One call's span from the instrumentation `scope`, its counts and no content, as an app writes
/// it with its content switch off, alone in the new folder `dir/name`.
fn counts_only_export(dir: &Path, name: &str, scope: &str) -> PathBuf {
    let folder = dir.join(name);
    std::fs::create_dir_all(&folder).unwrap();
    let traces = json!({"resourceSpans": [{
        "resource": {"attributes": [kv("service.name", json!({"stringValue": "router"}))]},
        "scopeSpans": [{
            "scope": {"name": scope, "version": "0.63.1"},
            "spans": [{
                "traceId": "6c8f1e2d3b4a59687766554433221100", "spanId": "a1b2c3d4e5f60718",
                "name": "litellm.chat", "kind": 3,
                "startTimeUnixNano": at(0), "endTimeUnixNano": at(500),
                "attributes": [
                    kv("gen_ai.operation.name", json!({"stringValue": "chat"})),
                    kv("gen_ai.provider.name", json!({"stringValue": "openai"})),
                    kv("gen_ai.request.model", json!({"stringValue": "gpt-5.6-luna"})),
                    kv("gen_ai.usage.input_tokens", json!({"intValue": "20"})),
                    kv("gen_ai.usage.output_tokens", json!({"intValue": "4"})),
                ],
                "status": {}
            }]
        }]
    }]});
    std::fs::write(folder.join("traces.jsonl"), format!("{traces}\n")).unwrap();
    folder
}

#[test]
fn probe_names_openllmetrys_own_content_switch_for_its_spans() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "Scope audit", "--window-end", WINDOW_END]);
    // OpenLLMetry's litellm and openai instrumentations, then the official GenAI one.
    let scopes = [
        ("litellm", "opentelemetry.instrumentation.litellm"),
        ("openai-v1", "opentelemetry.instrumentation.openai.v1"),
        ("genai", "opentelemetry.instrumentation.genai.openai"),
    ];
    for (name, scope) in scopes {
        let folder = counts_only_export(tmp.path(), name, scope);
        audit.append_config(&path_source("otel", &folder, Some(name)));
    }
    let probed = audit.ok(&off(&["probe"]));
    let fix = |source: usize, field: &str| -> String {
        probed["sources"][source]["probe"]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["field"] == field)
            .and_then(|f| f["fix"].as_str())
            .unwrap_or_else(|| panic!("{source} {field}: {probed}"))
            .to_owned()
    };
    for source in [0, 1] {
        for field in ["input", "output"] {
            let text = fix(source, field);
            assert!(
                text.contains("TRACELOOP_TRACE_CONTENT=true")
                    && text.contains("capture/guides/litellm.md"),
                "{source} {field}: {text}"
            );
            assert!(
                !text.contains("OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT"),
                "OpenLLMetry does not read it: {text}"
            );
        }
    }
    let official = fix(2, "input");
    assert!(
        official.contains("OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=span_only")
            && !official.contains("TRACELOOP"),
        "{official}"
    );
}

#[test]
fn before_any_trace_map_and_report_say_so_and_list_what_the_scan_found() {
    let tmp = tempfile::tempdir().unwrap();
    let root = one_call_repo(tmp.path());
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "Scan only", "--window-end", WINDOW_END]);
    audit.ok(&off(&["scan", root.to_str().unwrap()]));
    let found = "code:app/ask.py::ask";

    let mapped = audit.ok(&off(&["map"]));
    assert_eq!(
        mapped["found_by_scan"],
        json!([{"repository": "repo", "key": found}]),
        "{mapped}"
    );
    let printed = audit.printed(&off(&["map"]));
    assert!(
        printed.contains("no traces have been read yet"),
        "{printed}"
    );
    assert!(
        printed.contains(&format!(
            "found by the scan, not measured yet: {found} in repo"
        )),
        "{printed}"
    );
    assert!(!printed.contains("worth measuring"), "{printed}");
    let page = std::fs::read_to_string(audit.path("map/map.html")).unwrap();
    assert!(page.contains("No traces have been read yet") && page.contains(found));

    audit.ok(&off(&["report"]));
    let report = read_json(&audit.path("report/report.json"));
    let said = report["summary"]["lines"].to_string();
    assert!(said.contains("No traces have been read yet"), "{said}");
    assert!(
        said.contains(&format!("found by the scan, not measured yet: {found}")),
        "{said}"
    );
    assert!(!said.contains("0 AI processes were found"), "{said}");
    assert!(!said.contains("worth measuring"), "{said}");
}

#[test]
fn an_invalid_audit_toml_names_its_line_its_field_and_the_full_path_of_its_reference() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "Windows audit"]);
    // The README's own example of what breaks: a Windows path in a double-quoted string.
    audit.append_config(
        "\n[[source]]\nkind = \"otel\"\npath = \"C:\\Users\\me\\traces\\otel\"\nconsent = true\n",
    );
    let lines = std::fs::read_to_string(audit.path("audit.toml")).unwrap();
    let line = lines
        .lines()
        .position(|l| l.starts_with("path = \"C:"))
        .unwrap()
        + 1;
    let ran = audit.refused(&off(&["probe"]), 2, "config_invalid");
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert!(reason.contains(&format!("line {line}")), "{reason}");
    assert!(reason.contains("`path`"), "{reason}");
    assert!(reason.contains("single quotes"), "{reason}");
    assert!(
        reason.contains("kit/crates/cledion-kit/SKILL.md"),
        "{reason}"
    );
}

#[test]
fn a_trace_service_the_tool_may_not_call_is_skipped_offline_and_named_online() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&[
        "init",
        "--name",
        "Service audit",
        "--window-end",
        WINDOW_END,
    ]);
    audit.append_config(&file_source("vertex", "vertex"));
    // A self-hosted LangSmith over plain http: the tool calls only https away from this computer.
    audit.append_config(
        "\n[[source]]\nkind = \"langsmith\"\nhost = \"http://langsmith.internal.example:8080\"\n\
         api_key_env = \"LANGSMITH_TEST_KEY\"\nconsent = true\n",
    );
    let read = audit.ok(&off(&["read"]));
    let service = &read["sources"][1];
    assert_eq!(
        (&service["status"], &service["code"]),
        (&json!("skipped"), &json!("offline")),
        "{read}"
    );
    assert_eq!(read["sources"][0]["status"], "read", "{read}");

    let ran = audit.refused(&["read"], 1, "host_not_allowed");
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert!(reason.contains("source 2 (langsmith)"), "{reason}");
    assert!(reason.contains("https"), "{reason}");
}

#[test]
fn a_second_card_draft_keeps_the_persons_edits_unless_replaced() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = quick_start(tmp.path());
    let draft = off(&["card", "draft", "--process", DOCS, "--template"]);
    let file = audit.ok(&draft)["file"].as_str().unwrap().to_owned();
    let path = audit.path(&file);
    let mut card = read_json(&path);
    card["task"] = json!("Sort each incoming document");
    std::fs::write(&path, serde_json::to_vec_pretty(&card).unwrap()).unwrap();
    let edited = std::fs::read(&path).unwrap();

    let ran = audit.refused(&draft, 1, "card_exists");
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert!(
        reason.contains(&file) && reason.contains("--replace"),
        "{reason}"
    );
    assert!(!reason.contains("confirmed card"), "{reason}");
    assert_eq!(std::fs::read(&path).unwrap(), edited, "the edits are kept");

    let replaced = audit.ok(&[draft.as_slice(), &["--replace"]].concat());
    assert_eq!(replaced["existing_card"], true, "{replaced}");
    assert_eq!(
        read_json(&path)["task"],
        "",
        "--replace writes the draft again"
    );
}

#[test]
fn a_card_draft_never_turns_a_confirmed_card_back_into_a_draft_unless_replaced() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = quick_start(tmp.path());
    let template = off(&["card", "draft", "--process", DOCS, "--template"]);
    let file = audit.ok(&template)["file"].as_str().unwrap().to_owned();
    let filled = support::fill_card(&audit, &file, "label");
    audit.ok(&off(&[
        "card",
        "confirm",
        "--process",
        DOCS,
        "--file",
        filled.to_str().unwrap(),
    ]));
    // A model's draft is refused before anything else, the offline check included: no model is
    // asked here.
    let model = off(&[
        "card",
        "draft",
        "--process",
        DOCS,
        "--provider",
        "ollama",
        "--model",
        "qwen3",
    ]);
    // The draft file and the confirmed card both: each is named.
    for args in [&template, &model] {
        let ran = audit.refused(args, 1, "card_exists");
        let reason = ran.json["lines"][0].as_str().unwrap();
        assert!(
            reason.contains(&file)
                && reason.contains("confirmed card")
                && reason.contains("--replace"),
            "{reason}"
        );
    }
    // The confirmed card alone.
    std::fs::remove_file(audit.path(&file)).unwrap();
    let ran = audit.refused(&model, 1, "card_exists");
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert!(
        reason.contains("confirmed card") && !reason.contains(&file),
        "{reason}"
    );
    let shown = audit.printed(&off(&["card", "show", "--process", DOCS]));
    assert!(shown.contains("confirmed card"), "still confirmed: {shown}");

    let replaced = audit.ok(&[template.as_slice(), &["--replace"]].concat());
    assert_eq!(replaced["existing_card"], true, "{replaced}");
}

#[test]
fn a_refused_answers_import_leaves_no_folder_behind() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = quick_start(tmp.path());
    let empty = tmp.path().join("empty-job");
    std::fs::create_dir_all(&empty).unwrap();
    // Refused before anything is read: no predictions file there.
    let import = |from: &Path| {
        audit.run(&off(&[
            "answers",
            "import",
            "--process",
            DOCS,
            "--from",
            from.to_str().unwrap(),
        ]))
    };
    let ran = import(&empty);
    assert_eq!((ran.exit, ran.code()), (1, "read_failed"), "{}", ran.json);
    assert!(!audit.path("answers").exists(), "a refusal writes nothing");
    // Refused once the files are read: predictions for a test set this audit never froze.
    let ran = import(&support::job_out(tmp.path(), "job"));
    assert_eq!(ran.exit, 1, "{}", ran.json);
    assert!(!audit.path("answers").exists(), "a refusal writes nothing");
}

/// One call of the service `router` as an OpenTelemetry span, `ms` after 28 Nov 2026 09:00: a
/// `model` of `provider`, with `tokens` in and out when given, failed when `failed`.
fn router_span(
    id: &str,
    ms: u64,
    provider: &str,
    model: &str,
    tokens: Option<(u32, u32)>,
    failed: bool,
) -> Value {
    let mut attributes = vec![
        kv("gen_ai.operation.name", json!({"stringValue": "chat"})),
        kv("gen_ai.provider.name", json!({"stringValue": provider})),
        kv("gen_ai.request.model", json!({"stringValue": model})),
    ];
    if let Some((input, output)) = tokens {
        attributes.push(kv(
            "gen_ai.usage.input_tokens",
            json!({"intValue": input.to_string()}),
        ));
        attributes.push(kv(
            "gen_ai.usage.output_tokens",
            json!({"intValue": output.to_string()}),
        ));
    }
    json!({
        "traceId": format!("{id:0>32}"), "spanId": format!("{id:0>16}"), "name": "chat", "kind": 3,
        "startTimeUnixNano": at(ms), "endTimeUnixNano": at(ms + 400),
        "attributes": attributes,
        "status": if failed { json!({"code": 2}) } else { json!({}) }
    })
}

/// An audit of the router's `spans`, read and mapped, in `dir/name`.
fn router_audit(dir: &Path, name: &str, spans: Vec<Value>) -> Audit {
    let folder = dir.join(format!("{name}-export"));
    std::fs::create_dir_all(&folder).unwrap();
    let traces = json!({"resourceSpans": [{
        "resource": {"attributes": [kv("service.name", json!({"stringValue": "router"}))]},
        "scopeSpans": [{"scope": {"name": "app"}, "spans": spans}]
    }]});
    std::fs::write(folder.join("traces.jsonl"), format!("{traces}\n")).unwrap();
    let audit = Audit::new(&dir.join(name));
    audit.ok(&["init", "--name", "Router audit", "--window-end", WINDOW_END]);
    audit.append_config(&path_source("otel", &folder, None));
    audit.ok(&off(&["read"]));
    audit
}

#[test]
fn a_call_without_a_price_adds_nothing_to_its_process_cost_and_is_counted_unpriced() {
    let tmp = tempfile::tempdir().unwrap();
    let priced = || router_span("a1", 0, "openai", "gpt-5.6-luna", Some((800, 40)), false);
    // The priced call alone, then beside a call to a local model, a failed call with no tokens
    // and a call that records no usage at all (as some instrumentations write a call that is not
    // streamed, or a stream without usage): none has a price, so none may add to the cost, not
    // even at the average of the priced ones. The calls are a whole second apart, as they were
    // while the store compared times as text.
    let alone = router_audit(tmp.path(), "alone", vec![priced()]);
    let mixed = router_audit(
        tmp.path(),
        "mixed",
        vec![
            priced(),
            router_span("b2", 1_000, "ollama", "llama3.2", Some((800, 40)), false),
            router_span("c3", 2_000, "openai", "gpt-5.6-luna", None, true),
            router_span("e5", 3_000, "openai", "gpt-5.6-luna", None, false),
        ],
    );
    let cost = |audit: &Audit| -> f64 {
        audit.ok(&off(&["map"]))["processes"][0]["monthly_cost_usd"]
            .as_f64()
            .unwrap()
    };
    let want = cost(&alone);
    assert!(want > 0.0);
    let got = cost(&mixed);
    assert_eq!(
        (got * 1e9).round(),
        (want * 1e9).round(),
        "the unpriced calls add nothing: {got} != {want}"
    );

    let printed = mixed.printed(&off(&["map"]));
    assert!(printed.contains("3 of 4 calls unpriced"), "{printed}");
    let page = std::fs::read_to_string(mixed.path("map/map.html")).unwrap();
    let costs = row_costs(&page, "name:router");
    assert!(
        !costs.is_empty() && costs.iter().all(|c| *c == format!("${got:.2}")),
        "{costs:?}: {page}"
    );
    mixed.ok(&off(&["report"]));
    let report = read_json(&mixed.path("report/report.json"));
    let row = &report["map"]["processes"][0];
    cents(&row["monthly_cost_usd"], got, "the report's map row");
    // The report shows them as unpriced too, and never prices them at the average.
    assert_eq!(row["extrapolated_cost_usd"], Value::Null, "{row}");
    assert_eq!(
        report["summary"]["monthly_cost_extrapolated_usd"],
        Value::Null
    );
    let summary = report["summary"]["lines"].to_string();
    assert!(
        summary.contains("3 of 4 calls have no known price and add nothing"),
        "{summary}"
    );
    assert!(!summary.contains("average"), "{summary}");
    let html = std::fs::read_to_string(mixed.path("report/report.html")).unwrap();
    assert!(html.contains("(partial: 3 of 4 calls unpriced)"), "{html}");

    // money: the quick start's classifier, then the same with one more call that records no
    // usage. The cost of today that money compares with is the priced calls' alone, and money
    // says how many calls it leaves out.
    let row = |map: &Value| -> Value {
        map["processes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["key"] == DOCS)
            .unwrap()
            .clone()
    };
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("plain")).unwrap();
    let before = row(&quick_start(&tmp.path().join("plain")).ok(&off(&["map"])));
    std::fs::create_dir_all(tmp.path().join("more")).unwrap();
    let quick = quick_start(&tmp.path().join("more"));
    let export = tmp.path().join("no-usage-export");
    std::fs::create_dir_all(&export).unwrap();
    let traces = json!({"resourceSpans": [{
        "resource": {"attributes": [kv("service.name", json!({"stringValue": "doc-type-classify"}))]},
        "scopeSpans": [{"scope": {"name": "app"}, "spans": [
            router_span("f6", 0, "openai", "gpt-5.6-terra", None, false)
        ]}]
    }]});
    std::fs::write(export.join("traces.jsonl"), format!("{traces}\n")).unwrap();
    quick.append_config(&path_source("otel", &export, Some("extra")));
    quick.ok(&off(&["read"]));
    let after = row(&quick.ok(&off(&["map"])));
    let cost = after["monthly_cost_usd"].as_f64().unwrap();
    cents(
        &before["monthly_cost_usd"],
        cost,
        "the call with no usage adds nothing",
    );
    let unpriced = after["unpriced_calls"].as_i64().unwrap();
    assert_eq!(unpriced, before["unpriced_calls"].as_i64().unwrap() + 1);

    let money = quick.ok(&off(&["money"]));
    let choice = money["processes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["process_key"] == DOCS)
        .unwrap();
    let chosen = choice["chosen"].as_u64().unwrap() as usize;
    let expected = &choice["candidates"][chosen]["cases"]["expected"];
    let today = expected["saving_usd_month"].as_f64().unwrap()
        + expected["self_hosted_usd_month"].as_f64().unwrap();
    cents(&json!(today), cost, "money's cost of today");
    assert_eq!(money["unpriced_calls"][DOCS], unpriced, "{money}");
    let printed = quick.printed(&off(&["money"]));
    assert!(
        printed.contains(&format!("{unpriced} of 436 calls unpriced")),
        "{printed}"
    );
}

#[test]
fn money_states_the_bar_it_judges_with_and_the_cases_a_process_needs() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = quick_start(tmp.path());
    audit.ok(&off(&["map"]));
    let printed = audit.printed(&off(&["money"]));
    // The bundled defaults' bar, and the bundled thresholds' least usable cases.
    assert!(
        printed.contains("the larger of $250.00 and 10% of today's cost a month"),
        "{printed}"
    );
    assert!(printed.contains("at least 300 usable cases"), "{printed}");

    // With nothing measurable, the refusal says what a process needs.
    let few = router_audit(
        tmp.path(),
        "few",
        vec![router_span(
            "d4",
            0,
            "openai",
            "gpt-5.6-luna",
            Some((800, 40)),
            false,
        )],
    );
    few.ok(&off(&["map"]));
    let ran = few.refused(&off(&["money"]), 1, "money_nothing_to_price");
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert!(reason.contains("at least 300 usable cases"), "{reason}");
}

#[test]
fn probe_names_a_model_the_price_list_lacks_rather_than_asking_for_what_is_recorded() {
    let tmp = tempfile::tempdir().unwrap();
    // A call with its model and both token counts recorded, of a model no price list holds.
    let span = router_span("e5", 0, "openai", "acme-model-7", Some((20, 4)), false);
    let audit = router_audit(tmp.path(), "unlisted", vec![span]);
    let probed = audit.ok(&off(&["probe"]));
    let cost = probed["sources"][0]["probe"]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["field"] == "cost")
        .unwrap()
        .clone();
    assert_eq!(cost["present"], 0, "{probed}");
    let fix = cost["fix"].as_str().unwrap();
    assert!(
        fix.contains("acme-model-7") && fix.contains("price list"),
        "{fix}"
    );
    assert!(
        !fix.contains("record the model and its token counts"),
        "{fix}"
    );
}

/// One call recorded by two tracers: the official instrumentation's `chat` span, and inside it,
/// in the same trace, the anthropic SDK's own span, with the same model and token counts.
fn traced_twice(dir: &Path) -> PathBuf {
    let folder = dir.join("twice-export");
    std::fs::create_dir_all(&folder).unwrap();
    let trace = "7d1e2f3a4b5c6d7e8f9a0b1c2d3e4f50";
    let attributes = json!([
        kv("gen_ai.operation.name", json!({"stringValue": "chat"})),
        kv("gen_ai.provider.name", json!({"stringValue": "anthropic"})),
        kv(
            "gen_ai.request.model",
            json!({"stringValue": "claude-sonnet-5-5"})
        ),
        kv("gen_ai.usage.input_tokens", json!({"intValue": "120"})),
        kv("gen_ai.usage.output_tokens", json!({"intValue": "8"})),
    ]);
    let scope = |name: &str, span: Value| json!({"scope": {"name": name}, "spans": [span]});
    let traces = json!({"resourceSpans": [{
        "resource": {"attributes": [kv("service.name", json!({"stringValue": "mail-triage"}))]},
        "scopeSpans": [
            scope("opentelemetry.instrumentation.genai.anthropic", json!({
                "traceId": trace, "spanId": "1111111111111111", "name": "chat claude-sonnet-5-5",
                "kind": 3, "startTimeUnixNano": at(0), "endTimeUnixNano": at(500),
                "attributes": attributes, "status": {}})),
            scope("com.anthropic.sdk.python", json!({
                "traceId": trace, "spanId": "2222222222222222",
                "parentSpanId": "1111111111111111", "name": "anthropic.messages.create",
                "kind": 3, "startTimeUnixNano": at(10), "endTimeUnixNano": at(490),
                "attributes": attributes, "status": {}})),
        ]
    }]});
    std::fs::write(folder.join("traces.jsonl"), format!("{traces}\n")).unwrap();
    folder
}

/// One call written by two tracers side by side, as two root spans with no parent and no shared
/// response id, alone in the new folder `dir/side-by-side`: litellm's instrumentation beside the
/// openai SDK's, in one process, with the same model and token counts, one within the other's
/// time. `read` cannot tell them for one call, so it counts two.
fn traced_side_by_side(dir: &Path) -> PathBuf {
    let folder = dir.join("side-by-side");
    std::fs::create_dir_all(&folder).unwrap();
    let attributes = json!([
        kv("gen_ai.operation.name", json!({"stringValue": "chat"})),
        kv("gen_ai.provider.name", json!({"stringValue": "openai"})),
        kv(
            "gen_ai.request.model",
            json!({"stringValue": "gpt-5.6-luna"})
        ),
        kv("gen_ai.usage.input_tokens", json!({"intValue": "120"})),
        kv("gen_ai.usage.output_tokens", json!({"intValue": "8"})),
    ]);
    let scope = |name: &str, trace: &str, span: &str, from: u64, to: u64| {
        json!({"scope": {"name": name}, "spans": [{
            "traceId": trace, "spanId": span, "name": "chat gpt-5.6-luna", "kind": 3,
            "startTimeUnixNano": at(from), "endTimeUnixNano": at(to),
            "attributes": attributes, "status": {}
        }]})
    };
    let traces = json!({"resourceSpans": [{
        "resource": {"attributes": [kv("service.name", json!({"stringValue": "mail-triage"}))]},
        "scopeSpans": [
            scope(
                "opentelemetry.instrumentation.litellm",
                "8e2f3a4b5c6d7e8f9a0b1c2d3e4f5061",
                "3333333333333333",
                0,
                500,
            ),
            scope(
                "opentelemetry.instrumentation.openai.v1",
                "9f3a4b5c6d7e8f9a0b1c2d3e4f506172",
                "4444444444444444",
                10,
                490,
            ),
        ]
    }]});
    std::fs::write(folder.join("traces.jsonl"), format!("{traces}\n")).unwrap();
    folder
}

#[test]
fn probe_warns_when_two_tracers_record_each_call() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "Twice audit", "--window-end", WINDOW_END]);
    // Two tracers whose spans read cannot join: each call is counted twice, so probe warns. A
    // call one tracer's span holds inside the other's is read as one call: no warning is due.
    audit.append_config(&path_source("otel", &traced_side_by_side(tmp.path()), None));
    let probed = audit.ok(&off(&["probe"]));
    let twice = &probed["sources"][0]["probe"]["recorded_twice"];
    assert_eq!(twice["calls"], 2, "{probed}");
    let printed = audit.printed(&off(&["probe"]));
    assert!(
        printed.contains("counted twice") && printed.contains("keep one tracer"),
        "{printed}"
    );
    // One tracer alone: no warning.
    let single = router_audit(
        tmp.path(),
        "single",
        vec![router_span(
            "f6",
            0,
            "openai",
            "gpt-5.6-luna",
            Some((20, 4)),
            false,
        )],
    );
    let probed = single.ok(&off(&["probe"]));
    assert!(
        probed["sources"][0]["probe"]["recorded_twice"].is_null(),
        "{probed}"
    );
}

#[test]
fn two_tracers_side_by_side_with_one_response_id_are_one_call_in_probe_and_read() {
    let tmp = tempfile::tempdir().unwrap();
    // The pair of traced_side_by_side, both spans with one response id: the reader joins them
    // (one service, model and token counts, within 5 s, two tracers), so probe, which reads as
    // read does, counts one call and has no call counted twice to warn of.
    let folder = traced_side_by_side(tmp.path());
    let file = folder.join("traces.jsonl");
    let mut whole: Value =
        serde_json::from_str(std::fs::read_to_string(&file).unwrap().trim()).unwrap();
    for scope in whole["resourceSpans"][0]["scopeSpans"]
        .as_array_mut()
        .unwrap()
    {
        let id = kv(
            "gen_ai.response.id",
            json!({"stringValue": "chatcmpl-side-by-side"}),
        );
        scope["spans"][0]["attributes"]
            .as_array_mut()
            .unwrap()
            .push(id);
    }
    std::fs::write(&file, format!("{whole}\n")).unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "Joined", "--window-end", WINDOW_END]);
    audit.append_config(&path_source("otel", &folder, None));
    let probed = audit.ok(&off(&["probe"]));
    audit.ok(&off(&["read"]));
    let map = audit.ok(&off(&["map"]));
    assert_eq!(
        (&probed["sources"][0]["probe"]["calls"], &map["traces"]),
        (&json!(1), &json!(1)),
        "probe {probed}\nmap {map}"
    );
    assert!(
        probed["sources"][0]["probe"]["recorded_twice"].is_null(),
        "{probed}"
    );
    let printed = audit.printed(&off(&["probe"]));
    assert!(!printed.contains("counted twice"), "{printed}");
    // The joined call keeps the tracer of the earlier span, OpenLLMetry's litellm scope, so the
    // content switch named is OpenLLMetry's own.
    let input = &probed["sources"][0]["probe"]["fields"][0];
    assert_eq!(input["field"], "input", "{input}");
    assert!(
        input["fix"]
            .as_str()
            .is_some_and(|fix| fix.contains("TRACELOOP_TRACE_CONTENT")),
        "{input}"
    );
}

/// `text` as Windows PowerShell 5.1 saves it: `Set-Content -Encoding utf8` writes UTF-8 with a
/// byte-order mark, `Out-File` UTF-16 LE with its mark.
fn as_powershell_saves(text: &str, utf16: bool) -> Vec<u8> {
    if utf16 {
        let mut out = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            out.extend(unit.to_le_bytes());
        }
        out
    } else {
        [&[0xEF, 0xBB, 0xBF][..], text.as_bytes()].concat()
    }
}

#[test]
fn a_json_file_saved_by_windows_powershell_is_read() {
    for utf16 in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let audit = quick_start(tmp.path());
        // The card, filled and saved again.
        let draft = audit.ok(&off(&["card", "draft", "--process", DOCS, "--template"]));
        let card = support::fill_card(&audit, draft["file"].as_str().unwrap(), "label");
        let text = std::fs::read_to_string(&card).unwrap();
        std::fs::write(&card, as_powershell_saves(&text, utf16)).unwrap();
        audit.ok(&off(&[
            "card",
            "confirm",
            "--process",
            DOCS,
            "--file",
            card.to_str().unwrap(),
        ]));
        // The money defaults, copied from the kit's and saved again.
        let defaults = include_str!("../../../config/audit/money-defaults.json");
        std::fs::write(
            audit.path("money-defaults.json"),
            as_powershell_saves(defaults, utf16),
        )
        .unwrap();
        audit.ok(&off(&["map"]));
        // An --add file that names the one call of a repository.
        let root = one_call_repo(tmp.path());
        let add = tmp.path().join("add.json");
        let entry = json!({"calls": [{"path": "app/ask.py", "line": 7,
            "text": "return client.chat.completions.create(model=\"gpt-5.6-luna\", messages=[{\"role\": \"user\", \"content\": text}])",
            "call": "client.chat.completions.create", "library": "openai",
            "method": "chat.completions.create", "explains": ["app/ask.py:1"]}]});
        std::fs::write(&add, as_powershell_saves(&entry.to_string(), utf16)).unwrap();
        // Read, not refused as additions_invalid: the entry's own checks are another matter.
        let scanned = audit.ok(&off(&[
            "scan",
            root.to_str().unwrap(),
            "--add",
            add.to_str().unwrap(),
        ]));
        assert!(scanned["additions_rejected"].is_array(), "{scanned}");
    }
}

#[test]
fn the_report_says_what_the_scan_found_beside_what_the_traces_show() {
    let found = "code:app/ask.py::ask";
    let scanned = |report: &Value| -> Vec<String> {
        report["scan"]["processes"]
            .as_array()
            .unwrap_or_else(|| panic!("no scan section: {}", report["scan"]))
            .iter()
            .map(|p| p["process_key"].as_str().unwrap().to_owned())
            .collect()
    };
    // Traces and a scan: the report gives both.
    let tmp = tempfile::tempdir().unwrap();
    let both = quick_start(tmp.path());
    let root = one_call_repo(tmp.path());
    both.ok(&off(&["scan", root.to_str().unwrap()]));
    both.ok(&off(&["map"]));
    both.ok(&off(&["report"]));
    let report = read_json(&both.path("report/report.json"));
    assert_eq!(report["schema_version"], "1.2.0");
    assert_eq!(scanned(&report), [found]);
    let process = &report["scan"]["processes"][0];
    assert!(process["decision"].is_string(), "{process}");
    assert!(
        report["summary"]["lines"]
            .to_string()
            .contains("The code scan found 1 process"),
        "{}",
        report["summary"]["lines"]
    );
    assert_eq!(report["summary"]["processes"].as_array().unwrap().len(), 3);
    let html = std::fs::read_to_string(both.path("report/report.html")).unwrap();
    assert!(html.contains("What the code scan found") && html.contains(found));

    // A scan alone: the scan's section, and no trace read.
    let tmp = tempfile::tempdir().unwrap();
    let root = one_call_repo(tmp.path());
    let only = Audit::new(&tmp.path().join("audit"));
    only.ok(&["init", "--name", "Scan only", "--window-end", WINDOW_END]);
    only.ok(&off(&["scan", root.to_str().unwrap()]));
    only.ok(&off(&["map"]));
    only.ok(&off(&["report"]));
    let report = read_json(&only.path("report/report.json"));
    assert_eq!(scanned(&report), [found]);

    // Traces alone: no scan section at all.
    let tmp = tempfile::tempdir().unwrap();
    let traces = quick_start(tmp.path());
    traces.ok(&off(&["map"]));
    traces.ok(&off(&["report"]));
    let report = read_json(&traces.path("report/report.json"));
    assert!(report.get("scan").is_none(), "{}", report["scan"]);
}

/// A repository named `name` whose `src/main.py` has a `classify` that calls OpenAI: once with no
/// timeout, or, `in_a_loop`, with a timeout in a loop that feeds its messages back to the model.
fn classify_repo(dir: &Path, name: &str, in_a_loop: bool) -> PathBuf {
    let root = dir.join(name);
    std::fs::create_dir_all(root.join("src")).unwrap();
    let body = if in_a_loop {
        "def classify(texts):\n    messages = []\n    for text in texts:\n        \
         messages.append({\"role\": \"user\", \"content\": text})\n        \
         client.chat.completions.create(model=\"gpt-5.6-luna\", messages=messages, \
         timeout=20)\n    return messages\n"
    } else {
        "def classify(text):\n    return client.chat.completions.create(model=\"gpt-5.6-luna\", \
         messages=[{\"role\": \"user\", \"content\": text}])\n"
    };
    std::fs::write(
        root.join("src/main.py"),
        format!("from openai import OpenAI\n\nclient = OpenAI()\n\n\n{body}"),
    )
    .unwrap();
    root
}

#[test]
fn two_repositories_sharing_a_path_give_two_processes_each_with_its_own_decision_and_problems() {
    let key = "code:src/main.py::classify";
    let tmp = tempfile::tempdir().unwrap();
    let once = classify_repo(tmp.path(), "orchard", false);
    let looped = classify_repo(tmp.path(), "quarry", true);
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&[
        "init",
        "--name",
        "Two repositories",
        "--window-end",
        WINDOW_END,
    ]);
    for root in [&once, &looped] {
        audit.ok(&off(&["scan", root.to_str().unwrap()]));
    }
    let mapped = audit.ok(&off(&["map"]));
    let reported = audit.ok(&off(&["report"]));

    // The report's scan section holds both, each with its repository, decision and problems.
    let report = read_json(&audit.path("report/report.json"));
    let processes = report["scan"]["processes"]
        .as_array()
        .unwrap_or_else(|| panic!("no scan section: {}", report["scan"]))
        .clone();
    assert_eq!(processes.len(), 2, "{processes:?}");
    let of = |repository: &str| -> Value {
        processes
            .iter()
            .find(|p| p["repository"] == repository)
            .unwrap_or_else(|| panic!("{repository}: {processes:?}"))
            .clone()
    };
    let (orchard, quarry) = (of("orchard"), of("quarry"));
    let problems = |p: &Value| -> Vec<String> {
        p["problems"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k.as_str().unwrap().to_owned())
            .collect()
    };
    for p in [&orchard, &quarry] {
        assert_eq!(p["process_key"], key, "{p}");
    }
    // The call made once has no timeout; the call made in a loop is kept, and has a timeout.
    assert_eq!(orchard["decision"], "test_first", "{orchard}");
    assert!(
        problems(&orchard).contains(&"no_timeout".to_owned()),
        "{orchard}"
    );
    assert_eq!(quarry["decision"], "keep", "{quarry}");
    assert!(
        quarry["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!("loop")),
        "{quarry}"
    );
    assert!(
        !problems(&quarry).contains(&"no_timeout".to_owned()),
        "{quarry}"
    );
    let said = report["summary"]["lines"].to_string();
    assert!(said.contains("The code scan found 2 processes"), "{said}");
    assert!(
        said.contains(&format!(
            "2 processes found by the scan, not measured yet: {key} in orchard, {key} in quarry."
        )),
        "{said}"
    );
    let html = std::fs::read_to_string(audit.path("report/report.html")).unwrap();
    assert!(html.contains("orchard") && html.contains("quarry"));

    // Before any trace, map and report name both, each in its repository.
    let both = json!([
        {"repository": "orchard", "key": key},
        {"repository": "quarry", "key": key},
    ]);
    assert_eq!(mapped["found_by_scan"], both, "{mapped}");
    assert_eq!(reported["found_by_scan"], both, "{reported}");
    let printed = audit.printed(&off(&["map"]));
    for repository in ["orchard", "quarry"] {
        assert!(
            printed.contains(&format!(
                "found by the scan, not measured yet: {key} in {repository}"
            )),
            "{printed}"
        );
    }
    let page = std::fs::read_to_string(audit.path("map/map.html")).unwrap();
    assert!(page.contains("orchard") && page.contains("quarry"));
}

/// Two repositories in folders of one name, `one/app` and `two/app`: they would share the scan
/// file `scan/app.json.sealed`. A scan of the first again replaces its own file; a scan of the
/// second is refused, names both folders and says how to give it another name, and the first
/// one's process stays in the report. With `--name`, both are kept.
#[test]
fn a_second_repository_of_the_same_name_is_refused_and_the_first_stays_in_the_report() {
    let key = "code:src/main.py::classify";
    let tmp = tempfile::tempdir().unwrap();
    let first = classify_repo(&tmp.path().join("one"), "app", false);
    let second = classify_repo(&tmp.path().join("two"), "app", true);
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&[
        "init",
        "--name",
        "Two folders named app",
        "--window-end",
        WINDOW_END,
    ]);
    let (first, second) = (first.to_str().unwrap(), second.to_str().unwrap());
    audit.ok(&off(&["scan", first]));
    // The same repository again: its own file is replaced, as before.
    audit.ok(&off(&["scan", first]));

    let refused = audit.refused(&off(&["scan", second]), 1, "scan_name_taken");
    let reason = refused.json["lines"][0].as_str().unwrap().to_string();
    let sep = std::path::MAIN_SEPARATOR;
    // The scan file's full path, as the tool holds the audit folder: its real path, written
    // without Windows' `\\?\`.
    let file = std::fs::canonicalize(audit.path("scan"))
        .unwrap()
        .join("app.json.sealed")
        .display()
        .to_string();
    let file = file.strip_prefix(r"\\?\").unwrap_or(&file).to_string();
    // Both folders; for another repository, a name of its own; for the same repository moved or
    // cloned again, the old scan file to remove, by its path in the audit folder.
    for said in [
        "scan/app.json.sealed".to_string(),
        format!("one{sep}app"),
        format!("two{sep}app"),
        "If it is another repository".to_string(),
        "--name two-app".to_string(),
        "If it is the same repository, moved or cloned again".to_string(),
        format!("remove the old scan file, {file}"),
    ] {
        assert!(reason.contains(&said), "{said:?} is not in {reason}");
    }

    // The first repository's process is still the one the map and the report name.
    let mapped = audit.ok(&off(&["map"]));
    let reported = audit.ok(&off(&["report"]));
    let first_only = json!([{"repository": "app", "key": key}]);
    assert_eq!(mapped["found_by_scan"], first_only, "{mapped}");
    assert_eq!(reported["found_by_scan"], first_only, "{reported}");
    let report = read_json(&audit.path("report/report.json"));
    let processes = report["scan"]["processes"].as_array().unwrap().clone();
    assert_eq!(processes.len(), 1, "{processes:?}");
    // The call made once, with no timeout: the first repository's, not the second's loop.
    assert_eq!(processes[0]["decision"], "test_first", "{processes:?}");
    assert!(
        processes[0]["problems"]
            .as_array()
            .unwrap()
            .contains(&json!("no_timeout")),
        "{processes:?}"
    );

    // Named apart, the second is kept beside the first.
    audit.ok(&off(&["scan", second, "--name", "two-app"]));
    assert!(audit.path("scan/two-app.json.sealed").exists());
    audit.ok(&off(&["map"]));
    let reported = audit.ok(&off(&["report"]));
    assert_eq!(
        reported["found_by_scan"],
        json!([
            {"repository": "app", "key": key},
            {"repository": "two-app", "key": key},
        ]),
        "{reported}"
    );
}

/// The scan files of an audit folder, by name.
fn scan_files(audit: &Audit) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(audit.path("scan"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".json.sealed"))
        .collect();
    names.sort();
    names
}

/// One folder reached by another path is one source: through a linked folder above it, and on
/// Windows with its path's case changed. Its scan replaces its own file, as before.
#[test]
fn the_same_folder_by_another_path_is_one_source() {
    let tmp = tempfile::tempdir().unwrap();
    let first = classify_repo(&tmp.path().join("one"), "app", false);
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "One folder", "--window-end", WINDOW_END]);
    audit.ok(&off(&["scan", first.to_str().unwrap()]));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(tmp.path().join("one"), tmp.path().join("linked")).unwrap();
        let again = tmp.path().join("linked").join("app");
        audit.ok(&off(&["scan", again.to_str().unwrap()]));
        let dotted = tmp.path().join("one").join("..").join("one").join("app");
        audit.ok(&off(&["scan", dotted.to_str().unwrap()]));
    }
    #[cfg(windows)]
    {
        let again = tmp.path().join("ONE").join("APP");
        audit.ok(&off(&["scan", again.to_str().unwrap()]));
    }
    assert_eq!(scan_files(&audit), ["app.json.sealed"]);
}

/// A repository scanned under one name and then under another would be two scan files of one
/// repository, its processes counted twice: the second is refused, and the message names the
/// scan file that holds it already and that file's name.
#[test]
fn the_same_folder_under_a_second_name_is_refused() {
    let key = "code:src/main.py::classify";
    let tmp = tempfile::tempdir().unwrap();
    let root = classify_repo(&tmp.path().join("one"), "app", false);
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "One folder", "--window-end", WINDOW_END]);
    let root = root.to_str().unwrap();
    audit.ok(&off(&["scan", root]));
    let refused = audit.refused(
        &off(&["scan", root, "--name", "other"]),
        1,
        "scan_source_taken",
    );
    let reason = refused.json["lines"][0].as_str().unwrap().to_string();
    for said in ["scan/app.json.sealed", "--name app", "other"] {
        assert!(reason.contains(said), "{said:?} is not in {reason}");
    }
    assert_eq!(scan_files(&audit), ["app.json.sealed"]);
    audit.ok(&off(&["map"]));
    let reported = audit.ok(&off(&["report"]));
    assert_eq!(
        reported["found_by_scan"],
        json!([{"repository": "app", "key": key}]),
        "{reported}"
    );
    // Under its own name, it is scanned again as before.
    audit.ok(&off(&["scan", root, "--name", "app"]));
    assert_eq!(scan_files(&audit), ["app.json.sealed"]);
}

/// An app that calls a local model through Ollama's own client: the audit prices neither its
/// call nor its import, and the report's scan section names ollama among the libraries the kit
/// cannot price.
#[test]
fn an_ollama_app_is_unpriced_in_its_call_its_lead_and_its_report() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("tagger");
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::write(
        root.join("app/main.py"),
        "import ollama\n\n\ndef tag(text):\n    return ollama.chat(model=\"llama3.2\", \
         messages=[{\"role\": \"user\", \"content\": text}])\n",
    )
    .unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "Local model", "--window-end", WINDOW_END]);
    let scanned = audit.ok(&off(&["scan", root.to_str().unwrap()]));
    let by = |list: &str| -> Vec<(Value, Value)> {
        scanned[list]
            .as_array()
            .unwrap_or_else(|| panic!("{list}: {scanned}"))
            .iter()
            .map(|x| (x["library"].clone(), x["priced"].clone()))
            .collect()
    };
    assert_eq!(by("call_sites"), [(json!("ollama"), json!(false))]);
    assert_eq!(by("leads"), [(json!("ollama"), json!(false))]);
    audit.ok(&off(&["map"]));
    audit.ok(&off(&["report"]));
    let report = read_json(&audit.path("report/report.json"));
    assert_eq!(
        report["scan"]["unpriced_libraries"],
        json!(["ollama"]),
        "{}",
        report["scan"]
    );
}

#[test]
fn probe_without_a_source_refuses_as_read_does() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "Empty audit"]);
    let probe = audit.refused(&off(&["probe"]), 1, "no_sources");
    let read = audit.refused(&off(&["read"]), 1, "no_sources");
    assert_eq!(probe.json["lines"], read.json["lines"]);
}

/// The window's end, 30 Nov 2026 00:00 UTC, in Unix nanoseconds.
const END_NS: i128 = 1_795_996_800_000_000_000;
const DAY_NS: i128 = 86_400_000_000_000;
const MS_NS: i128 = 1_000_000;

/// A priced call of the router, as [`router_span`] makes it, starting at `ns`.
fn router_span_at(id: &str, ns: i128) -> Value {
    let mut span = router_span(id, 0, "openai", "gpt-5.6-luna", Some((800, 40)), false);
    span["startTimeUnixNano"] = json!(ns.to_string());
    span["endTimeUnixNano"] = json!((ns + 400 * MS_NS).to_string());
    span
}

#[test]
fn the_window_holds_the_calls_between_its_bounds_by_time_not_by_text() {
    let tmp = tempfile::tempdir().unwrap();
    let since = END_NS - 30 * DAY_NS;
    let hour = 3_600_000 * MS_NS;
    let audit = router_audit(
        tmp.path(),
        "edges",
        vec![
            router_span_at("a1", END_NS - hour),
            router_span_at("a2", END_NS - 2 * hour),
            router_span_at("a3", END_NS - 3 * hour),
            // Outside: half a second and a microsecond after the end, half a second before the
            // start. Their times hold a fraction of a second, which sorts before the whole second.
            router_span_at("b1", END_NS + 500 * MS_NS),
            router_span_at("b2", END_NS + 1_000),
            router_span_at("b3", since - 500 * MS_NS),
        ],
    );
    let map = audit.ok(&off(&["map"]));
    assert_eq!(map["traces"], 3, "{map}");
    let printed = audit.printed(&off(&["map"]));
    assert!(
        printed.contains("1 processes, 3 calls in 30 days"),
        "{printed}"
    );
}

#[test]
fn rates_are_over_the_days_from_the_first_call_to_the_last_and_the_pages_say_which() {
    let tmp = tempfile::tempdir().unwrap();
    // Ten calls over two days, 8 to 10 Nov, that ended 20 days before the window's end: a
    // recording switched on for two days and read later.
    let first = END_NS - 22 * DAY_NS;
    let spans = (0..10)
        .map(|i| router_span_at(&format!("c{i:x}"), first + i * 2 * DAY_NS / 9))
        .collect();
    let audit = router_audit(tmp.path(), "burst", spans);
    let map = audit.ok(&off(&["map"]));
    assert_eq!(map["processes"][0]["requests_per_day"], 5.0, "{map}");
    assert_eq!(
        (
            &map["observed"]["first_call_at"],
            &map["observed"]["last_call_at"],
            &map["observed"]["days"]
        ),
        (
            &json!("2026-11-08T00:00:00Z"),
            &json!("2026-11-10T00:00:00Z"),
            &json!(2.0)
        ),
        "{map}"
    );
    let said = "observed from 8 Nov 2026 to 10 Nov 2026 (2.0 days)";
    let printed = audit.printed(&off(&["map"]));
    assert!(printed.contains(said), "{printed}");
    let page = std::fs::read_to_string(audit.path("map/map.html")).unwrap();
    assert!(page.contains(said), "{page}");
    audit.ok(&off(&["report"]));
    let report = read_json(&audit.path("report/report.json"));
    assert_eq!(
        (
            &report["window"]["first_call_at"],
            &report["window"]["last_call_at"]
        ),
        (
            &json!("2026-11-08T00:00:00Z"),
            &json!("2026-11-10T00:00:00Z")
        ),
        "{}",
        report["window"]
    );
    let html = std::fs::read_to_string(audit.path("report/report.html")).unwrap();
    assert!(html.contains(said), "{html}");
}

/// An audit of the OpenTelemetry export of `services`, each a service name and its spans, read,
/// in `dir/name`.
fn services_audit(dir: &Path, name: &str, services: Vec<(&str, Vec<Value>)>) -> Audit {
    let folder = dir.join(format!("{name}-export"));
    std::fs::create_dir_all(&folder).unwrap();
    let resource_spans: Vec<Value> = services
        .into_iter()
        .map(|(service, spans)| {
            json!({
                "resource": {"attributes": [kv("service.name", json!({"stringValue": service}))]},
                "scopeSpans": [{"scope": {"name": "app"}, "spans": spans}]
            })
        })
        .collect();
    let traces = json!({ "resourceSpans": resource_spans });
    std::fs::write(folder.join("traces.jsonl"), format!("{traces}\n")).unwrap();
    let audit = Audit::new(&dir.join(name));
    audit.ok(&[
        "init",
        "--name",
        "Services audit",
        "--window-end",
        WINDOW_END,
    ]);
    audit.append_config(&path_source("otel", &folder, None));
    audit.ok(&off(&["read"]));
    audit
}

#[test]
fn calls_the_counts_leave_out_add_nothing_to_any_cost() {
    let tmp = tempfile::tempdir().unwrap();
    let span = |id: &str, ms: u64, input: u32| {
        router_span(id, ms, "openai", "gpt-5.6-luna", Some((input, 40)), false)
    };
    let good = || vec![span("a1", 0, 800), span("a2", 2_000, 800)];
    let alone = services_audit(tmp.path(), "alone", vec![("router", good())]);
    let want = alone.ok(&off(&["map"]))["processes"][0]["monthly_cost_usd"]
        .as_f64()
        .unwrap();
    // A service whose counter counts bytes: over the ten million tokens no count may hold, so the
    // map's counts leave its call out. And a service whose name is longer than any name a count
    // may hold (200 characters), so they leave its two priced calls out for their process's name.
    let long = "s".repeat(250);
    let both = services_audit(
        tmp.path(),
        "both",
        vec![
            ("router", good()),
            ("bytes", vec![span("b1", 1_000, 10_000_001)]),
            (
                long.as_str(),
                vec![span("c1", 500, 800), span("c2", 1_500, 800)],
            ),
        ],
    );
    let map = both.ok(&off(&["map"]));
    let row = |key: &str| {
        map["processes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["key"] == key)
            .unwrap()
            .clone()
    };
    let long_key = format!("name:{long}");
    let left: Vec<&Value> = map["calls_left_out"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| &l["process_key"])
        .collect();
    assert!(
        left.contains(&&json!("name:bytes")) && left.contains(&&json!(long_key)),
        "{map}"
    );
    assert_eq!(row("name:bytes")["monthly_cost_usd"], Value::Null, "{map}");
    assert_eq!(row(&long_key)["monthly_cost_usd"], Value::Null, "{map}");
    assert_eq!(row(&long_key)["unpriced_calls"], 2, "{map}");
    cents(
        &row("name:router")["monthly_cost_usd"],
        want,
        "the router's cost",
    );
    let page = std::fs::read_to_string(both.path("map/map.html")).unwrap();
    assert!(
        page.contains(&format!(
            "${want:.2} a month (730 hours) across 3 processes"
        )),
        "{page}"
    );
    both.ok(&off(&["report"]));
    let report = read_json(&both.path("report/report.json"));
    cents(
        &report["summary"]["monthly_cost_usd"],
        want,
        "the report's total",
    );
}

#[test]
fn the_map_and_the_report_count_calls_a_day_and_say_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let span =
        |id: &str, ms: u64| router_span(id, ms, "openai", "gpt-5.6-luna", Some((800, 40)), false);
    let audit = router_audit(tmp.path(), "calls", vec![span("a1", 0), span("a2", 1_000)]);
    let map = audit.ok(&off(&["map"]));
    let p = &map["processes"][0];
    assert_eq!(p["calls_per_day"], p["requests_per_day"], "{map}");
    let printed = audit.printed(&off(&["map"]));
    assert!(printed.contains(" calls a day  "), "{printed}");
    let page = std::fs::read_to_string(audit.path("map/map.html")).unwrap();
    assert!(
        page.contains("Calls a day") && !page.to_lowercase().contains("requests a day"),
        "{page}"
    );
    audit.ok(&off(&["report"]));
    let html = std::fs::read_to_string(audit.path("report/report.html")).unwrap();
    assert!(
        html.contains("Calls a day") && !html.contains("Requests a day"),
        "{html}"
    );
}

#[test]
fn a_call_answered_by_a_dated_snapshot_is_priced_as_its_model() {
    let tmp = tempfile::tempdir().unwrap();
    // OpenAI answers a call to gpt-5.6-terra with its dated snapshot, which the trace records as
    // the response model.
    let span = |id: &str, ms: u64| {
        let mut span = router_span(id, ms, "openai", "gpt-5.6-terra", Some((800, 40)), false);
        span["attributes"].as_array_mut().unwrap().push(kv(
            "gen_ai.response.model",
            json!({"stringValue": "gpt-5.6-terra-2026-10-01"}),
        ));
        span
    };
    let audit = router_audit(tmp.path(), "dated", vec![span("a1", 0), span("a2", 1_000)]);
    let map = audit.ok(&off(&["map"]));
    let p = &map["processes"][0];
    assert!(
        p["monthly_cost_usd"].as_f64().is_some_and(|c| c > 0.0),
        "{map}"
    );
    assert_eq!(p["unpriced_calls"], 0, "{map}");
}

/// A Bedrock Converse call of `invoice-extract` at 28 Nov 2026 09:00 plus `s` seconds, as model
/// invocation logging records it; a throttled one (`ThrottlingException`) has no output and no
/// output tokens, and Bedrock bills it nothing.
fn invoice_call(s: u32, throttled: bool) -> Value {
    let mut record = json!({
        "schemaType": "ModelInvocationLog", "schemaVersion": "1.0",
        "timestamp": format!("2026-11-28T09:{:02}:{:02}Z", s / 60, s % 60),
        "accountId": "123456789012", "region": "eu-central-1",
        "requestId": format!("invoice-{s}"), "operation": "Converse",
        "modelId": "eu.anthropic.claude-sonnet-5-5-v1:0",
        "requestMetadata": {"prompt_name": "invoice-extract"},
        "input": {
            "inputContentType": "application/json", "inputTokenCount": 300,
            "inputBodyJson": {"messages": [{"role": "user", "content": [{"text": "Invoice"}]}]}
        }
    });
    if throttled {
        record["errorCode"] = json!("ThrottlingException");
    } else {
        record["output"] = json!({
            "outputContentType": "application/json", "outputTokenCount": 20,
            "outputBodyJson": {
                "output": {"message": {"role": "assistant", "content": [{"text": "{}"}]}},
                "usage": {"inputTokens": 300, "outputTokens": 20},
                "metrics": {"latencyMs": 900}
            }
        });
    }
    record
}

#[test]
fn a_throttled_bedrock_call_adds_nothing_to_its_process_cost() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = |name: &str, calls: Vec<Value>| {
        let folder = tmp.path().join(format!("{name}-logs"));
        std::fs::create_dir_all(&folder).unwrap();
        let lines: String = calls.iter().map(|r| format!("{r}\n")).collect();
        std::fs::write(folder.join("records.jsonl"), lines).unwrap();
        let audit = Audit::new(&tmp.path().join(name));
        audit.ok(&[
            "init",
            "--name",
            "Bedrock audit",
            "--window-end",
            WINDOW_END,
        ]);
        audit.append_config(&path_source("bedrock", &folder, None));
        audit.ok(&off(&["read"]));
        audit
    };
    // 39 calls a minute apart, then the same with 3 throttled calls among them.
    let priced = || (0..39).map(|i| invoice_call(i * 60, false));
    let alone = audit("alone", priced().collect());
    let throttled = (0..3).map(|i| invoice_call(i * 600 + 30, true));
    let mixed = audit("mixed", priced().chain(throttled).collect());
    let row = |a: &Audit| a.ok(&off(&["map"]))["processes"][0].clone();
    let want = row(&alone)["monthly_cost_usd"].as_f64().unwrap();
    let got = row(&mixed);
    assert_eq!(got["key"], "prompt:invoice-extract", "{got}");
    cents(
        &got["monthly_cost_usd"],
        want,
        "the throttled calls add nothing",
    );
    assert_eq!(got["unpriced_calls"], 3, "{got}");
    let printed = mixed.printed(&off(&["map"]));
    assert!(printed.contains("3 of 42 calls unpriced"), "{printed}");
    mixed.ok(&off(&["report"]));
    let report = read_json(&mixed.path("report/report.json"));
    cents(
        &report["summary"]["monthly_cost_usd"],
        want,
        "the report's total",
    );
}

/// An AnyValue of OTLP JSON: a string, a list, or an object of key-values.
fn any_text(text: &str) -> Value {
    json!({ "stringValue": text })
}
fn any_list(values: Vec<Value>) -> Value {
    json!({"arrayValue": {"values": values}})
}
fn any_object(pairs: Vec<(&str, Value)>) -> Value {
    let values: Vec<Value> = pairs.into_iter().map(|(k, v)| kv(k, v)).collect();
    json!({"kvlistValue": {"values": values}})
}

/// Python's botocore instrumentation of two Bedrock calls: chat spans with counts only, and the
/// system text, the prompt and the reply as log records named by their `event.name` attribute,
/// with the spans' ids, in `logs.jsonl`.
fn botocore_export(dir: &Path) -> PathBuf {
    let folder = dir.join("botocore-export");
    std::fs::create_dir_all(&folder).unwrap();
    let resource = json!({"attributes": [kv("service.name", any_text("claims-bot"))]});
    let scope = json!({"name": "opentelemetry.instrumentation.botocore.bedrock-runtime", "version": "0.52b0"});
    let model = "us.anthropic.claude-haiku-5-5-v1:0";
    let ids = [
        ("0af7651916cd43dd8448eb211c80319c", "b7ad6b7169203331"),
        ("4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"),
    ];
    let blocks = |text: &str| any_list(vec![any_object(vec![("text", any_text(text))])]);
    let mut spans = Vec::new();
    let mut records = Vec::new();
    for (i, (trace, span)) in ids.iter().enumerate() {
        let start = i as u64 * 1_000;
        spans.push(json!({
            "traceId": trace, "spanId": span, "name": format!("chat {model}"), "kind": 3,
            "startTimeUnixNano": at(start), "endTimeUnixNano": at(start + 600),
            "attributes": [
                kv("gen_ai.operation.name", any_text("chat")),
                kv("gen_ai.system", any_text("aws.bedrock")),
                kv("gen_ai.request.model", any_text(model)),
                kv("gen_ai.usage.input_tokens", json!({"intValue": "40"})),
                kv("gen_ai.usage.output_tokens", json!({"intValue": "6"})),
            ],
            "status": {}
        }));
        let record = |ms: u64, name: &str, body: Value| {
            json!({"timeUnixNano": at(start + ms), "traceId": trace, "spanId": span,
                "attributes": [kv("event.name", any_text(name)),
                    kv("gen_ai.system", any_text("aws.bedrock"))],
                "body": body})
        };
        records.push(record(
            1,
            "gen_ai.system.message",
            any_object(vec![("content", blocks("You sort insurance claims."))]),
        ));
        records.push(record(
            2,
            "gen_ai.user.message",
            any_object(vec![(
                "content",
                blocks("Claim 41: hail damage to a roof."),
            )]),
        ));
        records.push(record(
            500,
            "gen_ai.choice",
            any_object(vec![
                ("index", json!({"intValue": "0"})),
                ("finish_reason", any_text("end_turn")),
                (
                    "message",
                    any_object(vec![
                        ("role", any_text("assistant")),
                        ("content", blocks("property")),
                    ]),
                ),
            ]),
        ));
    }
    let traces = json!({"resourceSpans": [{"resource": resource, "scopeSpans": [{
        "scope": scope, "spans": spans}]}]});
    let logs = json!({"resourceLogs": [{"resource": resource, "scopeLogs": [{
        "scope": scope, "logRecords": records}]}]});
    std::fs::write(folder.join("traces.jsonl"), format!("{traces}\n")).unwrap();
    std::fs::write(folder.join("logs.jsonl"), format!("{logs}\n")).unwrap();
    folder
}

#[test]
fn probe_counts_the_content_pythons_bedrock_instrumentation_logs_as_read_stores_it() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = botocore_export(tmp.path());
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&[
        "init",
        "--name",
        "Bedrock audit",
        "--window-end",
        WINDOW_END,
    ]);
    audit.append_config(&path_source("otel", &folder, None));

    let probed = audit.ok(&off(&["probe"]));
    let probe = &probed["sources"][0]["probe"];
    assert_eq!(probe["calls"], 2, "{probed}");
    for name in ["input", "output"] {
        let field = probe["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["field"] == name)
            .unwrap();
        assert_eq!(
            (&field["present"], &field["missing"], &field["fix"]),
            (&json!(2), &json!(0), &Value::Null),
            "{name}: {probed}"
        );
    }
    let read = audit.ok(&off(&["read"]));
    assert_eq!(read["calls_with_content"], 2, "{read}");
}

#[test]
fn an_invalid_audit_toml_never_quotes_a_value_from_it() {
    let tmp = tempfile::tempdir().unwrap();
    // A key pasted where a yes or no belongs, and one where the privacy level belongs: neither
    // may come back in the refusal, which reaches the terminal, the JSON and an agent's context.
    let cases = [
        (
            "consent",
            "consent = \"sk-SYNTHETIC-not-a-key-123\"",
            "boolean",
        ),
        (
            "privacy",
            "privacy = \"sk-SYNTHETIC-not-a-level-456\"",
            "strict",
        ),
    ];
    for (i, (field, line, expected)) in cases.into_iter().enumerate() {
        let audit = Audit::new(&tmp.path().join(format!("audit-{i}")));
        audit.ok(&["init", "--name", "Pasted key"]);
        if field == "privacy" {
            let path = audit.path("audit.toml");
            let text = std::fs::read_to_string(&path).unwrap();
            let text: Vec<String> = text
                .lines()
                .map(|l| {
                    if l.starts_with("privacy =") {
                        line.to_owned()
                    } else {
                        l.to_owned()
                    }
                })
                .collect();
            std::fs::write(&path, text.join("\n") + "\n").unwrap();
        } else {
            audit.append_config(&format!(
                "\n[[source]]\nkind = \"otel\"\npath = \"traces\"\n{line}\n"
            ));
        }
        let ran = audit.refused(&off(&["probe"]), 2, "config_invalid");
        let reason = ran.json["lines"][0].as_str().unwrap();
        assert!(!reason.contains("sk-SYNTHETIC"), "{reason}");
        assert!(!ran.stderr.contains("sk-SYNTHETIC"), "{}", ran.stderr);
        assert!(
            reason.contains(&format!("`{field}`")) && reason.contains(expected),
            "{reason}"
        );
    }
}

#[test]
fn when_no_stored_call_falls_in_the_window_map_says_so_and_points_at_the_window() {
    let tmp = tempfile::tempdir().unwrap();
    // Calls of 28 Nov 2026, read into an audit whose window ends on 30 Mar 2027.
    let folder = tmp.path().join("late-export");
    std::fs::create_dir_all(&folder).unwrap();
    let spans = vec![
        router_span("a1", 0, "openai", "gpt-5.6-luna", Some((800, 40)), false),
        router_span(
            "a2",
            1_000,
            "openai",
            "gpt-5.6-luna",
            Some((800, 40)),
            false,
        ),
    ];
    let traces = json!({"resourceSpans": [{
        "resource": {"attributes": [kv("service.name", json!({"stringValue": "router"}))]},
        "scopeSpans": [{"scope": {"name": "app"}, "spans": spans}]
    }]});
    std::fs::write(folder.join("traces.jsonl"), format!("{traces}\n")).unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&[
        "init",
        "--name",
        "Late window",
        "--window-end",
        "2027-03-30T00:00:00Z",
    ]);
    audit.append_config(&path_source("otel", &folder, None));
    audit.ok(&off(&["read"]));
    // A scan in the folder: its processes are named as not measured only when nothing was read.
    audit.ok(&off(&["scan", one_call_repo(tmp.path()).to_str().unwrap()]));

    let map = audit.ok(&off(&["map"]));
    assert_eq!(
        (&map["traces"], &map["stored_calls"], &map["found_by_scan"]),
        (&json!(0), &json!(2), &json!([])),
        "{map}"
    );
    let printed = audit.printed(&off(&["map"]));
    assert!(
        printed.contains("the store holds 2 calls, none in the 30 days ending")
            && printed.contains("window_end"),
        "{printed}"
    );
    assert!(!printed.contains("no traces have been read"), "{printed}");
    assert!(!printed.contains("found by the scan"), "{printed}");
    let page = std::fs::read_to_string(audit.path("map/map.html")).unwrap();
    assert!(
        page.contains("none in the 30 days ending") && !page.contains("No traces have been read"),
        "{page}"
    );
    let report = audit.ok(&off(&["report"]));
    assert_eq!(report["found_by_scan"], json!([]), "{report}");
    let said = read_json(&audit.path("report/report.json"))["summary"]["lines"].to_string();
    assert!(!said.contains("No traces have been read"), "{said}");
}

#[cfg(unix)]
#[test]
fn a_close_that_stops_part_way_names_the_os_error_and_finishes_when_run_again() {
    use std::os::unix::fs::PermissionsExt as _;
    let tmp = tempfile::tempdir().unwrap();
    let audit = quick_start(tmp.path());
    audit.ok(&off(&["map"]));
    // The map's folder keeps its files: close stops at the first of them it cannot delete.
    let map = audit.path("map");
    std::fs::set_permissions(&map, std::fs::Permissions::from_mode(0o500)).unwrap();
    let ran = audit.refused(&["close", "--yes"], 1, "write_failed");
    std::fs::set_permissions(&map, std::fs::Permissions::from_mode(0o700)).unwrap();
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert!(
        reason.contains("(OS error 13)"),
        "the code, never more: {reason}"
    );
    assert!(audit.path("deletion-record.partial.json").exists());

    let closed = audit.ok(&["close", "--yes"]);
    assert!(audit.path("deletion-record.json").exists(), "{closed}");
    assert!(!audit.path("deletion-record.partial.json").exists());
    assert!(!audit.path("map/map.json").exists());
}

#[test]
fn the_report_gives_its_cost_a_month_with_its_basis_and_the_days_it_is_over() {
    let tmp = tempfile::tempdir().unwrap();
    let first = END_NS - 22 * DAY_NS;
    let spans = (0..10)
        .map(|i| router_span_at(&format!("d{i:x}"), first + i * 2 * DAY_NS / 9))
        .collect();
    let audit = router_audit(tmp.path(), "basis", spans);
    audit.ok(&off(&["report"]));
    let report = read_json(&audit.path("report/report.json"));
    assert!(
        report["summary"]["monthly_cost_usd"].as_f64().is_some(),
        "{}",
        report["summary"]
    );
    let first_line = report["summary"]["lines"][0].as_str().unwrap();
    assert!(
        first_line.contains("a month (730 hours)")
            && first_line.contains("observed from 8 Nov 2026 to 10 Nov 2026 (2.0 days)"),
        "{first_line}"
    );
    assert!(!first_line.contains("window's rate"), "{first_line}");
}

#[test]
fn a_file_source_that_cannot_be_read_names_its_path_and_git_bashs_form() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "Git Bash", "--window-end", WINDOW_END]);
    // A path as Git Bash prints it: /c/... for C:\...
    let given = "/c/Users/someone/otel-traces";
    audit.append_config(&path_source("otel", Path::new(given), None));
    let ran = audit.refused(&off(&["read"]), 1, "unreadable");
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert!(
        reason.contains(given) && reason.contains("c:/Users/someone/otel-traces"),
        "{reason}"
    );
    let probed = audit.printed(&off(&["probe"]));
    assert!(
        probed.contains(given) && probed.contains("c:/Users/someone/otel-traces"),
        "{probed}"
    );
    // Both also say why, as the reader names it: the path does not exist.
    assert!(reason.contains("does not exist"), "{reason}");
    assert!(probed.contains("does not exist"), "{probed}");
}

#[test]
fn probe_names_openllmetrys_switch_for_its_ollama_cohere_and_mistralai_scopes() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "Scope audit", "--window-end", WINDOW_END]);
    let scopes = ["ollama", "cohere", "mistralai"];
    for name in scopes {
        let scope = format!("opentelemetry.instrumentation.{name}");
        let folder = counts_only_export(tmp.path(), name, &scope);
        audit.append_config(&path_source("otel", &folder, Some(name)));
    }
    let probed = audit.ok(&off(&["probe"]));
    for (source, name) in scopes.into_iter().enumerate() {
        let fix = probed["sources"][source]["probe"]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["field"] == "input")
            .and_then(|f| f["fix"].as_str())
            .unwrap_or_else(|| panic!("{name}: {probed}"))
            .to_owned();
        assert!(
            fix.contains("TRACELOOP_TRACE_CONTENT=true")
                && !fix.contains("OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT"),
            "{name}: {fix}"
        );
    }
}

#[test]
fn map_json_gives_each_cost_a_month_on_the_basis_map_prints() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = quick_start(tmp.path());
    let result = audit.ok(&off(&["map"]));
    let file = read_json(&audit.path("map/map.json"));
    let inventory = &file["inventory"];
    for p in result["processes"].as_array().unwrap() {
        let stored = inventory["processes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["key"] == p["key"])
            .unwrap();
        assert_eq!(
            stored["monthly_cost_usd"], p["monthly_cost_usd"],
            "{}: one month in both",
            p["key"]
        );
    }
    let total: f64 = result["processes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["monthly_cost_usd"].as_f64())
        .sum();
    cents(&inventory["monthly_cost_usd"], total, "map.json's total");
}

#[test]
fn one_process_has_one_month_figure_in_map_map_json_the_ranking_money_and_the_report() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = quick_start(tmp.path());
    let find = |list: &Value, key_name: &str| -> Value {
        list.as_array()
            .unwrap()
            .iter()
            .find(|p| p[key_name] == DOCS)
            .unwrap_or_else(|| panic!("{DOCS} in {list}"))
            .clone()
    };
    let printed = find(&audit.ok(&off(&["map"]))["processes"], "key")["monthly_cost_usd"]
        .as_f64()
        .unwrap();
    let file = read_json(&audit.path("map/map.json"));
    let stored = find(&file["inventory"]["processes"], "key")["monthly_cost_usd"].clone();
    let ranked = find(&file["ranking"]["measurable"], "process_key")["monthly_cost_usd"].clone();
    let money = audit.ok(&off(&["money"]));
    let choice = find(&money["processes"], "process_key");
    let chosen = choice["chosen"].as_u64().unwrap() as usize;
    let expected = &choice["candidates"][chosen]["cases"]["expected"];
    let today = expected["saving_usd_month"].as_f64().unwrap()
        + expected["self_hosted_usd_month"].as_f64().unwrap();
    audit.ok(&off(&["report"]));
    let report = read_json(&audit.path("report/report.json"));
    let reported = find(&report["map"]["processes"], "process_key")["monthly_cost_usd"].clone();
    cents(&stored, printed, "map.json's inventory");
    cents(&ranked, printed, "the ranking");
    cents(&json!(today), printed, "money's cost of today");
    cents(&reported, printed, "the report's map row");
}

#[test]
fn probe_counts_a_call_two_tracers_wrote_in_two_batches_as_read_does() {
    let tmp = tempfile::tempdir().unwrap();
    // The pair of traced_twice, each span in its own export batch (a line of its own), as a
    // collector writes spans that ended at different times.
    let folder = traced_twice(tmp.path());
    let file = folder.join("traces.jsonl");
    let whole: Value =
        serde_json::from_str(std::fs::read_to_string(&file).unwrap().trim()).unwrap();
    let mut lines = String::new();
    for scope in whole["resourceSpans"][0]["scopeSpans"].as_array().unwrap() {
        let mut batch = whole.clone();
        batch["resourceSpans"][0]["scopeSpans"] = json!([scope]);
        lines.push_str(&format!("{batch}\n"));
    }
    std::fs::write(&file, lines).unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "Batches", "--window-end", WINDOW_END]);
    audit.append_config(&path_source("otel", &folder, None));
    let probed = audit.ok(&off(&["probe"]));
    audit.ok(&off(&["read"]));
    let map = audit.ok(&off(&["map"]));
    // The reader joins a call two tracers wrote one inside the other, across batches: one call,
    // in probe and in read alike.
    assert_eq!(
        (&probed["sources"][0]["probe"]["calls"], &map["traces"]),
        (&json!(1), &json!(1)),
        "probe {probed}\nmap {map}"
    );
    assert!(
        probed["sources"][0]["probe"]["recorded_twice"].is_null(),
        "{probed}"
    );
}

#[test]
fn map_json_names_the_month_its_figures_are_in() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = quick_start(tmp.path());
    audit.ok(&off(&["map"]));
    let file = read_json(&audit.path("map/map.json"));
    // Its inventory counted 30 days before 0.1.3: the file says which month it holds, in the
    // version that added the member.
    assert_eq!(
        (&file["month_hours"], &file["schema_version"]),
        (&json!(730.0), &json!("1.2.0")),
        "{}",
        file["schema_version"]
    );
}
