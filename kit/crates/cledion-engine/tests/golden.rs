//! Pins the audit path's outputs on fixed inputs: the synthetic OpenTelemetry export written by
//! `support`, and the golden exchange folder 1.1. The files were first written by an
//! earlier desktop app's commands, which this engine reproduced. Store-made ids
//! and timestamps are compared as placeholders; everything else byte for byte. `UPDATE_GOLDEN=1`
//! rewrites them.

mod support;

use std::path::{Path, PathBuf};

use cledion_db::{CardPatch, Db, NewTestSet};
use cledion_engine::{http_client, Clock, Engine, EngineError, FileImport, NewLabel, Pass};
use cledion_llm::{ProviderKind, StubProvider};
use serde_json::{json, Value};

use support::{golden, pretty, Scrub, GOLDEN_1_1, KEY_HEX};

const INVOICES: &str = "prompt:invoice-extract";

fn refused<T: std::fmt::Debug>(log: &mut String, step: &str, r: Result<T, EngineError>) {
    match r {
        Ok(v) => panic!("{step} should be refused, got {v:?}"),
        Err(e) => log.push_str(&format!("{step}: {}: {e}\n", e.code())),
    }
}

fn add_traces(scrub: &mut Scrub, db: &Db, key: &str) {
    for t in db.process_traces(key).expect("traces") {
        scrub.add(&t.id, &format!("trace {}", t.external_span_id));
    }
}

fn insert_fixture_set(db: &Db) {
    let dir = Path::new(GOLDEN_1_1);
    let manifest = std::fs::read_to_string(dir.join("manifest.json")).expect("manifest");
    let m: Value = serde_json::from_str(&manifest).expect("manifest json");
    let cases: Vec<(String, String)> = std::fs::read_to_string(dir.join("cases.jsonl"))
        .expect("cases")
        .lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).expect("case");
            (v["id"].as_str().expect("id").to_string(), l.to_string())
        })
        .collect();
    db.insert_test_set(&NewTestSet {
        id: m["test_set_id"].as_str().expect("id"),
        process_key: m["process_key"].as_str().expect("process"),
        version: m["version"].as_i64().expect("version"),
        cutoff_at: m["cutoff_at"].as_str().expect("cutoff"),
        window_weeks: m["window_weeks"].as_i64().expect("weeks"),
        cases_sha256: m["cases_sha256"].as_str().expect("sha"),
        manifest: &manifest,
        created_at: m["created_at"].as_str().expect("created"),
        cases,
    })
    .expect("insert the fixture set");
}

fn patch_of(card: &cledion_db::ProcessCard) -> CardPatch {
    CardPatch {
        task: card.task.clone(),
        input_kind: card.input_kind.clone(),
        output_kind: card.output_kind.clone(),
        input_fields: card.input_fields.clone(),
        output_fields: card.output_fields.clone(),
        rules: card.rules.clone(),
        error_cost: card.error_cost.clone(),
        error_cost_note: card.error_cost_note.clone(),
        labelers: card.labelers.clone(),
        data_rights: "allowed".into(),
        data_rights_note: "The contract allows it.".into(),
        users_are_subjects: false,
        open_questions: card.open_questions.clone(),
    }
}

fn files(
    kind: &str,
    source_id: Option<String>,
    name: &str,
    path: &Path,
    consent: bool,
) -> FileImport {
    FileImport {
        kind: kind.into(),
        source_id,
        name: name.into(),
        path: path.to_path_buf(),
        consent,
    }
}

fn label(id: &str, case_id: &str, pass: Pass, answer: Value) -> NewLabel {
    NewLabel {
        labelling_id: id.into(),
        case_id: case_id.into(),
        pass,
        answer,
        neither: false,
    }
}

#[tokio::test]
async fn the_audit_path_matches_its_goldens() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut scrub = Scrub::default();
    scrub.add(&tmp.path().to_string_lossy(), "tmp");
    // The export folders the store names, as JSON writes them: on Windows with `\\`.
    let roots = [
        tmp.path().to_path_buf(),
        std::fs::canonicalize(tmp.path()).expect("tmp"),
    ];
    for (root, version) in roots.iter().flat_map(|r| [(r, "v1"), (r, "v2")]) {
        let name = format!("invoice-extract-test-set-{version}");
        let folder = root.join("out").join(&name).to_string_lossy().into_owned();
        let written = serde_json::to_string(&folder).expect("json");
        scrub.add_as(written.trim_matches('"'), &format!("<tmp>/out/{name}"));
    }
    let mut errors = String::new();

    let engine = Engine::open(
        &tmp.path().join("store.db"),
        KEY_HEX,
        http_client().expect("client"),
        cledion_engine::StoredContent::Redacted,
    )
    .expect("open")
    .with_clock(Clock::Fixed(support::now()));
    engine.ensure_workspace("Golden audit").expect("workspace");
    let db = engine.db().clone();

    let traces = tmp.path().join("traces");
    std::fs::create_dir_all(&traces).expect("traces dir");
    support::write_otel(&traces);
    refused(
        &mut errors,
        "import without consent",
        engine.import_trace_files(&files("otel", None, "", &traces, false)),
    );
    refused(
        &mut errors,
        "import an API kind",
        engine.import_trace_files(&files("langfuse", None, "", &traces, true)),
    );
    let imported = engine
        .import_trace_files(&files("otel", None, " Synthetic export ", &traces, true))
        .expect("import");
    let again = engine
        .import_trace_files(&files(
            "otel",
            Some(imported.source.id.clone()),
            "",
            &traces,
            true,
        ))
        .expect("import again");
    assert_eq!(
        again.inserted, 0,
        "calls already stored are not stored twice"
    );
    for s in [&imported.source, &again.source] {
        scrub.add(&s.id, "source id");
        scrub.add(&s.updated_at, "store time");
        scrub.add(&s.created_at, "store time");
        scrub.add(s.consent_at.as_deref().unwrap_or_default(), "store time");
    }
    for key in [INVOICES, "name:ticket-triage"] {
        add_traces(&mut scrub, &db, key);
    }
    golden("import.json", scrub.apply(&pretty(&imported)).as_bytes());
    golden(
        "inventory.json",
        pretty(&engine.inventory(None).expect("inventory")).as_bytes(),
    );

    insert_fixture_set(&db);
    let fixture_set = engine.test_sets(INVOICES).expect("sets");
    let out = tmp.path().join("out");
    let folder: PathBuf = engine
        .export_test_set(&fixture_set[0].id, &out)
        .expect("export");
    assert!(folder.ends_with("invoice-extract-test-set-v1"));
    for name in ["cases.jsonl", "manifest.json"] {
        let got = std::fs::read(folder.join(name)).expect("exported");
        let want = std::fs::read(Path::new(GOLDEN_1_1).join(name)).expect("fixture");
        assert!(got == want, "the exported {name} differs from the fixture");
    }

    refused(
        &mut errors,
        "freeze without a card",
        engine.freeze_test_set(INVOICES, None),
    );
    let stub = StubProvider::with_identity(ProviderKind::Anthropic, "claude-sonnet-5-5")
        .with_response("process_card", support::card_answer());
    let drafted = engine.draft_card(INVOICES, &stub).await.expect("draft");
    refused(
        &mut errors,
        "confirm a draft without data rights",
        engine.confirm_card(INVOICES),
    );
    engine
        .save_card(INVOICES, &patch_of(&drafted))
        .expect("save");
    let card = engine.confirm_card(INVOICES).expect("confirm");
    for c in [&drafted, &card] {
        scrub.add(&c.id, "card id");
        scrub.add(c.drafted_at.as_deref().unwrap_or_default(), "store time");
        scrub.add(c.confirmed_at.as_deref().unwrap_or_default(), "store time");
        scrub.add(&c.updated_at, "store time");
    }
    golden(
        "card-drafted.json",
        scrub.apply(&pretty(&drafted)).as_bytes(),
    );
    golden(
        "card-confirmed.json",
        scrub.apply(&pretty(&card)).as_bytes(),
    );

    golden(
        "plan.json",
        pretty(&engine.plan_test_set(INVOICES, None).expect("plan")).as_bytes(),
    );
    let frozen = engine.freeze_test_set(INVOICES, None).expect("freeze");
    scrub.add(&frozen.id, "test set id");
    scrub.add(&frozen.created_at, "store time");
    scrub.add(&frozen.canary, "canary");
    scrub.add(&frozen.cases_sha256, "cases sha256");
    let folder = engine
        .export_test_set(&frozen.id, &out)
        .expect("export frozen");
    assert!(folder.ends_with("invoice-extract-test-set-v2"));
    let cases = std::fs::read(folder.join("cases.jsonl")).expect("cases");
    assert_eq!(cledion_audit::sha_hex(&cases), frozen.cases_sha256);
    golden("freeze.json", scrub.apply(&pretty(&frozen)).as_bytes());
    golden(
        "testset-cases.jsonl",
        scrub
            .apply(&String::from_utf8(cases).expect("utf8"))
            .as_bytes(),
    );
    golden(
        "testset-manifest.json",
        scrub
            .apply(&std::fs::read_to_string(folder.join("manifest.json")).expect("m"))
            .as_bytes(),
    );
    golden(
        "test-sets.json",
        scrub
            .apply(&pretty(&engine.test_sets(INVOICES).expect("sets")))
            .as_bytes(),
    );

    refused(
        &mut errors,
        "predictions of another process",
        engine.import_predictions("name:ticket-triage", Path::new(GOLDEN_1_1)),
    );
    let imported = engine
        .import_predictions(INVOICES, Path::new(GOLDEN_1_1))
        .expect("predictions");
    scrub.add(&imported.id, "labelling id");
    scrub.add(&imported.imported_at, "store time");
    golden(
        "labelling-imported.json",
        scrub.apply(&pretty(&imported)).as_bytes(),
    );
    let id = imported.id.clone();
    refused(
        &mut errors,
        "export labels before any",
        engine.export_labels(&id, &out),
    );
    refused(
        &mut errors,
        "same role twice",
        engine.set_labelling_roles(&id, Some("clerk".into()), Some(" clerk ".into())),
    );
    engine
        .set_labelling_roles(
            &id,
            Some("accounts payable clerk".into()),
            Some("controller".into()),
        )
        .expect("roles");
    let first_case = &imported.cases[0];
    refused(
        &mut errors,
        "an answer no system gave",
        engine.put_label(&label(
            &id,
            &first_case.case_id,
            Pass::First,
            json!({"x": 1}),
        )),
    );
    refused(&mut errors, "an unknown pass", "third".parse::<Pass>());
    for (i, c) in imported.cases.iter().enumerate() {
        let pick = if i % 3 == 2 { c.options.len() - 1 } else { 0 };
        engine
            .put_label(&label(
                &id,
                &c.case_id,
                Pass::First,
                c.options[pick].clone(),
            ))
            .expect("first");
        if c.two_person {
            let last = c.options[c.options.len() - 1].clone();
            engine
                .put_label(&label(&id, &c.case_id, Pass::Second, last))
                .expect("second");
        }
    }
    golden(
        "labelling-settled.json",
        scrub
            .apply(&pretty(&engine.labelling(&id).expect("view")))
            .as_bytes(),
    );
    golden(
        "labellings.json",
        scrub
            .apply(&pretty(&engine.labellings(INVOICES).expect("list")))
            .as_bytes(),
    );
    let labels_dir = tmp.path().join("labels");
    engine
        .export_labels(&id, &labels_dir)
        .expect("export labels");
    for name in ["labels.json", "labels.jsonl"] {
        golden(name, &std::fs::read(labels_dir.join(name)).expect("labels"));
    }

    let verdict_file = Path::new(GOLDEN_1_1).join("verdict.json");
    refused(
        &mut errors,
        "a verdict of another process",
        engine.import_verdict("name:ticket-triage", &verdict_file),
    );
    let verdict = engine
        .import_verdict(INVOICES, &verdict_file)
        .expect("verdict");
    scrub.add(&verdict.id, "verdict id");
    scrub.add(&verdict.imported_at, "store time");
    golden("verdict.json", scrub.apply(&pretty(&verdict)).as_bytes());
    golden(
        "verdicts.json",
        scrub
            .apply(&pretty(&engine.verdicts(INVOICES).expect("verdicts")))
            .as_bytes(),
    );

    golden(
        "report.json",
        pretty(&engine.audit_report().expect("report")).as_bytes(),
    );
    let report_dir = tmp.path().join("report");
    let exported = engine
        .export_audit_report(&report_dir)
        .expect("export report");
    assert!(exported
        .html_path
        .ends_with("golden-audit-ai-process-audit-2026-12-01.html"));
    assert!(exported
        .pdf_path
        .ends_with("golden-audit-ai-process-audit-2026-12-01.pdf"));
    golden(
        "report.html",
        &std::fs::read(&exported.html_path).expect("html"),
    );
    golden(
        "report.pdf",
        &std::fs::read(&exported.pdf_path).expect("pdf"),
    );

    golden("refusals.txt", errors.as_bytes());
}

#[test]
fn a_file_source_is_read_again_only_with_its_consent() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let engine = Engine::open(
        &tmp.path().join("store.db"),
        KEY_HEX,
        http_client().expect("client"),
        cledion_engine::StoredContent::Redacted,
    )
    .expect("open")
    .with_clock(Clock::Fixed(support::now()));
    engine.ensure_workspace("Consent audit").expect("workspace");
    let traces = tmp.path().join("traces");
    std::fs::create_dir_all(&traces).expect("traces dir");
    support::write_otel(&traces);
    let first = engine
        .import_trace_files(&files("otel", None, "", &traces, true))
        .expect("import");
    let (id, read) = (first.source.id, first.inserted);
    assert!(read > 0);
    let again =
        |consent| engine.import_trace_files(&files("otel", Some(id.clone()), "", &traces, consent));
    let code = |r: Result<_, EngineError>| r.map(|_| ()).unwrap_err().code().to_string();

    assert_eq!(
        code(again(false)),
        "CONSENT_REQUIRED",
        "the import is not confirmed"
    );
    engine.set_consent(&id, false).expect("withdraw");
    assert_eq!(
        code(again(true)),
        "CONSENT_REQUIRED",
        "the store holds no consent for the source"
    );
    engine.set_consent(&id, true).expect("consent");
    assert_eq!(
        again(true).expect("import again").inserted,
        read,
        "the withdrawal deleted the calls, so a consent given again reads them again"
    );
}

#[test]
fn the_report_reads_the_window_the_caller_set() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let engine = Engine::open(
        &tmp.path().join("store.db"),
        KEY_HEX,
        http_client().expect("client"),
        cledion_engine::StoredContent::Redacted,
    )
    .expect("open")
    .with_clock(Clock::Fixed(support::now()))
    .with_window(7);
    engine.ensure_workspace("Window audit").expect("workspace");
    let traces = tmp.path().join("traces");
    std::fs::create_dir_all(&traces).expect("traces dir");
    support::write_otel(&traces);
    engine
        .import_trace_files(&files("otel", None, "", &traces, true))
        .expect("import");

    let week = engine.inventory(None).expect("inventory");
    let month = engine.inventory(Some(30)).expect("inventory");
    assert_eq!(week.window_days, 7);
    assert!(week.traces > 0 && week.traces < month.traces);
    let report = engine.audit_report().expect("report");
    assert_eq!(report.traces, week.traces);
    assert_eq!(report.covered_days, week.covered_days);
    assert!(report.covered_days <= 7.0);
}
