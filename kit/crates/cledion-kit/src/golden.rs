//! A golden example of every file the tool writes (`UPDATE_GOLDEN=1` rewrites them).

use std::path::{Path, PathBuf};

use cledion_db::{CardField, Inventory, ModelShare, ProcessCard, ProcessRow};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::json;

use crate::cli::PassArg;
use crate::config::{header, AuditConfig, Content, Privacy, SourceEntry, DEFAULT_REGION};
use crate::records::*;

const AT: &str = "2026-12-05T12:00:00Z";

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

fn pinned(name: &str, bytes: &[u8]) {
    let path = dir().join(name);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(dir()).unwrap();
        std::fs::write(&path, bytes).unwrap();
    }
    let golden = std::fs::read(&path).unwrap_or_default();
    assert!(
        golden == bytes,
        "{name} differs from its golden file; run with UPDATE_GOLDEN=1 if the change is meant"
    );
}

fn round_trip<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(
    name: &str,
    value: &T,
) {
    let bytes = pretty(value).unwrap();
    pinned(name, &bytes);
    let back: T = serde_json::from_slice(&std::fs::read(dir().join(name)).unwrap()).unwrap();
    assert_eq!(&back, value);
}

fn field() -> CardField {
    CardField {
        name: "category".into(),
        kind: "choice".into(),
        required: true,
        description: "The document's type".into(),
        path: None,
        item: None,
        key: false,
    }
}

fn process_card() -> ProcessCard {
    ProcessCard {
        id: "01JCARD000000000000000000".into(),
        process_key: "name:doc-type-classify".into(),
        status: "confirmed".into(),
        task: "Sort each incoming document into one of five types".into(),
        input_kind: "text".into(),
        output_kind: "label".into(),
        input_fields: Vec::new(),
        output_fields: vec![field()],
        rules: Vec::new(),
        error_cost: Some("medium".into()),
        error_cost_note: String::new(),
        labelers: "document intake staff".into(),
        data_rights: "allowed".into(),
        data_rights_note: "Synthetic data made for the test.".into(),
        users_are_subjects: false,
        open_questions: Vec::new(),
        sample_trace_ids: vec!["t1".into()],
        drafted_with: Some("template".into()),
        prompt_sha: None,
        tokens_in: None,
        tokens_out: None,
        cost_usd: None,
        drafted_at: Some(AT.into()),
        confirmed_at: Some(AT.into()),
        updated_at: AT.into(),
    }
}

fn map() -> MapFile {
    MapFile {
        schema_version: MAP_VERSION.into(),
        kind: MAP_KIND.into(),
        audit: "Fixture audit".into(),
        generated_at: AT.into(),
        window_end: "2026-11-30T00:00:00Z".into(),
        inventory: Inventory {
            window_days: 30,
            covered_days: 14.0,
            traces: 420,
            requests_per_day: 30.0,
            monthly_cost_usd: Some(12.5),
            processes: vec![ProcessRow {
                key: "name:doc-type-classify".into(),
                label: "doc-type-classify".into(),
                requests: 420,
                requests_per_day: 30.0,
                tokens_in_avg: Some(812.0),
                tokens_out_avg: Some(4.0),
                monthly_cost_usd: Some(12.5),
                cost_coverage: 1.0,
                models: vec![ModelShare {
                    model: "claude-haiku-5".into(),
                    provider: Some("anthropic".into()),
                    share: 1.0,
                }],
                latency_p50_ms: Some(640),
                latency_p95_ms: Some(1400),
                error_rate: 0.01,
                duplicate_rate: 0.05,
                prompt_versions: Vec::new(),
                card_status: Some("confirmed".into()),
                verdict: None,
                first_seen: "2026-11-16T10:00:00Z".into(),
                last_seen: "2026-11-29T13:18:00Z".into(),
            }],
        },
        flags: None,
        ranking: None,
        money_defaults_file: Some("bundled".into()),
        money_defaults_sha256: Some("3".repeat(64)),
        reads: Some(3),
        last_read: Some("01JREAD0000000000000000000".into()),
        calls_left_out: vec![cledion_audit::map::CallsLeftOut {
            process_key: "name:doc-type-classify".into(),
            calls: 2,
            of_calls: 422,
            reasons: vec![cledion_audit::map::LeftOutWhy::TokensOutOfRange],
        }],
        month_hours: Some(730.0),
    }
}

#[test]
fn the_card_to_fill_is_pinned() {
    round_trip("audit_card.json", &CardFile::of(&process_card()));
}

#[test]
fn the_confirmed_card_is_pinned() {
    round_trip(
        "audit_confirmed_card.json",
        &ConfirmedCard {
            schema_version: VERSION.into(),
            kind: CONFIRMED_CARD_KIND.into(),
            card: process_card(),
        },
    );
}

#[test]
fn the_map_and_its_page_are_pinned() {
    round_trip("audit_map.json", &map());
    pinned(
        "map.html",
        crate::commands::map_page(&map(), None, 730.0, &[], 420).as_bytes(),
    );
}

#[test]
fn the_settle_queue_is_pinned() {
    round_trip(
        "audit_settle_queue.json",
        &SettleQueue {
            schema_version: VERSION.into(),
            kind: QUEUE_KIND.into(),
            labelling_id: "01JLABEL00000000000000000".into(),
            process_key: "prompt:invoice-extract".into(),
            pass: PassArg::First,
            role: Some("accounts payable clerk".into()),
            cases: vec![QueueCase {
                case_id: "c0001".into(),
                input: json!({"messages": [{"role": "user", "content": "Invoice 4711"}]}),
                options: vec![json!({"total": "12.00"}), json!({"total": "21.00"})],
                choice: Some(0),
                own_answer: None,
            }],
        },
    );
}

#[test]
fn the_deletion_record_is_pinned() {
    round_trip(
        "audit_deletion_record.json",
        &DeletionRecord {
            schema_version: VERSION.into(),
            kind: DELETION_KIND.into(),
            audit: "Fixture audit".into(),
            key_source: KeySource::File,
            started_at: AT.into(),
            finished_at: Some("2026-12-05T12:00:01Z".into()),
            deleted: vec![Deleted {
                path: "store.db".into(),
                bytes: 413_696,
                method: Method::OverwrittenThenRemoved,
                verified: true,
            }],
            planned: Vec::new(),
            kept: vec![Kept {
                path: "cards/doc-type-classify-1a2b3c4d5e6f708192a3b4c5d6e7f809.json".into(),
                bytes: 1024,
                sha256: "0".repeat(64),
            }],
            left_in_place: vec![Left {
                path: "notes.txt".into(),
                bytes: 12,
            }],
            all_verified: true,
        },
    );
}

#[test]
fn the_settings_file_is_pinned() {
    let mut config = AuditConfig::new(
        "Fixture audit",
        30,
        Privacy::Strict,
        Content::Redacted,
        DEFAULT_REGION,
    );
    config.window_end = Some("2026-11-30T00:00:00Z".into());
    config.sources.push(SourceEntry {
        kind: "otel".into(),
        path: Some("exports/otel".into()),
        consent: true,
        ..SourceEntry::default()
    });
    let text = format!(
        "{}{}",
        header(
            cledion_engine::CONSENT_TEXT,
            cledion_engine::FILE_CONSENT_TEXT
        ),
        toml::to_string(&config).unwrap()
    );
    pinned("audit.toml", text.as_bytes());
    let back: AuditConfig =
        toml::from_str(&std::fs::read_to_string(dir().join("audit.toml")).unwrap()).unwrap();
    back.check().unwrap();
    assert_eq!(back, config);
}
