//! Test sets: cut the newest weeks of a process's real cases into a frozen set and export it
//! with its hash. The export folder is the only thing that leaves.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use cledion_crypto::MasterKey;
use cledion_datasets::answers::CardOutputField;
use cledion_datasets::testset::{self, CardSnapshot, Counts, CutSummary, SetMeta, TestSetError};
use cledion_db::{CaseTrace, NewTestSet, TestSetRow};
use cledion_redact::Fakes;
use serde::Serialize;
use serde_json::Value;

use crate::{Engine, EngineError, Result};

/// What a set would be, before it is frozen, and whether it may be.
#[derive(Debug, Clone, Serialize)]
pub struct TestSetPlan {
    pub cut: CutSummary,
    /// Why the set cannot be frozen yet: `CARD_NOT_CONFIRMED`, `DATA_RESTRICTED` or
    /// `TEST_SET_TOO_SMALL`; `None` when it can.
    pub blocked: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TestSetSummary {
    pub id: String,
    pub version: i64,
    pub cutoff_at: String,
    pub newest_at: String,
    pub window_weeks: i64,
    pub case_count: i64,
    pub cases_sha256: String,
    pub canary: String,
    pub counts: Counts,
    pub export_path: Option<String>,
    pub created_at: String,
}

fn summary_of(row: &TestSetRow) -> TestSetSummary {
    let m: Option<testset::Manifest> = serde_json::from_str(&row.manifest).ok();
    TestSetSummary {
        id: row.id.clone(),
        version: row.version,
        cutoff_at: row.cutoff_at.clone(),
        newest_at: m.as_ref().map(|m| m.newest_at.clone()).unwrap_or_default(),
        window_weeks: row.window_weeks,
        case_count: row.case_count,
        cases_sha256: row.cases_sha256.clone(),
        canary: m.as_ref().map(|m| m.canary.clone()).unwrap_or_default(),
        counts: m.map(|m| m.counts).unwrap_or_default(),
        export_path: row.export_path.clone(),
        created_at: row.created_at.clone(),
    }
}

/// The key names a set's folder and stands in its manifest, which leave the device: a key an
/// earlier version stored with a secret in it is refused, never written.
fn no_secret_in(process_key: &str) -> Result<()> {
    let standard = cledion_redact::PrivacyLevel::Standard;
    if cledion_redact::redact_text(process_key, standard).text == process_key {
        return Ok(());
    }
    Err(EngineError::refused(
        "PROCESS_KEY_SECRET",
        "the process key holds a secret an earlier version did not redact: read the source into \
         a new audit folder to freeze it",
    ))
}
/// Redacts one trace's input, tools and output again, and its model, provider and prompt
/// version, with the rules `read` applies now: a store an earlier version filled may hold a
/// secret its rules missed, and a frozen set leaves the device. A field stays as stored when
/// nothing in it is found.
fn redact_trace(t: &mut CaseTrace, level: cledion_redact::PrivacyLevel) {
    for field in [&mut t.model, &mut t.provider, &mut t.prompt_version] {
        if let Some(text) = field.as_deref() {
            let r = cledion_redact::redact_text(text, level);
            if !r.counts.is_empty() {
                *field = Some(r.text);
            }
        }
    }
    for field in [&mut t.input_json, &mut t.tools_json, &mut t.output_json] {
        let Some(text) = field.as_deref() else {
            continue;
        };
        let redacted = match serde_json::from_str::<Value>(text.trim()) {
            Ok(mut value) => {
                if cledion_redact::redact_json(&mut value, level).is_empty() {
                    continue;
                }
                value.to_string()
            }
            Err(_) => {
                let r = cledion_redact::redact_text(text, level);
                if r.counts.is_empty() {
                    continue;
                }
                r.text
            }
        };
        *field = Some(redacted);
    }
}
/// Replaces the email addresses, phone numbers and names in one trace's input, tools and
/// output with their fakes. A field stays as stored when nothing in the trace is replaced.
fn pseudonymise_trace(t: &mut CaseTrace, fakes: &mut Fakes<'_>) -> usize {
    let mut fields = [&mut t.input_json, &mut t.tools_json, &mut t.output_json];
    let mut values: [(Value, bool); 3] = [0, 1, 2].map(|i| match fields[i].as_deref() {
        None => (Value::Null, false),
        Some(text) => match serde_json::from_str::<Value>(text.trim()) {
            Ok(v) => (v, true),
            Err(_) => (Value::String(text.to_string()), false),
        },
    });
    let [(input, _), (tools, _), (output, _)] = &mut values;
    let replaced = cledion_redact::pseudonymise_case(input, tools, output, fakes);
    if replaced > 0 {
        for (field, (value, json)) in fields.iter_mut().zip(values) {
            if field.is_none() {
                continue;
            }
            **field = Some(match value {
                Value::String(text) if !json => text,
                other => other.to_string(),
            });
        }
    }
    replaced
}

/// What a set takes from the confirmed card.
struct CardFacts {
    snapshot: CardSnapshot,
    fields: Vec<CardOutputField>,
    by_user: bool,
}

/// Why there is no card to build a set on.
#[derive(Debug, Clone, Copy)]
enum NoCard {
    NotConfirmed,
    DataRestricted,
}

impl NoCard {
    fn code(self) -> &'static str {
        match self {
            NoCard::NotConfirmed => "CARD_NOT_CONFIRMED",
            NoCard::DataRestricted => "DATA_RESTRICTED",
        }
    }

    fn refusal(self) -> EngineError {
        let message = match self {
            NoCard::NotConfirmed => "confirm the process card first",
            NoCard::DataRestricted => "the card says these traces may not be used",
        };
        EngineError::refused(self.code(), message)
    }
}

impl Engine {
    /// The confirmed card's facts, or why there is none to build on.
    fn card_facts(&self, process_key: &str) -> Result<std::result::Result<CardFacts, NoCard>> {
        let Some(card) = self.db.process_card(process_key)? else {
            return Ok(Err(NoCard::NotConfirmed));
        };
        if card.status != "confirmed" {
            return Ok(Err(NoCard::NotConfirmed));
        }
        if card.data_rights == "restricted" {
            return Ok(Err(NoCard::DataRestricted));
        }
        Ok(Ok(CardFacts {
            fields: card
                .output_fields
                .iter()
                .map(|f| CardOutputField {
                    name: f.name.clone(),
                    kind: f.kind.clone(),
                    path: f.path.clone(),
                    item: f.item.clone(),
                    key: f.key,
                })
                .collect(),
            by_user: card.users_are_subjects,
            snapshot: CardSnapshot {
                task: card.task,
                output_kind: card.output_kind,
                error_cost: card.error_cost,
                labelers: card.labelers,
                data_rights: card.data_rights,
                confirmed_at: card.confirmed_at,
            },
        }))
    }

    /// Where a new set would be cut. `weeks` overrides the automatic window.
    pub fn plan_test_set(&self, process_key: &str, weeks: Option<u32>) -> Result<TestSetPlan> {
        no_secret_in(process_key)?;
        let traces = self.db.process_traces(process_key)?;
        let card = self.card_facts(process_key)?;
        let by_user = card.as_ref().is_ok_and(|c| c.by_user);
        let cut = testset::cut(&traces, weeks, by_user)?;
        let blocked = match card {
            Err(no) => Some(no.code().to_string()),
            Ok(_) if !cut.summary.enough => Some(TestSetError::TooSmall.code().to_string()),
            Ok(_) => None,
        };
        Ok(TestSetPlan {
            cut: cut.summary,
            blocked,
        })
    }

    /// The process's sets, newest version first.
    pub fn test_sets(&self, process_key: &str) -> Result<Vec<TestSetSummary>> {
        Ok(self
            .db
            .test_sets(process_key)?
            .iter()
            .map(summary_of)
            .collect())
    }

    /// The process's frozen set whose `cases.jsonl` has the hash `sha` and whose version is the
    /// returned file's, when its case count is the file's too. Two versions can hold the same
    /// cases, so the hash alone does not name a set. `codes` are the caller's codes for no set
    /// with that hash and for a version or a case count that differs.
    pub(crate) fn frozen_set(
        &self,
        process_key: &str,
        sha: &str,
        version: Option<i64>,
        cases: Option<i64>,
        codes: (&'static str, &'static str),
    ) -> Result<TestSetRow> {
        let mismatch = || {
            EngineError::refused(
                codes.1,
                "the file's version or case count differs from the frozen set",
            )
        };
        let same_cases: Vec<TestSetRow> = self
            .db
            .test_sets(process_key)?
            .into_iter()
            .filter(|s| s.cases_sha256 == sha)
            .collect();
        if same_cases.is_empty() {
            return Err(EngineError::refused(
                codes.0,
                "no frozen test set of this process has that hash",
            ));
        }
        let set = same_cases
            .into_iter()
            .find(|s| Some(s.version) == version)
            .ok_or_else(mismatch)?;
        if Some(set.case_count) != cases {
            return Err(mismatch());
        }
        Ok(set)
    }

    pub fn test_set(&self, id: &str) -> Result<TestSetRow> {
        self.db
            .test_set(id)?
            .ok_or_else(|| EngineError::refused("NO_SUCH_TEST_SET", "that test set is gone"))
    }

    /// Replaces the personal data of the traces whose ids are `cases` with fakes keyed by the
    /// store's key, whatever its privacy level, so that no email address, phone number or name
    /// found by the rules of [`cledion_redact::names`] leaves in a test set. Those traces share
    /// one table of fakes, so two originals get different fakes as far as its pools allow (best
    /// effort: a fake is no unique identifier), and no trace outside them changes a fake.
    /// Returns how many values were replaced.
    fn pseudonymise(&self, traces: &mut [CaseTrace], cases: &HashSet<&str>) -> usize {
        let key = MasterKey::from_bytes(*self.fake_key);
        let hash = |tagged: &str| *key.subkey(tagged);
        let mut fakes = Fakes::new(&hash);
        traces
            .iter_mut()
            .filter(|t| cases.contains(t.id.as_str()))
            .map(|t| pseudonymise_trace(t, &mut fakes))
            .sum()
    }

    /// Cuts and stores a new version of the process's set, the personal data of its cases
    /// replaced by fakes before its lines are hashed. It never changes afterwards.
    pub fn freeze_test_set(&self, process_key: &str, weeks: Option<u32>) -> Result<TestSetSummary> {
        no_secret_in(process_key)?;
        let card = self.card_facts(process_key)?.map_err(NoCard::refusal)?;

        let mut traces = self.db.process_traces(process_key)?;
        let level = self.privacy()?;
        for t in &mut traces {
            redact_trace(t, level);
        }
        let cut = testset::cut(&traces, weeks, card.by_user)?;
        let version = self.db.next_test_set_version(process_key)?;
        let (id, created_at) = cledion_db::new_test_set_id();
        let label = cledion_traces::process_label(process_key);
        let meta = || SetMeta {
            test_set_id: &id,
            process_key,
            process_label: &label,
            version: version as u32,
            created_at: &created_at,
            card: card.snapshot.clone(),
            card_fields: card.fields.clone(),
            by_user: card.by_user,
        };
        // The cut names its cases only through a built set: a first build in memory finds them,
        // so only they are pseudonymised, and the second build is the one stored.
        let selected = testset::build(&traces, &cut, meta())?;
        let cases: HashSet<&str> = selected.cases.iter().map(|(id, _)| id.as_str()).collect();
        let pseudonymised = self.pseudonymise(&mut traces, &cases);
        let built = testset::build(&traces, &cut, meta())?;
        let row = self.db.insert_test_set(&NewTestSet {
            id: &id,
            process_key,
            version,
            cutoff_at: &built.manifest.cutoff_at,
            window_weeks: i64::from(built.manifest.window_weeks),
            cases_sha256: &built.manifest.cases_sha256,
            manifest: &built.manifest_text,
            created_at: &created_at,
            cases: built.cases,
        })?;
        tracing::info!(
            target: "cledion::testsets",
            version,
            cases = row.case_count,
            weeks = row.window_weeks,
            pseudonymised,
            "test set frozen"
        );
        Ok(summary_of(&row))
    }

    /// Writes `cases.jsonl` and `manifest.json` into `<dir>/<process>-test-set-v<N>/` and
    /// returns that folder. Writing the same set again produces the same bytes.
    pub fn export_test_set(&self, test_set_id: &str, dir: &Path) -> Result<PathBuf> {
        let row = self.test_set(test_set_id)?;
        let lines = self.db.test_case_lines(&row.id)?;
        let files = testset::files_for(&lines, &row.cases_sha256, &row.manifest)?;
        let cannot = |_| EngineError::refused("EXPORT_WRITE", "the folder cannot be written");
        let folder = std::path::absolute(dir.join(testset::folder_name(
            &cledion_traces::process_label(&row.process_key),
            row.version as u32,
        )))
        .map_err(cannot)?;
        crate::files::publish_folder(&folder, &files)?;
        self.db
            .set_test_set_export_path(&row.id, &folder.to_string_lossy())?;
        tracing::info!(target: "cledion::testsets", version = row.version, "test set exported");
        Ok(folder)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::{Path, PathBuf};

    use cledion_datasets::testset;
    use serde_json::{json, Value};

    use crate::Engine;

    pub(crate) const INVOICES: &str = "prompt:invoice-extract";
    const GOLDEN_1_1: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/golden/1.1");

    /// An engine whose store holds the golden 1.1 exchange's frozen set.
    pub(crate) fn engine_with_golden_set(dir: &Path) -> Engine {
        let engine = Engine::open(
            &dir.join("store.db"),
            &"12".repeat(32),
            crate::http_client().unwrap(),
            crate::StoredContent::Redacted,
        )
        .unwrap();
        engine.ensure_workspace("Fixture audit").unwrap();
        let golden = Path::new(GOLDEN_1_1);
        let manifest = std::fs::read_to_string(golden.join("manifest.json")).unwrap();
        let m: Value = serde_json::from_str(&manifest).unwrap();
        let cases = std::fs::read_to_string(golden.join("cases.jsonl"))
            .unwrap()
            .lines()
            .map(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                (v["id"].as_str().unwrap().to_string(), l.to_string())
            })
            .collect();
        engine
            .db()
            .insert_test_set(&cledion_db::NewTestSet {
                id: m["test_set_id"].as_str().unwrap(),
                process_key: INVOICES,
                version: m["version"].as_i64().unwrap(),
                cutoff_at: m["cutoff_at"].as_str().unwrap(),
                window_weeks: m["window_weeks"].as_i64().unwrap(),
                cases_sha256: m["cases_sha256"].as_str().unwrap(),
                manifest: &manifest,
                created_at: m["created_at"].as_str().unwrap(),
                cases,
            })
            .unwrap();
        engine
    }

    /// The golden predictions header and lines in `dir/name`, the header changed by `edit`.
    pub(crate) fn answers(dir: &Path, name: &str, edit: impl FnOnce(&mut Value)) -> PathBuf {
        let folder = dir.join(name);
        std::fs::create_dir_all(&folder).unwrap();
        let golden = Path::new(GOLDEN_1_1);
        let mut head: Value =
            serde_json::from_slice(&std::fs::read(golden.join("predictions.json")).unwrap())
                .unwrap();
        edit(&mut head);
        std::fs::write(folder.join("predictions.json"), head.to_string()).unwrap();
        std::fs::copy(
            golden.join("predictions.jsonl"),
            folder.join("predictions.jsonl"),
        )
        .unwrap();
        folder
    }

    fn verdict(dir: &Path, name: &str, edit: impl FnOnce(&mut Value)) -> PathBuf {
        let mut v: Value = serde_json::from_slice(
            &std::fs::read(Path::new(GOLDEN_1_1).join("verdict.json")).unwrap(),
        )
        .unwrap();
        edit(&mut v);
        let file = dir.join(name);
        std::fs::write(&file, v.to_string()).unwrap();
        file
    }

    #[test]
    fn a_returned_file_must_name_a_frozen_set_by_its_hash_version_and_size() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_golden_set(dir.path());
        let other_sha = json!("0".repeat(64));

        let code = |r: crate::Result<crate::LabellingView>| r.unwrap_err().code();
        let unknown = answers(dir.path(), "unknown", |h| {
            h["test_set"]["cases_sha256"] = other_sha.clone()
        });
        assert_eq!(
            code(engine.import_predictions(INVOICES, &unknown)),
            "PREDICTIONS_NO_TEST_SET"
        );
        let older = answers(dir.path(), "older", |h| h["test_set"]["version"] = json!(2));
        assert_eq!(
            code(engine.import_predictions(INVOICES, &older)),
            "PREDICTIONS_TEST_SET_MISMATCH"
        );
        let smaller = answers(dir.path(), "smaller", |h| {
            h["test_set"]["cases"] = json!(21)
        });
        assert_eq!(
            code(engine.import_predictions(INVOICES, &smaller)),
            "PREDICTIONS_TEST_SET_MISMATCH"
        );

        let code = |r: crate::Result<crate::VerdictView>| r.unwrap_err().code();
        let unknown = verdict(dir.path(), "unknown.json", |v| {
            v["test_set"]["cases_sha256"] = other_sha.clone()
        });
        assert_eq!(
            code(engine.import_verdict(INVOICES, &unknown)),
            "VERDICT_NO_TEST_SET"
        );
        let older = verdict(dir.path(), "older.json", |v| {
            v["test_set"]["version"] = json!(2)
        });
        assert_eq!(
            code(engine.import_verdict(INVOICES, &older)),
            "VERDICT_TEST_SET_MISMATCH"
        );
    }

    #[test]
    fn an_export_replaces_the_folder_whole_and_records_the_path_it_returns() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_golden_set(dir.path());
        let set = engine.db().test_sets(INVOICES).unwrap().remove(0);
        let out = dir.path().join("out");
        let folder = engine.export_test_set(&set.id, &out).unwrap();
        std::fs::write(folder.join("stale.jsonl"), b"from an older export").unwrap();
        let again = engine.export_test_set(&set.id, &out).unwrap();
        assert_eq!(again, folder);
        assert!(folder.is_absolute());
        assert!(
            !folder.join("stale.jsonl").exists(),
            "no file of the old export is left"
        );
        assert_eq!(
            engine.test_set(&set.id).unwrap().export_path.as_deref(),
            Some(folder.to_string_lossy().as_ref())
        );
        let beside: Vec<_> = std::fs::read_dir(&out)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(beside.len(), 1, "no staging folder is left beside it");
    }

    #[test]
    fn a_returned_file_names_its_version_when_two_versions_hold_the_same_cases() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_golden_set(dir.path());
        let first = engine.db().test_sets(INVOICES).unwrap().remove(0);
        let lines = engine.db().test_case_lines(&first.id).unwrap();
        let cases = lines
            .iter()
            .map(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                (v["id"].as_str().unwrap().to_string(), l.clone())
            })
            .collect();
        let (id, created_at) = cledion_db::new_test_set_id();
        engine
            .db()
            .insert_test_set(&cledion_db::NewTestSet {
                id: &id,
                process_key: INVOICES,
                version: 2,
                cutoff_at: &first.cutoff_at,
                window_weeks: first.window_weeks,
                cases_sha256: &first.cases_sha256,
                manifest: &first.manifest,
                created_at: &created_at,
                cases,
            })
            .unwrap();

        let v1 = answers(dir.path(), "v1", |_| {});
        let view = engine.import_predictions(INVOICES, &v1).unwrap();
        assert_eq!((view.test_set_id, view.test_set_version), (first.id, 1));
        let v3 = answers(dir.path(), "v3", |h| h["test_set"]["version"] = json!(3));
        assert_eq!(
            engine.import_predictions(INVOICES, &v3).unwrap_err().code(),
            "PREDICTIONS_TEST_SET_MISMATCH"
        );
    }

    const PEOPLE: &str = "prompt:people-desk";
    const FILLER: &[&str] = &[
        "parcel", "copper", "flange", "gasket", "bracket", "valve", "sensor", "cable", "spring",
        "hinge", "bearing", "rotor", "filter", "nozzle", "clamp", "washer", "bolt", "panel",
        "relay", "socket", "switch", "lever", "pulley", "chain", "gear", "shaft", "seal", "tube",
        "frame", "plate", "rivet", "spacer", "bushing", "coupling", "housing", "cover", "mount",
        "rail", "fitting", "sleeve",
    ];

    fn filler(seed: u64) -> String {
        let mut x = seed.wrapping_mul(6_364_136_223_846_793_005) ^ 0x9e37_79b9;
        (0..24)
            .map(|_| {
                x = x
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                FILLER[((x >> 33) % FILLER.len() as u64) as usize]
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn row(i: usize, user: &str, output: &Value) -> cledion_traces::TraceRow {
        cledion_traces::TraceRow {
            external_trace_id: format!("{:032x}", 0x5000 + i),
            external_span_id: format!("{:016x}", 0xb000 + i),
            process_key: Some(PEOPLE.into()),
            prompt_name: Some("people-desk".into()),
            prompt_version: Some("1".into()),
            span_name: None,
            provider: Some("anthropic".into()),
            model: Some("claude-sonnet-5-5".into()),
            system_text: None,
            input_json: Some(
                json!({"messages": [
                    {"role": "system", "content": "Answer the desk's request as JSON."},
                    {"role": "user", "content": user}
                ]})
                .to_string(),
            ),
            tools_json: None,
            output_json: Some(output.to_string()),
            tokens_in: Some(500),
            cache_read_tokens: None,
            cache_write_tokens: None,
            tokens_out: Some(40),
            cost_usd: None,
            latency_ms: Some(700),
            is_error: false,
            split_group: None,
            user_group: None,
            session_group: None,
            redaction_count: 0,
            started_at: format!("2026-11-23T{:02}:{:02}:00Z", 8 + i / 60, i % 60),
        }
    }

    /// An engine whose standard store holds 320 cases of one process under a confirmed card:
    /// the `planted` (user text, answer) cases first, synthetic filler after them. Each answer
    /// carries `total` and `customer_email`, the card's output fields.
    fn engine_with_cases(dir: &Path, planted: &[(&str, Value)]) -> Engine {
        let engine = Engine::open(
            &dir.join("store.db"),
            &"56".repeat(32),
            crate::http_client().unwrap(),
            crate::StoredContent::Redacted,
        )
        .unwrap();
        engine.ensure_workspace("Desk audit").unwrap();
        let workspace = engine.db().settings().unwrap().active_workspace_id;
        let source = engine
            .db()
            .insert_trace_source(&cledion_db::NewTraceSource {
                workspace_id: workspace.as_deref(),
                kind: "otel",
                name: "export",
                base_url: None,
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        let mut rows: Vec<cledion_traces::TraceRow> = planted
            .iter()
            .enumerate()
            .map(|(i, (user, answer))| row(i, user, answer))
            .collect();
        for i in planted.len()..320 {
            let answer = json!({"total": 1000 + i, "customer_email": null});
            rows.push(row(i, &format!("Order {i}: {}", filler(i as u64)), &answer));
        }
        engine
            .db()
            .insert_traces(
                &source,
                &rows,
                cledion_db::StoredContent::Redacted,
                &cledion_db::Writer {
                    read_id: None,
                    fingerprint: &|t: &str| engine.fingerprint(t),
                },
            )
            .unwrap();
        engine.new_card(PEOPLE).unwrap();
        let field = |name: &str, kind: &str| cledion_db::CardField {
            name: name.into(),
            kind: kind.into(),
            required: true,
            description: String::new(),
            path: None,
            item: None,
            key: false,
        };
        engine
            .save_card(
                PEOPLE,
                &cledion_db::CardPatch {
                    task: "Answer the desk's request".into(),
                    input_kind: "text".into(),
                    output_kind: "json".into(),
                    input_fields: Vec::new(),
                    output_fields: vec![field("total", "number"), field("customer_email", "text")],
                    rules: Vec::new(),
                    error_cost: Some("high".into()),
                    error_cost_note: String::new(),
                    labelers: "support desk".into(),
                    data_rights: "allowed".into(),
                    data_rights_note: "Synthetic test data.".into(),
                    users_are_subjects: false,
                    open_questions: Vec::new(),
                },
            )
            .unwrap();
        engine.confirm_card(PEOPLE).unwrap();
        engine
    }

    /// The stored lines of a frozen set.
    fn lines_of(engine: &Engine, id: &str) -> Vec<String> {
        engine.db().test_case_lines(id).unwrap()
    }

    /// The line whose answer's total is `total`.
    fn case(lines: &[String], total: u64) -> Value {
        lines
            .iter()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .find(|v| v["reference"]["output"]["total"] == json!(total))
            .unwrap()
    }

    fn user_text(case: &Value) -> &str {
        case["input"]["messages"][1]["content"].as_str().unwrap()
    }

    #[test]
    fn a_standard_stores_email_and_phone_never_appear_in_the_exported_set() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_cases(
            dir.path(),
            &[(
                "Update the customer: mail jane.roe@example.com or call +44 20 7946 0123.",
                json!({"total": 1, "customer_email": "jane.roe@example.com"}),
            )],
        );
        assert_eq!(
            engine.privacy().unwrap(),
            cledion_redact::PrivacyLevel::Standard
        );
        let set = engine.freeze_test_set(PEOPLE, None).unwrap();
        let folder = engine
            .export_test_set(&set.id, &dir.path().join("out"))
            .unwrap();
        for name in ["cases.jsonl", "manifest.json"] {
            let text = std::fs::read_to_string(folder.join(name)).unwrap();
            assert!(!text.contains("jane.roe@example.com"), "{name}");
            assert!(!text.contains("20 7946 0123"), "{name}");
        }
        let lines = lines_of(&engine, &set.id);
        let user = user_text(&case(&lines, 1)).to_string();
        let spans = cledion_redact::find_personal(&user);
        assert_eq!(
            spans.len(),
            2,
            "both fakes still read as an email and a phone: {user}"
        );
    }

    #[test]
    fn an_exact_copy_of_a_pseudonymised_email_still_scores_as_correct() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_cases(
            dir.path(),
            &[(
                "Please file the request from jane.roe@example.com under order 1.",
                json!({"total": 1, "customer_email": "jane.roe@example.com"}),
            )],
        );
        let set = engine.freeze_test_set(PEOPLE, None).unwrap();
        let line = case(&lines_of(&engine, &set.id), 1);
        let user = user_text(&line);
        let span = cledion_redact::find_personal(user)[0];
        let copied = &user[span.start..span.end];
        assert_ne!(copied, "jane.roe@example.com");
        let answer = json!({"total": 1, "customer_email": copied});
        let manifest: testset::Manifest =
            serde_json::from_str(&set_manifest(&engine, &set.id)).unwrap();
        let email = manifest
            .output_fields
            .iter()
            .find(|f| f.name == "customer_email")
            .unwrap();
        for field in &manifest.output_fields {
            assert_eq!(
                answer.pointer(&field.path),
                line["reference"]["output"].pointer(&field.path),
                "{}",
                field.name
            );
        }
        assert_eq!(answer.pointer(&email.path), Some(&json!(copied)));
    }

    fn set_manifest(engine: &Engine, id: &str) -> String {
        engine.test_set(id).unwrap().manifest
    }

    const BY_EACH_RULE: [(&str, &str, &str); 10] = [
        (
            "key, English",
            "Order 2 was placed by John Doe.",
            "John Doe",
        ),
        (
            "key, German",
            r#"Bitte anlegen: {"vorname": "Erika", "nachname": "Mustermann"}"#,
            "Erika Mustermann",
        ),
        (
            "salutation, English",
            "Dear Jane Roe, your order 4 has shipped.",
            "Jane Roe",
        ),
        (
            "salutation, German",
            "Liebe Lena Beispiel, Bestellung 5 ist unterwegs.",
            "Lena Beispiel",
        ),
        ("title, English", "Mr Fictus asked about order 6.", "Fictus"),
        (
            "title, German",
            "Frau Exempel fragt nach Bestellung 7.",
            "Exempel",
        ),
        (
            "signature, English",
            "Order 8 is late.\n\nBest regards,\nPaul Platzhalter",
            "Paul Platzhalter",
        ),
        (
            "signature, German",
            "Bestellung 9 fehlt.\n\nViele Grüße\nKlara Fiktiv",
            "Klara Fiktiv",
        ),
        (
            "repetition, English",
            "Dear Max Probe, the parcel for order 10 left today.",
            "Max Probe",
        ),
        (
            "repetition, German",
            "Hallo, Herr Muster wartet auf Bestellung 11.",
            "Muster",
        ),
    ];

    #[test]
    fn a_name_found_by_each_rule_in_english_and_german_never_leaves() {
        let dir = tempfile::tempdir().unwrap();
        let planted: Vec<(&str, Value)> = BY_EACH_RULE
            .iter()
            .enumerate()
            .map(|(i, (rule, user, name))| {
                let mut answer = json!({"total": i + 2, "customer_email": null});
                if rule.starts_with("key, English") {
                    answer["customer_name"] = json!(name);
                }
                if rule.starts_with("repetition") {
                    answer["noted_for"] = json!(format!("Parcel held for {name}"));
                }
                (*user, answer)
            })
            .collect();
        let engine = engine_with_cases(dir.path(), &planted);
        let set = engine.freeze_test_set(PEOPLE, None).unwrap();
        let lines = lines_of(&engine, &set.id);
        let all = lines.join("\n");
        for (i, (rule, _, name)) in BY_EACH_RULE.iter().enumerate() {
            for word in name.split(' ') {
                assert!(!all.contains(word), "{rule}: {word} left");
            }
            let line = case(&lines, i as u64 + 2);
            assert_ne!(
                line["input"],
                case_input_of(&engine, i),
                "{rule}: the input did not change"
            );
        }
        for kept in [
            "Dear ",
            "Liebe ",
            "Mr ",
            "Frau ",
            "Best regards,",
            "Viele Grüße",
            "Herr ",
        ] {
            assert!(all.contains(kept), "{kept}");
        }
    }

    /// The `i`th planted case's input as stored, before any freeze.
    fn case_input_of(engine: &Engine, i: usize) -> Value {
        let trace = &engine.db().process_traces(PEOPLE).unwrap()[i];
        let line: Value =
            serde_json::from_str(&testset::case_line(trace, PEOPLE, 1, "json")).unwrap();
        line["input"].clone()
    }

    #[test]
    fn the_same_name_is_replaced_alike_in_input_and_reference_and_in_two_cases() {
        let dir = tempfile::tempdir().unwrap();
        let answer = |total: u64| json!({"total": total, "customer_email": null, "customer_name": "Jane Roe"});
        let engine = engine_with_cases(
            dir.path(),
            &[
                ("Dear Jane Roe, order 1 has shipped.", answer(1)),
                ("Hi Jane Roe, order 2 is late.", answer(2)),
            ],
        );
        let set = engine.freeze_test_set(PEOPLE, None).unwrap();
        let lines = lines_of(&engine, &set.id);
        let (first, second) = (case(&lines, 1), case(&lines, 2));
        let fake = first["reference"]["output"]["customer_name"]
            .as_str()
            .unwrap();
        assert_ne!(fake, "Jane Roe");
        assert_eq!(fake.split(' ').count(), 2);
        assert_eq!(
            user_text(&first),
            format!("Dear {fake}, order 1 has shipped.")
        );
        assert_eq!(second["reference"]["output"]["customer_name"], json!(fake));
        assert_eq!(user_text(&second), format!("Hi {fake}, order 2 is late."));
    }

    #[test]
    fn a_second_freeze_of_the_same_cases_gives_the_same_lines_and_hash() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_cases(
            dir.path(),
            &[(
                "Dear Jane Roe, mail jane.roe@example.com about order 1.",
                json!({"total": 1, "customer_email": "jane.roe@example.com"}),
            )],
        );
        let first = engine.freeze_test_set(PEOPLE, None).unwrap();
        let second = engine.freeze_test_set(PEOPLE, None).unwrap();
        assert_eq!((first.version, second.version), (1, 2));
        let lines = lines_of(&engine, &first.id);
        assert_eq!(lines, lines_of(&engine, &second.id));
        assert_eq!(first.cases_sha256, second.cases_sha256);
        let all = lines.join("\n");
        assert!(!all.contains("jane.roe@example.com") && !all.contains("Jane Roe"));
    }

    #[test]
    fn a_graders_case_with_no_personal_data_stays_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_cases(
            dir.path(),
            &[(
                "Grade the answer to order 1: the total is 4346.58 EUR, invoice INV-00358.",
                json!({"total": 1, "customer_email": null, "pass": true, "score": 5}),
            )],
        );
        let stored = engine.db().process_traces(PEOPLE).unwrap().remove(0);
        let set = engine.freeze_test_set(PEOPLE, None).unwrap();
        let line = lines_of(&engine, &set.id)
            .into_iter()
            .find(|l| l.contains("Grade the answer"))
            .unwrap();
        let group: u32 = serde_json::from_str::<Value>(&line).unwrap()["group"]
            .as_str()
            .unwrap()[1..]
            .parse()
            .unwrap();
        assert_eq!(line, testset::case_line(&stored, PEOPLE, group, "json"));
    }

    #[test]
    fn a_bare_name_in_running_text_stays_the_stated_limit() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_cases(
            dir.path(),
            &[(
                "Please ask Nora Unfound about order 1.",
                json!({"total": 1, "customer_email": null}),
            )],
        );
        let set = engine.freeze_test_set(PEOPLE, None).unwrap();
        let line = case(&lines_of(&engine, &set.id), 1);
        assert_eq!(user_text(&line), "Please ask Nora Unfound about order 1.");
    }

    /// The exported `cases.jsonl` of a set frozen over `planted`.
    fn frozen_cases(planted: &[(&str, Value)]) -> String {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_cases(dir.path(), planted);
        let set = engine.freeze_test_set(PEOPLE, None).unwrap();
        let folder = engine
            .export_test_set(&set.id, &dir.path().join("out"))
            .unwrap();
        std::fs::read_to_string(folder.join("cases.jsonl")).unwrap()
    }

    fn assert_none_left(cases: &str, planted: &[&str]) {
        for word in planted {
            assert!(!cases.contains(word), "{word} left in cases.jsonl");
        }
    }

    #[test]
    fn a_signature_in_an_answer_held_as_json_text_or_after_a_closing_with_words_never_leaves() {
        let cases = frozen_cases(&[
            (
                "Draft the reply for order 1.",
                json!(
                    r#"{"total": 1, "customer_email": null, "reply": "Your order has shipped.\n\nKind regards,\nPaul Platzhalter"}"#
                ),
            ),
            (
                "Entwurf für Bestellung 2.",
                json!(
                    r#"{"total": 2, "customer_email": null, "antwort": "Das Paket ist unterwegs.\n\nMit freundlichen Grüßen\nKlara Fiktiv"}"#
                ),
            ),
            (
                "Please send order 3.\n\nThanks in advance,\nFrida Probe",
                json!({"total": 3, "customer_email": null}),
            ),
            (
                "Bitte Bestellung 4 schicken.\n\nViele Grüße aus Berlin\nGustav Probe",
                json!({"total": 4, "customer_email": null}),
            ),
        ]);
        assert_none_left(
            &cases,
            &[
                "Paul",
                "Platzhalter",
                "Klara",
                "Fiktiv",
                "Frida",
                "Gustav",
                "Probe",
            ],
        );
        assert!(cases.contains("Kind regards,") && cases.contains("Viele Grüße aus Berlin"));
    }

    #[test]
    fn a_value_under_a_person_key_never_leaves_whatever_its_shape() {
        let answer = |total: u64, key: &str, value: &str| {
            let mut answer = json!({"total": total, "customer_email": null});
            answer[key] = json!(value);
            answer
        };
        let cases = frozen_cases(&[
            ("Look up order 1.", answer(1, "customer_name", "Roe, Jane")),
            (
                "Look up order 2.",
                answer(2, "customer_name", "piet probst"),
            ),
            (
                "Look up order 3.",
                answer(3, "contact_name", "Quirin Testmann (Accounts)"),
            ),
            ("Look up order 4.", answer(4, "sender", "Rosa  Demo")),
        ]);
        assert_none_left(
            &cases,
            &[
                "Roe", "Jane", "piet", "probst", "Quirin", "Testmann", "Rosa", "Demo",
            ],
        );
    }

    #[test]
    fn a_value_under_each_new_person_key_never_leaves() {
        const KEYS: [&str; 15] = [
            "customer",
            "contact",
            "contact_person",
            "client",
            "client_name",
            "signer",
            "signatory",
            "signed_by",
            "author",
            "patient",
            "employee",
            "kontakt",
            "kundin",
            "mitarbeiter",
            "unterschrift",
        ];
        let planted: Vec<(&str, Value)> = KEYS
            .iter()
            .enumerate()
            .map(|(i, key)| {
                let mut answer = json!({"total": i + 1, "customer_email": null});
                answer[*key] = json!("Nora Fictus");
                ("Look up the order.", answer)
            })
            .collect();
        assert_none_left(&frozen_cases(&planted), &["Nora", "Fictus"]);
    }

    #[test]
    fn distinct_people_never_share_a_fake_no_member_is_lost_and_a_second_freeze_is_the_same() {
        let names: Vec<String> = (0..41)
            .map(|i| {
                let letter = char::from(b'a' + (i % 26) as u8);
                format!("Name{letter}x{}", "q".repeat(i / 26))
            })
            .collect();
        let votes: serde_json::Map<String, Value> = names
            .iter()
            .enumerate()
            .map(|(i, n)| (n.clone(), json!(i)))
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_cases(
            dir.path(),
            &[
                (
                    "Count the votes for order 1.",
                    json!({"total": 1, "customer_email": null, "name": names, "votes": votes}),
                ),
                (
                    "Dear Ana Baster, please forward order 2 to Ana Keberg.",
                    json!({"total": 2, "customer_email": null, "recipient": ["Ana Baster", "Ana Keberg"]}),
                ),
                (
                    "Dear Mats Platz, order 3 is late.",
                    json!({"total": 3, "customer_email": null}),
                ),
            ],
        );
        let first = engine.freeze_test_set(PEOPLE, None).unwrap();
        let lines = lines_of(&engine, &first.id);
        let output = |total: u64| case(&lines, total)["reference"]["output"].clone();
        let counted = output(1);
        let fakes: std::collections::BTreeSet<&str> = counted["name"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(fakes.len(), 41, "41 people, 41 fakes");
        let votes = counted["votes"].as_object().unwrap();
        assert_eq!(votes.len(), 41, "no vote lost");
        assert!(votes.keys().all(|k| fakes.contains(k.as_str())));
        let recipients = output(2)["recipient"].clone();
        assert_ne!(recipients[0], recipients[1], "{recipients}");
        let mats = user_text(&case(&lines, 3)).to_string();
        let mats: Vec<&str> = mats["Dear ".len()..].split([' ', ',']).take(2).collect();
        assert_ne!(mats[0], mats[1], "{mats:?}");

        let second = engine.freeze_test_set(PEOPLE, None).unwrap();
        assert_eq!(lines, lines_of(&engine, &second.id));
        assert_eq!(first.cases_sha256, second.cases_sha256);
    }

    #[test]
    fn traces_outside_the_window_never_change_the_frozen_set() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_cases(
            dir.path(),
            &[(
                "Dear Jane Roe, order 1 has shipped.",
                json!({"total": 1, "customer_email": null}),
            )],
        );
        let before = engine.freeze_test_set(PEOPLE, Some(1)).unwrap();

        let names: Vec<String> = (0..64u8)
            .map(|i| {
                let (a, b) = (char::from(b'a' + i / 26), char::from(b'a' + i % 26));
                format!("Dear X{a}{b} Y{a}{b},")
            })
            .collect();
        let mut old = row(
            900,
            &names.join(" "),
            &json!({"total": 9000, "customer_email": null}),
        );
        old.started_at = "2026-10-01T08:00:00Z".into();
        let workspace = engine.db().settings().unwrap().active_workspace_id;
        let source = engine
            .db()
            .insert_trace_source(&cledion_db::NewTraceSource {
                workspace_id: workspace.as_deref(),
                kind: "otel",
                name: "older export",
                base_url: None,
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        engine
            .db()
            .insert_traces(
                &source,
                &[old],
                cledion_db::StoredContent::Redacted,
                &cledion_db::Writer {
                    read_id: None,
                    fingerprint: &|t: &str| engine.fingerprint(t),
                },
            )
            .unwrap();
        let after = engine.freeze_test_set(PEOPLE, Some(1)).unwrap();

        assert_eq!(before.window_weeks, after.window_weeks);
        let lines = lines_of(&engine, &before.id);
        assert_eq!(lines, lines_of(&engine, &after.id));
        assert_eq!(before.cases_sha256, after.cases_sha256);
        assert!(!lines
            .join(
                "
"
            )
            .contains("Jane"));
    }

    /// Every text value the store at `path` holds, in any table.
    fn store_text(path: &Path, key_hex: &str) -> String {
        let store = rusqlite::Connection::open(path).unwrap();
        let db_key = crate::master_key(key_hex).unwrap().db_key_hex();
        store
            .execute_batch(&format!("PRAGMA key = \"x'{}'\";", db_key.as_str()))
            .unwrap();
        let tables: Vec<String> = store
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        let mut out = String::new();
        for table in tables {
            let mut stmt = store
                .prepare(&format!("SELECT * FROM \"{table}\""))
                .unwrap();
            let columns = stmt.column_count();
            let mut rows = stmt.query([]).unwrap();
            while let Some(r) = rows.next().unwrap() {
                for i in 0..columns {
                    if let rusqlite::types::Value::Text(t) =
                        r.get::<_, rusqlite::types::Value>(i).unwrap()
                    {
                        out.push_str(&t);
                        out.push('\n');
                    }
                }
            }
        }
        out
    }

    #[test]
    fn imported_answers_are_stored_redacted() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_golden_set(dir.path());
        let secret = ["sk_live_", &"Ab3Cd4Ef5".repeat(4)].concat();
        let folder = answers(dir.path(), "job", |_| {});
        // the first answer echoes a key, as a process whose instructions hold one may
        let body = std::fs::read_to_string(folder.join("predictions.jsonl")).unwrap();
        let mut lines: Vec<String> = body.lines().map(str::to_string).collect();
        let mut first: Value = serde_json::from_str(&lines[0]).unwrap();
        first["answer"]["vendor"] = json!(format!("Example Supplier A, paid with {secret}"));
        lines[0] = first.to_string();
        let body = format!("{}\n", lines.join("\n"));
        std::fs::write(folder.join("predictions.jsonl"), &body).unwrap();
        let mut head: Value =
            serde_json::from_slice(&std::fs::read(folder.join("predictions.json")).unwrap())
                .unwrap();
        for f in head["files"].as_array_mut().unwrap() {
            if f["name"] == "predictions.jsonl" {
                f["sha256"] = json!(cledion_audit::sha_hex(body.as_bytes()));
                f["bytes"] = json!(body.len());
            }
        }
        std::fs::write(folder.join("predictions.json"), head.to_string()).unwrap();

        engine.import_predictions(INVOICES, &folder).unwrap();
        let stored = store_text(&dir.path().join("store.db"), &"12".repeat(32));
        assert!(
            stored.contains("Example Supplier A, paid with"),
            "the answer is stored"
        );
        assert!(!stored.contains(&secret), "the key is stored in clear");
    }
}
