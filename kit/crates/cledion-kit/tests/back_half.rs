//! What comes back after the measuring job, on the golden exchange folder 1.1: answers, the job's
//! deletion record, settling, the verdict and close.

mod support;

use std::path::{Path, PathBuf};

use cledion_engine::Engine;
use cledion_kit::quoted;
use serde_json::{json, Value};

use support::{
    assert_files_codes_lowercase, entries, fill_card, insert_golden_set, job_out, open_engine,
    settle_file, slug, Audit, GOLDEN_1_1,
};

const INVOICES: &str = "prompt:invoice-extract";
const KEY: &str = "5d0c3b1a29f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170615f";

fn invoices() -> String {
    slug("invoice-extract", INVOICES)
}

fn open_store(audit: &Audit) -> Engine {
    open_engine(audit, KEY, "Back audit")
}

fn new_audit(dir: &Path) -> Audit {
    let audit = Audit::with_key(&dir.join("audit"), KEY);
    audit.ok(&["init", "--name", "Back audit"]);
    audit
}

/// An audit whose store holds the golden 1.1 frozen set, as if it had been frozen here.
fn audit_with_golden_set(dir: &Path) -> Audit {
    let audit = new_audit(dir);
    insert_golden_set(&open_store(&audit), INVOICES);
    audit
}

/// A measuring job's deletion record, in the measuring job's shape (`DeletionRecord` 1.0.0).
fn job_record(dir: &Path, job_id: &str) -> PathBuf {
    let path = dir.join(format!("deletion-record-{job_id}.json"));
    let record = json!({
        "schema_version": "1.0.0",
        "kind": "cledion.deletion_record",
        "job_id": job_id,
        "deleted": [{"path": "/scratch/cases.jsonl", "verified": true}],
        "all_verified": true,
    });
    std::fs::write(&path, serde_json::to_vec_pretty(&record).unwrap()).unwrap();
    path
}

fn import(from: &Path, record: Option<&Path>) -> Vec<String> {
    let mut args = vec![
        "answers".to_string(),
        "import".into(),
        "--process".into(),
        INVOICES.into(),
        "--from".into(),
        from.to_str().unwrap().into(),
    ];
    if let Some(r) = record {
        args.push("--deletion-record".into());
        args.push(r.to_str().unwrap().into());
    }
    args
}

fn strs(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

/// An audit with the golden answers imported and both people's queues settled.
fn settled_audit(dir: &Path) -> (Audit, String) {
    let audit = audit_with_golden_set(dir);
    let from = job_out(dir, "job-out");
    let record = job_record(dir, "job-1");
    let imported = audit.ok(&strs(&import(&from, Some(&record))));
    let id = imported["labelling_id"].as_str().unwrap().to_string();
    audit.ok(&["settle", "queue", "--process", INVOICES]);
    audit.ok(&["settle", "queue", "--process", INVOICES, "--pass", "second"]);
    let first = settle_file(
        &audit,
        &format!("settle/{}-first.json", invoices()),
        "clerk",
    );
    audit.ok(&["settle", "import", "--file", &first]);
    let second = settle_file(
        &audit,
        &format!("settle/{}-second.json", invoices()),
        "lead",
    );
    let done = audit.ok(&["settle", "import", "--file", &second]);
    assert_eq!(done["complete"], true, "{done}");
    (audit, id)
}

#[test]
fn answers_and_the_jobs_record_are_imported_as_checked() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = audit_with_golden_set(tmp.path());

    let other = job_out(tmp.path(), "other-out");
    let mut head: Value =
        serde_json::from_slice(&std::fs::read(other.join("predictions.json")).unwrap()).unwrap();
    head["test_set"]["cases_sha256"] = "0".repeat(64).into();
    std::fs::write(other.join("predictions.json"), head.to_string()).unwrap();
    audit.refused(&strs(&import(&other, None)), 1, "predictions_no_test_set");
    std::fs::write(other.join("predictions.json"), "{").unwrap();
    audit.refused(&strs(&import(&other, None)), 1, "predictions_invalid");

    let from = job_out(tmp.path(), "job-out");
    let loose = tmp.path().join("loose.json");
    std::fs::write(
        &loose,
        r#"{"kind": "cledion.deletion_record", "all_verified": true}"#,
    )
    .unwrap();
    audit.refused(
        &strs(&import(&from, Some(&loose))),
        1,
        "deletion_record_invalid",
    );
    assert!(
        entries(&audit.path("answers").join(invoices())).is_empty(),
        "nothing is kept from a refused import"
    );

    let record = job_record(tmp.path(), "job-1");
    let imported = audit.ok(&strs(&import(&from, Some(&record))));
    let id = imported["labelling_id"].as_str().unwrap().to_string();
    assert_eq!(imported["test_set_version"], 1);
    assert_eq!(
        imported["deletion_record"]["path"],
        "measuring-job/deletion-record.json"
    );
    let folder = format!("answers/{}/{id}", invoices());
    assert_eq!(imported["folder"], folder.as_str());
    assert!(audit.path(&folder).join("predictions.jsonl").is_file());
    assert_eq!(
        entries(&audit.path("answers").join(invoices())),
        [id.as_str()]
    );

    let again = audit.ok(&strs(&import(&from, Some(&record))));
    assert_eq!(
        again["labelling_id"],
        id.as_str(),
        "the same answers again are accepted"
    );
    let differs = job_record(tmp.path(), "job-2");
    audit.refused(
        &strs(&import(&from, Some(&differs))),
        1,
        "deletion_record_differs",
    );
    assert_files_codes_lowercase(&audit.dir);
}

#[test]
fn the_queue_is_blind_and_two_people_settle_it() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = audit_with_golden_set(tmp.path());
    let from = job_out(tmp.path(), "job-out");
    let imported = audit.ok(&strs(&import(&from, None)));
    let two_person = imported["two_person_cases"].as_u64().unwrap();
    // The golden set's six cases disagree; the engine draws two of them for the second person.
    assert_eq!(
        (imported["cases"].as_u64(), two_person),
        (Some(6), 2),
        "{imported}"
    );

    let first_file = format!("settle/{}-first.json", invoices());
    let first = audit.ok(&["settle", "queue", "--process", INVOICES]);
    assert_eq!(first["file"], first_file.as_str());
    assert_eq!(first["cases"], imported["cases"]);
    let queued: Value =
        serde_json::from_slice(&std::fs::read(audit.path(&first_file)).unwrap()).unwrap();
    for case in queued["cases"].as_array().unwrap() {
        let mut keys: Vec<&String> = case.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(
            keys,
            ["case_id", "choice", "input", "options", "own_answer"],
            "a case says nothing of who answered or why it is there"
        );
    }
    let text = queued.to_string();
    for hidden in ["frontier-model-a", "open-4b", "open-2b"] {
        assert!(!text.contains(hidden), "the queue is blind: {hidden}");
    }
    let second = audit.ok(&["settle", "queue", "--process", INVOICES, "--pass", "second"]);
    assert_eq!(second["cases"].as_u64().unwrap(), two_person);

    let outside = tmp.path().join("q.json");
    for out in [
        outside.clone(),
        audit.path("answers/q.json"),
        audit.path("settle/q.txt"),
        audit.path("settle/a\\b.json"),
    ] {
        audit.refused(
            &[
                "settle",
                "queue",
                "--process",
                INVOICES,
                "--out",
                out.to_str().unwrap(),
            ],
            2,
            "out_outside_folder",
        );
        assert!(!out.exists());
    }
    let named = audit.ok(&[
        "settle",
        "queue",
        "--process",
        INVOICES,
        "--out",
        audit.path("settle/mine.json").to_str().unwrap(),
    ]);
    assert_eq!(named["file"], "settle/mine.json");

    let unnamed = audit.path(&first_file);
    audit.refused(
        &["settle", "import", "--file", unnamed.to_str().unwrap()],
        1,
        "role_missing",
    );
    let first_path = settle_file(&audit, &first_file, "accounts payable clerk");
    let partial = audit.ok(&["settle", "import", "--file", &first_path]);
    assert_eq!(partial["settled"], partial["cases"]);
    assert_eq!(partial["complete"], false);
    let second_path = settle_file(
        &audit,
        &format!("settle/{}-second.json", invoices()),
        "finance lead",
    );
    let done = audit.ok(&["settle", "import", "--file", &second_path]);
    assert_eq!(done["complete"], true, "{done}");
    let labels = done["labels"].as_str().unwrap();
    assert!(labels.starts_with(&format!("labels/{}/", invoices())));
    assert!(audit.path(labels).join("labels.jsonl").is_file());
    #[cfg(unix)]
    for path in support::every_path(&audit.path("labels")) {
        let want = if path.is_dir() { 0o700 } else { 0o600 };
        assert_eq!(support::mode(&path), want, "{}", path.display());
    }
    assert_files_codes_lowercase(&audit.dir);
}

#[test]
fn a_queue_whose_shown_answers_were_reordered_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = audit_with_golden_set(tmp.path());
    let from = job_out(tmp.path(), "job-out");
    let id = audit.ok(&strs(&import(&from, None)))["labelling_id"]
        .as_str()
        .unwrap()
        .to_string();
    audit.ok(&["settle", "queue", "--process", INVOICES]);
    let path = audit.path(&format!("settle/{}-first.json", invoices()));
    let written: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();

    let mut reordered = written.clone();
    reordered["role"] = "clerk".into();
    let case = reordered["cases"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|c| {
            let options = c["options"].as_array().unwrap();
            options.len() > 1 && options.first() != options.last()
        })
        .expect("a case with two different shown answers");
    case["options"].as_array_mut().unwrap().reverse();
    case["choice"] = 0.into();
    std::fs::write(&path, serde_json::to_vec_pretty(&reordered).unwrap()).unwrap();
    let file = path.to_str().unwrap();
    audit.refused(
        &["settle", "import", "--file", file],
        1,
        "label_options_differ",
    );
    let view = open_store(&audit).labelling(&id).unwrap();
    assert_eq!(
        (view.settled, view.first_role),
        (0, None),
        "nothing is stored"
    );

    let mut unchanged = written;
    unchanged["role"] = "clerk".into();
    unchanged["cases"][0]["choice"] = 0.into();
    std::fs::write(&path, serde_json::to_vec_pretty(&unchanged).unwrap()).unwrap();
    let imported = audit.ok(&["settle", "import", "--file", file]);
    assert_eq!(imported["settled"], 1, "{imported}");
}

#[test]
fn the_verdict_without_cledion_says_how_and_a_file_is_imported() {
    // A space in the folder makes the printed command quote its paths.
    let tmp = tempfile::Builder::new()
        .prefix("verdict audit ")
        .tempdir()
        .unwrap();
    let (mut audit, _) = settled_audit(tmp.path());
    let verdict = [
        "verdict",
        "--process",
        INVOICES,
        "--margin",
        "0.05",
        "--bar",
        "0.9",
    ];

    let empty_bin = tmp.path().join("empty-bin");
    std::fs::create_dir_all(&empty_bin).unwrap();
    audit.path_env = Some(empty_bin.to_str().unwrap().to_string());
    let how = audit.refused(&verdict, 1, "cledion_not_on_path");
    let reason = how.json["lines"][0].as_str().unwrap();
    let sep = std::path::MAIN_SEPARATOR;
    assert!(
        reason.contains(&format!("verdicts{sep}{}{sep}exchange-", invoices())),
        "{reason}"
    );
    assert!(
        reason.contains("not published yet") && !reason.contains("Install"),
        "the package cannot be installed yet: {reason}"
    );
    let root = std::fs::canonicalize(&audit.dir).unwrap();
    let made = entries(&root.join("verdicts").join(invoices()));
    let [exchange] = made.as_slice() else {
        panic!("one exchange folder: {made:?}");
    };
    let exchange = root.join("verdicts").join(invoices()).join(exchange);
    assert!(
        reason.contains(&format!(
            "cledion-audit verdict --dir {} --process {} --file {}",
            quoted(&root.display().to_string()),
            quoted(INVOICES),
            quoted(&exchange.join("verdict.json").display().to_string())
        )),
        "the import names the process by its key: {reason}"
    );

    let relative_first = std::env::join_paths([Path::new("bin"), empty_bin.as_path()]).unwrap();
    audit.path_env = Some(relative_first.into_string().unwrap());
    audit.refused(&verdict, 1, "path_entry_relative");

    let bad = tmp.path().join("bad-verdict.json");
    std::fs::write(&bad, "{}").unwrap();
    audit.refused(
        &[
            "verdict",
            "--process",
            INVOICES,
            "--file",
            bad.to_str().unwrap(),
        ],
        1,
        "verdict_invalid",
    );
    let golden_verdict = Path::new(GOLDEN_1_1).join("verdict.json");
    let imported = audit.ok(&[
        "verdict",
        "--process",
        INVOICES,
        "--file",
        golden_verdict.to_str().unwrap(),
    ]);
    let file = imported["file"].as_str().unwrap();
    assert!(
        file.starts_with(&format!("verdicts/{}/verdict-", invoices())),
        "{file}"
    );
    let kept = entries(&audit.path("verdicts").join(invoices()));
    assert!(!kept.contains(&"import.json".to_string()), "{kept:?}");
}

#[cfg(unix)]
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(bytes))
}

/// The SHA-256 of the settled labels the exchange folder gets a copy of.
#[cfg(unix)]
fn labels_sha256(audit: &Audit) -> String {
    let dir = audit.path("labels").join(invoices());
    let labelling = entries(&dir).into_iter().next().unwrap();
    sha256_hex(&std::fs::read(dir.join(labelling).join("labels.json")).unwrap())
}

/// A stand-in `cledion` in `bin`: it writes the golden verdict (margin 0.03) as 1.2.0, with the
/// `--bar` it is given as `run.bar` and the hash of the audit's settled labels, then the `sed`
/// expressions in `edits`.
#[cfg(unix)]
fn stand_in(audit: &Audit, bin: &Path, edits: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::create_dir_all(bin).unwrap();
    let script = bin.join("cledion");
    let golden_verdict = Path::new(GOLDEN_1_1).join("verdict.json");
    // The kit clears the environment, so the stand-in names its verdict itself.
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\n[ \"$1\" = verdict ] || exit 2\n[ -z \"$CLEDION_AUDIT_KEY\" ] || exit 3\n\
             [ -z \"$KIT_SECRET\" ] || exit 3\nfor f in cases.jsonl manifest.json \
             predictions.json predictions.jsonl labels.json labels.jsonl; do \
             [ -f \"$2/$f\" ] || exit 1; done\n\
             B=; P=; for a in \"$@\"; do [ \"$P\" = --bar ] && B=$a; P=$a; done\n\
             sed -e 's/\"labels_sha256\": \"[0-9a-f]*\"/\"labels_sha256\": \"{}\"/' \
             -e 's/\"schema_version\": \"1.1.0\"/\"schema_version\": \"1.2.0\"/' \
             -e \"s/\\\"measure\\\": \\\"field accuracy\\\",/& \\\"bar\\\": $B,/\" \
             {edits} '{}' > \"$2/verdict.json\"\n\
             echo \"verdict: written\"\n",
            labels_sha256(audit),
            golden_verdict.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
}

#[cfg(unix)]
#[test]
fn the_verdict_runs_the_cledion_it_names_without_the_store_key() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut audit, _) = settled_audit(tmp.path());
    let bin = tmp.path().join("bin");
    let script = stand_in(&audit, &bin, "");
    audit.path_env = Some(format!("{}:/usr/bin:/bin", bin.display()));
    audit.env.push(("KIT_SECRET".into(), "made-up".into()));
    let verdict = audit.ok(&[
        "verdict",
        "--process",
        INVOICES,
        "--margin",
        "0.03",
        "--bar",
        "0.9",
    ]);
    assert!(verdict["decision"].is_string(), "{verdict}");
    assert_eq!(verdict["cledion"], script.to_str().unwrap());
    assert_eq!(
        verdict["file"],
        format!(
            "verdicts/{}/verdict-{}.json",
            invoices(),
            verdict["verdict_id"].as_str().unwrap()
        )
    );
    assert_eq!(verdict["warnings"], json!([]));
    let stored = std::fs::read(audit.path(verdict["file"].as_str().unwrap())).unwrap();
    let stored: Value = serde_json::from_slice(&stored).unwrap();
    assert_eq!(stored["run"]["bar"], json!(0.9));
}

#[cfg(unix)]
#[test]
fn a_refused_rerun_leaves_the_accepted_verdicts_copy_as_it_was() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut audit, _) = settled_audit(tmp.path());
    let run = |margin: &'static str| {
        [
            "verdict",
            "--process",
            INVOICES,
            "--margin",
            margin,
            "--bar",
            "0.9",
        ]
    };
    let bin = tmp.path().join("bin");
    stand_in(&audit, &bin, "");
    audit.path_env = Some(format!("{}:/usr/bin:/bin", bin.display()));
    let accepted = audit.ok(&run("0.03"));
    let kept = audit.path(accepted["file"].as_str().unwrap());
    let before = std::fs::read(&kept).unwrap();

    // The same answers again, and a verdict that names another margin: refused, not stored.
    let other = tmp.path().join("other-margin");
    stand_in(&audit, &other, "-e 's/\"margin\": 0.03/\"margin\": 0.07/'");
    audit.path_env = Some(format!("{}:/usr/bin:/bin", other.display()));
    audit.refused(&run("0.03"), 1, "verdict_exchange_mismatch");
    assert_eq!(
        std::fs::read(&kept).unwrap(),
        before,
        "the copy the first run named holds the bytes the store accepted"
    );
    assert_eq!(open_store(&audit).verdicts(INVOICES).unwrap().len(), 1);
}

#[cfg(unix)]
#[test]
fn a_verdict_for_another_margin_or_other_predictions_is_not_stored() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut audit, _) = settled_audit(tmp.path());
    let other_predictions = format!(
        "-e 's/\"predictions_sha256\": \"[0-9a-f]*\"/\"predictions_sha256\": \"{}\"/'",
        "0".repeat(64)
    );
    for (name, edits, margin) in [
        ("another margin", "", "0.05"),
        ("other predictions", other_predictions.as_str(), "0.03"),
    ] {
        let bin = tmp.path().join(name.replace(' ', "-"));
        stand_in(&audit, &bin, edits);
        audit.path_env = Some(format!("{}:/usr/bin:/bin", bin.display()));
        audit.refused(
            &[
                "verdict",
                "--process",
                INVOICES,
                "--margin",
                margin,
                "--bar",
                "0.9",
            ],
            1,
            "verdict_exchange_mismatch",
        );
        assert!(
            open_store(&audit).verdicts(INVOICES).unwrap().is_empty(),
            "{name}: nothing is stored"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_verdict_for_another_bar_or_no_bar_is_not_stored() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut audit, _) = settled_audit(tmp.path());
    for (name, edits) in [
        ("another bar", r#"-e 's/"bar": [^,]*,/"bar": 0.8,/'"#),
        ("no bar", r#"-e 's/ "bar": [^,]*,//'"#),
    ] {
        let bin = tmp.path().join(name.replace(' ', "-"));
        stand_in(&audit, &bin, edits);
        audit.path_env = Some(format!("{}:/usr/bin:/bin", bin.display()));
        let ran = audit.refused(
            &[
                "verdict",
                "--process",
                INVOICES,
                "--margin",
                "0.03",
                "--bar",
                "0.9",
            ],
            1,
            "verdict_exchange_mismatch",
        );
        let reason = ran.json["lines"][0].as_str().unwrap();
        assert!(
            reason.contains("bar") && !reason.contains("  "),
            "{name}: {reason}"
        );
        assert!(
            open_store(&audit).verdicts(INVOICES).unwrap().is_empty(),
            "{name}: nothing is stored"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_verdict_giving_a_checked_member_twice_is_not_stored() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut audit, _) = settled_audit(tmp.path());
    // Every reader here takes the last of two, so the other one comes first.
    let other_predictions_first = format!(
        "-e 's/\"predictions_sha256\": \"[0-9a-f]*\"/\"predictions_sha256\": \"{}\", &/'",
        "0".repeat(64)
    );
    for (name, edits) in [
        (
            "another bar first",
            r#"-e 's/"bar": [^,]*,/"bar": 0.8, &/'"#,
        ),
        ("other predictions first", other_predictions_first.as_str()),
    ] {
        let bin = tmp.path().join(name.replace(' ', "-"));
        stand_in(&audit, &bin, edits);
        audit.path_env = Some(format!("{}:/usr/bin:/bin", bin.display()));
        audit.refused(
            &[
                "verdict",
                "--process",
                INVOICES,
                "--margin",
                "0.03",
                "--bar",
                "0.9",
            ],
            1,
            "verdict_invalid",
        );
        assert!(
            open_store(&audit).verdicts(INVOICES).unwrap().is_empty(),
            "{name}: nothing is stored"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_long_typed_margin_and_bar_are_stored_when_the_verdict_names_them() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut audit, _) = settled_audit(tmp.path());
    let bin = tmp.path().join("bin");
    stand_in(
        &audit,
        &bin,
        r#"-e 's/"margin": 0.03,/"margin": 0.013000000000000001,/'"#,
    );
    audit.path_env = Some(format!("{}:/usr/bin:/bin", bin.display()));
    audit.ok(&[
        "verdict",
        "--process",
        INVOICES,
        "--margin",
        "0.013000000000000001",
        "--bar",
        "0.8999999999999999",
    ]);
    assert_eq!(open_store(&audit).verdicts(INVOICES).unwrap().len(), 1);
}

#[cfg(unix)]
#[test]
fn a_verdict_over_the_verdicts_limit_is_refused_before_it_is_parsed() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut audit, id) = settled_audit(tmp.path());
    let bin = tmp.path().join("bin");
    // It names other predictions too: parsed before its size is checked, it would be refused
    // as a mismatch instead.
    let other_predictions = format!(
        "-e 's/\"predictions_sha256\": \"[0-9a-f]*\"/\"predictions_sha256\": \"{}\"/'",
        "0".repeat(64)
    );
    let script = stand_in(&audit, &bin, &other_predictions);
    let mut text = std::fs::read_to_string(&script).unwrap();
    text.push_str(&format!(
        "S=$(wc -c < \"$2/verdict.json\")\n\
         head -c $(({} - S)) /dev/zero | tr '\\0' ' ' >> \"$2/verdict.json\"\n",
        cledion_engine::MAX_VERDICT_BYTES + 1
    ));
    std::fs::write(&script, text).unwrap();
    audit.path_env = Some(format!("{}:/usr/bin:/bin", bin.display()));
    audit.refused(
        &[
            "verdict",
            "--process",
            INVOICES,
            "--margin",
            "0.03",
            "--bar",
            "0.9",
        ],
        1,
        "verdict_invalid",
    );
    let written = audit.path(&format!(
        "verdicts/{}/exchange-{id}/verdict.json",
        invoices()
    ));
    assert_eq!(
        std::fs::metadata(written).unwrap().len(),
        cledion_engine::MAX_VERDICT_BYTES + 1
    );
    assert!(open_store(&audit).verdicts(INVOICES).unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn a_verdict_naming_predictions_cledion_rewrote_is_not_stored() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut audit, _) = settled_audit(tmp.path());
    // The stand-in adds a byte to the predictions it was given, then names the new file's hash.
    let mut grown = std::fs::read(Path::new(GOLDEN_1_1).join("predictions.json")).unwrap();
    grown.push(b'\n');
    let rewritten = r#"-e "s/\"predictions_sha256\": \"[0-9a-f]*\"/\"predictions_sha256\": \"$(echo >> "$2/predictions.json")HASH\"/""#
        .replace("HASH", &sha256_hex(&grown));
    let bin = tmp.path().join("bin");
    stand_in(&audit, &bin, &rewritten);
    audit.path_env = Some(format!("{}:/usr/bin:/bin", bin.display()));
    audit.refused(
        &[
            "verdict",
            "--process",
            INVOICES,
            "--margin",
            "0.03",
            "--bar",
            "0.9",
        ],
        1,
        "verdict_exchange_mismatch",
    );
    assert!(open_store(&audit).verdicts(INVOICES).unwrap().is_empty());
}

#[test]
fn a_verdict_file_over_the_verdicts_limit_is_refused_before_anything_is_written() {
    let tmp = tempfile::tempdir().unwrap();
    let (audit, _) = settled_audit(tmp.path());
    let big = tmp.path().join("big-verdict.json");
    let over = usize::try_from(cledion_engine::MAX_VERDICT_BYTES + 1).unwrap();
    std::fs::write(&big, vec![b' '; over]).unwrap();
    audit.refused(
        &[
            "verdict",
            "--process",
            INVOICES,
            "--file",
            big.to_str().unwrap(),
        ],
        1,
        "file_too_large",
    );
    assert!(
        std::fs::symlink_metadata(audit.path("verdicts")).is_err(),
        "nothing is written for a file over the limit"
    );
    assert!(open_store(&audit).verdicts(INVOICES).unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn a_stored_verdict_whose_copy_cannot_be_written_ends_done_and_leaves_no_pending_copy() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = tempfile::tempdir().unwrap();
    let probe = tmp.path().join("probe");
    std::fs::create_dir(&probe).unwrap();
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o500)).unwrap();
    if std::fs::write(probe.join("x"), "").is_ok() {
        // Run as root: a mode does not keep it out, so there is nothing to show.
        return;
    }
    let (mut audit, id) = settled_audit(tmp.path());
    let bin = tmp.path().join("bin");
    let script = stand_in(&audit, &bin, "");
    // The stand-in leaves the process's verdicts folder read-only, so the kit cannot write its
    // copy there.
    let mut text = std::fs::read_to_string(&script).unwrap();
    text.push_str("chmod 500 \"$2/..\"\n");
    std::fs::write(&script, text).unwrap();
    audit.path_env = Some(format!("{}:/usr/bin:/bin", bin.display()));
    let ran = audit.run(&[
        "verdict",
        "--process",
        INVOICES,
        "--margin",
        "0.03",
        "--bar",
        "0.9",
    ]);
    let verdicts = audit.path(&format!("verdicts/{}", invoices()));
    std::fs::set_permissions(&verdicts, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(ran.exit, 0, "{}", ran.json);
    assert_eq!(open_store(&audit).verdicts(INVOICES).unwrap().len(), 1);
    assert_eq!(ran.json["result"]["file"], Value::Null, "{}", ran.json);
    let warnings = ran.json["result"]["warnings"].to_string();
    assert!(warnings.contains("verdict-"), "{warnings}");
    // Only a verdict the store holds is ever written beside the exchange folders, so a copy
    // close keeps is never one a stopped run left before the store took it.
    let kept = entries(&audit.path("verdicts").join(invoices()));
    assert_eq!(kept, [format!("exchange-{id}")], "{kept:?}");
}

#[cfg(unix)]
#[test]
fn a_queue_out_that_links_to_another_queue_is_refused_and_that_queue_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = audit_with_golden_set(tmp.path());
    let from = job_out(tmp.path(), "job-out");
    audit.ok(&strs(&import(&from, None)));
    let second = audit.path("settle/second.json");
    std::fs::create_dir_all(audit.path("settle")).unwrap();
    std::fs::write(&second, "the second person's answers").unwrap();
    std::os::unix::fs::symlink(&second, audit.path("settle/first.json")).unwrap();
    let out = audit.path("settle/first.json");
    audit.refused(
        &[
            "settle",
            "queue",
            "--process",
            INVOICES,
            "--out",
            out.to_str().unwrap(),
        ],
        1,
        "link_in_folder",
    );
    assert_eq!(
        std::fs::read_to_string(&second).unwrap(),
        "the second person's answers"
    );
}

/// A Langfuse source at `listener` in `audit.toml`, stored as a run that once read it left it.
fn stored_api_source(audit: &mut Audit, listener: &std::net::TcpListener, consent: bool) -> String {
    let host = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    audit.env.push(("KIT_TEST_PUBLIC".into(), "made-up".into()));
    audit.env.push(("KIT_TEST_SECRET".into(), "made-up".into()));
    audit.append_config(&format!(
        "\n[[source]]\nkind = \"langfuse\"\nhost = \"{host}\"\npublic_key_env = \
         \"KIT_TEST_PUBLIC\"\nsecret_key_env = \"KIT_TEST_SECRET\"\nconsent = {consent}\n"
    ));
    let engine = open_store(audit);
    let workspace = engine.db().settings().unwrap().active_workspace_id;
    engine
        .db()
        .insert_trace_source(&cledion_db::NewTraceSource {
            workspace_id: workspace.as_deref(),
            kind: "langfuse",
            name: "Langfuse",
            base_url: Some(&cledion_traces::source_base(&host).unwrap()),
            keychain_ref: Some("env:KIT_TEST_PUBLIC,KIT_TEST_SECRET"),
            consent_sha256: "ab",
        })
        .unwrap()
}

#[test]
fn a_stored_api_source_whose_consent_is_withdrawn_is_never_called() {
    let tmp = tempfile::tempdir().unwrap();
    let mut audit = new_audit(tmp.path());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let id = stored_api_source(&mut audit, &listener, false);
    audit.refused(&["read"], 1, "consent_required");
    match listener.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("the source was called: {other:?}"),
    }
    let row = open_store(&audit).trace_source(&id).unwrap();
    assert!(
        row.consent_at.is_none(),
        "the store's consent is withdrawn too"
    );
}

#[test]
fn read_resets_an_api_sources_resume_point_and_says_when_and_from_where() {
    let tmp = tempfile::tempdir().unwrap();
    let mut audit = new_audit(tmp.path());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let id = stored_api_source(&mut audit, &listener, true);
    // A pull that started at the window's start and was refused as too long.
    let engine = open_store(&audit);
    let from = "2026-11-01T00:00:00Z";
    assert!(engine.db().claim_pull(&id, "test").unwrap());
    let now = time::OffsetDateTime::now_utc();
    engine.db().pull_start(&id, "test", from, now).unwrap();
    assert!(engine
        .db()
        .end_pull(&id, "test", "error", Some("PULL_TOO_LONG"))
        .unwrap());
    drop(engine);

    let read = audit.ok(&["read", "--reset-resume", "1", "--offline"]);
    let source = &read["sources"][0];
    assert_eq!(source["status"], "skipped", "{source}");
    assert!(source["resume_reset_at"].is_string(), "{source}");
    assert_eq!(source["resume_reset_from"], from, "{source}");
    let row = open_store(&audit).trace_source(&id).unwrap();
    assert_eq!(row.pulled_until, None);

    audit.refused(
        &["read", "--reset-resume", "2", "--offline"],
        2,
        "source_unknown",
    );
}

#[test]
fn a_reset_of_a_source_never_read_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let mut audit = new_audit(tmp.path());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let id = stored_api_source(&mut audit, &listener, true);
    // A second source in audit.toml that the store has no row for.
    audit.append_config(&support::file_source("otel", "otel"));
    audit.refused(
        &["read", "--reset-resume", "2", "--offline"],
        1,
        "source_not_read",
    );
    let row = open_store(&audit).trace_source(&id).unwrap();
    assert_eq!(row.resume_reset_at, None, "nothing is reset");
}

#[test]
fn a_reset_is_said_even_when_the_read_after_it_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let mut audit = new_audit(tmp.path());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let id = stored_api_source(&mut audit, &listener, true);
    let engine = open_store(&audit);
    let from = "2026-11-01T00:00:00Z";
    assert!(engine.db().claim_pull(&id, "test").unwrap());
    let now = time::OffsetDateTime::now_utc();
    engine.db().pull_start(&id, "test", from, now).unwrap();
    assert!(engine
        .db()
        .end_pull(&id, "test", "error", Some("PULL_TOO_LONG"))
        .unwrap());
    drop(engine);
    // The source's keys are not set, so the read after the reset fails.
    audit.env.retain(|(k, _)| !k.starts_with("KIT_TEST_"));

    let ran = audit.refused(&["read", "--reset-resume", "1"], 1, "source_key_missing");
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert!(reason.contains("resume point was reset at"), "{reason}");
    assert!(reason.contains(from), "{reason}");
    assert!(
        ran.stderr.contains("resume point was reset at"),
        "{}",
        ran.stderr
    );
    let row = open_store(&audit).trace_source(&id).unwrap();
    assert!(row.resume_reset_at.is_some());
}

#[test]
fn close_keeps_what_came_back_and_deletes_the_queues() {
    let tmp = tempfile::tempdir().unwrap();
    let (audit, _) = settled_audit(tmp.path());
    let golden_verdict = Path::new(GOLDEN_1_1).join("verdict.json");
    audit.ok(&[
        "verdict",
        "--process",
        INVOICES,
        "--file",
        golden_verdict.to_str().unwrap(),
    ]);
    let closed = audit.ok(&["close", "--yes"]);
    assert_eq!(closed["key_source"], "environment");
    assert_eq!(
        entries(&audit.dir),
        [
            "answers",
            "deletion-record.json",
            "labels",
            "measuring-job",
            "verdicts"
        ]
    );
    let record: Value =
        serde_json::from_slice(&std::fs::read(audit.path("deletion-record.json")).unwrap())
            .unwrap();
    assert_eq!(record["key_source"], "environment");
    let kept: Vec<&str> = record["kept"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["path"].as_str().unwrap())
        .collect();
    assert!(kept.contains(&"measuring-job/deletion-record.json"));
    let settled: Vec<&str> = record["deleted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["path"].as_str().unwrap())
        .filter(|p| p.starts_with("settle/"))
        .collect();
    assert_eq!(
        settled.len(),
        2,
        "the queue files hold case inputs and are deleted"
    );
    assert_files_codes_lowercase(&audit.dir);
}

#[test]
fn two_processes_whose_labels_read_alike_keep_their_own_files() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = new_audit(tmp.path());
    let engine = open_store(&audit);
    let keys = [INVOICES, "name:invoice-extract"];
    for key in keys {
        engine
            .db()
            .insert_card_draft(
                key,
                &cledion_db::CardDraftRow {
                    task: String::new(),
                    input_kind: "text".into(),
                    output_kind: "text".into(),
                    input_fields: Vec::new(),
                    output_fields: Vec::new(),
                    rules: Vec::new(),
                    error_cost: None,
                    error_cost_note: String::new(),
                    labelers: String::new(),
                    open_questions: Vec::new(),
                    sample_trace_ids: Vec::new(),
                    drafted_with: "template".into(),
                    prompt_sha: String::new(),
                    tokens_in: 0,
                    tokens_out: 0,
                    cost_usd: None,
                },
            )
            .unwrap();
    }
    drop(engine);
    let mut files = Vec::new();
    for key in keys {
        let draft = audit.ok(&["card", "draft", "--process", key, "--template"]);
        let file = draft["file"].as_str().unwrap().to_string();
        assert_eq!(
            file,
            format!("drafts/{}.card.json", slug("invoice-extract", key))
        );
        let filled = fill_card(&audit, &file, "label");
        let confirmed = audit.ok(&[
            "card",
            "confirm",
            "--process",
            key,
            "--file",
            filled.to_str().unwrap(),
        ]);
        files.push(confirmed["file"].as_str().unwrap().to_string());
    }
    assert_ne!(files[0], files[1]);
    // The two share a label, so the next command names the process by its key.
    let printed = audit.printed(&["card", "draft", "--process", keys[1], "--template"]);
    assert!(
        printed
            .contains("cledion-audit card confirm --process name:invoice-extract --file drafts/"),
        "{printed}"
    );
    for (file, key) in files.iter().zip(keys) {
        let card: Value =
            serde_json::from_slice(&std::fs::read(audit.path(file)).unwrap()).unwrap();
        assert_eq!(
            card["card"]["process_key"], key,
            "{file} is its own process's card"
        );
    }
}
