//! `close` removes the clear copies of the measuring job's answers (`answers/` and the verdict's
//! exchange folder): a key an answer echoed is left in no file of the audit folder. The verdict
//! and the report still read, and a step that would need a removed file refuses after `close`.
//!
//! The key planted in an answer is made up and built at run time.

#![cfg(unix)]

mod support;

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sha2::Digest as _;
use support::{
    every_path, file_source, insert_golden_set, job_out, off, open_engine, settle_file, slug,
    Audit, GOLDEN_1_1, WINDOW_END,
};

const NAME: &str = "Answers audit";
const INVOICES: &str = "prompt:invoice-extract";

fn key() -> String {
    "5e".repeat(32)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(bytes))
}

/// The files under `dir` that hold `needle`, by their path under it.
fn holding(dir: &Path, needle: &str) -> Vec<String> {
    let mut out: Vec<String> = every_path(dir)
        .into_iter()
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
        .filter(|p| String::from_utf8_lossy(&std::fs::read(p).unwrap()).contains(needle))
        .map(|p| p.strip_prefix(dir).unwrap().display().to_string())
        .collect();
    out.sort();
    out
}

/// The golden predictions, the first answer echoing `secret`; the header's hash and size follow
/// the changed file, as the job writes them.
fn answers_echoing(dir: &Path, secret: &str) -> PathBuf {
    let from = job_out(dir, "job-out");
    let body = std::fs::read_to_string(from.join("predictions.jsonl")).unwrap();
    let mut lines: Vec<String> = body.lines().map(str::to_string).collect();
    let mut first: Value = serde_json::from_str(&lines[0]).unwrap();
    first["answer"]["vendor"] = json!(format!("Example Supplier A, paid with {secret}"));
    lines[0] = first.to_string();
    let body = format!("{}\n", lines.join("\n"));
    std::fs::write(from.join("predictions.jsonl"), &body).unwrap();
    let mut head: Value =
        serde_json::from_slice(&std::fs::read(from.join("predictions.json")).unwrap()).unwrap();
    for f in head["files"].as_array_mut().unwrap() {
        if f["name"] == "predictions.jsonl" {
            f["sha256"] = json!(sha256_hex(body.as_bytes()));
            f["bytes"] = json!(body.len());
        }
    }
    std::fs::write(from.join("predictions.json"), head.to_string()).unwrap();
    from
}

/// A stand-in `cledion` in `bin`: it writes the golden verdict, made to name this exchange's
/// predictions and labels by their hashes and the `--bar` it is given.
fn stand_in(bin: &Path, predictions_sha256: &str, labels_sha256: &str) {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::create_dir_all(bin).unwrap();
    let script = bin.join("cledion");
    let golden_verdict = Path::new(GOLDEN_1_1).join("verdict.json");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\n[ \"$1\" = verdict ] || exit 2\n\
             B=; P=; for a in \"$@\"; do [ \"$P\" = --bar ] && B=$a; P=$a; done\n\
             sed -e 's/\"labels_sha256\": \"[0-9a-f]*\"/\"labels_sha256\": \"{labels_sha256}\"/' \
             -e 's/\"predictions_sha256\": \"[0-9a-f]*\"/\"predictions_sha256\": \"{predictions_sha256}\"/' \
             -e 's/\"schema_version\": \"1.1.0\"/\"schema_version\": \"1.2.0\"/' \
             -e \"s/\\\"measure\\\": \\\"field accuracy\\\",/& \\\"bar\\\": $B,/\" \
             '{}' > \"$2/verdict.json\"\necho \"verdict: written\"\n",
            golden_verdict.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn close_removes_the_clear_copies_of_the_jobs_answers_and_the_verdict_and_report_still_read() {
    let secret = ["sk_", "live_", "Rv7Tq2Lx9Mz4", "Pw8Kb3Nc6Hd1"].concat(); // gitleaks:allow
    let tmp = tempfile::tempdir().unwrap();
    let mut audit = Audit::with_key(&tmp.path().join("audit"), &key());
    audit.ok(&["init", "--name", NAME, "--window-end", WINDOW_END]);
    for kind in ["otel", "bedrock", "vertex"] {
        audit.append_config(&file_source(kind, kind));
    }
    audit.ok(&off(&["read"]));
    insert_golden_set(&open_engine(&audit, &key(), NAME), INVOICES);

    let from = answers_echoing(tmp.path(), &secret);
    let imported = audit.ok(&[
        "answers",
        "import",
        "--process",
        INVOICES,
        "--from",
        from.to_str().unwrap(),
    ]);
    let labelling = imported["labelling_id"].as_str().unwrap().to_string();
    let invoices = slug("invoice-extract", INVOICES);
    audit.ok(&["settle", "queue", "--process", INVOICES]);
    let first = settle_file(&audit, &format!("settle/{invoices}-first.json"), "clerk");
    audit.ok(&["settle", "import", "--file", &first]);
    audit.ok(&["settle", "queue", "--process", INVOICES, "--pass", "second"]);
    let second = settle_file(&audit, &format!("settle/{invoices}-second.json"), "lead");
    audit.ok(&["settle", "import", "--file", &second]);

    let predictions_sha256 = sha256_hex(&std::fs::read(from.join("predictions.json")).unwrap());
    let labels = audit.path(&format!("labels/{invoices}/{labelling}/labels.json"));
    let bin = tmp.path().join("bin");
    stand_in(
        &bin,
        &predictions_sha256,
        &sha256_hex(&std::fs::read(labels).unwrap()),
    );
    audit.path_env = Some(format!("{}:/usr/bin:/bin", bin.display()));
    let verdict = audit.ok(&[
        "verdict",
        "--process",
        INVOICES,
        "--margin",
        "0.03",
        "--bar",
        "0.9",
    ]);
    let verdict_file = verdict["file"].as_str().unwrap().to_string();
    audit.ok(&off(&["report"]));
    audit.ok(&off(&["outbox"]));

    let answers = format!("answers/{invoices}/{labelling}/predictions.jsonl");
    let exchange = format!("verdicts/{invoices}/exchange-{labelling}/predictions.jsonl");
    assert_eq!(
        holding(&audit.dir, &secret),
        [answers.clone(), exchange.clone()],
        "before close, only the two clear copies hold the key"
    );

    audit.ok(&["close", "--yes", "--offline"]);
    assert!(
        holding(&audit.dir, &secret).is_empty(),
        "after close: {:?}",
        holding(&audit.dir, &secret)
    );
    let record: Value =
        serde_json::from_slice(&std::fs::read(audit.path("deletion-record.json")).unwrap())
            .unwrap();
    let paths = |list: &str| -> Vec<String> {
        record[list]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["path"].as_str().unwrap().to_string())
            .collect()
    };
    for removed in [
        answers.clone(),
        answers.replace(".jsonl", ".json"),
        exchange.clone(),
        exchange.replace(".jsonl", ".json"),
    ] {
        assert!(paths("deleted").contains(&removed), "{removed}: {record}");
        assert!(!paths("kept").contains(&removed), "{removed}: {record}");
    }

    // The verdict and the report still read, and the verdict keeps the bound hash as the record.
    let kept_verdict: Value =
        serde_json::from_slice(&std::fs::read(audit.path(&verdict_file)).unwrap()).unwrap();
    assert_eq!(
        kept_verdict["predictions_sha256"],
        predictions_sha256.as_str()
    );
    let report: Value =
        serde_json::from_slice(&std::fs::read(audit.path("report/report.json")).unwrap()).unwrap();
    assert_eq!(report["kind"], "cledion.audit_report");
    let exchange_dir = audit.path(&format!("verdicts/{invoices}/exchange-{labelling}"));
    for kept in [
        "cases.jsonl",
        "manifest.json",
        "labels.json",
        "labels.jsonl",
    ] {
        assert!(exchange_dir.join(kept).is_file(), "{kept} is kept");
    }

    // A step that would read the removed answers refuses, and reads nothing; so does close run
    // again. Each says the audit was closed and where its record is, not "run init".
    for args in [
        &[
            "verdict",
            "--process",
            INVOICES,
            "--margin",
            "0.03",
            "--bar",
            "0.9",
        ][..],
        &["close", "--yes", "--offline"][..],
    ] {
        let again = audit.refused(args, 2, "not_an_audit_folder");
        let reason = again.json["lines"][0].as_str().unwrap();
        assert!(
            reason.contains("closed") && reason.contains("deletion-record.json"),
            "{args:?}: {reason}"
        );
        assert!(!reason.contains("init"), "{args:?}: {reason}");
    }
}
