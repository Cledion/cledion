//! A dated model id whose name the price list holds, at a date it does not price (a Mistral id of
//! another generation than the one priced), is a model the list knows: the scan does not flag it
//! `old_model`, and its price stays unknown. A model the list never names is still flagged.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::ProblemKind;
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;

fn repo(tmp: &Path, files: &[(&str, &str)]) -> PathBuf {
    let root = tmp.join("repo");
    for (rel, text) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    root
}

/// Three functions, each calling one model through Mistral's address: Mistral Large 3 by its
/// dated id, a dated id of a date the list names for no generation, and a model it never names.
const MODELS: &str = "from openai import OpenAI

client = OpenAI(base_url=\"https://api.mistral.ai/v1\", timeout=30)


def large_three(text):
    return client.chat.completions.create(model=\"mistral-large-2512\", messages=[])


def large_dated(text):
    return client.chat.completions.create(model=\"mistral-large-2602\", messages=[])


def nameless(text):
    return client.chat.completions.create(model=\"gpt-legacy-0\", messages=[])
";

#[test]
fn a_dated_mistral_id_without_a_price_is_not_flagged_old_and_stays_unpriced() {
    let rules = rules::bundled().unwrap();
    let estimates = estimates::bundled().unwrap();
    let money = defaults::bundled().unwrap();
    let cx = Context {
        rules: &rules,
        estimates: &estimates,
        money: &money,
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/models.py", MODELS)]);
    let opts = Options {
        threads: 2,
        ..Options::default()
    };
    let file = cledion_scan::scan(&root, "dated", "2026-12-10T00:00:00Z".into(), &opts, &cx)
        .unwrap()
        .file;
    let mut old: Vec<(String, bool)> = file
        .processes
        .iter()
        .map(|p| {
            (
                p.function.clone(),
                p.problems.iter().any(|x| x.kind == ProblemKind::OldModel),
            )
        })
        .collect();
    old.sort();
    assert_eq!(
        old,
        [
            ("large_dated".to_string(), false),
            ("large_three".to_string(), false),
            ("nameless".to_string(), true),
        ]
    );
    // Their price stays unknown: no price is taken from another generation.
    for model in ["mistral-large-2512", "mistral-large-2602"] {
        assert_eq!(cx.current_usd(model), None, "{model}");
    }
}
