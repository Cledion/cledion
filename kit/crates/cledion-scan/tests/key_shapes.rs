//! Keys the detectors miss, and placeholders they take for keys. A key-shaped value given to a
//! provider-named key variable (`GROQ_KEY`, `AZURE_OPENAI_KEY` as 32 hex characters) or handed
//! first to a client's constructor (`cohere.ClientV2("...")`) is a key place; a placeholder
//! (`REPLACE_ME`, a run of `0` or `x`, `your-key`) and a hash under a `hashed_*` name are not.
//! Every value is made up at run time, none is committed, and none may reach the scan file.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::ScanFile;
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;

fn scan(root: &Path) -> ScanFile {
    let rules = rules::bundled().unwrap();
    let estimates = estimates::bundled().unwrap();
    let money = defaults::bundled().unwrap();
    let cx = Context {
        rules: &rules,
        estimates: &estimates,
        money: &money,
    };
    let opts = Options {
        threads: 2,
        ..Options::default()
    };
    cledion_scan::scan(
        root,
        "key-shapes",
        "2026-12-09T00:00:00Z".into(),
        &opts,
        &cx,
    )
    .unwrap()
    .file
}

fn repo(tmp: &Path, files: &[(&str, &str)]) -> PathBuf {
    let root = tmp.join("repo");
    for (rel, text) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    root
}

/// `n` characters of `alphabet`, drawn by a fixed generator from `seed`: made up, never a key.
fn made_up(seed: u64, n: usize, alphabet: &str) -> String {
    let chars: Vec<char> = alphabet.chars().collect();
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            chars[((x >> 33) % chars.len() as u64) as usize]
        })
        .collect()
}

const ALNUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const HEX: &str = "0123456789abcdef";

#[test]
fn provider_named_keys_and_keys_handed_to_a_client_are_flagged_and_placeholders_are_not() {
    let groq = format!("gsk_{}", made_up(1, 48, ALNUM));
    let azure = made_up(2, 32, HEX);
    let cohere = made_up(3, 40, ALNUM);
    let hashed = made_up(4, 64, HEX);
    let py = format!(
        "import cohere\n\
         \n\
         GROQ_KEY = \"{groq}\"\n\
         AZURE_OPENAI_KEY = \"{azure}\"\n\
         co = cohere.ClientV2(\"{cohere}\")\n\
         REPLACE_ME = \"sk-REPLACE_ME_WITH_A_REAL_KEY_0000\"\n\
         hashed_api_key = \"{hashed}\"\n\
         OPENAI_KEY = \"sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"\n\
         GROQ_API_KEY = \"gsk_your-key-0000000000000000000000\"\n"
    );
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/keys.py", &py)]);
    let file = scan(&root);
    let places: Vec<(u32, String)> = file
        .key_places
        .iter()
        .filter(|k| k.path == "app/keys.py")
        .map(|k| (k.line, k.kind.clone()))
        .collect();
    assert_eq!(
        places,
        [
            (3, "api_key".to_string()),
            (4, "api_key".to_string()),
            (5, "api_key".to_string()),
        ]
    );
    let written = serde_json::to_string(&file).unwrap();
    for v in [&groq, &azure, &cohere, &hashed] {
        assert!(
            !written.contains(v.as_str()),
            "a flagged value is in the scan file"
        );
    }
}

#[test]
fn a_key_ending_in_base64_padding_is_still_a_key() {
    // A base64 key's `=` padding is part of the value, not the separator of a name and a value.
    let padded = format!("{}==", made_up(5, 42, ALNUM));
    let plain = made_up(6, 44, ALNUM);
    let py = format!(
        "AZURE_OPENAI_KEY = \"{padded}\"\n\
         HF_TOKEN = \"{plain}\"\n"
    );
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/padded.py", &py)]);
    let file = scan(&root);
    let lines: Vec<u32> = file
        .key_places
        .iter()
        .filter(|k| k.path == "app/padded.py")
        .map(|k| k.line)
        .collect();
    assert_eq!(lines, [1, 2]);
    let written = serde_json::to_string(&file).unwrap();
    for v in [&padded, &plain] {
        assert!(
            !written.contains(v.as_str()),
            "a flagged value is in the scan file"
        );
    }
}
