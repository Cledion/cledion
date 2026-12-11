//! Key places that are no key: card numbers that are timestamps, digits of pi, ids in addresses
//! or an SVG path's numbers; IBAN-shaped hashes; a password word in prose, a route path or a
//! placeholder; a constant's name in a help text; and every value in a locale or translation
//! file. Each rule has a decoy that the detectors match, and a real-looking secret that is still
//! flagged. Every value below is built at run time, so none is committed, and none is written.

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
    cledion_scan::scan(root, "key-flags", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

/// The key places of one file, by line and kind.
fn kinds(file: &ScanFile, path: &str) -> Vec<(u32, String)> {
    file.key_places
        .iter()
        .filter(|k| k.path == path)
        .map(|k| (k.line, k.kind.clone()))
        .collect()
}

fn kind(line: u32, kind: &str) -> (u32, String) {
    (line, kind.to_string())
}

/// No flagged value is written: the scan file holds places and kinds only.
fn holds_none(file: &ScanFile, values: &[&str]) {
    let written = serde_json::to_string(file).unwrap();
    for v in values {
        assert!(!written.contains(v), "a flagged value is in the scan file");
    }
}

/// A made-up secret, built at run time.
fn secret(seed: &str) -> String {
    format!("{seed}{}", ["Xk9", "mQ2", "vLp", "7wR"].concat())
}

/// `body` with the Luhn check digit that makes it pass appended.
fn luhn(body: &str) -> String {
    let sum: u32 = body
        .chars()
        .rev()
        .enumerate()
        .map(|(i, c)| {
            let d = c.to_digit(10).unwrap();
            if i % 2 == 0 {
                let x = d * 2;
                if x > 9 {
                    x - 9
                } else {
                    x
                }
            } else {
                d
            }
        })
        .sum();
    format!("{body}{}", (10 - sum % 10) % 10)
}

/// `digits` cut into groups of the given lengths, joined by `sep`.
fn grouped(digits: &str, groups: &[usize], sep: &str) -> String {
    let mut at = 0;
    let mut parts = Vec::new();
    for g in groups {
        parts.push(&digits[at..at + g]);
        at += g;
    }
    parts.join(sep)
}

/// An IBAN of `country` with `bban`, its check digits computed (ISO 13616).
fn iban(country: &str, bban: &str) -> String {
    let moved = format!("{bban}{country}00");
    let mut rem: u64 = 0;
    for c in moved.chars() {
        let v = c.to_digit(36).unwrap() as u64;
        rem = if v >= 10 {
            (rem * 100 + v) % 97
        } else {
            (rem * 10 + v) % 97
        };
    }
    format!("{country}{:02}{bban}", 98 - rem)
}

#[test]
fn a_card_number_needs_a_card_prefix_a_length_and_to_stand_alone() {
    let visa = luhn("453914880343646");
    let master = grouped(&luhn("545454545454545"), &[4, 4, 4, 4], " ");
    let amex = grouped(&luhn("37144963539843"), &[4, 6, 5], "-");
    let in_prose = luhn("401288888888188");
    // Decoys: each passes Luhn, so only the new rules leave it out.
    let stamp = luhn("172562983665");
    let pi = luhn("314159265358979");
    let svg = grouped(&luhn("453201511283036"), &[4, 4, 4, 4], " ");
    let id = luhn("455673758666790");
    let listed = luhn("453975467548720");
    let spread = grouped(&luhn("455651789012345"), &[2, 6, 4, 4], " ");
    let py = format!(
        "CARD = \"{visa}\"\n\
         card_number = \"{master}\"\n\
         AMEX = \"{amex}\"\n\
         NOTE = \"charge card {in_prose} today\"\n\
         CREATED_AT = \"{stamp}\"\n\
         SEED = \"{pi}\"\n\
         ICON = \"M 12 4 L {svg} Z\"\n\
         IMAGE = \"https://pbs.example.test/media/{id}?format=jpg\"\n\
         WEIGHTS = \"[12, {listed}, 7.5]\"\n\
         ODD = \"{spread}\"\n"
    );
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/cards.py", &py)]);
    let file = scan(&root);
    assert_eq!(
        kinds(&file, "app/cards.py"),
        [
            kind(1, "card"),
            kind(2, "card"),
            kind(3, "card"),
            kind(4, "card")
        ]
    );
    holds_none(&file, &[&visa, &master, &amex, &in_prose]);
}

#[test]
fn an_iban_needs_its_countrys_length_its_check_and_capitals() {
    let de = iban("DE", "370400440532013000");
    let gb = iban("GB", "NWBK60161331926819");
    let spaced = grouped(&de, &[4, 4, 4, 4, 4, 2], " ");
    // Decoys that pass the mod-97 check.
    let hash = iban("DE", "370400440532013001").to_ascii_lowercase();
    let short = iban("GB", "NWBK601613319268");
    let nowhere = iban("QQ", "370400440532013000");
    let py = format!(
        "IBAN = \"{de}\"\n\
         PAYEE = {{\"iban\": \"{gb}\"}}\n\
         PRINTED = \"pay it to {spaced}\"\n\
         COMMIT = \"https://git.example.test/app/commits/{hash}\"\n\
         SHORT = \"{short}\"\n\
         NOWHERE = \"{nowhere}\"\n"
    );
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/bank.py", &py)]);
    let file = scan(&root);
    assert_eq!(
        kinds(&file, "app/bank.py"),
        [kind(1, "iban"), kind(2, "iban"), kind(3, "iban")]
    );
    holds_none(&file, &[&de, &gb, &spaced]);
}

#[test]
fn a_password_needs_an_assignment_or_a_config_key_not_prose() {
    let (a, b, c, d) = (secret("a"), secret("b"), secret("c"), secret("d"));
    let ts = format!(
        "export const settings = {{ password: \"{a}\", user: \"app\" }};\n\
         export const dsn = \"host=db user=app password={b} sslmode=require\";\n\
         export const notes = \"Password: {c}\";\n\
         console.log(\"PASS: 12 of 12 checks green\");\n\
         const speed = \"done in one pass: 4x faster than before\";\n\
         export async function ask(question: (q: string) => Promise<string>) {{\n\
           const password = await question(\"Password: (leave blank to make one)\");\n\
           return password;\n\
         }}\n\
         export const ADMIN_PASSWORD = \"{d}\";\n"
    );
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("web/config.ts", &ts)]);
    let file = scan(&root);
    assert_eq!(
        kinds(&file, "web/config.ts"),
        [
            kind(1, "password"),
            kind(2, "password"),
            kind(3, "password"),
            kind(10, "password"),
        ]
    );
    holds_none(&file, &[&a, &b, &c, &d]);
}

#[test]
fn routes_placeholders_hints_and_labels_are_no_keys() {
    let (real, key, url) = (secret("real"), secret("sk-proj-"), secret("u"));
    let py = format!(
        "CHANGE_PASSWORD = \"/auth/change-password\"\n\
         E2E_PASSWORD = \"__APP_E2E_USER_PASSWORD__\"\n\
         api_key = \"${{E2E_EVENTS_API_KEY}}\"\n\
         HELP = {{\"--api-key\": \"Override API key (env: MEM0_API_KEY).\"}}\n\
         DOCS_KEY = {{\"api_key\": \"sk-my-openai-1st-key\"}}\n\
         HINT = \"docker run -e POSTGRES_PASSWORD=$POSTGRES_PASSWORD -p 5432:5432 postgres\"\n\
         DSN_HINT = \"postgresql://username:password@localhost:5432/mydb\"\n\
         LABELS = {{\"password\": \"Mot de passe\", \"repeat_password\": \"Mot de passe encore\"}}\n\
         DB_PASSWORD = \"{real}\"\n\
         api_key = \"{key}\"\n\
         DATABASE_URL = \"postgres://app:{url}@db.internal:5432/app\"\n"
    );
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/settings.py", &py)]);
    let file = scan(&root);
    assert_eq!(
        kinds(&file, "app/settings.py"),
        [
            kind(9, "password"),
            kind(10, "api_key"),
            kind(11, "connection"),
        ]
    );
    holds_none(&file, &[&real, &key, &url]);
}

#[test]
fn locale_files_and_end_to_end_tests_hold_no_key_places() {
    let (real, e2e) = (secret("real"), secret("e2e"));
    let fr = "export default {\n  password: \"Mot de passe\",\n  newPassword: \"Nouveau mot de passe\",\n  dsn: \"postgresql://utilisateur:motdepasse@localhost/base\",\n};\n";
    let en = "export const en = {\n  passwordHint: \"Password: at least 8 characters\",\n  password: \"Password\",\n};\n";
    let login = format!("export const login = {{ password: \"{e2e}\" }};\n");
    let app = format!("export const db = {{ password: \"{real}\" }};\n");
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("web/src/locales/fr.ts", fr),
            ("web/i18n/en.ts", en),
            ("e2e/helpers/login.ts", &login),
            ("web/src/db.ts", &app),
        ],
    );
    let file = scan(&root);
    let places: Vec<&str> = file.key_places.iter().map(|k| k.path.as_str()).collect();
    assert_eq!(places, ["web/src/db.ts"]);
    assert_eq!(file.counts.left_out_folders.get("e2e"), Some(&1));
    holds_none(&file, &[&real, &e2e]);
}

#[test]
fn a_provider_key_in_a_locale_folder_is_still_a_key() {
    // A folder named `lang` or `i18n` may hold code: its translations are text, its keys are not.
    let (py_key, ts_key) = (secret("sk-proj-py"), secret("sk-proj-ts"));
    let py = format!("OPENAI_API_KEY = \"{py_key}\"\nLABEL = \"Mot de passe\"\n");
    let ts = format!(
        "export const OPENAI_API_KEY = \"{ts_key}\";\nexport const password = \"Password\";\n"
    );
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("src/lang/chains.py", &py), ("web/src/i18n/config.ts", &ts)],
    );
    let file = scan(&root);
    let places: Vec<(&str, u32, &str)> = file
        .key_places
        .iter()
        .map(|k| (k.path.as_str(), k.line, k.kind.as_str()))
        .collect();
    assert_eq!(
        places,
        [
            ("src/lang/chains.py", 1, "api_key"),
            ("web/src/i18n/config.ts", 1, "api_key"),
        ]
    );
    holds_none(&file, &[&py_key, &ts_key]);
}

#[test]
fn a_key_shaped_password_before_a_comment_is_still_a_password() {
    // The prose rule reads "password: <word> and more" as a sentence; a key-shaped value followed
    // by a comment is a password.
    let value = secret("prod");
    let py = format!("TEMPLATE = \"password: {value}  # prod\"\n");
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/template.py", &py)]);
    let file = scan(&root);
    assert_eq!(kinds(&file, "app/template.py"), [kind(1, "password")]);
    holds_none(&file, &[&value]);
}
