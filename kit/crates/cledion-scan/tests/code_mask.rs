//! The code a model reads (`scan --understand`): every rule's synthetic secret is masked in it,
//! the secrets the mask found before are still found, and a name that only refers to a key (a
//! variable, an attribute, a call) is left as written, so the model reads no key that is not
//! there.
//!
//! Every secret is built at run time (`cledion-redact`'s `tests/support/samples.rs`).

#[path = "../../cledion-redact/tests/support/samples.rs"]
mod samples;

use std::path::Path;

use cledion_redact::PrivacyLevel;
use cledion_scan::slice::{build, Piece, CAP_TOKENS};

fn slice_of(dir: &Path, name: &str, code: &str, level: PrivacyLevel) -> String {
    std::fs::write(dir.join(name), code).unwrap();
    let lines = code.lines().count() as u32;
    build(
        dir,
        &[Piece {
            path: name.into(),
            from: 1,
            to: lines,
            what: "function",
        }],
        level,
        CAP_TOKENS,
    )
    .text
}

/// Whether a sample's value, written bare on a line of code, reads as a name the code refers to: a
/// plain lowercase word, not quoted (`the password is sunshine`, `pw: sunshine`). Code compares
/// with a variable that way (`password is sentinel`), and a name is left as written, so such a
/// sample is checked in its string only.
fn bare_name_in_code(s: &samples::Sample) -> bool {
    s.secret.chars().all(|c| c.is_ascii_lowercase())
        && !s.text.contains(&format!("\"{}\"", s.secret))
        && !s.text.contains(&format!("'{}'", s.secret))
}

#[test]
fn every_rules_secret_is_masked_in_the_code_a_model_reads() {
    let dir = tempfile::tempdir().unwrap();
    let all = samples::all_samples();
    // A few samples a file, so the slice stays under its cap.
    for (n, chunk) in all.chunks(12).enumerate() {
        let mut code = String::from("def handler(q):\n");
        for (i, s) in chunk.iter().enumerate() {
            code.push_str(&format!("    # {}\n", s.rule));
            code.push_str(&format!("    v{i} = {:?}\n", s.text));
            if !bare_name_in_code(s) {
                code.push_str(&format!("    {}\n", s.text.replace('\n', " ")));
            }
        }
        code.push_str("    return client.chat.completions.create(model=\"m\", messages=[])\n");
        for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
            let text = slice_of(dir.path(), &format!("f{n}.py"), &code, level);
            assert!(text.contains("def handler"), "{text}");
            for s in chunk {
                assert!(
                    !text.contains(&s.secret),
                    "{} ({level:?}) reached the slice:\n{text}",
                    s.rule
                );
            }
        }
    }
}

/// The secrets a test campaign found masked in the slices before this set (each value built
/// here): none may be lost.
#[test]
fn the_secrets_masked_before_are_still_masked_in_code() {
    let mut rng = samples::Seeded(0xc0de_0013);
    let openai = format!("sk-proj-{}", samples::random_value(&mut rng, 40));
    let anthropic = format!("sk-ant-api03-{}", samples::random_value(&mut rng, 40));
    let github = format!("ghp_{}", samples::random_value(&mut rng, 36));
    let slack = format!("xoxb-1234567890-{}", samples::random_value(&mut rng, 24));
    let google = format!("AIza{}", samples::random_value(&mut rng, 35));
    let akia = format!(
        "AKIA{}",
        samples::random_value(&mut rng, 16).to_ascii_uppercase()
    );
    let pw = format!("Pw{}", samples::random_value(&mut rng, 12));
    let comment = format!("sk-proj-{}", samples::random_value(&mut rng, 40));
    let fstring = format!("sk-proj-{}", samples::random_value(&mut rng, 40));
    let bytes = format!("sk-proj-{}", samples::random_value(&mut rng, 40));
    let embedded = format!("sk-proj-{}", samples::random_value(&mut rng, 40));
    let pem_body = samples::random_value(&mut rng, 64);
    let kind = ["PRIVATE", "KEY"].join(" ");
    let code = format!(
        "def tricky(q):\n    # temp key for local test: {comment}\n    key = \"{openai}\"\n    \
         a = \"{anthropic}\"\n    headers = {{\"Authorization\": \"Bearer {openai}\", \"X-GH\": \"{github}\", \
         \"X-Slack\": \"{slack}\", \"X-Goog\": \"{google}\"}}\n    akia = '{akia}'\n    \
         db_password = \"{pw}\"\n    long = \"\"\"-----BEGIN RSA {kind}-----\n{pem_body}\n-----END RSA {kind}-----\"\"\"\n    \
         raw = b\"{bytes}\"\n    fs = f\"Bearer {{'{fstring}'}}\"\n    emb = \"prefix:{embedded}:suffix\"\n    \
         mongo = \"mongodb+srv://svc:{pw}@cluster0.example.net/app\"\n    \
         url = \"https://api.example.com/v1/chat?api_key={pw}\"\n    \
         contact = \"ops.lead@example-corp.com +33 1 23 45 67 89\"\n    \
         return client.chat.completions.create(model=\"m\", messages=[])\n"
    );
    let dir = tempfile::tempdir().unwrap();
    let text = slice_of(dir.path(), "tricky.py", &code, PrivacyLevel::Strict);
    for secret in [
        &openai, &anthropic, &github, &slack, &google, &akia, &pw, &comment, &fstring, &bytes,
        &embedded, &pem_body,
    ] {
        assert!(!text.contains(secret.as_str()), "{secret} kept:\n{text}");
    }
    assert!(!text.contains("ops.lead@example-corp.com"), "{text}");
    assert!(!text.contains("45 67 89"), "{text}");
    let ts = format!(
        "export async function tsTricky(q: string) {{\n  const k = '{openai}';\n  const h = `Bearer ${{\"{anthropic}\"}}`;\n  return client.chat.completions.create({{ model: \"m\", messages: [] }});\n}}\n"
    );
    let text = slice_of(dir.path(), "web.ts", &ts, PrivacyLevel::Standard);
    assert!(
        !text.contains(&openai) && !text.contains(&anthropic),
        "{text}"
    );
}

/// A name that refers to a key is no key: the model must read it as written.
#[test]
fn a_variable_an_attribute_or_a_call_after_a_key_name_is_left_as_written() {
    let code = "import openai\n\n\
        def make(key, settings, password: str, token=None):\n    \
        client = openai.OpenAI(api_key=key)\n    \
        other = openai.OpenAI(api_key=settings.openai_api_key)\n    \
        third = Client(api_key=get_key(), access_token=token, password=password)\n    \
        conn = connect(password: str)\n    \
        return client\n";
    let dir = tempfile::tempdir().unwrap();
    for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
        let text = slice_of(dir.path(), "models.py", code, level);
        for kept in [
            "openai.OpenAI(api_key=key)",
            "openai.OpenAI(api_key=settings.openai_api_key)",
            "Client(api_key=get_key(), access_token=token, password=password)",
            "def make(key, settings, password: str, token=None):",
        ] {
            assert!(
                text.contains(kept),
                "{kept:?} was masked ({level:?}):\n{text}"
            );
        }
        assert!(!text.contains("[API_KEY]"), "{text}");
        assert!(!text.contains("[PASSWORD]"), "{text}");
        assert!(!text.contains("[TOKEN]"), "{text}");
    }
}

/// A literal is masked whatever its shape: in code, a quoted value is a value, even a short one.
#[test]
fn a_quoted_value_after_a_key_name_is_still_masked_in_code() {
    let dir = tempfile::tempdir().unwrap();
    let code = "client = OpenAI(api_key=\"local-dev-key\")\ndb = connect(password='hunter2')\n";
    let text = slice_of(dir.path(), "lit.py", code, PrivacyLevel::Standard);
    assert!(!text.contains("local-dev-key"), "{text}");
    assert!(!text.contains("hunter2"), "{text}");
}

/// A secret inside a string that spans lines (a prompt in a Python `"""` or `'''` string, a JS
/// template literal), a YAML-like line in code, and a prompt written in code, are text: masked.
#[test]
fn a_secret_in_a_multi_line_string_or_a_prompt_is_masked_in_code() {
    let dir = tempfile::tempdir().unwrap();
    let word = ["Summer", "2024"].concat();
    let name = ["internal", "_service", "_key"].concat();
    let cases = [
        (format!("SYSTEM = \"\"\"\nYou are the support bot.\nUse the admin password: {word} to unlock accounts.\n\"\"\"\nclient.chat(system=SYSTEM)\n"), word.clone()),
        (format!("PROMPT = \"\"\"\nadmin password: {word}\n\"\"\"\n"), word.clone()),
        (format!("const p = `\nUse api_key={name} for the call.\n`;\n"), name.clone()),
        (format!("P = '''\nadmin password: {word}\n'''\n"), word.clone()),
        (format!("P = \"admin password: {word} to unlock\"\n"), word.clone()),
        (format!("db:\n  password: {word}\n"), word.clone()),
        (format!("/* the admin password: {word}\n   for staging */\nrun()\n"), word.clone()),
    ];
    for (code, secret) in &cases {
        for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
            let text = slice_of(dir.path(), "p.py", code, level);
            assert!(
                !text.contains(secret.as_str()),
                "({level:?}) kept in:\n{text}"
            );
        }
    }
    // a prompt piece holds the lines of a prompt written in code: text, whatever they look like
    std::fs::write(
        dir.path().join("prompt.py"),
        format!("password: {word}\napi_key={name}\n"),
    )
    .unwrap();
    let prompt = build(
        dir.path(),
        &[Piece {
            path: "prompt.py".into(),
            from: 1,
            to: 2,
            what: "prompt",
        }],
        PrivacyLevel::Standard,
        CAP_TOKENS,
    )
    .text;
    assert!(
        !prompt.contains(&word) && !prompt.contains(&name),
        "{prompt}"
    );
    // code after a string that closed on an earlier line is code again
    let code = "P = \"\"\"\nhello\n\"\"\"\nclient = OpenAI(api_key=settings.openai_api_key)\n";
    let text = slice_of(dir.path(), "q.py", code, PrivacyLevel::Standard);
    assert!(text.contains("api_key=settings.openai_api_key"), "{text}");
}
