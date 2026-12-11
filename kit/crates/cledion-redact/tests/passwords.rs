//! A password written in a sentence ("the admin password is …") or held by a name with a password
//! or token word in it (`db_pass = "…"`) is masked whatever its length, in text, in JSON and in
//! code; a word, a number, a call or a name that only describes a password stays.
//!
//! Every value is put together at run time, so no line of this file holds one after its word.

use cledion_redact::{redact_code, redact_json, redact_text, PrivacyLevel};
use serde_json::json;

const LEVELS: [PrivacyLevel; 2] = [PrivacyLevel::Standard, PrivacyLevel::Strict];

fn joined(a: &str, b: &str) -> String {
    [a, b].concat()
}

/// Each sentence with the value that must go.
fn sentences() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut add = |template: &str, value: String| {
        out.push((template.replace("{}", &value), value));
    };
    add("The admin password is {}", joined("Nq8O1DiWy", "eq*H!"));
    add("The admin password is {}.", joined("Nq8O1DiWy", "eqZH4"));
    add(
        "the password for the portal is {}",
        joined("Summer", "2024!"),
    );
    add("Das Passwort lautet {}", joined("XYgIrtREj", "gI*v!"));
    add("Das Passwort lautet {} bitte", joined("XYgIrtREj", "gIv7Q"));
    add("Kennwort lautet {}", joined("Fz8Lq2Wx9", "Kv4Nb"));
    add(
        "Zugangsdaten fuer das Portal: Benutzer ops, Passwort {}",
        joined("ZY0JRAlog", "NU%Z#"),
    );
    add("le mot de passe est {}", joined("Gh5Tq9Lz2", "Wx7Mb"));
    add("la contraseña es {}", joined("Vb4Nm8Qz1", "Lx6Rt"));
    add("the password is {}", joined("Hx4Kq7Mn3", "Pz8Rt"));
    add("das Passwort lautet {}", joined("Hx5Lw2Nb6", "Qy9Vc"));
    add("the token is {}", joined("Hx6Mp3Rz8", "Tk2Wd"));
    add("secret {}", joined("Hx7Nq4Sv9", "Ul3Xe"));
    add("the password is: {} then", joined("pa55", "word"));
    add("das Passwort lautet {}", joined("1234", "56"));
    add("the password is \"{}\"", joined("sunsh", "ine"));
    out
}

#[test]
fn a_password_in_a_sentence_is_masked_whatever_its_length() {
    for (text, value) in sentences() {
        for level in LEVELS {
            let out = redact_text(&text, level).text;
            assert!(!out.contains(&value), "{level:?}: {out}");
            assert_eq!(redact_text(&out, level).text, out, "idempotent: {out}");
            let mut v = json!({"messages": [{"role": "user", "content": text}]});
            redact_json(&mut v, level);
            assert!(!v.to_string().contains(&value), "{level:?}: {v}");
            let code = format!("PROMPT = {text:?}\n# {text}\n");
            let out = redact_code(&code, level).text;
            assert!(!out.contains(&value), "{level:?}: {out}");
        }
    }
}

/// After a password or token word and a joining word, a value is masked whatever it looks like: a
/// plain word, a short one, a number. Only a word that says how a password is ("required",
/// "falsch", "incorrect", "incorrecta") stays, in each of the four languages.
#[test]
fn a_plain_or_short_value_after_a_joining_word_is_masked_and_a_state_word_stays() {
    let secrets = [
        ("the password is {}", joined("sun", "shine")),
        ("The wifi password is {}", joined("blue", "bird")),
        ("my password is {}", joined("let", "mein")),
        ("The admin password is {}.", joined("dra", "gon")),
        ("the password for the portal is {}", joined("wel", "come")),
        ("the token is {}", joined("Ab3", "x9")),
        ("the token is {}", joined("a1b2", "c3")),
        ("the token is {}", joined("k7", "Qz")),
        ("the secret is {}", joined("open", "sesame")),
        ("Das Passwort lautet {}", joined("sonnen", "schein")),
        ("Kennwort lautet {}", joined("Som", "mer")),
        ("das Passwort ist {}", joined("Blumen", "wiese")),
        ("le mot de passe est {}", joined("sol", "eil")),
        ("le mot de passe est {}", joined("choco", "lat")),
        ("la contraseña es {}", joined("gira", "sol")),
        ("la contraseña es {}", joined("mari", "posa")),
        ("the password is {}", joined("Tr0ub", "4dor")),
        ("the password is {}", joined("47", "11")),
        ("the password is now {}", joined("Summer", "2024!")),
        ("the password was changed to {}", joined("Summer", "2024!")),
    ];
    for (template, value) in secrets {
        let text = template.replace("{}", &value);
        for level in LEVELS {
            let out = redact_text(&text, level).text;
            assert!(!out.contains(&value), "{level:?}: {out}");
            assert_eq!(redact_text(&out, level).text, out, "idempotent: {out}");
            let mut v = json!({"messages": [{"role": "user", "content": text}]});
            redact_json(&mut v, level);
            assert!(!v.to_string().contains(&value), "{level:?}: {v}");
        }
    }
    let kept = [
        "The password is required.",
        "Error: the password is incorrect",
        "the password is wrong, try again",
        "The token is valid until midnight",
        "the token is expired",
        "The password is too short",
        "The token is missing from the header",
        "Your password is case-sensitive",
        "The first token is generated after 180 ms",
        "Each token is roughly four characters of English text",
        "The last token is usually the end-of-text marker",
        "The token is sent in the Authorization header",
        "The password is stored as a bcrypt hash",
        "The token is refreshed every hour",
        "The secret is kept in the vault",
        "If the token is None, the request fails",
        "The token is then passed to the model",
        "The password is being reset",
        "the password is at least 12 characters long",
        "The token is decoded by the tokenizer",
        "the password is hashed before it is saved",
        "The password is shown only once",
        "The API token is generated in the settings page",
        "The token is counted against the limit",
        "the password is now updated",
        "the password is only needed once",
        "The token limit is 4096 per call.",
        "Das Passwort ist falsch",
        "Das Passwort ist erforderlich",
        "Das Passwort ist abgelaufen",
        "Das Passwort ist zu kurz",
        "Das Passwort lautet wie folgt",
        "Le mot de passe est incorrect",
        "Le mot de passe est requis",
        "Le mot de passe est trop court",
        "La contraseña es incorrecta",
        "La contraseña es obligatoria",
        "La contraseña es demasiado corta",
    ];
    for text in kept {
        for level in LEVELS {
            assert_eq!(redact_text(text, level).text, text, "{level:?}");
        }
    }
}

/// Each assignment with the value that must go.
fn assignments() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut add = |template: &str, value: String| {
        out.push((template.replace("{}", &value), value));
    };
    add("mot_de_passe = \"{}\"", joined("rkZgTE8Y7", "AQ#V*"));
    add("mot_de_passe = \"{}\"", joined("rkZgTE8Y7", "AQxV2"));
    add(
        "    fnv59_mot_de_passe = \"{}\"",
        joined("rkZgTE8Y7", "AQ#V*"),
    );
    add("db_pass = \"{}\"", joined("Dp3Wq8Lz2", "Nx6Mv"));
    add("pw = \"{}\"", joined("Pq2Lx8Wz4", "Nm7Rv"));
    add("passwort_de: {}", joined("Hx3Ja8Kc5", "Ld2Mf"));
    add("kennwort_db = '{}'", joined("Kw8Vn4Bx2", "Zq6Hs"));
    add("contrasena_admin = \"{}\"", joined("Cs2Gt7Yw5", "Pe9Rj"));
    add("api_token = \"{}\"", joined("Tk9Fd3Lq6", "Wn2Xa"));
    add("app_secret: {}", joined("Sc5Hb8Mv1", "Kp4Zr"));
    add("{{\"db_pass\": \"{}\"}}", joined("Dp7Ka2Wq4", "Lm8Nx"));
    add("export DB_PASS={}", joined("hunter", "2024"));
    add("new_pw = \"{}\"", joined("sunsh", "ine"));
    add("motDePasse: \"{}\"", joined("Mp4Rt8Zx2", "Qw6Lk"));
    add("X-Auth-Token: {}", joined("At7Gh2Kd9", "Ps5Vb"));
    out
}

#[test]
fn a_value_under_a_password_or_token_name_is_masked() {
    for (text, value) in assignments() {
        for level in LEVELS {
            let out = redact_text(&text, level).text;
            assert!(!out.contains(&value), "{level:?}: {out}");
            assert_eq!(redact_text(&out, level).text, out, "idempotent: {out}");
            let out = redact_code(&text, level).text;
            assert!(!out.contains(&value), "code, {level:?}: {out}");
        }
    }
}

/// A value given to a name with a password, token or secret word in it is masked whatever it
/// looks like, a plain word or a short one; what is no value given stays: a number, a boolean,
/// `None`, a call, and a name that only describes one. A `token` beside a model's
/// log-probability is a piece of the answer, kept by where it sits.
#[test]
fn a_plain_or_short_value_under_a_password_or_token_name_is_masked() {
    let sunshine = joined("sun", "shine");
    let short = joined("a1b2", "c3");
    let open = joined("open", "sesame");
    let in_text = [
        (format!("pw: {sunshine}"), sunshine.clone()),
        (format!("db_pass = \"{sunshine}\""), sunshine.clone()),
        (format!("app_secret = '{open}'"), open.clone()),
        (format!("api_token = \"{short}\""), short.clone()),
        (format!("{{\"api_token\":\"{short}\"}}"), short.clone()),
        (format!("auth_token: {short}"), short.clone()),
        (format!("Second pass: {open}"), open.clone()),
    ];
    for (text, value) in &in_text {
        for level in LEVELS {
            let out = redact_text(text, level).text;
            assert!(!out.contains(value.as_str()), "{level:?}: {out}");
            assert_eq!(redact_text(&out, level).text, out, "idempotent: {out}");
        }
    }
    // in code, a bare word is a name the code refers to; a quoted one is a value
    for (text, value) in &in_text[1..5] {
        for level in LEVELS {
            let out = redact_code(text, level).text;
            assert!(!out.contains(value.as_str()), "code, {level:?}: {out}");
        }
    }
    let mut v = json!({"api_token": short, "app_secret": open, "pw": sunshine});
    for level in LEVELS {
        redact_json(&mut v, level);
        let text = v.to_string();
        for value in [&short, &open, &sunshine] {
            assert!(!text.contains(value.as_str()), "{level:?}: {text}");
        }
    }
    let kept = [
        "max_tokens = 4096",
        "token_count = 12",
        "password_min_length = 8",
        "pwd = os.getcwd()",
        "pw = None",
        "token: 512",
        "is_secret = True",
        "eos_token = \"</s>\"",
        "pad_token = \"[PAD]\"",
        "stop_token = \"###\"",
        "next_token = \"Rome\"",
        "{\"token\":\"Hello\",\"logprob\":-0.31}",
        "{\"top_logprobs\":[{\"token\":\" world\",\"logprob\":-1.2}]}",
    ];
    for text in kept {
        for level in LEVELS {
            assert_eq!(redact_text(text, level).text, text, "{level:?}");
            assert_eq!(redact_code(text, level).text, text, "code, {level:?}");
        }
    }
    let logprobs = json!({"choices": [{"logprobs": {"content": [
        {"token": "Hello", "logprob": -0.31, "top_logprobs": [{"token": "Hi", "logprob": -1.4}]}
    ]}}]});
    for level in LEVELS {
        let mut v = logprobs.clone();
        redact_json(&mut v, level);
        assert_eq!(v, logprobs, "{level:?}");
    }
}

#[test]
fn a_string_under_a_password_or_token_key_is_masked_in_json() {
    let pw = joined("Pq2Lx8Wz4", "Nm7Rv");
    let db = joined("sunsh", "ine");
    let token = joined("Tk9Fd3Lq6", "Wn2Xa");
    let mut v = json!({"pw": pw, "config": {"db_pass": db, "api_token": token},
        "headers": [{"name": "x-db-pass", "value": db}]});
    for level in LEVELS {
        redact_json(&mut v, level);
        let text = v.to_string();
        for value in [&pw, &db, &token] {
            assert!(!text.contains(value.as_str()), "{level:?}: {text}");
        }
    }
}

/// Text that only names, counts or describes a password or a token, and a word, a number, a
/// boolean or a call after one: none is a value typed in, so each stays as it is.
#[test]
fn a_word_a_number_a_call_or_a_name_that_describes_a_secret_stays() {
    let texts = [
        "token_count = 12",
        "max_tokens = 1200",
        "password_min_length = 8",
        "pwd = os.getcwd()",
        "token_count = 4096; max_tokens = 1200; secret_name = \"prod/db\"",
        "token_type = \"bearer\"",
        "token_url = \"https://login.example.com/oauth2/token\"",
        "password_hint = \"the usual one\"",
        "secretName: db-credentials",
        "pass_rate: 0.92",
        "is_secret = True",
        "pw = None",
        "token: 512",
        "The password is incorrect. Please try again.",
        "The password is required.",
        "the token is valid until midnight",
        "The token limit is 4096 per call.",
        "Passwort vergessen? Dann hier klicken.",
        "Das Passwort ist falsch.",
        "The password for this account is stored in the vault.",
        "A token is a piece of a word, about 4 characters long.",
        "Secret Santa is on Friday.",
        "count each token gpt-4o-mini returns",
        "pass: true",
        "First pass: the model reads the page",
        "Passport: on file",
        "bypass: cache",
        "{\"passwordHint\":\"the usual\"}",
    ];
    for text in texts {
        for level in LEVELS {
            assert_eq!(redact_text(text, level).text, text, "{level:?}");
        }
    }
    let code = "import os\n\n\
        def login(password: str, token=None):\n    \
        if password is None:\n        \
        return None\n    \
        pwd = os.getcwd()\n    \
        token_count = len(tokens)\n    \
        return connect(password=password, token=token)\n";
    for level in LEVELS {
        assert_eq!(redact_code(code, level).text, code, "{level:?}");
    }
    let logprobs = json!({"logprobs": {"content": [
        {"token": "Hello", "logprob": -0.31},
        {"token": " world", "logprob": -0.02}
    ]}, "usage": {"token_count": 12, "max_tokens": 64}});
    for level in LEVELS {
        let mut v = logprobs.clone();
        redact_json(&mut v, level);
        assert_eq!(v, logprobs, "{level:?}");
    }
}
