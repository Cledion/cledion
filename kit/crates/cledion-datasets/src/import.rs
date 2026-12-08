//! Examples from a file: JSONL (one object per line) or CSV with a header row. Text is redacted
//! at the workspace's privacy level before it is stored, like everything captured.

use cledion_redact::PrivacyLevel;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Larger files are refused.
pub const MAX_BYTES: usize = 20 * 1024 * 1024;
/// More rows than this are refused.
pub const MAX_ROWS: usize = 20_000;

const INPUT_KEYS: [&str; 3] = ["input", "prompt", "question"];
const EXPECTED_KEYS: [&str; 5] = [
    "expected_output",
    "expected",
    "output",
    "completion",
    "answer",
];

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LineError {
    /// 1-based line (JSONL) or row (CSV, the header is row 1).
    pub line: u32,
    pub code: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    pub rows: Vec<(String, String)>,
    pub errors: Vec<LineError>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ImportError {
    #[error("only .jsonl and .csv files can be imported")]
    UnknownFormat,
    #[error("the file has no input and expected-output columns")]
    NoColumns,
    #[error("the file is too large")]
    TooLarge,
}

impl ImportError {
    pub fn code(&self) -> &'static str {
        match self {
            ImportError::UnknownFormat => "IMPORT_FORMAT",
            ImportError::NoColumns => "IMPORT_NO_COLUMNS",
            ImportError::TooLarge => "IMPORT_TOO_LARGE",
        }
    }
}

/// Reads `text` as JSONL or CSV, chosen by the file name's extension.
pub fn parse(file_name: &str, text: &str) -> Result<Parsed, ImportError> {
    if text.len() > MAX_BYTES {
        return Err(ImportError::TooLarge);
    }
    let lower = file_name.to_lowercase();
    let parsed = if lower.ends_with(".jsonl") || lower.ends_with(".ndjson") {
        parse_jsonl(text)
    } else if lower.ends_with(".csv") {
        parse_csv(text)?
    } else {
        return Err(ImportError::UnknownFormat);
    };
    if parsed.rows.len() > MAX_ROWS {
        return Err(ImportError::TooLarge);
    }
    Ok(parsed)
}

/// A JSON value as example text: strings as they are, anything else as compact JSON.
fn as_text(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        other => serde_json::to_string(other).ok(),
    }
}

fn pick(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| obj.get(*k).and_then(as_text))
}

fn from_messages(obj: &serde_json::Map<String, Value>) -> Option<(String, String)> {
    let msgs = obj.get("messages")?.as_array()?;
    let content = |role: &str, last: bool| {
        let mut it = msgs
            .iter()
            .filter(|m| m.get("role").and_then(Value::as_str) == Some(role));
        let m = if last { it.next_back() } else { it.next() }?;
        m.get("content").and_then(as_text)
    };
    Some((content("user", false)?, content("assistant", true)?))
}

fn parse_jsonl(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for (i, line) in text.lines().enumerate() {
        let line_no = i as u32 + 1;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(line) else {
            out.errors.push(LineError {
                line: line_no,
                code: "NOT_JSON_OBJECT".into(),
            });
            continue;
        };
        let pair = from_messages(&obj)
            .or_else(|| Some((pick(&obj, &INPUT_KEYS)?, pick(&obj, &EXPECTED_KEYS)?)));
        match pair {
            Some(p) => out.rows.push(p),
            None => out.errors.push(LineError {
                line: line_no,
                code: "MISSING_FIELDS".into(),
            }),
        }
    }
    out
}

/// RFC 4180 records: quoted fields may hold commas, doubled quotes and line breaks.
fn csv_records(text: &str) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.trim_start_matches('\u{feff}').chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    quoted = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if field.is_empty() => quoted = true,
            ',' => record.push(std::mem::take(&mut field)),
            '\r' => {}
            '\n' => {
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
            }
            _ => field.push(c),
        }
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push(record);
    }
    records
}

fn parse_csv(text: &str) -> Result<Parsed, ImportError> {
    let records = csv_records(text);
    let Some(header) = records.first() else {
        return Err(ImportError::NoColumns);
    };
    let col = |keys: &[&str]| {
        header
            .iter()
            .position(|h| keys.contains(&h.trim().to_lowercase().as_str()))
    };
    let (Some(ci), Some(ce)) = (col(&INPUT_KEYS), col(&EXPECTED_KEYS)) else {
        return Err(ImportError::NoColumns);
    };
    let mut out = Parsed::default();
    for (i, rec) in records.iter().enumerate().skip(1) {
        if rec.iter().all(|f| f.trim().is_empty()) {
            continue;
        }
        match (rec.get(ci), rec.get(ce)) {
            (Some(a), Some(b)) => out.rows.push((a.clone(), b.clone())),
            _ => out.errors.push(LineError {
                line: i as u32 + 1,
                code: "MISSING_FIELDS".into(),
            }),
        }
    }
    Ok(out)
}

/// Redacts one imported pair; returns the texts and how many spans were replaced.
pub fn redact_pair(input: &str, expected: &str, level: PrivacyLevel) -> (String, String, u32) {
    let a = cledion_redact::redact_text(input, level);
    let b = cledion_redact::redact_text(expected, level);
    let n = a.counts.values().sum::<u32>() + b.counts.values().sum::<u32>();
    (a.text, b.text, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonl_accepts_the_common_shapes() {
        let text = r#"{"input":"Rechnung 1","expected_output":"A"}
{"prompt":"Rechnung 2","completion":{"total":2}}
{"messages":[{"role":"system","content":"s"},{"role":"user","content":"Rechnung 3"},{"role":"assistant","content":"C"}]}

not json
{"input":"only input"}
"#;
        let p = parse("x.jsonl", text).unwrap();
        assert_eq!(
            p.rows,
            vec![
                ("Rechnung 1".into(), "A".into()),
                ("Rechnung 2".into(), r#"{"total":2}"#.into()),
                ("Rechnung 3".into(), "C".into()),
            ]
        );
        assert_eq!(
            p.errors,
            vec![
                LineError {
                    line: 5,
                    code: "NOT_JSON_OBJECT".into()
                },
                LineError {
                    line: 6,
                    code: "MISSING_FIELDS".into()
                },
            ]
        );
    }

    #[test]
    fn csv_handles_quotes_commas_and_line_breaks() {
        let text = "\u{feff}Input,Expected\r\n\"Gesamt 1.240,00 EUR\",\"{\"\"total\"\":1240}\"\r\n\"two\nlines\",ok\r\n,\r\nshort\r\n";
        let p = parse("x.CSV", text).unwrap();
        assert_eq!(
            p.rows,
            vec![
                ("Gesamt 1.240,00 EUR".into(), r#"{"total":1240}"#.into()),
                ("two\nlines".into(), "ok".into()),
            ]
        );
        assert_eq!(
            p.errors,
            vec![LineError {
                line: 5,
                code: "MISSING_FIELDS".into()
            }]
        );
    }

    #[test]
    fn unknown_files_and_headers_are_refused() {
        assert_eq!(parse("x.txt", "a").unwrap_err(), ImportError::UnknownFormat);
        assert_eq!(
            parse("x.csv", "a,b\n1,2\n").unwrap_err(),
            ImportError::NoColumns
        );
    }

    #[test]
    fn imported_secrets_are_redacted() {
        let (a, _, n) = redact_pair(
            "Pay to DE89 3704 0044 0532 0130 00 today",
            "ok",
            PrivacyLevel::Standard,
        );
        assert!(!a.contains("3704"), "{a}");
        assert_eq!(n, 1);
    }
}
