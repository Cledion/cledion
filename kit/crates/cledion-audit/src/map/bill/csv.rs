//! A bill export file, the fallback when the cost API cannot be used: CSV (RFC 4180) with a
//! header row naming a `model` column and a `cost_usd` column (any case, any order; other
//! columns are ignored). A row with an empty model counts in the whole bill, under no model.

use super::{BillError, BillLines, BillSource};

/// A bill export larger than this is refused unread.
pub const MAX_BYTES: usize = 16 * 1024 * 1024;
/// A record with more fields than this is refused: a bill export has tens of columns, and a record's
/// fields are held until it ends.
pub const MAX_FIELDS: usize = 256;

fn bad(what: impl Into<String>) -> BillError {
    BillError::CsvInvalid(what.into())
}

fn blank(record: &[String]) -> bool {
    record.len() == 1 && record[0].trim().is_empty()
}

/// Splits RFC 4180 text into records of fields and hands each record that is not blank to `each`
/// as it ends, so no more than one record is held: quoted fields may hold commas, line breaks and
/// doubled quotes; records end at LF or CRLF.
fn records(
    text: &str,
    mut each: impl FnMut(Vec<String>) -> Result<(), BillError>,
) -> Result<(), BillError> {
    let mut record = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    // Records handed on so far: the line numbers `read` names, the header being line 1.
    let mut handed = 0;
    // RFC 4180: after a closing quote comes a comma, a line end or the end of the input.
    let mut closed = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    field.push('"');
                }
                '"' => {
                    quoted = false;
                    closed = true;
                }
                _ => field.push(c),
            }
            continue;
        }
        if closed {
            closed = false;
            let line_end = c == '\n' || (c == '\r' && chars.peek() == Some(&'\n'));
            if c != ',' && !line_end {
                return Err(bad("text after a closing quote"));
            }
        }
        match c {
            '"' if field.is_empty() => quoted = true,
            '"' => return Err(bad("a quote inside an unquoted field")),
            ',' => {
                record.push(std::mem::take(&mut field));
                if record.len() >= MAX_FIELDS {
                    return Err(BillError::CsvTooManyFields(handed + 1));
                }
            }
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' => {
                record.push(std::mem::take(&mut field));
                let done = std::mem::take(&mut record);
                if !blank(&done) {
                    handed += 1;
                    each(done)?;
                }
            }
            _ => field.push(c),
        }
    }
    if quoted {
        return Err(bad("a quoted field is not closed"));
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        if !blank(&record) {
            each(record)?;
        }
    }
    Ok(())
}

/// Reads a bill export over the window it covers, adding each row as it is parsed.
pub fn read(bytes: &[u8], window_start: &str, window_end: &str) -> Result<BillLines, BillError> {
    if bytes.len() > MAX_BYTES {
        return Err(bad("larger than 16 MiB"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| bad("not UTF-8"))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // The model and cost columns and the bill, once the header row is read.
    let mut state: Option<(usize, usize, BillLines)> = None;
    let mut line = 1;
    records(text, |row| {
        let Some((model, cost, lines)) = state.as_mut() else {
            let column = |name: &str| row.iter().position(|h| h.trim().eq_ignore_ascii_case(name));
            let (Some(model), Some(cost)) = (column("model"), column("cost_usd")) else {
                return Err(bad(
                    "the header must name a model column and a cost_usd column",
                ));
            };
            let lines = BillLines::new(BillSource::CsvExport, window_start, window_end)?;
            state = Some((model, cost, lines));
            return Ok(());
        };
        line += 1;
        let (Some(m), Some(c)) = (row.get(*model), row.get(*cost)) else {
            return Err(bad(format!("line {line} has too few columns")));
        };
        let usd: f64 = c
            .trim()
            .parse()
            .map_err(|_| bad(format!("line {line}: cost_usd is not a number")))?;
        lines.add(Some(m.as_str()), usd).map_err(|e| match e {
            BillError::TooManyModels => e,
            _ => bad(format!(
                "line {line}: the model or the cost is out of range"
            )),
        })
    })?;
    state
        .map(|(_, _, lines)| lines)
        .ok_or_else(|| bad("no header row"))
}

#[cfg(test)]
mod tests {
    use super::super::MAX_MODELS;
    use super::*;

    const START: &str = "2026-11-01T00:00:00Z";
    const END: &str = "2026-12-01T00:00:00Z";

    /// Inline: the repository ignores `*.csv` files outside `tests/fixtures/`.
    const EXPORT: &str = "date,model,cost_usd,note\n\
        2026-11-03,gpt-5.6-luna,200.25,\n\
        2026-11-03,claude-sonnet-5-5,1210.00,\"monthly, both directions\"\n\
        2026-11-17,gpt-5.6-luna,212.25,\n\
        2026-11-30,,12.00,\"a tool fee, no model\"\n";

    #[test]
    fn a_bill_export_reads_by_model() {
        let lines = read(EXPORT.as_bytes(), START, END).unwrap();
        assert_eq!(lines.source, BillSource::CsvExport);
        assert_eq!(lines.by_model["gpt-5.6-luna"], 412.5);
        assert_eq!(lines.by_model["claude-sonnet-5-5"], 1_210.0);
        assert_eq!(lines.unattributed_usd, 12.0);
        assert_eq!(lines.by_model.len(), 2);
    }

    #[test]
    fn quotes_crlf_and_a_bom_are_read_as_rfc_4180_has_them() {
        let text = "\u{feff}Date,Cost_USD,Model\r\n2026-11-02,\"1,0\"\"\",x\r\n";
        assert!(read(text.as_bytes(), START, END).is_err());
        let text =
            "\u{feff}Date,Cost_USD,Model\r\n\"2026-11-02, a Monday\",3.5,\"gpt-5.6-luna\"\r\n\r\n";
        let lines = read(text.as_bytes(), START, END).unwrap();
        assert_eq!(lines.by_model["gpt-5.6-luna"], 3.5);
    }

    #[test]
    fn a_file_without_the_columns_or_with_a_bad_row_is_refused_by_line() {
        let e = read(b"model,amount\nm,1\n", START, END).unwrap_err();
        assert_eq!(e.code(), "bill_csv_invalid");
        let e = read(b"model,cost_usd\nm,lots\n", START, END).unwrap_err();
        assert!(e.to_string().contains("line 2"), "{e}");
        let e = read(b"model,cost_usd\nm\n", START, END).unwrap_err();
        assert!(e.to_string().contains("too few columns"), "{e}");
        assert!(read(b"model,cost_usd\n\"m,1\n", START, END).is_err());
    }

    #[test]
    fn text_after_a_closing_quote_is_refused() {
        for text in [
            "model,cost_usd\nm,\"1\"2\n",
            "model,cost_usd\nm,\"1\"000000\n",
            "model,cost_usd\nm,\"-\"1e12\n",
            "model,cost_usd\n\"gpt-5.6-luna\"x,5\n",
        ] {
            let e = read(text.as_bytes(), START, END).unwrap_err();
            assert_eq!(e.code(), "bill_csv_invalid", "{text}");
        }
        let fine = read(b"model,cost_usd\n\"m\",\"1\"\r\n\"n\",\"2\"", START, END).unwrap();
        assert_eq!((fine.by_model["m"], fine.by_model["n"]), (1.0, 2.0));
    }

    #[test]
    fn a_record_wider_than_the_cap_is_refused_by_line() {
        let row = |fields: usize| format!("model,cost_usd\nm,1{}\n", ",".repeat(fields - 2));
        let lines = read(row(MAX_FIELDS).as_bytes(), START, END).unwrap();
        assert_eq!(lines.by_model["m"], 1.0);
        let e = read(row(MAX_FIELDS + 1).as_bytes(), START, END).unwrap_err();
        assert_eq!(e.code(), "bill_csv_too_many_fields");
        assert!(e.to_string().contains("line 2"), "{e}");
    }

    #[test]
    fn a_bill_naming_more_models_than_the_cap_is_refused() {
        let bill = |models: usize| {
            let rows: String = (0..models).map(|i| format!("m{i},1\n")).collect();
            format!("model,cost_usd\n{rows}m0,1\n")
        };
        let lines = read(bill(MAX_MODELS).as_bytes(), START, END).unwrap();
        assert_eq!(lines.by_model.len(), MAX_MODELS);
        assert_eq!(lines.by_model["m0"], 2.0);
        let e = read(bill(MAX_MODELS + 1).as_bytes(), START, END).unwrap_err();
        assert_eq!(e.code(), "bill_too_many_models");
    }
}
