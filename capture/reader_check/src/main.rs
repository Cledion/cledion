//! The kit's OpenTelemetry reader (`cledion_traces::otel`) over a file or folder: one summary
//! line of counts, and no row, so a run on a company's capture copies none of its prompts or
//! replies into a terminal or a job log. It reads the documents of every file together, as the
//! kit's `read` does, so a call whose spans or log records came in different batches or files
//! counts as `read` counts it. Built inside a scratch copy of the kit's workspace by
//! `capture/reader_check/run.sh`; never part of the kit itself.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use cledion_redact::PrivacyLevel;
use cledion_traces::{files, otel, Pseudonymiser};
use serde_json::json;

fn main() -> ExitCode {
    let Some(root) = std::env::args().nth(1).map(PathBuf::from) else {
        eprintln!("usage: capture-reader-check <file-or-folder>");
        return ExitCode::from(2);
    };
    let paths = match files::list(&root) {
        Ok(paths) => paths,
        Err(error) => {
            eprintln!("unreadable: {}", error.code());
            return ExitCode::from(1);
        }
    };
    let pseudo = Pseudonymiser::new([7; 32]);
    let mut read = files::Read::default();
    let mut documents = 0usize;
    let mut operations: BTreeMap<String, usize> = BTreeMap::new();
    let mut processes: BTreeMap<String, usize> = BTreeMap::new();
    let (mut rows, mut errors, mut with_input, mut with_output, mut redactions) = (0, 0, 0, 0, 0);
    let mut docs = Vec::new();
    for path in &paths {
        for doc in files::documents(path, &mut read) {
            documents += 1;
            for (op, n) in otel::operations(&doc) {
                *operations.entry(op).or_default() += n;
            }
            docs.push(doc);
        }
    }
    for row in otel::rows_with_logs(&docs, &pseudo, PrivacyLevel::Standard) {
        rows += 1;
        errors += usize::from(row.is_error);
        with_input += usize::from(row.input_json.is_some());
        with_output += usize::from(row.output_json.is_some());
        redactions += row.redaction_count;
        let key = row.process_key.clone().unwrap_or_default();
        *processes.entry(key).or_default() += 1;
    }
    let summary = json!({
        "files": read.files,
        "skipped_files": read.skipped_files,
        "bad_lines": read.bad_lines,
        "documents": documents,
        "operations": operations,
        "rows": rows,
        "rows_by_process": processes,
        "errors": errors,
        "with_input": with_input,
        "with_output": with_output,
        "redactions_by_the_reader": redactions,
    });
    println!("{summary}");
    ExitCode::SUCCESS
}
