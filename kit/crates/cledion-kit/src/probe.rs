//! What a file source's traces carry: per field, how many calls have it and what fills it.

use std::path::Path;

use cledion_redact::PrivacyLevel;
use cledion_traces::{files, Pseudonymiser, SourceKind, TraceRow};
use serde::Serialize;

use crate::config::{Content, CONTENT_NONE_SETTING};

/// A field the audit reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    Input,
    Output,
    Tokens,
    Cost,
    Latency,
    TraceIds,
    Sessions,
    Users,
}

/// The fields in the order they are reported.
pub const FIELDS: [Field; 8] = [
    Field::Input,
    Field::Output,
    Field::Tokens,
    Field::Cost,
    Field::Latency,
    Field::TraceIds,
    Field::Sessions,
    Field::Users,
];

impl Field {
    pub fn as_str(self) -> &'static str {
        match self {
            Field::Input => "input",
            Field::Output => "output",
            Field::Tokens => "tokens",
            Field::Cost => "cost",
            Field::Latency => "latency",
            Field::TraceIds => "trace_ids",
            Field::Sessions => "sessions",
            Field::Users => "users",
        }
    }

    fn of(self, row: &TraceRow) -> bool {
        match self {
            Field::Input => row.input_json.is_some(),
            Field::Output => row.output_json.is_some(),
            Field::Tokens => row.tokens_in.is_some() && row.tokens_out.is_some(),
            Field::Cost => row.cost_usd.is_some() || cledion_engine::estimable(row),
            Field::Latency => row.latency_ms.is_some(),
            Field::TraceIds => !row.external_trace_id.is_empty(),
            Field::Sessions => row.session_group.is_some(),
            Field::Users => row.user_group.is_some(),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct FieldCount {
    pub field: Field,
    pub present: usize,
    pub missing: usize,
    /// What turns it on at the source, when calls lack it.
    pub fix: Option<&'static str>,
    /// Why the audit does not store it, in place of a fix.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_stored: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct FileProbe {
    pub files: usize,
    pub skipped_files: usize,
    pub bad_lines: usize,
    pub calls: usize,
    pub fields: Vec<FieldCount>,
}

/// The switch at a file source that fills `field`.
pub fn fix(kind: SourceKind, field: Field) -> &'static str {
    use Field::*;
    use SourceKind::{Bedrock, Otel, Vertex};
    match (kind, field) {
        (Otel, Input | Output) => {
            "turn on message content capture as capture/guides/ in the kit's repository says: \
             OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=span_only for Python's GenAI \
             instrumentation, =true for Node's (with its logs exported), or \
             ANTHROPIC_OPEN_TELEMETRY_TRACES_CONTENT_MODE=content for the anthropic SDK's own \
             tracing"
        }
        (Otel, Tokens) => {
            "use an instrumentation that records gen_ai.usage.input_tokens and output_tokens"
        }
        (Otel, Sessions) => "set gen_ai.conversation.id on each span",
        (Otel, Users) => "set user.id on each span (it is stored only as a keyed hash)",
        (Bedrock, Input | Output) => {
            "turn on text data delivery in Bedrock's model invocation logging"
        }
        (Bedrock, Sessions | Users) => {
            "pass requestMetadata (session and user ids) with each call; stored only as keyed hashes"
        }
        (Vertex, Input | Output) => {
            "turn on request-response logging for the endpoint, with the full request and response"
        }
        (Vertex, Latency) => {
            "export the log's metadata with each row: its request_latency is the latency"
        }
        (Vertex, Sessions | Users) => {
            "set labels for the session and user on each request; stored only as keyed hashes"
        }
        (_, Cost) => {
            "record the model and its token counts: a call without a cost is priced from \
             config/models/prices.json when both are known"
        }
        (_, Latency) => "export each call's start and end time",
        (_, TraceIds) => "export the trace id with each call",
        (_, Input | Output | Tokens | Sessions | Users) => {
            "the source's export does not carry it"
        }
    }
}

/// Reads a file source's files in place, stores nothing, and counts each field over the calls.
pub fn files_probe(
    kind: SourceKind,
    path: &Path,
    content: Content,
) -> Result<FileProbe, cledion_traces::TraceError> {
    use rand::RngCore as _;
    let list = files::list(path)?;
    let mut key = [0u8; 32];
    rand::rng().fill_bytes(&mut key);
    let pseudo = Pseudonymiser::new(key);
    let mut read = files::Read::default();
    let mut present = [0usize; FIELDS.len()];
    let mut calls = 0usize;
    for f in &list {
        for doc in files::documents(f, &mut read) {
            for row in cledion_traces::file_rows(kind, &doc, &pseudo, PrivacyLevel::Strict) {
                calls += 1;
                for (i, field) in FIELDS.iter().enumerate() {
                    if field.of(&row) {
                        present[i] += 1;
                    }
                }
            }
        }
    }
    let fields = FIELDS
        .iter()
        .zip(present)
        .map(|(field, present)| {
            let missing = calls - present;
            let not_stored = (content == Content::None
                && matches!(field, Field::Input | Field::Output))
            .then_some(CONTENT_NONE_SETTING);
            FieldCount {
                field: *field,
                present,
                missing,
                fix: (not_stored.is_none() && (missing > 0 || calls == 0))
                    .then(|| fix(kind, *field)),
                not_stored,
            }
        })
        .collect();
    Ok(FileProbe {
        files: read.files,
        skipped_files: read.skipped_files,
        bad_lines: read.bad_lines,
        calls,
        fields,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> TraceRow {
        TraceRow {
            external_trace_id: "t".into(),
            external_span_id: "s".into(),
            process_key: None,
            prompt_name: None,
            prompt_version: None,
            span_name: None,
            provider: None,
            model: Some("claude-sonnet-5-5".into()),
            system_text: None,
            input_json: Some("{}".into()),
            tools_json: None,
            output_json: None,
            tokens_in: Some(10),
            cache_read_tokens: None,
            cache_write_tokens: None,
            tokens_out: Some(2),
            cost_usd: None,
            latency_ms: None,
            is_error: false,
            split_group: None,
            user_group: None,
            session_group: Some("g".into()),
            redaction_count: 0,
            started_at: "2026-11-20T09:00:00Z".into(),
        }
    }

    #[test]
    fn a_cost_the_price_table_gives_counts_as_present() {
        let r = row();
        assert!(Field::Cost.of(&r), "the model is in the price table");
        let unknown = TraceRow {
            model: Some("a-model-without-a-price".into()),
            ..row()
        };
        assert!(!Field::Cost.of(&unknown));
        assert!(Field::Input.of(&r) && !Field::Output.of(&r) && Field::Sessions.of(&r));
    }

    #[test]
    fn each_file_kind_names_its_own_switch_for_content() {
        let fixes: Vec<&str> = [SourceKind::Otel, SourceKind::Bedrock, SourceKind::Vertex]
            .into_iter()
            .map(|k| fix(k, Field::Input))
            .collect();
        // The values capture/guides/ gives: Python's instrumentation reads no `true`.
        assert!(fixes[0].contains("OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=span_only"));
        assert!(fixes[0].contains("ANTHROPIC_OPEN_TELEMETRY_TRACES_CONTENT_MODE=content"));
        assert!(fixes[0].contains("capture/guides/"));
        assert!(!fixes[0].contains("CAPTURE_MESSAGE_CONTENT=true"));
        assert!(fixes[1].contains("Bedrock"));
        assert!(fixes[2].contains("request-response logging"));
    }
}
