//! What a source's traces carry, before anything is stored: for each field the audit reads,
//! how many calls have it, how many lack it, and the switch at the source that fills the gap.
//! One public function per source; the command line only prints the [`Probe`] it returns.
//!
//! File and export sources are read in place from a path. API sources (Langfuse, LangSmith,
//! Datadog) are probed from the rows a first page gave, so this crate makes no call of its own
//! for a probe. Every code a probe writes is lower snake case.
//!
//! `cost` counts the calls whose source recorded a cost. A call without one is priced later
//! from the price table when its model and both token counts are known; the fix says so
//! (`price_list`), and a caller that holds the price table may count those calls as priced.

use std::path::Path;

use cledion_redact::PrivacyLevel;
use serde::{Deserialize, Serialize};

use crate::batch::Batch;
use crate::mapped::ColumnMapping;
use crate::{read_files, ExportRows, FileSource, Pseudonymiser, TraceError, TraceRow};

/// The sources a probe knows, as the command line names them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Langfuse,
    Langsmith,
    Datadog,
    Otel,
    Bedrock,
    Vertex,
    LangfuseBlob,
    LangsmithBulk,
    OpenaiBatch,
    AnthropicBatch,
    Csv,
    Jsonl,
}

impl Source {
    pub const ALL: [Source; 12] = [
        Source::Langfuse,
        Source::Langsmith,
        Source::Datadog,
        Source::Otel,
        Source::Bedrock,
        Source::Vertex,
        Source::LangfuseBlob,
        Source::LangsmithBulk,
        Source::OpenaiBatch,
        Source::AnthropicBatch,
        Source::Csv,
        Source::Jsonl,
    ];

    /// Its lower snake name, as serialised.
    pub fn code(self) -> &'static str {
        match self {
            Source::Langfuse => "langfuse",
            Source::Langsmith => "langsmith",
            Source::Datadog => "datadog",
            Source::Otel => "otel",
            Source::Bedrock => "bedrock",
            Source::Vertex => "vertex",
            Source::LangfuseBlob => "langfuse_blob",
            Source::LangsmithBulk => "langsmith_bulk",
            Source::OpenaiBatch => "openai_batch",
            Source::AnthropicBatch => "anthropic_batch",
            Source::Csv => "csv",
            Source::Jsonl => "jsonl",
        }
    }
}

/// The fields the audit reads, in the order they are reported. The first eight are those
/// `cledion-kit`'s probe reports.
pub const FIELDS: [&str; 10] = [
    "input",
    "output",
    "tokens",
    "cost",
    "latency",
    "trace_ids",
    "sessions",
    "users",
    "prompt_names",
    "prompt_versions",
];

/// The switch that fills a field: a stable lower snake code and what to do, for a person.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fix {
    pub code: String,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldCount {
    pub field: String,
    pub present: usize,
    pub missing: usize,
    /// What fills it at the source, when some calls lack it (or no call was found).
    pub fix: Option<Fix>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    pub source: Source,
    /// Files read (0 for an API source).
    pub files: usize,
    /// Model-call records found; a record without a start time or an id becomes no call.
    pub records: usize,
    pub calls: usize,
    /// Calls the source marks as failed.
    pub errors: usize,
    pub fields: Vec<FieldCount>,
}

impl Probe {
    /// The count for one of [`FIELDS`].
    pub fn field(&self, name: &str) -> Option<&FieldCount> {
        self.fields.iter().find(|f| f.field == name)
    }
}

/// Whether a row carries a field. A reader fills a missing trace id with the call's own id, so
/// only a trace id that differs from it came from the source.
pub fn has(row: &TraceRow, field: &str) -> bool {
    match field {
        "input" => row.input_json.is_some() || row.system_text.is_some(),
        "output" => row.output_json.is_some(),
        "tokens" => row.tokens_in.is_some() && row.tokens_out.is_some(),
        "cost" => row.cost_usd.is_some(),
        "latency" => row.latency_ms.is_some(),
        "trace_ids" => {
            !row.external_trace_id.is_empty() && row.external_trace_id != row.external_span_id
        }
        "sessions" => row.session_group.is_some(),
        "users" => row.user_group.is_some(),
        "prompt_names" => row.prompt_name.is_some(),
        "prompt_versions" => row.prompt_version.is_some(),
        _ => false,
    }
}

/// Counts every field over rows already read.
pub fn of_rows(source: Source, files: usize, records: usize, rows: &[TraceRow]) -> Probe {
    let fields = FIELDS
        .iter()
        .map(|field| {
            let present = rows.iter().filter(|r| has(r, field)).count();
            let missing = rows.len() - present;
            FieldCount {
                field: (*field).to_string(),
                present,
                missing,
                fix: (missing > 0 || rows.is_empty()).then(|| fix(source, field)),
            }
        })
        .collect();
    Probe {
        source,
        files,
        records,
        calls: rows.len(),
        errors: rows.iter().filter(|r| r.is_error).count(),
        fields,
    }
}

fn of_export(source: Source, out: &ExportRows) -> Probe {
    of_rows(source, out.files, out.records, &out.rows)
}

/// A probe reads and redacts as a reader does, but keeps nothing: the key only has to be
/// stable for the length of the probe.
fn pseudo() -> Pseudonymiser {
    Pseudonymiser::new([0x5a; 32])
}

const LEVEL: PrivacyLevel = PrivacyLevel::Strict;

/// Langfuse, from the rows of a first page of observations.
pub fn langfuse(rows: &[TraceRow]) -> Probe {
    of_rows(Source::Langfuse, 0, rows.len(), rows)
}

/// LangSmith, from the rows of a first page of runs.
pub fn langsmith(rows: &[TraceRow]) -> Probe {
    of_rows(Source::Langsmith, 0, rows.len(), rows)
}

/// Datadog LLM Observability, from the rows of a first page of spans.
pub fn datadog(rows: &[TraceRow]) -> Probe {
    of_rows(Source::Datadog, 0, rows.len(), rows)
}

/// Any file source, read as the engine's import reads it ([`read_files`]).
pub fn files(source: &FileSource<'_>) -> Result<Probe, TraceError> {
    let out = read_files(source, &pseudo(), LEVEL)?;
    Ok(of_export(source.source(), &out))
}

/// OpenTelemetry OTLP JSON files: spans, joined to their `gen_ai.*` log records.
pub fn otel(path: &Path) -> Result<Probe, TraceError> {
    files(&FileSource::Otel(path))
}

/// Bedrock model invocation logs.
pub fn bedrock(path: &Path) -> Result<Probe, TraceError> {
    files(&FileSource::Bedrock(path))
}

/// Vertex AI request-response logs (BigQuery rows exported as JSON).
pub fn vertex(path: &Path) -> Result<Probe, TraceError> {
    files(&FileSource::Vertex(path))
}

/// A Langfuse blob storage export (JSON Lines or JSON; Parquet is refused).
pub fn langfuse_blob(root: &Path) -> Result<Probe, TraceError> {
    files(&FileSource::LangfuseBlob(root))
}

/// A LangSmith bulk export: refused while Parquet is not read.
pub fn langsmith_bulk(root: &Path) -> Result<Probe, TraceError> {
    files(&FileSource::LangsmithBulk(root))
}

/// One OpenAI batch folder.
pub fn openai_batch(b: &Batch<'_>) -> Result<Probe, TraceError> {
    files(&FileSource::OpenaiBatch(b.clone()))
}

/// One Anthropic message batch folder.
pub fn anthropic_batch(b: &Batch<'_>) -> Result<Probe, TraceError> {
    files(&FileSource::AnthropicBatch(b.clone()))
}

/// A CSV call log read through a column mapping.
pub fn csv(path: &Path, mapping: &ColumnMapping) -> Result<Probe, TraceError> {
    files(&FileSource::Csv(path, mapping))
}

/// A JSON Lines call log read through a column mapping.
pub fn jsonl(path: &Path, mapping: &ColumnMapping) -> Result<Probe, TraceError> {
    files(&FileSource::Jsonl(path, mapping))
}

fn f(code: &str, text: &str) -> Fix {
    Fix {
        code: code.to_string(),
        text: text.to_string(),
    }
}

const HASHED: &str = "; it is stored only as a keyed hash";

/// The switch at the source that fills `field`.
pub fn fix(source: Source, field: &str) -> Fix {
    use Source::*;
    let content = matches!(field, "input" | "output");
    let ids = matches!(field, "sessions" | "users");
    let prompt = matches!(field, "prompt_names" | "prompt_versions");
    match source {
        _ if field == "cost" => match source {
            Bedrock => f(
                "price_list",
                "Bedrock's logs carry no cost: each call is priced from \
                 config/models/prices.json when its model and both token counts are known",
            ),
            Csv | Jsonl => f(
                "price_list",
                "map a cost column, or let each call be priced from config/models/prices.json \
                 when its model and both token counts are known",
            ),
            _ => f(
                "price_list",
                "nothing to switch on: a call without a recorded cost is priced from \
                 config/models/prices.json when its model and both token counts are known",
            ),
        },
        Csv | Jsonl => f(
            "map_column",
            "name the column that holds it in the mapping file (cledion.trace_mapping)",
        ),
        Langfuse | LangfuseBlob if content => f(
            "capture_io",
            "log each generation's input and output (the SDK's capture_input and capture_output, \
             and no mask that blanks them)",
        ),
        Langfuse | LangfuseBlob if field == "tokens" => f(
            "usage_details",
            "pass the provider's usage to each generation (usage_details), or use an integration \
             that does",
        ),
        Langfuse | LangfuseBlob if ids => f(
            "trace_attributes",
            &format!("set session_id and user_id on each trace{HASHED}"),
        ),
        Langfuse | LangfuseBlob if prompt => f(
            "link_prompt",
            "fetch the prompt from Langfuse prompt management and link it to the generation",
        ),
        Langsmith | LangsmithBulk if content => f(
            "unhide_io",
            "unset LANGSMITH_HIDE_INPUTS and LANGSMITH_HIDE_OUTPUTS (or the client's hide_inputs \
             and hide_outputs)",
        ),
        Langsmith | LangsmithBulk if field == "tokens" => f(
            "usage_metadata",
            "return usage_metadata on the model run's output message",
        ),
        Langsmith | LangsmithBulk if ids => f(
            "run_metadata",
            &format!("set session_id (or thread_id) and user_id in each run's metadata{HASHED}"),
        ),
        Langsmith | LangsmithBulk if prompt => f(
            "run_metadata",
            "set prompt_name and prompt_version in each run's metadata",
        ),
        Datadog if content => f(
            "capture_io",
            "send each LLM span's input and output to LLM Observability",
        ),
        Datadog if ids || prompt => f(
            "span_tags",
            &format!(
                "tag each LLM span with session_id, user_id, prompt_name and prompt_version{HASHED}"
            ),
        ),
        Otel if content => f(
            "capture_message_content",
            "turn on message content capture as capture/guides/ in the kit's repository says: \
             OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=span_only for Python's GenAI \
             instrumentation, =true for Node's (with its logs exported), or \
             ANTHROPIC_OPEN_TELEMETRY_TRACES_CONTENT_MODE=content for the anthropic SDK's own \
             tracing",
        ),
        Otel if field == "tokens" => f(
            "usage_attributes",
            "use an instrumentation that records gen_ai.usage.input_tokens and output_tokens",
        ),
        Otel if field == "sessions" => f(
            "conversation_id",
            &format!("set gen_ai.conversation.id on each span{HASHED}"),
        ),
        Otel if field == "users" => f(
            "user_id_attribute",
            &format!("set user.id on each span{HASHED}"),
        ),
        Otel if prompt => f(
            "prompt_attributes",
            "set gen_ai.prompt.name and gen_ai.prompt.version on each span: semantic conventions \
             1.37 name neither",
        ),
        Bedrock if content => f(
            "text_data_delivery",
            "turn on text data delivery in Bedrock's model invocation logging",
        ),
        Bedrock if field == "trace_ids" => f(
            "not_in_format",
            "Bedrock's logs carry no trace id apart from the request id, so the export cannot \
             fill it",
        ),
        Bedrock if ids || prompt => f(
            "request_metadata",
            &format!(
                "pass requestMetadata with each call (session_id, user_id, prompt_name, \
                 prompt_version){HASHED}"
            ),
        ),
        Bedrock if field == "latency" => f(
            "converse_api",
            "only the Converse API logs a call's latency (metrics.latencyMs); InvokeModel's logs \
             carry none",
        ),
        Vertex if content || field == "tokens" => f(
            "request_response_logging",
            "turn on request-response logging for each model, as capture/guides/clouds.md in the \
             kit's repository says, and export the table's full_request and full_response",
        ),
        Vertex if ids || prompt => f(
            "request_labels",
            &format!(
                "set labels on each request (session_id, user_id, prompt_name, prompt_version){HASHED}"
            ),
        ),
        OpenaiBatch | AnthropicBatch if field == "latency" => f(
            "not_in_format",
            "a batch's results carry no per-call timing; the audit measures latency live",
        ),
        OpenaiBatch | AnthropicBatch if field == "output" || field == "tokens" => f(
            "results_file",
            "keep the batch's results (and errors) file next to its requests; a failed or \
             expired request has no answer",
        ),
        OpenaiBatch if ids || prompt || field == "trace_ids" => f(
            "request_metadata",
            &format!(
                "put trace_id, session_id, user_id, prompt_name and prompt_version in each \
                 request's metadata{HASHED}"
            ),
        ),
        AnthropicBatch if field == "users" => f(
            "request_metadata",
            &format!("set metadata.user_id on each request{HASHED}"),
        ),
        AnthropicBatch if ids || prompt || field == "trace_ids" => f(
            "not_in_format",
            "a message batch carries no session, trace or prompt version; the process is the \
             folder's",
        ),
        _ if field == "latency" => f("export_times", "export each call's start and end time"),
        _ if field == "trace_ids" => f("export_trace_id", "export the trace id with each call"),
        _ if field == "tokens" => f(
            "provider_usage",
            "record the provider's usage with each call; a failed call has none",
        ),
        _ if field == "output" => f(
            "capture_io",
            "log each call's answer; a failed call has none",
        ),
        _ => f(
            "not_in_format",
            "the source's format does not carry it",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> TraceRow {
        TraceRow {
            external_trace_id: "t".into(),
            external_span_id: "s".into(),
            process_key: None,
            prompt_name: Some("triage".into()),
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
            latency_ms: Some(900),
            is_error: true,
            split_group: None,
            user_group: None,
            session_group: Some("g".into()),
            redaction_count: 0,
            started_at: "2026-11-20T09:00:00Z".into(),
        }
    }

    #[test]
    fn a_probe_counts_each_field_and_names_the_switch_for_each_gap() {
        let rows = [
            row(),
            TraceRow {
                output_json: Some("\"x\"".into()),
                is_error: false,
                ..row()
            },
        ];
        let p = of_rows(Source::Otel, 1, 2, &rows);
        assert_eq!((p.calls, p.errors), (2, 1));
        let output = p.field("output").unwrap();
        assert_eq!((output.present, output.missing), (1, 1));
        assert_eq!(output.fix.as_ref().unwrap().code, "capture_message_content");
        let tokens = p.field("tokens").unwrap();
        assert_eq!((tokens.present, tokens.fix.as_ref()), (2, None));
        assert_eq!(
            p.field("prompt_versions")
                .unwrap()
                .fix
                .as_ref()
                .unwrap()
                .code,
            "prompt_attributes"
        );
        assert_eq!(
            p.field("cost").unwrap().fix.as_ref().unwrap().code,
            "price_list"
        );
        let json = serde_json::to_value(&p).unwrap();
        assert_eq!(json["source"], "otel");
        assert_eq!(json["fields"][0]["field"], "input");
        assert_eq!(serde_json::from_value::<Probe>(json.clone()).unwrap(), p);
        let mut extra = json.clone();
        extra["colour"] = "blue".into();
        assert!(serde_json::from_value::<Probe>(extra).is_err());
        let mut extra = json.clone();
        extra["fields"][0]["colour"] = "blue".into();
        assert!(serde_json::from_value::<Probe>(extra).is_err());
        let mut extra = json;
        extra["fields"][1]["fix"]["colour"] = "blue".into();
        assert!(serde_json::from_value::<Probe>(extra).is_err());
    }

    #[test]
    fn a_trace_id_counts_only_when_the_source_gave_one() {
        let filled = TraceRow {
            external_trace_id: "s".into(),
            ..row()
        };
        let p = of_rows(Source::AnthropicBatch, 1, 2, &[row(), filled]);
        let traces = p.field("trace_ids").unwrap();
        assert_eq!((traces.present, traces.missing), (1, 1));
        assert_eq!(traces.fix.as_ref().unwrap().code, "not_in_format");
    }

    #[test]
    fn a_hashed_trace_id_counts_only_when_the_source_gave_one() {
        let call = |trace: &str| crate::normal::Call {
            trace_id: trace.into(),
            span_id: "4111111111111111".into(),
            started_at: crate::normal::parse_time("2026-11-20T09:00:00Z"),
            ..crate::normal::Call::default()
        };
        let rows: Vec<TraceRow> = ["4012888888881881", ""]
            .into_iter()
            .filter_map(|t| crate::normal::finish(call(t), &pseudo(), LEVEL))
            .collect();
        assert!(rows.iter().all(|r| r.external_span_id.starts_with("h:")));
        let traces = of_rows(Source::Csv, 1, 2, &rows);
        let traces = traces.field("trace_ids").unwrap();
        assert_eq!((traces.present, traces.missing), (1, 1));
    }

    #[test]
    fn bedrock_s_trace_id_fix_does_not_send_the_company_to_request_metadata() {
        let fx = fix(Source::Bedrock, "trace_ids");
        assert_eq!(fx.code, "not_in_format");
        assert!(!fx.text.contains("requestMetadata"), "{}", fx.text);
        assert_eq!(fix(Source::Bedrock, "users").code, "request_metadata");
    }

    #[test]
    fn every_source_has_a_lower_snake_fix_for_every_field() {
        for source in Source::ALL {
            assert_eq!(
                serde_json::to_value(source).unwrap(),
                serde_json::Value::from(source.code())
            );
            for field in FIELDS {
                let fx = fix(source, field);
                assert!(
                    !fx.code.is_empty()
                        && fx.code.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                    "{source:?} {field}: {}",
                    fx.code
                );
                assert!(!fx.text.is_empty());
                assert!(
                    !fx.text.contains("(F"),
                    "{source:?} {field}: an internal id"
                );
            }
        }
    }

    #[test]
    fn otel_content_names_each_sdks_switch_as_the_capture_guides_give_it() {
        for field in ["input", "output"] {
            let fx = fix(Source::Otel, field);
            assert_eq!(fx.code, "capture_message_content");
            // Python's GenAI instrumentation reads `span_only`, never `true`.
            assert!(
                fx.text
                    .contains("OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=span_only"),
                "{}",
                fx.text
            );
            assert!(
                !fx.text.contains("CAPTURE_MESSAGE_CONTENT=true"),
                "{}",
                fx.text
            );
            assert!(fx.text.contains("=true for Node's"), "{}", fx.text);
            assert!(
                fx.text
                    .contains("ANTHROPIC_OPEN_TELEMETRY_TRACES_CONTENT_MODE=content"),
                "{}",
                fx.text
            );
        }
    }

    #[test]
    fn an_empty_source_names_every_switch() {
        let p = langfuse(&[]);
        assert_eq!(p.calls, 0);
        assert!(p.fields.iter().all(|f| f.fix.is_some()));
    }
}
