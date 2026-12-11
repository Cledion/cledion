//! The synthetic audit the report's tests and goldens read: five made-up processes over 30 days,
//! judged by the map and priced by the money model through their public functions, with the
//! bundled thresholds, estimates and defaults. No case, prompt or person anywhere.

use super::*;
use crate::map::bill::{self, BillLines, BillSource, TracedCost};
use crate::map::SourceSpan;
use crate::map::{estimates, judge, thresholds, MapFacts, ModelUse, OutputKind, ProcessFacts};
use crate::money::{self, CandidateInput, Goals, Load, ProcessInput, Workload};

pub const END: &str = "2026-11-30T00:00:00Z";
const DAYS: f64 = 30.0;

struct Made {
    key: &'static str,
    output: OutputKind,
    requests: u64,
    calls: u64,
    several: u64,
    repeated: u64,
    errors: u64,
    retried: u64,
    input_p50: f64,
    output_p50: f64,
    p95_ms: f64,
    cost: f64,
    model: &'static str,
    provider: &'static str,
    source: &'static str,
}

fn made() -> Vec<Made> {
    let base = |key, output, requests, cost, model, provider, source| Made {
        key,
        output,
        requests,
        calls: requests,
        several: 0,
        repeated: 0,
        errors: 0,
        retried: 0,
        input_p50: 812.0,
        output_p50: 23.0,
        p95_ms: 4_200.0,
        cost,
        model,
        provider,
        source,
    };
    vec![
        base(
            "prompt:invoice-extract",
            OutputKind::Json,
            60_000,
            2_700.0,
            "claude-sonnet-5-5",
            "anthropic",
            "langfuse",
        ),
        Made {
            repeated: 4_500,
            output_p50: 3.0,
            p95_ms: 5_000.0,
            ..base(
                "name:doc-type-classify",
                OutputKind::Label,
                30_000,
                4_800.0,
                "claude-opus-5",
                "anthropic",
                "langfuse",
            )
        },
        Made {
            calls: 4_320,
            errors: 320,
            retried: 300,
            p95_ms: 4_500.0,
            ..base(
                "prompt:ticket-fields",
                OutputKind::Json,
                4_000,
                150.0,
                "claude-haiku-5",
                "anthropic",
                "langfuse",
            )
        },
        Made {
            calls: 4_000,
            several: 1_000,
            output_p50: 140.0,
            p95_ms: 9_000.0,
            ..base(
                "name:order-change-agent",
                OutputKind::ToolCalls,
                1_000,
                900.0,
                "claude-sonnet-5-5",
                "anthropic",
                "langfuse",
            )
        },
        Made {
            p95_ms: 1_800.0,
            ..base(
                "prompt:supplier-date-extract",
                OutputKind::Json,
                12_000,
                1_200.0,
                "gpt-5.6-luna",
                "openai",
                "otel",
            )
        },
    ]
}

fn label(key: &str) -> String {
    key.split_once(':').map_or(key, |(_, l)| l).to_owned()
}

fn facts() -> MapFacts {
    MapFacts {
        kind: crate::map::facts::KIND.into(),
        schema_version: crate::map::facts::SCHEMA_VERSION.into(),
        read_at: END.into(),
        covered_days: DAYS,
        month_hours: None,
        processes: made()
            .iter()
            .map(|m| ProcessFacts {
                process_key: m.key.into(),
                requests: m.requests,
                calls: m.calls,
                requests_with_several_calls: m.several,
                repeated_input_calls: m.repeated,
                error_calls: m.errors,
                retried_calls: m.retried,
                input_tokens_p50: m.input_p50,
                input_tokens_max: 6_000,
                output_tokens_p50: m.output_p50,
                shared_prefix_tokens: None,
                output: m.output,
                rule_checkable: true,
                media_input: false,
                usable_cases: m.requests.min(5_000),
                requests_month: m.requests as f64,
                peak_rps: (m.requests as f64 / (DAYS * 86_400.0) * 20.0 * 100.0).round() / 100.0,
                latency_p95_ms: Some(m.p95_ms),
                monthly_cost_usd: Some(m.cost),
                monthly_input_cost_usd: None,
                models: vec![ModelUse {
                    model: m.model.into(),
                    calls: m.calls,
                    monthly_cost_usd: Some(m.cost),
                }],
                sources: vec![SourceSpan {
                    kind: m.source.into(),
                    plan: None,
                    oldest_trace_at: "2026-11-01T00:00:00Z".into(),
                }],
            })
            .collect(),
    }
}

fn seen() -> Vec<ProcessSeen> {
    made()
        .iter()
        .map(|m| ProcessSeen {
            process_key: m.key.into(),
            label: label(m.key),
            calls: m.calls,
            requests_per_day: m.requests as f64 / DAYS,
            monthly_cost_usd: Some(m.cost),
            cost_coverage: 1.0,
            models: vec![ModelSeen {
                model: m.model.into(),
                provider: Some(m.provider.into()),
                share: 1.0,
            }],
            latency_p50_ms: Some((m.p95_ms * 0.45).round() as i64),
            latency_p95_ms: Some(m.p95_ms as i64),
            error_rate: m.errors as f64 / m.calls as f64,
        })
        .collect()
}

fn bill_check() -> BillCheck {
    let mut lines =
        BillLines::new(BillSource::AnthropicCostReport, "2026-10-31T00:00:00Z", END).unwrap();
    for (model, usd) in [
        ("claude-sonnet-5-5", 3_900.0),
        ("claude-opus-5", 5_100.0),
        ("claude-haiku-5", 160.0),
    ] {
        lines.by_model.insert(model.into(), usd);
    }
    let traced: Vec<TracedCost> = made()
        .iter()
        .filter(|m| m.provider == "anthropic")
        .map(|m| TracedCost {
            model: m.model.into(),
            usd: m.cost,
        })
        .collect();
    bill::check(&lines, &traced, 0.1).unwrap()
}

fn job_record() -> DeletionPrinted {
    let item = |what: &str, how: &str, evidence: &str| DeletedItem {
        what: what.into(),
        bytes: None,
        how: how.into(),
        verified: true,
        evidence: Some(evidence.into()),
    };
    DeletionPrinted {
        record: RecordOf::MeasuringJob,
        path: "measuring-job/deletion-record.json".into(),
        job_id: Some("job-01JSYNTHETIC0000000000000".into()),
        mode: Some("aws".into()),
        region: Some("eu-central-1".into()),
        started_at: "2026-11-30T09:00:00Z".into(),
        finished_at: Some("2026-11-30T09:04:10Z".into()),
        deleted: vec![
            item(
                "instance i-0abc123def4567890",
                "terminated",
                "instance_state_terminated",
            ),
            item(
                "bucket objects cledion-job-synthetic",
                "deleted",
                "head_bucket_http_404",
            ),
            item(
                "stack cledion-job-synthetic",
                "deleted",
                "describe_stacks_not_found",
            ),
        ],
        kept: vec![KeptItem {
            path: "result.json".into(),
            bytes: 2_048,
            sha256: "ab".repeat(32),
        }],
        all_verified: true,
        key_source: None,
        left_in_place: Vec::new(),
    }
}

/// The first audit: no prompt or answer stored, so nothing measured; the map's estimates, the
/// bill check and a speed run's deletion record.
pub fn first_audit() -> Input {
    let defaults = money::defaults::bundled().unwrap();
    let estimates = estimates::bundled().unwrap();
    let judgement = judge(
        &facts(),
        &thresholds::bundled().unwrap(),
        &estimates,
        &defaults,
    )
    .unwrap();
    Input {
        audit: "Synthetic audit".into(),
        generated_at: "2026-12-06T12:00:00Z".into(),
        window: Window {
            end: END.into(),
            days: 30,
            covered_days: DAYS,
            first_call_at: Some("2026-10-31T00:00:00Z".into()),
            last_call_at: Some(END.into()),
        },
        region: "eu-central-1".into(),
        processes: seen(),
        judgement: Some(judgement),
        calls_left_out: Vec::new(),
        bill: Some(bill_check()),
        priced: Vec::new(),
        defaults,
        defaults_file: "bundled".into(),
        estimates,
        verdicts: Vec::new(),
        sources: vec![
            SourceRead {
                kind: "langfuse".into(),
                name: "Langfuse (cloud)".into(),
                host: Some("https://cloud.langfuse.com".into()),
                calls: 98_320,
                with_content: 0,
                redacted: 37,
                read_with: Some(vec![strict_read(ContentSetting::None)]),
            },
            SourceRead {
                kind: "otel".into(),
                name: "otel export".into(),
                host: None,
                calls: 12_000,
                with_content: 0,
                redacted: 5,
                read_with: Some(vec![strict_read(ContentSetting::None)]),
            },
        ],
        providers: vec![
            ProviderCalls {
                provider: Some("anthropic".into()),
                calls: 98_320,
                models: vec![
                    "claude-haiku-5".into(),
                    "claude-opus-5".into(),
                    "claude-sonnet-5-5".into(),
                ],
            },
            ProviderCalls {
                provider: Some("openai".into()),
                calls: 12_000,
                models: vec!["gpt-5.6-luna".into()],
            },
        ],
        frozen_cases: 0,
        outbox: Vec::new(),
        imported_predictions: Vec::new(),
        imports_holding_cases: 0,
        settled_answers: 0,
        predictions_kept: Vec::new(),
        close_record: None,
        job_record: Some(job_record()),
        not_printed: Vec::new(),
        key_from_environment: false,
        found_by_scan: Vec::new(),
        scan: Some(ScanFound {
            processes: vec![ScanProcess {
                process_key: "code:app/tickets.py::route".into(),
                repository: "helpdesk".into(),
                decision: "test_first".into(),
                reasons: vec!["not_read_by_a_model".into()],
                candidate: None,
                problems: Vec::new(),
            }],
            call_sites: 3,
            leads_not_explained: 1,
            unpriced_libraries: Vec::new(),
            warnings: Vec::new(),
        }),
    }
}

/// One strict read of a source with `content`, clearing nothing.
pub fn strict_read(content: ContentSetting) -> ReadSettings {
    ReadSettings {
        privacy: PrivacySetting::Strict,
        content,
        reads: 1,
        cleared: 0,
    }
}

/// The same audit with invoice-extract measured: the golden 1.2 verdict (close: an open model
/// after post-training), its tuned candidate priced by the money model with the verdict's
/// throughput, the cases stored to freeze it, a test set in the outbox and close's record.
pub fn measured_audit() -> Input {
    let mut input = first_audit();
    let golden = include_bytes!("../../../../fixtures/golden/1.2/verdict.json");
    let file = crate::verdict::parse(golden).unwrap();
    let throughput = money::measured_throughput(&file).cloned();
    let key = "prompt:invoice-extract";
    let per_month = input.defaults.hours_a_month / (DAYS * 24.0);
    let process = ProcessInput {
        process_key: key.into(),
        basis: Basis::Measured,
        today_usd_month: 2_700.0 * per_month,
        requests_month: 60_000.0 * per_month,
        input_tokens: 891.0,
        output_tokens: 60.0,
        today_p95_ms: Some(4_200.0),
        today_ttft_ms: None,
        workload: Workload::Online(Load::PeakRps(0.46)),
        goals: Goals::default(),
        throughput: None,
        one_time_usd: None,
    };
    let candidates = [CandidateInput {
        model: "qwen3.5-4b".into(),
        tuned: true,
        gpu: None,
        throughput: throughput.clone(),
    }];
    input
        .priced
        .push(money::evaluate_candidates(&process, &candidates, &input.defaults).unwrap());
    let shown = crate::report::ProcessInput {
        key: key.into(),
        label: "invoice-extract".into(),
        requests_per_day: 2_000.0,
        monthly_cost_usd: Some(2_700.0),
        model: Some("claude-sonnet-5-5".into()),
        card_status: Some("confirmed".into()),
        test_set: None,
        verdict: None,
    };
    let view = crate::report::verdict_report(
        &shown,
        &crate::report::VerdictInput {
            file: file.clone(),
            file_sha256: "cd".repeat(32),
        },
    );
    input.verdicts.push(MeasuredVerdict {
        process_key: key.into(),
        label: "invoice-extract".into(),
        decision: file.verdict,
        finished_at: file.run.finished_at.clone(),
        throughput_measured_at: throughput.map(|t| t.measured_at),
        facts: view.facts,
        gate_four: super::gate_four(&file),
    });
    input.sources[0].with_content = 98_320;
    input.sources[0].read_with = Some(vec![strict_read(ContentSetting::Redacted)]);
    input.frozen_cases = 623;
    input.outbox.push(SetLeft {
        path: "testsets/invoice-extract-0123456789abcdef0123456789abcdef/cases.jsonl".into(),
        bytes: 51_200,
        sha256: "ef".repeat(32),
        cases: Some(623),
    });
    input.close_record = Some(DeletionPrinted {
        record: RecordOf::Close,
        path: "deletion-record.json".into(),
        job_id: None,
        mode: None,
        region: None,
        started_at: "2026-12-06T13:00:00Z".into(),
        finished_at: Some("2026-12-06T13:00:02Z".into()),
        deleted: vec![DeletedItem {
            what: "store.db".into(),
            bytes: Some(413_696),
            how: "overwritten then removed".into(),
            verified: true,
            evidence: None,
        }],
        kept: vec![KeptItem {
            path: "report/report.json".into(),
            bytes: 40_960,
            sha256: "12".repeat(32),
        }],
        all_verified: true,
        key_source: Some("file".into()),
        left_in_place: Vec::new(),
    });
    input
}
