//! The money model's worked examples, each figure checked against its hand calculation, with the
//! bundled defaults: one L4 in eu-central-1 at $1.0064 an hour, so one always-on L4 costs
//! 730 × 1.0064 = $734.672 a month.
//!
//! Upkeep a month on an L4, untuned (expected case), for a process alone on its deployment:
//!   labelling       2 h × $60                       = 120
//!   evaluation      1 GPU-hour × 1.0064             =   1.0064
//!   rescoring       4/12 × (4 × 1.0064 + 2 × 100)   =  68.008533…
//!   retraining      untuned                         =   0
//!   new base model  1/12 × (8 × 1.0064 + 16 × 100)  = 134.004266…
//!   triage          1 h × $100                      = 100
//!   total                                           = 423.0192
//! Rescoring's and the new base model's people-hours are the deployment's, shared by its
//! processes: 4/12 × 2 × 100 = 66.666… and 1/12 × 16 × 100 = 133.333…, $200 a month.
//! Their GPU-hours stay per process. So n processes sharing pay 223.0192 + 200 ÷ n each.
//! Operations: 8 h × $100 = $800 a deployment.

use super::*;
use crate::verdict::{SweepPoint, Throughput};

const L4: f64 = 1.0064;
const GPU_MONTH: f64 = 730.0 * L4;
const UPKEEP: f64 = 120.0 + L4 + (4.0 * L4 + 200.0) / 3.0 + (8.0 * L4 + 1_600.0) / 12.0 + 100.0;
/// The upkeep people-hours a deployment shares: rescoring's and the new base model's.
const SHARED_PEOPLE: f64 = 200.0 / 3.0 + 1_600.0 / 12.0;
const OPS: f64 = 800.0;

/// One process's upkeep when `n` processes share the deployment.
fn upkeep_of(n: f64) -> f64 {
    UPKEEP - SHARED_PEOPLE + SHARED_PEOPLE / n
}

fn d() -> MoneyDefaults {
    defaults::bundled().unwrap()
}

#[track_caller]
fn eq(got: f64, want: f64) {
    assert!(
        (got - want).abs() <= 1e-9 * want.abs().max(1.0),
        "got {got}, want {want}"
    );
}

/// A sweep point with no request errored or cut, of max(20, concurrency) requests.
fn point(concurrency: u32, p95_ms: f64, output_tokens_per_s_total: f64) -> SweepPoint {
    SweepPoint {
        concurrency,
        p95_ms,
        output_tokens_per_s_total,
        requests: Some(concurrency.max(20)),
        error_requests: None,
        cut_requests: None,
        not_sent: None,
    }
}

/// A block measured on one L4, its goal and c* as the ladder writes them from the sweep.
fn measured(ttft_ms: f64, decode: f64, goal_p95_ms: u64, sweep: Vec<SweepPoint>) -> Throughput {
    let swept = !sweep.is_empty();
    Throughput {
        gpu: "NVIDIA L4".into(),
        gpus: 1,
        measured_at: "2026-12-05T12:00:00Z".into(),
        input_tokens_p50: Some(3_000),
        output_tokens_p50: Some(300),
        ttft_ms_p50: Some(ttft_ms),
        ttft_ms_p95: Some(ttft_ms * 2.0),
        decode_tokens_per_s_p50: Some(decode),
        goal_p95_ms: swept.then_some(goal_p95_ms),
        max_concurrency_meeting_goal: swept
            .then(|| crate::verdict::read_sweep(&sweep, goal_p95_ms as f64).max_concurrency),
        sweep,
    }
}

fn process(
    key: &str,
    today: f64,
    requests: f64,
    input: f64,
    output: f64,
    load: Load,
) -> ProcessInput {
    ProcessInput {
        process_key: key.into(),
        basis: Basis::Measured,
        today_usd_month: today,
        requests_month: requests,
        input_tokens: input,
        output_tokens: output,
        today_p95_ms: None,
        today_ttft_ms: None,
        workload: Workload::Online(load),
        goals: Goals::default(),
        throughput: None,
        one_time_usd: None,
    }
}

/// Checks one case's lines: running is 5% of the GPU line, and the totals add up.
#[track_caller]
fn check_case(c: &Case, today: f64, gpus: f64, ops: f64, upkeep: f64, fallback: f64) {
    eq(c.lines.today, today);
    eq(c.lines.gpus, gpus);
    eq(c.lines.running, gpus * 0.05);
    eq(c.lines.operations, ops);
    eq(c.lines.upkeep(), upkeep);
    eq(c.lines.fallback, fallback);
    let hosted = gpus * 1.05 + ops + upkeep + fallback;
    eq(c.self_hosted_usd_month, hosted);
    eq(c.saving_usd_month, today - hosted);
}

fn cs(m: &ProcessMoney) -> &Cases {
    m.cases.as_ref().expect("the candidate is priced")
}

fn copies(c: &Case) -> u32 {
    match c.sizing {
        CaseSizing::Online(s) => s.copies,
        CaseSizing::Batch(b) => b.copies,
    }
}

fn number(a: &Assumption) -> f64 {
    match a.value {
        AssumptionValue::Number(x) => x,
        AssumptionValue::Text(_) => panic!("{} is text", a.key),
    }
}

fn text_of(a: &Assumption) -> &str {
    match &a.value {
        AssumptionValue::Text(t) => t,
        AssumptionValue::Number(_) => panic!("{} is a number", a.key),
    }
}

fn assumption<'a>(m: &'a ProcessMoney, key: &str) -> &'a Assumption {
    m.assumptions
        .iter()
        .find(|a| a.key == key)
        .unwrap_or_else(|| panic!("no assumption {key}"))
}

/// The floors the output claims ("the fallback share is at least this"), each checked against
/// every case: its fallback share is the larger of the case's own share and that floor.
#[track_caller]
fn claimed_floors(m: &ProcessMoney) -> Vec<f64> {
    let floors: Vec<f64> = m
        .assumptions
        .iter()
        .filter(|a| a.label.contains("the fallback share is at least"))
        .map(number)
        .collect();
    for floor in &floors {
        for c in [&cs(m).low, &cs(m).expected, &cs(m).high] {
            eq(c.fallback_share, c.factors.fallback_share.max(*floor));
        }
    }
    floors
}

/// The 4 Dec process: 10,000 requests a day (300,000 a month) of 3,000 tokens in and 300 out,
/// $2,700 a month on the API, peak 0.5 requests a second, a 4B measured on one L4 (time to first
/// token 500 ms, 40 tokens a second). Its sweep against a 10 s goal holds 24 in flight and fails
/// at 32 (10,600 ms), so c* = 24; no reply was cut, so the fallback stays the defaults'.
fn four_dec(key: &str) -> ProcessInput {
    let mut p = process(key, 2_700.0, 300_000.0, 3_000.0, 300.0, Load::PeakRps(0.5));
    p.throughput = Some(measured(
        500.0,
        40.0,
        10_000,
        vec![
            point(1, 8_400.0, 37.0),
            point(8, 8_900.0, 290.0),
            point(16, 9_400.0, 560.0),
            point(24, 9_900.0, 800.0),
            point(32, 10_600.0, 950.0),
        ],
    ));
    p
}

/// (a) alone. W = 0.5 + 300 ÷ 40 = 8 s; N = 0.5 × 8 = 4 in flight.
/// Copies: expected 4 × 1.3 ÷ 24 = 0.22 → 1; low (c* × 0.75 = 18) 0.29 → 1; high (30) → 1.
///
/// Expected: 734.672 + 36.7336 + 800 + 423.0192 + 5% × 2,700 = 135 → 2,129.4248;
///           saving 2,700 − 2,129.4248 = 570.5752.
/// Low:      upkeep × 2 = 846.0384, fallback 10% = 270 → 2,687.444; saving 12.556.
/// High:     upkeep × 0.5 = 211.5096, fallback 2% = 54 → 1,836.9152; saving 863.0848.
/// Break-even (expected): a request costs 2,700 ÷ 300,000 = $0.009 today;
///           (2,129.4248 − 135) ÷ (0.009 × 0.95) = 233,266.1 requests a month.
/// Payback: one-time 10 days × $800 = $8,000; 8,000 ÷ 570.5752 = 14.02 months.
/// Outcome: the low case saves and 570.58 ≥ max($250, 10% × 2,700 = $270): move.
#[test]
fn example_a_the_4_dec_process_alone() {
    let m = evaluate_process(four_dec("prompt:4-dec"), "qwen3.5-4b", false, None, &d()).unwrap();
    eq(m.hold_seconds.unwrap(), 8.0);
    eq(m.in_flight_peak.unwrap(), 4.0);
    assert!(!m.throughput.estimated);
    eq(m.throughput.max_concurrency.unwrap(), 24.0);
    assert!(!m.throughput.max_concurrency_lower_bound);
    assert_eq!(
        (
            copies(&cs(&m).low),
            copies(&cs(&m).expected),
            copies(&cs(&m).high)
        ),
        (1, 1, 1)
    );
    check_case(&cs(&m).expected, 2_700.0, GPU_MONTH, OPS, UPKEEP, 135.0);
    check_case(&cs(&m).low, 2_700.0, GPU_MONTH, OPS, UPKEEP * 2.0, 270.0);
    check_case(&cs(&m).high, 2_700.0, GPU_MONTH, OPS, UPKEEP * 0.5, 54.0);
    eq(cs(&m).expected.self_hosted_usd_month, 2129.4248);
    eq(cs(&m).expected.saving_usd_month, 570.5752);
    eq(cs(&m).low.saving_usd_month, 12.556);
    eq(cs(&m).high.saving_usd_month, 863.0848);
    eq(
        cs(&m).expected.break_even_requests_month.unwrap(),
        (2129.4248 - 135.0) / (0.009 * 0.95),
    );
    eq(m.one_time_usd, 8_000.0);
    eq(cs(&m).expected.payback_months.unwrap(), 8_000.0 / 570.5752);
    assert_eq!(m.outcome, Some(Outcome::Move));
    assert_eq!(
        m.reason,
        "Even the low case saves $13 a month, and the expected saving of $571 a month is at \
         least $270 (the larger of $250 and 10% of today's cost)."
    );
    // No goal of its own: held to the goal the sweep ran against.
    assert_eq!(assumption(&m, "goal_p95_ms").source, Source::Measurement);
    eq(cs(&m).expected.fallback_share, 0.05);
    assert_eq!(cs(&m).expected.fallback_from, FallbackFrom::Defaults);
}

/// (a) with five such processes sharing the 4B on L4s. N = 5 × 4 = 20 in flight.
/// Copies: expected 20 × 1.3 ÷ 24 = 1.08 → 2; low 26 ÷ 18 = 1.44 → 2; high 26 ÷ 30 = 0.87 → 1.
/// Each process carries a fifth of the GPUs (equal requests) and of the operations ($160).
/// Upkeep: rescoring 4/12 × 4 × 1.0064 = 1.341866… + 66.666… ÷ 5 = 13.333…; new base
/// model 1/12 × 8 × 1.0064 = 0.670933… + 133.333… ÷ 5 = 26.666…; with labelling 120,
/// evaluation 1.0064 and triage 100: 263.0192 each, $160 less than alone (423.0192): each of
/// the five pays $40 of the $200 a month of shared people-hours, not all $200.
///
/// Expected: 2 × 734.672 ÷ 5 = 293.8688 + 14.69344 + 160 + 263.0192 + 135 = 866.58144;
///           saving 1,833.41856 (1,673.41856 before the split: +160).
/// Low:      293.8688 + 14.69344 + 160 + 526.0384 + 270 = 1,264.60064; saving 1,435.39936
///           (+320, the upkeep × 2).
/// High:     734.672 ÷ 5 = 146.9344 + 7.34672 + 160 + 131.5096 + 54 = 499.79072;
///           saving 2,200.20928 (+80, the upkeep × 0.5).
#[test]
fn example_a_five_processes_sharing() {
    let dep = Deployment {
        model: "qwen3.5-4b".into(),
        tuned: false,
        gpu: Some("L4".into()),
        processes: (1..=5).map(|i| four_dec(&format!("prompt:p{i}"))).collect(),
    };
    let out = evaluate(&dep, &d()).unwrap();
    assert_eq!(out.gpu, "L4");
    assert_eq!(out.processes.len(), 5);
    for m in &out.processes {
        let CaseSizing::Online(s) = cs(m).expected.sizing else {
            panic!("online")
        };
        eq(s.in_flight_peak, 20.0);
        assert!(!s.upper_bound);
        assert_eq!(
            (
                copies(&cs(m).low),
                copies(&cs(m).expected),
                copies(&cs(m).high)
            ),
            (2, 2, 1)
        );
        check_case(
            &cs(m).expected,
            2_700.0,
            2.0 * GPU_MONTH / 5.0,
            OPS / 5.0,
            upkeep_of(5.0),
            135.0,
        );
        eq(upkeep_of(5.0), 263.0192);
        check_case(
            &cs(m).low,
            2_700.0,
            2.0 * GPU_MONTH / 5.0,
            OPS / 5.0,
            upkeep_of(5.0) * 2.0,
            270.0,
        );
        check_case(
            &cs(m).high,
            2_700.0,
            GPU_MONTH / 5.0,
            OPS / 5.0,
            upkeep_of(5.0) * 0.5,
            54.0,
        );
        eq(
            cs(m).expected.lines.rescoring,
            4.0 * L4 / 3.0 + 200.0 / 3.0 / 5.0,
        );
        eq(
            cs(m).expected.lines.new_base_model,
            8.0 * L4 / 12.0 + 1_600.0 / 12.0 / 5.0,
        );
        eq(cs(m).expected.lines.labelling, 120.0);
        eq(cs(m).expected.lines.triage, 100.0);
        eq(cs(m).expected.saving_usd_month, 1833.41856);
        eq(cs(m).low.saving_usd_month, 1435.39936);
        eq(cs(m).high.saving_usd_month, 2200.20928);
        assert_eq!(m.outcome, Some(Outcome::Move));
        let rescoring = assumption(m, "upkeep_rescoring_usd_month");
        eq(number(rescoring), 4.0 * L4 / 3.0 + 200.0 / 3.0 / 5.0);
        assert!(rescoring.label.contains(
            "4 GPU-hours a process and 2 h at $100/h a deployment, shared by its processes"
        ));
    }
}

/// Example (b)'s process: 3M requests a month, its sweep measured at the 600 ms goal.
fn classify() -> ProcessInput {
    let mut p = process(
        "prompt:classify",
        4_500.0,
        3_000_000.0,
        400.0,
        5.0,
        Load::PeakRps(6.0),
    );
    p.today_p95_ms = Some(600.0);
    p.goals.uptime = Some(0.999);
    p.one_time_usd = Some(12_000.0);
    let mut t = measured(
        40.0,
        100.0,
        600,
        vec![
            point(16, 150.0, 1_400.0),
            point(32, 250.0, 2_600.0),
            point(64, 450.0, 4_800.0),
            point(96, 700.0, 6_000.0),
        ],
    );
    (t.input_tokens_p50, t.output_tokens_p50) = (Some(400), Some(5));
    assert_eq!(t.max_concurrency_meeting_goal, Some(64));
    p.throughput = Some(t);
    p
}

/// (b) A high-volume classification: 3,000,000 requests a month of 400 tokens in and a 5-token
/// label out, $4,500 a month today, peak 6 a second, today's p95 600 ms, uptime goal 99.9%, the
/// company's quote $12,000. A 0.8B measured on an L4: 40 ms to first token, 100 tokens a second,
/// a sweep against 600 ms whose last point within it is 64 in flight (96 takes 700 ms), so
/// c* = 64.
///
/// W = 0.04 + 5 ÷ 100 = 0.09 s; N = 6 × 0.09 = 0.54. Copies: 0.54 × 1.3 ÷ 64 → 1, plus one
/// spare at 99.9% = 2 L4s in every case: 2 × 734.672 = 1,469.344, running 73.4672.
///
/// Expected: 1,469.344 + 73.4672 + 800 + 423.0192 + 5% × 4,500 = 225 → 2,990.8304;
///           saving 4,500 − 2,990.8304 = 1,509.1696.
/// Low:      1,469.344 + 73.4672 + 800 + 846.0384 + 450 = 3,638.8496; saving 861.1504.
/// High:     1,469.344 + 73.4672 + 800 + 211.5096 + 90 = 2,644.3208; saving 1,855.6792.
/// Break-even: a request costs 4,500 ÷ 3,000,000 = $0.0015;
///           (2,990.8304 − 225) ÷ (0.0015 × 0.95) = 1,940,933.6 requests a month.
/// Payback: 12,000 ÷ 1,509.1696 = 7.95 months.
/// Outcome: the low case saves and 1,509.17 ≥ max($250, $450): move.
#[test]
fn example_b_high_volume_classification_moves() {
    let p = classify();
    let m = evaluate_process(p, "qwen3.5-0.8b", false, None, &d()).unwrap();
    eq(m.hold_seconds.unwrap(), 0.09);
    eq(m.in_flight_peak.unwrap(), 0.54);
    eq(m.throughput.max_concurrency.unwrap(), 64.0);
    for c in [&cs(&m).low, &cs(&m).expected, &cs(&m).high] {
        let CaseSizing::Online(s) = c.sizing else {
            panic!("online")
        };
        assert!(s.spare);
        assert_eq!((s.copies, s.gpus), (2, 2));
    }
    check_case(
        &cs(&m).expected,
        4_500.0,
        2.0 * GPU_MONTH,
        OPS,
        UPKEEP,
        225.0,
    );
    check_case(
        &cs(&m).low,
        4_500.0,
        2.0 * GPU_MONTH,
        OPS,
        UPKEEP * 2.0,
        450.0,
    );
    check_case(
        &cs(&m).high,
        4_500.0,
        2.0 * GPU_MONTH,
        OPS,
        UPKEEP * 0.5,
        90.0,
    );
    eq(cs(&m).expected.saving_usd_month, 1509.1696);
    eq(cs(&m).low.saving_usd_month, 861.1504);
    eq(cs(&m).high.saving_usd_month, 1855.6792);
    eq(
        cs(&m).expected.break_even_requests_month.unwrap(),
        (2990.8304 - 225.0) / (0.0015 * 0.95),
    );
    eq(
        cs(&m).expected.payback_months.unwrap(),
        12_000.0 / 1509.1696,
    );
    assert_eq!(m.outcome, Some(Outcome::Move));
    assert_eq!(assumption(&m, "uptime_goal").source, Source::Given);
    assert_eq!(assumption(&m, "goal_p95_ms").source, Source::Traces);
    assert_eq!(
        assumption(&m, "max_concurrency").source,
        Source::Measurement
    );
    assert_eq!(assumption(&m, "one_time_usd").source, Source::Given);
    assert_eq!(assumption(&m, "usd_per_gpu_hour").source, Source::Defaults);
    assert!(
        m.assumptions.iter().all(|a| a.key != "outages"),
        "a spare GPU covers the outages"
    );
}

/// (c) A small extraction: 60,000 requests a month of 2,000 tokens in and 200 out, $600 a month
/// today, peak 0.2 a second, no measured throughput: the 4B on L4 from the estimates table
/// (180 ms, 38 tokens a second, c* = 24), printed as estimated.
///
/// W = 0.18 + 200 ÷ 38 = 5.4432 s; N = 0.2 × 5.4432 = 1.0886. Copies: 1.0886 × 1.3 ÷ 24 → 1.
///
/// Expected: 734.672 + 36.7336 + 800 + 423.0192 + 5% × 600 = 30 → 2,024.4248;
///           saving 600 − 2,024.4248 = −1,424.4248.
/// Low:      734.672 + 36.7336 + 800 + 846.0384 + 60 = 2,477.444; saving −1,877.444.
/// High:     734.672 + 36.7336 + 800 + 211.5096 + 12 = 1,794.9152; saving −1,194.9152.
/// Break-even: a request costs 600 ÷ 60,000 = $0.01; 1,994.4248 ÷ (0.01 × 0.95) = 209,939.5
///           requests a month, 3.5 times today's.
/// Outcome: the expected saving is below zero: keep. No payback.
#[test]
fn example_c_small_extraction_keeps() {
    let p = process(
        "prompt:extract",
        600.0,
        60_000.0,
        2_000.0,
        200.0,
        Load::PeakRps(0.2),
    );
    let m = evaluate_process(p, "qwen3.5-4b", false, Some("L4"), &d()).unwrap();
    eq(m.hold_seconds.unwrap(), 0.18 + 200.0 / 38.0);
    eq(m.in_flight_peak.unwrap(), 0.2 * (0.18 + 200.0 / 38.0));
    assert!(m.throughput.estimated);
    assert_eq!(
        (
            copies(&cs(&m).low),
            copies(&cs(&m).expected),
            copies(&cs(&m).high)
        ),
        (1, 1, 1)
    );
    check_case(&cs(&m).expected, 600.0, GPU_MONTH, OPS, UPKEEP, 30.0);
    check_case(&cs(&m).low, 600.0, GPU_MONTH, OPS, UPKEEP * 2.0, 60.0);
    check_case(&cs(&m).high, 600.0, GPU_MONTH, OPS, UPKEEP * 0.5, 12.0);
    eq(cs(&m).expected.saving_usd_month, -1424.4248);
    eq(cs(&m).low.saving_usd_month, -1877.444);
    eq(cs(&m).high.saving_usd_month, -1194.9152);
    eq(
        cs(&m).expected.break_even_requests_month.unwrap(),
        1994.4248 / (0.01 * 0.95),
    );
    assert!(cs(&m).expected.payback_months.is_none());
    assert_eq!(m.outcome, Some(Outcome::Keep));
    assert_eq!(
        m.reason,
        "The expected case costs $1,424 a month more than today."
    );
    let c_star = assumption(&m, "max_concurrency");
    assert_eq!(c_star.source, Source::Defaults);
    assert!(c_star.label.ends_with("(estimated)"));
    assert!(m
        .throughput
        .cut_rate_at_deployment_max_concurrency
        .is_none());
}

#[test]
fn a_spare_copy_only_from_99_9_percent() {
    let run = |uptime: Option<f64>| {
        let mut p = four_dec("prompt:4-dec");
        p.goals.uptime = uptime;
        let m = evaluate_process(p, "qwen3.5-4b", false, None, &d()).unwrap();
        let outages = m.assumptions.iter().any(|a| a.key == "outages");
        match cs(&m).expected.sizing {
            CaseSizing::Online(s) => (s.copies, s.spare, cs(&m).expected.lines.gpus, outages),
            CaseSizing::Batch(_) => panic!("online"),
        }
    };
    assert_eq!(run(None), (1, false, GPU_MONTH, true));
    assert_eq!(run(Some(0.9989)), (1, false, GPU_MONTH, true));
    let (copies, spare, gpus, outages) = run(Some(0.999));
    assert_eq!((copies, spare, outages), (2, true, false));
    eq(gpus, 2.0 * GPU_MONTH);
}

#[test]
fn below_99_9_percent_the_fallback_pays_for_outages_and_the_report_says_so() {
    let m = evaluate_process(four_dec("prompt:4-dec"), "qwen3.5-4b", false, None, &d()).unwrap();
    let a = assumption(&m, "outages");
    assert_eq!(a.source, Source::Defaults);
    assert_eq!(
        a.value,
        AssumptionValue::Text(
            "Below 99.9% uptime there is no spare GPU: while the GPU is down, traffic falls back \
             to the hosted model, and the fallback line pays for it."
                .into()
        )
    );
}

/// The nightly batch below: 100,000 documents a month of 3,000 tokens in and 100 out, 30 runs.
fn nightly(deadline_hours: f64) -> ProcessInput {
    let mut p = process(
        "prompt:nightly",
        1_500.0,
        100_000.0,
        3_000.0,
        100.0,
        Load::PeakRps(0.0),
    );
    p.workload = Workload::Batch {
        runs_per_month: 30.0,
        deadline_hours,
    };
    p
}

/// A nightly batch: 100,000 documents a month of 3,000 tokens in and 100 out = 310M tokens,
/// 30 runs, $1,500 a month today, the 4B on L4 estimated at 6,000 tokens a second.
///
/// Expected: 310M ÷ (6,000 × 3,600) = 14.3519 copy-hours a month, 0.4784 a run. Deadline 2 h:
/// 0.4784 × 1.3 ÷ 2 = 0.31 → 1 copy. GPUs: 14.3519 × 1.0064 = 14.4437, running 0.7222.
/// Lines: 14.4437 + 0.7222 + 800 + 423.0192 + 75 = 1,313.1851; saving 186.81, a close call
/// (below $250, and the low case loses money). Today is $1,500 so that the example is a close
/// call at $800 operations.
/// Low: 310M ÷ (4,500 × 3,600) = 19.1358 h × 1.0064 = 19.2583; + 0.9629 + 800 + 846.0384 + 150
/// = 1,816.26; saving −316.26.
/// Deadline 15 minutes: 0.4784 × 1.3 ÷ 0.25 = 2.49 → 3 copies, each run 0.1595 h; the GPU-hours
/// billed stay the same.
#[test]
fn batch_work_is_sized_against_its_deadline_and_billed_by_the_hour() {
    let batch = |deadline_hours: f64| {
        evaluate_process(nightly(deadline_hours), "qwen3.5-4b", false, None, &d()).unwrap()
    };
    let m = batch(2.0);
    let hours = 310e6 / (6_000.0 * 3_600.0);
    let CaseSizing::Batch(b) = cs(&m).expected.sizing else {
        panic!("batch")
    };
    eq(b.tokens_month, 310e6);
    eq(b.gpu_hours_month, hours);
    eq(b.copy_hours_per_run, hours / 30.0);
    assert_eq!(b.copies, 1);
    assert!(m.hold_seconds.is_none());
    check_case(&cs(&m).expected, 1_500.0, hours * L4, OPS, UPKEEP, 75.0);
    eq(
        cs(&m).expected.saving_usd_month,
        1_500.0 - (hours * L4 * 1.05 + OPS + UPKEEP + 75.0),
    );
    check_case(
        &cs(&m).low,
        1_500.0,
        310e6 / (4_500.0 * 3_600.0) * L4,
        OPS,
        UPKEEP * 2.0,
        150.0,
    );
    assert!(cs(&m).low.saving_usd_month < 0.0);
    assert_eq!(m.outcome, Some(Outcome::CloseCall));
    assert!(m.throughput.estimated);
    assert!(
        m.assumptions.iter().all(|a| a.key != "outages"),
        "batch GPUs start per run"
    );
    let tight = batch(0.25);
    let CaseSizing::Batch(t) = cs(&tight).expected.sizing else {
        panic!("batch")
    };
    assert_eq!(t.copies, 3);
    eq(t.hours_per_run, hours / 30.0 / 3.0);
    eq(cs(&tight).expected.lines.gpus, cs(&m).expected.lines.gpus);
}

/// The fixture's sweep run as batch work: the best output rate among the points not failed by
/// errors or cut replies is 560 tokens a second at 24 in flight (32 has 2 of 32 cut, over 5%;
/// the p95 goal does not apply to batch), scaled to all tokens by (812 + 64) ÷ 64:
/// 560 × 13.6875 = 7,665 tokens a second. That point cut 2 of 48 replies, 1/24 = 4.17%, so the
/// fallback is at least that: low max(10%, 4.17%) and expected max(5%, 4.17%) stay the
/// defaults', high max(2%, 4.17%) is the cut rate: 1,500 ÷ 24 = 62.5.
#[test]
fn a_measured_sweep_gives_batch_throughput_and_its_cut_rate_floors_the_fallback() {
    let v = crate::verdict::parse(crate::verdict::tests::VERDICT_1_2).unwrap();
    let mut p = nightly(2.0);
    (p.input_tokens, p.output_tokens) = (812.0, 64.0);
    p.throughput = measured_throughput(&v).cloned();
    let m = evaluate_process(p, "open-model-4b", false, None, &d()).unwrap();
    eq(m.throughput.batch_tokens_per_s.unwrap(), 7_665.0);
    eq(m.throughput.cut_rate_at_batch_point.unwrap(), 1.0 / 24.0);
    assert!(!m.throughput.estimated);
    let c = cs(&m);
    assert_eq!(
        (
            c.low.fallback_from,
            c.expected.fallback_from,
            c.high.fallback_from
        ),
        (
            FallbackFrom::Defaults,
            FallbackFrom::Defaults,
            FallbackFrom::CutRate
        )
    );
    eq(c.high.lines.fallback, 62.5);
    eq(c.expected.lines.fallback, 75.0);
    assert_eq!(
        assumption(&m, "cut_rate_at_batch_point").source,
        Source::Measurement
    );
}

/// The estimates' reference goal limits online work only: for a batch process its label says so,
/// never that a tighter goal is not estimated.
#[test]
fn the_estimates_reference_goal_says_batch_work_is_sized_on_its_deadline() {
    let label = |p: ProcessInput| {
        let m = evaluate_process(p, "qwen3.5-4b", false, None, &d()).unwrap();
        assumption(&m, "estimate_reference_goal_p95_ms")
            .label
            .clone()
    };
    let batch = label(nightly(2.0));
    assert!(!batch.contains("tighter goal"), "{batch}");
    assert!(
        batch.contains("batch work is sized on its run deadline"),
        "{batch}"
    );
    let mut online = four_dec("prompt:4-dec");
    online.throughput = None;
    let online = label(online);
    assert!(
        online.ends_with("(a tighter goal is not estimated)"),
        "{online}"
    );
}

/// Two processes whose peaks fall in different minutes share the 4B. W = 8 s each (as in the
/// 4 Dec example), c* = 24. A sends 720 then 60 requests a minute, B 60 then 720.
/// Summing their peaks: (12 + 12) × 8 = 192 in flight → 192 × 1.3 ÷ 24 = 10.4 → 11 copies.
/// Minute by minute: (720 + 60) ÷ 60 × 8 = 104 in either minute → 104 × 1.3 ÷ 24 = 5.63 → 6.
/// Equal requests, so each carries half of 6 × 734.672 = 2,204.016 and half of $800.
#[test]
fn sharing_processes_are_sized_on_their_combined_peak_minute_by_minute() {
    let series = |key: &str, requests: Vec<u32>| {
        let mut p = four_dec(key);
        p.workload = Workload::Online(Load::PerMinute {
            start_minute: 29_000_000,
            requests,
        });
        p
    };
    let dep = Deployment {
        model: "qwen3.5-4b".into(),
        tuned: false,
        gpu: None,
        processes: vec![
            series("prompt:a", vec![720, 60]),
            series("prompt:b", vec![60, 720]),
        ],
    };
    let out = evaluate(&dep, &d()).unwrap();
    for m in &out.processes {
        let CaseSizing::Online(s) = cs(m).expected.sizing else {
            panic!("online")
        };
        eq(s.in_flight_peak, 104.0);
        assert_eq!(s.copies, 6);
        eq(cs(m).expected.lines.gpus, 6.0 * GPU_MONTH / 2.0);
        eq(cs(m).expected.lines.operations, OPS / 2.0);
        eq(m.in_flight_peak.unwrap(), 12.0 * 8.0);
    }
}

/// A sweep against 4 s: 24 in flight holds (3.9 s), 32 fails (5.2 s).
fn sweep_4s() -> Vec<SweepPoint> {
    vec![
        point(8, 1_500.0, 300.0),
        point(16, 2_500.0, 560.0),
        point(24, 3_900.0, 800.0),
        point(32, 5_200.0, 960.0),
    ]
}

/// The 4 Dec process's volume with today's p95 as its goal, the 4B on an L4.
fn at_goal(goal_ms: f64, t: Option<Throughput>) -> Result<ProcessMoney, MoneyError> {
    let mut p = process(
        "prompt:x",
        2_700.0,
        300_000.0,
        3_000.0,
        300.0,
        Load::PeakRps(0.5),
    );
    p.today_p95_ms = Some(goal_ms);
    p.throughput = t;
    evaluate_process(p, "qwen3.5-4b", false, Some("L4"), &d())
}

fn candidate(model: &str, throughput: Option<Throughput>) -> CandidateInput {
    CandidateInput {
        model: model.into(),
        tuned: false,
        gpu: None,
        throughput,
    }
}

#[test]
fn a_measured_c_star_wins_over_the_estimate() {
    let m = at_goal(4_000.0, Some(measured(500.0, 40.0, 4_000, sweep_4s()))).unwrap();
    assert!(!m.throughput.estimated);
    eq(m.throughput.max_concurrency.unwrap(), 24.0);
    eq(m.throughput.decode_tokens_per_s.unwrap(), 40.0);
    assert!(m
        .assumptions
        .iter()
        .all(|a| !a.key.starts_with("estimate_")));
}

#[test]
fn a_stricter_goal_reads_c_star_lower_in_the_same_sweep() {
    let m = at_goal(3_000.0, Some(measured(500.0, 40.0, 4_000, sweep_4s()))).unwrap();
    eq(m.throughput.max_concurrency.unwrap(), 16.0);
    assert!(m.cases.is_some());
}

/// At a goal tighter than the estimates' 4,000 ms, a measured c* is not enough: a decode speed
/// taken from the estimates is out of scope too.
#[test]
fn an_estimated_decode_speed_is_not_used_at_a_tighter_goal_either() {
    let mut t = measured(500.0, 40.0, 4_000, sweep_4s());
    t.decode_tokens_per_s_p50 = None;
    let m = at_goal(3_000.0, Some(t.clone())).unwrap();
    assert!(m.cases.is_none());
    assert_eq!(
        m.reason_code.as_deref(),
        Some("money_not_estimated_at_goal")
    );
    eq(
        number(assumption(&m, "estimate_reference_goal_p95_ms")),
        4_000.0,
    );
    assert!(at_goal(4_000.0, Some(t)).unwrap().cases.is_some());
}

/// A one-point sweep whose request errored, c* = 0 and a decode speed of 0: the candidate does
/// not fit, and the deployment's other process is still priced.
#[test]
fn c_star_0_with_a_decode_speed_of_0_leaves_the_others_priced() {
    let mut second = four_dec("prompt:p2");
    let t = second.throughput.as_mut().unwrap();
    t.sweep.truncate(1);
    t.sweep[0].error_requests = Some(1);
    t.max_concurrency_meeting_goal = Some(0);
    t.decode_tokens_per_s_p50 = Some(0.0);
    let dep = Deployment {
        model: "qwen3.5-4b".into(),
        tuned: false,
        gpu: Some("L4".into()),
        processes: vec![four_dec("prompt:p1"), second],
    };
    let out = evaluate(&dep, &d()).unwrap();
    assert_eq!(
        out.left_out,
        vec![LeftOut {
            process_key: "prompt:p2".into(),
            reason_code: "money_goal_not_met".into()
        }]
    );
    eq(cs(&out.processes[0]).expected.saving_usd_month, 570.5752);
}

/// A batch rate so large that times 3,600 it is infinite used to price the GPUs at $0; an
/// effective rate that is not finite is refused.
#[test]
fn a_batch_rate_too_large_to_price_is_refused_never_free() {
    let mut p = nightly(2.0);
    p.throughput = Some(measured(500.0, 40.0, 10_000, vec![point(1, 100.0, 1e308)]));
    let err = evaluate_process(p, "qwen3.5-4b", false, None, &d()).unwrap_err();
    assert_eq!(err.code(), "money_figure_not_finite");
}

#[test]
fn without_a_measurement_the_estimate_is_used_and_flagged() {
    let e = at_goal(4_000.0, None).unwrap();
    assert!(e.throughput.estimated);
    eq(e.throughput.max_concurrency.unwrap(), 24.0);
    eq(e.throughput.decode_tokens_per_s.unwrap(), 38.0);
    assert_eq!(
        assumption(&e, "decode_tokens_per_s").source,
        Source::Defaults
    );
    eq(
        number(assumption(&e, "estimate_reference_goal_p95_ms")),
        4_000.0,
    );
}

/// A measurement is never ignored: on another GPU than the deployment's it is refused, and a GPU
/// the defaults do not price is refused.
#[test]
fn a_measurement_on_another_gpu_is_refused_never_ignored() {
    let mut h100 = measured(100.0, 150.0, 4_000, vec![]);
    h100.gpu = "NVIDIA H100 80GB HBM3".into();
    assert_eq!(
        at_goal(4_000.0, Some(h100)).unwrap_err().code(),
        "money_gpu_mismatch"
    );
    let mut a100 = measured(100.0, 150.0, 4_000, vec![]);
    a100.gpu = "NVIDIA A100-SXM4-80GB".into();
    assert_eq!(
        at_goal(4_000.0, Some(a100)).unwrap_err().code(),
        "money_unknown_gpu"
    );
}

/// `nvidia-smi` calls a p5's GPU `NVIDIA H100 80GB HBM3`: the block prices on the H100, measured,
/// whether the deployment names the GPU or takes it from the block.
#[test]
fn an_nvidia_smi_name_prices_the_measurement_on_its_gpu() {
    for named in [None, Some("H100")] {
        let mut p = four_dec("prompt:4-dec");
        p.throughput.as_mut().unwrap().gpu = "NVIDIA H100 80GB HBM3".into();
        let m = evaluate_process(p, "qwen3.5-4b", false, named, &d()).unwrap();
        assert!(!m.throughput.estimated);
        eq(m.throughput.max_concurrency.unwrap(), 24.0);
        eq(cs(&m).expected.lines.gpus, 730.0 * 8.6);
        assert_eq!(
            assumption(&m, "gpu").value,
            AssumptionValue::Text("NVIDIA H100 (p5.4xlarge)".into())
        );
    }
}

#[test]
fn a_block_without_a_sweep_keeps_its_speed_and_takes_c_star_from_the_table() {
    let m = at_goal(4_000.0, Some(measured(500.0, 40.0, 4_000, vec![]))).unwrap();
    assert!(m.throughput.estimated);
    assert_eq!(
        assumption(&m, "decode_tokens_per_s").source,
        Source::Measurement
    );
    assert_eq!(assumption(&m, "max_concurrency").source, Source::Defaults);
}

#[test]
fn a_block_that_streamed_nothing_takes_both_speeds_from_the_table() {
    let mut blank = measured(500.0, 40.0, 4_000, vec![]);
    (
        blank.ttft_ms_p50,
        blank.ttft_ms_p95,
        blank.decode_tokens_per_s_p50,
    ) = (None, None, None);
    let m = at_goal(4_000.0, Some(blank)).unwrap();
    assert_eq!(assumption(&m, "ttft_ms").source, Source::Defaults);
    eq(m.throughput.decode_tokens_per_s.unwrap(), 38.0);
}

/// A candidate with no throughput, measured or estimated, is not priced and says so; it does not
/// stop the list. An earlier priced candidate stays the choice.
#[test]
fn a_candidate_without_throughput_is_not_priced_and_the_list_goes_on() {
    let mut p = process("prompt:x", 1.0, 1.0, 1.0, 1.0, Load::PeakRps(0.1));
    p.today_p95_ms = Some(4_000.0);
    let m = evaluate_process(p, "some-70b", false, None, &d()).unwrap();
    assert!(m.cases.is_none());
    assert_eq!(m.reason_code.as_deref(), Some("money_no_throughput"));
    let p = four_dec("prompt:4-dec");
    let both = [
        candidate("qwen3.5-4b", p.throughput.clone()),
        candidate("some-70b", None),
    ];
    let choice = evaluate_candidates(&p, &both, &d()).unwrap();
    assert_eq!(
        (choice.chosen, choice.outcome),
        (Some(0), Some(Outcome::Move))
    );
    assert_eq!(
        choice.candidates[1].reason_code.as_deref(),
        Some("money_no_throughput")
    );
    let only = evaluate_candidates(&p, &[candidate("some-70b", None)], &d()).unwrap();
    assert_eq!((only.chosen, only.outcome), (None, None));
    assert_eq!(only.reason_code.as_deref(), Some("money_no_throughput"));
    let reversed = [
        candidate("some-70b", None),
        candidate("qwen3.5-4b", p.throughput.clone()),
    ];
    let choice = evaluate_candidates(&p, &reversed, &d()).unwrap();
    assert_eq!(
        choice.candidates[0].reason_code.as_deref(),
        Some("money_no_throughput")
    );
    assert_eq!(choice.chosen, Some(1));
}

/// A candidate measured with a decode speed of 0 and no sweep, for a model the estimates do not
/// hold, has no c*: it is not priced (`money_no_throughput`) and the list goes on, where the zero
/// guard stopped the list with an error.
#[test]
fn a_zero_decode_speed_without_a_sweep_is_no_throughput_and_the_list_goes_on() {
    let p = four_dec("prompt:4-dec");
    let both = [
        candidate("some-70b", Some(measured(500.0, 0.0, 10_000, vec![]))),
        candidate("qwen3.5-4b", p.throughput.clone()),
    ];
    let choice = evaluate_candidates(&p, &both, &d()).unwrap();
    assert_eq!(
        choice.candidates[0].reason_code.as_deref(),
        Some("money_no_throughput")
    );
    assert_eq!(
        (choice.chosen, choice.outcome),
        (Some(1), Some(Outcome::Move))
    );
}

/// c* = 0: the first point fails the goal, so the candidate does not fit one GPU at it. That is a
/// result, never a division: no cases and the reason `money_goal_not_met`; a process with no
/// other candidate keeps.
#[test]
fn c_star_0_is_a_result_and_a_process_with_no_other_candidate_keeps() {
    // Today's p95 of 8 s: the first point already takes 8.4 s.
    let mut p = four_dec("prompt:4-dec");
    p.today_p95_ms = Some(8_000.0);
    let m = evaluate_process(p.clone(), "qwen3.5-4b", false, None, &d()).unwrap();
    assert!(m.cases.is_none());
    assert_eq!(m.outcome, None);
    assert_eq!(m.reason_code.as_deref(), Some("money_goal_not_met"));
    assert_eq!(
        m.reason,
        "Does not fit one GPU at this goal: the first point of the sweep already fails a p95 of \
         8000 ms."
    );
    assert_eq!(m.throughput.max_concurrency, None);
    let only = candidate("qwen3.5-4b", p.throughput.clone());
    let choice = evaluate_candidates(&p, &[only], &d()).unwrap();
    assert_eq!((choice.chosen, choice.outcome), (None, Some(Outcome::Keep)));
    assert_eq!(choice.reason_code.as_deref(), Some("money_goal_not_met"));
    // One request errored at the first point: it fails whatever its p95, and the ladder wrote
    // c* = 0.
    let mut p = four_dec("prompt:4-dec");
    let t = p.throughput.as_mut().unwrap();
    t.sweep.truncate(1);
    t.sweep[0].error_requests = Some(1);
    t.max_concurrency_meeting_goal = Some(0);
    let m = evaluate_process(p, "qwen3.5-4b", false, None, &d()).unwrap();
    assert_eq!(m.reason_code.as_deref(), Some("money_goal_not_met"));
    assert_eq!(
        m.reason,
        "Does not fit one GPU at this goal: requests errored at the first point of the sweep."
    );
}

/// The reason says what failed the first point, and how many GPUs a copy had: a cut rate over 1
/// in 20 on a copy of 2 GPUs. The process's reason does not call that a one-GPU test.
#[test]
fn a_first_point_cut_too_often_says_so_and_names_the_copys_gpus() {
    let mut p = four_dec("prompt:4-dec");
    let t = p.throughput.as_mut().unwrap();
    t.gpus = 2;
    t.sweep.truncate(1);
    (t.sweep[0].requests, t.sweep[0].cut_requests) = (Some(100), Some(6));
    t.max_concurrency_meeting_goal = Some(0);
    let choice =
        evaluate_candidates(&p, &[candidate("qwen3.5-4b", p.throughput.clone())], &d()).unwrap();
    assert_eq!(
        choice.reason,
        "No candidate passed its measured sweep at this process's goal."
    );
    assert!(choice.candidates[0].reason.contains("one copy on 2 GPUs"));
    let m = evaluate_process(p, "qwen3.5-4b", false, None, &d()).unwrap();
    assert_eq!(m.reason_code.as_deref(), Some("money_goal_not_met"));
    assert_eq!(
        m.reason,
        "Does not fit one copy on 2 GPUs at this goal: the first point of the sweep cut more than \
         1 request in 20 at the token limit."
    );
}

/// The other candidates are still priced: at 8 s the measured 4B does not fit, while the 0.8B's
/// estimate holds (8 s is looser than its 4 s reference); the process is priced with the 0.8B.
/// W = 0.06 + 300 ÷ 90 = 3.3933 s; N = 1.70 → 1 L4, as in (a): saving 570.5752, move.
#[test]
fn a_candidate_that_does_not_fit_leaves_the_others_priced() {
    let mut p = four_dec("prompt:4-dec");
    p.today_p95_ms = Some(8_000.0);
    let candidates = [
        candidate("qwen3.5-4b", p.throughput.clone()),
        candidate("qwen3.5-0.8b", None),
    ];
    let choice = evaluate_candidates(&p, &candidates, &d()).unwrap();
    assert_eq!(choice.chosen, Some(1));
    assert_eq!(choice.outcome, Some(Outcome::Move));
    assert_eq!(choice.reason_code, None);
    assert_eq!(
        choice.candidates[0].reason_code.as_deref(),
        Some("money_goal_not_met")
    );
    eq(
        cs(&choice.candidates[1]).expected.saving_usd_month,
        570.5752,
    );
}

/// A probe: the 4B on an L4, unmeasured, with a 100 ms goal gave c* = 24, one GPU
/// and "move". The estimates hold only from their 4,000 ms reference: at 100 ms the candidate is
/// not estimated, neither priced as fitting nor counted as not fitting.
#[test]
fn an_estimate_is_not_used_for_a_goal_tighter_than_its_reference() {
    let mut p = process(
        "prompt:x",
        2_700.0,
        300_000.0,
        3_000.0,
        300.0,
        Load::PeakRps(0.5),
    );
    p.goals.p95_ms = Some(100.0);
    let m = evaluate_process(p.clone(), "qwen3.5-4b", false, Some("L4"), &d()).unwrap();
    assert!(m.cases.is_none());
    assert_eq!(m.outcome, None);
    assert_eq!(
        m.reason_code.as_deref(),
        Some("money_not_estimated_at_goal")
    );
    assert_eq!(
        m.reason,
        "Not estimated at this goal: a p95 of 100 ms is tighter than the 4000 ms the estimates \
         hold for; measure it."
    );
    eq(
        number(assumption(&m, "estimate_reference_goal_p95_ms")),
        4_000.0,
    );
    let choice = evaluate_candidates(&p, &[candidate("qwen3.5-4b", None)], &d()).unwrap();
    assert_eq!((choice.chosen, choice.outcome), (None, None));
    assert_eq!(
        choice.reason_code.as_deref(),
        Some("money_not_estimated_at_goal")
    );
    p.goals.p95_ms = Some(4_000.0);
    let at_reference = evaluate_process(p, "qwen3.5-4b", false, Some("L4"), &d()).unwrap();
    assert!(at_reference.cases.is_some());
}

/// Three processes share the 4B; the third's 8 s goal fails the sweep's first point. It leaves
/// the deployment, and the other two are sized on their own combined peak: N = 2 × 4 = 8,
/// 8 × 1.3 ÷ 24 = 0.43 → 1 copy; each carries half of 734.672, half of $800 and half of the
/// $200 of shared upkeep people-hours: upkeep 223.0192 + 100 = 323.0192.
/// Expected: 367.336 + 18.3668 + 400 + 323.0192 + 135 = 1,243.722; saving 1,456.278.
/// The third keeps when the 4B is its only candidate, and is priced with the 0.8B when that fits.
#[test]
fn a_process_that_does_not_fit_leaves_the_shared_deployment() {
    let mut third = four_dec("prompt:p3");
    third.today_p95_ms = Some(8_000.0);
    let dep = Deployment {
        model: "qwen3.5-4b".into(),
        tuned: false,
        gpu: Some("L4".into()),
        processes: vec![four_dec("prompt:p1"), four_dec("prompt:p2"), third.clone()],
    };
    let out = evaluate(&dep, &d()).unwrap();
    assert_eq!(
        out.left_out,
        vec![LeftOut {
            process_key: "prompt:p3".into(),
            reason_code: "money_goal_not_met".into()
        }]
    );
    for m in &out.processes[..2] {
        let CaseSizing::Online(s) = cs(m).expected.sizing else {
            panic!("online")
        };
        eq(s.in_flight_peak, 8.0);
        assert_eq!(s.copies, 1);
        check_case(
            &cs(m).expected,
            2_700.0,
            GPU_MONTH / 2.0,
            OPS / 2.0,
            upkeep_of(2.0),
            135.0,
        );
        eq(cs(m).expected.saving_usd_month, 1_456.278);
        eq(number(assumption(m, "processes_sharing")), 2.0);
    }
    assert!(out.processes[2].cases.is_none());
    let alone = [candidate("qwen3.5-4b", third.throughput.clone())];
    let keep = evaluate_candidates(&third, &alone, &d()).unwrap();
    assert_eq!(keep.outcome, Some(Outcome::Keep));
    let with_another = [
        candidate("qwen3.5-4b", third.throughput.clone()),
        candidate("qwen3.5-0.8b", None),
    ];
    let priced = evaluate_candidates(&third, &with_another, &d()).unwrap();
    assert_eq!(
        (priced.chosen, priced.outcome),
        (Some(1), Some(Outcome::Move))
    );
}

/// A looser goal than the sweep's: at 11 s every point passes, 32 included, though 32 missed the
/// sweep's own 10 s. c* = 32 is a lower bound and the GPUs an upper bound, but the sweep did not
/// reach its cap. N = 4, 4 × 1.3 ÷ 32 = 0.16 → 1 copy.
#[test]
fn a_looser_goal_than_the_sweeps_gives_at_least_its_last_point() {
    let mut p = four_dec("prompt:4-dec");
    p.goals.p95_ms = Some(11_000.0);
    let m = evaluate_process(p, "qwen3.5-4b", false, None, &d()).unwrap();
    eq(m.throughput.max_concurrency.unwrap(), 32.0);
    assert!(m.throughput.max_concurrency_lower_bound);
    assert!(!m.throughput.sweep_reached_cap);
    let CaseSizing::Online(s) = cs(&m).expected.sizing else {
        panic!("online")
    };
    assert!(s.upper_bound);
    assert_eq!(s.copies, 1);
    assert!(assumption(&m, "max_concurrency")
        .label
        .ends_with("(measured; at least 32 in flight: no point of the sweep failed this goal)"));
}

/// A sweep that reached its cap: no point failed its own 10 s goal, so c* = 24 is a lower bound
/// at that goal, and the GPUs sized from it at most what is needed.
#[test]
fn a_capped_sweep_gives_at_least_its_c_star_and_at_most_its_gpus() {
    let mut p = four_dec("prompt:4-dec");
    p.throughput = Some(measured(
        500.0,
        40.0,
        10_000,
        vec![
            point(1, 8_400.0, 37.0),
            point(8, 8_900.0, 290.0),
            point(16, 9_400.0, 560.0),
            point(24, 9_900.0, 800.0),
        ],
    ));
    let m = evaluate_process(p, "qwen3.5-4b", false, None, &d()).unwrap();
    eq(m.throughput.max_concurrency.unwrap(), 24.0);
    assert!(m.throughput.max_concurrency_lower_bound);
    assert!(m.throughput.sweep_reached_cap);
    let CaseSizing::Online(s) = cs(&m).expected.sizing else {
        panic!("online")
    };
    assert!(s.upper_bound);
    assert!(assumption(&m, "max_concurrency")
        .label
        .ends_with("(measured; at least 24 in flight: the sweep reached its cap)"));
}

/// The GPUs a copy come with the figure that sizes. A two-GPU block with no sweep sizes
/// nothing: the batch rate comes from the one-GPU estimate, so a copy is one GPU. With its
/// sweep, the measured c* sizes, and a copy is the block's two GPUs: 2 × 734.672.
#[test]
fn the_gpus_a_copy_come_with_the_figure_that_sizes() {
    let mut p = nightly(2.0);
    let mut t = measured(500.0, 40.0, 10_000, vec![]);
    t.gpus = 2;
    p.throughput = Some(t);
    let m = evaluate_process(p, "qwen3.5-4b", false, None, &d()).unwrap();
    assert!(m.throughput.estimated);
    assert_eq!(m.throughput.gpus_per_copy, 1);
    eq(cs(&m).expected.lines.gpus, 310e6 / (6_000.0 * 3_600.0) * L4);
    assert_eq!(assumption(&m, "gpus_per_copy").source, Source::Defaults);
    let mut p = four_dec("prompt:4-dec");
    p.throughput.as_mut().unwrap().gpus = 2;
    let m = evaluate_process(p, "qwen3.5-4b", false, None, &d()).unwrap();
    assert_eq!(m.throughput.gpus_per_copy, 2);
    eq(cs(&m).expected.lines.gpus, 2.0 * GPU_MONTH);
    assert_eq!(assumption(&m, "gpus_per_copy").source, Source::Measurement);
}

/// B asks 99.9%, A nothing: both are sized on 99.9% (one spare copy), and A's assumption says the
/// goal was set, for another process.
#[test]
fn a_shared_uptime_goal_says_whose_it_is() {
    let a = four_dec("prompt:a");
    let mut b = four_dec("prompt:b");
    b.goals.uptime = Some(0.999);
    let dep = Deployment {
        model: "qwen3.5-4b".into(),
        tuned: false,
        gpu: None,
        processes: vec![a, b],
    };
    let out = evaluate(&dep, &d()).unwrap();
    let ua = assumption(&out.processes[0], "uptime_goal");
    assert_eq!(ua.source, Source::Given);
    eq(number(ua), 0.999);
    assert_eq!(
        ua.label,
        "Uptime goal (set for another process on this deployment)"
    );
    assert_eq!(
        assumption(&out.processes[1], "uptime_goal").label,
        "Uptime goal"
    );
    let CaseSizing::Online(s) = cs(&out.processes[0]).expected.sizing else {
        panic!("online")
    };
    assert!(s.spare);
}

#[test]
fn the_output_carries_the_defaults_files_hash_and_whether_it_was_edited() {
    let dep = Deployment {
        model: "qwen3.5-4b".into(),
        tuned: false,
        gpu: None,
        processes: vec![four_dec("prompt:4-dec")],
    };
    let shipped = evaluate(&dep, &d()).unwrap();
    assert!(!shipped.defaults.edited);
    assert_eq!(shipped.defaults.sha256.len(), 64);
    let mut v: serde_json::Value =
        serde_json::from_str(include_str!("../../../../config/audit/money-defaults.json")).unwrap();
    v["commitment_discount"] = serde_json::json!(0.3);
    let edited = defaults::parse(&serde_json::to_vec(&v).unwrap()).unwrap();
    let out = evaluate(&dep, &edited).unwrap();
    assert!(out.defaults.edited);
    assert_ne!(out.defaults.sha256, shipped.defaults.sha256);
    assert_eq!(
        assumption(&out.processes[0], "defaults_file").value,
        AssumptionValue::Text(format!(
            "{}, edited: it differs from the file this build ships",
            out.defaults.sha256
        ))
    );
}

#[test]
fn an_unverified_price_says_so() {
    let mut defaults = d();
    defaults.gpus[0].verified = false;
    let m = evaluate_process(
        four_dec("prompt:4-dec"),
        "qwen3.5-4b",
        false,
        None,
        &defaults,
    )
    .unwrap();
    assert_eq!(
        assumption(&m, "usd_per_gpu_hour").label,
        "GPU price, on-demand list, checked 2026-12-05 (not verified)"
    );
}

/// The fixture's block: 180 ms, 38.2 tokens a second, a sweep against 4,000 ms that holds 24 in
/// flight and fails at 32 (2 of 32 replies cut, over 5%). At c* = 24, 2 of 48 replies were cut:
/// 1/24 = 4.17% of the traffic falls back to the hosted model in every case at least.
///
/// W = 0.18 + 64 ÷ 38.2 = 1.8554 s; N = 0.5 × 1.8554 = 0.93 → 1 L4.
/// Expected: max(5%, 4.17%) = 5%, the defaults': fallback 135, as in (a).
/// Low:      max(10%, 4.17%) = 10%, the defaults': 270.
/// High:     max(2%, 4.17%) = 4.17%, the cut rate: 2,700 ÷ 24 = 112.5;
///           734.672 + 36.7336 + 800 + 211.5096 + 112.5 = 1,895.4152; saving 804.5848.
///           Break-even: (1,895.4152 − 112.5) ÷ (0.009 × (1 − 1/24)) = 206,714.8.
#[test]
fn the_verdicts_throughput_feeds_the_model_and_its_cut_rate_floors_the_fallback() {
    let v = crate::verdict::parse(crate::verdict::tests::VERDICT_1_2).unwrap();
    let t = measured_throughput(&v).unwrap().clone();
    let mut p = process(
        "prompt:invoice-extract",
        2_700.0,
        300_000.0,
        812.0,
        64.0,
        Load::PeakRps(0.5),
    );
    p.today_p95_ms = Some(4_000.0);
    p.throughput = Some(t);
    let m = evaluate_process(p, "open-model-4b", false, None, &d()).unwrap();
    eq(m.hold_seconds.unwrap(), 0.18 + 64.0 / 38.2);
    eq(m.throughput.max_concurrency.unwrap(), 24.0);
    assert!(!m.throughput.estimated);
    assert!(!m.throughput.max_concurrency_lower_bound);
    eq(
        m.throughput.cut_rate_at_deployment_max_concurrency.unwrap(),
        1.0 / 24.0,
    );
    assert_eq!(
        (
            cs(&m).low.fallback_from,
            cs(&m).expected.fallback_from,
            cs(&m).high.fallback_from
        ),
        (
            FallbackFrom::Defaults,
            FallbackFrom::Defaults,
            FallbackFrom::CutRate
        )
    );
    check_case(&cs(&m).expected, 2_700.0, GPU_MONTH, OPS, UPKEEP, 135.0);
    check_case(&cs(&m).low, 2_700.0, GPU_MONTH, OPS, UPKEEP * 2.0, 270.0);
    check_case(&cs(&m).high, 2_700.0, GPU_MONTH, OPS, UPKEEP * 0.5, 112.5);
    eq(cs(&m).high.fallback_share, 1.0 / 24.0);
    eq(cs(&m).high.saving_usd_month, 804.5848);
    eq(
        cs(&m).high.break_even_requests_month.unwrap(),
        (1895.4152 - 112.5) / (0.009 * (1.0 - 1.0 / 24.0)),
    );
    let cut = assumption(&m, "cut_rate_at_max_concurrency");
    assert_eq!(cut.source, Source::Measurement);
    assert_eq!(cut.value, AssumptionValue::Number(1.0 / 24.0));
}

/// A post-trained model adds retraining and labels 6 h a month instead of 2.
/// Retraining: 2/12 × (8 × 1.0064 + 8 × 100) = 134.6752. Labelling: 6 × 60 = 360, 240 more.
/// Expected saving of (a): 570.5752 − 134.6752 − 240 = 195.9.
#[test]
fn a_post_trained_model_adds_retraining_and_more_labelling() {
    let tuned = evaluate_process(four_dec("prompt:4-dec"), "qwen3.5-4b", true, None, &d()).unwrap();
    eq(
        cs(&tuned).expected.lines.retraining,
        (8.0 * L4 + 800.0) / 6.0,
    );
    eq(cs(&tuned).expected.lines.labelling, 360.0);
    eq(cs(&tuned).low.lines.labelling, 720.0);
    eq(cs(&tuned).expected.saving_usd_month, 195.9);
    assert!(assumption(&tuned, "upkeep_labelling_usd_month")
        .label
        .ends_with("(not counted: the model is post-trained)"));
    let untuned =
        evaluate_process(four_dec("prompt:4-dec"), "qwen3.5-4b", false, None, &d()).unwrap();
    assert!(
        assumption(&untuned, "upkeep_labelling_post_trained_usd_month")
            .label
            .ends_with("(not counted: the model is untuned)")
    );
}

/// A Savings Plan of 30% comes off the always-on GPUs only: $0.70448 an hour for them.
/// GPUs: 730 × 0.70448 = 514.2704, running 25.71352. Upkeep's GPU-hours pay the list price:
/// 423.0192, as without the discount; operations 800.
/// Expected for (a): 514.2704 + 25.71352 + 800 + 423.0192 + 135 = 1,898.00312; saving 801.99688.
/// The nightly batch's GPU-hours are started per run and pay the list price too:
/// 310M ÷ (6,000 × 3,600) × 1.0064.
#[test]
fn a_commitment_discount_comes_off_the_always_on_gpus_only() {
    let mut defaults = d();
    defaults.commitment_discount = 0.3;
    let dep = Deployment {
        model: "qwen3.5-4b".into(),
        tuned: false,
        gpu: None,
        processes: vec![four_dec("prompt:4-dec")],
    };
    let out = evaluate(&dep, &defaults).unwrap();
    // Changed after loading: never reported as the file this build ships.
    assert!(out.defaults.edited);
    assert_eq!(
        out.defaults.sha256,
        evaluate(&dep, &d()).unwrap().defaults.sha256
    );
    assert!(text_of(assumption(&out.processes[0], "defaults_file"))
        .ends_with(", edited: it differs from the file this build ships"));
    eq(out.always_on_usd_per_gpu_hour, 0.70448);
    eq(out.list_usd_per_gpu_hour, L4);
    let m = &out.processes[0];
    check_case(
        &cs(m).expected,
        2_700.0,
        730.0 * 0.70448,
        OPS,
        UPKEEP,
        135.0,
    );
    eq(cs(m).expected.saving_usd_month, 801.99688);
    assert_eq!(
        assumption(m, "commitment_discount").value,
        AssumptionValue::Number(0.3)
    );
    eq(number(assumption(m, "usd_per_gpu_hour")), L4);
    eq(
        number(assumption(m, "upkeep_rescoring_usd_month")),
        (4.0 * L4 + 200.0) / 3.0,
    );
    let batch = evaluate_process(nightly(2.0), "qwen3.5-4b", false, None, &defaults).unwrap();
    eq(
        cs(&batch).expected.lines.gpus,
        310e6 / (6_000.0 * 3_600.0) * L4,
    );
}

#[test]
fn a_first_token_slower_than_todays_is_flagged() {
    // The 4 Dec block measures 1,000 ms to first token at p95.
    let check = |today_ttft_ms: f64| {
        let mut p = four_dec("prompt:4-dec");
        p.today_ttft_ms = Some(today_ttft_ms);
        evaluate_process(p, "qwen3.5-4b", false, None, &d())
            .unwrap()
            .checks
    };
    assert_eq!(check(800.0), ["ttft_above_goal"]);
    assert!(check(1_000.0).is_empty());
}

#[test]
fn the_outcome_at_its_boundaries() {
    let rule = d().outcome;
    let at = |today: f64, low: f64, expected: f64| outcome(today, low, expected, &rule).0;
    // Today $1,000: the bar is max($250, $100) = $250.
    assert_eq!(at(1_000.0, 0.01, 250.0), Outcome::Move);
    assert_eq!(at(1_000.0, 0.0, 250.0), Outcome::CloseCall);
    assert_eq!(at(1_000.0, 0.01, 249.99), Outcome::CloseCall);
    assert_eq!(at(1_000.0, -5.0, 0.01), Outcome::CloseCall);
    assert_eq!(at(1_000.0, -5.0, 0.0), Outcome::Keep);
    assert_eq!(at(1_000.0, -5.0, -0.01), Outcome::Keep);
    // Today $5,000: the bar is max($250, $500) = $500.
    assert_eq!(at(5_000.0, 1.0, 500.0), Outcome::Move);
    assert_eq!(at(5_000.0, 1.0, 499.99), Outcome::CloseCall);
    assert_eq!(
        outcome(5_000.0, -20.0, 300.0, &rule).1,
        "The expected case saves $300 a month, below the $500 (the larger of $250 and 10% of \
         today's cost) a move needs, and the low case does not save: it costs $20 a month more \
         than today."
    );
    assert_eq!(
        outcome(1_000.0, 0.0, 0.0, &rule).1,
        "The expected case saves nothing a month."
    );
}

/// A saving of $499.70 against a $500 bar read "saves $500 a month, below the $500 saving the bar
/// needs". The rules still compare exactly: it is below the
/// bar, and both figures print with cents. The measured rule had the same shape.
#[test]
fn a_saving_just_below_the_bar_prints_both_with_cents() {
    let rule = d().outcome;
    // Today $5,000: the bar is $500.
    assert_eq!(
        estimated_outcome(5_000.0, 499.7, &rule),
        (
            Outcome::UnlikelyToPay,
            "If quality holds, the expected case saves $499.70 a month, below the $500.00 saving \
             the bar needs: unlikely to pay."
                .to_owned()
        )
    );
    assert_eq!(
        outcome(5_000.0, 1.0, 499.7, &rule),
        (
            Outcome::CloseCall,
            "The expected case saves $499.70 a month, below the $500.00 (the larger of $250 and \
             10% of today's cost) a move needs."
                .to_owned()
        )
    );
    assert!(estimated_outcome(5_000.0, 499.4, &rule)
        .1
        .contains("saves $499 a month, below the $500 saving"));
}

/// A saving of exactly the bar meets it, and prints in whole dollars.
#[test]
fn a_saving_equal_to_the_bar_moves_in_whole_dollars() {
    let rule = d().outcome;
    // Today $5,000: the bar is $500.
    assert_eq!(
        outcome(5_000.0, 1.0, 500.0, &rule),
        (
            Outcome::Move,
            "Even the low case saves $1 a month, and the expected saving of $500 a month is at \
             least $500 (the larger of $250 and 10% of today's cost)."
                .to_owned()
        )
    );
    assert_eq!(
        estimated_outcome(5_000.0, 500.0, &rule),
        (
            Outcome::WorthMeasuring,
            "If quality holds, the expected case saves $500 a month, at least the $500 saving the \
             bar needs: worth measuring."
                .to_owned()
        )
    );
}

/// With `move_min_usd_month` and its share both 0, a saving of exactly 0 read "below the $0" in
/// the estimated rule: it is unlikely to pay, and the reason no longer calls it
/// below the bar. The measured rule already said "saves nothing"; its assertion keeps that.
#[test]
fn a_saving_of_0_is_never_called_below_a_bar_of_0() {
    let mut none = d().outcome;
    (none.move_min_usd_month, none.move_min_share_of_today) = (0.0, 0.0);
    assert_eq!(
        estimated_outcome(1_000.0, 0.0, &none),
        (
            Outcome::UnlikelyToPay,
            "If quality holds, the expected case saves $0 a month: unlikely to pay.".to_owned()
        )
    );
    assert_eq!(
        outcome(1_000.0, -5.0, 0.0, &none),
        (
            Outcome::Keep,
            "The expected case saves nothing a month.".to_owned()
        )
    );
}

#[test]
fn every_assumption_says_where_it_came_from() {
    let m = evaluate_process(four_dec("prompt:4-dec"), "qwen3.5-4b", false, None, &d()).unwrap();
    let keys: Vec<&str> = m.assumptions.iter().map(|a| a.key.as_str()).collect();
    for key in [
        "today_usd_month",
        "requests_month",
        "peak_rps",
        "uptime_goal",
        "outages",
        "region",
        "gpu",
        "usd_per_gpu_hour",
        "commitment_discount",
        "ttft_ms",
        "decode_tokens_per_s",
        "max_concurrency",
        "cut_rate_at_max_concurrency",
        "headroom",
        "running_share",
        "operations_usd_month",
        "upkeep_labelling_usd_month",
        "upkeep_labelling_post_trained_usd_month",
        "upkeep_evaluation_usd_month",
        "upkeep_rescoring_usd_month",
        "upkeep_retraining_usd_month",
        "upkeep_new_base_model_usd_month",
        "upkeep_triage_usd_month",
        "low_fallback_share",
        "high_throughput_factor",
        "one_time_usd",
        "move_min_usd_month",
        "defaults_file",
    ] {
        assert!(keys.contains(&key), "{key}");
    }
    let mut unique = keys.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), keys.len());
    eq(number(assumption(&m, "operations_usd_month")), OPS);
    let json = serde_json::to_value(&m).unwrap();
    assert_eq!(json["outcome"], "move");
    assert_eq!(json["cases"]["expected"]["fallback_from"], "defaults");
    assert_eq!(json["assumptions"][0]["source"], "traces");
}

#[test]
fn bad_inputs_are_refused() {
    let refuse = |f: fn(&mut ProcessInput)| {
        let mut p = four_dec("prompt:4-dec");
        f(&mut p);
        evaluate_process(p, "qwen3.5-4b", false, None, &d())
            .unwrap_err()
            .code()
    };
    assert_eq!(refuse(|p| p.requests_month = 0.0), "money_input_invalid");
    assert_eq!(
        refuse(|p| p.today_usd_month = f64::NAN),
        "money_input_invalid"
    );
    assert_eq!(
        refuse(|p| p.goals.uptime = Some(1.5)),
        "money_input_invalid"
    );
    assert_eq!(
        refuse(|p| {
            p.workload = Workload::Online(Load::PerMinute {
                start_minute: 0,
                requests: vec![],
            })
        }),
        "money_input_invalid"
    );
    // A throughput that breaks the sweep's rules: a c* that is not its sweep's.
    assert_eq!(
        refuse(|p| p.throughput.as_mut().unwrap().max_concurrency_meeting_goal = Some(32)),
        "money_input_invalid"
    );
    assert_eq!(
        refuse(|p| p.throughput.as_mut().unwrap().decode_tokens_per_s_p50 = Some(0.0)),
        "money_input_invalid"
    );
    let unknown = evaluate_process(
        four_dec("prompt:4-dec"),
        "qwen3.5-4b",
        false,
        Some("A100"),
        &d(),
    );
    assert_eq!(unknown.unwrap_err().code(), "money_unknown_gpu");
    let empty = Deployment {
        model: "qwen3.5-4b".into(),
        tuned: false,
        gpu: None,
        processes: vec![],
    };
    assert_eq!(
        evaluate(&empty, &d()).unwrap_err().code(),
        "money_input_invalid"
    );
}

/// Probes of the limits: each wrapped to 0 GPUs or panicked before; each is refused now.
#[test]
fn crafted_inputs_are_refused_with_a_code_never_wrapped() {
    let refuse = |f: fn(&mut ProcessInput)| {
        let mut p = four_dec("prompt:4-dec");
        f(&mut p);
        evaluate_process(p, "qwen3.5-4b", false, None, &d())
            .unwrap_err()
            .code()
    };
    // 2^31 GPUs a copy and two copies: 0 GPUs and "move" in a wrapping build.
    assert_eq!(
        refuse(|p| {
            p.workload = Workload::Online(Load::PeakRps(2.5));
            p.throughput.as_mut().unwrap().gpus = 1 << 31;
        }),
        "money_input_invalid"
    );
    assert_eq!(
        refuse(|p| {
            p.workload = Workload::Online(Load::PeakRps(1e12));
            p.goals.uptime = Some(0.999);
        }),
        "money_input_invalid"
    );
    // Within the caps, a peak that needs more than 100,000 copies is too large, not saturated.
    assert_eq!(
        refuse(|p| p.workload = Workload::Online(Load::PeakRps(1e6))),
        "money_input_too_large"
    );
    assert_eq!(
        refuse(|p| {
            p.workload = Workload::Batch {
                runs_per_month: 30.0,
                deadline_hours: 2.0,
            };
            p.throughput.as_mut().unwrap().input_tokens_p50 = Some(u64::MAX);
        }),
        "money_input_invalid"
    );
    assert_eq!(
        refuse(|p| {
            p.workload = Workload::Online(Load::PerMinute {
                start_minute: i64::MAX,
                requests: vec![30, 30],
            })
        }),
        "money_input_invalid"
    );
    assert_eq!(
        refuse(|p| {
            p.workload = Workload::Online(Load::PerMinute {
                start_minute: 0,
                requests: vec![1; 44_641],
            })
        }),
        "money_input_invalid"
    );
    assert_eq!(
        refuse(|p| p.process_key = "prompt:x\n\u{1b}[31mFORGED".into()),
        "money_input_invalid"
    );
    let mut p = four_dec("prompt:4-dec");
    p.workload = Workload::Online(Load::PerMinute {
        start_minute: i64::MAX,
        requests: vec![30],
    });
    assert!(evaluate_process(p, "qwen3.5-4b", false, None, &d()).is_ok());
}

/// Defaults changed in memory are held to the file's bounds before any figure: a price of 1e300
/// and a month of 1e10 hours, which made the figures not finite, are refused as the file would be.
#[test]
fn defaults_past_the_files_bounds_are_refused_before_any_figure() {
    let mut defaults = d();
    defaults.gpus[0].usd_per_gpu_hour = 1e300;
    defaults.hours_a_month = 1e10;
    defaults.running_share = 0.0;
    let err = evaluate_process(
        four_dec("prompt:4-dec"),
        "qwen3.5-4b",
        false,
        None,
        &defaults,
    )
    .unwrap_err();
    assert_eq!(err.code(), "money_input_invalid");
}

/// A discount of 100% set after loading priced the always-on GPUs at $0, and one of 0.999999999 at
/// about $0: `parse` refuses both, and so does the model now, with the same cap of 0.80.
/// The refusal says an edited default is out of bounds, never that the
/// file, which was fine, is invalid. At 0.80 one always-on L4 costs 730 ×
/// 1.0064 × 0.2 = 146.9344 a month.
#[test]
fn edited_defaults_are_checked_with_the_files_bounds() {
    let dep = Deployment {
        model: "qwen3.5-4b".into(),
        tuned: false,
        gpu: None,
        processes: vec![four_dec("prompt:4-dec")],
    };
    for above in [1.0, 0.800001, 0.999999999] {
        let mut deep = d();
        deep.commitment_discount = above;
        let err = evaluate(&dep, &deep).unwrap_err();
        assert_eq!(err.code(), "money_input_invalid");
        assert_eq!(
            err.to_string(),
            "the money model's input is invalid: an edited default is out of bounds: \
             commitment_discount must be from 0 to 0.8"
        );
        let choice = evaluate_candidates(
            &four_dec("prompt:4-dec"),
            &[candidate("qwen3.5-4b", four_dec("x").throughput)],
            &deep,
        );
        assert_eq!(choice.unwrap_err().code(), "money_input_invalid");
    }
    let mut cap = d();
    cap.commitment_discount = 0.80;
    let out = evaluate(&dep, &cap).unwrap();
    eq(out.always_on_usd_per_gpu_hour, L4 * 0.2);
    eq(cs(&out.processes[0]).expected.lines.gpus, GPU_MONTH * 0.2);
}

/// A discount of -0.0 passed, in the file and in memory, and was printed as -0.0: it is
/// read as 0.
#[test]
fn a_commitment_discount_of_minus_0_is_read_as_0() {
    let dep = Deployment {
        model: "qwen3.5-4b".into(),
        tuned: false,
        gpu: None,
        processes: vec![four_dec("prompt:4-dec")],
    };
    let mut v: serde_json::Value =
        serde_json::from_str(include_str!("../../../../config/audit/money-defaults.json")).unwrap();
    v["commitment_discount"] = serde_json::json!(-0.0);
    let file = defaults::parse(&serde_json::to_vec(&v).unwrap()).unwrap();
    let mut memory = d();
    memory.commitment_discount = -0.0;
    for minus in [file, memory] {
        let out = evaluate(&dep, &minus).unwrap();
        let json = serde_json::to_value(&out).unwrap();
        assert_eq!(json["commitment_discount"].to_string(), "0.0");
        let used = number(assumption(&out.processes[0], "commitment_discount"));
        assert!(used == 0.0 && used.is_sign_positive(), "{used}");
        eq(out.always_on_usd_per_gpu_hour, L4);
    }
}

/// A break-even above the kit's cap of 1e12 requests a month is left out: at
/// $1e-290 a month over 300,000 requests it was a true but absurd 6.3e298 requests a month in the
/// expected case.
#[test]
fn a_break_even_above_the_requests_cap_is_left_out() {
    let mut p = four_dec("prompt:4-dec");
    p.today_usd_month = 1e-290;
    let m = evaluate_process(p, "qwen3.5-4b", false, None, &d()).unwrap();
    for c in [&cs(&m).low, &cs(&m).expected, &cs(&m).high] {
        assert_eq!(c.break_even_requests_month, None);
    }
    let usual =
        evaluate_process(four_dec("prompt:4-dec"), "qwen3.5-4b", false, None, &d()).unwrap();
    assert!(cs(&usual).expected.break_even_requests_month.is_some());
}

/// The last guard in `case()`, reached: today's cost of $1e-306 a month over 300,000 requests is
/// $3.3e-312 a request, so the break-even, about $1,994 of fixed cost a month ÷ that, passes the
/// largest finite number. Every figure before it is finite; only that guard refuses it.
#[test]
fn a_break_even_that_is_not_finite_is_refused_by_the_last_guard() {
    let mut p = four_dec("prompt:4-dec");
    p.today_usd_month = 1e-306;
    let err = evaluate_process(p, "qwen3.5-4b", false, None, &d()).unwrap_err();
    assert_eq!(err, MoneyError::NotFinite);
}

/// A sweep against 10 s whose c* is 8: 16 in flight takes 10.6 s.
fn limited_to_8(key: &str) -> ProcessInput {
    let mut p = four_dec(key);
    p.throughput = Some(measured(
        500.0,
        40.0,
        10_000,
        vec![point(8, 8_900.0, 290.0), point(16, 10_600.0, 560.0)],
    ));
    p
}

/// A sweep against 10 s whose c* is 16, with 1 of 20 replies cut at 16 (5%, within the limit)
/// and none at its first point, `first`.
fn cut_at_16(key: &str, first: u32) -> ProcessInput {
    let mut sixteen = point(16, 9_400.0, 560.0);
    sixteen.cut_requests = Some(1);
    let mut p = four_dec(key);
    p.throughput = Some(measured(
        500.0,
        40.0,
        10_000,
        vec![
            point(first, 8_900.0, 290.0),
            sixteen,
            point(24, 10_600.0, 800.0),
        ],
    ));
    p
}

/// A limits the shared deployment to c* = 8, so B's copies hold 8 in flight, not B's own 16: B's
/// fallback is floored by its cut rate at 8 (none cut), not at 16 (1 in 20). High case:
/// max(2%, 0) = 2% of 2,700 = 54, where the rate at 16 gave 5%, 135.
/// Without a point at 8, B's cut rate is not measured at the deployment's capacity: the floor is
/// not taken from another point, and the check `cut_rate_not_measured_at_capacity` says so. The
/// floor the output shows is the floor priced, at the deployment's c*, or none without a point
/// there; B's own rate at 16 stays shown, as no floor.
#[test]
fn the_fallback_floor_is_the_cut_rate_at_the_deployments_capacity() {
    let shared = |b: ProcessInput| Deployment {
        model: "qwen3.5-4b".into(),
        tuned: false,
        gpu: Some("L4".into()),
        processes: vec![limited_to_8("prompt:a"), b],
    };
    let alone =
        evaluate_process(cut_at_16("prompt:b", 8), "qwen3.5-4b", false, None, &d()).unwrap();
    assert_eq!(cs(&alone).high.fallback_from, FallbackFrom::CutRate);
    eq(cs(&alone).high.lines.fallback, 135.0);
    assert_eq!(claimed_floors(&alone), [0.05]);
    assert_eq!(
        alone.throughput.cut_rate_at_deployment_max_concurrency,
        Some(0.05)
    );
    let out = evaluate(&shared(cut_at_16("prompt:b", 8)), &d()).unwrap();
    let b = &out.processes[1];
    let CaseSizing::Online(s) = cs(b).expected.sizing else {
        panic!("online")
    };
    eq(s.concurrency_per_copy, 8.0);
    for c in [&cs(b).low, &cs(b).expected, &cs(b).high] {
        assert_eq!(c.fallback_from, FallbackFrom::Defaults);
    }
    eq(cs(b).high.lines.fallback, 54.0);
    assert!(b.checks.is_empty());
    assert_eq!(claimed_floors(b), [0.0]);
    let floor = assumption(b, "cut_rate_at_deployment_max_concurrency");
    assert!(floor.label.contains("c* of 8"), "{}", floor.label);
    assert_eq!(
        b.throughput.cut_rate_at_deployment_max_concurrency,
        Some(0.0)
    );
    let own = assumption(b, "cut_rate_at_max_concurrency");
    eq(number(own), 0.05);
    assert!(!own.label.contains("at least"), "{}", own.label);
    assert_eq!(claimed_floors(&out.processes[0]), [0.0]);
    let out = evaluate(&shared(cut_at_16("prompt:b", 4)), &d()).unwrap();
    let b = &out.processes[1];
    assert_eq!(b.checks, ["cut_rate_not_measured_at_capacity"]);
    assert_eq!(cs(b).high.fallback_from, FallbackFrom::Defaults);
    eq(cs(b).high.lines.fallback, 54.0);
    assert!(claimed_floors(b).is_empty());
    assert!(b
        .throughput
        .cut_rate_at_deployment_max_concurrency
        .is_none());
    eq(number(assumption(b, "cut_rate_at_max_concurrency")), 0.05);
    assert!(out.processes[0].checks.is_empty());
}

/// A copy is priced with the GPUs its figure was measured or estimated on. A's c* was measured on
/// copies of two GPUs; batch B's rate is the one-GPU estimate: 310M ÷ (6,000 × 3,600) × 1.0064,
/// not twice that. Two online processes whose c* figures are for copies
/// of two GPUs and of one cannot share one pool of copies: refused, with the reason.
#[test]
fn each_rate_is_priced_with_the_gpus_it_was_measured_or_estimated_on() {
    let mut a = four_dec("prompt:a");
    a.throughput.as_mut().unwrap().gpus = 2;
    let dep = |b: ProcessInput| Deployment {
        model: "qwen3.5-4b".into(),
        tuned: false,
        gpu: Some("L4".into()),
        processes: vec![a.clone(), b],
    };
    let out = evaluate(&dep(nightly(2.0)), &d()).unwrap();
    let (online, batch) = (&out.processes[0], &out.processes[1]);
    assert_eq!(online.throughput.gpus_per_copy, 2);
    eq(cs(online).expected.lines.gpus, 2.0 * GPU_MONTH);
    assert_eq!(batch.throughput.gpus_per_copy, 1);
    assert_eq!(assumption(batch, "gpus_per_copy").source, Source::Defaults);
    eq(number(assumption(batch, "gpus_per_copy")), 1.0);
    eq(
        cs(batch).expected.lines.gpus,
        310e6 / (6_000.0 * 3_600.0) * L4,
    );
    let mut estimated = four_dec("prompt:b");
    estimated.throughput = None;
    let err = evaluate(&dep(estimated), &d()).unwrap_err();
    assert_eq!(err.code(), "money_input_invalid");
    assert!(err.to_string().contains("GPUs a copy"), "{err}");
}

/// `evaluate` with every process's hold time replaced by `w`: since a decode speed near 0 is
/// refused where it enters, no input gives a hold time that is not finite, and the guards behind
/// that refusal are reached this way.
fn evaluate_with_hold(dep: &Deployment, w: f64) -> Result<Vec<ProcessMoney>, MoneyError> {
    let d = d();
    let gpu = deployment_gpu(dep, &d)?;
    let mut speeds = dep
        .processes
        .iter()
        .map(|p| speed(p, &dep.model, gpu, &d))
        .collect::<Result<Vec<_>, _>>()?;
    for s in &mut speeds {
        s.hold_seconds = Some(w);
    }
    Ok(price(dep, &d, gpu, &speeds)?.processes)
}

/// A hold time that is not finite once counted 0 in flight over minutes of no requests and priced
/// one copy. It is refused as what it is, `money_figure_not_finite`, never
/// as a sizing of more than 100,000 copies.
#[test]
fn a_hold_time_that_is_not_finite_is_refused_never_sized_at_zero() {
    let mut idle = four_dec("prompt:4-dec");
    idle.workload = Workload::Online(Load::PerMinute {
        start_minute: 29_000_000,
        requests: vec![0, 0],
    });
    let dep = Deployment {
        model: "qwen3.5-4b".into(),
        tuned: false,
        gpu: None,
        processes: vec![idle, four_dec("prompt:b")],
    };
    for w in [f64::INFINITY, f64::NAN] {
        let err = evaluate_with_hold(&dep, w).unwrap_err();
        assert_eq!(err.code(), "money_figure_not_finite");
    }
    assert!(evaluate_with_hold(&dep, 8.0).is_ok());
}

/// A candidate that is not priced (its first point fails a p95 goal of 8 s) with a hold time that
/// is infinite or NaN: its hold time and requests in flight are left out, never written as `null`
/// for a figure that was computed.
#[test]
fn a_hold_time_that_is_not_finite_is_left_out_of_a_candidate_not_priced() {
    for load in [
        Load::PeakRps(0.5),
        Load::PerMinute {
            start_minute: 29_000_000,
            requests: vec![0, 0],
        },
    ] {
        let mut p = four_dec("prompt:4-dec");
        p.workload = Workload::Online(load);
        p.today_p95_ms = Some(8_000.0);
        let dep = Deployment {
            model: "qwen3.5-4b".into(),
            tuned: false,
            gpu: None,
            processes: vec![p],
        };
        for w in [f64::INFINITY, f64::NAN] {
            let m = &evaluate_with_hold(&dep, w).unwrap()[0];
            assert_eq!(m.reason_code.as_deref(), Some("money_goal_not_met"));
            assert_eq!((m.hold_seconds, m.in_flight_peak), (None, None));
        }
    }
}

/// A verdict's decode speed above 0 but absurd is refused where it enters: at
/// 1e-308 tokens a second a request was held for ever. The floor, 0.1 tokens a second, still prices.
#[test]
fn a_verdicts_decode_speed_near_0_is_refused_where_it_enters() {
    let with_decode = |decode: f64, p95: Option<f64>, load: Load| {
        let mut p = four_dec("prompt:4-dec");
        p.workload = Workload::Online(load);
        p.today_p95_ms = p95;
        p.throughput.as_mut().unwrap().decode_tokens_per_s_p50 = Some(decode);
        p
    };
    let idle = || Load::PerMinute {
        start_minute: 29_000_000,
        requests: vec![0, 0],
    };
    for p in [
        with_decode(1e-308, None, Load::PeakRps(0.5)),
        with_decode(1e-308, None, idle()),
        with_decode(1e-308, Some(8_000.0), Load::PeakRps(0.5)),
        with_decode(0.099, None, Load::PeakRps(0.5)),
    ] {
        let err = evaluate_process(p.clone(), "qwen3.5-4b", false, None, &d()).unwrap_err();
        assert_eq!(err.code(), "money_input_invalid");
        assert!(err.to_string().contains("decode speed"), "{err}");
        let list = [
            candidate("qwen3.5-4b", p.throughput.clone()),
            candidate("qwen3.5-4b", None),
        ];
        let choice = evaluate_candidates(&p, &list, &d());
        assert_eq!(choice.unwrap_err().code(), "money_input_invalid");
    }
    let slow = with_decode(0.1, None, Load::PeakRps(0.5));
    let m = evaluate_process(slow, "qwen3.5-4b", false, None, &d()).unwrap();
    eq(m.hold_seconds.unwrap(), 0.5 + 300.0 / 0.1);
    assert!(m.cases.is_some());
}

/// An edited estimate's decode speed of 1e-308 is refused as the file's would be;
/// 0.1 tokens a second still prices.
#[test]
fn an_edited_estimates_decode_speed_near_0_is_refused_where_it_enters() {
    let mut p = four_dec("prompt:4-dec");
    p.throughput = None;
    let with_decode = |decode: f64| {
        let mut defaults = d();
        let e = defaults
            .throughput_estimates
            .entries
            .iter_mut()
            .find(|e| e.model == "qwen3.5-4b" && e.gpu == "L4")
            .unwrap();
        e.decode_tokens_per_s = decode;
        defaults
    };
    let err =
        evaluate_process(p.clone(), "qwen3.5-4b", false, None, &with_decode(1e-308)).unwrap_err();
    assert_eq!(err.code(), "money_input_invalid");
    assert!(err.to_string().contains("decode_tokens_per_s"), "{err}");
    assert!(evaluate_process(p, "qwen3.5-4b", false, None, &with_decode(0.1)).is_ok());
}

/// An edited estimate's batch rate below the file's floor of 0.1 tokens a second is refused as the
/// file's would be; 0.1 still prices.
#[test]
fn an_edited_estimates_batch_rate_below_0_1_is_refused() {
    let mut p = four_dec("prompt:4-dec");
    p.throughput = None;
    let with_batch = |batch: f64| {
        let mut defaults = d();
        let e = defaults
            .throughput_estimates
            .entries
            .iter_mut()
            .find(|e| e.model == "qwen3.5-4b" && e.gpu == "L4")
            .unwrap();
        e.batch_tokens_per_s = batch;
        defaults
    };
    let err =
        evaluate_process(p.clone(), "qwen3.5-4b", false, None, &with_batch(0.09)).unwrap_err();
    assert_eq!(err.code(), "money_input_invalid");
    assert!(err.to_string().contains("batch_tokens_per_s"), "{err}");
    assert!(evaluate_process(p, "qwen3.5-4b", false, None, &with_batch(0.1)).is_ok());
}

/// 1e-300 requests a month overflowed a request's cost and showed a break-even of 0 requests.
/// The floor, 0.01 requests a month, still prices.
#[test]
fn a_volume_near_0_is_refused_where_it_enters() {
    let volume = |requests_month: f64| {
        let mut p = four_dec("prompt:4-dec");
        p.requests_month = requests_month;
        evaluate_process(p, "qwen3.5-4b", false, None, &d())
    };
    assert_eq!(volume(1e-300).unwrap_err().code(), "money_input_invalid");
    assert_eq!(volume(0.009).unwrap_err().code(), "money_input_invalid");
    let rare = volume(0.01).unwrap();
    let break_even = cs(&rare).expected.break_even_requests_month.unwrap();
    assert!(break_even > 0.0 && break_even.is_finite(), "{break_even}");
}

/// A measured time to first token is held to the estimates' 600,000 ms: at 1e300 ms,
/// on an idle series, a request was held 1e297 s and priced on one copy as a move. 600,000 ms
/// still prices.
#[test]
fn a_measured_time_to_first_token_above_600_000_ms_is_refused() {
    let with_ttft = |p50: f64, p95: f64, load: Load| {
        let mut p = four_dec("prompt:4-dec");
        p.workload = Workload::Online(load);
        let t = p.throughput.as_mut().unwrap();
        (t.ttft_ms_p50, t.ttft_ms_p95) = (Some(p50), Some(p95));
        p
    };
    let idle = || Load::PerMinute {
        start_minute: 29_000_000,
        requests: vec![0, 0],
    };
    for p in [
        with_ttft(1e300, 1e300, idle()),
        with_ttft(1e300, 1e300, Load::PeakRps(0.5)),
        with_ttft(600_000.5, 600_000.5, Load::PeakRps(0.5)),
        with_ttft(500.0, 600_000.5, Load::PeakRps(0.5)),
    ] {
        let err = evaluate_process(p.clone(), "qwen3.5-4b", false, None, &d()).unwrap_err();
        assert_eq!(err.code(), "money_input_invalid");
        assert!(err.to_string().contains("time to first token"), "{err}");
        let list = [
            candidate("qwen3.5-4b", p.throughput.clone()),
            candidate("qwen3.5-4b", None),
        ];
        let choice = evaluate_candidates(&p, &list, &d());
        assert_eq!(choice.unwrap_err().code(), "money_input_invalid");
    }
    let slow = with_ttft(600_000.0, 600_000.0, Load::PeakRps(0.5));
    let m = evaluate_process(slow, "qwen3.5-4b", false, None, &d()).unwrap();
    eq(m.hold_seconds.unwrap(), 600.0 + 300.0 / 40.0);
    assert!(m.cases.is_some());
}

/// Nothing priced on the deployment: no process shares its people-hours, so their shares are left
/// out, never divided by 0 into an infinite figure.
#[test]
fn with_nothing_priced_the_shared_upkeep_shares_are_left_out() {
    let mut p = four_dec("prompt:4-dec");
    p.today_p95_ms = Some(8_000.0);
    let m = evaluate_process(p, "qwen3.5-4b", false, None, &d()).unwrap();
    assert!(m.cases.is_none());
    eq(number(assumption(&m, "processes_sharing")), 0.0);
    for a in &m.assumptions {
        if let AssumptionValue::Number(x) = a.value {
            assert!(x.is_finite(), "{} is {x}", a.key);
        }
    }
    for key in [
        "upkeep_rescoring_usd_month",
        "upkeep_new_base_model_usd_month",
    ] {
        assert!(m.assumptions.iter().all(|a| a.key != key), "{key}");
    }
    eq(number(assumption(&m, "upkeep_triage_usd_month")), 100.0);
}

/// `upkeep_share` divided by the processes sharing with no guard of its own: at 0 a shared item
/// was infinite. It is never split among fewer than one.
#[test]
fn an_upkeep_share_is_never_divided_by_0() {
    let rescoring = d().upkeep.rescoring;
    eq(
        upkeep_share("rescoring", &rescoring, L4, 0),
        upkeep_share("rescoring", &rescoring, L4, 1),
    );
    eq(
        upkeep_share("rescoring", &rescoring, L4, 2),
        (4.0 * L4 + 100.0) / 3.0,
    );
}

/// The companion of the refusal of a 1e308 rate: 1e304 tokens a second at its point, × 3,300 ÷
/// 300 = 1.1e305, × 1.25 in the high case, well under the finite limit, prices a sliver of a
/// GPU-hour, positive and finite, in every case.
#[test]
fn a_huge_but_finite_batch_rate_prices_a_positive_finite_gpu_cost() {
    let mut p = nightly(2.0);
    p.throughput = Some(measured(500.0, 40.0, 10_000, vec![point(1, 100.0, 1e304)]));
    let m = evaluate_process(p, "qwen3.5-4b", false, None, &d()).unwrap();
    eq(m.throughput.batch_tokens_per_s.unwrap(), 1.1e305);
    for c in [&cs(&m).low, &cs(&m).expected, &cs(&m).high] {
        assert!(
            c.lines.gpus > 0.0 && c.lines.gpus.is_finite(),
            "{}",
            c.lines.gpus
        );
    }
}

/// Fails when a text of `json` says "move", the assumptions' keys apart.
#[track_caller]
fn assert_no_move(json: &serde_json::Value) {
    match json {
        serde_json::Value::String(text) => assert!(
            !text
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|word| word.eq_ignore_ascii_case("move")),
            "{text}"
        ),
        serde_json::Value::Array(items) => items.iter().for_each(assert_no_move),
        serde_json::Value::Object(members) => members
            .iter()
            .filter(|(name, _)| *name != "key")
            .for_each(|(_, value)| assert_no_move(value)),
        _ => {}
    }
}

/// With an estimated input the money model never says move, close call or keep, and
/// never a quality figure; it says worth measuring or unlikely to pay, if quality holds, and no
/// text of its output says move. The worked examples, each estimated: (a) alone and (b) would
/// move, the batch is a close call, (c) keeps.
#[test]
fn an_estimated_input_never_gives_move_close_call_or_keep() {
    let estimated = |mut p: ProcessInput| {
        p.basis = Basis::Estimated;
        p
    };
    let runs = [
        (estimated(four_dec("prompt:4-dec")), "qwen3.5-4b"),
        (estimated(classify()), "qwen3.5-0.8b"),
        (estimated(nightly(2.0)), "qwen3.5-4b"),
        (
            estimated(process(
                "prompt:extract",
                600.0,
                60_000.0,
                2_000.0,
                200.0,
                Load::PeakRps(0.2),
            )),
            "qwen3.5-4b",
        ),
    ];
    let mut seen = Vec::new();
    for (p, model) in runs {
        let m = evaluate_process(p, model, false, Some("L4"), &d()).unwrap();
        assert_eq!(m.basis, Basis::Estimated);
        assert_eq!(m.premise.as_deref(), Some("if quality holds"));
        assert!(m.reason.starts_with("If quality holds, "), "{}", m.reason);
        let o = m.outcome.unwrap();
        assert!(
            matches!(o, Outcome::WorthMeasuring | Outcome::UnlikelyToPay),
            "{o:?}"
        );
        assert_no_move(&serde_json::to_value(&m).unwrap());
        seen.push(o);
    }
    assert_eq!(
        seen,
        [
            Outcome::WorthMeasuring,
            Outcome::WorthMeasuring,
            Outcome::UnlikelyToPay,
            Outcome::UnlikelyToPay
        ]
    );
    let mut p = estimated(four_dec("prompt:4-dec"));
    p.today_p95_ms = Some(8_000.0);
    let only = [candidate("qwen3.5-4b", p.throughput.clone())];
    let choice = evaluate_candidates(&p, &only, &d()).unwrap();
    assert_eq!(choice.outcome, Some(Outcome::UnlikelyToPay));
    assert_no_move(&serde_json::to_value(&choice).unwrap());
    let p = estimated(four_dec("prompt:4-dec"));
    let choice = evaluate_candidates(&p, &[candidate("qwen3.5-4b", None)], &d()).unwrap();
    assert_eq!(choice.outcome, Some(Outcome::WorthMeasuring));
    assert_no_move(&serde_json::to_value(&choice).unwrap());
}

#[test]
fn the_estimated_rule_at_its_bar() {
    let rule = d().outcome;
    let at = |today: f64, expected: f64| estimated_outcome(today, expected, &rule).0;
    assert_eq!(at(1_000.0, 250.0), Outcome::WorthMeasuring);
    assert_eq!(at(1_000.0, 249.99), Outcome::UnlikelyToPay);
    assert_eq!(at(5_000.0, 500.0), Outcome::WorthMeasuring);
    assert_eq!(at(5_000.0, -10.0), Outcome::UnlikelyToPay);
    assert_eq!(
        estimated_outcome(5_000.0, 300.0, &rule).1,
        "If quality holds, the expected case saves $300 a month, below the $500 saving the bar \
         needs: unlikely to pay."
    );
}

/// The bar is the larger of its two bounds, so its labels say that both must hold:
/// at $5,800 today an expected saving of about $430 is above $250 but below the $580 bar, and is
/// unlikely to pay.
#[test]
fn the_bar_labels_say_both_bounds_must_hold() {
    let mut p = four_dec("prompt:4-dec");
    p.today_usd_month = 5_800.0;
    p.workload = Workload::Online(Load::PeakRps(10.0));
    for (basis, bar) in [
        (Basis::Measured, "A move saves at least"),
        (
            Basis::Estimated,
            "Worth measuring needs an expected saving of at least",
        ),
    ] {
        p.basis = basis;
        let m = evaluate_process(p.clone(), "qwen3.5-4b", false, None, &d()).unwrap();
        assert_eq!(assumption(&m, "move_min_usd_month").label, bar);
        assert_eq!(
            assumption(&m, "move_min_share_of_today").label,
            "and at least this share of today's cost"
        );
        let saving = cs(&m).expected.saving_usd_month;
        assert!(saving > 250.0 && saving < 580.0, "{saving}");
        if basis == Basis::Estimated {
            assert_eq!(m.outcome, Some(Outcome::UnlikelyToPay));
        }
    }
}
