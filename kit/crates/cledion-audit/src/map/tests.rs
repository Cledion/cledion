use super::facts::{check, SourceSpan};
use super::flags::flags;
use super::rank::{out_of_scope, rank, settle, shape};
use super::*;

fn t() -> MapThresholds {
    thresholds::bundled().unwrap()
}

fn base(key: &str) -> ProcessFacts {
    ProcessFacts {
        process_key: key.to_owned(),
        requests: 1_000,
        calls: 1_000,
        requests_with_several_calls: 0,
        repeated_input_calls: 0,
        error_calls: 0,
        retried_calls: 0,
        input_tokens_p50: 800.0,
        input_tokens_max: 2_000,
        output_tokens_p50: 4.0,
        shared_prefix_tokens: None,
        output: OutputKind::Label,
        rule_checkable: true,
        media_input: false,
        usable_cases: 900,
        requests_month: 1_000.0,
        peak_rps: 0.2,
        latency_p95_ms: Some(5_000.0),
        monthly_cost_usd: Some(1_000.0),
        monthly_input_cost_usd: None,
        models: vec![ModelUse {
            model: "gpt-5.6-luna".into(),
            calls: 1_000,
            monthly_cost_usd: Some(1_000.0),
        }],
        sources: vec![],
    }
}

fn facts(processes: Vec<ProcessFacts>) -> MapFacts {
    MapFacts {
        kind: facts::KIND.into(),
        schema_version: facts::SCHEMA_VERSION.into(),
        read_at: "2026-11-30T00:00:00Z".into(),
        covered_days: 30.0,
        month_hours: None,
        processes,
    }
}

fn kinds(p: ProcessFacts) -> Vec<FlagKind> {
    flags(&facts(vec![p]), &t())
        .iter()
        .map(|f| f.kind)
        .collect()
}

#[test]
fn repeats_and_errors_flag_from_their_share_and_least_count() {
    let mut p = base("p");
    p.repeated_input_calls = 100;
    assert_eq!(kinds(p.clone()), [FlagKind::RepeatedRequests]);
    p.repeated_input_calls = 99;
    assert!(kinds(p.clone()).is_empty());

    let mut small = base("p");
    small.calls = 400;
    small.requests = 400;
    small.repeated_input_calls = 49;
    assert!(
        kinds(small).is_empty(),
        "under 50 calls, whatever the share"
    );

    let mut e = base("p");
    e.error_calls = 30;
    e.retried_calls = 20;
    let f = flags(&facts(vec![e.clone()]), &t());
    assert_eq!(f[0].kind, FlagKind::ErrorsAndRetries);
    let r = f[0].effect_usd_month.unwrap();
    assert!((r.low - 12.5).abs() < 1e-9 && (r.high - 50.0).abs() < 1e-9);
    e.retried_calls = 19;
    assert!(kinds(e).is_empty());
}

#[test]
fn an_effect_is_not_reckoned_without_a_cost_but_the_flag_stands() {
    let mut p = base("p");
    p.repeated_input_calls = 300;
    p.monthly_cost_usd = None;
    let f = flags(&facts(vec![p]), &t());
    assert_eq!(f[0].kind, FlagKind::RepeatedRequests);
    assert!(f[0].effect_usd_month.is_none());
    assert!(f[0].effect.starts_with("Not reckoned"));
}

#[test]
fn a_long_shared_prefix_needs_a_large_prompt_a_long_prefix_and_its_share() {
    let mut p = base("p");
    p.input_tokens_p50 = 5_000.0;
    p.shared_prefix_tokens = Some(2_500);
    p.monthly_input_cost_usd = Some(800.0);
    let f = flags(&facts(vec![p.clone()]), &t());
    assert_eq!(f[0].kind, FlagKind::LongSharedPrefix);
    let r = f[0].effect_usd_month.unwrap();
    assert!((r.low - 200.0).abs() < 1e-9 && (r.high - 360.0).abs() < 1e-9);
    let mut short = p.clone();
    short.input_tokens_p50 = 3_999.0;
    assert!(kinds(short).is_empty());
    let mut little = p.clone();
    little.shared_prefix_tokens = Some(2_499);
    assert!(kinds(little).is_empty());
    let mut uncounted = p.clone();
    uncounted.shared_prefix_tokens = None;
    assert!(kinds(uncounted).is_empty());
    let mut no_input_cost = p;
    no_input_cost.monthly_input_cost_usd = None;
    assert!(flags(&facts(vec![no_input_cost]), &t())[0]
        .effect_usd_month
        .is_none());
}

#[test]
fn a_top_tier_model_flags_only_on_a_short_label_or_json_output() {
    let mut p = base("p");
    p.models[0].model = "anthropic/Claude-Opus-5-5".into();
    let f = flags(&facts(vec![p.clone()]), &t());
    assert_eq!(f[0].kind, FlagKind::TopTierOnShortOutput);
    assert_eq!(f[0].models, ["anthropic/Claude-Opus-5-5"]);
    let mut long = p.clone();
    long.output_tokens_p50 = 65.0;
    assert!(kinds(long).is_empty());
    let mut text = p.clone();
    text.output = OutputKind::FreeText;
    assert!(kinds(text).is_empty());
    let mut few = p;
    few.models[0].calls = 400;
    few.models.push(ModelUse {
        model: "gpt-5.6-luna".into(),
        calls: 600,
        monthly_cost_usd: None,
    });
    assert!(kinds(few).is_empty(), "the top tier on 40% of the calls");
}

#[test]
fn a_source_flags_by_its_kind_or_plan_and_an_unknown_kind_never() {
    let span = |kind: &str, plan: Option<&str>, oldest: &str| SourceSpan {
        kind: kind.into(),
        plan: plan.map(str::to_owned),
        oldest_trace_at: oldest.into(),
    };
    let mut p = base("p");
    p.sources = vec![
        span("Datadog", None, "2026-11-22T00:00:00Z"),
        span("langsmith", None, "2026-11-24T00:00:00Z"),
        span("langfuse", Some("team-plan"), "2026-11-03T00:00:00Z"),
        span("langfuse", Some("Pro"), "2026-01-01T00:00:00Z"),
        span("otel", None, "2025-01-01T00:00:00Z"),
    ];
    let f = flags(&facts(vec![p]), &t());
    let got: Vec<(String, Option<String>, bool)> = f
        .iter()
        .map(|f| {
            let s = f.source.clone().unwrap();
            (s.kind, s.plan, s.plan_assumed)
        })
        .collect();
    assert_eq!(
        got,
        [
            ("datadog".to_owned(), None, false),
            ("langfuse".to_owned(), Some("hobby".to_owned()), true),
        ]
    );
    let left = |i: usize| {
        f[i].evidence
            .iter()
            .find(|e| e.name == "days_left")
            .unwrap()
            .value
    };
    assert_eq!((left(0), left(1)), (7.0, 3.0));
    assert!(
        f[0].effect.contains("on 2026-12-07, day 7 after the read"),
        "{}",
        f[0].effect
    );
    assert!(
        f[1].effect.contains("on 2026-12-03, day 3 after the read"),
        "{}",
        f[1].effect
    );
    assert!(f.iter().all(|f| f.effect.contains("export them before")));
}

#[test]
fn a_source_already_deleting_says_since_when() {
    let mut p = base("p");
    p.sources = vec![SourceSpan {
        kind: "langsmith".into(),
        plan: None,
        oldest_trace_at: "2026-11-10T00:00:00Z".into(),
    }];
    let f = flags(&facts(vec![p]), &t());
    assert!(f[0].effect.contains("since 2026-11-24"), "{}", f[0].effect);
}

#[test]
fn a_process_under_the_reference_goal_is_measure_to_know_after_every_worth_measuring() {
    let mut fast = base("fast");
    fast.monthly_cost_usd = Some(30_000.0);
    fast.latency_p95_ms = Some(1_200.0);
    let mut worth = base("worth");
    worth.monthly_cost_usd = Some(20_000.0);
    let mut unlikely = base("unlikely");
    unlikely.monthly_cost_usd = Some(900.0);
    unlikely.models[0].monthly_cost_usd = Some(900.0);
    let j = judged(vec![unlikely, fast, worth], &t());
    let order: Vec<(&str, Option<EstimatedVerdict>)> = j
        .ranking
        .measurable
        .iter()
        .map(|p| (p.process_key.as_str(), p.estimate.verdict))
        .collect();
    assert_eq!(
        order,
        [
            ("worth", Some(EstimatedVerdict::WorthMeasuring)),
            ("fast", Some(EstimatedVerdict::MeasureToKnow)),
            ("unlikely", Some(EstimatedVerdict::UnlikelyToPay)),
        ]
    );
    assert_eq!(j.ranking.proposed, ["worth"]);
    let e = &j.ranking.measurable[1].estimate;
    assert_eq!(
        e.reason_code.as_deref(),
        Some("money_not_estimated_at_goal")
    );
    let m = e.money.as_ref().unwrap();
    assert_eq!(m.chosen, None);
    assert!(m.candidates.iter().all(|c| c.cases.is_none()));
}

#[test]
fn the_task_shape_follows_the_output_and_token_lengths() {
    let s = t().shapes;
    let mut p = base("p");
    assert_eq!(shape(&p, &s), TaskShape::Label);
    p.output = OutputKind::Json;
    p.output_tokens_p50 = 64.0;
    assert_eq!(shape(&p, &s), TaskShape::ShortJson);
    p.output_tokens_p50 = 65.0;
    assert_eq!(shape(&p, &s), TaskShape::LongJson);
    p.input_tokens_p50 = 130.0;
    assert_eq!(shape(&p, &s), TaskShape::Normalisation);
    p.input_tokens_p50 = 131.0;
    assert_eq!(shape(&p, &s), TaskShape::LongJson);
}

#[test]
fn a_test_set_is_cut_by_whole_weeks_and_people_settle_their_share() {
    let s = t().settle;
    let mut p = base("p");
    p.usable_cases = 900;
    assert_eq!(settle(&p, 30.0, &s), (420, 42));
    p.rule_checkable = false;
    assert_eq!(settle(&p, 30.0, &s), (420, 118));
    p.usable_cases = 310;
    assert_eq!(settle(&p, 5.0, &s).0, 310, "a short window: every case");
}

#[test]
fn decision_5_says_what_is_measurable_and_every_reason_is_given() {
    let t = t();
    assert!(out_of_scope(&base("p"), &t).is_empty());
    let mut p = base("p");
    p.output = OutputKind::ToolCalls;
    p.requests_with_several_calls = 1;
    p.media_input = true;
    p.usable_cases = 299;
    p.input_tokens_max = 16_001;
    assert_eq!(
        out_of_scope(&p, &t),
        [
            OutOfScope::ToolCallOutput,
            OutOfScope::SeveralCallsARequest,
            OutOfScope::ImageOrAudioInput,
            OutOfScope::TooFewCases,
            OutOfScope::InputOverLimit,
        ]
    );
    let mut edge = base("p");
    edge.usable_cases = 300;
    edge.input_tokens_max = 16_000;
    assert!(out_of_scope(&edge, &t).is_empty());
    let mut unknown = base("p");
    unknown.output = OutputKind::Unknown;
    assert_eq!(out_of_scope(&unknown, &t), [OutOfScope::OutputNotRecorded]);
}

#[test]
fn ties_put_rule_checkable_first_an_unknown_cost_last_and_none_unlikely_to_pay_is_proposed() {
    let mut open = base("a-open");
    open.rule_checkable = false;
    let ruled = base("z-ruled");
    let mut unknown = base("m-unknown");
    unknown.monthly_cost_usd = None;
    unknown.models[0].monthly_cost_usd = None;
    let r = rank(
        &facts(vec![unknown, open, ruled]),
        &t(),
        &estimates::bundled().unwrap(),
        &crate::money::defaults::bundled().unwrap(),
    );
    let order: Vec<&str> = r
        .measurable
        .iter()
        .map(|p| p.process_key.as_str())
        .collect();
    assert_eq!(order, ["z-ruled", "a-open", "m-unknown"]);
    let e = &r.measurable[2].estimate;
    assert_eq!(e.verdict, None);
    assert_eq!(e.reason_code.as_deref(), Some("map_cost_unknown"));
    assert!(e.money.is_none());
    assert_eq!(
        r.measurable[0].estimate.verdict,
        Some(EstimatedVerdict::UnlikelyToPay)
    );
    assert!(r.proposed.is_empty());
    assert_eq!(
        r.proposal,
        "No process is worth measuring on this estimate."
    );
}

#[test]
fn fewer_than_three_worth_measuring_are_proposed_and_said_to_be_fewer() {
    let mut big = base("big");
    big.monthly_cost_usd = Some(20_000.0);
    let r = rank(
        &facts(vec![big, base("small")]),
        &t(),
        &estimates::bundled().unwrap(),
        &crate::money::defaults::bundled().unwrap(),
    );
    assert_eq!(r.proposed, ["big"]);
    assert!(r.proposal.starts_with("Only 1 process is worth measuring"));
    let m = r.measurable[0].estimate.money.as_ref().unwrap();
    assert_eq!(m.chosen, Some(0));
    assert_eq!(m.candidates[0].premise.as_deref(), Some("if quality holds"));
}

#[test]
fn facts_that_do_not_hold_together_are_refused_by_process() {
    let t = t();
    let e = estimates::bundled().unwrap();
    let d = crate::money::defaults::bundled().unwrap();
    let refused = |p: ProcessFacts| judge(&facts(vec![p]), &t, &e, &d).unwrap_err();
    let mut p = base("bad-one");
    p.repeated_input_calls = 1_001;
    let err = refused(p);
    assert_eq!(err.code(), "map_input_invalid");
    assert!(err.to_string().contains("bad-one"), "{err}");
    let mut p = base("p");
    p.monthly_cost_usd = Some(f64::NAN);
    assert!(check(&facts(vec![p])).is_err());
    let mut p = base("p");
    p.monthly_input_cost_usd = Some(2_000.0);
    assert!(check(&facts(vec![p])).is_err());
    let mut p = base("p");
    p.sources = vec![SourceSpan {
        kind: "langsmith".into(),
        plan: None,
        oldest_trace_at: "yesterday".into(),
    }];
    assert!(check(&facts(vec![p])).is_err());
    assert!(check(&facts(vec![base("twice"), base("twice")])).is_err());
    let mut wrong = facts(vec![]);
    wrong.schema_version = "2.0.0".into();
    assert!(check(&wrong).is_err());
}

#[test]
fn neither_the_facts_nor_the_map_hold_a_member_about_a_person() {
    let schema = serde_json::to_string(&schemars::schema_for!(MapFacts)).unwrap();
    let out = serde_json::to_string(&schemars::schema_for!(MapJudgement)).unwrap();
    for text in [schema, out] {
        let lower = text.to_lowercase();
        for word in ["user", "session", "person", "email", "employee"] {
            assert!(!lower.contains(word), "{word}");
        }
    }
}

fn judged(processes: Vec<ProcessFacts>, t: &MapThresholds) -> MapJudgement {
    judge(
        &facts(processes),
        t,
        &estimates::bundled().unwrap(),
        &crate::money::defaults::bundled().unwrap(),
    )
    .unwrap()
}

#[test]
fn the_facts_30_days_are_read_as_the_money_models_730_hour_month() {
    let mut p = base("at-the-bar");
    p.peak_rps = 0.5;
    p.monthly_cost_usd = Some(2_340.0);
    p.models[0].monthly_cost_usd = Some(2_340.0);
    let j = judged(vec![p], &t());
    let r = &j.ranking.measurable[0];
    assert!((r.monthly_cost_usd.unwrap() - 2_372.5).abs() < 1e-9);
    assert_eq!(r.estimate.verdict, Some(EstimatedVerdict::WorthMeasuring));
    let m = r.estimate.money.as_ref().unwrap();
    let cases = m.candidates[m.chosen.unwrap()].cases.as_ref().unwrap();
    assert!(
        (cases.expected.saving_usd_month - 259.4502).abs() < 1e-3,
        "{}",
        cases.expected.saving_usd_month
    );
}

#[test]
fn a_flag_message_states_no_reason_an_edited_share_may_not_match() {
    let mut t = t();
    let edited = thresholds::EffectShare {
        low: 0.3,
        high: 0.6,
    };
    t.flags.long_shared_prefix.effect_share = edited;
    t.flags.top_tier_on_short_output.effect_share = edited;
    let mut prefix = base("prefix");
    prefix.input_tokens_p50 = 5_000.0;
    prefix.shared_prefix_tokens = Some(2_500);
    prefix.monthly_input_cost_usd = Some(800.0);
    let mut top = base("top");
    top.models[0].model = "claude-opus-5-5".into();
    let f = flags(&facts(vec![prefix, top]), &t);
    assert_eq!(f.len(), 2);
    for flag in &f {
        assert!(flag.effect.contains("0.3") && flag.effect.contains("0.6"));
        for reason in ["half", "tenth", "("] {
            assert!(!flag.effect.contains(reason), "{}", flag.effect);
        }
    }
}

#[test]
fn a_process_the_money_model_refuses_has_its_reason_and_the_rest_are_judged() {
    let mut ordinary = base("ordinary");
    ordinary.monthly_cost_usd = Some(12_000.0);
    let mut huge = base("huge");
    huge.output = OutputKind::Json;
    huge.input_tokens_p50 = 3_000.0;
    huge.input_tokens_max = 4_000;
    huge.output_tokens_p50 = 400.0;
    huge.peak_rps = 20_000.0;
    huge.monthly_cost_usd = Some(12_000.0);
    let j = judged(vec![ordinary, huge], &t());
    let get = |key: &str| {
        &j.ranking
            .measurable
            .iter()
            .find(|p| p.process_key == key)
            .unwrap()
            .estimate
    };
    let refused = get("huge");
    assert_eq!(refused.verdict, None);
    assert_eq!(
        refused.reason_code.as_deref(),
        Some("money_input_too_large")
    );
    assert!(refused.money.is_none() && !refused.reason.is_empty());
    assert_eq!(
        get("ordinary").verdict,
        Some(EstimatedVerdict::WorthMeasuring)
    );
}

#[test]
fn more_calls_than_requests_need_retries_or_requests_of_several_calls() {
    let mut p = base("p");
    p.calls = 2_000;
    assert!(check(&facts(vec![p.clone()])).is_err());
    p.retried_calls = 1_000;
    assert!(check(&facts(vec![p.clone()])).is_ok());
    p.retried_calls = 0;
    p.requests_with_several_calls = 1;
    assert!(check(&facts(vec![p])).is_ok());
}

#[test]
fn a_failed_retry_is_counted_once_as_errors_and_retries_are_disjoint() {
    let mut p = base("p");
    p.calls = 1_500;
    p.retried_calls = 500;
    p.error_calls = 1_000;
    assert!(check(&facts(vec![p.clone()])).is_ok());
    p.error_calls = 1_001;
    let err = check(&facts(vec![p.clone()])).unwrap_err();
    assert!(err.to_string().contains("p:"), "{err}");
    p.calls = 1_400;
    p.retried_calls = 400;
    p.error_calls = 600;
    let f = flags(&facts(vec![p]), &t());
    let count = f[0]
        .evidence
        .iter()
        .find(|e| e.name == "error_and_retried_calls")
        .unwrap();
    assert_eq!(count.value, 1_000.0);
}

#[test]
fn failed_retries_may_explain_extra_calls_and_unexplained_ones_are_refused() {
    let mut p = base("p");
    p.calls = 1_050;
    p.error_calls = 100;
    assert!(check(&facts(vec![p.clone()])).is_ok(), "50 failed retries");
    p.error_calls = 49;
    assert!(
        check(&facts(vec![p.clone()])).is_err(),
        "one call nothing explains"
    );
    p.error_calls = 0;
    assert!(check(&facts(vec![p])).is_err());
}

#[test]
fn a_request_of_several_calls_needs_an_extra_call_beyond_the_retries() {
    let mut p = base("p");
    p.requests_with_several_calls = 1;
    assert!(check(&facts(vec![p.clone()])).is_err(), "no extra call");
    p.calls = 1_001;
    assert!(check(&facts(vec![p.clone()])).is_ok());
    p.error_calls = 1;
    p.retried_calls = 1;
    assert!(
        check(&facts(vec![p.clone()])).is_err(),
        "one of each needs two"
    );
    p.calls = 1_002;
    assert!(check(&facts(vec![p])).is_ok());
}

#[test]
fn a_median_input_above_the_largest_is_refused() {
    let mut p = base("p");
    p.input_tokens_p50 = 2_000.0;
    assert!(check(&facts(vec![p.clone()])).is_ok());
    p.input_tokens_p50 = 2_001.0;
    assert!(check(&facts(vec![p])).is_err());
}

#[test]
fn the_deletion_day_counts_the_hours_left() {
    let mut p = base("p");
    p.sources = vec![SourceSpan {
        kind: "langsmith".into(),
        plan: None,
        oldest_trace_at: "2026-11-17T01:00:00Z".into(),
    }];
    let mut at_eleven = facts(vec![p]);
    at_eleven.read_at = "2026-11-30T23:00:00Z".into();
    let f = flags(&at_eleven, &t());
    assert!(
        f[0].effect.contains("on 2026-12-01, day 1 after the read"),
        "{}",
        f[0].effect
    );
}

#[test]
fn a_money_month_that_is_not_a_number_is_refused_before_any_scaling() {
    let mut d = crate::money::defaults::bundled().unwrap();
    d.hours_a_month = f64::NAN;
    let mut mapped = base("mapped");
    mapped.output = OutputKind::FreeText;
    let err = judge(
        &facts(vec![mapped]),
        &t(),
        &estimates::bundled().unwrap(),
        &d,
    )
    .unwrap_err();
    assert_eq!(err.code(), "map_money_defaults_invalid");
    assert!(err.to_string().contains("hours_a_month"), "{err}");
}

#[test]
fn a_whole_number_of_weeks_that_holds_the_target_is_not_rounded_up() {
    let mut s = t().settle;
    s.test_set_min_cases = 34;
    let mut p = base("p");
    p.usable_cases = 68;
    assert_eq!(settle(&p, 98.0, &s).0, 34);
}

#[test]
fn repeated_inputs_and_successful_retries_are_apart_and_never_exceed_the_calls() {
    let mut p = base("p");
    p.calls = 1_500;
    p.retried_calls = 500;
    p.repeated_input_calls = 1_000;
    assert!(check(&facts(vec![p.clone()])).is_ok());
    p.repeated_input_calls = 1_001;
    let err = check(&facts(vec![p])).unwrap_err();
    assert!(err.to_string().contains("p:"), "{err}");
}

#[test]
fn a_shared_prefix_above_the_largest_input_is_refused() {
    let mut p = base("p");
    p.shared_prefix_tokens = Some(2_000);
    assert!(check(&facts(vec![p.clone()])).is_ok());
    p.shared_prefix_tokens = Some(2_001);
    assert!(check(&facts(vec![p])).is_err());
}

#[test]
fn known_model_costs_above_the_process_total_are_refused() {
    let mut p = base("p");
    p.models[0].monthly_cost_usd = Some(0.1 + 0.2);
    p.models.push(ModelUse {
        model: "gpt-5.6-terra".into(),
        calls: 0,
        monthly_cost_usd: Some(1_000.0 - 0.3),
    });
    assert!(check(&facts(vec![p.clone()])).is_ok(), "rounding");
    p.models[1].monthly_cost_usd = Some(1_000.0);
    let err = check(&facts(vec![p.clone()])).unwrap_err();
    assert!(err.to_string().contains("p:"), "{err}");
    p.monthly_cost_usd = None;
    assert!(check(&facts(vec![p])).is_ok(), "no total to exceed");
}

#[test]
fn the_deletion_day_is_never_a_day_early_at_a_days_edge() {
    // Read 67 days, 4:09:36.077304866 after the oldest trace: the time left, through fractional
    // days, lands a nanosecond before the 90th day's midnight.
    let mut thresholds = t();
    let r = &mut thresholds.flags.source_deletes_soon;
    r.retention_days.insert("langsmith".into(), 90.0);
    r.max_days_left = 30.0;
    let mut p = base("p");
    p.sources = vec![SourceSpan {
        kind: "langsmith".into(),
        plan: None,
        oldest_trace_at: "2026-11-01T00:00:00Z".into(),
    }];
    let mut f = facts(vec![p]);
    f.read_at = "2027-01-07T04:09:36.077304866Z".into();
    let flagged = flags(&f, &thresholds);
    assert!(
        flagged[0]
            .effect
            .contains("on 2027-01-30, day 23 after the read"),
        "{}",
        flagged[0].effect
    );
}

fn deletion_effect(read_at: &str, oldest_trace_at: &str) -> String {
    let mut thresholds = t();
    let r = &mut thresholds.flags.source_deletes_soon;
    r.retention_days.insert("langsmith".into(), 14.0);
    let mut p = base("p");
    p.sources = vec![SourceSpan {
        kind: "langsmith".into(),
        plan: None,
        oldest_trace_at: oldest_trace_at.into(),
    }];
    let mut f = facts(vec![p]);
    f.read_at = read_at.into();
    assert!(check(&f).is_ok());
    flags(&f, &thresholds).remove(0).effect
}

#[test]
fn a_read_in_plus_14_counts_the_deletion_day_in_its_own_offset() {
    // Deletion starts at 12:00Z on the 5th, 90 minutes after the read: 6 Dec in the read's offset.
    let effect = deletion_effect("2026-12-06T00:30:00+14:00", "2026-11-21T12:00:00Z");
    assert!(
        effect.contains("on 2026-12-06, day 0 after the read"),
        "{effect}"
    );
}

#[test]
fn an_oldest_trace_in_plus_14_dates_the_deletion_in_the_reads_offset() {
    // Deletion starts at 20:00Z on the 5th, 12 hours after the read: still 5 Dec in UTC.
    let effect = deletion_effect("2026-12-05T08:00:00Z", "2026-11-22T10:00:00+14:00");
    assert!(
        effect.contains("on 2026-12-05, day 0 after the read"),
        "{effect}"
    );
}

#[test]
fn weeks_chosen_to_hold_the_least_number_hold_it() {
    // 5 weeks of 510 cases over 35.7 days hold 500, which a float quotient puts at
    // 499.99999999999994.
    let mut s = t().settle;
    s.test_set_min_cases = 500;
    let mut p = base("p");
    p.usable_cases = 510;
    assert_eq!(settle(&p, 35.7, &s).0, 500);
}
