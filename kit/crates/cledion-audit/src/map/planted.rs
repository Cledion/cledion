//! The flags and the ranking match the cases the generator planted (`fixtures/map/planted/`,
//! written by `example/traces --map-planted`), with the bundled thresholds, estimates and money
//! defaults.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::*;

fn fixture(name: &str) -> String {
    let path = format!("{}/fixtures/map/planted/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path).unwrap()
}

fn judged() -> (MapJudgement, Value) {
    let facts: MapFacts = serde_json::from_str(&fixture("facts.json")).unwrap();
    let planted: Value = serde_json::from_str(&fixture("planted.json")).unwrap();
    let j = judge(
        &facts,
        &thresholds::bundled().unwrap(),
        &estimates::bundled().unwrap(),
        &crate::money::defaults::bundled().unwrap(),
    )
    .unwrap();
    (j, planted)
}

fn keys(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|k| k.as_str().unwrap().to_owned())
        .collect()
}

#[track_caller]
fn close(got: f64, want: &Value) {
    let want = want.as_f64().unwrap();
    assert!(
        (got - want).abs() <= 1e-6 * want.abs().max(1.0),
        "{got} != {want}"
    );
}

#[test]
fn every_planted_flag_is_raised_with_its_effect_and_no_other() {
    let (j, planted) = judged();
    let processes = planted["processes"].as_object().unwrap();
    assert_eq!(processes.len(), 17);
    for (key, want) in processes {
        let got: Vec<&Flag> = j.flags.iter().filter(|f| &f.process_key == key).collect();
        let want_flags = want["flags"].as_array().unwrap();
        let kinds = |fs: &[&Flag]| -> Vec<Value> {
            fs.iter()
                .map(|f| serde_json::to_value(f.kind).unwrap())
                .collect()
        };
        let want_kinds: Vec<Value> = want_flags.iter().map(|f| f["kind"].clone()).collect();
        assert_eq!(kinds(&got), want_kinds, "{key}");
        for (g, w) in got.iter().zip(want_flags) {
            if let Some(effect) = w.get("effect_usd_month") {
                let e = g.effect_usd_month.unwrap();
                close(e.low, &effect["low"]);
                close(e.high, &effect["high"]);
            }
            if let Some(source) = w.get("source") {
                let s = g.source.as_ref().unwrap();
                assert_eq!(s.kind, source.as_str().unwrap(), "{key}");
                assert_eq!(s.plan.as_deref(), w["plan"].as_str(), "{key}");
                assert_eq!(
                    s.plan_assumed,
                    w["plan_assumed"].as_bool().unwrap(),
                    "{key}"
                );
                let left = g.evidence.iter().find(|e| e.name == "days_left").unwrap();
                close(left.value, &w["days_left"]);
                assert!(g.effect_usd_month.is_none());
                let from = w["deleting_from"].as_str().unwrap();
                assert!(
                    g.effect.contains(&format!("on {from}, day ")),
                    "{key}: {}",
                    g.effect
                );
            }
            assert!(!g.evidence.is_empty() && !g.thresholds.is_empty(), "{key}");
        }
    }
}

#[test]
fn the_ranking_and_the_proposal_match_the_planted_order() {
    let (j, planted) = judged();
    let r = &j.ranking;
    let measurable: Vec<String> = r.measurable.iter().map(|p| p.process_key.clone()).collect();
    assert_eq!(measurable, keys(&planted["ranking"]));
    let ranks: Vec<usize> = r.measurable.iter().map(|p| p.rank).collect();
    assert_eq!(ranks, (1..=measurable.len()).collect::<Vec<_>>());
    let mapped: Vec<String> = r
        .mapped_only
        .iter()
        .map(|p| p.process_key.clone())
        .collect();
    assert_eq!(mapped, keys(&planted["mapped_only"]));
    assert_eq!(r.proposed, keys(&planted["proposed"]));
    assert!(r.proposal.starts_with("The 5 processes worth measuring"));
    let last_worth = r
        .measurable
        .iter()
        .rposition(|p| p.estimate.verdict == Some(EstimatedVerdict::WorthMeasuring))
        .unwrap();
    let fast = r
        .measurable
        .iter()
        .position(|p| p.process_key == "fast-route")
        .unwrap();
    assert!(fast > last_worth);
}

/// Every number in `v`, keys in order, as JSON writes it: no label, reason or other text.
fn numbers(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Number(n) => out.push(n.to_string()),
        Value::Array(a) => a.iter().for_each(|x| numbers(x, out)),
        Value::Object(o) => o.values().for_each(|x| numbers(x, out)),
        _ => {}
    }
}

fn figures_sha256(candidate: &Value) -> String {
    let mut out = Vec::new();
    numbers(candidate, &mut out);
    hex::encode(Sha256::digest(out.join("\n").as_bytes()))
}

/// The money for a process cut to its codes and, per candidate, its expected saving, its outcome
/// and a hash of its figures.
fn money_digest(choice: &Value) -> Value {
    let candidates: Vec<Value> = choice["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            json!({
                "expected_saving_usd_month": c["cases"]["expected"]["saving_usd_month"],
                "outcome": c["outcome"],
                "reason_code": c["reason_code"],
                "figures_sha256": figures_sha256(c),
            })
        })
        .collect();
    json!({
        "chosen": choice["chosen"],
        "outcome": choice["outcome"],
        "reason_code": choice["reason_code"],
        "candidates": candidates,
    })
}

/// What `map.json` holds: the map's own output, with the money cut to [`money_digest`] and its
/// reason's text left out (its code stays), so that a change of wording in `money/` leaves the
/// file alone and a change of a figure does not.
fn golden(j: &MapJudgement) -> String {
    let mut v = serde_json::to_value(j).unwrap();
    v.sort_all_objects();
    for p in v["ranking"]["measurable"].as_array_mut().unwrap() {
        let e = p["estimate"].as_object_mut().unwrap();
        let map_own = e["reason_code"]
            .as_str()
            .is_some_and(|c| c.starts_with("map_"));
        if !map_own {
            e.remove("reason");
        }
        if let Some(choice) = e.get_mut("money").filter(|m| !m.is_null()) {
            *choice = money_digest(choice);
        }
    }
    v.sort_all_objects();
    serde_json::to_string_pretty(&v).unwrap() + "\n"
}

#[test]
fn map_json_is_held_by_its_golden_file() {
    let (j, _) = judged();
    assert_eq!(
        (j.kind.as_str(), j.schema_version.as_str()),
        ("cledion.map", "1.0.0")
    );
    assert_eq!(golden(&j), fixture("map.json"));
}

#[test]
fn a_money_wording_leaves_the_golden_alone_and_a_money_figure_does_not() {
    let (j, _) = judged();
    let want = fixture("map.json");
    let mut reworded = j.clone();
    for p in &mut reworded.ranking.measurable {
        let e = &mut p.estimate;
        let Some(m) = e.money.as_mut() else {
            continue;
        };
        e.reason = format!("Reworded: {}", e.reason);
        m.reason = format!("Reworded: {}", m.reason);
        for c in &mut m.candidates {
            c.reason = format!("Reworded: {}", c.reason);
            for a in &mut c.assumptions {
                a.label = format!("Reworded: {}", a.label);
            }
        }
    }
    assert_ne!(reworded, j);
    assert_eq!(golden(&reworded), want);
    let mut refigured = j.clone();
    let m = refigured.ranking.measurable[0]
        .estimate
        .money
        .as_mut()
        .unwrap();
    m.candidates[0].one_time_usd += 1.0;
    assert_ne!(golden(&refigured), want);
}

#[test]
fn each_process_has_its_planted_shape_verdict_reasons_and_settle_count() {
    let (j, planted) = judged();
    for (key, want) in planted["processes"].as_object().unwrap() {
        if let Some(reasons) = want.get("out_of_scope") {
            let m = j
                .ranking
                .mapped_only
                .iter()
                .find(|m| &m.process_key == key)
                .unwrap();
            assert_eq!(serde_json::to_value(&m.reasons).unwrap(), *reasons, "{key}");
            assert_eq!(m.verdict, EstimatedVerdict::OutOfScope);
            continue;
        }
        let p = j
            .ranking
            .measurable
            .iter()
            .find(|p| &p.process_key == key)
            .unwrap();
        let e = &p.estimate;
        assert_eq!(
            serde_json::to_value(e.shape).unwrap(),
            want["shape"],
            "{key}"
        );
        assert_eq!(
            serde_json::to_value(e.verdict).unwrap(),
            want["verdict"],
            "{key}"
        );
        if let Some(code) = want.get("reason_code") {
            assert_eq!(e.reason_code.as_deref(), code.as_str(), "{key}");
        }
        assert_eq!(
            p.test_set_cases,
            want["test_set_cases"].as_u64().unwrap(),
            "{key}"
        );
        assert_eq!(
            p.people_settle_expected,
            want["people_settle_expected"].as_u64().unwrap(),
            "{key}"
        );
        assert_eq!(e.premise, "if quality holds");
        assert!(!e.candidates.is_empty(), "{key}");
    }
}

#[test]
fn the_estimate_never_says_move_and_states_no_quality_figure_or_person() {
    let (j, _) = judged();
    for p in &j.ranking.measurable {
        let Some(choice) = &p.estimate.money else {
            continue;
        };
        for m in &choice.candidates {
            assert!(!matches!(
                m.outcome,
                Some(
                    crate::money::Outcome::Move
                        | crate::money::Outcome::CloseCall
                        | crate::money::Outcome::Keep
                )
            ));
            assert_eq!(m.basis, crate::money::Basis::Estimated);
            assert_eq!(m.premise.as_deref(), Some("if quality holds"));
        }
    }
    let text = serde_json::to_string(&j).unwrap();
    for word in [
        "\"move\"",
        "close_call",
        "\"keep\"",
        "accuracy",
        "score",
        "user",
        "session",
        "person",
    ] {
        assert!(!text.contains(word), "{word}");
    }
}

#[test]
fn the_order_of_the_facts_changes_nothing() {
    let (j, _) = judged();
    let mut facts: MapFacts = serde_json::from_str(&fixture("facts.json")).unwrap();
    facts.processes.reverse();
    let again = judge(
        &facts,
        &thresholds::bundled().unwrap(),
        &estimates::bundled().unwrap(),
        &crate::money::defaults::bundled().unwrap(),
    )
    .unwrap();
    assert_eq!(again, j);
}
