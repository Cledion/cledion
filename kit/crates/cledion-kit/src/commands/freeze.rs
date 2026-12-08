//! `freeze`: a process's test set, cut from its newest cases, frozen and written out.

use std::path::Path;

use cledion_datasets::testset::{Manifest, CASES_FILE, MANIFEST_FILE};
use cledion_engine::{Engine, TestSetPlan, TestSetSummary};
use serde_json::json;

use crate::cli::FreezeArgs;
use crate::commands::{export_test_set, process, Audit, Process};
use crate::failure::{refused, Failure, Outcome};
use crate::folder::size_and_sha256;
use crate::Done;

fn too_small(plan: &TestSetPlan) -> Failure {
    let c = &plan.cut.counts;
    refused(
        "test_set_too_small",
        format!(
            "{} usable cases over {} weeks ({} of {} calls failed or lack an input or output, {} \
             near-duplicates dropped); a test set needs {}",
            c.cases, plan.cut.weeks, c.unusable, c.traces, c.near_duplicates, plan.cut.min_cases
        ),
    )
}

/// The newest set, when freezing again would give the same cases under the same card.
fn unchanged(engine: &Engine, p: &Process, plan: &TestSetPlan) -> Outcome<Option<TestSetSummary>> {
    let Some(newest) = engine.test_sets(&p.key)?.into_iter().next() else {
        return Ok(None);
    };
    let same_cut = newest.cutoff_at == plan.cut.cutoff_at
        && newest.newest_at == plan.cut.newest_at
        && newest.counts == plan.cut.counts;
    if !same_cut {
        return Ok(None);
    }
    let manifest: Manifest = serde_json::from_str(&engine.test_set(&newest.id)?.manifest)
        .map_err(|_| Failure::Unexpected { kind: "manifest" })?;
    let card = engine.card(&p.key)?;
    let same_card = manifest.card.confirmed_at.as_deref()
        == card.as_ref().and_then(|c| c.confirmed_at.as_deref());
    Ok(same_card.then_some(newest))
}

/// Whether the set's folder is in place with the cases and the manifest it was frozen with.
fn written_whole(engine: &Engine, set: &TestSetSummary) -> Outcome<bool> {
    let Some(folder) = set.export_path.as_deref().map(Path::new) else {
        return Ok(false);
    };
    let cases =
        size_and_sha256(&folder.join(CASES_FILE)).is_ok_and(|(_, sha)| sha == set.cases_sha256);
    let manifest = engine.test_set(&set.id)?.manifest;
    Ok(cases && std::fs::read(folder.join(MANIFEST_FILE)).is_ok_and(|m| m == manifest.as_bytes()))
}

pub fn run(audit: &Audit, engine: &Engine, args: &FreezeArgs) -> Outcome<Done> {
    let folder = &audit.folder;
    let p = process(engine, &args.process.process)?;
    let plan = engine.plan_test_set(&p.key, args.weeks)?;
    match plan.blocked.as_deref() {
        None => {}
        Some("TEST_SET_TOO_SMALL") => return Err(too_small(&plan)),
        Some("CARD_NOT_CONFIRMED") => {
            return Err(refused(
                "card_not_confirmed",
                "confirm the process card first: cledion-audit card confirm",
            ))
        }
        Some("DATA_RESTRICTED") => {
            return Err(refused(
                "data_restricted",
                "the card says these traces may not be used",
            ))
        }
        Some(other) => return Err(refused(other, "the test set cannot be frozen")),
    }
    let (set, again) = match unchanged(engine, &p, &plan)? {
        Some(newest) if written_whole(engine, &newest)? => {
            return Err(refused(
                "test_set_unchanged",
                format!(
                    "version {} already holds these cases under this card: read new traces or \
                     choose other --weeks to freeze another",
                    newest.version
                ),
            ))
        }
        Some(newest) => (newest, true),
        None => (engine.freeze_test_set(&p.key, args.weeks)?, false),
    };
    let exported = export_test_set(folder, engine, &p, &set.id)?;
    let rel = folder.rel(&exported);
    let said = if again {
        format!(
            "test set v{} of {} was frozen but its folder was missing or incomplete: written \
             again, {} cases, sha256 {}",
            set.version, p.key, set.case_count, set.cases_sha256
        )
    } else {
        format!(
            "test set v{} of {}: {} cases over {} weeks, sha256 {}",
            set.version, p.key, set.case_count, set.window_weeks, set.cases_sha256
        )
    };
    Ok(Done {
        result: json!({
            "process_key": p.key,
            "version": set.version,
            "cases": set.case_count,
            "cases_sha256": set.cases_sha256,
            "window_weeks": set.window_weeks,
            "cutoff_at": set.cutoff_at,
            "newest_at": set.newest_at,
            "counts": set.counts,
            "folder": rel,
            "written_again": again,
        }),
        lines: vec![
            said,
            format!("written to {rel}; see what would leave with cledion-audit outbox"),
        ],
    })
}
