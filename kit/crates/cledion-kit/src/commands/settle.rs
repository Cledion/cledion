//! `settle queue|import`: the cases the answers disagree on, settled blind by two people.

use std::collections::BTreeMap;

use cledion_audit::labels::{same_shape, LABELS_VERSION};
use cledion_engine::{Engine, LabelCase, LabellingView, NewLabel, Pass, MAX_ROLE_CHARS};
use serde_json::{json, Value};

use crate::cli::{PassArg, SettleImportArgs, SettleQueueArgs};
use crate::commands::{newest_answers, process, process_slug, read_given, read_json_given, Audit};
use crate::failure::{cannot_write, refused, usage, Failure, Outcome};
use crate::folder::{link_refused, AuditDir, Write};
use crate::records::{pretty, QueueCase, SettleQueue, QUEUE_KIND, VERSION};
use crate::Done;

const MAX_QUEUE_BYTES: u64 = 256 * 1024 * 1024;
/// Labels past this are shown as not written; the page reads them only for that line.
const MAX_LABELS_BYTES: u64 = 256 * 1024 * 1024;

fn pass_of(p: PassArg) -> Pass {
    match p {
        PassArg::First => Pass::First,
        PassArg::Second => Pass::Second,
    }
}

pub fn queue(audit: &Audit, engine: &Engine, args: &SettleQueueArgs) -> Outcome<Done> {
    let folder = &audit.folder;
    let p = process(engine, &args.process.process)?;
    let view = newest_answers(engine, &p)?;
    let cases: Vec<QueueCase> = view
        .cases
        .iter()
        .filter(|c| args.pass == PassArg::First || c.two_person)
        .map(|c| QueueCase {
            case_id: c.case_id.clone(),
            input: c.input.clone(),
            options: c.options.clone(),
            choice: None,
            own_answer: None,
        })
        .collect();
    let pass = pass_of(args.pass).as_str();
    let queue = SettleQueue {
        schema_version: VERSION.into(),
        kind: QUEUE_KIND.into(),
        labelling_id: view.id.clone(),
        process_key: p.key.clone(),
        pass: args.pass,
        role: None,
        cases,
    };
    // The queue holds case inputs: it stays in settle/, where close deletes it. Close refuses a
    // planned path holding `\`, so the queue's name may not hold one either.
    let path = match &args.out {
        // Resolving a link would write the file it names: another queue, perhaps.
        Some(out) if std::fs::symlink_metadata(out).is_ok_and(|m| m.file_type().is_symlink()) => {
            return Err(link_refused(&out.display().to_string()))
        }
        Some(out) => folder
            .inside(out)
            .filter(|path| {
                path.parent() == Some(folder.path("settle").as_path())
                    && path.extension().is_some_and(|e| e == "json")
                    && path
                        .file_name()
                        .is_some_and(|n| !n.to_string_lossy().contains('\\'))
            })
            .ok_or_else(|| {
                usage(
                    "out_outside_folder",
                    "--out must name a .json file in the audit folder's settle/: the queue \
                     holds case inputs",
                )
            })?,
        None => folder.settle_queue(&p.slug, pass),
    };
    folder.write(&path, &pretty(&queue)?, Write::Replace, "the queue file")?;
    let shown = folder.rel(&path);
    Ok(Done {
        result: json!({
            "file": shown,
            "labelling_id": view.id,
            "pass": pass,
            "cases": queue.cases.len(),
        }),
        lines: vec![
            format!(
                "{} cases for the {pass} person written to {shown}",
                queue.cases.len()
            ),
            "they set their role (a job title, never a name) and, per case, choice (the index \
             of the right answer) or own_answer; then cledion-audit settle import --file <it>"
                .to_string(),
        ],
    })
}

/// A person's answer to one case: one of the shown answers by its index, or their own.
pub enum Given {
    Choice(usize),
    Own(Value),
}

/// The cases `pass` settles, in the stored order: every case for the first person, the
/// two-person cases for the second.
pub fn pass_cases(view: &LabellingView, pass: Pass) -> Vec<&LabelCase> {
    view.cases
        .iter()
        .filter(|c| pass == Pass::First || c.two_person)
        .collect()
}

/// A case of `pass`'s own cases by its id, with its place among them; refused as the engine
/// refuses it, but before anything is withdrawn or stored.
pub fn pass_case<'a>(
    view: &'a LabellingView,
    pass: Pass,
    id: &str,
) -> Outcome<(usize, &'a LabelCase)> {
    if let Some(found) = pass_cases(view, pass)
        .into_iter()
        .enumerate()
        .find(|(_, c)| c.case_id == id)
    {
        return Ok(found);
    }
    if view.cases.iter().any(|c| c.case_id == id) {
        return Err(refused(
            "label_not_two_person",
            "the second person settles the two-person cases only",
        ));
    }
    Err(refused(
        "label_case_unknown",
        "that case is not in the list",
    ))
}

pub fn choice_out_of_range() -> Failure {
    refused("choice_out_of_range", "a choice names no shown answer")
}

/// The label `given` makes for a stored case of the list `labelling_id`, its shape checked as the
/// engine checks it, so a refused answer is refused before the labels are withdrawn.
pub fn label(
    labelling_id: &str,
    stored: &LabelCase,
    pass: Pass,
    given: Given,
) -> Outcome<NewLabel> {
    let (answer, neither) = match given {
        Given::Choice(i) => (
            stored
                .options
                .get(i)
                .cloned()
                .ok_or_else(choice_out_of_range)?,
            false,
        ),
        Given::Own(own) if !same_shape(&own, &stored.options) => {
            return Err(refused(
                "label_shape",
                "the answer does not have the shape of the systems' answers",
            ))
        }
        Given::Own(own) => (own, true),
    };
    Ok(NewLabel {
        labelling_id: labelling_id.to_string(),
        case_id: stored.case_id.clone(),
        pass,
        answer,
        neither,
    })
}

/// No role named `place` (`in the queue file`, or where the page asks for it).
pub fn role_missing(place: &str) -> Failure {
    refused(
        "role_missing",
        format!("no role is named {place} (a job title, never a name)"),
    )
}

/// A role as a person gives it `place`: a job title, never a name; refused when empty, and
/// when too long as the engine refuses it, but before anything is withdrawn or stored.
pub fn role_given(role: Option<&str>, place: &str) -> Outcome<String> {
    let role = role
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .ok_or_else(|| role_missing(place))?;
    if role.chars().count() > MAX_ROLE_CHARS {
        return Err(refused("role_too_long", "a role is a short job title"));
    }
    Ok(role.to_string())
}

/// Names one person's role in the list, keeping the other person's.
pub fn set_role(engine: &Engine, id: &str, pass: Pass, role: &str) -> Outcome<()> {
    let view = engine.labelling(id)?;
    let role = Some(role.to_string());
    let (first, second) = match pass {
        Pass::First => (role, view.second_role),
        Pass::Second => (view.first_role, role),
    };
    engine.set_labelling_roles(id, first, second)?;
    Ok(())
}

/// The roles `named` in turn leave the list with, refused as the engine refuses two people named
/// alike, but before anything is withdrawn or stored.
pub fn roles_differ<'a>(
    view: &LabellingView,
    named: impl IntoIterator<Item = (Pass, &'a str)>,
) -> Outcome<()> {
    let (mut first, mut second) = (view.first_role.as_deref(), view.second_role.as_deref());
    for (pass, role) in named {
        match pass {
            Pass::First => first = Some(role),
            Pass::Second => second = Some(role),
        }
        if first.is_some() && first == second {
            return Err(refused("roles_same", "the two people need different roles"));
        }
    }
    Ok(())
}

/// Whether the first person has settled every case and the second every two-person case.
pub fn complete(view: &LabellingView) -> bool {
    view.settled == view.cases.len() && view.second_done == view.two_person_cases
}

/// Removes the list's labels files before its answers or roles change, so a rewrite that fails
/// leaves no labels for `verdict` to read rather than labels holding the old answers. A link on
/// the way to either file is refused before anything is removed, and both are removed through
/// the folder that passed that check.
pub fn withdraw_labels(folder: &AuditDir, view: &LabellingView) -> Outcome<()> {
    let dest = folder.labels(&process_slug(&view.process_key), &view.id);
    // labels.json first: `verdict` refuses a folder without it.
    let names = ["labels.json", "labels.jsonl"];
    let rel = folder.rel(&dest);
    for name in names {
        folder.no_link_on_the_way(&format!("{rel}/{name}"))?;
    }
    let Some(held) = folder.held_at(&dest)? else {
        return Ok(());
    };
    for name in names {
        held.remove_file(name)
            .map_err(cannot_write("the old labels"))?;
    }
    Ok(())
}

/// Whether the list's labels are both there and written from the store as it stands: the header
/// is Labels 1.1's and names `labels.jsonl` by its hash, its lines hold the first person's stored
/// answers and role, one line per case, and the two-person check holds both people's. Labels
/// that cannot be read are not.
pub fn labels_current(folder: &AuditDir, view: &LabellingView) -> bool {
    let dest = folder.labels(&process_slug(&view.process_key), &view.id);
    let read = |name: &str| read_given(&dest.join(name), MAX_LABELS_BYTES, "the labels").ok();
    let (Some(head), Some(body)) = (read("labels.json"), read("labels.jsonl")) else {
        return false;
    };
    let Ok(head) = serde_json::from_slice::<Value>(&head) else {
        return false;
    };
    if head["schema_version"] != LABELS_VERSION {
        return false;
    }
    let named = &head["files"][0];
    if named["name"] != "labels.jsonl" || named["sha256"] != cledion_audit::sha_hex(&body).as_str()
    {
        return false;
    }
    let mut lines = BTreeMap::new();
    for l in body.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let Ok(line) = serde_json::from_slice::<Value>(l) else {
            return false;
        };
        let Some(id) = line["case_id"].as_str() else {
            return false;
        };
        // A map keeps one line per case: a repeated case could hide another answer to it.
        if lines
            .insert(id.to_string(), json!([line["answer"], line["role"]]))
            .is_some()
        {
            return false;
        }
    }
    let stored: BTreeMap<String, Value> = view
        .cases
        .iter()
        .filter_map(|c| {
            let first = c.first.as_ref()?;
            Some((c.case_id.clone(), json!([first.answer, view.first_role])))
        })
        .collect();
    lines == stored && head["two_person_check"] == two_person_check(view)
}

/// The two-person check the labels writer makes of the list: both people's answers to every
/// two-person case once both have named their roles and settled them all; else null.
fn two_person_check(view: &LabellingView) -> Value {
    let cases: Option<Vec<(&str, &Value, &Value)>> = view
        .cases
        .iter()
        .filter(|c| c.two_person)
        .map(|c| {
            let (first, second) = (c.first.as_ref()?, c.second.as_ref()?);
            Some((c.case_id.as_str(), &first.answer, &second.answer))
        })
        .collect();
    match (&view.first_role, &view.second_role, cases) {
        (Some(first_role), Some(second_role), Some(mut cases)) if !cases.is_empty() => {
            cases.sort_by_key(|(id, _, _)| *id);
            let cases: Vec<Value> = cases
                .into_iter()
                .map(|(id, first, second)| json!({"case_id": id, "first": first, "second": second}))
                .collect();
            json!({"first_role": first_role, "second_role": second_role, "cases": cases})
        }
        _ => Value::Null,
    }
}

/// Once every case is settled, writes the labels 1.1 under `labels/<process>/<list>/` through the
/// engine's writer; the list as it stands, and the folder when it was written.
pub fn export_when_complete(
    folder: &AuditDir,
    engine: &Engine,
    id: &str,
) -> Outcome<(LabellingView, Option<String>)> {
    let view = engine.labelling(id)?;
    if !complete(&view) {
        return Ok((view, None));
    }
    let dest = folder.labels(&process_slug(&view.process_key), &view.id);
    folder.make_dirs(&dest)?;
    engine.export_labels(&view.id, &dest)?;
    folder.make_private(&dest)?;
    let rel = folder.rel(&dest);
    Ok((view, Some(rel)))
}

/// One person's filled queue, checked whole against the stored answers and its pass's own cases
/// before the labels are withdrawn or a role changes.
fn checked(view: &LabellingView, queue: &SettleQueue) -> Outcome<(String, Vec<NewLabel>)> {
    let role = role_given(queue.role.as_deref(), "in the queue file")?;
    let pass = pass_of(queue.pass);
    let mut labels = Vec::new();
    for case in &queue.cases {
        let (_, stored) = pass_case(view, pass, &case.case_id)?;
        // A choice is an index into the shown answers: reordered or edited, it names another.
        if case.options != stored.options {
            return Err(refused(
                "label_options_differ",
                "a case's shown answers differ from the stored ones: keep them as settle queue \
                 wrote them",
            ));
        }
        let given = match (case.choice, &case.own_answer) {
            (None, None) => continue,
            (Some(_), Some(_)) => {
                return Err(refused(
                    "answer_ambiguous",
                    "a case has both a choice and its own answer",
                ))
            }
            (Some(i), None) => Given::Choice(i),
            (None, Some(own)) => Given::Own(own.clone()),
        };
        labels.push(label(&view.id, stored, pass, given)?);
    }
    Ok((role, labels))
}

pub fn import(audit: &Audit, engine: &Engine, args: &SettleImportArgs) -> Outcome<Done> {
    let folder = &audit.folder;
    let mut queues = Vec::new();
    for file in &args.file {
        let queue = SettleQueue::parse(&read_json_given(file, MAX_QUEUE_BYTES, "the queue file")?)?;
        if queues
            .first()
            .is_some_and(|(q, _, _): &(SettleQueue, _, _)| q.labelling_id != queue.labelling_id)
        {
            return Err(usage(
                "queues_differ",
                "the files belong to different answers: import them one by one",
            ));
        }
        let view = engine.labelling(&queue.labelling_id)?;
        let (role, labels) = checked(&view, &queue)?;
        queues.push((queue, role, labels));
    }
    let Some(id) = queues.first().map(|(q, _, _)| q.labelling_id.clone()) else {
        return Err(usage("no_files", "give a queue file with --file"));
    };
    let view = engine.labelling(&id)?;
    roles_differ(
        &view,
        queues
            .iter()
            .map(|(q, role, _)| (pass_of(q.pass), role.as_str())),
    )?;
    withdraw_labels(folder, &view)?;
    let mut lines = Vec::new();
    for (queue, role, labels) in &queues {
        set_role(engine, &id, pass_of(queue.pass), role)?;
        for label in labels {
            engine.put_label(label)?;
        }
        lines.push(format!(
            "{} pass: {} answers read",
            pass_of(queue.pass).as_str(),
            labels.len()
        ));
    }
    let (view, labels) = export_when_complete(folder, engine, &id)?;
    let complete = labels.is_some();
    match &labels {
        Some(rel) => lines.push(format!("every case is settled; labels written to {rel}")),
        None => lines.push(format!(
            "settled {} of {} cases; second person {} of {}",
            view.settled,
            view.cases.len(),
            view.second_done,
            view.two_person_cases
        )),
    }
    Ok(Done {
        result: json!({
            "labelling_id": view.id,
            "cases": view.cases.len(),
            "settled": view.settled,
            "two_person_cases": view.two_person_cases,
            "second_done": view.second_done,
            "complete": complete,
            "labels": labels,
        }),
        lines,
    })
}

#[cfg(all(test, unix))]
mod race_tests {
    use super::*;
    use crate::commands::review::tests::{audit, INVOICES};
    use crate::race::{run_for, Race, RACE};

    #[test]
    fn a_labels_folder_swapped_for_a_link_during_the_withdrawal_leaves_the_outside_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let audit = Audit::open(&audit(tmp.path())).unwrap();
        let engine = audit.engine().unwrap();
        let p = process(&engine, INVOICES).unwrap();
        let view = newest_answers(&engine, &p).unwrap();
        let dest = audit.folder.labels(&p.slug, &view.id);
        audit.folder.make_dirs(&dest).unwrap();
        let race = Race::start(&dest, &tmp.path().join("outside"), None);
        race.plant("labels.json");
        race.plant("labels.jsonl");
        let mut gone = 0;
        let calls = run_for(RACE, || {
            let _ = withdraw_labels(&audit.folder, &view);
            gone += race.gone();
        });
        let (swaps, lost) = race.end();
        assert!(swaps > 0 && calls > 0);
        assert_eq!(
            gone, 0,
            "files outside the audit removed ({calls} withdrawals, {swaps} swaps): {lost:?}"
        );
    }
}
