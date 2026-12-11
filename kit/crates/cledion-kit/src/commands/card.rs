//! `card draft|show|confirm`: a card drafted or blank, filled by a person, then confirmed.

use cledion_db::ProcessCard;
use cledion_engine::Engine;
use cledion_llm::ProviderKind;
use serde_json::json;

use crate::cli::{CardConfirmArgs, CardDraftArgs, ProviderArg};
use crate::commands::{model, process, quoted, read_json_given, scan, usd, Audit, Process};
use crate::config::Content;
use crate::failure::{code_of, refused, usage, Failure, Outcome};
use crate::folder::{AuditDir, Write};
use crate::records::{pretty, CardFile, ConfirmedCard, CONFIRMED_CARD_KIND, VERSION};
use crate::Done;

const MAX_CARD_BYTES: u64 = 1024 * 1024;

/// The card a person fills by hand: the stored one, or a new blank one (`card draft --template`).
pub fn stored_or_blank(
    engine: &Engine,
    p: &Process,
    existing: Option<ProcessCard>,
) -> Outcome<ProcessCard> {
    match existing {
        Some(card) => Ok(card),
        None => Ok(engine.new_card(&p.key)?),
    }
}

/// Writes the card's file under `drafts/` for a person to fill; its path as results write it.
pub fn write_draft(folder: &AuditDir, p: &Process, card: &ProcessCard) -> Outcome<String> {
    let path = folder.draft(&p.slug);
    folder.write(
        &path,
        &pretty(&CardFile::of(card))?,
        Write::Replace,
        "the card file",
    )?;
    Ok(folder.rel(&path))
}

pub async fn draft(
    audit: &Audit,
    engine: &Engine,
    offline: bool,
    args: &CardDraftArgs,
) -> Outcome<Done> {
    let folder = &audit.folder;
    let p = process(engine, &args.process.process)?;
    // A draft file there already may hold a person's edits, and a confirmed card is a person's
    // word: neither is replaced unless --replace. Checked before anything else, so no model is
    // asked.
    let draft = folder.draft(&p.slug);
    let draft_there = std::fs::symlink_metadata(&draft).is_ok();
    let existing = engine.card(&p.key)?;
    let confirmed = existing.as_ref().is_some_and(|c| c.status == "confirmed");
    if !args.replace && (draft_there || confirmed) {
        let file = folder.rel(&draft);
        let reason = match (draft_there, confirmed) {
            (true, false) => format!(
                "{file} is there already and may hold a person's edits: confirm it with card \
                 confirm, or run card draft again with --replace to replace it"
            ),
            (false, _) => format!(
                "the process has a confirmed card already: see it with card show --process {}, \
                 or run card draft again with --replace to draft it again",
                quoted(&p.key)
            ),
            (true, true) => format!(
                "{file} is there already and may hold a person's edits, and the process has a \
                 confirmed card already: confirm the file with card confirm, or run card draft \
                 again with --replace to replace both"
            ),
        };
        return Err(refused("card_exists", reason));
    }
    let had_card = existing.is_some();
    // What --replace replaced: a model's draft takes the stored card's place too, while a
    // template writes the stored card's content and leaves it as it is.
    let replaced: Vec<&str> = [
        (draft_there, "the draft file that was there"),
        (
            confirmed && !args.template,
            "the confirmed card, now a draft",
        ),
    ]
    .into_iter()
    .filter_map(|(there, what)| there.then_some(what))
    .collect();
    let (card, sent) = match (args.template, existing, args.provider) {
        (true, existing, _) => (stored_or_blank(engine, &p, existing)?, None),
        (false, _, _) if offline => {
            return Err(refused(
                "offline",
                "drafting with a model calls it: drop --offline, or use --template",
            ))
        }
        (false, _, Some(provider)) => {
            let (card, sent) = drafted(folder, engine, &p, args, provider).await?;
            (card, Some(sent))
        }
        (false, _, None) => {
            return Err(usage(
                "provider_missing",
                "give --provider and --model, or --template",
            ))
        }
    };
    let file = write_draft(folder, &p, &card)?;
    let mut lines = sent.as_ref().map_or_else(Vec::new, |s| s.lines.clone());
    lines.push(format!("card for {} written to {file}", p.key));
    if let Some(s) = &sent {
        lines.push(format!(
            "drafted by {}: {} tokens in and {} out, {} at its list price",
            s.by,
            card.tokens_in.unwrap_or(0),
            card.tokens_out.unwrap_or(0),
            usd(card.cost_usd)
        ));
        lines.extend(
            s.warnings
                .iter()
                .filter_map(|w| w["message"].as_str())
                .map(|m| format!("  {m}")),
        );
    }
    if !replaced.is_empty() {
        lines.push(format!("replaced: {}", replaced.join(" and ")));
    }
    if !args.template && audit.config.content == Content::None {
        lines.push(
            "content: none (drafted from what is stored: model, prompt version, status and \
             counts; no prompt or answer content was sent)"
                .to_string(),
        );
    }
    if args.template && had_card {
        lines.push(
            "the store holds a card for the process already (drafted or confirmed): its current \
             content was written, not a blank one"
                .to_string(),
        );
    }
    lines.push(format!(
        "next: fill it in (task, output fields, error cost, labelers, data rights), then \
         cledion-audit card confirm --process {} --file {}",
        quoted(&p.key),
        quoted(&file)
    ));
    Ok(Done {
        result: json!({
            "process_key": p.key,
            "file": file,
            "status": card.status,
            "drafted_with": card.drafted_with,
            "template": args.template,
            "existing_card": had_card || draft_there,
            "content": audit.config.content,
            // What the model call used, and the plan and address it was sent to: null with
            // --template, which asks no model.
            "tokens_in": sent.as_ref().and(card.tokens_in),
            "tokens_out": sent.as_ref().and(card.tokens_out),
            "cost_usd": sent.as_ref().and(card.cost_usd),
            "plan": sent.as_ref().map(|s| s.hash.as_str()),
            "address": sent.as_ref().map(|s| s.address.as_str()),
            // What ollama did not tell, so what was not checked of the draft kept.
            "warnings": sent.as_ref().map_or(&[][..], |s| s.warnings.as_slice()),
        }),
        lines,
    })
}

/// What a draft with a model sent: the lines that say so, the plan's hash, the address it went
/// to, the provider and model, and the warnings, each a `code` and a `message`.
struct Sent {
    lines: Vec<String>,
    hash: String,
    address: String,
    by: String,
    warnings: Vec<serde_json::Value>,
}

/// The file the plan of a process's card draft is written to: `drafts/<slug>.plan.txt`, beside its
/// card draft `drafts/<slug>.card.json` (the slug: the process's label and the start of its key's
/// SHA-256).
fn plan_file(folder: &AuditDir, p: &Process) -> std::path::PathBuf {
    folder.path(&format!("drafts/{}{}", p.slug, scan::PLAN_SUFFIX))
}

/// The card drafted by the model the command line names, once the person approved the plan:
/// without `--yes --plan <hash>`, the preview, and nothing is sent. Each run writes the request
/// exactly as it is sent, masked, to [`plan_file`] for the person to read; the plan's hash is that
/// file's.
async fn drafted(
    folder: &AuditDir,
    engine: &Engine,
    p: &Process,
    args: &CardDraftArgs,
    provider: ProviderArg,
) -> Outcome<(ProcessCard, Sent)> {
    let given = model::ModelArgs {
        provider,
        model: args.model.as_deref(),
        base_url: args.base_url.as_deref(),
        key_env: args.key_env.as_deref(),
    };
    let model::Configured { config, key_var } =
        model::configured(&given, ", or use --template to fill the card by hand")?;
    // Every setting is checked before the preview: the provider is built, and nothing is sent.
    let address = model::address(&config)?;
    let limit = model::time_limit(config.kind, args.model_timeout);
    let provider = model::built(config.clone(), limit)?;
    let length = model::has_model(&config, &address, limit).await?;
    let mut plan = engine.card_plan(&p.key, &config.model)?;
    // Ollama's context is decided now, before the yes, and the plan states it; a model too short
    // for the request is refused here, before anything is sent.
    let context = (config.kind == ProviderKind::Ollama)
        .then(|| cledion_llm::plan_context(&[&plan.request], length));
    if let Some(c) = &context {
        if cledion_llm::context_needed(&plan.request).1 > c.num_ctx {
            return Err(refused(
                "llm_context_too_small",
                format!(
                    "the model could not draft the card: {}",
                    model::why("context_too_small", None)
                ),
            ));
        }
    }
    plan.request.context = context;
    // The plan's text is scan --understand's, with --replace in it: a yes to a draft that keeps
    // what is there is not a yes to one that replaces it. It states, word for word, the one more
    // request sent when the answer cannot be read: the same request, with ollama at the same
    // context and with the same resend, a fixed sentence added.
    let text = scan::plan_text(
        "card draft",
        &config,
        key_var.as_deref(),
        &[
            format!("replace: {}", if args.replace { "yes" } else { "no" }),
            format!(
                "repair: if the answer is not JSON that matches the schema, request 1 is sent once \
                 more, the same{}, with this at the end of its user text: {:?}",
                if context.is_some() {
                    " at the same num_ctx and with the same resend"
                } else {
                    ""
                },
                plan.repair
            ),
        ],
        &[(format!("process {}", p.key), &plan.request)],
    );
    let hash = scan::plan_hash(&text);
    // The request exactly as it is sent, the samples in it, goes to a file the person reads before
    // a yes, as scan --understand's does; the hash is over its bytes.
    let plan_path = plan_file(folder, p);
    folder.write(&plan_path, text.as_bytes(), Write::Replace, "the plan file")?;
    drop(text);
    let plan_rel = folder.rel(&plan_path);
    let name = scan::provider_name(config.kind);
    let e = &plan.estimate;
    let ask = format!(
        "1 request for {} to draft the card of {}, sent to {name} at {address}, {}: about {} \
         tokens in and {} out, {} at its list price, twice that if its answer cannot be read and \
         it is sent once more with the sentence the plan states{}; the request, its samples \
         masked, exactly as it is sent: {plan_rel}",
        config.model,
        p.key,
        model::key_said(key_var.as_deref()),
        e.input_tokens,
        e.output_tokens,
        usd(e.cost_usd),
        if args.replace {
            "; with --replace, it replaces a draft file or a confirmed card there"
        } else {
            ""
        }
    );
    let mut sent = vec![format!(
        "  {} sends: {} sample calls, redacted at the strict level ({} characters), in {plan_rel}",
        p.key,
        e.samples,
        plan.request.user.chars().count()
    )];
    if let Some(c) = &context {
        sent.push(model::context_said(c));
    }
    scan::approve(
        args.yes,
        args.plan.as_deref(),
        &hash,
        &ask,
        &sent,
        "the process's stored calls, the settings or the options",
    )?;
    let by = format!("{name} {}", config.model);
    let card = engine
        .draft_card_planned(&p.key, plan, provider.as_ref())
        .await
        .map_err(|e| match code_of(e.code()).as_str() {
            "llm_auth" => model::auth_refused(name, &address, key_var.as_deref()),
            _ => model::engine_refused(e, "the model could not draft the card", limit),
        })?;
    let mut lines = vec![scan::shown(&ask)];
    lines.extend(sent.iter().map(|l| scan::shown(l.as_str())));
    lines.push(format!("plan {hash}: approved, sent"));
    // What ollama did not tell: the model's context length, or the prompt's count.
    let mut warnings = Vec::new();
    if let Some(c) = &context {
        if c.length.is_none() {
            warnings.push(json!({
                "code": "context_unchecked",
                "message": format!(
                    "ollama did not give the model's context length (it is asked without the \
                     key): that the model holds the context asked for was not checked, and a cut \
                     of the samples was found only if ollama's count of the prompt was under {}% \
                     of the estimate. The draft is kept",
                    cledion_llm::CUT_SHARE_UNCHECKED
                ),
            }));
        }
        if card.tokens_in.unwrap_or(0) == 0 {
            warnings.push(json!({
                "code": "prompt_uncounted",
                "message": "ollama gave no prompt count: whether it cut the samples could not be \
                            checked. The draft is kept",
            }));
        }
    }
    Ok((
        card,
        Sent {
            lines,
            hash,
            address,
            by,
            warnings,
        },
    ))
}

pub fn show(engine: &Engine, given: &str) -> Outcome<Done> {
    let p = process(engine, given)?;
    let card = engine
        .card(&p.key)?
        .ok_or_else(|| refused("no_card", "this process has no card: run card draft"))?;
    let lines = vec![
        format!("{}: {} card", p.key, card.status),
        format!("task: {}", card.task),
        format!(
            "output: {} ({} fields); error cost: {}; labelers: {}; data rights: {}",
            card.output_kind,
            card.output_fields.len(),
            card.error_cost.as_deref().unwrap_or("not set"),
            card.labelers,
            card.data_rights
        ),
    ];
    Ok(Done {
        result: serde_json::to_value(&card).map_err(|_| Failure::Unexpected { kind: "json" })?,
        lines,
    })
}

pub fn confirm(audit: &Audit, engine: &Engine, args: &CardConfirmArgs) -> Outcome<Done> {
    let p = process(engine, &args.process.process)?;
    let file = CardFile::parse(&read_json_given(
        &args.file,
        MAX_CARD_BYTES,
        "the card file",
    )?)?;
    confirm_file(audit, engine, &p, &file)
}

/// Stores a filled card file as the process's card, unconfirmed.
pub fn save_file(engine: &Engine, p: &Process, file: &CardFile) -> Outcome<ProcessCard> {
    if file.process_key != p.key {
        return Err(refused(
            "card_other_process",
            "the card file is for another process",
        ));
    }
    if engine.card(&p.key)?.is_none() {
        return Err(refused(
            "no_card",
            "this process has no card: run card draft first",
        ));
    }
    Ok(engine.save_card(&p.key, &file.patch())?)
}

/// Stores a filled card file, confirms it and writes `cards/<process>.json`.
pub fn confirm_file(audit: &Audit, engine: &Engine, p: &Process, file: &CardFile) -> Outcome<Done> {
    let folder = &audit.folder;
    save_file(engine, p, file)?;
    let card = engine.confirm_card(&p.key).map_err(|e| match e.code() {
        "CARD_INCOMPLETE" => refused("card_incomplete", format!("the card still lacks: {e}")),
        _ => Failure::from(e),
    })?;
    let path = folder.card(&p.slug);
    let kept = ConfirmedCard {
        schema_version: VERSION.into(),
        kind: CONFIRMED_CARD_KIND.into(),
        card,
    };
    folder.write(&path, &pretty(&kept)?, Write::Replace, "the confirmed card")?;
    let rel = folder.rel(&path);
    Ok(Done {
        result: json!({
            "process_key": p.key,
            "file": rel,
            "confirmed_at": kept.card.confirmed_at,
            "data_rights": kept.card.data_rights,
        }),
        lines: vec![
            format!("card for {} confirmed; written to {rel}", p.key),
            format!("next: cledion-audit freeze --process {}", quoted(&p.key)),
        ],
    })
}
