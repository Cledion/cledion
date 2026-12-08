//! `card draft|show|confirm`: a card drafted or blank, filled by a person, then confirmed.

use cledion_db::ProcessCard;
use cledion_engine::Engine;
use cledion_llm::{ProviderConfig, ProviderKind};
use serde_json::json;

use crate::cli::{CardConfirmArgs, CardDraftArgs, ProviderArg};
use crate::commands::{process, quoted, read_given, Audit, Process};
use crate::config::Content;
use crate::failure::{code_of, refused, usage, Failure, Outcome};
use crate::folder::{AuditDir, Write, KEY_ENV};
use crate::records::{pretty, CardFile, ConfirmedCard, CONFIRMED_CARD_KIND, VERSION};
use crate::Done;

const MAX_CARD_BYTES: u64 = 1024 * 1024;

fn provider_config(args: &CardDraftArgs, provider: ProviderArg) -> Outcome<ProviderConfig> {
    let (kind, default_env) = match provider {
        ProviderArg::Anthropic => (ProviderKind::Anthropic, Some("ANTHROPIC_API_KEY")),
        ProviderArg::Openai => (ProviderKind::OpenAi, Some("OPENAI_API_KEY")),
        ProviderArg::Ollama => (ProviderKind::Ollama, None),
        ProviderArg::OpenaiCompatible => (ProviderKind::OpenAiCompatible, None),
    };
    let env = args.key_env.clone().or(default_env.map(str::to_string));
    if env.as_deref() == Some(KEY_ENV) {
        return Err(usage(
            "key_env_invalid",
            "--key-env names the store key's variable: name the model's own",
        ));
    }
    let api_key = match &env {
        Some(name) => match std::env::var(name) {
            Ok(v) if !v.trim().is_empty() => Some(v),
            _ => {
                return Err(refused(
                    "model_key_missing",
                    format!("the environment variable {name} is not set"),
                ))
            }
        },
        None => None,
    };
    Ok(ProviderConfig {
        kind,
        model: args.model.clone().unwrap_or_default(),
        base_url: args.base_url.clone(),
        api_key,
    })
}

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
    let existing = engine.card(&p.key)?;
    let had_card = existing.is_some();
    let card = match (args.template, existing, args.provider) {
        (true, existing, _) => stored_or_blank(engine, &p, existing)?,
        (false, _, _) if offline => {
            return Err(refused(
                "offline",
                "drafting with a model calls it: drop --offline, or use --template",
            ))
        }
        (false, _, Some(provider)) => {
            let provider = cledion_llm::build(
                provider_config(args, provider)?,
                cledion_engine::http_client()?,
            )
            .map_err(|e| {
                refused(
                    &code_of(e.code()),
                    "the model provider is not allowed or not valid",
                )
            })?;
            engine.draft_card(&p.key, provider.as_ref()).await?
        }
        (false, _, None) => {
            return Err(usage(
                "provider_missing",
                "give --provider and --model, or --template",
            ))
        }
    };
    let file = write_draft(folder, &p, &card)?;
    let mut lines = vec![format!("card for {} written to {file}", p.key)];
    if !args.template && audit.config.content == Content::None {
        lines.push(
            "content: none (drafted from what is stored: model, prompt version, status and \
             counts; no prompt or answer content was sent)"
                .to_string(),
        );
    }
    if args.template && had_card {
        lines.push(
            "the process has a card already: its current content was written, not a blank one"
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
            "existing_card": args.template && had_card,
            "content": audit.config.content,
        }),
        lines,
    })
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
    let file = CardFile::parse(&read_given(&args.file, MAX_CARD_BYTES, "the card file")?)?;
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
