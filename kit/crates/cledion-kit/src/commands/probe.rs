//! `probe`: per source, which fields its traces carry and which switch fills a missing one.

use serde_json::json;

use crate::commands::Audit;
use crate::config::{Content, Source, CONTENT_NONE_SETTING};
use crate::failure::{code_of, Outcome};
use crate::folder::no_link_in_path;
use crate::probe::{files_probe, FIELDS};
use crate::Done;

pub fn run(audit: &Audit, offline: bool) -> Outcome<Done> {
    let content = audit.config.content;
    let mut results = Vec::new();
    let mut lines = Vec::new();
    if content == Content::None {
        lines.push(format!(
            "{CONTENT_NONE_SETTING}: the audit reads counts, models, costs, times and status"
        ));
    }
    for (i, source) in audit
        .config
        .sources(audit.folder.root())?
        .iter()
        .enumerate()
    {
        let index = i + 1;
        let kind = source.kind().as_db();
        let not_probed = |code: &str, lines: &mut Vec<String>| {
            lines.push(format!("source {index} ({kind}): not probed ({code})"));
            json!({"source": index, "kind": kind, "status": "not_probed", "code": code})
        };
        if !source.consent() {
            lines.push(format!(
                "source {index} ({kind}): refused (consent_required): audit.toml does not give \
                 its consent, so its traces are not read"
            ));
            results.push(json!({"source": index, "kind": kind, "status": "refused",
                "code": "consent_required"}));
            continue;
        }
        match source {
            // A source may lie outside the audit folder, but its path holds no link.
            Source::Files { path, .. } if no_link_in_path(path).is_err() => {
                lines.push(format!(
                    "source {index} ({kind}): refused (link_in_path): its path goes through a link"
                ));
                results.push(json!({"source": index, "kind": kind, "status": "refused",
                    "code": "link_in_path"}));
            }
            Source::Files { kind: k, path, .. } => match files_probe(*k, path, content) {
                Ok(p) => {
                    lines.push(format!(
                        "source {index} ({kind}): {} calls in {} files",
                        p.calls, p.files
                    ));
                    for f in &p.fields {
                        let mut line =
                            format!("  {:<10} {} of {}", f.field.as_str(), f.present, p.calls);
                        if let Some(fix) = f.fix {
                            line.push_str(&format!("; to fill it: {fix}"));
                        }
                        if let Some(why) = f.not_stored {
                            line.push_str(&format!("; {why}"));
                        }
                        lines.push(line);
                    }
                    results.push(
                        json!({"source": index, "kind": kind, "status": "probed", "probe": p}),
                    );
                }
                Err(e) => {
                    let code = code_of(e.code());
                    lines.push(format!("source {index} ({kind}): cannot be read ({code})"));
                    results.push(
                        json!({"source": index, "kind": kind, "status": "unreadable", "code": code}),
                    );
                }
            },
            // An API source's fields are known only from what it returns: an API probe asks it.
            Source::Api { .. } if offline => results.push(not_probed("offline", &mut lines)),
            Source::Api { .. } => results.push(not_probed("probe_api_not_built", &mut lines)),
        }
    }
    let fields: Vec<&str> = FIELDS.iter().map(|f| f.as_str()).collect();
    Ok(Done {
        result: json!({"fields": fields, "content": content, "sources": results}),
        lines,
    })
}
