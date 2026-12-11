//! An answer's shape and its check, where the code holds them in a form the scan reads only in
//! part: the AI SDK's `Output.array({ element })` and `Output.choice({ options })`, which the SDK
//! checks itself, and an answer handed to a helper of the file that parses it. Never a false
//! `not_validated` or `free_text`: what the scan cannot see is `unknown`.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::{AnswerShape, ProblemKind, ScanFile};
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;

fn scan(root: &Path) -> ScanFile {
    let rules = rules::bundled().unwrap();
    let estimates = estimates::bundled().unwrap();
    let money = defaults::bundled().unwrap();
    let cx = Context {
        rules: &rules,
        estimates: &estimates,
        money: &money,
    };
    let opts = Options {
        threads: 2,
        ..Options::default()
    };
    cledion_scan::scan(root, "outputs", "2026-12-09T00:00:00Z".into(), &opts, &cx)
        .unwrap()
        .file
}

fn repo(tmp: &Path, files: &[(&str, &str)]) -> PathBuf {
    let root = tmp.join("repo");
    for (rel, text) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    root
}

/// Each call's line, answer shape, fields and labels.
fn answers(file: &ScanFile) -> Vec<(u32, AnswerShape, Option<u32>, Option<u32>)> {
    let mut out: Vec<(u32, AnswerShape, Option<u32>, Option<u32>)> = file
        .call_sites
        .iter()
        .map(|s| (s.line, s.answer.shape, s.answer.fields, s.answer.labels))
        .collect();
    out.sort_by_key(|a| a.0);
    out
}

/// The answer problems flagged, by line.
fn answer_problems(file: &ScanFile) -> Vec<(u32, ProblemKind)> {
    let mut out: Vec<(u32, ProblemKind)> = file
        .processes
        .iter()
        .flat_map(|p| p.problems.iter())
        .filter(|q| {
            matches!(
                q.kind,
                ProblemKind::NotValidated | ProblemKind::StringParsedNoSchema
            )
        })
        .map(|q| (q.line, q.kind))
        .collect();
    out.sort_by_key(|a| a.0);
    out.dedup();
    out
}

/// An array of objects (line 6) and one of three labels (line 17), each checked by the SDK.
const OUTPUTS_TS: &str = "import { openai } from \"@ai-sdk/openai\";
import { generateText, Output, streamText } from \"ai\";
import { z } from \"zod\";

export function suggest(draft: string) {
  return streamText({
    model: openai(\"gpt-4o-mini\"),
    prompt: draft,
    output: Output.array({
      element: z.object({ original: z.string(), suggested: z.string(), reason: z.string() }),
    }),
  });
}

export async function pick(text: string) {
  const { output } = await generateText({
    model: openai(\"gpt-4o-mini\"),
    prompt: text,
    output: Output.choice({ options: [\"bug\", \"feature\", \"question\"] }),
  });
  return output;
}
";

#[test]
fn the_ai_sdks_output_array_and_choice_are_read_and_checked() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("web/outputs.ts", OUTPUTS_TS)]);
    let file = scan(&root);
    assert_eq!(
        answers(&file),
        [
            (6, AnswerShape::Json, Some(3), None),
            (16, AnswerShape::Label, Some(1), Some(3)),
        ]
    );
    assert_eq!(answer_problems(&file), Vec::<(u32, ProblemKind)>::new());
}

/// The answer (line 13) is parsed by a helper the route declares, then checked by zod.
const ROUTE_TS: &str = "import Anthropic from \"@anthropic-ai/sdk\";
import { z } from \"zod\";

const anthropic = new Anthropic({ timeout: 30000 });
const replySchema = z.object({ answer: z.string(), confident: z.boolean() });

export async function POST(req: Request) {
  const { question } = await req.json();
  function parseReply(text: string) {
    const cleaned = text.trim();
    return JSON.parse(\"{\" + cleaned);
  }
  const response = await anthropic.messages.create({
    model: \"claude-haiku-5-5\",
    max_tokens: 400,
    messages: [{ role: \"user\", content: question }, { role: \"assistant\", content: \"{\" }],
  });
  const text = response.content[0].type === \"text\" ? response.content[0].text : \"\";
  const reply = replySchema.parse(parseReply(text));
  return Response.json(reply);
}
";

#[test]
fn an_answer_a_helper_of_the_file_parses_is_unknown_not_free_text() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("web/route.ts", ROUTE_TS)]);
    let file = scan(&root);
    assert_eq!(answers(&file), [(13, AnswerShape::Unknown, None, None)]);
    assert_eq!(answer_problems(&file), Vec::<(u32, ProblemKind)>::new());
}
