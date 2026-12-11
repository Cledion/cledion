//! Decide by logic. The values are `kit/config/audit/move-rules.json` (kind
//! `cledion.audit_move_rules`), yours to change; the logic is here.

use std::collections::BTreeMap;
use std::path::Path;

use cledion_audit::map::estimates::Estimates;
use cledion_audit::map::TaskShape;
use cledion_audit::money::defaults::MoneyDefaults;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::{
    AnswerShape, CallSite, Decision, Feed, Input, KeyPlace, Level, ModelRef, Outcome, Problem,
    ProblemKind, ProblemSource, Reading, Reason, Task,
};

pub const KIND: &str = "cledion.audit_move_rules";
pub const SCHEMA_VERSION: &str = "1.0.0";
pub const MAX_BYTES: u64 = 1024 * 1024;
const BUNDLED: &str = include_str!("../../../config/audit/move-rules.json");

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RulesError {
    #[error("the move rules cannot be read")]
    Unreadable,
    #[error("the move rules are not valid: {0}")]
    Invalid(String),
}

impl RulesError {
    pub fn code(&self) -> &'static str {
        match self {
            RulesError::Unreadable => "move_rules_unreadable",
            RulesError::Invalid(_) => "move_rules_invalid",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MoveRules {
    pub kind: String,
    #[schemars(pattern(crate::model::VERSION_PATTERN))]
    pub schema_version: String,
    /// `YYYY-MM-DD`.
    pub written_on: String,
    #[serde(default)]
    pub notes: Vec<String>,
    pub can_move: CanMove,
    pub test_first: TestFirst,
    pub keep: Keep,
    pub problems: Problems,
    /// The call the prices are compared on: the current model's list price against the
    /// candidate's GPU time, for the same tokens.
    pub price_reference: PriceReference,
}

/// All of these hold.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CanMove {
    /// The most top-level fields a JSON answer may have.
    pub max_json_fields: u32,
    /// What the answer may feed.
    pub feeds: Vec<Feed>,
    pub max_calls_in_function: u32,
    pub wrong_answer_costs: Vec<Level>,
}

/// Any of these holds, and nothing puts the process in Keep.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TestFirst {
    pub tasks: Vec<Task>,
    /// A `classify` with more labels than this.
    pub max_labels: u32,
    /// `calls_in_function` from `min` to `max`.
    pub calls_in_function_min: u32,
    pub calls_in_function_max: u32,
    pub inputs: Vec<Input>,
}

/// Any of these holds.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Keep {
    /// A task kept whatever it feeds.
    pub tasks: Vec<Task>,
    /// Kept when it feeds a person.
    pub tasks_for_a_person: Vec<Task>,
    /// Kept when the answer is free text.
    pub tasks_with_free_text: Vec<Task>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Problems {
    /// The same model literal in more places than this.
    pub model_name_places: u32,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PriceReference {
    pub input_tokens: u32,
    pub output_tokens: u32,
}

pub fn bundled() -> Result<MoveRules, RulesError> {
    parse(BUNDLED.as_bytes())
}

pub fn load(path: &Path) -> Result<MoveRules, RulesError> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| RulesError::Unreadable)?;
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return Err(RulesError::Unreadable);
    }
    parse(&std::fs::read(path).map_err(|_| RulesError::Unreadable)?)
}

pub fn parse(bytes: &[u8]) -> Result<MoveRules, RulesError> {
    if bytes.len() as u64 > MAX_BYTES {
        return Err(RulesError::Invalid("larger than 1 MiB".into()));
    }
    let r: MoveRules = serde_json::from_slice(bytes)
        .map_err(|e| RulesError::Invalid(format!("line {} column {}", e.line(), e.column())))?;
    if r.kind != KIND || r.schema_version != SCHEMA_VERSION {
        return Err(RulesError::Invalid(format!(
            "it must be {KIND} {SCHEMA_VERSION}"
        )));
    }
    if r.price_reference.input_tokens == 0 && r.price_reference.output_tokens == 0 {
        return Err(RulesError::Invalid(
            "the price reference has no tokens".into(),
        ));
    }
    if r.test_first.calls_in_function_min > r.test_first.calls_in_function_max {
        return Err(RulesError::Invalid(
            "calls_in_function_min is above its max".into(),
        ));
    }
    Ok(r)
}

/// What the logic needs besides the rules: the candidates and their prices.
pub struct Context<'a> {
    pub rules: &'a MoveRules,
    pub estimates: &'a Estimates,
    pub money: &'a MoneyDefaults,
}

/// A candidate and its price for the reference call, when the money defaults can price it.
#[derive(Debug, Clone, PartialEq)]
pub struct Priced {
    pub model: String,
    pub usd: Option<f64>,
}

impl Context<'_> {
    /// The task shape the estimates file knows for an answer.
    pub fn shape(&self, shape: AnswerShape, fields: Option<u32>) -> Option<TaskShape> {
        match shape {
            AnswerShape::Label => Some(TaskShape::Label),
            AnswerShape::Json => match fields {
                Some(f) if f > self.rules.can_move.max_json_fields => Some(TaskShape::LongJson),
                _ => Some(TaskShape::ShortJson),
            },
            _ => None,
        }
    }

    /// The first candidate for the shape, priced on the money defaults' GPU and throughput.
    pub fn candidate(&self, shape: TaskShape) -> Option<Priced> {
        let c = self.estimates.candidates(shape).first()?;
        let gpu = c.gpu.as_deref().unwrap_or(&self.money.default_gpu);
        Some(Priced {
            model: c.model.clone(),
            usd: self.gpu_usd(&c.model, gpu),
        })
    }

    /// The current model's price for the reference call: its list price, or, for an open model
    /// the money defaults can run, its GPU time on their default GPU; `None` for neither.
    pub fn current_usd(&self, model: &str) -> Option<f64> {
        let r = self.rules.price_reference;
        cledion_llm::estimate_cost_usd(
            model,
            cledion_llm::Usage {
                input_tokens: r.input_tokens,
                output_tokens: r.output_tokens,
            },
        )
        .or_else(|| self.gpu_usd(model, &self.money.default_gpu))
    }

    /// An open model's GPU time for the reference call, on `gpu`.
    fn gpu_usd(&self, model: &str, gpu: &str) -> Option<f64> {
        let price = self.money.gpu(gpu)?;
        let est = self
            .money
            .throughput_estimates
            .entries
            .iter()
            .find(|e| e.model.eq_ignore_ascii_case(model) && e.gpu == gpu)?;
        if est.batch_tokens_per_s <= 0.0 {
            return None;
        }
        let r = self.rules.price_reference;
        let tokens = f64::from(r.input_tokens) + f64::from(r.output_tokens);
        Some(price.usd_per_gpu_hour * tokens / (est.batch_tokens_per_s * 3600.0))
    }

    /// A model the price table holds, priced or by its name whatever its date (a dated id of
    /// another generation than the one priced is known, at no price), or an open model the money
    /// defaults can run.
    pub fn known_model(&self, model: &str) -> bool {
        self.current_usd(model).is_some()
            || cledion_llm::listed_name(model)
            || self
                .money
                .throughput_estimates
                .entries
                .iter()
                .any(|e| e.model.eq_ignore_ascii_case(model))
    }
}

/// The literal model of a call, when the code names one.
pub fn literal(m: &ModelRef) -> Option<&str> {
    match m {
        ModelRef::Literal(s) => Some(s),
        ModelRef::Constant {
            literal: Some(s), ..
        } => Some(s),
        _ => None,
    }
}

/// What the process's calls add up to, for the rules.
struct Facts<'a> {
    shape: AnswerShape,
    fields: Option<u32>,
    labels: Option<u32>,
    tools: bool,
    forced_one: bool,
    in_loop: bool,
    calls_in_function: u32,
    images: bool,
    model: Option<&'a str>,
    lines: Vec<u32>,
}

fn facts<'a>(sites: &[&'a CallSite]) -> Facts<'a> {
    let first = sites.first();
    let shape = first.map_or(AnswerShape::Unknown, |s| s.answer.shape);
    // Calls with different shapes: the process's shape is unknown.
    let same = sites.iter().all(|s| s.answer.shape == shape);
    let tools: Vec<_> = sites.iter().filter_map(|s| s.facts.tools).collect();
    Facts {
        shape: if same { shape } else { AnswerShape::Unknown },
        fields: first.and_then(|s| s.answer.fields),
        labels: first.and_then(|s| s.answer.labels),
        tools: !tools.is_empty(),
        // A count the code cannot read is not one forced tool.
        forced_one: !tools.is_empty() && tools.iter().all(|t| t.forced && t.count == Some(1)),
        in_loop: sites.iter().any(|s| s.facts.in_loop),
        calls_in_function: sites
            .iter()
            .map(|s| s.facts.calls_in_function)
            .max()
            .unwrap_or(1),
        images: sites.iter().any(|s| s.facts.images),
        model: first.and_then(|s| literal(&s.model)),
        lines: sites.iter().map(|s| s.line).collect(),
    }
}

fn reason(rule: &str, facts: Vec<String>, lines: &[u32]) -> Reason {
    Reason {
        rule: rule.to_string(),
        facts,
        lines: lines.to_vec(),
    }
}

fn name<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|j| j.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// The outcome of one process: Keep, else Test first, else Can move.
pub fn decide(
    cx: &Context<'_>,
    sites: &[&CallSite],
    reading: Option<&Reading>,
    disagrees: &[String],
) -> Outcome {
    let r = cx.rules;
    let f = facts(sites);
    let lines = f.lines.clone();
    let shape = cx.shape(f.shape, f.fields);
    let candidate = shape.and_then(|s| cx.candidate(s));
    let current = f.model.and_then(|m| cx.current_usd(m));
    // Unknown models count as larger.
    let above_candidate = match (current, candidate.as_ref().and_then(|c| c.usd)) {
        (Some(now), Some(then)) => now > then,
        _ => true,
    };

    // Keep.
    let mut keep = Vec::new();
    if !disagrees.is_empty() {
        keep.push(reason(
            "disagrees",
            disagrees
                .iter()
                .map(|d| format!("{d}: the code and the reading differ; a person has to look"))
                .collect(),
            &lines,
        ));
    }
    if f.in_loop {
        keep.push(reason("loop", vec!["loop: true".into()], &lines));
    }
    if let Some(read) = reading {
        let task = name(&read.task);
        if read.task == Task::ActWithTools {
            keep.push(reason(
                "act_with_tools",
                vec![format!("task: {task}")],
                &lines,
            ));
        }
        if r.keep.tasks.contains(&read.task) {
            keep.push(reason(&task, vec![format!("task: {task}")], &lines));
        }
        if r.keep.tasks_for_a_person.contains(&read.task) && read.feeds.contains(&Feed::Person) {
            keep.push(reason(
                "written_for_a_person",
                vec![format!("task: {task}"), "feeds: person".into()],
                &lines,
            ));
        }
        if r.keep.tasks_with_free_text.contains(&read.task) && f.shape == AnswerShape::FreeText {
            keep.push(reason(
                "other_with_free_text",
                vec![format!("task: {task}"), "answer: free_text".into()],
                &lines,
            ));
        }
    }
    if let (Some(now), Some(c)) = (current, candidate.as_ref()) {
        if let Some(then) = c.usd {
            if now <= then {
                keep.push(reason(
                    "little_to_gain",
                    vec![
                        format!("model: {}", f.model.unwrap_or_default()),
                        format!("candidate: {}", c.model),
                        "the current model is at or below the candidate's price".into(),
                    ],
                    &lines,
                ));
            }
        }
    }
    if !keep.is_empty() {
        return Outcome {
            decision: Decision::Keep,
            reasons: keep,
            candidate: None,
        };
    }

    // Test first.
    let mut test = Vec::new();
    if f.shape == AnswerShape::Json {
        if let Some(n) = f.fields.filter(|n| *n > r.can_move.max_json_fields) {
            test.push(reason("long_json", vec![format!("fields: {n}")], &lines));
        }
    }
    if let Some(read) = reading {
        if r.test_first.tasks.contains(&read.task) {
            let task = name(&read.task);
            test.push(reason(
                &format!("task_{task}"),
                vec![format!("task: {task}")],
                &lines,
            ));
        }
        for input in &read.inputs {
            if r.test_first.inputs.contains(input) {
                let i = name(input);
                test.push(reason(
                    &format!("input_{i}"),
                    vec![
                        format!("inputs: {i}"),
                        "the candidate's context is not known".into(),
                    ],
                    &lines,
                ));
            }
        }
    }
    let classify = reading.map_or(f.shape == AnswerShape::Label, |rd| {
        rd.task == Task::Classify
    });
    if let Some(k) = f
        .labels
        .filter(|k| classify && *k > r.test_first.max_labels)
    {
        test.push(reason("many_labels", vec![format!("labels: {k}")], &lines));
    }
    if f.images {
        test.push(reason("images", vec!["images: true".into()], &lines));
    }
    let c = f.calls_in_function;
    if c >= r.test_first.calls_in_function_min && c <= r.test_first.calls_in_function_max {
        test.push(reason(
            "several_calls",
            vec![format!("calls_in_function: {c}")],
            &lines,
        ));
    }

    // Can move: every condition, each with what it saw.
    let mut unmet: Vec<String> = Vec::new();
    match f.shape {
        AnswerShape::Label => {}
        AnswerShape::Json => match f.fields {
            Some(n) if n <= r.can_move.max_json_fields => {}
            Some(n) => unmet.push(format!("fields: {n}")),
            None => unmet.push("fields: not known".into()),
        },
        other => unmet.push(format!("answer: {}", name(&other))),
    }
    if f.tools && !f.forced_one {
        unmet.push("tools: not one forced tool".into());
    }
    if c > r.can_move.max_calls_in_function {
        unmet.push(format!("calls_in_function: {c}"));
    }
    if f.images {
        unmet.push("images: true".into());
    }
    if !above_candidate {
        unmet.push("the current model is not above the candidate".into());
    }
    let mut needs_reading = false;
    let mut high_cost = false;
    match reading {
        None => needs_reading = true,
        Some(read) => {
            if let Some(feed) = read.feeds.iter().find(|x| !r.can_move.feeds.contains(x)) {
                unmet.push(format!("feeds: {}", name(feed)));
            }
            if read.feeds.is_empty() {
                unmet.push("feeds: none given".into());
            }
            if !r
                .can_move
                .wrong_answer_costs
                .contains(&read.wrong_answer_cost)
            {
                high_cost = true;
            }
        }
    }
    if unmet.is_empty() && high_cost {
        test.push(reason(
            "high_wrong_answer_cost",
            vec![format!(
                "wrong_answer_cost: {}",
                name(&reading.map(|x| x.wrong_answer_cost))
            )],
            &lines,
        ));
    }
    if !test.is_empty() {
        return Outcome {
            decision: Decision::TestFirst,
            reasons: test,
            candidate: candidate.map(|c| c.model),
        };
    }
    if needs_reading {
        let mut seen = vec!["task, feeds and wrong_answer_cost are not known".to_string()];
        seen.extend(unmet);
        return Outcome {
            decision: Decision::TestFirst,
            reasons: vec![reason("not_read_by_a_model", seen, &lines)],
            candidate: candidate.map(|c| c.model),
        };
    }
    if !unmet.is_empty() {
        return Outcome {
            decision: Decision::TestFirst,
            reasons: vec![reason("can_move_not_met", unmet, &lines)],
            candidate: candidate.map(|c| c.model),
        };
    }
    let mut seen = vec![match f.shape {
        AnswerShape::Label => "answer: label".to_string(),
        _ => format!("answer: json, fields: {}", f.fields.unwrap_or_default()),
    }];
    if let Some(read) = reading {
        seen.push(format!(
            "feeds: {}",
            read.feeds.iter().map(name).collect::<Vec<_>>().join(", ")
        ));
        seen.push(format!(
            "wrong_answer_cost: {}",
            name(&read.wrong_answer_cost)
        ));
    }
    seen.push(format!("model: {}", f.model.unwrap_or("not known")));
    Outcome {
        decision: Decision::CanMove,
        reasons: vec![reason("can_move", seen, &lines)],
        candidate: candidate.map(|c| c.model),
    }
}

/// How many places name each model literal, across the repository.
pub type ModelPlaces = BTreeMap<String, u32>;

/// The problems of one process, from the code and then from the model's reading.
pub fn problems(
    cx: &Context<'_>,
    sites: &[&CallSite],
    reading: Option<&Reading>,
    keys: &[KeyPlace],
    places: &ModelPlaces,
    process_path: &str,
) -> Vec<Problem> {
    fn add(
        out: &mut Vec<Problem>,
        kind: ProblemKind,
        path: &str,
        line: u32,
        source: ProblemSource,
    ) {
        let p = Problem {
            kind,
            path: path.to_string(),
            line,
            source,
        };
        if !out
            .iter()
            .any(|q| q.kind == p.kind && q.path == p.path && q.line == p.line)
        {
            out.push(p);
        }
    }
    let mut out: Vec<Problem> = Vec::new();
    for s in sites {
        let path = s.path.as_str();
        let line = s.line;
        let shape = cx.shape(s.answer.shape, s.answer.fields);
        let small_shape = matches!(shape, Some(TaskShape::Label | TaskShape::ShortJson))
            && (s.answer.shape == AnswerShape::Label || s.answer.fields.is_some());
        if let (true, Some(m)) = (small_shape, literal(&s.model)) {
            let candidate = shape.and_then(|sh| cx.candidate(sh)).and_then(|c| c.usd);
            let now = cx.current_usd(m);
            if matches!((now, candidate), (Some(a), Some(b)) if a > b) {
                add(
                    &mut out,
                    ProblemKind::LargeModelSimpleTask,
                    path,
                    line,
                    ProblemSource::Code,
                );
            }
        }
        if s.facts.string_parsed
            && !s.facts.validated
            && matches!(s.answer.shape, AnswerShape::FreeText | AnswerShape::Unknown)
        {
            add(
                &mut out,
                ProblemKind::StringParsedNoSchema,
                path,
                line,
                ProblemSource::Code,
            );
        }
        if matches!(s.answer.shape, AnswerShape::Json | AnswerShape::Label) && !s.facts.validated {
            add(
                &mut out,
                ProblemKind::NotValidated,
                path,
                line,
                ProblemSource::Code,
            );
        }
        if s.facts.retries_unbounded {
            add(
                &mut out,
                ProblemKind::RetriesUnbounded,
                path,
                line,
                ProblemSource::Code,
            );
        }
        // Not when a splat or a client the scan cannot see may carry the timeout.
        if !s.facts.timeout_set && !s.facts.timeout_may_be_set {
            add(
                &mut out,
                ProblemKind::NoTimeout,
                path,
                line,
                ProblemSource::Code,
            );
        }
        if s.facts.user_text_in_system {
            add(
                &mut out,
                ProblemKind::UserTextInSystem,
                path,
                line,
                ProblemSource::Code,
            );
        }
        if let Some(m) = literal(&s.model) {
            if places.get(m).copied().unwrap_or(0) > cx.rules.problems.model_name_places {
                add(
                    &mut out,
                    ProblemKind::ModelNameScattered,
                    path,
                    line,
                    ProblemSource::Code,
                );
            }
            if !cx.known_model(m) {
                add(
                    &mut out,
                    ProblemKind::OldModel,
                    path,
                    line,
                    ProblemSource::Code,
                );
            }
        }
    }
    let mut files: Vec<&str> = sites.iter().map(|s| s.path.as_str()).collect();
    files.sort_unstable();
    files.dedup();
    for k in keys.iter().filter(|k| files.contains(&k.path.as_str())) {
        add(
            &mut out,
            ProblemKind::HardCodedKey,
            &k.path,
            k.line,
            ProblemSource::Code,
        );
    }
    if let Some(read) = reading {
        for p in read.problems.iter().filter(|p| model_only(p.kind)) {
            add(&mut out, p.kind, process_path, p.line, ProblemSource::Model);
        }
    }
    out.sort_by(|a, b| (&a.path, a.line, a.kind).cmp(&(&b.path, b.line, b.kind)));
    out
}

/// A problem the code cannot check, so only a model's reading names it.
pub fn model_only(kind: ProblemKind) -> bool {
    matches!(
        kind,
        ProblemKind::NoCacheIdenticalCalls | ProblemKind::UnboundedInput
    )
}

/// The problems the reading names that the code checked and did not find, each as
/// `problem:<kind>`. The code wins: they are not added to the problems.
pub fn problem_disagreements(found: &[Problem], reading: &Reading) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in reading.problems.iter().filter(|p| !model_only(p.kind)) {
        let d = format!("problem:{}", name(&p.kind));
        if !found.iter().any(|q| q.kind == p.kind) && !out.contains(&d) {
            out.push(d);
        }
    }
    out
}

/// Where the reading contradicts a fact that belongs to the code. The code wins.
pub fn disagreements(sites: &[&CallSite], reading: &Reading) -> Vec<String> {
    let f = facts(sites);
    let mut out = Vec::new();
    if f.images && !reading.inputs.contains(&Input::Images) {
        out.push("images".to_string());
    }
    let shape_fits = match f.shape {
        AnswerShape::Label => matches!(reading.task, Task::Classify | Task::Extract),
        AnswerShape::Json => !matches!(
            reading.task,
            Task::WriteForPerson | Task::WriteCode | Task::Embed
        ),
        AnswerShape::Embedding => reading.task == Task::Embed,
        _ => true,
    };
    if !shape_fits {
        out.push("answer".to_string());
    }
    let free_tools = f.tools && !f.forced_one;
    if (free_tools && reading.task != Task::ActWithTools)
        || (!f.tools && reading.task == Task::ActWithTools)
    {
        out.push("tools".to_string());
    }
    let tool_inputs = reading
        .inputs
        .iter()
        .any(|i| matches!(i, Input::ToolResults | Input::Conversation));
    if f.in_loop != tool_inputs && (f.in_loop || reading.inputs.contains(&Input::ToolResults)) {
        out.push("loop".to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bundled_rules_parse() {
        let r = bundled().unwrap();
        assert_eq!(r.can_move.max_json_fields, 10);
        assert_eq!(r.test_first.max_labels, 50);
        assert_eq!(r.problems.model_name_places, 3);
    }

    #[test]
    fn a_wrong_kind_is_refused() {
        let mut j: serde_json::Value = serde_json::from_str(BUNDLED).unwrap();
        j["kind"] = "x".into();
        let e = parse(j.to_string().as_bytes()).unwrap_err();
        assert_eq!(e.code(), "move_rules_invalid");
    }

    use crate::model::{Answer, CodeFacts, SeenProblem, Tools};
    use cledion_audit::map::estimates;
    use cledion_audit::money::defaults;

    struct Owned {
        rules: MoveRules,
        estimates: Estimates,
        money: MoneyDefaults,
    }

    fn owned() -> Owned {
        Owned {
            rules: bundled().unwrap(),
            estimates: estimates::bundled().unwrap(),
            money: defaults::bundled().unwrap(),
        }
    }

    fn cx(o: &Owned) -> Context<'_> {
        Context {
            rules: &o.rules,
            estimates: &o.estimates,
            money: &o.money,
        }
    }

    /// A label call on a priced hosted model, validated, with a timeout: it can move.
    fn site() -> CallSite {
        CallSite {
            path: "app/a.py".into(),
            function: "f".into(),
            line: 7,
            provider: "openai".into(),
            library: "openai".into(),
            method: "chat.completions.create".into(),
            model: ModelRef::Literal("gpt-5.6-luna".into()),
            answer: Answer {
                shape: AnswerShape::Label,
                fields: Some(1),
                labels: Some(3),
                schema: Some("Route".into()),
            },
            stream: false,
            prompt_hash: None,
            facts: CodeFacts {
                temperature: None,
                max_output_tokens: None,
                tools: None,
                images: false,
                in_loop: false,
                calls_in_function: 1,
                validated: true,
                string_parsed: false,
                timeout: Some(10.0),
                timeout_set: true,
                timeout_may_be_set: false,
                retries: None,
                retries_unbounded: false,
                user_text_in_system: false,
            },
            found_by: Default::default(),
            priced: true,
            reason: None,
            without_lead: false,
        }
    }

    fn reading() -> Reading {
        Reading {
            purpose: "routes a ticket".into(),
            task: Task::Classify,
            inputs: vec![Input::UserText],
            feeds: vec![Feed::CodeBranch],
            wrong_answer_cost: Level::Low,
            wrong_answer_why: "a person sees the queue".into(),
            problems: Vec::new(),
            confidence: Level::High,
        }
    }

    fn rules_of(o: &Outcome) -> Vec<&str> {
        o.reasons.iter().map(|r| r.rule.as_str()).collect()
    }

    /// Every outcome and every reason the logic can give, each from the smallest change to a
    /// process that can move.
    #[test]
    fn every_outcome_and_every_reason_is_reached() {
        let o = owned();
        let cx = cx(&o);
        let run = |s: CallSite, r: Option<Reading>, d: &[&str]| {
            let d: Vec<String> = d.iter().map(|x| x.to_string()).collect();
            decide(&cx, &[&s], r.as_ref(), &d)
        };

        let base = run(site(), Some(reading()), &[]);
        assert_eq!(base.decision, Decision::CanMove);
        assert_eq!(rules_of(&base), ["can_move"]);
        assert_eq!(base.candidate.as_deref(), Some("qwen3.5-4b"));

        // Keep.
        let keep = |s: CallSite, r: Option<Reading>, d: &[&str], rule: &str| {
            let out = run(s, r, d);
            assert_eq!(out.decision, Decision::Keep, "{rule}: {out:?}");
            assert!(rules_of(&out).contains(&rule), "{rule}: {out:?}");
            assert_eq!(out.candidate, None);
        };
        keep(site(), Some(reading()), &["answer"], "disagrees");
        let mut s = site();
        s.facts.in_loop = true;
        keep(s, Some(reading()), &[], "loop");
        let mut r = reading();
        r.task = Task::ActWithTools;
        keep(site(), Some(r), &[], "act_with_tools");
        let mut r = reading();
        r.task = Task::WriteCode;
        keep(site(), Some(r), &[], "write_code");
        let mut r = reading();
        r.task = Task::WriteForPerson;
        r.feeds = vec![Feed::Person];
        keep(site(), Some(r), &[], "written_for_a_person");
        let mut s = site();
        s.answer = Answer {
            shape: AnswerShape::FreeText,
            fields: None,
            labels: None,
            schema: None,
        };
        let mut r = reading();
        r.task = Task::Other;
        keep(s, Some(r), &[], "other_with_free_text");
        let mut s = site();
        s.model = ModelRef::Literal("qwen3.5-0.8b".into());
        keep(s, Some(reading()), &[], "little_to_gain");

        // Test first.
        let test = |s: CallSite, r: Option<Reading>, rule: &str| {
            let out = run(s, r, &[]);
            assert_eq!(out.decision, Decision::TestFirst, "{rule}: {out:?}");
            assert!(rules_of(&out).contains(&rule), "{rule}: {out:?}");
        };
        let mut s = site();
        s.answer = Answer {
            shape: AnswerShape::Json,
            fields: Some(12),
            labels: None,
            schema: Some("Invoice".into()),
        };
        test(s, Some(reading()), "long_json");
        for (task, rule) in [
            (Task::Summarise, "task_summarise"),
            (Task::Transform, "task_transform"),
            (Task::Translate, "task_translate"),
            (Task::AnswerFromDocuments, "task_answer_from_documents"),
        ] {
            let mut r = reading();
            r.task = task;
            test(site(), Some(r), rule);
        }
        let mut r = reading();
        r.inputs = vec![Input::RetrievedDocuments];
        test(site(), Some(r), "input_retrieved_documents");
        let mut s = site();
        s.answer.labels = Some(60);
        test(s, Some(reading()), "many_labels");
        let mut s = site();
        s.facts.images = true;
        let mut r = reading();
        r.inputs.push(Input::Images);
        test(s, Some(r), "images");
        let mut s = site();
        s.facts.calls_in_function = 2;
        test(s, Some(reading()), "several_calls");
        let mut r = reading();
        r.wrong_answer_cost = Level::High;
        test(site(), Some(r), "high_wrong_answer_cost");
        test(site(), None, "not_read_by_a_model");
        let mut r = reading();
        r.feeds = vec![Feed::ApiCaller];
        test(site(), Some(r), "can_move_not_met");
    }

    #[test]
    fn every_problem_is_found_and_the_model_adds_only_what_the_code_cannot_see() {
        let o = owned();
        let cx = cx(&o);
        let kinds = |s: CallSite, r: Option<Reading>, keys: &[KeyPlace], places: &ModelPlaces| {
            problems(&cx, &[&s], r.as_ref(), keys, places, "app/a.py")
                .into_iter()
                .map(|p| (p.kind, p.source))
                .collect::<Vec<_>>()
        };
        let none = ModelPlaces::new();
        assert_eq!(
            kinds(site(), None, &[], &none),
            [(ProblemKind::LargeModelSimpleTask, ProblemSource::Code)]
        );

        let mut s = site();
        s.model = ModelRef::Literal("gpt-4-0613".into());
        s.answer = Answer {
            shape: AnswerShape::FreeText,
            fields: None,
            labels: None,
            schema: None,
        };
        s.facts.string_parsed = true;
        s.facts.validated = false;
        s.facts.retries_unbounded = true;
        s.facts.timeout_set = false;
        s.facts.user_text_in_system = true;
        let places: ModelPlaces = [("gpt-4-0613".to_string(), 4)].into();
        let keys = [KeyPlace {
            path: "app/a.py".into(),
            line: 3,
            kind: "api_key".into(),
        }];
        let mut r = reading();
        r.problems = vec![
            SeenProblem {
                kind: ProblemKind::UnboundedInput,
                line: 7,
            },
            SeenProblem {
                kind: ProblemKind::NoCacheIdenticalCalls,
                line: 7,
            },
            // Keys come from the detectors, never from the model.
            SeenProblem {
                kind: ProblemKind::HardCodedKey,
                line: 9,
            },
            // Already found in the code: not added twice.
            SeenProblem {
                kind: ProblemKind::NoTimeout,
                line: 8,
            },
        ];
        let mut got = kinds(s, Some(r), &keys, &places);
        got.sort_by_key(|x| format!("{x:?}"));
        let mut want = vec![
            (ProblemKind::StringParsedNoSchema, ProblemSource::Code),
            (ProblemKind::RetriesUnbounded, ProblemSource::Code),
            (ProblemKind::NoTimeout, ProblemSource::Code),
            (ProblemKind::UserTextInSystem, ProblemSource::Code),
            (ProblemKind::ModelNameScattered, ProblemSource::Code),
            (ProblemKind::OldModel, ProblemSource::Code),
            (ProblemKind::HardCodedKey, ProblemSource::Code),
            (ProblemKind::UnboundedInput, ProblemSource::Model),
            (ProblemKind::NoCacheIdenticalCalls, ProblemSource::Model),
        ];
        want.sort_by_key(|x| format!("{x:?}"));
        assert_eq!(got, want);

        let mut s = site();
        s.answer.shape = AnswerShape::Json;
        s.answer.fields = Some(3);
        s.facts.validated = false;
        assert!(
            kinds(s, None, &[], &none).contains(&(ProblemKind::NotValidated, ProblemSource::Code))
        );
    }

    #[test]
    fn a_reading_that_contradicts_the_code_is_named_and_the_code_wins() {
        let s = site();
        assert!(disagreements(&[&s], &reading()).is_empty());
        let mut s = site();
        s.facts.images = true;
        assert_eq!(disagreements(&[&s], &reading()), ["images"]);
        let mut r = reading();
        r.task = Task::WriteForPerson;
        assert_eq!(disagreements(&[&site()], &r), ["answer"]);
        let mut s = site();
        s.facts.tools = Some(Tools {
            count: Some(3),
            forced: false,
        });
        assert_eq!(disagreements(&[&s], &reading()), ["tools"]);
        let mut s = site();
        s.facts.in_loop = true;
        assert_eq!(disagreements(&[&s], &reading()), ["loop"]);
    }
}
