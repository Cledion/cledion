//! Stage 4's answer cleaned into a well-formed map: one start, one node per step (in step
//! order), at least one end, every node reachable and leading on, and a decision only where it
//! has two or more ways out (others are demoted to plain steps).

use std::collections::HashMap;

use cledion_db::types::{EdgeKind, NodeKind, ProcessEdgeRow, ProcessNodeRow};
use cledion_redact::PrivacyLevel;
use serde::{Deserialize, Serialize};

use crate::StepOut;

const LABEL_CHARS: usize = 60;
const CONDITION_CHARS: usize = 40;

#[derive(Debug, Deserialize)]
pub(crate) struct MapAnswer {
    nodes: Vec<NodeAnswer>,
    edges: Vec<EdgeAnswer>,
}

#[derive(Debug, Deserialize)]
struct NodeAnswer {
    key: String,
    kind: String,
    #[serde(default)]
    step_index: Option<f64>,
    #[serde(default)]
    label: String,
}

#[derive(Debug, Deserialize)]
struct EdgeAnswer {
    from: String,
    to: String,
    #[serde(default)]
    condition: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(crate) struct NodeOut {
    pub key: String,
    pub kind: NodeKind,
    pub step_index: Option<usize>,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(crate) struct EdgeOut {
    pub from: String,
    pub to: String,
    pub condition: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(crate) struct MapOut {
    pub nodes: Vec<NodeOut>,
    pub edges: Vec<EdgeOut>,
}

fn step_key(i: usize) -> String {
    format!("s{i}")
}

fn label(s: &str, fallback: &str, level: PrivacyLevel) -> String {
    let t = crate::short(s, LABEL_CHARS);
    let t = if t.is_empty() {
        crate::short(fallback, LABEL_CHARS)
    } else {
        t
    };
    cledion_redact::redact_text(&t, level).text
}

pub(crate) fn clean(answer: MapAnswer, steps: &[StepOut], level: PrivacyLevel) -> MapOut {
    let n = steps.len();
    let mut key_of: HashMap<String, String> = HashMap::new();
    let mut step_label: Vec<Option<String>> = vec![None; n];
    let mut decision: Vec<bool> = steps.iter().map(|s| s.is_decision).collect();
    let mut seen_step = vec![false; n];
    let mut ends: Vec<NodeOut> = Vec::new();

    for node in answer.nodes {
        match node.kind.as_str() {
            "start" => {
                key_of.insert(node.key, "start".to_string());
            }
            "end" => {
                let key = format!("end{}", ends.len());
                key_of.insert(node.key, key.clone());
                ends.push(NodeOut {
                    key,
                    kind: NodeKind::End,
                    step_index: None,
                    label: label(&node.label, "End", level),
                });
            }
            "step" | "decision" | "subprocess" => {
                let Some(i) = crate::to_index(node.step_index).filter(|i| *i < n) else {
                    continue;
                };
                key_of.insert(node.key, step_key(i));
                if !seen_step[i] {
                    seen_step[i] = true;
                    decision[i] = node.kind == "decision";
                    step_label[i] = Some(node.label);
                }
            }
            _ => {}
        }
    }
    if ends.is_empty() {
        ends.push(NodeOut {
            key: "end0".to_string(),
            kind: NodeKind::End,
            step_index: None,
            label: "End".to_string(),
        });
    }

    let mut edges: Vec<EdgeOut> = Vec::new();
    for e in answer.edges {
        let (Some(from), Some(to)) = (key_of.get(&e.from), key_of.get(&e.to)) else {
            continue;
        };
        if from == to || to == "start" || from.starts_with("end") {
            continue;
        }
        let condition = e
            .condition
            .map(|c| crate::short(&c, CONDITION_CHARS))
            .filter(|c| !c.is_empty())
            .map(|c| cledion_redact::redact_text(&c, level).text);
        let edge = EdgeOut {
            from: from.clone(),
            to: to.clone(),
            condition,
        };
        if !edges.contains(&edge) {
            edges.push(edge);
        }
    }

    let first_end = ends[0].key.clone();
    let after = |i: usize| -> String {
        if i + 1 < n {
            step_key(i + 1)
        } else {
            first_end.clone()
        }
    };
    let has_out = |edges: &[EdgeOut], k: &str| edges.iter().any(|e| e.from == k);
    let has_in = |edges: &[EdgeOut], k: &str| edges.iter().any(|e| e.to == k);
    let plain = |from: String, to: String| EdgeOut {
        from,
        to,
        condition: None,
    };

    // Every node is reached …
    for i in 0..n {
        let k = step_key(i);
        if !has_in(&edges, &k) {
            let from = if i == 0 {
                "start".to_string()
            } else {
                step_key(i - 1)
            };
            edges.push(plain(from, k));
        }
    }
    for end in &ends {
        if !has_in(&edges, &end.key) {
            let from = if n == 0 {
                "start".to_string()
            } else {
                step_key(n - 1)
            };
            edges.push(plain(from, end.key.clone()));
        }
    }
    // … and leads on.
    if !has_out(&edges, "start") {
        let to = if n == 0 {
            first_end.clone()
        } else {
            step_key(0)
        };
        edges.push(plain("start".to_string(), to));
    }
    for i in 0..n {
        let k = step_key(i);
        if !has_out(&edges, &k) {
            edges.push(plain(k, after(i)));
        }
    }
    // A decision has two ways out or is a step.
    for (i, is_decision) in decision.iter_mut().enumerate() {
        let k = step_key(i);
        let outs = edges.iter().filter(|e| e.from == k).count();
        if *is_decision && outs < 2 {
            *is_decision = false;
        }
        if !*is_decision {
            for e in edges.iter_mut().filter(|e| e.from == k) {
                e.condition = None;
            }
        }
    }

    let mut nodes: Vec<NodeOut> = vec![NodeOut {
        key: "start".to_string(),
        kind: NodeKind::Start,
        step_index: None,
        label: "Start".to_string(),
    }];
    for (i, step) in steps.iter().enumerate() {
        nodes.push(NodeOut {
            key: step_key(i),
            kind: if decision[i] {
                NodeKind::Decision
            } else {
                NodeKind::Step
            },
            step_index: Some(i),
            label: label(step_label[i].as_deref().unwrap_or(""), &step.title, level),
        });
    }
    nodes.extend(ends);
    MapOut { nodes, edges }
}

impl MapOut {
    /// Steps are decisions exactly where the map branches.
    pub(crate) fn sync_decisions(&self, steps: &mut [StepOut]) {
        for node in &self.nodes {
            if let Some(step) = node.step_index.and_then(|i| steps.get_mut(i)) {
                step.is_decision = node.kind == NodeKind::Decision;
            }
        }
    }

    /// Rows for `Db::save_process_map` (which gives them fresh ids).
    pub(crate) fn rows(&self, steps: &[StepOut]) -> (Vec<ProcessNodeRow>, Vec<ProcessEdgeRow>) {
        let nodes = self
            .nodes
            .iter()
            .enumerate()
            .map(|(i, n)| ProcessNodeRow {
                id: n.key.clone(),
                kind: n.kind,
                step_id: n
                    .step_index
                    .and_then(|s| steps.get(s))
                    .map(|s| s.id.clone()),
                label: n.label.clone(),
                ordinal: i as u32,
                x: None,
                y: None,
            })
            .collect();
        let order: HashMap<&str, usize> = self
            .nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.key.as_str(), i))
            .collect();
        let edges = self
            .edges
            .iter()
            .enumerate()
            .map(|(i, e)| ProcessEdgeRow {
                id: format!("e{i}"),
                from_node_id: e.from.clone(),
                to_node_id: e.to.clone(),
                condition: e.condition.clone(),
                kind: edge_kind(order.get(e.from.as_str()), order.get(e.to.as_str())),
            })
            .collect();
        (nodes, edges)
    }
}

/// An edge back to a node that comes earlier in the map is a send-back loop.
pub(crate) fn edge_kind(from: Option<&usize>, to: Option<&usize>) -> EdgeKind {
    match (from, to) {
        (Some(f), Some(t)) if t <= f => EdgeKind::Loop,
        _ => EdgeKind::Flow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cledion_db::types::Evidence;
    use serde_json::json;

    fn steps(decisions: &[bool]) -> Vec<StepOut> {
        decisions
            .iter()
            .enumerate()
            .map(|(i, d)| StepOut {
                id: format!("step{i}"),
                title: format!("Step {i}"),
                instruction: "Do it.".into(),
                app: None,
                is_decision: *d,
                evidence: Evidence::default(),
                inputs: vec![],
                outputs: vec![],
                open_questions: vec![],
            })
            .collect()
    }

    #[test]
    fn edges_back_to_an_earlier_node_are_loops() {
        assert_eq!(edge_kind(Some(&3), Some(&1)), EdgeKind::Loop);
        assert_eq!(edge_kind(Some(&2), Some(&2)), EdgeKind::Loop);
        assert_eq!(edge_kind(Some(&1), Some(&3)), EdgeKind::Flow);
        assert_eq!(edge_kind(None, Some(&0)), EdgeKind::Flow);
    }

    fn answer(v: serde_json::Value) -> MapAnswer {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn empty_answer_becomes_a_chain() {
        let s = steps(&[false, true, false]);
        let m = clean(
            answer(json!({"nodes": [], "edges": []})),
            &s,
            PrivacyLevel::Standard,
        );
        let kinds: Vec<NodeKind> = m.nodes.iter().map(|n| n.kind).collect();
        assert_eq!(
            kinds,
            [
                NodeKind::Start,
                NodeKind::Step,
                NodeKind::Step,
                NodeKind::Step,
                NodeKind::End
            ],
            "the lone decision has one way out and is demoted"
        );
        let pairs: Vec<(&str, &str)> = m
            .edges
            .iter()
            .map(|e| (e.from.as_str(), e.to.as_str()))
            .collect();
        assert_eq!(
            pairs,
            [("start", "s0"), ("s0", "s1"), ("s1", "s2"), ("s2", "end0")]
        );
    }

    #[test]
    fn decision_with_two_branches_stays_and_unknown_keys_drop() {
        let s = steps(&[false, false]);
        let m = clean(
            answer(json!({
                "nodes": [
                    {"key": "a", "kind": "start", "step_index": null, "label": "Start"},
                    {"key": "b", "kind": "step", "step_index": 0, "label": "Open the invoice"},
                    {"key": "c", "kind": "decision", "step_index": 1, "label": "IBAN matches?"},
                    {"key": "x", "kind": "step", "step_index": 7, "label": "Invented"},
                    {"key": "d", "kind": "end", "step_index": null, "label": "Booked"},
                    {"key": "e", "kind": "end", "step_index": null, "label": "Sent back"}
                ],
                "edges": [
                    {"from": "a", "to": "b", "condition": null},
                    {"from": "b", "to": "c", "condition": "ignored"},
                    {"from": "c", "to": "d", "condition": "yes"},
                    {"from": "c", "to": "e", "condition": "no"},
                    {"from": "c", "to": "x", "condition": "maybe"},
                    {"from": "c", "to": "c", "condition": null}
                ]
            })),
            &s,
            PrivacyLevel::Standard,
        );
        assert_eq!(m.nodes.len(), 5);
        assert_eq!(m.nodes[2].kind, NodeKind::Decision);
        assert_eq!(m.nodes[2].label, "IBAN matches?");
        assert_eq!(m.edges.len(), 4);
        assert!(m.edges[1].condition.is_none(), "steps carry no condition");
        let mut s = s;
        m.sync_decisions(&mut s);
        assert!(!s[0].is_decision && s[1].is_decision);
        let (nodes, edges) = m.rows(&s);
        assert_eq!(nodes[2].step_id.as_deref(), Some("step1"));
        assert_eq!(edges[2].condition.as_deref(), Some("yes"));
    }
}
