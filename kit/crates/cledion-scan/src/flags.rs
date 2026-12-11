//! Code facts read from a call's surroundings that need more than a name: whether a caught error
//! goes round a loop again (a retry), or leaves it.

use tree_sitter::Node;

use crate::syntax::{field, kids, text};

/// Whether an error caught by `try_node` goes round the loop again: one of its handlers (`except`,
/// `catch`) ends in neither `raise`, `throw`, `return` nor `break`, so the call is made again. A
/// loop whose handlers all re-raise or leave (an agent's tool loop) retries nothing.
pub fn goes_round(try_node: Node<'_>, src: &str) -> bool {
    handlers(try_node).into_iter().any(|h| {
        let last = kids(h).into_iter().rfind(|k| k.kind() != "comment");
        !last.is_some_and(|s| leaves(s, src))
    })
}

/// The handlers' blocks of a `try`: Python's `except` clauses, JavaScript's `catch`.
fn handlers(try_node: Node<'_>) -> Vec<Node<'_>> {
    let mut out = Vec::new();
    for k in kids(try_node) {
        match k.kind() {
            "except_clause" | "except_group_clause" => {
                if let Some(block) = kids(k).into_iter().find(|b| b.kind() == "block") {
                    out.push(block);
                }
            }
            "catch_clause" => {
                if let Some(body) = field(k, "body") {
                    out.push(body);
                }
            }
            _ => {}
        }
    }
    out
}

/// A statement that leaves the handler: `raise`, `throw`, `return` or `break`.
fn leaves(s: Node<'_>, src: &str) -> bool {
    match s.kind() {
        "raise_statement" | "throw_statement" | "return_statement" | "break_statement" => true,
        "expression_statement" => text(s, src).trim_start().starts_with("raise"),
        _ => false,
    }
}
