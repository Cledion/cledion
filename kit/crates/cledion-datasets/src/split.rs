//! Train / held-out assignment. A hand-picked split always wins; otherwise a seeded hash of the
//! example's digest decides, so adding examples never moves the ones already assigned.

use std::collections::HashMap;

use cledion_db::types::{ExampleRow, Split, SplitRule};
use sha2::{Digest, Sha256};

/// Share of examples held out for measuring, in percent; `None` under the manual rule.
pub fn held_out_percent(rule: SplitRule) -> Option<u64> {
    match rule {
        SplitRule::P80 => Some(20),
        SplitRule::P90 => Some(10),
        SplitRule::Manual => None,
    }
}

/// 0..100 from the seed and the example's digest.
fn bucket(seed: &str, sha256: &str) -> u64 {
    let d = Sha256::digest(format!("{seed}:{sha256}").as_bytes());
    let mut first = [0u8; 8];
    first.copy_from_slice(&d[..8]);
    u64::from_be_bytes(first) % 100
}

/// Below this many rule-assigned examples a held-out set is not forced.
pub const MIN_FOR_HELD_OUT: usize = 5;

/// The split of every example given. Under a percentage rule with at least
/// [`MIN_FOR_HELD_OUT`] rule-assigned examples and none landing in held-out by hash, the one
/// with the lowest bucket is held out, so a small dataset still has something to measure on.
/// Under the manual rule, examples nobody picked a split for train.
pub fn assign(rule: SplitRule, seed: &str, examples: &[&ExampleRow]) -> HashMap<String, Split> {
    let mut out = HashMap::new();
    let pct = held_out_percent(rule);
    let mut auto: Vec<(u64, &str)> = Vec::new();
    for e in examples {
        let split = match (e.split, pct) {
            (Some(s), _) => s,
            (None, None) => Split::Train,
            (None, Some(p)) => {
                let b = bucket(seed, &e.sha256);
                auto.push((b, &e.id));
                if b < p {
                    Split::HeldOut
                } else {
                    Split::Train
                }
            }
        };
        out.insert(e.id.clone(), split);
    }
    if auto.len() >= MIN_FOR_HELD_OUT && !auto.iter().any(|(_, id)| out[*id] == Split::HeldOut) {
        if let Some((_, id)) = auto.iter().min() {
            out.insert((*id).to_string(), Split::HeldOut);
        }
    }
    out
}

/// At most `limit` of the given examples, keeping the train / held-out balance: each side is
/// trimmed to its share (held-out keeps at least one when it had any), lowest digest first, so
/// the same examples always make the cut.
pub fn cap(ready: Vec<(&ExampleRow, Split)>, limit: usize) -> Vec<(&ExampleRow, Split)> {
    if ready.len() <= limit {
        return ready;
    }
    let (mut held, mut train): (Vec<_>, Vec<_>) =
        ready.into_iter().partition(|(_, s)| *s == Split::HeldOut);
    let total = held.len() + train.len();
    let mut held_n = (limit * held.len() + total / 2) / total;
    if held_n == 0 && !held.is_empty() && limit > 1 {
        held_n = 1;
    }
    let train_n = train.len().min(limit - held_n.min(limit));
    let held_n = held.len().min(limit - train_n);
    for side in [&mut held, &mut train] {
        side.sort_by(|a, b| (&a.0.sha256, &a.0.id).cmp(&(&b.0.sha256, &b.0.id)));
    }
    held.truncate(held_n);
    train.truncate(train_n);
    train.into_iter().chain(held).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::ex;

    fn many(n: usize) -> Vec<ExampleRow> {
        (0..n)
            .map(|i| ex(&format!("e{i}"), &format!("Rechnung {i}"), "x"))
            .collect()
    }

    #[test]
    fn roughly_the_rule_share_is_held_out() {
        let rows = many(1000);
        let refs: Vec<&ExampleRow> = rows.iter().collect();
        let held = assign(SplitRule::P80, "ds_1", &refs)
            .values()
            .filter(|s| **s == Split::HeldOut)
            .count();
        assert!((150..=250).contains(&held), "held out {held} of 1000");
    }

    #[test]
    fn adding_examples_does_not_move_existing_ones() {
        let rows = many(200);
        let first: Vec<&ExampleRow> = rows[..100].iter().collect();
        let all: Vec<&ExampleRow> = rows.iter().collect();
        let a = assign(SplitRule::P90, "ds_1", &first);
        let b = assign(SplitRule::P90, "ds_1", &all);
        for (id, s) in &a {
            assert_eq!(b[id], *s);
        }
    }

    #[test]
    fn hand_picked_split_wins_and_manual_defaults_to_train() {
        let mut rows = many(3);
        rows[0].split = Some(Split::HeldOut);
        let refs: Vec<&ExampleRow> = rows.iter().collect();
        let m = assign(SplitRule::Manual, "ds_1", &refs);
        assert_eq!(m["e0"], Split::HeldOut);
        assert_eq!(m["e1"], Split::Train);
    }

    #[test]
    fn a_small_dataset_still_holds_one_out() {
        let rows = many(6);
        let refs: Vec<&ExampleRow> = rows.iter().collect();
        for seed in ["a", "b", "c", "d", "e"] {
            let m = assign(SplitRule::P90, seed, &refs);
            assert!(m.values().any(|s| *s == Split::HeldOut), "seed {seed}");
        }
    }

    #[test]
    fn cap_keeps_the_balance_and_the_same_examples() {
        let rows = many(250);
        let ready: Vec<(&ExampleRow, Split)> = rows
            .iter()
            .enumerate()
            .map(|(i, e)| {
                (
                    e,
                    if i % 5 == 0 {
                        Split::HeldOut
                    } else {
                        Split::Train
                    },
                )
            })
            .collect();
        let a = cap(ready.clone(), 100);
        assert_eq!(a.len(), 100);
        assert_eq!(a.iter().filter(|(_, s)| *s == Split::HeldOut).count(), 20);
        let mut reversed = ready.clone();
        reversed.reverse();
        let ids = |v: &[(&ExampleRow, Split)]| {
            let mut x: Vec<String> = v.iter().map(|(e, _)| e.id.clone()).collect();
            x.sort();
            x
        };
        assert_eq!(
            ids(&a),
            ids(&cap(reversed, 100)),
            "order in does not matter"
        );
        assert_eq!(
            cap(ready[..40].to_vec(), 100).len(),
            40,
            "under the limit, all stay"
        );
        let one_held = vec![
            (&rows[0], Split::HeldOut),
            (&rows[1], Split::Train),
            (&rows[2], Split::Train),
        ];
        let c = cap(one_held, 2);
        assert!(
            c.iter().any(|(_, s)| *s == Split::HeldOut),
            "held-out keeps one"
        );
    }
}
