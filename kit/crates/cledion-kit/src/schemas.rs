//! The JSON Schema of every file the tool writes, and of the files an agent gives `scan`,
//! generated from its Rust type.

use std::path::{Path, PathBuf};

use crate::config::AuditConfig;
use crate::records::{CardFile, ConfirmedCard, DeletionRecord, MapFile, MoneyFile, SettleQueue};

/// Where the schemas are committed: `kit/shared/schemas/audit`.
pub fn default_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../shared/schemas/audit")
}

/// Each schema's file name and its text, as committed.
pub fn all() -> Vec<(&'static str, String)> {
    let schemas = [
        ("audit_config", schemars::schema_for!(AuditConfig)),
        ("audit_card", schemars::schema_for!(CardFile)),
        ("audit_confirmed_card", schemars::schema_for!(ConfirmedCard)),
        ("audit_map", schemars::schema_for!(MapFile)),
        ("audit_money", schemars::schema_for!(MoneyFile)),
        ("audit_settle_queue", schemars::schema_for!(SettleQueue)),
        (
            "audit_deletion_record",
            schemars::schema_for!(DeletionRecord),
        ),
        (
            "audit_report",
            schemars::schema_for!(cledion_audit::standalone::AuditReport),
        ),
        (
            "audit_scan",
            schemars::schema_for!(cledion_scan::model::ScanFile),
        ),
        (
            "audit_move_rules",
            schemars::schema_for!(cledion_scan::rules::MoveRules),
        ),
        (
            "audit_scan_additions",
            schemars::schema_for!(cledion_scan::model::Additions),
        ),
    ];
    schemas
        .into_iter()
        .map(|(name, schema)| {
            let text = serde_json::to_string_pretty(&schema).unwrap_or_default() + "\n";
            (name, text)
        })
        .collect()
}

/// Writes every schema into `dir`, or with `check` names the first one that differs from it.
pub fn write_or_check(dir: &Path, check: bool) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for (name, text) in all() {
        let path = dir.join(format!("{name}.schema.json"));
        if check {
            if std::fs::read_to_string(&path).unwrap_or_default() != text {
                return Err(format!(
                    "{} is stale; run `cargo run -p cledion-kit --bin gen_audit_schemas`",
                    path.display()
                ));
            }
        } else {
            std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_schema_allows_only_a_whole_version_of_major_1() {
        // The files an agent gives `scan` are read once and kept nowhere: they carry no version.
        let given = ["audit_scan_additions"];
        for (name, text) in all().into_iter().filter(|(n, _)| !given.contains(n)) {
            let schema: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(
                schema["properties"]["schema_version"]["pattern"],
                crate::records::VERSION_PATTERN,
                "{name}"
            );
        }
    }

    #[test]
    fn the_reports_fixed_values_are_constants() {
        let (_, text) = all()
            .into_iter()
            .find(|(name, _)| *name == "audit_report")
            .unwrap();
        let schema: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            schema["properties"]["kind"]["const"],
            cledion_audit::standalone::KIND
        );
        assert_eq!(
            schema["$defs"]["EstimatedRow"]["properties"]["marked"]["const"],
            cledion_audit::standalone::ESTIMATED_MARK
        );
    }

    #[test]
    fn the_committed_schemas_match_the_types() {
        let update = std::env::var_os("UPDATE_GOLDEN").is_some();
        write_or_check(&default_dir(), !update).unwrap();
    }
}
