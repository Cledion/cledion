//! Writes the JSON Schema of every record to shared/schemas/json. Commit the result. With `CHECK`
//! set, it writes nothing and fails on a schema that differs from the committed one.

use std::{fs, path::PathBuf};

use cledion_schemas::{AppInfo, CaptureSummary, TaskSummary, WorkspaceSummary};

fn main() -> anyhow::Result<()> {
    let out = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../shared/schemas/json")
        });
    fs::create_dir_all(&out)?;
    let schemas = [
        ("app_info", schemars::schema_for!(AppInfo)),
        ("workspace_summary", schemars::schema_for!(WorkspaceSummary)),
        ("capture_summary", schemars::schema_for!(CaptureSummary)),
        ("task_summary", schemars::schema_for!(TaskSummary)),
    ];
    for (name, schema) in schemas {
        let path = out.join(format!("{name}.schema.json"));
        let json = serde_json::to_string_pretty(&schema)? + "\n";
        if std::env::var_os("CHECK").is_some() {
            let current = fs::read_to_string(&path).unwrap_or_default();
            if current != json {
                anyhow::bail!(
                    "{} is stale; run `cargo run -p cledion-schemas --bin gen_schemas`",
                    path.display()
                );
            }
        } else {
            fs::write(&path, json)?;
        }
    }
    println!("schemas: ok ({})", out.display());
    Ok(())
}
