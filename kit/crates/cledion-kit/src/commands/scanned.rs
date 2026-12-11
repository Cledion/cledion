//! What the folder's code scans found: the processes, for `map` and `report` to name while no
//! trace has been read (found by the scan, not measured yet), and the report's scan section.

use std::collections::{BTreeMap, BTreeSet};

use cledion_audit::standalone::{ScanFound, ScanProcess};
use cledion_crypto::MasterKey;
use cledion_engine::held::Kind as HeldKind;
use serde_json::{json, Value};

use crate::commands::read_given;
use crate::commands::scan::{SCAN_DIR, SCAN_SUFFIX, SEAL_PURPOSE};
use crate::failure::{cannot_read, refused, Outcome};
use crate::folder::AuditDir;

/// The largest scan file read back: a scan of a very large repository stays well under it.
const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;

/// Every scan file in `scan/`, opened and read as JSON, in the order of their names, each with
/// the name of its repository: the one the file gives, else the file's own name without its
/// ending. None when the folder holds no scan. A file the audit's key does not open, or that is
/// not JSON, is passed over: it says nothing.
fn opened(folder: &AuditDir) -> Outcome<Vec<(String, Value)>> {
    let dir = folder.path(SCAN_DIR);
    let Some(held) = folder.held_at(&dir)? else {
        return Ok(Vec::new());
    };
    let mut names: Vec<String> = held
        .names()
        .map_err(cannot_read("the scan folder"))?
        .into_iter()
        .filter(|(name, kind)| *kind == HeldKind::File && name.ends_with(SCAN_SUFFIX))
        .map(|(name, _)| name)
        .collect();
    if names.is_empty() {
        return Ok(Vec::new());
    }
    names.sort();
    let key = folder.key()?;
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(key.as_bytes(), &mut bytes)
        .map_err(|_| refused("key_invalid", "the store key is not 64 hex characters"))?;
    let master = MasterKey::from_bytes(bytes);
    bytes.fill(0);
    let mut files = Vec::new();
    for name in names {
        let sealed = read_given(&dir.join(&name), MAX_SCAN_BYTES, "a scan file")?;
        let Ok(plain) = master.open(SEAL_PURPOSE, &sealed) else {
            continue;
        };
        if let Ok(file) = serde_json::from_slice::<Value>(&plain) {
            let repository = match file["repository"].as_str() {
                Some(r) if !r.is_empty() => r.to_owned(),
                _ => name.strip_suffix(SCAN_SUFFIX).unwrap_or(&name).to_owned(),
            };
            files.push((repository, file));
        }
    }
    Ok(files)
}

/// The items of an array field, none when it is missing or not an array.
fn items<'a>(v: &'a Value, field: &str) -> impl Iterator<Item = &'a Value> {
    v[field].as_array().into_iter().flatten()
}

/// The processes every scan file in `scan/` holds, as [`scan_found`] gives them: each once by its
/// repository and key, sorted. None when the folder holds no scan.
pub fn found_by_scan(folder: &AuditDir) -> Outcome<Vec<ScanProcess>> {
    Ok(scan_found(folder)?
        .map(|found| found.processes)
        .unwrap_or_default())
}

/// The processes found by the scan, as a command's result gives them: each its `repository` and
/// `key`.
pub fn found_json(found: &[ScanProcess]) -> Vec<Value> {
    found
        .iter()
        .map(|p| json!({"repository": p.repository, "key": p.process_key}))
        .collect()
}

/// One process of a scan file of `repository`, as the report shows it; none without a key.
fn process(repository: &str, p: &Value) -> Option<ScanProcess> {
    let words = |v: &Value, list: &str, field: &str| -> Vec<String> {
        let mut seen: Vec<String> = items(v, list)
            .filter_map(|x| x[field].as_str().map(str::to_owned))
            .collect();
        seen.dedup();
        seen
    };
    let outcome = &p["outcome"];
    Some(ScanProcess {
        process_key: p["key"].as_str()?.to_owned(),
        repository: repository.to_owned(),
        decision: outcome["decision"].as_str().unwrap_or("unknown").to_owned(),
        reasons: words(outcome, "reasons", "rule"),
        candidate: outcome["candidate"].as_str().map(str::to_owned),
        problems: words(p, "problems", "kind"),
    })
}

/// What every scan file in `scan/` found, for the report's scan section; `None` when the folder
/// holds no scan it can open. A process is named by its repository and key together: two
/// repositories may each hold a process of the same key (`code:src/main.py::classify`), and both
/// are shown. A process two files of one repository name is shown once, as the first names it.
/// The lead counts and warnings a 1.2.0 scan file adds are read when present; an older file's
/// leads are counted from the leads themselves, and it has no warnings.
pub fn scan_found(folder: &AuditDir) -> Outcome<Option<ScanFound>> {
    let files = opened(folder)?;
    if files.is_empty() {
        return Ok(None);
    }
    let mut processes = BTreeMap::new();
    let mut found = ScanFound::default();
    let mut unpriced = BTreeSet::new();
    let mut warnings = BTreeSet::new();
    for (repository, file) in &files {
        for p in items(file, "processes").filter_map(|p| process(repository, p)) {
            processes
                .entry((p.repository.clone(), p.process_key.clone()))
                .or_insert(p);
        }
        found.call_sites += items(file, "call_sites").count() as u64;
        let not_explained = items(file, "leads")
            .filter(|l| l["state"] == "not_explained")
            .count() as u64;
        found.leads_not_explained += file["counts"]["leads"]["not_explained"]
            .as_u64()
            .unwrap_or(not_explained);
        unpriced.extend(
            items(file, "leads")
                .filter(|l| l["priced"] == false)
                .filter_map(|l| l["library"].as_str().map(str::to_owned)),
        );
        warnings.extend(
            items(file, "warnings")
                .filter_map(|w| w.as_str().or_else(|| w["code"].as_str()).map(str::to_owned)),
        );
    }
    found.processes = processes.into_values().collect();
    found.unpriced_libraries = unpriced.into_iter().collect();
    found.warnings = warnings.into_iter().collect();
    Ok(Some(found))
}
