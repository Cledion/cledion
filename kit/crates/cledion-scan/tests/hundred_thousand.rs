//! A scale test, run by hand on a machine kept for tests, in release:
//! `cargo test --release -p cledion-scan --test hundred_thousand -- --ignored --nocapture`.
//! It writes a repository of 100,000 files (50,000 Python, 50,000 TypeScript, in 100 folders,
//! one file of each language in every 100 with an OpenAI call), scans it, and holds the scan to
//! five minutes and 1 GiB of peak memory.

use std::path::Path;
use std::time::{Duration, Instant};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;

const FILES: usize = 100_000;
const FOLDERS: usize = 100;
const TIME_LIMIT: Duration = Duration::from_secs(300);
const MEMORY_LIMIT_KIB: u64 = 1024 * 1024;

fn python(i: usize) -> String {
    if i.is_multiple_of(100) {
        format!(
            "from openai import OpenAI\n\nclient = OpenAI(timeout=10)\n\n\ndef task_{i}(text):\n    return client.chat.completions.create(\n        model=\"gpt-5.6-luna\",\n        messages=[{{\"role\": \"user\", \"content\": text}}],\n    )\n"
        )
    } else {
        format!("def helper_{i}(values):\n    total = 0\n    for v in values:\n        total += v * {i}\n    return total\n")
    }
}

fn typescript(i: usize) -> String {
    if i % 100 == 1 {
        format!(
            "import OpenAI from \"openai\";\n\nconst client = new OpenAI({{ timeout: 10000 }});\n\nexport async function task{i}(text: string) {{\n  return client.chat.completions.create({{\n    model: \"gpt-5.6-luna\",\n    messages: [{{ role: \"user\", content: text }}],\n  }});\n}}\n"
        )
    } else {
        format!("export function helper{i}(values: number[]): number {{\n  return values.reduce((a, v) => a + v * {i}, 0);\n}}\n")
    }
}

/// The generated repository under `root`.
fn generate(root: &Path) {
    for f in 0..FOLDERS {
        std::fs::create_dir_all(root.join(format!("pkg{f}"))).unwrap();
    }
    for i in 0..FILES {
        let dir = root.join(format!("pkg{}", i % FOLDERS));
        if i.is_multiple_of(2) {
            std::fs::write(dir.join(format!("m{i}.py")), python(i)).unwrap();
        } else {
            std::fs::write(dir.join(format!("m{i}.ts")), typescript(i)).unwrap();
        }
    }
}

/// The process's peak resident memory, in KiB, where the system says it.
fn peak_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

#[test]
#[ignore = "scale: 100,000 files, run by hand in release"]
fn a_hundred_thousand_files_scan_within_five_minutes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("generated");
    generate(&root);
    let rules = rules::bundled().unwrap();
    let estimates = estimates::bundled().unwrap();
    let money = defaults::bundled().unwrap();
    let cx = Context {
        rules: &rules,
        estimates: &estimates,
        money: &money,
    };

    let start = Instant::now();
    let s = cledion_scan::scan(
        &root,
        "generated",
        "2026-12-07T00:00:00Z".into(),
        &Options::default(),
        &cx,
    )
    .unwrap();
    let took = start.elapsed();
    let peak = peak_kib();
    println!(
        "scanned {} files in {:.2} s; peak memory {} KiB; {} call sites, {} processes",
        s.file.counts.scanned,
        took.as_secs_f64(),
        peak.map_or("not known".to_string(), |k| k.to_string()),
        s.file.call_sites.len(),
        s.file.processes.len()
    );
    assert_eq!(s.file.counts.scanned, FILES as u64);
    // One Python file and one TypeScript file in each hundred make a call.
    assert_eq!(s.file.call_sites.len(), FILES / 50);
    assert!(
        !s.file.counts.left_out_files.contains_key("parse_timeout"),
        "{:?}",
        s.file.counts.left_out_files
    );
    assert!(took <= TIME_LIMIT, "took {took:?}");
    if let Some(kib) = peak {
        assert!(kib <= MEMORY_LIMIT_KIB, "peak memory {kib} KiB");
    }
}
