//! Reading exported trace files from a folder the user picked: `.json`, `.jsonl`, `.ndjson`
//! and the same gzipped. A file holds one JSON document, an array of them, or one per line.
//! Nothing here is sent anywhere; the files are read once and only their redacted rows kept.

use std::io::{BufRead as _, BufReader, Read as _};
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::TraceError;

/// Folders deeper than this are not entered (an S3 sync nests by account, region and date).
const MAX_DEPTH: usize = 10;
/// More files than this in one import is refused, so a wrong folder does not run for hours.
pub const MAX_FILES: usize = 50_000;
/// One file larger than this, uncompressed, is skipped.
const MAX_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// What a folder held: documents in file order, and what could not be read.
#[derive(Debug, Default)]
pub struct Read {
    pub files: usize,
    pub skipped_files: usize,
    pub bad_lines: usize,
}

fn readable(p: &Path) -> bool {
    let name = p
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let name = name.strip_suffix(".gz").unwrap_or(&name);
    name.ends_with(".json") || name.ends_with(".jsonl") || name.ends_with(".ndjson")
}

/// A Parquet file, which no reader here opens: the Parquet library panics on some malformed
/// files, and a panic aborts the kit (`panic = "abort"`), so a source that holds one is refused.
fn parquet(p: &Path) -> bool {
    p.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("parquet"))
}

/// The trace files under `root` (or `root` itself, when it is a file), sorted by path. Any
/// `.parquet` file among them refuses the whole source ([`TraceError::ParquetNotRead`]).
pub fn list(root: &Path) -> Result<Vec<PathBuf>, TraceError> {
    let meta = std::fs::metadata(root).map_err(|_| TraceError::Unreadable)?;
    if meta.is_file() && parquet(root) {
        return Err(TraceError::ParquetNotRead);
    }
    if meta.is_file() {
        return Ok(if readable(root) {
            vec![root.to_path_buf()]
        } else {
            Vec::new()
        });
    }
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let hidden = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with('.'));
            if hidden {
                continue;
            }
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() && depth < MAX_DEPTH {
                stack.push((path, depth + 1));
            } else if ft.is_file() && parquet(&path) {
                return Err(TraceError::ParquetNotRead);
            } else if ft.is_file() && readable(&path) {
                out.push(path);
                if out.len() > MAX_FILES {
                    return Err(TraceError::TooManyFiles);
                }
            }
        }
    }
    out.sort();
    Ok(out)
}

/// The file's bytes, gunzipped when it is gzip, or `None` past `cap`. Nothing past `cap + 1`
/// bytes is read, and a plain file past `cap` is not read at all.
fn capped_bytes(path: &Path, cap: u64) -> Option<Vec<u8>> {
    let file = std::fs::File::open(path).ok()?;
    let plain_len = file.metadata().ok()?.len();
    let mut file = BufReader::new(file);
    let gz = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("gz"))
        || file.fill_buf().ok()?.starts_with(&[0x1f, 0x8b]);
    let mut out = Vec::new();
    if gz {
        flate2::bufread::MultiGzDecoder::new(file)
            .take(cap + 1)
            .read_to_end(&mut out)
            .ok()?;
    } else {
        if plain_len > cap {
            return None;
        }
        file.take(cap + 1).read_to_end(&mut out).ok()?;
    }
    (out.len() as u64 <= cap).then_some(out)
}

/// The JSON documents in one file: a whole document (an array counts as its items), else one
/// per line, skipping lines that are not JSON.
pub fn documents(path: &Path, read: &mut Read) -> Vec<Value> {
    read.files += 1;
    let Some(bytes) = capped_bytes(path, MAX_FILE_BYTES) else {
        read.skipped_files += 1;
        return Vec::new();
    };
    if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
        return match v {
            Value::Array(items) => items,
            other => vec![other],
        };
    }
    let mut out = Vec::new();
    for line in bytes.split(|b| *b == b'\n') {
        let line = line.trim_ascii();
        if line.is_empty() {
            continue;
        }
        match serde_json::from_slice::<Value>(line) {
            Ok(v) => out.push(v),
            Err(_) => read.bad_lines += 1,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn reads_json_lines_arrays_and_gzip() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("AWSLogs/123/2026/11/20");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(
            dir.path().join("a.jsonl"),
            "{\"n\":1}\nnot json\n\n{\"n\":2}\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("b.json"), "[{\"n\":3},{\"n\":4}]").unwrap();
        std::fs::write(dir.path().join("notes.txt"), "{}").unwrap();
        std::fs::write(dir.path().join(".hidden.json"), "{}").unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"{\"n\":5}\n").unwrap();
        std::fs::write(nested.join("c.json.gz"), gz.finish().unwrap()).unwrap();

        let files = list(dir.path()).unwrap();
        assert_eq!(files.len(), 3);
        let mut read = Read::default();
        let ns: Vec<i64> = files
            .iter()
            .flat_map(|f| documents(f, &mut read))
            .filter_map(|v| v["n"].as_i64())
            .collect();
        let mut sorted = ns.clone();
        sorted.sort();
        assert_eq!(sorted, vec![1, 2, 3, 4, 5]);
        assert_eq!(read.bad_lines, 1);
        assert_eq!(read.files, 3);
        assert_eq!(list(&dir.path().join("b.json")).unwrap().len(), 1);
        assert!(list(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn a_folder_named_like_parquet_is_read_and_a_parquet_file_in_it_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("export.parquet");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("a.jsonl"), "{\"n\":1}\n").unwrap();
        assert_eq!(list(&folder).unwrap(), vec![folder.join("a.jsonl")]);
        std::fs::write(folder.join("b.parquet"), b"PAR1").unwrap();
        let refused = list(&folder).unwrap_err();
        assert_eq!(refused.code(), "PARQUET_NOT_READ");
        assert!(matches!(
            list(&folder.join("b.parquet")),
            Err(TraceError::ParquetNotRead)
        ));
    }

    #[test]
    fn a_file_past_the_cap_is_skipped_plain_or_gzipped() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("a.json");
        std::fs::write(&plain, "x".repeat(65)).unwrap();
        assert!(capped_bytes(&plain, 64).is_none());
        assert_eq!(capped_bytes(&plain, 65).unwrap().len(), 65);

        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all("y".repeat(65).as_bytes()).unwrap();
        let packed = dir.path().join("b.json.gz");
        std::fs::write(&packed, gz.finish().unwrap()).unwrap();
        assert!(capped_bytes(&packed, 64).is_none());
        assert_eq!(
            capped_bytes(&packed, 65).unwrap(),
            "y".repeat(65).as_bytes()
        );
    }
}
