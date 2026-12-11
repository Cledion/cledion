//! Reading exported trace files from a folder the user picked: `.json`, `.jsonl`, `.ndjson`
//! and the same gzipped. A file holds one JSON document, an array of them, or one per line.
//! Nothing here is sent anywhere; the files are read once and only their redacted rows kept.
//!
//! A file is read by its bytes, not its name: gzip is told by its magic bytes (a file named
//! `.gz` that is not gzip is read as it is), a UTF-8 byte order mark is passed over, and UTF-16
//! with its byte order mark is read as text. A file that cannot be read is named, with why; a
//! link under the folder is counted and not followed, so nothing outside the folder is read.

use std::io::{BufRead as _, BufReader, Read as _};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::Value;

use crate::TraceError;

/// Folders deeper than this are not entered (an S3 sync nests by account, region and date, a
/// handful of levels); those passed over are counted ([`Read::too_deep`]).
const MAX_DEPTH: usize = 32;
/// More files than this in one import is refused, so a wrong folder does not run for hours.
pub const MAX_FILES: usize = 50_000;
/// One file larger than this, uncompressed, is not read, and refuses its source's read
/// ([`SkippedFile::too_large`]). Reading it as a stream would need the OpenTelemetry reader to
/// stop holding every document of a folder at once.
const MAX_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// What a folder held: documents in file order, and what could not be read.
#[derive(Debug, Default)]
pub struct Read {
    pub files: usize,
    pub skipped_files: usize,
    pub bad_lines: usize,
    /// Each file that could not be read, with why, in the order met.
    pub skipped: Vec<SkippedFile>,
    /// Links under the folder: counted, never followed.
    pub links: usize,
    /// Folders past the depth limit, not entered.
    pub too_deep: usize,
}

/// A file that could not be read, and why, in a fixed sentence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedFile {
    pub path: PathBuf,
    pub reason: String,
}

/// Why a zstd file is skipped: the collector's file exporter offers zstd alone, and no zstd
/// reader is in the kit yet.
const ZSTD_NOT_READ: &str =
    "zstd compression, which is not read yet: turn the collector's file exporter's compression off";

/// How the reason of a file past [`MAX_FILE_BYTES`] begins.
const TOO_LARGE: &str = "past the 512 MB one file may hold";

impl SkippedFile {
    /// Whether the file was skipped for its size, which refuses the whole read: the rest of a
    /// recording must not be stored as if it were all.
    pub fn too_large(&self) -> bool {
        self.reason.starts_with(TOO_LARGE)
    }
}

/// Why a file's bytes could not be read.
#[derive(Debug)]
enum Unread {
    /// Its size on disk, in bytes.
    TooLarge(u64),
    BrokenGzip,
    Zstd,
    Io(std::io::ErrorKind),
}

impl Unread {
    fn reason(&self) -> String {
        match self {
            Unread::TooLarge(on_disk) => format!(
                "{TOO_LARGE} uncompressed ({} MB on disk): split it, or have the collector's \
                 file exporter rotate its file",
                on_disk.div_ceil(1024 * 1024)
            ),
            Unread::BrokenGzip => "a broken gzip stream".to_string(),
            Unread::Zstd => ZSTD_NOT_READ.to_string(),
            Unread::Io(kind) => format!("cannot be read: {kind}"),
        }
    }
}

/// A file the reader looks at: `.json`, `.jsonl` or `.ndjson`, each also gzipped (`.gz`) or
/// zstd-compressed (`.zst`), and any other `.gz` file. Its bytes then say what it holds.
fn readable(p: &Path) -> bool {
    let name = p
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name.ends_with(".gz") {
        return true;
    }
    let name = name.strip_suffix(".zst").unwrap_or(&name);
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
    list_counted(root, &mut Read::default())
}

/// A path that cannot be read, named with why: it does not exist, or the system's reason.
fn unreadable(path: &Path, e: &std::io::Error) -> TraceError {
    TraceError::PathUnreadable(match e.kind() {
        std::io::ErrorKind::NotFound => format!("{} does not exist", path.display()),
        kind => format!("{} cannot be read: {kind}", path.display()),
    })
}

/// [`list`], counting in `read` the links under the folder, which are not followed, and naming
/// each subfolder that cannot be read among what was skipped. A source's path that does not
/// exist or cannot be read is refused, named with why.
pub fn list_counted(root: &Path, read: &mut Read) -> Result<Vec<PathBuf>, TraceError> {
    let meta = std::fs::metadata(root).map_err(|e| unreadable(root, &e))?;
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
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if dir == root => return Err(unreadable(root, &e)),
            Err(e) => {
                read.skipped.push(SkippedFile {
                    path: dir,
                    reason: format!("a folder that cannot be read: {}", e.kind()),
                });
                continue;
            }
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
            if ft.is_symlink() {
                read.links += 1;
            } else if ft.is_dir() && depth < MAX_DEPTH {
                stack.push((path, depth + 1));
            } else if ft.is_dir() {
                read.too_deep += 1;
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

/// The file's bytes, gunzipped when they are gzip, or `None` past `cap`. Nothing past `cap + 1`
/// bytes is read, and a plain file past `cap` is not read at all.
#[cfg(test)]
fn capped_bytes(path: &Path, cap: u64) -> Option<Vec<u8>> {
    read_capped(path, cap).ok()
}

/// The file's bytes, gunzipped when they are gzip, or why the file could not be read. Gzip and
/// zstd are told by their magic bytes alone; zstd is not read yet.
fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, Unread> {
    let io = |e: std::io::Error| Unread::Io(e.kind());
    let file = std::fs::File::open(path).map_err(io)?;
    let plain_len = file.metadata().map_err(io)?.len();
    let mut file = BufReader::new(file);
    let head = file.fill_buf().map_err(io)?;
    if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Err(Unread::Zstd);
    }
    let gz = head.starts_with(&[0x1f, 0x8b]);
    let mut out = Vec::new();
    if gz {
        flate2::bufread::MultiGzDecoder::new(file)
            .take(cap + 1)
            .read_to_end(&mut out)
            .map_err(|_| Unread::BrokenGzip)?;
    } else {
        if plain_len > cap {
            return Err(Unread::TooLarge(plain_len));
        }
        file.take(cap + 1).read_to_end(&mut out).map_err(io)?;
    }
    if out.len() as u64 > cap {
        return Err(Unread::TooLarge(plain_len));
    }
    Ok(out)
}

/// Text as UTF-8: a UTF-8 byte order mark passed over, UTF-16 with its byte order mark (little or
/// big endian) decoded, anything else as it is.
fn utf8(mut bytes: Vec<u8>) -> Vec<u8> {
    let little = match bytes.get(..3) {
        Some([0xef, 0xbb, 0xbf]) => {
            bytes.drain(..3);
            return bytes;
        }
        _ => match bytes.get(..2) {
            Some([0xff, 0xfe]) => true,
            Some([0xfe, 0xff]) => false,
            _ => return bytes,
        },
    };
    let units = bytes[2..].as_chunks::<2>().0.iter().map(|&pair| {
        if little {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        }
    });
    char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect::<String>()
        .into_bytes()
}

/// The memory a read holds for each byte of its files, uncompressed, at most as measured: every
/// document of a folder, then every row, is held before the store sees one. Calls of about 1 KB
/// needed 17 times their bytes, short calls with no content 20, long prompts 4: the estimate
/// takes the most, so the check refuses a read that would fit rather than let one run out.
pub const MEMORY_PER_BYTE: u64 = 20;

/// A file's size uncompressed: for gzip, the size its last four bytes record (below 4 GB, past
/// the cap anyway), or its size on disk when that is larger; else its size on disk.
pub fn uncompressed_size(path: &Path) -> u64 {
    use std::io::{Seek as _, SeekFrom};
    let on_disk = std::fs::metadata(path).map_or(0, |m| m.len());
    let recorded = || -> std::io::Result<u64> {
        let mut file = std::fs::File::open(path)?;
        let mut magic = [0u8; 2];
        file.read_exact(&mut magic)?;
        if magic != [0x1f, 0x8b] || on_disk < 18 {
            return Ok(0);
        }
        file.seek(SeekFrom::End(-4))?;
        let mut size = [0u8; 4];
        file.read_exact(&mut size)?;
        Ok(u64::from(u32::from_le_bytes(size)))
    };
    on_disk.max(recorded().unwrap_or(0))
}

/// The memory reading `paths` needs, estimated as [`MEMORY_PER_BYTE`] times their bytes. A file
/// past the cap is not read (it refuses the read, `FILE_TOO_LARGE`), so it is not counted.
pub fn memory_needed<'a>(paths: impl IntoIterator<Item = &'a Path>) -> u64 {
    paths
        .into_iter()
        .map(uncompressed_size)
        .filter(|bytes| *bytes <= MAX_FILE_BYTES)
        .fold(0u64, u64::saturating_add)
        .saturating_mul(MEMORY_PER_BYTE)
}

/// Refuses a read that needs more memory than is free, before it reads (`NOT_ENOUGH_MEMORY`);
/// with the free memory unknown, nothing is refused.
pub fn memory_check(needed: u64, available: Option<u64>) -> Result<(), TraceError> {
    match available {
        Some(available) if needed > available => {
            Err(TraceError::NotEnoughMemory { needed, available })
        }
        _ => Ok(()),
    }
}

/// An amount of memory as a person reads it: GB to one decimal, or whole MB below 1 GB.
pub(crate) fn amount(bytes: &u64) -> String {
    const MB: u64 = 1024 * 1024;
    const GB: u64 = 1024 * MB;
    if *bytes >= GB {
        format!("{:.1} GB", *bytes as f64 / GB as f64)
    } else {
        format!("{} MB", bytes.div_ceil(MB))
    }
}

/// The SHA-256 of a file's bytes as they are on disk, read a piece at a time (a read again
/// passes over a file whose hash, size and modified time are as its last read found them).
pub fn sha256_of(path: &Path) -> std::io::Result<String> {
    use sha2::{Digest as _, Sha256};
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut piece = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut piece)?;
        if n == 0 {
            return Ok(hex::encode(hasher.finalize()));
        }
        hasher.update(&piece[..n]);
    }
}

/// The JSON documents in one file: a whole document (an array counts as its items), else one
/// per line, skipping lines that are not JSON. A file that cannot be read is counted and named.
pub fn documents(path: &Path, read: &mut Read) -> Vec<Value> {
    read.files += 1;
    let bytes = match read_capped(path, MAX_FILE_BYTES) {
        Ok(bytes) => utf8(bytes),
        Err(why) => {
            read.skipped_files += 1;
            read.skipped.push(SkippedFile {
                path: path.to_path_buf(),
                reason: why.reason(),
            });
            return Vec::new();
        }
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

    /// A gzip file of any name ending `.gz` is read. A zstd file, the only compression the
    /// OpenTelemetry collector's file exporter offers, is listed and named as not read yet, not
    /// passed over as if the folder held no file. A folder past the depth limit is counted.
    #[test]
    fn a_bare_gz_is_read_and_a_zstd_file_or_a_folder_too_deep_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"{\"n\":1}\n").unwrap();
        std::fs::write(dir.path().join("traces-odd.gz"), gz.finish().unwrap()).unwrap();
        let zst = dir.path().join("traces.jsonl.zst");
        std::fs::write(&zst, [0x28, 0xb5, 0x2f, 0xfd, 0x24, 0x00]).unwrap();
        let mut deep = dir.path().to_path_buf();
        for i in 0..40 {
            deep.push(format!("d{i}"));
        }
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("deep.jsonl"), "{\"n\":2}\n").unwrap();

        let mut read = Read::default();
        let files = list_counted(dir.path(), &mut read).unwrap();
        assert_eq!(
            files,
            [dir.path().join("traces-odd.gz"), zst.clone()],
            "the folder 40 deep is not entered"
        );
        assert_eq!(read.too_deep, 1);
        let ns: Vec<i64> = files
            .iter()
            .flat_map(|f| documents(f, &mut read))
            .filter_map(|v| v["n"].as_i64())
            .collect();
        assert_eq!(ns, [1]);
        assert_eq!(read.skipped.len(), 1);
        assert_eq!(read.skipped[0].path, zst);
        assert!(
            read.skipped[0].reason.contains("zstd"),
            "{:?}",
            read.skipped
        );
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

    /// A file is read by its bytes, not its name: a UTF-8 byte order mark is passed over, UTF-16
    /// with its byte order mark is read, a file named `.gz` that is not gzip is read as it is, and
    /// a gzip file in another name is unpacked. A file that cannot be read is named, with why.
    #[test]
    fn a_file_is_read_by_its_bytes_and_one_that_cannot_be_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let mut bom = vec![0xef, 0xbb, 0xbf];
        bom.extend_from_slice(b"{\"n\":1}\n{\"n\":2}\n");
        std::fs::write(dir.path().join("a.jsonl"), bom).unwrap();
        let utf16 = |text: &str, little: bool| -> Vec<u8> {
            let mut out = if little {
                vec![0xff, 0xfe]
            } else {
                vec![0xfe, 0xff]
            };
            for unit in text.encode_utf16() {
                out.extend(if little {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                });
            }
            out
        };
        std::fs::write(dir.path().join("b.json"), utf16("{\"n\":3}", true)).unwrap();
        std::fs::write(dir.path().join("c.json"), utf16("[{\"n\":4}]", false)).unwrap();
        std::fs::write(dir.path().join("d.jsonl.gz"), "{\"n\":5}\n").unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"{\"n\":6}\n").unwrap();
        let packed = gz.finish().unwrap();
        std::fs::write(dir.path().join("e.jsonl"), &packed).unwrap();
        std::fs::write(dir.path().join("f.json.gz"), &packed[..packed.len() / 2]).unwrap();

        let mut read = Read::default();
        let mut ns: Vec<i64> = list(dir.path())
            .unwrap()
            .iter()
            .flat_map(|f| documents(f, &mut read))
            .filter_map(|v| v["n"].as_i64())
            .collect();
        ns.sort();
        assert_eq!(ns, [1, 2, 3, 4, 5, 6]);
        assert_eq!((read.files, read.skipped_files, read.bad_lines), (6, 1, 0));
        assert_eq!(
            read.skipped,
            [SkippedFile {
                path: dir.path().join("f.json.gz"),
                reason: "a broken gzip stream".into(),
            }]
        );
    }

    /// A source's path that does not exist, or that cannot be read, is refused naming the path
    /// and the reason, never as a folder with no files; a subfolder that cannot be read is named
    /// with its reason, as a skipped file is.
    #[cfg(unix)]
    #[test]
    fn a_path_that_cannot_be_read_is_named_with_why() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("traces");
        let e = list(&missing).unwrap_err();
        assert_eq!(e.code(), "UNREADABLE");
        assert_eq!(
            e.to_string(),
            format!("{} does not exist", missing.display())
        );

        let root = dir.path().join("root-only");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("a.jsonl"), "{}\n").unwrap();
        std::fs::write(root.join("sub/b.jsonl"), "{}\n").unwrap();
        let mode = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        mode(&root.join("sub"), 0o000);
        // As root, a folder of mode 0 still reads: nothing to show then.
        if std::fs::read_dir(root.join("sub")).is_err() {
            let mut read = Read::default();
            let files = list_counted(&root, &mut read).unwrap();
            assert_eq!(files, [root.join("a.jsonl")]);
            assert_eq!(
                read.skipped,
                [SkippedFile {
                    path: root.join("sub"),
                    reason: "a folder that cannot be read: permission denied".into(),
                }]
            );
            mode(&root, 0o000);
            let e = list(&root).unwrap_err();
            assert_eq!(e.code(), "UNREADABLE");
            assert_eq!(
                e.to_string(),
                format!("{} cannot be read: permission denied", root.display())
            );
            mode(&root, 0o755);
        }
        mode(&root.join("sub"), 0o755);
    }

    /// Links under the folder are not followed, so nothing outside it is read; they are counted.
    #[cfg(unix)]
    #[test]
    fn links_under_the_folder_are_counted_and_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("x.jsonl"), "{\"n\":1}\n").unwrap();
        let root = dir.path().join("traces");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("a.jsonl"), "{\"n\":2}\n").unwrap();
        std::os::unix::fs::symlink(outside.path().join("x.jsonl"), root.join("current.jsonl"))
            .unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("older")).unwrap();
        let mut read = Read::default();
        let files = list_counted(&root, &mut read).unwrap();
        assert_eq!(files, [root.join("a.jsonl")]);
        assert_eq!(read.links, 2);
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
