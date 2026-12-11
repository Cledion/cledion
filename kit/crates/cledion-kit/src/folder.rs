//! One audit folder: its layout, its lock, key and store, and how the tool writes.

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};

use cledion_engine::held::{self, HeldDir, Refused};
use cledion_engine::{Clock, Engine};
use zeroize::Zeroizing;

use crate::acl::{owner_only, protect};
use crate::config::{AuditConfig, CONFIG_FILE};
use crate::failure::{cannot_read, cannot_write, refused, usage, Failure, Outcome};
use crate::retry::{self, retried};

pub const KEY_FILE: &str = "key";
pub const KEY_ENV: &str = "CLEDION_AUDIT_KEY";
pub const STORE_FILE: &str = "store.db";
/// The store and the journals SQLite keeps beside it.
pub const STORE_FILES: [&str; 4] = [
    STORE_FILE,
    "store.db-wal",
    "store.db-shm",
    "store.db-journal",
];
pub const LOCK_FILE: &str = "audit.lock";
pub const RECORD_FILE: &str = "deletion-record.json";
/// `close`'s record while it runs: a second `close` finishes from it.
pub const CLOSING_FILE: &str = "deletion-record.partial.json";
pub const JOB_RECORD: &str = "measuring-job/deletion-record.json";
/// What the company keeps, and the measuring job's own deletion record.
pub const KEPT: [&str; 7] = [
    "cards",
    "testsets",
    "answers",
    "labels",
    "verdicts",
    "report",
    "measuring-job",
];
/// Folders the tool writes that are not kept.
pub const TEMPORARY: [&str; 5] = ["map", "drafts", "settle", "scan", "repos"];
/// The files of a predictions folder, which `answers import` keeps as checked.
pub const PREDICTIONS_FILES: [&str; 2] = ["predictions.json", "predictions.jsonl"];

/// An audit folder held by this process until it is dropped.
pub struct AuditDir {
    root: PathBuf,
    lock: Option<File>,
    /// When a write the system refuses for a moment is made again ([`retry::Rule::SYSTEM`]: on
    /// Windows, a file a scanner holds), and how it waits. A test gives its own.
    retry: retry::Rule,
}

/// What a walk found at a path; links are reported, never followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    File,
    Dir,
    Link,
    Other,
}

impl AuditDir {
    /// Holds the folder at `root`, which must have its `audit.toml` and no unfinished close.
    pub fn open(root: &Path) -> Outcome<AuditDir> {
        let folder = AuditDir::held(root)?;
        folder.checked()?;
        Ok(folder)
    }

    /// Holds the folder at `root`, which must have its `audit.toml`; nothing else is checked yet.
    /// A folder `close` finished has none, so no step reads what close removed.
    pub fn held(root: &Path) -> Outcome<AuditDir> {
        if !root.join(CONFIG_FILE).is_file() {
            return Err(not_an_audit_folder_at(root));
        }
        AuditDir::hold(root)
    }

    /// Refuses a held folder whose `audit.toml` is a link or whose close stopped part way.
    pub fn checked(&self) -> Outcome<()> {
        self.no_link(CONFIG_FILE)?;
        if present(&self.path(CLOSING_FILE))?.is_some() {
            return Err(refused(
                "close_unfinished",
                "close stopped part way: run cledion-audit close --yes again to finish it",
            ));
        }
        Ok(())
    }

    fn open_config(root: &Path) -> Outcome<AuditDir> {
        let folder = AuditDir::held(root)?;
        folder.no_link(CONFIG_FILE)?;
        Ok(folder)
    }

    /// Holds a folder `close` may finish: one with its `audit.toml` or `close`'s record, or
    /// with its final record and the lock a close that stopped before its cleanup left.
    pub fn open_closing(root: &Path) -> Outcome<AuditDir> {
        if root.join(CONFIG_FILE).is_file() {
            return AuditDir::open_config(root);
        }
        let sealing = root.join(RECORD_FILE).is_file() && present(&root.join(LOCK_FILE))?.is_some();
        if !root.join(CLOSING_FILE).is_file() && !sealing {
            return Err(not_an_audit_folder_at(root));
        }
        let folder = AuditDir::hold(root)?;
        folder.no_link(CLOSING_FILE)?;
        Ok(folder)
    }

    /// Holds `root` whether or not it is an audit folder yet (`init`).
    pub fn hold(root: &Path) -> Outcome<AuditDir> {
        let root = std::fs::canonicalize(root).map_err(|_| not_an_audit_folder())?;
        let folder = AuditDir {
            root,
            lock: None,
            retry: retry::Rule::SYSTEM,
        };
        folder.no_link(LOCK_FILE)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(folder.path(LOCK_FILE))
            .map_err(cannot_write("the folder's lock file"))?;
        set_private(&file);
        match file.try_lock() {
            Ok(()) => Ok(AuditDir {
                lock: Some(file),
                ..folder
            }),
            Err(std::fs::TryLockError::WouldBlock) => Err(refused(
                "audit_folder_busy",
                "another cledion-audit process holds this audit folder",
            )),
            Err(std::fs::TryLockError::Error(_)) => {
                Err(refused("lock_failed", "the folder's lock cannot be taken"))
            }
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    /// `path` as written in results: relative to the audit folder, with forward slashes.
    pub fn rel(&self, path: &Path) -> String {
        path.strip_prefix(&self.root)
            .unwrap_or(path)
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/")
    }

    pub fn map_json(&self) -> PathBuf {
        self.path("map/map.json")
    }

    pub fn map_html(&self) -> PathBuf {
        self.path("map/map.html")
    }

    pub fn draft(&self, slug: &str) -> PathBuf {
        self.path(&format!("drafts/{slug}.card.json"))
    }

    pub fn card(&self, slug: &str) -> PathBuf {
        self.path(&format!("cards/{slug}.json"))
    }

    pub fn testsets(&self, slug: &str) -> PathBuf {
        self.path(&format!("testsets/{slug}"))
    }

    pub fn answers(&self, slug: &str, labelling: &str) -> PathBuf {
        self.path(&format!("answers/{slug}/{labelling}"))
    }

    pub fn labels(&self, slug: &str, labelling: &str) -> PathBuf {
        self.path(&format!("labels/{slug}/{labelling}"))
    }

    pub fn verdicts(&self, slug: &str) -> PathBuf {
        self.path(&format!("verdicts/{slug}"))
    }

    pub fn exchange(&self, slug: &str, labelling: &str) -> PathBuf {
        self.path(&format!("verdicts/{slug}/exchange-{labelling}"))
    }

    pub fn settle_queue(&self, slug: &str, pass: &str) -> PathBuf {
        self.path(&format!("settle/{slug}-{pass}.json"))
    }

    pub fn config(&self) -> Outcome<AuditConfig> {
        AuditConfig::read(&self.root)
    }

    /// Lets the lock go before the folder's last files are removed (`close`).
    pub fn release(&mut self) {
        self.lock = None;
    }

    /// Refuses when `rel` in the folder is a link: the tool never goes through one.
    pub fn no_link(&self, rel: &str) -> Outcome<()> {
        match std::fs::symlink_metadata(self.path(rel)) {
            Ok(m) if m.file_type().is_symlink() => Err(link_refused(rel)),
            _ => Ok(()),
        }
    }

    /// Refuses when any part of `rel` below the folder is a link, not only its last.
    pub fn no_link_on_the_way(&self, rel: &str) -> Outcome<()> {
        let mut at = String::new();
        for part in rel.split('/') {
            if !at.is_empty() {
                at.push('/');
            }
            at.push_str(part);
            self.no_link(&at)?;
        }
        Ok(())
    }

    /// `dir` held open from the root down, never through a link, so what is removed or read in
    /// it is in the folder checked; `None` when it is not there.
    pub fn held_at(&self, dir: &Path) -> Outcome<Option<HeldDir>> {
        match HeldDir::open(dir) {
            Ok(held) => Ok(Some(held)),
            Err(Refused::Link(at)) => Err(link_refused(&self.rel(&at))),
            Err(Refused::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(Refused::Io(e)) => Err(cannot_read("a folder of the audit")(e)),
        }
    }

    /// The audit folder itself held open, never through a link, for what is done at its root.
    pub fn held_root(&self) -> Outcome<HeldDir> {
        self.held_at(&self.root)?.ok_or_else(not_an_audit_folder)
    }

    /// The store key: `CLEDION_AUDIT_KEY` when set, else the folder's `key` file.
    pub fn key(&self) -> Outcome<Zeroizing<String>> {
        if let Some(value) = std::env::var_os(KEY_ENV) {
            let value = Zeroizing::new(value.to_string_lossy().trim().to_string());
            return checked_key(value).ok_or_else(|| {
                usage(
                    "key_env_invalid",
                    "CLEDION_AUDIT_KEY is not 64 hex characters",
                )
            });
        }
        self.no_link(KEY_FILE)?;
        let path = self.path(KEY_FILE);
        if !path.is_file() {
            return Err(refused(
                "key_missing",
                "the audit folder has no key file and CLEDION_AUDIT_KEY is not set",
            ));
        }
        if !owner_only(&path) {
            return Err(refused(
                "key_permissions",
                "the key file can be reached by others: make it owner-only (chmod 600)",
            ));
        }
        let text =
            Zeroizing::new(std::fs::read_to_string(&path).map_err(cannot_read("the key file"))?);
        checked_key(Zeroizing::new(text.trim().to_string())).ok_or_else(|| {
            refused(
                "key_invalid",
                "the key file does not hold 64 hex characters",
            )
        })
    }

    /// The store, with the audit's name, privacy level, content setting and window.
    pub fn engine(&self, config: &AuditConfig) -> Outcome<Engine> {
        for file in STORE_FILES {
            self.no_link(file)?;
        }
        let key = self.key()?;
        let engine = Engine::open(
            &self.path(STORE_FILE),
            &key,
            cledion_engine::http_client()?,
            config.content.stored(),
        )?;
        for file in STORE_FILES {
            set_private_path(&self.path(file));
        }
        engine.ensure_workspace(&config.name)?;
        engine.set_privacy(config.privacy.level())?;
        let mut engine = engine
            .with_window(config.window_days)
            .with_available_memory(crate::memory::available());
        if let Some(end) = config.window_end()? {
            engine = engine.with_clock(Clock::Fixed(end));
        }
        Ok(engine)
    }

    /// `path` resolved in the audit folder (missing parts allowed), or `None` outside it.
    pub fn inside(&self, path: &Path) -> Option<PathBuf> {
        let absolute = std::path::absolute(path).ok()?;
        let mut existing = absolute.as_path();
        let mut rest = Vec::new();
        while std::fs::symlink_metadata(existing).is_err() {
            rest.push(existing.file_name()?.to_owned());
            existing = existing.parent()?;
        }
        let mut resolved = std::fs::canonicalize(existing).ok()?;
        for part in rest.iter().rev() {
            resolved.push(part);
        }
        resolved.starts_with(&self.root).then_some(resolved)
    }

    /// Makes the missing folders down to `dir` owner-only; existing ones keep their mode.
    pub fn make_dirs(&self, dir: &Path) -> Outcome<()> {
        let outside = || refused("outside_folder", "the path is outside the audit folder");
        let rel = dir.strip_prefix(&self.root).map_err(|_| outside())?;
        let mut at = self.root.clone();
        for part in rel.components() {
            let Component::Normal(name) = part else {
                return Err(outside());
            };
            at.push(name);
            match std::fs::symlink_metadata(&at) {
                Ok(m) if m.file_type().is_symlink() => return Err(link_refused(&self.rel(&at))),
                Ok(m) if m.is_dir() => {}
                Ok(_) => return Err(cannot_write("a folder")(io_other())),
                Err(_) => {
                    // Only Unix sets a mode; on Windows the folder takes what its parent passes.
                    #[cfg_attr(not(unix), allow(unused_mut))]
                    let mut builder = std::fs::DirBuilder::new();
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::DirBuilderExt as _;
                        builder.mode(0o700);
                    }
                    builder.create(&at).map_err(cannot_write("a folder"))?;
                }
            }
        }
        Ok(())
    }

    /// Writes `bytes` to `path` owner-only, through a new file renamed over it. A write the system
    /// refuses for a moment (on Windows, a file a scanner holds: OS error 5 or 32) is made again,
    /// whole, with a new temporary file, for about five seconds of waits in all (`retry`'s bound),
    /// the retries of each try's removals within them.
    // A failure leaves the old file whole, and a link at `path` is replaced, never written through.
    pub fn write(&self, path: &Path, bytes: &[u8], how: Write, what: &str) -> Outcome<()> {
        let parent = path
            .parent()
            .ok_or_else(|| cannot_write(what)(io_other()))?;
        self.make_dirs(parent)?;
        // Every step below is a name in this folder, held once, so a folder on the way swapped
        // for a link meanwhile is never followed. A folder it cannot open stops the write before
        // anything is made, with the old file whole.
        let dir = match HeldDir::open(parent) {
            Ok(dir) => dir,
            Err(Refused::Link(at)) => return Err(link_refused(&self.rel(&at))),
            Err(Refused::Io(e)) => return Err(cannot_write(what)(e)),
        };
        let exists = || refused("file_exists", format!("{} exists already", self.rel(path)));
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| cannot_write(what)(io_other()))?;
        if how == Write::New && dir.entry(name).map_err(cannot_write(what))?.is_some() {
            return Err(exists());
        }
        // One try: a new temporary file, written, then published; a try that fails takes its
        // temporary file away. A scanner holding the new file for a moment refuses the publishing
        // (Windows): the whole try is made again.
        let once = || -> std::io::Result<()> {
            let temp = temporary_name(name, &cledion_db::new_id());
            let written = (|| {
                #[cfg(unix)]
                let mut file = dir.create_new_owner_only(&temp)?;
                // No other handle opens the file until it is closed: one opened before its DACL
                // is replaced would keep the folder's grants and read the bytes written after.
                #[cfg(windows)]
                let mut file = {
                    use std::os::windows::fs::OpenOptionsExt as _;
                    let file = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .share_mode(0)
                        .open(dir.path().join(&temp))?;
                    // The new file inherits an existing folder's grants: replace them first.
                    protect(&dir.path().join(&temp))
                        .map_err(|_| std::io::Error::other(Stopped::NotProtected))?;
                    file
                };
                file.write_all(bytes)?;
                file.sync_all()?;
                drop(file);
                if how == Write::New {
                    publish_new(&dir, &temp, name)?;
                } else {
                    dir.rename(&temp, name)?;
                }
                // Published: the bytes are in place, and only the rename's durability is left to
                // the file system.
                let _ = dir.sync_all();
                Ok(())
            })();
            if written.is_err() {
                let _ = retried(|| dir.remove_file(&temp));
            }
            written
        };
        let written = self.retry.retried(once);
        written.map_err(|e| write_refused(e, how, what, exists))
    }

    /// Makes `dir` and everything under it owner-only (folders the engine wrote).
    pub fn make_private(&self, dir: &Path) -> Outcome<()> {
        for (path, kind) in walk(dir).map_err(cannot_read("a folder the tool wrote"))? {
            match kind {
                Kind::Link => return Err(link_refused(&self.rel(&path))),
                Kind::Dir => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt as _;
                        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                            .map_err(cannot_write("a folder's mode"))?;
                    }
                    // The engine wrote these with what the folder passes down; no mode to set.
                    #[cfg(windows)]
                    protect(&path).map_err(cannot_write("a folder's permissions"))?;
                }
                #[cfg(windows)]
                Kind::File => protect(&path).map_err(cannot_write("a file's permissions"))?,
                #[cfg(not(windows))]
                Kind::File => set_private_path(&path),
                Kind::Other => {}
            }
        }
        Ok(())
    }
}

/// A file a write or an export left when it stopped part way: never kept, never sent.
pub fn leftover(name: &str) -> bool {
    name.starts_with('.')
        && (name.ends_with(".tmp") || name.ends_with(".partial") || name.ends_with(".staging"))
}

/// The predictions files under `answers`, in the one layout `answers import` writes,
/// `<process>/<labelling id>/`, sorted, each with its size. Only those folders are listed, never
/// a leftover (which close removes) or a link; a file is taken by where it is, not by who wrote
/// it. Each folder is held as it is listed and each size read through it, so a folder swapped
/// for a link meanwhile is never followed; one child is held at a time, below its parent.
pub fn kept_predictions(answers: &Path) -> std::io::Result<Vec<(PathBuf, u64)>> {
    let mut out = Vec::new();
    let Some(answers) = folder_or_none(HeldDir::open(answers))? else {
        return Ok(out);
    };
    for process in folder_names(&answers, |name| !leftover(name))? {
        let Some(process) = folder_or_none(answers.child(&process))? else {
            continue;
        };
        for labelling in folder_names(&process, cledion_db::is_id)? {
            let Some(labelling) = folder_or_none(process.child(&labelling))? else {
                continue;
            };
            for name in PREDICTIONS_FILES {
                if let Some(e) = labelling.entry(name)? {
                    if e.kind == held::Kind::File {
                        out.push((labelling.path().join(name), e.len));
                    }
                }
            }
        }
    }
    Ok(out)
}

/// The held folder, or `None` when it is a link, missing or not a folder.
fn folder_or_none(opened: Result<HeldDir, Refused>) -> std::io::Result<Option<HeldDir>> {
    match opened {
        Ok(dir) => Ok(Some(dir)),
        Err(Refused::Link(_)) => Ok(None),
        Err(Refused::Io(e))
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::NotADirectory
                    | std::io::ErrorKind::InvalidInput
            ) =>
        {
            Ok(None)
        }
        Err(Refused::Io(e)) => Err(e),
    }
}

/// The names of the folders (never links) directly in `dir` that `keep` takes, sorted.
fn folder_names(dir: &HeldDir, keep: fn(&str) -> bool) -> std::io::Result<Vec<String>> {
    Ok(dir
        .names()?
        .into_iter()
        .filter(|(name, kind)| *kind == held::Kind::Dir && keep(name))
        .map(|(name, _)| name)
        .collect())
}

/// The refusal [`AuditDir::write`] gives for the error it stopped on: its own code where it has
/// one, `file_exists` (`exists`) when a new file's name is taken, else `write_failed` with the
/// system's error in its details, a new file published but its temporary name kept included.
fn write_refused(
    e: std::io::Error,
    how: Write,
    what: &str,
    exists: impl FnOnce() -> Failure,
) -> Failure {
    match e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Stopped>())
    {
        Some(Stopped::NotProtected) => refused(
            "owner_only_unavailable",
            format!("{what} could not be made owner-only, so it is not written"),
        ),
        Some(Stopped::HardLinksUnavailable) => refused(
            "hard_links_unavailable",
            format!(
                "{what} is not written: this file system has no hard links, so a new file \
                 cannot be published without the risk of replacing another"
            ),
        ),
        // The system's error, by its number, else its kind.
        Some(Stopped::Published(cause)) => cannot_write(what)(
            cause
                .raw_os_error()
                .map_or_else(|| cause.kind().into(), std::io::Error::from_raw_os_error),
        ),
        None if e.kind() == std::io::ErrorKind::AlreadyExists && how == Write::New => exists(),
        None => cannot_write(what)(e),
    }
}

/// The name [`AuditDir::write`] gives the new file it then publishes as `name`.
fn temporary_name(name: &str, id: &str) -> String {
    format!(".{name}.{id}.tmp")
}

/// Whether `found` is a name [`AuditDir::write`] makes for `name`, and no other file's.
pub fn is_temporary_name(found: &str, name: &str) -> bool {
    found
        .strip_prefix(&format!(".{name}."))
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(cledion_db::is_id)
}

/// Why [`AuditDir::write`] stopped, where that has a code of its own or must not be tried again.
#[derive(Debug)]
enum Stopped {
    /// The new file could not be made owner-only (Windows).
    #[cfg_attr(not(windows), allow(dead_code))]
    NotProtected,
    /// No hard link and no rename that never replaces (Unix).
    #[cfg_attr(windows, allow(dead_code))]
    HardLinksUnavailable,
    /// A new file was given its name, but its temporary name could not be taken away (on
    /// Windows, a scanner held the file past the bound): the system's error. Another try would
    /// find the name there and say the file exists.
    Published(std::io::Error),
}

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Stopped::NotProtected => f.write_str("not made owner-only"),
            Stopped::HardLinksUnavailable => f.write_str("no hard links"),
            Stopped::Published(e) => write!(f, "its temporary name stayed: {e}"),
        }
    }
}

impl std::error::Error for Stopped {}

/// How [`AuditDir::write`] treats a file that exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Write {
    New,
    Replace,
}

fn io_other() -> std::io::Error {
    std::io::ErrorKind::Other.into()
}

/// Publishes `temp` as `name`, both in `dir`, in one step that never replaces a file there: a
/// second name for it, which fails when `name` exists, then the temporary name removed.
fn publish_new(dir: &HeldDir, temp: &str, name: &str) -> std::io::Result<()> {
    published_new(dir.hard_link(temp, name), dir, temp, name, |t| {
        retried(|| dir.remove_file(t)).map(|_| ())
    })
}

/// The rest of [`publish_new`] once the link is tried; `remove` takes a name away, under the
/// write's rule.
fn published_new(
    linked: std::io::Result<()>,
    dir: &HeldDir,
    temp: &str,
    name: &str,
    remove: impl Fn(&str) -> std::io::Result<()>,
) -> std::io::Result<()> {
    match linked {
        Ok(()) => {
            if let Err(e) = remove(temp) {
                // Two names for one file (a key) must not outlive the write: the new one goes,
                // under the same rule. The write is not made again: its name may be there.
                let _ = remove(name);
                return Err(std::io::Error::other(Stopped::Published(e)));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
        // A move that never replaces; one a scanner refuses for a moment is made again with the
        // whole write ([`AuditDir::write`]).
        Err(_) => rename_new(dir, temp, name),
    }
}

/// A rename in `dir` that fails when `name` exists: Windows has one (`dir` holds every folder
/// on the way open, so the paths reach it); std has none on Unix, so it refuses.
fn rename_new(dir: &HeldDir, temp: &str, name: &str) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt as _;
        use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH};
        let wide = |p: &Path| -> Vec<u16> { p.as_os_str().encode_wide().chain(Some(0)).collect() };
        let (from, to) = (wide(&dir.path().join(temp)), wide(&dir.path().join(name)));
        // Without MOVEFILE_REPLACE_EXISTING the move fails when `name` exists.
        if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (dir, temp, name);
        Err(std::io::Error::other(Stopped::HardLinksUnavailable))
    }
}
/// Where a file is on its volume, and how many names it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    volume: u64,
    index: u64,
    pub links: u64,
}

impl FileId {
    pub fn same_file(&self, other: &FileId) -> bool {
        self.volume == other.volume && self.index == other.index
    }

    #[cfg(unix)]
    fn of(meta: &std::fs::Metadata) -> FileId {
        use std::os::unix::fs::MetadataExt as _;
        FileId {
            volume: meta.dev(),
            index: meta.ino(),
            links: meta.nlink(),
        }
    }
}

/// What `path` names, never through a link. Overwriting a file with more than one name would
/// reach its other names too; macOS has no protected_hardlinks, so this counts on every platform.
pub fn path_id(path: &Path) -> std::io::Result<FileId> {
    #[cfg(unix)]
    {
        Ok(FileId::of(&std::fs::symlink_metadata(path)?))
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        };
        let file = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        file_id(&file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

/// What an open file is, read from its handle.
pub fn file_id(file: &File) -> std::io::Result<FileId> {
    #[cfg(unix)]
    {
        Ok(FileId::of(&file.metadata()?))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle as _;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(FileId {
            volume: u64::from(info.dwVolumeSerialNumber),
            index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
            links: u64::from(info.nNumberOfLinks),
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

/// Opens `path`, checked as `checked`, and gives the file with what it is; `None` when the file
/// opened is another one, such as a link swapped in after the check.
pub fn open_as_checked(
    path: &Path,
    checked: FileId,
    options: &OpenOptions,
) -> std::io::Result<Option<(File, FileId)>> {
    let file = options.open(path)?;
    let opened = file_id(&file)?;
    Ok(opened.same_file(&checked).then_some((file, opened)))
}

/// A file that changed between the tool's check and its open.
pub fn swapped(shown: &str) -> Failure {
    refused(
        "link_in_path",
        format!(
            "{shown} changed between the check and the open: the tool goes through no link; \
             give the file itself"
        ),
    )
}

pub fn hard_link_refused(rel: &str) -> Failure {
    refused(
        "hard_link_in_folder",
        format!(
            "{rel} has another name (a hard link): close would overwrite that file too; put a \
             copy of its own there"
        ),
    )
}

/// What is at `path`, never through a link: `None` only when nothing is there. Any other error
/// is no proof of absence, so it refuses.
pub fn present(path: &Path) -> Outcome<Option<std::fs::Metadata>> {
    match std::fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(cannot_read("a file of the audit folder")(e)),
    }
}

fn not_an_audit_folder() -> Failure {
    usage(
        "not_an_audit_folder",
        "this folder has no audit.toml: run cledion-audit init first",
    )
}

/// [`not_an_audit_folder`] for `root`, whose message says so when `close` closed the audit there.
fn not_an_audit_folder_at(root: &Path) -> Failure {
    if root.join(RECORD_FILE).is_file() && !root.join(CLOSING_FILE).is_file() {
        return usage(
            "not_an_audit_folder",
            "this audit was closed: close deleted its store, its key and the clear copies of the \
             measuring job's answers; deletion-record.json says what it deleted and kept",
        );
    }
    not_an_audit_folder()
}

/// Refuses a path given to the tool (an import file, a source's path) with a link in any part,
/// as written. Only a root-owned link at the top of the file system, such as macOS's `/tmp`, is
/// the system's own.
pub fn no_link_in_path(path: &Path) -> Outcome<()> {
    let absolute = std::path::absolute(path).map_err(cannot_read("a path given"))?;
    let mut at = PathBuf::new();
    for part in absolute.components() {
        at.push(part);
        match std::fs::symlink_metadata(&at) {
            Ok(m) if m.file_type().is_symlink() && !system_link(&at, &m) => {
                return Err(refused(
                    "link_in_path",
                    format!(
                        "{} is a link: the tool reads nothing through one; give the path itself",
                        at.display()
                    ),
                ))
            }
            _ => {}
        }
    }
    Ok(())
}

fn system_link(at: &Path, meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        top_level_of_root(at, meta.uid())
    }
    #[cfg(not(unix))]
    {
        let _ = (at, meta);
        false
    }
}

/// Whether a link at `at` owned by `uid` is the system's own: root's, directly under `/`.
#[cfg(unix)]
fn top_level_of_root(at: &Path, uid: u32) -> bool {
    uid == 0 && at.parent() == Some(Path::new("/"))
}

pub fn link_refused(rel: &str) -> Failure {
    refused(
        "link_in_folder",
        format!("{rel} is a link: the tool never follows one; put the file or folder itself there"),
    )
}

fn checked_key(value: Zeroizing<String>) -> Option<Zeroizing<String>> {
    (value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())).then_some(value)
}

/// A new random store key, as 64 hex characters.
pub fn new_key() -> Zeroizing<String> {
    use rand::RngCore as _;
    let mut bytes = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(bytes.as_mut());
    Zeroizing::new(hex::encode(bytes.as_ref()))
}

/// Whether `text` is a store key: 64 hex characters.
pub fn is_key(text: &str) -> bool {
    checked_key(Zeroizing::new(text.trim().to_string())).is_some()
}

/// Creates the audit folder when absent and makes it owner-only (a mode, or a Windows DACL).
pub fn create_audit_dir(dir: &Path) -> std::io::Result<()> {
    if std::fs::symlink_metadata(dir).is_err() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder.create(dir)?;
    }
    protect(dir)
}

fn set_private(file: &File) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = file;
}

/// Makes a regular file owner-only through its open handle; a link or a missing file is skipped.
fn set_private_path(path: &Path) {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        if let Ok(file) = File::open(path) {
            set_private(&file);
        }
    }
}

/// Whether a path a record names stays in the audit folder as written: relative, with `/` alone
/// and no `..`. `Path::join` with an absolute path replaces the folder, `..` climbs out of it,
/// and a `\` would part the path on Windows where the link check does not look.
pub fn confined(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.contains('\\')
        && Path::new(rel)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

/// The size and SHA-256 (lowercase hex) of a file.
pub fn size_and_sha256(path: &Path) -> std::io::Result<(u64, String)> {
    size_and_sha256_of(File::open(path)?)
}

/// The size and SHA-256 (lowercase hex) of an open file, read from where it stands.
pub fn size_and_sha256_of(mut file: File) -> std::io::Result<(u64, String)> {
    use sha2::{Digest as _, Sha256};
    use std::io::Read as _;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut bytes = 0u64;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
        bytes += n as u64;
    }
    Ok((bytes, hex::encode(hasher.finalize())))
}

/// Everything under `dir` (itself first), sorted; links are reported, never followed.
pub fn walk(dir: &Path) -> std::io::Result<Vec<(PathBuf, Kind)>> {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = vec![(dir.to_path_buf(), kind_of(meta.file_type()))];
    let mut stack = if meta.is_dir() {
        vec![dir.to_path_buf()]
    } else {
        Vec::new()
    };
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d)? {
            let entry = entry?;
            let kind = kind_of(entry.file_type()?);
            if kind == Kind::Dir {
                stack.push(entry.path());
            }
            out.push((entry.path(), kind));
        }
    }
    out.sort();
    Ok(out)
}

fn kind_of(t: std::fs::FileType) -> Kind {
    if t.is_symlink() {
        Kind::Link
    } else if t.is_dir() {
        Kind::Dir
    } else if t.is_file() {
        Kind::File
    } else {
        Kind::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn audit_dir() -> (tempfile::TempDir, AuditDir) {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join(CONFIG_FILE), "").unwrap();
        let folder = AuditDir::open(tmp.path()).unwrap();
        (tmp, folder)
    }

    #[test]
    fn a_second_holder_of_one_folder_is_refused_until_the_first_lets_go() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join(CONFIG_FILE), "").unwrap();
        let first = AuditDir::open(tmp.path()).unwrap();
        let second = AuditDir::open(tmp.path()).err().unwrap();
        assert_eq!(second.code(), "audit_folder_busy");
        assert_eq!(second.exit(), 1);
        drop(first);
        assert!(AuditDir::open(tmp.path()).is_ok());
    }

    #[test]
    fn a_folder_without_its_settings_is_the_wrong_place() {
        let tmp = tempfile::tempdir().unwrap();
        let e = AuditDir::open(tmp.path()).err().unwrap();
        assert_eq!(e.code(), "not_an_audit_folder");
        assert_eq!(e.exit(), 2);
    }

    #[test]
    fn a_write_replaces_whole_files_and_new_refuses_one_that_exists() {
        let (_tmp, folder) = audit_dir();
        let file = folder.path("a/b/file.json");
        folder.write(&file, b"one", Write::New, "f").unwrap();
        folder.write(&file, b"two", Write::Replace, "f").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"two");
        let e = folder.write(&file, b"x", Write::New, "f").unwrap_err();
        assert_eq!(e.code(), "file_exists");
        let names: Vec<_> = std::fs::read_dir(folder.path("a/b")).unwrap().collect();
        assert_eq!(names.len(), 1, "no temporary file is left");
    }

    #[test]
    fn a_new_file_never_replaces_one_made_after_the_check() {
        let (_tmp, folder) = audit_dir();
        let temp = folder.path(".file.json.1.tmp");
        let path = folder.path("file.json");
        std::fs::write(&temp, "ours").unwrap();
        // Another writer made the file between write's check and its publishing.
        std::fs::write(&path, "theirs").unwrap();
        let dir = HeldDir::open(folder.root()).unwrap();
        let e = publish_new(&dir, ".file.json.1.tmp", "file.json").unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "theirs");

        std::fs::remove_file(&path).unwrap();
        publish_new(&dir, ".file.json.1.tmp", "file.json").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "ours");
        assert!(!temp.exists(), "only the file's own name is left");
    }

    #[test]
    fn a_temporary_name_that_cannot_be_removed_leaves_no_second_name() {
        let (_tmp, folder) = audit_dir();
        let temp = folder.path(".key.1.tmp");
        let path = folder.path("key");
        std::fs::write(&temp, "ours").unwrap();
        let linked = std::fs::hard_link(&temp, &path);
        let dir = HeldDir::open(folder.root()).unwrap();
        // The temporary name is refused; `remove` takes the new name away as it would.
        let refused = |n: &str| -> std::io::Result<()> {
            if n == ".key.1.tmp" {
                Err(std::io::ErrorKind::PermissionDenied.into())
            } else {
                dir.remove_file(n).map(|_| ())
            }
        };
        assert!(published_new(linked, &dir, ".key.1.tmp", "key", refused).is_err());
        assert!(
            !path.exists(),
            "the write fails and leaves no file with two names"
        );
        assert_eq!(path_id(&temp).unwrap().links, 1);
    }

    #[cfg(not(windows))]
    #[test]
    fn without_hard_links_a_new_file_is_refused_never_renamed_over_another() {
        let (_tmp, folder) = audit_dir();
        let temp = folder.path(".file.json.1.tmp");
        let path = folder.path("file.json");
        std::fs::write(&temp, "ours").unwrap();
        let no_links = Err(std::io::ErrorKind::Unsupported.into());
        let dir = HeldDir::open(folder.root()).unwrap();
        let e = published_new(no_links, &dir, ".file.json.1.tmp", "file.json", |t| {
            dir.remove_file(t).map(|_| ())
        })
        .unwrap_err();
        assert!(e.get_ref().is_some_and(|i| i.is::<Stopped>()), "{e}");
        assert!(!path.exists());
    }

    // Without a hard link, Windows publishes by MoveFileExW without MOVEFILE_REPLACE_EXISTING.
    #[cfg(windows)]
    #[test]
    fn without_hard_links_a_new_file_is_moved_only_where_none_is() {
        let (_tmp, folder) = audit_dir();
        let temp = folder.path(".file.json.1.tmp");
        let path = folder.path("file.json");
        std::fs::write(&temp, "ours").unwrap();
        std::fs::write(&path, "theirs").unwrap();
        let no_links = || -> std::io::Result<()> { Err(std::io::ErrorKind::Unsupported.into()) };
        let dir = HeldDir::open(folder.root()).unwrap();
        let e = published_new(no_links(), &dir, ".file.json.1.tmp", "file.json", |t| {
            dir.remove_file(t).map(|_| ())
        })
        .unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists, "{e}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "theirs");

        std::fs::remove_file(&path).unwrap();
        published_new(no_links(), &dir, ".file.json.1.tmp", "file.json", |t| {
            dir.remove_file(t).map(|_| ())
        })
        .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "ours");
        assert!(!temp.exists(), "only the file's own name is left");
    }

    #[cfg(windows)]
    #[test]
    fn made_private_folders_and_files_read_back_owner_only() {
        let (_tmp, folder) = audit_dir();
        let dir = folder.path("testsets/p");
        std::fs::create_dir_all(dir.join("cases")).unwrap();
        let file = dir.join("cases").join("a.jsonl");
        std::fs::write(&file, "{}").unwrap();
        assert!(
            !owner_only(&file),
            "it starts with what the temporary folder passes down"
        );
        folder.make_private(&dir).unwrap();
        for p in [dir.clone(), dir.join("cases"), file] {
            assert!(owner_only(&p), "{}", p.display());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_or_another_file_swapped_in_after_the_check_is_not_opened_as_checked() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("verdict.json");
        let other = tmp.path().join("other.json");
        std::fs::write(&path, "checked").unwrap();
        std::fs::write(&other, "theirs").unwrap();
        let mut read = OpenOptions::new();
        read.read(true);
        let checked = path_id(&path).unwrap();
        assert!(open_as_checked(&path, checked, &read).unwrap().is_some());

        // The checked file keeps its place on the volume, so no new file can take it.
        std::fs::rename(&path, tmp.path().join("kept.json")).unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(open_as_checked(&path, checked, &read).unwrap().is_none());

        std::fs::remove_file(&path).unwrap();
        std::fs::copy(&other, &path).unwrap();
        assert!(open_as_checked(&path, checked, &read).unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn only_roots_links_at_the_top_of_the_file_system_are_the_systems_own() {
        assert!(top_level_of_root(Path::new("/tmp"), 0));
        assert!(top_level_of_root(Path::new("/var"), 0));
        assert!(!top_level_of_root(Path::new("/tmp"), 1000));
        assert!(!top_level_of_root(Path::new("/home/a/linked"), 0));
        assert!(!top_level_of_root(Path::new("/srv/audits/linked"), 0));
    }

    #[cfg(unix)]
    thread_local! {
        /// The waits a test's rule made, and their time.
        static WAITS: std::cell::Cell<(u32, std::time::Duration)> =
            const { std::cell::Cell::new((0, std::time::Duration::ZERO)) };
        /// A folder the test's rule makes writable again at its wait of that number.
        static LET_GO: std::cell::RefCell<Option<(PathBuf, u32)>> =
            const { std::cell::RefCell::new(None) };
    }

    /// The test's wait: counted, no time spent, and the held folder let go when its turn comes.
    #[cfg(unix)]
    fn counted_wait(d: std::time::Duration) {
        use std::os::unix::fs::PermissionsExt as _;
        let (n, total) = WAITS.with(std::cell::Cell::get);
        WAITS.with(|w| w.set((n + 1, total + d)));
        LET_GO.with(|l| {
            if let Some((dir, at)) = l.borrow().as_ref() {
                if n + 1 == *at {
                    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
                }
            }
        });
    }

    /// A write the system refuses for a moment, as Windows refuses one while a scanner holds a
    /// file just written (5 or 32), is made again, whole, until it goes through, or the bound
    /// passes and it is refused with `write_failed`, the error's number and kind in its details.
    /// A folder that takes no new file (13) stands in for the scanner here, through the folder's
    /// own rule, as the system's rule takes 5 and 32 only on Windows.
    #[cfg(unix)]
    #[test]
    fn a_record_write_refused_for_a_moment_is_made_again_whole_until_its_bound() {
        use std::os::unix::fs::PermissionsExt as _;
        let (_tmp, mut folder) = audit_dir();
        let dir = folder.path("held");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::write(dir.join("probe"), "").is_ok() {
            // Run as root: a mode does not keep it out, so there is nothing to show.
            return;
        }
        folder.retry = crate::retry::Rule {
            held: |e| e.raw_os_error() == Some(13),
            wait: counted_wait,
        };
        LET_GO.with(|l| *l.borrow_mut() = Some((dir.clone(), 2)));
        let record = dir.join("deletion-record.json");
        folder
            .write(&record, b"{\"n\":1}", Write::New, "the deletion record")
            .unwrap();
        assert_eq!(WAITS.with(std::cell::Cell::get).0, 2);
        assert_eq!(std::fs::read(&record).unwrap(), b"{\"n\":1}");
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            1,
            "no temporary file is left"
        );

        // Refused past the bound: given up, with the error's number and kind.
        std::fs::remove_file(&record).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        LET_GO.with(|l| *l.borrow_mut() = None);
        WAITS.with(|w| w.set((0, std::time::Duration::ZERO)));
        let e = folder
            .write(&record, b"{}", Write::New, "the deletion record")
            .unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(e.code(), "write_failed");
        assert_eq!(
            e.details(),
            Some(serde_json::json!({"os_error": 13, "kind": "permission_denied"}))
        );
        let waited = WAITS.with(std::cell::Cell::get).1;
        assert!(
            waited >= std::time::Duration::from_millis(4_500)
                && waited <= std::time::Duration::from_millis(5_500),
            "{waited:?}"
        );
    }

    /// A new file published under its name whose temporary name cannot be taken away (on Windows,
    /// a scanner holds the file: 32) is not written again whole, as another try would find its
    /// own first name there and say the file exists. The new name goes as the temporary one does,
    /// under the same rule, and the error given back is not one a retry takes for a moment's.
    #[test]
    fn a_new_file_published_whose_temporary_name_stays_is_not_made_again() {
        let (_tmp, folder) = audit_dir();
        let at = folder.path("held");
        std::fs::create_dir(&at).unwrap();
        std::fs::write(at.join(".r.json.tmp"), b"{}").unwrap();
        std::fs::hard_link(at.join(".r.json.tmp"), at.join("r.json")).unwrap();
        let dir = HeldDir::open(&at).ok().unwrap();
        let asked = std::cell::RefCell::new(Vec::new());
        let e = published_new(Ok(()), &dir, ".r.json.tmp", "r.json", |n| {
            asked.borrow_mut().push(n.to_string());
            Err(std::io::Error::from_raw_os_error(32))
        })
        .unwrap_err();
        assert_eq!(
            *asked.borrow(),
            [".r.json.tmp", "r.json"],
            "the new name is taken away under the same rule"
        );
        assert_eq!(
            e.raw_os_error(),
            None,
            "a retry would take {e} for a moment's, and make the write again whole"
        );
        assert!(e.to_string().contains("os error 32"), "{e}");
        // The write refuses with write_failed and the system's error, never file_exists.
        let refusal = write_refused(e, Write::New, "the deletion record", || {
            refused("file_exists", "the deletion record exists already")
        });
        assert_eq!(refusal.code(), "write_failed", "{refusal}");
        assert_eq!(
            refusal.details().map(|d| d["os_error"].clone()),
            Some(serde_json::json!(32))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_the_write_cannot_open_stops_it_before_the_old_file_is_replaced() {
        use std::os::unix::fs::PermissionsExt as _;
        let (_tmp, folder) = audit_dir();
        let file = folder.path("settle/q.json");
        folder.write(&file, b"old", Write::New, "f").unwrap();
        let settle = folder.path("settle");
        // Write and search, but no read: a file can be made and renamed there, not the folder
        // opened.
        std::fs::set_permissions(&settle, std::fs::Permissions::from_mode(0o300)).unwrap();
        if std::fs::File::open(&settle).is_ok() {
            // Run as root: a mode does not keep it out, so there is nothing to show.
            std::fs::set_permissions(&settle, std::fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let e = folder.write(&file, b"new", Write::Replace, "f");
        std::fs::set_permissions(&settle, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(e.unwrap_err().code(), "write_failed");
        assert_eq!(
            std::fs::read(&file).unwrap(),
            b"old",
            "a failed write leaves it whole"
        );
        assert_eq!(std::fs::read_dir(&settle).unwrap().count(), 1);
    }

    #[test]
    fn a_path_outside_the_folder_is_not_inside() {
        let (tmp, folder) = audit_dir();
        assert!(folder.inside(&tmp.path().join("settle/q.json")).is_some());
        assert!(folder
            .inside(&tmp.path().join("../elsewhere.json"))
            .is_none());
        assert!(folder.inside(Path::new("/")).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn written_files_and_made_folders_are_owner_only_and_existing_folders_keep_their_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let (_tmp, folder) = audit_dir();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        std::fs::create_dir(folder.path("shared")).unwrap();
        std::fs::set_permissions(
            folder.path("shared"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let file = folder.path("shared/new/file.json");
        folder.write(&file, b"{}", Write::New, "f").unwrap();
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(&folder.path("shared/new")), 0o700);
        assert_eq!(
            mode(&folder.path("shared")),
            0o755,
            "an existing folder is left"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_write_never_goes_through_a_link() {
        let (_tmp, folder) = audit_dir();
        let outside = tempfile::tempdir().unwrap();
        let victim = outside.path().join("victim.txt");
        std::fs::write(&victim, "theirs").unwrap();
        std::os::unix::fs::symlink(&victim, folder.path("map.json")).unwrap();
        folder
            .write(&folder.path("map.json"), b"ours", Write::Replace, "f")
            .unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "theirs");
        assert!(!std::fs::symlink_metadata(folder.path("map.json"))
            .unwrap()
            .file_type()
            .is_symlink());

        std::os::unix::fs::symlink(outside.path(), folder.path("drafts")).unwrap();
        let e = folder
            .write(&folder.path("drafts/x.json"), b"x", Write::Replace, "f")
            .unwrap_err();
        assert_eq!(e.code(), "link_in_folder");
        assert!(!outside.path().join("x.json").exists());
    }

    // A junction needs no elevated right to make, and std's file type reads it as a link.
    #[cfg(windows)]
    #[test]
    fn a_write_never_goes_through_a_junction() {
        let (tmp, folder) = audit_dir();
        let outside = tempfile::tempdir().unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(tmp.path().join("drafts"))
            .arg(outside.path())
            .output()
            .unwrap();
        assert!(
            made.status.success(),
            "{}",
            String::from_utf8_lossy(&made.stderr)
        );
        let e = folder
            .write(&folder.path("drafts/x.json"), b"x", Write::Replace, "f")
            .unwrap_err();
        assert_eq!(e.code(), "link_in_folder");
        assert!(!outside.path().join("x.json").exists());
        assert!(matches!(
            HeldDir::open(&folder.path("drafts")),
            Err(Refused::Link(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_key_is_refused_before_it_is_read() {
        if std::env::var_os(KEY_ENV).is_some() {
            return;
        }
        let (_tmp, folder) = audit_dir();
        let outside = tempfile::tempdir().unwrap();
        let key = outside.path().join("key");
        std::fs::write(&key, "ab".repeat(32)).unwrap();
        std::os::unix::fs::symlink(&key, folder.path(KEY_FILE)).unwrap();
        assert_eq!(folder.key().unwrap_err().code(), "link_in_folder");
    }

    #[test]
    fn a_walk_reports_what_it_cannot_follow() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("a/b")).unwrap();
        std::fs::write(tmp.path().join("a/b/f"), "x").unwrap();
        let found = walk(&tmp.path().join("a")).unwrap();
        let kinds: Vec<Kind> = found.iter().map(|(_, k)| *k).collect();
        assert_eq!(kinds, [Kind::Dir, Kind::Dir, Kind::File]);
        assert!(walk(&tmp.path().join("missing")).unwrap().is_empty());
    }

    #[test]
    fn a_new_key_is_64_hex_characters_and_never_the_same() {
        let (a, b) = (new_key(), new_key());
        assert!(is_key(&a));
        assert_ne!(*a, *b);
    }
}

#[cfg(all(test, unix))]
mod race_tests {
    use super::*;
    use crate::race::{run_for, Race, RACE};

    fn temporary(name: &str) -> bool {
        name.ends_with(".tmp")
    }

    #[test]
    fn a_folder_swapped_for_a_link_during_a_write_leaves_the_outside_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("audit");
        std::fs::create_dir_all(root.join("drafts")).unwrap();
        std::fs::write(root.join(CONFIG_FILE), "").unwrap();
        let folder = AuditDir::open(&root).unwrap();
        let drafts = folder.path("drafts");
        let file = drafts.join("x.card.json");
        let race = Race::start(&drafts, &tmp.path().join("outside"), Some(temporary));
        let mut gone = 0;
        let calls = run_for(RACE, || {
            race.paused(|| {
                let _ = std::fs::remove_file(&file);
            });
            let _ = folder.write(&file, b"{}", Write::New, "a draft");
            gone += race.gone();
        });
        let (swaps, lost) = race.end();
        assert!(swaps > 0 && calls > 0);
        assert_eq!(
            gone, 0,
            "temporary files outside the audit removed ({calls} writes, {swaps} swaps): {lost:?}"
        );
    }
}
