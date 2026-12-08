//! A folder held open from the file system's root down, never through a link, and what is done
//! in it by name. A check of the path and a removal by the whole path again would follow a folder
//! swapped for a link in between; a name in a held folder is resolved in that folder only.
//!
//! On Unix each part is opened with `O_NOFOLLOW | O_DIRECTORY` relative to the one before, and
//! each step after it uses the last folder's descriptor (`unlinkat`, `renameat`, `openat`), so a
//! step reaches the folder held even when its path is renamed or swapped meanwhile. On Windows
//! each part is opened without share-delete and kept open, so no folder on the way can be renamed
//! or replaced while the held folder lives, and its steps use the path; nothing is held between
//! two `HeldDir`s. On both, a name inside the held folder can still be changed by anyone who can
//! write that folder: the audit folder must be writable only by the person running the audit.

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::path::{Component, Path, PathBuf};

/// What a name in a held folder is, never through a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    File,
    Dir,
    Link,
    Other,
}

/// A name's kind and size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub kind: Kind,
    pub len: u64,
}

/// Why a folder could not be held.
#[derive(Debug)]
pub enum Refused {
    /// This part of the path is a link.
    Link(PathBuf),
    Io(io::Error),
}

impl From<io::Error> for Refused {
    fn from(e: io::Error) -> Self {
        Refused::Io(e)
    }
}

impl From<Refused> for io::Error {
    fn from(r: Refused) -> Self {
        match r {
            Refused::Link(_) => io::Error::other("a link on the way"),
            Refused::Io(e) => e,
        }
    }
}

/// A folder held open; every name given to it is one part, looked up in it alone.
pub struct HeldDir {
    path: PathBuf,
    #[cfg(unix)]
    fd: std::os::fd::OwnedFd,
    #[cfg(windows)]
    held: Vec<std::sync::Arc<File>>,
}

fn one_part(name: &str) -> io::Result<&str> {
    let mut parts = Path::new(name).components();
    match (parts.next(), parts.next()) {
        (Some(Component::Normal(_)), None) if !name.contains(['/', '\\']) => Ok(name),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

impl HeldDir {
    /// Holds the folder at `path`, refusing a link at any part of it. A root-owned link directly
    /// under `/` (macOS's `/tmp`, `/var`) is the system's own and is followed.
    pub fn open(path: &Path) -> Result<HeldDir, Refused> {
        let absolute = std::path::absolute(path)?;
        let mut parts = absolute.components().peekable();
        let mut start = PathBuf::new();
        while let Some(c) = parts.peek() {
            match c {
                Component::Prefix(_) | Component::RootDir => {
                    start.push(c.as_os_str());
                    parts.next();
                }
                _ => break,
            }
        }
        let mut dir = HeldDir::root(start)?;
        for part in parts {
            match part {
                Component::Normal(name) => {
                    let name = name
                        .to_str()
                        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
                    dir = dir.step(name)?;
                }
                Component::CurDir => {}
                _ => return Err(io::Error::from(io::ErrorKind::InvalidInput).into()),
            }
        }
        Ok(dir)
    }

    /// Holds the folder at `path` as the caller named it, links on the way to it followed; every
    /// step below it refuses a link.
    pub fn open_as_named(path: &Path) -> Result<HeldDir, Refused> {
        HeldDir::root(std::path::absolute(path)?)
    }

    /// The folder's path as it was opened, for messages and for the caller's own names.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The folder `name` in this one, held, refused when it is a link.
    pub fn child(&self, name: &str) -> Result<HeldDir, Refused> {
        self.step(one_part(name)?)
    }

    /// What `name` is, never through a link; `None` when nothing is there.
    pub fn entry(&self, name: &str) -> io::Result<Option<Entry>> {
        let name = one_part(name)?;
        match self.lstat(name) {
            Ok(e) => Ok(Some(e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The names in this folder with what each is, sorted; names that are not UTF-8 are left out.
    pub fn names(&self) -> io::Result<Vec<(String, Kind)>> {
        let mut out = Vec::new();
        for name in self.raw_names()? {
            let Ok(name) = name.into_string() else {
                continue;
            };
            match self.lstat(&name) {
                Ok(e) => out.push((name, e.kind)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        out.sort();
        Ok(out)
    }

    /// Removes the file (or the link itself) `name`; `false` when nothing was there.
    pub fn remove_file(&self, name: &str) -> io::Result<bool> {
        let name = one_part(name)?;
        gone_is_false(self.unlink(name, false))
    }

    /// Removes the empty folder `name`; `false` when nothing was there.
    pub fn remove_dir(&self, name: &str) -> io::Result<bool> {
        let name = one_part(name)?;
        gone_is_false(self.unlink(name, true))
    }

    /// Removes `name` and everything under it, each folder held as it is emptied, so a link
    /// found on the way is removed itself and never followed; `false` when nothing was there.
    pub fn remove_dir_all(&self, name: &str) -> io::Result<bool> {
        let name = one_part(name)?;
        match self.step(name) {
            Ok(sub) => {
                for inner in sub.raw_names()? {
                    let inner = inner
                        .into_string()
                        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
                    sub.remove_dir_all(&inner)?;
                }
                // On Windows the folder's own handle, opened without share-delete, would refuse
                // its removal.
                drop(sub);
                gone_is_false(self.unlink(name, true))
            }
            Err(Refused::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            // A link, a file or anything else that is not a folder: the name itself goes.
            Err(_) => gone_is_false(self.unlink(name, false)),
        }
    }

    /// Renames `from` to `to`, both in this folder.
    pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let (from, to) = (one_part(from)?, one_part(to)?);
        self.rename_in(from, to)
    }

    /// Makes the folder `name` in this one.
    pub fn create_dir(&self, name: &str) -> io::Result<()> {
        let name = one_part(name)?;
        self.mkdir(name)
    }

    /// Creates the new file `name` for writing; anything there already, a link included, refuses.
    pub fn create_new(&self, name: &str) -> io::Result<File> {
        let name = one_part(name)?;
        self.create(name)
    }

    /// Creates the new file `name` for writing, readable and writable by its owner alone.
    #[cfg(unix)]
    pub fn create_new_owner_only(&self, name: &str) -> io::Result<File> {
        let name = one_part(name)?;
        self.create_mode(name, 0o600)
    }

    /// Opens the existing file `name` for writing; a link is refused, never followed.
    pub fn open_write(&self, name: &str) -> io::Result<File> {
        let name = one_part(name)?;
        self.open_existing(name)
    }

    /// Opens the existing file `name` for reading; a link is refused, never followed.
    pub fn open_read(&self, name: &str) -> io::Result<File> {
        let name = one_part(name)?;
        self.open_reading(name)
    }

    /// Gives the file `from` the second name `to`, both in this folder; refused when `to` exists.
    pub fn hard_link(&self, from: &str, to: &str) -> io::Result<()> {
        let (from, to) = (one_part(from)?, one_part(to)?);
        self.link_in(from, to)
    }

    /// Makes the folder's own entries (a rename or a removal in it) durable; on Windows it does
    /// nothing and `Ok` promises nothing, as NTFS journals its entries.
    pub fn sync_all(&self) -> io::Result<()> {
        self.sync()
    }
}

fn gone_is_false(done: io::Result<()>) -> io::Result<bool> {
    match done {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, RawMode};
    use rustix::io::Errno;
    use std::os::unix::ffi::OsStrExt as _;

    const DIR: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    fn kind(t: FileType) -> Kind {
        match t {
            FileType::RegularFile => Kind::File,
            FileType::Directory => Kind::Dir,
            FileType::Symlink => Kind::Link,
            _ => Kind::Other,
        }
    }

    impl HeldDir {
        pub(super) fn root(start: PathBuf) -> Result<HeldDir, Refused> {
            let fd = rustix::fs::open(
                &start,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(io::Error::from)?;
            Ok(HeldDir { path: start, fd })
        }

        pub(super) fn step(&self, name: &str) -> Result<HeldDir, Refused> {
            let path = self.path.join(name);
            match rustix::fs::openat(&self.fd, name, DIR, Mode::empty()) {
                Ok(fd) => Ok(HeldDir { path, fd }),
                Err(e) if e == Errno::LOOP || e == Errno::NOTDIR => {
                    let st = rustix::fs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW)
                        .map_err(io::Error::from)?;
                    if FileType::from_raw_mode(st.st_mode) != FileType::Symlink {
                        return Err(io::Error::from(e).into());
                    }
                    if st.st_uid != 0 || self.path != Path::new("/") {
                        return Err(Refused::Link(path));
                    }
                    let fd = rustix::fs::openat(
                        &self.fd,
                        name,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(io::Error::from)?;
                    Ok(HeldDir { path, fd })
                }
                Err(e) => Err(io::Error::from(e).into()),
            }
        }

        pub(super) fn lstat(&self, name: &str) -> io::Result<Entry> {
            let st = rustix::fs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW)?;
            Ok(Entry {
                kind: kind(FileType::from_raw_mode(st.st_mode)),
                len: u64::try_from(st.st_size).unwrap_or(0),
            })
        }

        pub(super) fn raw_names(&self) -> io::Result<Vec<OsString>> {
            let mut out = Vec::new();
            for entry in rustix::fs::Dir::read_from(&self.fd)? {
                let name = std::ffi::OsStr::from_bytes(entry?.file_name().to_bytes()).to_owned();
                if name != "." && name != ".." {
                    out.push(name);
                }
            }
            Ok(out)
        }

        pub(super) fn unlink(&self, name: &str, dir: bool) -> io::Result<()> {
            let flags = if dir {
                AtFlags::REMOVEDIR
            } else {
                AtFlags::empty()
            };
            Ok(rustix::fs::unlinkat(&self.fd, name, flags)?)
        }

        pub(super) fn rename_in(&self, from: &str, to: &str) -> io::Result<()> {
            Ok(rustix::fs::renameat(&self.fd, from, &self.fd, to)?)
        }

        pub(super) fn mkdir(&self, name: &str) -> io::Result<()> {
            Ok(rustix::fs::mkdirat(
                &self.fd,
                name,
                Mode::from_raw_mode(0o777),
            )?)
        }

        pub(super) fn create(&self, name: &str) -> io::Result<File> {
            self.create_mode(name, 0o666)
        }

        pub(super) fn create_mode(&self, name: &str, mode: RawMode) -> io::Result<File> {
            let fd = rustix::fs::openat(
                &self.fd,
                name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(mode),
            )?;
            Ok(File::from(fd))
        }

        pub(super) fn open_existing(&self, name: &str) -> io::Result<File> {
            // NONBLOCK so a FIFO with no reader fails instead of waiting; files ignore it.
            let fd = rustix::fs::openat(
                &self.fd,
                name,
                OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            Ok(File::from(fd))
        }

        pub(super) fn open_reading(&self, name: &str) -> io::Result<File> {
            let fd = rustix::fs::openat(
                &self.fd,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            Ok(File::from(fd))
        }

        pub(super) fn link_in(&self, from: &str, to: &str) -> io::Result<()> {
            Ok(rustix::fs::linkat(
                &self.fd,
                from,
                &self.fd,
                to,
                AtFlags::empty(),
            )?)
        }

        pub(super) fn sync(&self) -> io::Result<()> {
            Ok(rustix::fs::fsync(&self.fd)?)
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::sync::Arc;

    // Win32 values, written out so the engine needs no Windows crate.
    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

    /// Opens a folder itself, never what a reparse point names, with read access so the missing
    /// share-delete binds: while the handle is open nobody can rename or remove the folder.
    fn hold(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
    }

    fn kind(t: std::fs::FileType) -> Kind {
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

    impl HeldDir {
        pub(super) fn root(start: PathBuf) -> Result<HeldDir, Refused> {
            let file = hold(&start)?;
            Ok(HeldDir {
                path: start,
                held: vec![Arc::new(file)],
            })
        }

        pub(super) fn step(&self, name: &str) -> Result<HeldDir, Refused> {
            let path = self.path.join(name);
            let file = hold(&path)?;
            let t = file.metadata()?.file_type();
            if t.is_symlink() {
                return Err(Refused::Link(path));
            }
            if !t.is_dir() {
                return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
            }
            let mut held = self.held.clone();
            held.push(Arc::new(file));
            Ok(HeldDir { path, held })
        }

        pub(super) fn lstat(&self, name: &str) -> io::Result<Entry> {
            let m = std::fs::symlink_metadata(self.path.join(name))?;
            Ok(Entry {
                kind: kind(m.file_type()),
                len: m.len(),
            })
        }

        pub(super) fn raw_names(&self) -> io::Result<Vec<OsString>> {
            std::fs::read_dir(&self.path)?
                .map(|e| e.map(|e| e.file_name()))
                .collect()
        }

        pub(super) fn unlink(&self, name: &str, dir: bool) -> io::Result<()> {
            let path = self.path.join(name);
            if dir {
                std::fs::remove_dir(path)
            } else {
                std::fs::remove_file(path)
            }
        }

        pub(super) fn rename_in(&self, from: &str, to: &str) -> io::Result<()> {
            std::fs::rename(self.path.join(from), self.path.join(to))
        }

        pub(super) fn mkdir(&self, name: &str) -> io::Result<()> {
            std::fs::create_dir(self.path.join(name))
        }

        pub(super) fn create(&self, name: &str) -> io::Result<File> {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(self.path.join(name))
        }

        // A reparse point is opened itself, so the caller sees a link, not a file.
        pub(super) fn open_existing(&self, name: &str) -> io::Result<File> {
            OpenOptions::new()
                .write(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(self.path.join(name))
        }

        pub(super) fn open_reading(&self, name: &str) -> io::Result<File> {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(self.path.join(name))?;
            if file.metadata()?.file_type().is_symlink() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            Ok(file)
        }

        pub(super) fn link_in(&self, from: &str, to: &str) -> io::Result<()> {
            std::fs::hard_link(self.path.join(from), self.path.join(to))
        }

        // Windows cannot open a folder as a file to flush it; NTFS journals its entries.
        pub(super) fn sync(&self) -> io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn a_held_folder_removes_a_folder_full_of_files_and_folders() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("old");
        std::fs::create_dir_all(old.join("inner")).unwrap();
        std::fs::write(old.join("a.json"), b"a").unwrap();
        std::fs::write(old.join("inner").join("b.json"), b"b").unwrap();
        let held = HeldDir::open(dir.path()).unwrap();
        assert!(held.remove_dir_all("old").unwrap());
        assert!(std::fs::symlink_metadata(&old).is_err());
    }
}
