//! Where tiles live: a trait over store paths, a POSIX directory behind it,
//! and an in-memory store for tests and single-process use.
//!
//! Paths are `/`-separated and relative to the store root. A write lands
//! whole or not at all: the POSIX store writes a temporary file under the
//! root's `.tmp`, syncs it, renames it over the path and syncs the
//! directory, as Tessera's POSIX storage does. A directory created for that
//! path is synced with every parent up to the first directory that already
//! existed, so a crash cannot drop the new directory and what was written in
//! it. `create_new` links the temporary file at the path instead, which
//! fails when something is there, so the root must be on a file system with
//! hard links.
//!
//! On Unix every component below the root is opened from the directory that
//! holds it, and a symbolic link is not followed: a link under the root
//! cannot name a file outside it.
//! The root path the caller passed may still be a link.

use std::collections::BTreeMap;
use std::fs;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::layout::TURN;
use crate::turn::{wait_for, FileTurn, SharedStore, StoreTurn};

#[cfg(unix)]
use rustix::fs::{
    fstat, fsync, linkat, mkdirat, open, openat, renameat, statat, unlinkat, AtFlags, Dir,
    FileType, Mode, OFlags, RawMode,
};
#[cfg(unix)]
use rustix::io::Errno;
#[cfg(unix)]
use std::ffi::{CStr, CString};
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::Read;
#[cfg(unix)]
use std::os::fd::OwnedFd;

/// Byte storage keyed by store path.
pub trait TileStore {
    /// The bytes at `path`, or nothing when there is no such file.
    fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>>;
    /// Writes `bytes` at `path`, whole or not at all, replacing what is there.
    fn put(&self, path: &str, bytes: &[u8]) -> io::Result<()>;
    /// Writes `bytes` at `path`, whole or not at all, only when nothing is
    /// there; `false` when something is.
    fn create_new(&self, path: &str, bytes: &[u8]) -> io::Result<bool>;
    /// Removes `path`; `false` when there was nothing to remove.
    fn delete(&self, path: &str) -> io::Result<bool>;
    /// Moves `from` to `to`, replacing what is at `to`.
    fn rename(&self, from: &str, to: &str) -> io::Result<()>;
    /// Every file path under `prefix` (a directory path without a trailing
    /// slash, or the empty string for the whole store), sorted.
    fn list(&self, prefix: &str) -> io::Result<Vec<String>>;
    /// Whether anything is stored at `path`.
    fn exists(&self, path: &str) -> io::Result<bool> {
        Ok(self.get(path)?.is_some())
    }
}

impl<T: TileStore + ?Sized> TileStore for &T {
    fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        (**self).get(path)
    }
    fn put(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        (**self).put(path, bytes)
    }
    fn create_new(&self, path: &str, bytes: &[u8]) -> io::Result<bool> {
        (**self).create_new(path, bytes)
    }
    fn delete(&self, path: &str) -> io::Result<bool> {
        (**self).delete(path)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        (**self).rename(from, to)
    }
    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        (**self).list(prefix)
    }
    fn exists(&self, path: &str) -> io::Result<bool> {
        (**self).exists(path)
    }
}

impl<T: TileStore + ?Sized> TileStore for Arc<T> {
    fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        (**self).get(path)
    }
    fn put(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        (**self).put(path, bytes)
    }
    fn create_new(&self, path: &str, bytes: &[u8]) -> io::Result<bool> {
        (**self).create_new(path, bytes)
    }
    fn delete(&self, path: &str) -> io::Result<bool> {
        (**self).delete(path)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        (**self).rename(from, to)
    }
    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        (**self).list(prefix)
    }
    fn exists(&self, path: &str) -> io::Result<bool> {
        (**self).exists(path)
    }
}

/// Numbers for temporary file names, drawn by every `PosixStore` in the
/// process, so that two handles on one root never pick the same name.
static TEMP_NUMBER: AtomicU64 = AtomicU64::new(0);

/// A directory. Every path is resolved under the root; `..`, absolute paths
/// and empty elements are refused.
///
/// On Unix a parent symbolic link is refused.
/// `get` and `exists` refuse a final link.
/// `put`, `delete` and `rename` act on that link without following it.
#[derive(Debug, Clone)]
pub struct PosixStore {
    root: PathBuf,
}

impl PosixStore {
    /// A store rooted at `root`, created when absent.
    pub fn open(root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = root.into();
        ensure_dir(&root)?;
        #[cfg(unix)]
        {
            let store = Self { root };
            let dir = store.root_fd()?;
            ensure(&dir, &[c".tmp".to_owned()]).map_err(|error| link_error(".tmp", error))?;
            Ok(store)
        }
        #[cfg(not(unix))]
        {
            ensure_dir(&root.join(".tmp"))?;
            Ok(Self { root })
        }
    }

    /// The directory the store lives in.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[cfg(not(unix))]
    fn resolve_file(&self, path: &str) -> io::Result<PathBuf> {
        if path.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "store path is empty",
            ));
        }
        self.resolve(path)
    }

    #[cfg(not(unix))]
    fn resolve(&self, path: &str) -> io::Result<PathBuf> {
        if path.is_empty() {
            return Ok(self.root.clone());
        }
        let relative = Path::new(path);
        if relative
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("store path {path:?} leaves the store"),
            ));
        }
        Ok(self.root.join(relative))
    }

    #[cfg(unix)]
    fn parts(path: &str) -> io::Result<Vec<CString>> {
        if path.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "store path is empty",
            ));
        }
        let relative = Path::new(path);
        if relative
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("store path {path:?} leaves the store"),
            ));
        }
        let mut out = Vec::new();
        for component in relative.components() {
            let Component::Normal(name) = component else {
                continue;
            };
            let text = name.to_str().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("store path {path:?} leaves the store"),
                )
            })?;
            let name = CString::new(text).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("store path {path:?} leaves the store"),
                )
            })?;
            out.push(name);
        }
        if out.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "store path is empty",
            ));
        }
        Ok(out)
    }

    #[cfg(unix)]
    fn root_fd(&self) -> io::Result<OwnedFd> {
        open(
            &self.root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)
    }

    /// A new file under `.tmp` holding `bytes`, synced. It is named after the
    /// process id and a number from `TEMP_NUMBER`; a name that is taken, as
    /// by an earlier process with the same id, is passed over rather than
    /// truncated. A write that fails removes the file.
    #[cfg(all(unix, test))]
    fn write_temp(&self, bytes: &[u8]) -> io::Result<PathBuf> {
        let root = self.root_fd()?;
        let tmp = open_dir(&root, c".tmp")?;
        let name = fresh_temp(&tmp, bytes)?;
        let text = name
            .to_str()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "temporary name"))?;
        Ok(self.root.join(".tmp").join(text))
    }

    /// A new file under `.tmp` holding `bytes`, synced. It is named after the
    /// process id and a number from `TEMP_NUMBER`; a name that is taken, as
    /// by an earlier process with the same id, is passed over rather than
    /// truncated. A write that fails removes the file.
    #[cfg(not(unix))]
    fn write_temp(&self, bytes: &[u8]) -> io::Result<PathBuf> {
        loop {
            let n = TEMP_NUMBER.fetch_add(1, Ordering::Relaxed);
            let name = format!("{}-{n}", std::process::id());
            let temp = self.root.join(".tmp").join(name);
            let mut file = match OpenOptions::new().write(true).create_new(true).open(&temp) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            };
            if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
                drop(file);
                let _ = fs::remove_file(&temp);
                return Err(e);
            }
            return Ok(temp);
        }
    }

    /// Makes the names in `dir` durable: one that was added, moved or removed
    /// there stays so after a crash of the machine. A name in a directory that
    /// was not synced may be gone, and a directory that is gone takes what
    /// was created inside it with it.
    pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // Windows opens a directory only with this flag, and flushes it
            // only through a handle that may write to it.
            const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
            OpenOptions::new()
                .write(true)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(dir)?
                .sync_all()
        }
        #[cfg(not(windows))]
        {
            fs::File::open(dir)?.sync_all()
        }
    }

    #[cfg(not(unix))]
    fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) -> io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                Self::walk(&path, root, out)?;
            } else {
                let relative = path.strip_prefix(root).map_err(io::Error::other)?;
                let text = relative
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push(text);
            }
        }
        Ok(())
    }
}

/// A directory tree. [`ensure_dir`] asks only whether a directory is there,
/// creates one level, and syncs one directory.
trait DirSync {
    fn is_dir(&self, path: &Path) -> io::Result<bool>;
    fn create_dir(&self, path: &Path) -> io::Result<()>;
    fn sync_dir(&self, path: &Path) -> io::Result<()>;
}

struct OsDirs;

impl DirSync for OsDirs {
    fn is_dir(&self, path: &Path) -> io::Result<bool> {
        match fs::metadata(path) {
            Ok(meta) if meta.is_dir() => Ok(true),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a directory", path.display()),
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn create_dir(&self, path: &Path) -> io::Result<()> {
        match fs::create_dir(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => match fs::metadata(path) {
                Ok(meta) if meta.is_dir() => Ok(()),
                Ok(_) => Err(e),
                Err(err) => Err(err),
            },
            Err(e) => Err(e),
        }
    }

    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        PosixStore::sync_dir(path)
    }
}

/// Creates `dir` and every missing parent. Each new directory is synced, and
/// so is every parent up through the first directory that already existed, so
/// a crash cannot drop a new directory whose own sync is not enough to keep
/// its name in the parent.
pub(crate) fn ensure_dir(dir: &Path) -> io::Result<()> {
    ensure_dir_in(dir, &OsDirs)
}

fn ensure_dir_in(dir: &Path, dirs: &impl DirSync) -> io::Result<()> {
    if dir.as_os_str().is_empty() || dirs.is_dir(dir)? {
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut cursor = dir.to_path_buf();
    let existing = loop {
        let parent = match cursor.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        };
        if parent == cursor {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cannot create {}", dir.display()),
            ));
        }
        missing.push(cursor);
        if dirs.is_dir(&parent)? {
            break parent;
        }
        cursor = parent;
    };
    for path in missing.iter().rev() {
        dirs.create_dir(path)?;
    }
    // The deepest directory first, then each parent, and last the directory
    // that already existed: a sync makes the names in that directory durable,
    // which is how the child just created stays after a crash.
    for path in &missing {
        dirs.sync_dir(path)?;
    }
    dirs.sync_dir(&existing)
}

#[cfg(unix)]
fn open_dir(dir: &OwnedFd, name: &CStr) -> io::Result<OwnedFd> {
    // `O_DIRECTORY` with `O_NOFOLLOW` reports `ENOTDIR` for a link, which
    // hides the link. Open the name, then require a directory.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = openat(dir, name, flags, Mode::empty()).map_err(io::Error::from)?;
    let meta = fstat(&fd).map_err(io::Error::from)?;
    if FileType::from_raw_mode(meta.st_mode) != FileType::Directory {
        return Err(io::Error::from_raw_os_error(Errno::NOTDIR.raw_os_error()));
    }
    Ok(fd)
}

#[cfg(unix)]
fn descend(root: &OwnedFd, names: &[CString]) -> io::Result<OwnedFd> {
    let mut dir = root.try_clone()?;
    for name in names {
        dir = open_dir(&dir, name)?;
    }
    Ok(dir)
}

#[cfg(unix)]
fn ensure(root: &OwnedFd, names: &[CString]) -> io::Result<OwnedFd> {
    let mut dir = root.try_clone()?;
    let mut chain: Vec<OwnedFd> = Vec::new();
    for name in names {
        match open_dir(&dir, name) {
            Ok(child) => {
                dir = child;
                if !chain.is_empty() {
                    chain.push(dir.try_clone()?);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if chain.is_empty() {
                    chain.push(dir.try_clone()?);
                }
                match mkdirat(&dir, name, Mode::from(0o777 as RawMode)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(error) => return Err(io::Error::from(error)),
                }
                dir = open_dir(&dir, name)?;
                chain.push(dir.try_clone()?);
            }
            Err(error) => return Err(error),
        }
    }
    // The deepest directory first, then each parent, and last the directory
    // that already existed: a sync makes the names in that directory durable,
    // which is how the child just created stays after a crash.
    for held in chain.iter().rev() {
        fsync(held).map_err(io::Error::from)?;
    }
    Ok(dir)
}

#[cfg(unix)]
fn fresh_temp(tmp: &OwnedFd, bytes: &[u8]) -> io::Result<CString> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    loop {
        let n = TEMP_NUMBER.fetch_add(1, Ordering::Relaxed);
        let name = CString::new(format!("{}-{n}", std::process::id()))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "temporary name"))?;
        match openat(tmp, &name, flags, Mode::from(0o666 as RawMode)) {
            Ok(fd) => {
                let mut file = File::from(fd);
                if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = unlinkat(tmp, &name, AtFlags::empty());
                    return Err(error);
                }
                return Ok(name);
            }
            Err(Errno::EXIST) => continue,
            Err(error) => return Err(io::Error::from(error)),
        }
    }
}

/// What a look at a name from a directory found: nothing when another writer
/// removed it after the names in the directory were read.
#[cfg(unix)]
fn unless_gone<T>(found: io::Result<T>) -> io::Result<Option<T>> {
    match found {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        found => found.map(Some),
    }
}

/// Every file below `dir`, with `prefix` before its path.
#[cfg(unix)]
fn walk(dir: &OwnedFd, prefix: &str, out: &mut Vec<String>) -> io::Result<()> {
    let mut names = Vec::new();
    for entry in Dir::read_from(dir).map_err(io::Error::from)? {
        let entry = entry.map_err(io::Error::from)?;
        let name = entry.file_name();
        if name.to_bytes() != b"." && name.to_bytes() != b".." {
            names.push(name.to_owned());
        }
    }
    #[cfg(test)]
    crate::meanwhile::reached(crate::meanwhile::Place::Names);
    for name in names {
        let text = name.to_string_lossy().into_owned();
        let path = if prefix.is_empty() {
            text
        } else {
            format!("{prefix}/{text}")
        };
        let listed = statat(dir, name.as_c_str(), AtFlags::SYMLINK_NOFOLLOW);
        let Some(listed) = unless_gone(listed.map_err(io::Error::from))? else {
            continue;
        };
        if FileType::from_raw_mode(listed.st_mode) == FileType::Directory {
            if let Some(child) = unless_gone(open_dir(dir, name.as_c_str()))? {
                walk(&child, &path, out)?;
            }
        } else {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(unix)]
fn link_error(path: &str, error: io::Error) -> io::Error {
    // `ELOOP` is the kernel's report that `O_NOFOLLOW` stopped on a link.
    if error.raw_os_error() == Some(Errno::LOOP.raw_os_error()) {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("store path {path:?} is a symbolic link"),
        )
    } else {
        error
    }
}

#[cfg(unix)]
impl TileStore for PosixStore {
    fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        self.read_at(path).map_err(|error| link_error(path, error))
    }

    fn put(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        self.put_at(path, bytes)
            .map_err(|error| link_error(path, error))
    }

    fn create_new(&self, path: &str, bytes: &[u8]) -> io::Result<bool> {
        self.create_at(path, bytes)
            .map_err(|error| link_error(path, error))
    }

    fn delete(&self, path: &str) -> io::Result<bool> {
        self.delete_at(path)
            .map_err(|error| link_error(path, error))
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.rename_at(from, to)
    }

    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        self.list_at(prefix)
            .map_err(|error| link_error(prefix, error))
    }

    fn exists(&self, path: &str) -> io::Result<bool> {
        self.exists_at(path)
            .map_err(|error| link_error(path, error))
    }
}

#[cfg(unix)]
impl PosixStore {
    fn split(path: &str) -> io::Result<(Vec<CString>, CString)> {
        let mut parts = Self::parts(path)?;
        let name = parts
            .pop()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "store path is empty"))?;
        Ok((parts, name))
    }

    fn read_at(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        let (parents, name) = Self::split(path)?;
        let root = self.root_fd()?;
        let parent = match descend(&root, &parents) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let fd = match openat(&parent, &name, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(io::Error::from(error)),
        };
        let meta = fstat(&fd).map_err(io::Error::from)?;
        let kind = FileType::from_raw_mode(meta.st_mode);
        if kind == FileType::Directory {
            return Err(io::Error::from_raw_os_error(Errno::ISDIR.raw_os_error()));
        }
        if kind != FileType::RegularFile {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("store path {path:?} is not a regular file"),
            ));
        }
        let mut file = File::from(fd);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(Some(bytes))
    }

    fn put_at(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        let (parents, name) = Self::split(path)?;
        let root = self.root_fd()?;
        let parent = ensure(&root, &parents)?;
        let tmp = open_dir(&root, c".tmp")?;
        let temp = fresh_temp(&tmp, bytes)?;
        if let Err(error) = renameat(&tmp, &temp, &parent, &name) {
            let _ = unlinkat(&tmp, &temp, AtFlags::empty());
            return Err(io::Error::from(error));
        }
        fsync(&parent).map_err(io::Error::from)
    }

    fn create_at(&self, path: &str, bytes: &[u8]) -> io::Result<bool> {
        let (parents, name) = Self::split(path)?;
        let root = self.root_fd()?;
        let parent = ensure(&root, &parents)?;
        let tmp = open_dir(&root, c".tmp")?;
        let temp = fresh_temp(&tmp, bytes)?;
        let linked = linkat(&tmp, &temp, &parent, &name, AtFlags::empty());
        // The bytes are at the path or nowhere; the temporary name goes
        // either way, and failing to remove it leaves only a stray file.
        let _ = unlinkat(&tmp, &temp, AtFlags::empty());
        match linked {
            Ok(()) => {
                fsync(&parent).map_err(io::Error::from)?;
                Ok(true)
            }
            Err(Errno::EXIST) => Ok(false),
            Err(error) => Err(io::Error::from(error)),
        }
    }

    fn delete_at(&self, path: &str) -> io::Result<bool> {
        let (parents, name) = Self::split(path)?;
        let root = self.root_fd()?;
        let parent = match descend(&root, &parents) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        match unlinkat(&parent, &name, AtFlags::empty()) {
            Ok(()) => {
                fsync(&parent).map_err(io::Error::from)?;
                Ok(true)
            }
            Err(Errno::NOENT) => Ok(false),
            Err(error) => Err(io::Error::from(error)),
        }
    }

    fn rename_at(&self, from: &str, to: &str) -> io::Result<()> {
        let (from_parents, from_name) = Self::split(from)?;
        let (to_parents, to_name) = Self::split(to)?;
        let root = self.root_fd()?;
        let from_dir = descend(&root, &from_parents).map_err(|error| link_error(from, error))?;
        let to_dir = ensure(&root, &to_parents).map_err(|error| link_error(to, error))?;
        renameat(&from_dir, &from_name, &to_dir, &to_name)
            .map_err(io::Error::from)
            .map_err(|error| link_error(to, error))?;
        fsync(&to_dir).map_err(io::Error::from)?;
        if from_parents != to_parents {
            fsync(&from_dir).map_err(io::Error::from)?;
        }
        Ok(())
    }

    fn list_at(&self, prefix: &str) -> io::Result<Vec<String>> {
        let root = self.root_fd()?;
        let dir = if prefix.is_empty() {
            root
        } else {
            match descend(&root, &Self::parts(prefix)?) {
                Ok(dir) => dir,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(error) if error.kind() == io::ErrorKind::NotADirectory => return Ok(Vec::new()),
                Err(error) => return Err(error),
            }
        };
        let mut out = Vec::new();
        walk(&dir, prefix, &mut out)?;
        if prefix.is_empty() {
            out.retain(|path| !path.starts_with(".tmp/"));
        }
        out.sort();
        Ok(out)
    }

    fn exists_at(&self, path: &str) -> io::Result<bool> {
        let (parents, name) = Self::split(path)?;
        let root = self.root_fd()?;
        let parent = match descend(&root, &parents) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        match statat(&parent, &name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(meta) => {
                let kind = FileType::from_raw_mode(meta.st_mode);
                if kind == FileType::Symlink {
                    return Err(io::Error::from_raw_os_error(Errno::LOOP.raw_os_error()));
                }
                Ok(kind == FileType::RegularFile)
            }
            Err(Errno::NOENT) => Ok(false),
            Err(error) => Err(io::Error::from(error)),
        }
    }
}

#[cfg(not(unix))]
impl TileStore for PosixStore {
    fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        match fs::read(self.resolve_file(path)?) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn put(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        let target = self.resolve_file(path)?;
        let parent = target
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent"))?;
        ensure_dir(parent)?;
        let temp = self.write_temp(bytes)?;
        if let Err(e) = fs::rename(&temp, &target) {
            let _ = fs::remove_file(&temp);
            return Err(e);
        }
        Self::sync_dir(parent)
    }

    fn create_new(&self, path: &str, bytes: &[u8]) -> io::Result<bool> {
        let target = self.resolve_file(path)?;
        let parent = target
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent"))?;
        ensure_dir(parent)?;
        let temp = self.write_temp(bytes)?;
        let linked = fs::hard_link(&temp, &target);
        // The bytes are at the path or nowhere; the temporary name goes
        // either way, and failing to remove it leaves only a stray file.
        let _ = fs::remove_file(&temp);
        match linked {
            Ok(()) => {
                Self::sync_dir(parent)?;
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn delete(&self, path: &str) -> io::Result<bool> {
        let target = self.resolve_file(path)?;
        match fs::remove_file(&target) {
            Ok(()) => {
                if let Some(parent) = target.parent() {
                    Self::sync_dir(parent)?;
                }
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let source = self.resolve_file(from)?;
        let target = self.resolve_file(to)?;
        if let Some(parent) = target.parent() {
            ensure_dir(parent)?;
        }
        fs::rename(&source, &target)?;
        if let Some(parent) = target.parent() {
            Self::sync_dir(parent)?;
        }
        if let Some(parent) = source.parent() {
            Self::sync_dir(parent)?;
        }
        Ok(())
    }

    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        let dir = self.resolve(prefix)?;
        let mut out = Vec::new();
        match fs::metadata(&dir) {
            Ok(meta) if meta.is_dir() => Self::walk(&dir, &self.root, &mut out)?,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        if prefix.is_empty() {
            out.retain(|p| !p.starts_with(".tmp/"));
        }
        out.sort();
        Ok(out)
    }

    fn exists(&self, path: &str) -> io::Result<bool> {
        Ok(self.resolve_file(path)?.is_file())
    }
}

/// A turn is a kernel lock on [`TURN`] under the root.
impl SharedStore for PosixStore {
    fn turn(&self, wait: Duration) -> io::Result<StoreTurn> {
        #[cfg(unix)]
        {
            let root = self.root_fd()?;
            let Some((state_name, turn_name)) = TURN.split_once('/') else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "turn path"));
            };
            let state_c = CString::new(state_name)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "turn path"))?;
            let turn_c = CString::new(turn_name)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "turn path"))?;
            let next_c = CString::new(format!("{turn_name}.next"))
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "turn path"))?;
            let state = ensure(&root, std::slice::from_ref(&state_c))
                .map_err(|error| link_error(state_name, error))?;
            let held = fstat(&state).map_err(io::Error::from)?;
            let named = statat(&root, &state_c, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|error| link_error(state_name, io::Error::from(error)))?;
            if held.st_ino != named.st_ino || held.st_dev != named.st_dev {
                return Err(io::Error::new(io::ErrorKind::Interrupted, ".state changed"));
            }
            if FileType::from_raw_mode(named.st_mode) != FileType::Directory {
                return Err(link_error(
                    state_name,
                    io::Error::from_raw_os_error(Errno::LOOP.raw_os_error()),
                ));
            }
            let turn = FileTurn::take_at(&state, &turn_c, &next_c, wait)?;
            let now = statat(&root, &state_c, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|error| link_error(state_name, io::Error::from(error)))?;
            if held.st_ino != now.st_ino || held.st_dev != now.st_dev {
                return Err(io::Error::new(io::ErrorKind::Interrupted, ".state changed"));
            }
            Ok(turn.into())
        }
        #[cfg(not(unix))]
        {
            let path = self.resolve_file(TURN)?;
            if let Some(parent) = path.parent() {
                ensure_dir(parent)?;
            }
            Ok(FileTurn::take(&path, wait)?.into())
        }
    }
}

/// Files in memory. Clones share the same files, so a writer and a reader can
/// hold one store.
#[derive(Debug, Clone, Default)]
pub struct MemoryStore {
    files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    turn: Arc<AtomicBool>,
    next: Arc<AtomicBool>,
}

impl MemoryStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_files(&self) -> io::Result<std::sync::MutexGuard<'_, BTreeMap<String, Vec<u8>>>> {
        self.files
            .lock()
            .map_err(|_| io::Error::other("memory store mutex poisoned"))
    }

    /// Bytes stored, over every file.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.files
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(Vec::len)
            .sum()
    }

    /// Bytes stored under `prefix`.
    #[must_use]
    pub fn bytes_under(&self, prefix: &str) -> usize {
        self.files
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(k, _)| under(k, prefix))
            .map(|(_, v)| v.len())
            .sum()
    }
}

fn under(path: &str, prefix: &str) -> bool {
    prefix.is_empty()
        || path
            .strip_prefix(prefix)
            .is_some_and(|r| r.starts_with('/'))
}

impl TileStore for MemoryStore {
    fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        Ok(self.lock_files()?.get(path).cloned())
    }

    fn put(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        self.lock_files()?.insert(path.to_string(), bytes.to_vec());
        Ok(())
    }

    fn create_new(&self, path: &str, bytes: &[u8]) -> io::Result<bool> {
        let mut files = self.lock_files()?;
        if files.contains_key(path) {
            return Ok(false);
        }
        files.insert(path.to_string(), bytes.to_vec());
        Ok(true)
    }

    fn delete(&self, path: &str) -> io::Result<bool> {
        Ok(self.lock_files()?.remove(path).is_some())
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let mut files = self.lock_files()?;
        let bytes = files
            .remove(from)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, from.to_string()))?;
        files.insert(to.to_string(), bytes);
        Ok(())
    }

    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        Ok(self
            .lock_files()?
            .keys()
            .filter(|k| under(k, prefix))
            .cloned()
            .collect())
    }
}

/// Turns are between the clones of one store, which live in one process.
impl SharedStore for MemoryStore {
    fn turn(&self, wait: Duration) -> io::Result<StoreTurn> {
        let turn = wait_for(
            "the store",
            wait,
            || Ok(Taken::try_take(&self.next)),
            || Ok(Taken::try_take(&self.turn)),
        )?;
        Ok(StoreTurn::new("memory", turn))
    }
}

/// The turn at a [`MemoryStore`] or the place next in line, given back on
/// drop.
struct Taken(Arc<AtomicBool>);

impl Taken {
    fn try_take(flag: &Arc<AtomicBool>) -> Option<Self> {
        let taken = flag.swap(true, Ordering::Acquire);
        (!taken).then(|| Self(Arc::clone(flag)))
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::ffi::{OsStr, OsString};

    use super::*;
    #[cfg(unix)]
    use crate::meanwhile::{self, Place};

    #[test]
    fn two_handles_on_one_root_never_share_a_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let a = PosixStore::open(dir.path()).unwrap();
        let b = PosixStore::open(dir.path()).unwrap();
        let from_a = a.write_temp(b"from a").unwrap();
        let from_b = b.write_temp(b"from b").unwrap();
        assert_ne!(from_a, from_b);
        assert_eq!(fs::read(&from_a).unwrap(), b"from a");
        assert_eq!(fs::read(&from_b).unwrap(), b"from b");
    }

    #[test]
    fn a_temporary_name_already_taken_is_passed_over() {
        let dir = tempfile::tempdir().unwrap();
        let store = PosixStore::open(dir.path()).unwrap();
        let next = TEMP_NUMBER.load(Ordering::Relaxed);
        let taken: Vec<PathBuf> = (next..next + 3)
            .map(|n| {
                dir.path()
                    .join(".tmp")
                    .join(format!("{}-{n}", std::process::id()))
            })
            .collect();
        for path in &taken {
            fs::write(path, b"left behind").unwrap();
        }
        let temp = store.write_temp(b"new").unwrap();
        assert!(!taken.contains(&temp));
        assert_eq!(fs::read(&temp).unwrap(), b"new");
        for path in &taken {
            assert_eq!(fs::read(path).unwrap(), b"left behind");
        }
    }

    /// Names a crash may still see. A name is durable only after its parent
    /// directory is synced; a crash drops every other name, and a directory
    /// whose own name was dropped takes the names inside it with it.
    struct CrashFs {
        root: PathBuf,
        durable: RefCell<BTreeMap<PathBuf, BTreeSet<OsString>>>,
        pending: RefCell<BTreeMap<PathBuf, BTreeSet<OsString>>>,
        synced: RefCell<Vec<PathBuf>>,
    }

    impl CrashFs {
        fn new(root: &str) -> Self {
            let root = PathBuf::from(root);
            let fs = Self {
                root: root.clone(),
                durable: RefCell::new(BTreeMap::new()),
                pending: RefCell::new(BTreeMap::new()),
                synced: RefCell::new(Vec::new()),
            };
            fs.durable
                .borrow_mut()
                .insert(root.clone(), BTreeSet::new());
            fs.pending.borrow_mut().insert(root, BTreeSet::new());
            fs
        }

        fn linked(&self, parent: &Path, name: &OsStr) -> bool {
            let durable = self.durable.borrow();
            let pending = self.pending.borrow();
            durable.get(parent).is_some_and(|s| s.contains(name))
                || pending.get(parent).is_some_and(|s| s.contains(name))
        }

        fn crash(&self) {
            for names in self.pending.borrow_mut().values_mut() {
                names.clear();
            }
        }

        fn has_durable_file(&self, path: &Path) -> bool {
            let Some(parent) = path.parent() else {
                return false;
            };
            let Some(name) = path.file_name() else {
                return false;
            };
            self.is_dir(parent).unwrap_or(false)
                && self
                    .durable
                    .borrow()
                    .get(parent)
                    .is_some_and(|s| s.contains(name))
        }
    }

    impl DirSync for CrashFs {
        fn is_dir(&self, path: &Path) -> io::Result<bool> {
            if path == self.root {
                return Ok(true);
            }
            if !path.starts_with(&self.root) {
                return Ok(false);
            }
            let mut cursor = path.to_path_buf();
            while cursor != self.root {
                let Some(parent) = cursor.parent() else {
                    return Ok(false);
                };
                let Some(name) = cursor.file_name() else {
                    return Ok(false);
                };
                if !self.linked(parent, name) {
                    return Ok(false);
                }
                let parent = parent.to_path_buf();
                let is_node = self.durable.borrow().contains_key(&cursor)
                    || self.pending.borrow().contains_key(&cursor);
                if !is_node {
                    return Ok(false);
                }
                cursor = parent;
            }
            Ok(true)
        }

        fn create_dir(&self, path: &Path) -> io::Result<()> {
            let parent = path.parent().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "directory has no parent")
            })?;
            let name = path.file_name().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "directory has no name")
            })?;
            if !self.is_dir(parent)? {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "parent directory is not there",
                ));
            }
            self.pending
                .borrow_mut()
                .entry(parent.to_path_buf())
                .or_default()
                .insert(name.to_os_string());
            self.durable
                .borrow_mut()
                .entry(path.to_path_buf())
                .or_default();
            self.pending
                .borrow_mut()
                .entry(path.to_path_buf())
                .or_default();
            Ok(())
        }

        fn sync_dir(&self, path: &Path) -> io::Result<()> {
            if !self.is_dir(path)? {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "directory is not there",
                ));
            }
            let names = self.pending.borrow_mut().remove(path).unwrap_or_default();
            self.durable
                .borrow_mut()
                .entry(path.to_path_buf())
                .or_default()
                .extend(names);
            self.pending
                .borrow_mut()
                .entry(path.to_path_buf())
                .or_default();
            self.synced.borrow_mut().push(path.to_path_buf());
            Ok(())
        }
    }

    #[test]
    fn a_new_directory_and_a_file_in_it_survive_a_crash() {
        let fs = CrashFs::new("/base");
        ensure_dir_in(Path::new("/base/a/b"), &fs).unwrap();
        // The file is created after the directory, then the directory is
        // synced again, which is what a write does once the bytes are in place.
        let file = Path::new("/base/a/b/tile");
        fs.pending
            .borrow_mut()
            .entry(file.parent().unwrap().to_path_buf())
            .or_default()
            .insert(file.file_name().unwrap().to_os_string());
        fs.sync_dir(file.parent().unwrap()).unwrap();
        fs.crash();
        assert!(
            fs.is_dir(Path::new("/base/a/b")).unwrap(),
            "a crash dropped the new directory"
        );
        assert!(
            fs.has_durable_file(file),
            "a crash dropped the file with the directory"
        );
        assert!(
            fs.synced.borrow().iter().all(|p| p.starts_with("/base")),
            "synced a directory above the one that already existed: {:?}",
            fs.synced.borrow()
        );
    }

    #[test]
    fn empty_file_path_is_rejected_while_empty_list_prefix_is_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let store = PosixStore::open(dir.path()).unwrap();
        assert_eq!(
            store.get("").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            store.put("", b"x").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            store.exists("").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(store.list("").unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_is_not_followed() {
        use std::os::unix::fs::MetadataExt;

        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("store");
        let outside = parent.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret"), b"secret-bytes").unwrap();
        let store = PosixStore::open(&root).unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), root.join("secret")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("via")).unwrap();

        let err = store.get("secret").unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        let err = store.exists("secret").unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert_eq!(
            store.get("secret").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(!store.create_new("secret", b"nope").unwrap());
        assert_eq!(fs::read(outside.join("secret")).unwrap(), b"secret-bytes");
        let err = store.get("via/secret").unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        let err = store.put("via/planted", b"planted").unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert!(!outside.join("planted").exists());
        let err = store.create_new("via/planted", b"planted").unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert!(!outside.join("planted").exists());
        let err = store.delete("via/secret").unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert_eq!(fs::read(outside.join("secret")).unwrap(), b"secret-bytes");
        let err = store.list("via").unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");

        let before = fs::metadata(outside.join("secret")).unwrap();
        store.rename("secret", "kept").unwrap();
        assert!(fs::symlink_metadata(root.join("kept"))
            .unwrap()
            .file_type()
            .is_symlink());
        let after = fs::metadata(outside.join("secret")).unwrap();
        assert_eq!(before.ino(), after.ino());
        assert_eq!(fs::read(outside.join("secret")).unwrap(), b"secret-bytes");
        let listed = store.list("").unwrap();
        assert!(listed.iter().any(|path| path == "via"), "{listed:?}");
        assert!(
            listed.iter().all(|path| !path.starts_with("via/")),
            "{listed:?}"
        );
        store.rename("kept", "secret").unwrap();

        store.put("secret", b"inside").unwrap();
        assert_eq!(
            store.get("secret").unwrap().as_deref(),
            Some(&b"inside"[..])
        );
        assert_eq!(fs::read(outside.join("secret")).unwrap(), b"secret-bytes");
        assert!(store.exists("secret").unwrap());

        store.put("tile/0/000", b"hash").unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), root.join("tile/link")).unwrap();
        let listed = store.list("tile").unwrap();
        assert!(listed.iter().any(|path| path == "tile/link"), "{listed:?}");
        assert!(listed.iter().any(|path| path == "tile/0/000"), "{listed:?}");
        let err = store.get("tile/link").unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        store.delete("tile/link").unwrap();
        assert_eq!(fs::read(outside.join("secret")).unwrap(), b"secret-bytes");
        assert!(!root.join("tile/link").exists());

        let err = store.rename("tile/0/000", "via/moved").unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert!(!outside.join("moved").exists());
        assert_eq!(
            store.get("tile/0/000").unwrap().as_deref(),
            Some(&b"hash"[..])
        );
        assert!(store.get("../secret").is_err());
        assert!(store.get("tile/./0/000").unwrap().is_some());
        assert!(!store.delete("no/such").unwrap());
        assert!(store.list("tile/0/000").unwrap().is_empty());
        assert!(store.get("tile").is_err());
        assert!(!store.exists("tile").unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn open_does_not_follow_a_temporary_directory_link() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("store");
        let outside = parent.path().join("outside");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join(".tmp")).unwrap();
        match PosixStore::open(&root) {
            Ok(_) => panic!("open followed a symbolic link at .tmp"),
            Err(err) => assert!(err.to_string().contains("symbolic link"), "{err}"),
        }
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_turn_does_not_follow_a_state_link() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("store");
        let outside = parent.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let store = PosixStore::open(&root).unwrap();
        std::os::unix::fs::symlink(&outside, root.join(".state")).unwrap();
        match store.turn(Duration::from_millis(10)) {
            Ok(_) => panic!("a turn followed a symbolic link at .state"),
            Err(err) => assert!(err.to_string().contains("symbolic link"), "{err}"),
        }
        assert!(!outside.join("turn").exists());
        assert!(!outside.join("turn.next").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_swapped_state_link_creates_nothing_outside() {
        use std::sync::atomic::Ordering;

        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("store");
        let outside = parent.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let store = PosixStore::open(&root).unwrap();
        drop(store.turn(Duration::ZERO).unwrap());

        let state = root.join(".state");
        let saved = root.join(".state.saved");
        fs::rename(&state, &saved).unwrap();
        std::os::unix::fs::symlink(&outside, &state).unwrap();
        match store.turn(Duration::ZERO) {
            Ok(_) => panic!("a turn followed a swapped .state"),
            Err(err) => assert!(err.to_string().contains("symbolic link"), "{err}"),
        }
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
        fs::remove_file(&state).unwrap();
        fs::rename(&saved, &state).unwrap();

        let swaps = std::sync::atomic::AtomicUsize::new(0);
        let done = std::sync::atomic::AtomicBool::new(false);
        let go = std::sync::atomic::AtomicBool::new(false);
        let swap_state = state.clone();
        let swap_outside = outside.clone();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let parked = swap_state.with_file_name(".state.parked");
                while !go.load(Ordering::SeqCst) {
                    std::thread::yield_now();
                }
                for _ in 0..80 {
                    if fs::rename(&swap_state, &parked).is_ok() {
                        let linked = std::os::unix::fs::symlink(&swap_outside, &swap_state).is_ok();
                        if linked {
                            swaps.fetch_add(1, Ordering::SeqCst);
                        }
                        std::thread::yield_now();
                        if linked {
                            let _ = fs::remove_file(&swap_state);
                        }
                        if fs::rename(&parked, &swap_state).is_err() {
                            break;
                        }
                    }
                    std::thread::yield_now();
                }
                done.store(true, Ordering::SeqCst);
            });
            go.store(true, Ordering::SeqCst);
            while !done.load(Ordering::SeqCst) {
                let _ = store.turn(Duration::ZERO);
                let extras: Vec<_> = fs::read_dir(&outside)
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name())
                    .collect();
                assert!(extras.is_empty(), "{extras:?}");
                std::thread::yield_now();
            }
        });
        assert!(swaps.load(Ordering::SeqCst) > 0, "no swap succeeded");
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_replaced_state_directory_keeps_one_turn() {
        use std::sync::mpsc;

        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("store");
        let store = PosixStore::open(&root).unwrap();
        let first = store.turn(Duration::ZERO).unwrap();

        let (took, took_rx) = mpsc::channel();
        let (release, release_rx) = mpsc::channel::<()>();
        std::thread::scope(|scope| {
            let waiter = store.clone();
            scope.spawn(move || {
                let turn = waiter.turn(Duration::from_secs(10));
                took.send(turn.is_ok()).unwrap();
                release_rx.recv().unwrap();
                drop(turn);
            });
            std::thread::sleep(Duration::from_millis(300));
            fs::rename(root.join(".state"), root.join(".state.old")).unwrap();
            fs::create_dir(root.join(".state")).unwrap();
            drop(first);
            let waiter_holds = took_rx.recv().unwrap();
            let third = store.turn(Duration::ZERO);
            let both = waiter_holds && third.is_ok();
            drop(third);
            release.send(()).unwrap();
            assert!(!both, "two writers held the turn at once");
        });
    }

    #[cfg(unix)]
    #[test]
    fn what_another_writer_removes_during_a_listing_is_not_listed() {
        let dir = tempfile::tempdir().unwrap();
        let store = PosixStore::open(dir.path()).unwrap();
        for path in ["a/1", "a/2", "b/3"] {
            store.put(path, b"x").unwrap();
        }
        // Once the names in the root are read, a directory goes.
        let gone = dir.path().join("b");
        meanwhile::at(Place::Names, move || fs::remove_dir_all(gone).unwrap());
        assert_eq!(store.list("").unwrap(), ["a/1", "a/2"]);
        let other = store.clone();
        meanwhile::at(Place::Names, move || {
            assert!(other.delete("a/1").unwrap());
        });
        assert_eq!(store.list("a").unwrap(), ["a/2"]);
        assert_eq!(meanwhile::left(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_root_that_is_a_link_is_still_the_store() {
        let parent = tempfile::tempdir().unwrap();
        let real = parent.path().join("real");
        let link = parent.path().join("link");
        fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let store = PosixStore::open(&link).unwrap();
        store.put("tile/0/000", b"hash").unwrap();
        assert_eq!(
            store.get("tile/0/000").unwrap().as_deref(),
            Some(&b"hash"[..])
        );
        assert_eq!(fs::read(real.join("tile/0/000")).unwrap(), b"hash");
        std::os::unix::fs::symlink(parent.path().join("nope"), real.join("out")).unwrap();
        let err = store.get("out").unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
    }
}
