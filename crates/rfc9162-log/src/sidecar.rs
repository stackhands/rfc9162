//! A sidecar log beside a project tree: every change to a path is an entry,
//! the bytes it wrote are a content-addressed blob in the same store, and a
//! snapshot is a signed checkpoint.
//!
//! The way `.git` sits beside a working tree and etckeeper keeps `/etc` in
//! one, a [`Sidecar`] keeps a project's history, but the history is an
//! authenticated log: a third party proves any change from the checkpoint
//! alone, nothing needs a working tree or a git binary, and retention is
//! compaction with proofs kept rather than a history rewrite. Over a
//! [`rfc9162_tiles::PackStore`] the whole sidecar is one file and its lock.
//!
//! An entry is one JSON line, [`Change`], and its lookup keys are
//! `path=<path>`, `blob=<hex>` for a put and `origin=<origin>` for a
//! child's checkpoint, so a path's history is a point lookup and
//! everything under a directory is a range over the sorted runs. A blob
//! is stored once per content hash at `blob/<hex>` before the entry that
//! names it is appended, so an entry never names a blob the store lacks.
//! Entries are at most the tile log's entry length; file content goes in
//! the blob, not the entry.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use rfc9162_tiles::checkpoint::verify_checkpoint;
use rfc9162_tiles::{Checkpoint, Note, Signer, TileStore, Verifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::store::MANIFEST_MAGIC;
use crate::{AuthenticatedLog, Error, Keys, Located, Store};

/// What a change did to its path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    /// The path now holds the blob's bytes.
    Put,
    /// The path is gone.
    Delete,
    /// The path is a child project, and this is its signed checkpoint,
    /// verified against a trusted key before it was logged.
    Checkpoint,
}

/// One change to one path, as the log records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    /// The format, 1.
    pub sidecar: u8,
    /// What happened.
    pub op: Op,
    /// The project-relative path, `/`-separated.
    pub path: String,
    /// SHA-256 of the bytes, lower-case hex, for a put.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<String>,
    /// Length of the bytes, for a put.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// The child's checkpoint origin, for a checkpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// The child's signed checkpoint note, as text, for a checkpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Whatever the caller records with the change: an actor, a job, a
    /// reason. Keys and values are stored as given.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub meta: BTreeMap<String, String>,
}

/// A change with its log index and the proof the lookup returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The log index of the change.
    pub index: u64,
    /// The change.
    pub change: Change,
    /// The entry's and its run's inclusion paths.
    pub located: Located,
}

/// The lookup keys of a sidecar entry: `path=`, `blob=` for a put and
/// `origin=` for a checkpoint. An entry that is not a sidecar change has no
/// keys.
#[must_use]
pub fn sidecar_keys() -> Keys {
    Arc::new(|entry: &[u8]| {
        let Ok(change) = serde_json::from_slice::<Change>(entry) else {
            return Vec::new();
        };
        let mut keys = vec![format!("path={}", change.path).into_bytes()];
        if let Some(blob) = &change.blob {
            keys.push(format!("blob={blob}").into_bytes());
        }
        if let Some(origin) = &change.origin {
            keys.push(format!("origin={origin}").into_bytes());
        }
        keys
    })
}

/// The newest `n` entries of one path, oldest of those first.
///
/// `oldest_first` lists that path from oldest to newest.
/// The slice holds at most `n` entries.
/// Every entry it leaves out is older than every entry it keeps.
#[must_use]
pub fn last_entries<T>(oldest_first: &[T], n: u64) -> &[T] {
    let len = oldest_first.len();
    // A count that does not fit in `usize` is past the end of any slice.
    let keep = usize::try_from(n).unwrap_or(usize::MAX).min(len);
    &oldest_first[len - keep..]
}

/// Whether `path` lies below the directory `dir`.
///
/// `path` lies below `dir` when it starts with `dir` followed by `/`.
/// `dir` itself and a sibling that only shares its prefix, such as `sshd/x` for `ssh`, do not lie below it.
#[must_use]
pub fn is_below(path: &str, dir: &str) -> bool {
    matches!(path.strip_prefix(dir), Some(rest) if rest.starts_with('/'))
}

/// The rows of `tree` whose paths lie below `dir`, in the order of `tree`.
///
/// A row stays when [`is_below`] holds for its path.
/// Every selected path lies below `dir`, and every row whose path lies below `dir` is selected.
#[must_use]
pub fn under_dir<T>(mut tree: BTreeMap<String, T>, dir: &str) -> BTreeMap<String, T> {
    tree.retain(|path, _| is_below(path, dir));
    tree
}

/// Checks `path` against the sidecar path rule: relative, with no empty, dot or dot-dot component and no trailing slash.
///
/// # Errors
///
/// Returns [`Error::Tree`] when `path` breaks that rule.
pub fn check_sidecar_path(path: &str) -> Result<(), Error> {
    check_path(path)
}

fn check_path(path: &str) -> Result<(), Error> {
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err(Error::Tree(
            "a sidecar path is relative, with no empty, dot or dot-dot component",
        ));
    }
    Ok(())
}

/// The sidecar over a store.
pub struct Sidecar<S: TileStore> {
    log: Store<S>,
}

impl<S: TileStore> Sidecar<S> {
    /// Opens the sidecar on `store`, taking the writer lock.
    pub fn open(store: S) -> Result<Self, Error> {
        Ok(Self {
            log: Store::open(store, sidecar_keys())?,
        })
    }

    /// The log underneath.
    #[must_use]
    pub fn log(&self) -> &Store<S> {
        &self.log
    }

    /// Entries in the log, changes and run manifests together.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.log.size()
    }

    /// The root over the log.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.log.root()
    }

    /// Records that `path` now holds `bytes`. The blob is written first,
    /// once per content hash; the entry follows.
    pub fn put(
        &mut self,
        path: &str,
        bytes: &[u8],
        meta: BTreeMap<String, String>,
    ) -> Result<u64, Error> {
        check_path(path)?;
        let hash = self.log.put_blob(bytes)?;
        let change = Change {
            sidecar: 1,
            op: Op::Put,
            path: path.to_string(),
            blob: Some(rfc9162::hex(&hash)),
            size: Some(bytes.len() as u64),
            origin: None,
            note: None,
            meta,
        };
        self.append_change(&change)
    }

    /// Records that `path` is gone.
    pub fn delete(&mut self, path: &str, meta: BTreeMap<String, String>) -> Result<u64, Error> {
        check_path(path)?;
        let change = Change {
            sidecar: 1,
            op: Op::Delete,
            path: path.to_string(),
            blob: None,
            size: None,
            origin: None,
            note: None,
            meta,
        };
        self.append_change(&change)
    }

    fn append_change(&mut self, change: &Change) -> Result<u64, Error> {
        let line = serde_json::to_vec(change).map_err(|_| Error::Tree("change does not encode"))?;
        self.log.append(&line)
    }

    /// The bytes of the blob `hex` names, checked against the hash, or
    /// nothing when the store lacks it.
    pub fn blob(&self, hex: &str) -> Result<Option<Vec<u8>>, Error> {
        match rfc9162::from_hex(hex) {
            Some(hash) => self.log.blob(&hash),
            None => Ok(None),
        }
    }

    /// The change at log index `index`, or nothing when the entry is a run
    /// manifest or out of range.
    pub fn change(&self, index: u64) -> Result<Option<Change>, Error> {
        let index_view = self.log.index()?;
        let Some(bytes) = index_view.reader().get(index)? else {
            return Ok(None);
        };
        Ok(decode(&bytes))
    }

    /// Every change to `path`, oldest first, each with its proof.
    pub fn history(&self, path: &str) -> Result<Vec<Found>, Error> {
        let key = format!("path={path}").into_bytes();
        let located = self.log.find(&key)?;
        self.found(located)
    }

    /// Every change to a path under `dir`, in key order, each with its
    /// proof. `dir` is a directory path without a trailing slash, or the
    /// empty string for every path.
    pub fn under(&self, dir: &str) -> Result<Vec<Found>, Error> {
        let lo = if dir.is_empty() {
            b"path=".to_vec()
        } else {
            format!("path={dir}/").into_bytes()
        };
        let mut hi = lo.clone();
        hi.push(0xff);
        let located = self.log.range(lo.as_slice()..=hi.as_slice())?;
        self.found(located)
    }

    fn found(&self, located: Vec<Located>) -> Result<Vec<Found>, Error> {
        let root = rfc9162::hex(&self.root());
        let tree_size = self.log.size();
        let index_view = self.log.index()?;
        let mut out = Vec::with_capacity(located.len());
        for item in located {
            let index = item.entry.index;
            let bytes = index_view
                .reader()
                .get(index)?
                .ok_or(Error::Tree("a located entry is missing"))?;
            let leaf = rfc9162::leaf_hash(&bytes);
            let proof_index =
                usize::try_from(index).map_err(|_| Error::Tree("index does not fit"))?;
            let proof_size = usize::try_from(item.entry.tree_size)
                .map_err(|_| Error::Tree("tree size does not fit"))?;
            if item.entry.tree_size != tree_size
                || !rfc9162::verify_inclusion(
                    &leaf,
                    proof_index,
                    proof_size,
                    &item.entry.path,
                    &root,
                )
            {
                return Err(Error::Tampered { what: "entry" });
            }
            let change = decode(&bytes).ok_or(Error::Tree("a located entry is not a change"))?;
            out.push(Found {
                index,
                change,
                located: item,
            });
        }
        Ok(out)
    }

    /// The changes with log index in `from..to`, in log order: what a
    /// snapshot at `to` holds that one at `from` did not.
    pub fn diff(&self, from: u64, to: u64) -> Result<Vec<(u64, Change)>, Error> {
        let to = to.min(self.log.size());
        let index_view = self.log.index()?;
        let mut out = Vec::new();
        for index in from..to {
            if let Some(bytes) = index_view.reader().get(index)? {
                if let Some(change) = decode(&bytes) {
                    out.push((index, change));
                }
            }
        }
        Ok(out)
    }

    /// The tree as the first `size` entries leave it: each path's latest
    /// put, with the index that made it; a deleted path is absent.
    pub fn tree_at(&self, size: u64) -> Result<BTreeMap<String, (u64, Change)>, Error> {
        let mut tree = BTreeMap::new();
        for (index, change) in self.diff(0, size)? {
            match change.op {
                Op::Put => {
                    tree.insert(change.path.clone(), (index, change));
                }
                Op::Delete => {
                    tree.remove(&change.path);
                }
                Op::Checkpoint => {}
            }
        }
        Ok(tree)
    }

    /// Logs a child project's signed checkpoint under `path`, so this log's
    /// next checkpoint signs the child's. The note has to carry a signature
    /// from one of `trusted`, and it has to extend the child's last logged
    /// checkpoint. A smaller size, or the same size with another root, is
    /// refused. When the new tree is larger and the previous size is not
    /// zero, `proof` must pass `rfc9162::verify_consistency` against the
    /// previous note, which is signature-checked again before it is used.
    /// The note is kept whole, so a reader re-verifies it from the entry.
    pub fn include_checkpoint(
        &mut self,
        path: &str,
        note: &Note,
        trusted: &[Verifier],
        proof: &[[u8; 32]],
        meta: BTreeMap<String, String>,
    ) -> Result<u64, Error> {
        check_path(path)?;
        let (checkpoint, _) = verify_checkpoint(note, trusted)?;
        let mut previous_text: Option<String> = None;
        for found in self.history(path)? {
            if found.change.op != Op::Checkpoint {
                continue;
            }
            let text = found
                .change
                .note
                .as_deref()
                .ok_or(Error::Tree("a checkpoint entry has no note"))?;
            previous_text = Some(text.to_string());
        }
        if let Some(text) = previous_text {
            let previous = Note::parse(&text)?;
            let (last, _) = verify_checkpoint(&previous, trusted)?;
            if last.origin != checkpoint.origin {
                return Err(Error::Tree("a child checkpoint names another origin"));
            }
            if checkpoint.size < last.size
                || (checkpoint.size == last.size && checkpoint.root != last.root)
            {
                return Err(Error::Tree(
                    "a child checkpoint does not extend the one logged",
                ));
            }
            if checkpoint.size > last.size && last.size > 0 {
                let old_size = usize::try_from(last.size)
                    .map_err(|_| Error::Tree("a child checkpoint size does not fit"))?;
                let new_size = usize::try_from(checkpoint.size)
                    .map_err(|_| Error::Tree("a child checkpoint size does not fit"))?;
                if !rfc9162::verify_consistency(
                    old_size,
                    &rfc9162::hex(&last.root),
                    new_size,
                    &rfc9162::hex(&checkpoint.root),
                    proof,
                ) {
                    return Err(Error::Tree(
                        "a child checkpoint does not extend the one logged",
                    ));
                }
            }
        }
        let change = Change {
            sidecar: 1,
            op: Op::Checkpoint,
            path: path.to_string(),
            blob: None,
            size: Some(checkpoint.size),
            origin: Some(checkpoint.origin.clone()),
            note: Some(note.to_text()),
            meta,
        };
        self.append_change(&change)
    }

    /// The child checkpoints logged under `path`, oldest first, each parsed
    /// from the note the entry keeps.
    pub fn checkpoints(&self, path: &str) -> Result<Vec<(u64, Checkpoint)>, Error> {
        let mut out = Vec::new();
        for found in self.history(path)? {
            if found.change.op != Op::Checkpoint {
                continue;
            }
            let text = found
                .change
                .note
                .as_deref()
                .ok_or(Error::Tree("a checkpoint entry has no note"))?;
            let checkpoint = Checkpoint::parse(&Note::parse(text)?.text)?;
            out.push((found.index, checkpoint));
        }
        Ok(out)
    }

    /// Seals the unsealed tail into a run, when there is one, and signs the
    /// log's size and root as a checkpoint under `origin`.
    pub fn snapshot(&mut self, signer: &Signer, origin: &str) -> Result<Note, Error> {
        match self.log.seal() {
            Ok(_) | Err(Error::Tree("nothing to seal")) => {}
            Err(e) => return Err(e),
        }
        Ok(self.log.writer().checkpoint(signer, origin)?)
    }

    /// Merges the live runs into one and logs it.
    pub fn compact(&mut self) -> Result<crate::Compaction, Error> {
        self.log.compact()
    }
}

fn decode(bytes: &[u8]) -> Option<Change> {
    if bytes.starts_with(MANIFEST_MAGIC) {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

/// What [`Sidecar::sync_dir`] recorded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Synced {
    /// Paths the log did not hold.
    pub added: Vec<String>,
    /// Paths whose bytes differ from the log's latest put.
    pub changed: Vec<String>,
    /// Paths the log held that the directory lacks.
    pub deleted: Vec<String>,
    /// Paths whose bytes the log already holds.
    pub unchanged: u64,
    /// The log range the changes went to, empty when nothing changed.
    pub entries: std::ops::Range<u64>,
}

impl<S: TileStore> Sidecar<S> {
    /// Records the regular files under `root` against the tree the log
    /// holds, the way etckeeper commits `/etc`: a file the log lacks or holds
    /// with other bytes is a put, a path the log holds that the directory
    /// lacks is a delete, and a file with the same bytes is left alone.
    /// Every change carries `meta`, and all of them go in one batch after
    /// their blobs. `skip` names entries at the top of `root` that are not
    /// the project's, the sidecar's own directory among them. Symbolic
    /// links are not followed and not recorded, and neither is anything
    /// else that is not a regular file or a directory.
    ///
    /// On Unix `root` is opened once and every directory and file under it
    /// is opened by its name relative to the descriptor of the directory
    /// that lists it, with `O_NOFOLLOW`. No path is resolved from `root`
    /// a second time, so a component swapped for a symbolic link while the
    /// sync runs is an error and never a read of the link's target: bytes
    /// from outside `root` do not reach the log. `root` itself may be a
    /// link; it is the caller's own path.
    pub fn sync_dir(
        &mut self,
        root: &Path,
        skip: &[&str],
        meta: &BTreeMap<String, String>,
    ) -> Result<Synced, Error> {
        let held = self.tree_at(self.log.size())?;
        let mut synced = Synced::default();
        let mut lines = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        let log = &self.log;
        let mut record = |path: String, bytes: Vec<u8>| -> Result<(), Error> {
            let digest: [u8; 32] = Sha256::digest(&bytes).into();
            let hex = rfc9162::hex(&digest);
            seen.insert(path.clone());
            match held.get(&path) {
                Some((_, change)) if change.blob.as_deref() == Some(hex.as_str()) => {
                    synced.unchanged += 1;
                    return Ok(());
                }
                Some(_) => synced.changed.push(path.clone()),
                None => synced.added.push(path.clone()),
            }
            log.put_blob(&bytes)?;
            let change = Change {
                sidecar: 1,
                op: Op::Put,
                path,
                blob: Some(hex),
                size: Some(bytes.len() as u64),
                origin: None,
                note: None,
                meta: meta.clone(),
            };
            lines.push(
                serde_json::to_vec(&change).map_err(|_| Error::Tree("change does not encode"))?,
            );
            Ok(())
        };
        walk(root, skip, &mut record)?;
        for path in held.keys() {
            if !seen.contains(path) {
                synced.deleted.push(path.clone());
                let change = Change {
                    sidecar: 1,
                    op: Op::Delete,
                    path: path.clone(),
                    blob: None,
                    size: None,
                    origin: None,
                    note: None,
                    meta: meta.clone(),
                };
                lines.push(
                    serde_json::to_vec(&change)
                        .map_err(|_| Error::Tree("change does not encode"))?,
                );
            }
        }
        let size = self.log.size();
        synced.entries = if lines.is_empty() {
            size..size
        } else {
            self.log.append_batch(lines)?
        };
        Ok(synced)
    }
}

/// What [`walk`] hands each regular file to: its project path and bytes.
type Visit<'a> = dyn FnMut(String, Vec<u8>) -> Result<(), Error> + 'a;

/// Every regular file under `root`, in path order, with the bytes read
/// through a descriptor opened without following a link. Entries named in
/// `skip` at the top level are left out.
#[cfg(unix)]
fn walk(root: &Path, skip: &[&str], visit: &mut Visit<'_>) -> Result<(), Error> {
    use rustix::fs::{open, Mode, OFlags};
    let top = open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    walk_dir(&top, "", Some(skip), visit)
}

/// The files of one open directory. A name is looked at and opened relative
/// to `dir`, never by a path from the root: `fstatat` without following
/// says what the name is, `openat` with `O_NOFOLLOW` opens it, and `fstat`
/// on the descriptor has to agree it is a regular file before a byte is
/// read. A name that turned into a link in between fails the open.
#[cfg(unix)]
fn walk_dir(
    dir: &std::os::fd::OwnedFd,
    prefix: &str,
    skip: Option<&[&str]>,
    visit: &mut Visit<'_>,
) -> Result<(), Error> {
    use std::io::Read;

    use rustix::fs::{fstat, openat, statat, AtFlags, Dir, FileType, Mode, OFlags};

    let mut names: Vec<std::ffi::CString> = Vec::new();
    for entry in Dir::read_from(dir).map_err(std::io::Error::from)? {
        let entry = entry.map_err(std::io::Error::from)?;
        let name = entry.file_name();
        if name.to_bytes() != b"." && name.to_bytes() != b".." {
            names.push(name.to_owned());
        }
    }
    names.sort();
    for name in names {
        let text = name.to_string_lossy().into_owned();
        if skip.is_some_and(|skip| skip.contains(&text.as_str())) {
            continue;
        }
        let path = if prefix.is_empty() {
            text
        } else {
            format!("{prefix}/{text}")
        };
        let listed = statat(dir, name.as_c_str(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(std::io::Error::from)?;
        match FileType::from_raw_mode(listed.st_mode) {
            FileType::Directory => {
                let child = openat(
                    dir,
                    name.as_c_str(),
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(std::io::Error::from)?;
                walk_dir(&child, &path, None, visit)?;
            }
            FileType::RegularFile => {
                // Non-blocking, so a name swapped for a FIFO cannot hang the
                // open; the check below then refuses it.
                let file = openat(
                    dir,
                    name.as_c_str(),
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(std::io::Error::from)?;
                let opened = fstat(&file).map_err(std::io::Error::from)?;
                if FileType::from_raw_mode(opened.st_mode) != FileType::RegularFile {
                    return Err(Error::Tree(
                        "a file stopped being a regular file while the directory was read",
                    ));
                }
                let mut bytes = Vec::new();
                std::fs::File::from(file).read_to_end(&mut bytes)?;
                visit(path, bytes)?;
            }
            // A symbolic link, a FIFO, a socket or a device is not the
            // project's content.
            _ => {}
        }
    }
    Ok(())
}

/// Every regular file under `root`, in path order, with its bytes. Entries
/// named in `skip` at the top level are left out. Without descriptor-relative
/// opens the files are read by path, after their kind was read from the
/// directory listing.
#[cfg(not(unix))]
fn walk(root: &Path, skip: &[&str], visit: &mut Visit<'_>) -> Result<(), Error> {
    let mut files = Vec::new();
    walk_paths(root, root, skip, &mut files)?;
    for (path, file) in files {
        visit(path, std::fs::read(&file)?)?;
    }
    Ok(())
}

/// Every regular file under `dir`, as (project path, filesystem path), in
/// path order. Entries named in `skip` at the top level are left out.
#[cfg(not(unix))]
fn walk_paths(
    root: &Path,
    dir: &Path,
    skip: &[&str],
    out: &mut Vec<(String, std::path::PathBuf)>,
) -> Result<(), Error> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if dir == root && skip.contains(&name.as_ref()) {
            continue;
        }
        let kind = entry.file_type()?;
        let path = entry.path();
        if kind.is_dir() {
            walk_paths(root, &path, skip, out)?;
        } else if kind.is_file() {
            let relative = path
                .strip_prefix(root)
                .map_err(|_| Error::Tree("a file is not under the root"))?;
            let text = relative
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((text, path));
        }
    }
    Ok(())
}

#[cfg(test)]
mod last_entries_tests {
    use super::last_entries;

    fn is_newest_suffix<T: PartialEq + std::fmt::Debug>(entries: &[T], n: u64) {
        let selected = last_entries(entries, n);
        assert!(u64::try_from(selected.len()).unwrap() <= n);
        assert!(selected.len() <= entries.len());
        let start = entries.len() - selected.len();
        assert_eq!(selected, &entries[start..]);
        assert_eq!(selected.as_ptr(), entries[start..].as_ptr());
        if n == 0 || entries.is_empty() {
            assert!(selected.is_empty());
        } else if u64::try_from(entries.len()).unwrap() <= n {
            assert_eq!(selected.len(), entries.len());
        } else {
            assert_eq!(selected.len(), usize::try_from(n).unwrap());
        }
    }

    #[test]
    fn the_newest_n_stay_oldest_first() {
        let entries = [10, 20, 30, 40, 50];
        assert!(last_entries(&entries, 0).is_empty());
        assert_eq!(last_entries(&entries, 1), &[50]);
        assert_eq!(last_entries(&entries, 2), &[40, 50]);
        assert_eq!(last_entries(entries.as_slice(), 5), entries.as_slice());
        assert_eq!(last_entries(entries.as_slice(), 9), entries.as_slice());
        assert!(last_entries::<u64>(&[], 4).is_empty());
        for n in [0, 1, 2, 5, 9, u64::MAX] {
            is_newest_suffix(&entries, n);
            let selected = last_entries(&entries, n);
            let omitted = &entries[..entries.len() - selected.len()];
            for old in omitted {
                for kept in selected {
                    assert!(old < kept);
                }
            }
        }
        is_newest_suffix::<u64>(&[], 0);
        is_newest_suffix::<u64>(&[], 4);
        let disordered = [50u64, 10, 40];
        assert_eq!(last_entries(&disordered, 2), &[10, 40]);
        is_newest_suffix(&disordered, 2);
    }
}

#[cfg(test)]
mod under_dir_tests {
    use super::{check_sidecar_path, is_below, under_dir};
    use std::collections::BTreeMap;

    fn tree(paths: &[&str]) -> BTreeMap<String, u64> {
        paths
            .iter()
            .enumerate()
            .map(|(i, p)| ((*p).to_string(), u64::try_from(i).unwrap()))
            .collect()
    }

    #[test]
    fn a_path_below_starts_with_the_directory_and_a_slash() {
        assert!(is_below("ssh/sshd_config", "ssh"));
        assert!(is_below("ssh/keys/id", "ssh"));
        assert!(is_below("ssh/keys/id", "ssh/keys"));
        assert!(!is_below("ssh", "ssh"));
        assert!(!is_below("sshd/x", "ssh"));
        assert!(!is_below("hosts", "ssh"));
        assert!(!is_below("ssh/keys", "ssh/keys/id"));
        assert!(is_below("easyconfigs/g/GCC/1.eb", "easyconfigs/g"));
        assert!(!is_below("easyconfigs/gcc/1.eb", "easyconfigs/g"));
        assert!(!is_below("software-extra/x", "software"));
        assert!(is_below("café/menu", "café"));
        assert!(!is_below("cafés/menu", "café"));
    }

    #[test]
    fn the_selection_keeps_every_row_below_in_tree_order() {
        let all = tree(&[
            "hosts",
            "ssh",
            "ssh/keys/id",
            "ssh/sshd_config",
            "sshd/x",
            "sshx",
        ]);
        let below = under_dir(all.clone(), "ssh");
        let paths: Vec<&str> = below.keys().map(String::as_str).collect();
        assert_eq!(paths, vec!["ssh/keys/id", "ssh/sshd_config"]);
        for (path, value) in &below {
            assert_eq!(all.get(path), Some(value));
        }
        for path in all.keys() {
            assert_eq!(below.contains_key(path), is_below(path, "ssh"));
        }
        assert!(under_dir(all.clone(), "missing").is_empty());
        assert!(under_dir(all, "hosts").is_empty());
        assert!(under_dir(BTreeMap::<String, u64>::new(), "ssh").is_empty());
    }

    #[test]
    fn the_selection_takes_the_one_block_below_a_directory() {
        let all = tree(&[
            "easyconfigs",
            "easyconfigs/g",
            "easyconfigs/g.old/x",
            "easyconfigs/g/GCC/1.eb",
            "easyconfigs/g/binutils.eb",
            "easyconfigs/g0/x",
            "easyconfigs/gcc/1.eb",
            "easyconfigs/h/Foo.eb",
        ]);
        let below = under_dir(all.clone(), "easyconfigs/g");
        let paths: Vec<&str> = below.keys().map(String::as_str).collect();
        assert_eq!(
            paths,
            vec!["easyconfigs/g/GCC/1.eb", "easyconfigs/g/binutils.eb"]
        );
        let wide = under_dir(all, "easyconfigs");
        assert_eq!(wide.len(), 7);
        assert!(!wide.contains_key("easyconfigs"));
    }

    #[test]
    fn the_directory_follows_the_sidecar_path_rule() {
        for good in ["ssh", "ssh/keys", "a.b", "...", "a/..b"] {
            assert!(check_sidecar_path(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "/",
            "/ssh",
            "ssh/",
            "ssh//keys",
            ".",
            "..",
            "ssh/./a",
            "ssh/../a",
        ] {
            assert!(check_sidecar_path(bad).is_err(), "{bad:?}");
        }
    }
}
