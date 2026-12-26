//! One file for every store path: a packed [`TileStore`], so a log costs a
//! constant number of inodes however long its history.
//!
//! The pack is an append-only file. Each record carries a store path and
//! either its bytes, a deletion, or a rename, and ends in a SHA-256 over the
//! record, so a torn tail is found and ignored. Bytes that shrink under
//! DEFLATE are stored compressed, record by record; hash tiles do not
//! shrink and are stored as they are. A path's current bytes are the last
//! record that names it, so [`PackStore::compact`] rewrites the pack with
//! one record per live path and renames it over the old one.
//!
//! A compaction also writes an index as the pack's first record: every live
//! path with where its body sits, and the length of the pack the index
//! covers. Opening such a pack reads the index and then only the records
//! appended after the region it covers, rather than every record; a record
//! the index named is checked against its digest when it is read. Packs
//! written by format v1 (no index) open by reading every record. Compaction
//! of a v1 or v2 pack writes v2. A pack this version creates is v3: the
//! digest of a record covers that record's offset in the file, so a record
//! copied to another place does not check there. A v3 pack stays v3 when it
//! is compacted, and releases before 0.16 refuse it.
//!
//! Writers that share a pack ([`PackStore::open_shared`]) take
//! `<pack>.lock` for each change rather than for their lifetime: under the
//! lock a writer reads what the others appended, drops a torn tail a crashed
//! writer left, applies its change and releases. For a turn
//! ([`SharedStore::turn`]) it takes the lock once for all the changes of the
//! turn. A shared writer and an exclusive one ([`PackStore::open`]) still
//! exclude each other through the same lock file.
//!
//! One writer at a time: the writer holds `<pack>.lock`, created
//! exclusively and removed when the store is dropped, the way the tile
//! log's own locks work; a crash leaves it, and [`PackStore::break_lock`]
//! removes it once the operator knows no writer is alive. Shared writers
//! first take the kernel lock on `<pack>.turn` ([`crate::turn`]), which ends
//! with their process, so the `<pack>.lock` of one that crashed is known to
//! be left over and the next writer on that machine removes it. A log in the
//! pack has its own `.state/treeState.lock`, which is a path in it: where the
//! first has to be broken by hand, this one goes with [`TileStore::delete`].
//! The lock belongs to the file, not to the path it was opened by. A symbolic
//! link and a path that contains `..` are resolved first. Hard links in one
//! directory then share one lock: the lock file already beside one of those
//! names, or, when there is none, the lock beside the first name in order.
//! A hard link in another directory is refused, because a name this directory
//! does not hold would be a second lock, and a platform that cannot report a
//! device and an inode is refused for the same reason.
//!
//! Readers open the pack without a lock and see every record whose digest
//! holds; a reader re-reads the tail before each operation, so it sees what a
//! writer has appended since, and reopens the pack after a compaction. A pack
//! that is compacted while it is read is read again. An error that says the
//! file is missing, stale, or not a pack is tried again until
//! [`PackStore::set_read_retry`], and an error that stays is returned with
//! that error as its cause.

use std::collections::BTreeMap;
#[cfg(test)]
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::store::{ensure_dir, unless_gone, PosixStore, TileStore};
use crate::turn::{
    beside, busy, see_others, wait_for, Attempts, FileTurn, SharedStore, StoreTurn, TURN_WORD,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
static LOCK_SEQ: AtomicU64 = AtomicU64::new(1);

/// The first bytes of a pack in format v2, whose first record may be an
/// index. Compaction of a v1 or v2 pack writes these bytes.
pub const PACK_MAGIC: &[u8] = b"rfc9162-tiles/pack/v2\n";
/// The first bytes of a pack file in format v1, which still opens.
pub const PACK_MAGIC_V1: &[u8] = b"rfc9162-tiles/pack/v1\n";
/// The first bytes of a pack this version creates. The digest of each record
/// covers the record's offset in the file.
pub const PACK_MAGIC_V3: &[u8] = b"rfc9162-tiles/pack/v3\n";

const KIND_PUT: u8 = 1;
const KIND_DELETE: u8 = 2;
const KIND_RENAME: u8 = 3;
/// The live table a compaction writes as the first record of a v2 pack.
const KIND_INDEX: u8 = 4;

const CODEC_RAW: u8 = 0;
const CODEC_DEFLATE: u8 = 1;

/// Bodies shorter than this are stored raw: the DEFLATE framing costs more
/// than it saves.
const COMPRESS_FROM: usize = 128;
const DEFLATE_LEVEL: u8 = 6;

/// The longest body a record holds, 4 GiB less one byte. It is the writer's
/// own bound, the most its four-byte length fields carry, and the largest
/// records a log writes are blobs, whole files a sidecar keeps, so nothing
/// smaller would read back every pack a writer may produce. A reader
/// inflates no record past it whatever the record says of itself.
pub const MAX_BODY_LEN: usize = u32::MAX as usize;

/// The most DEFLATE expands by: a match copies up to 258 bytes and costs at
/// least one bit for its length and one for its distance, 1032 bytes out for
/// each byte in. A record that claims more than this from the bytes it
/// stores is not one a writer produced, and is refused before any of it is
/// inflated. The bound rests on the stored bytes the file really holds, not
/// on a length the record states.
const MAX_INFLATE_RATIO: usize = 1032;

/// kind, codec, path length, stored length, raw length.
const HEAD_LEN: usize = 1 + 1 + 2 + 4 + 4;
const DIGEST_LEN: usize = 32;

/// An index record's body: the covered length and the path count.
const INDEX_FIXED: usize = 8 + 4;
/// Per path in the index: path length, record start, body offset, stored,
/// raw, codec.
const INDEX_PER_PATH: usize = 2 + 8 + 8 + 4 + 4 + 1;

/// Bytes the index record of a compacted pack takes for `paths` live paths
/// whose names total `names` bytes.
fn index_len(paths: usize, names: u64) -> u64 {
    (paths as u64)
        .saturating_mul(INDEX_PER_PATH as u64)
        .saturating_add(names)
        .saturating_add((HEAD_LEN + INDEX_FIXED + DIGEST_LEN) as u64)
}

/// Where a path's bytes sit in the pack.
#[derive(Debug, Clone, Copy)]
struct Slot {
    /// Offset of the record that holds the body; a rename keeps the record,
    /// whose path is then the old one.
    start: u64,
    /// Offset of the stored body.
    offset: u64,
    stored: u32,
    raw: u32,
    codec: u8,
}

struct Inner {
    file: File,
    /// Length of the pack up to and including the last record whose digest
    /// held. Records past it are a torn tail.
    valid_len: u64,
    live: BTreeMap<String, Slot>,
    /// Bytes the live records occupy, body and framing, plus the magic and
    /// the index a compaction writes: the pack's length after a compaction.
    live_bytes: u64,
    /// Compaction renamed the pack and this handle could not open it.
    dead: bool,
    /// Parent directory fsync is still owed after a compaction rename.
    dir_sync: bool,
    /// A record this handle wrote may be cut short, or whole and not synced:
    /// its write or its sync failed. See [`settle`].
    torn: bool,
    /// What a turn at this handle holds. Changes meanwhile are part of the
    /// turn and take no lock of their own.
    turn: Option<ChangeLock>,
    /// The digest of a record covers its offset in the file. v1 and v2 do not.
    bound: bool,
}

/// A [`TileStore`] over one append-only file.
pub struct PackStore {
    path: PathBuf,
    writer: bool,
    /// Takes the lock per change ([`PackStore::open_shared`]) and waits up to
    /// this long for it; `None` for an exclusive writer or a reader.
    shared: Option<Duration>,
    /// How long a reader retries an error that a compaction on another
    /// machine passes through. [`Duration::ZERO`] tries once.
    read_retry: Duration,
    inner: Arc<Mutex<Inner>>,
    /// Exclusive lock fd. Drop unlinks it only while it is still `<pack>.lock`.
    lock_file: Option<File>,
}

/// How long a shared writer waits for `<pack>.lock` before giving up.
pub const SHARED_LOCK_WAIT: Duration = Duration::from_secs(30);

/// What a shared writer holds for one change or one turn. The lock file goes
/// before the turn does, so the next writer finds a lock file only when this
/// one did not live to remove it.
struct ChangeLock {
    /// Nothing at a handle that holds `<pack>.lock` for good.
    _lock: Option<LockFile>,
    /// Nothing where there is no kernel lock.
    turn: Option<FileTurn>,
}

/// `<pack>.lock` with the file that was made to be it. Drop unlinks it only
/// if this fd is still that path.
struct LockFile {
    path: PathBuf,
    file: File,
}

impl Drop for LockFile {
    fn drop(&mut self) {
        release_lock(&self.file, &self.path);
        let _ = sync_parent(&self.path);
    }
}

/// What a compaction did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Compacted {
    /// Pack length before.
    pub before: u64,
    /// Pack length after.
    pub after: u64,
    /// Live paths carried over.
    pub paths: usize,
}

impl PackStore {
    /// Opens the pack at `path` for writing, creating it when absent, and
    /// takes `<path>.lock`. A pack another writer holds is refused with
    /// [`io::ErrorKind::WouldBlock`].
    pub fn open(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = prepare_path(path.into())?;
        let lock_file = take_exclusive(&path)?;
        let mut store = match Self::open_with(path.clone(), true) {
            Ok(store) => store,
            Err(e) => {
                release_lock(&lock_file, &lock_path(&path));
                return Err(e);
            }
        };
        store.lock_file = Some(lock_file);
        // A writer owns the tail: whatever a crash left past the last good
        // record is dropped before anything is appended after it.
        {
            let inner = store.lock_inner()?;
            let valid = inner.valid_len;
            let len = inner.file.metadata()?.len();
            if len > valid {
                inner.file.set_len(valid)?;
                inner.file.sync_all()?;
            }
        }
        Ok(store)
    }

    /// Opens the pack at `path` as one of several writers, creating it when
    /// absent. No lock is held between changes; each change waits up to
    /// [`SHARED_LOCK_WAIT`] for `<path>.lock` and fails with
    /// [`io::ErrorKind::WouldBlock`] after that.
    pub fn open_shared(path: impl Into<PathBuf>) -> io::Result<Self> {
        Self::open_shared_waiting(path, SHARED_LOCK_WAIT)
    }

    /// [`PackStore::open_shared`] with its own wait for the lock.
    pub fn open_shared_waiting(path: impl Into<PathBuf>, wait: Duration) -> io::Result<Self> {
        let path = prepare_path(path.into())?;
        // Creating the file writes its magic, which happens under the lock so
        // two writers creating it at once do not both write it.
        let store = {
            let _lock = acquire(&path, wait)?;
            let mut store = Self::open_with(path, true)?;
            store.shared = Some(wait);
            store
        };
        Ok(store)
    }

    /// Opens the pack at `path` for reading, without a lock. The pack must
    /// exist. One that is compacted while it is read is read again, for up to
    /// [`SHARED_LOCK_WAIT`].
    pub fn open_read(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let mut attempts = Attempts::over(SHARED_LOCK_WAIT);
        loop {
            match Self::open_with(identity_of(&path)?, false) {
                Err(e) if replaced(&e) && attempts.pause() => {}
                opened => return opened,
            }
        }
    }

    /// How long this handle retries an error a compaction passes through: the
    /// file was replaced while it was read, or, on another machine, the file
    /// is missing, the handle is stale, or the file just opened is not a pack.
    /// The default is [`SHARED_LOCK_WAIT`]. [`Duration::ZERO`] tries once. The
    /// error that stays is returned with the error from the file system as its
    /// cause.
    pub fn set_read_retry(&mut self, wait: Duration) {
        self.read_retry = wait;
    }

    /// Removes a lock a crashed writer left. The caller knows no writer is
    /// alive; nothing here checks.
    pub fn break_lock(path: impl AsRef<Path>) -> io::Result<bool> {
        let path = identity_of(path.as_ref())?;
        match fs::remove_file(lock_path(&path)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// The pack file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Length of the pack file, including any torn tail.
    pub fn len(&self) -> io::Result<u64> {
        Ok(fs::metadata(&self.path)?.len())
    }

    /// Whether the pack holds no path.
    pub fn is_empty(&self) -> io::Result<bool> {
        let mut inner = self.lock_inner()?;
        self.refresh(&mut inner)?;
        Ok(inner.live.is_empty())
    }

    /// Bytes the live records occupy, framing, magic and index included: the
    /// pack after a compaction is exactly this long.
    pub fn live_bytes(&self) -> io::Result<u64> {
        let mut inner = self.lock_inner()?;
        self.refresh(&mut inner)?;
        Ok(inner.live_bytes)
    }

    /// Rewrites the pack with one record per live path, in path order, and
    /// renames it over the old one. The tree and every proof are untouched:
    /// they are over entry bytes, and every live path keeps its bytes.
    pub fn compact(&self) -> io::Result<Compacted> {
        self.need_writer()?;
        let mut inner = self.lock_inner()?;
        let _lock = self.begin(&mut inner)?;
        self.refresh(&mut inner)?;
        let before = inner.valid_len;
        let (temp, mut out) = create_temp(&self.path, "compacting")?;
        let bound = inner.bound;
        let magic: &[u8] = if bound { PACK_MAGIC_V3 } else { PACK_MAGIC };
        let res = (|| -> io::Result<(u64, BTreeMap<String, Slot>)> {
            out.write_all(magic)?;
            let current: Vec<(String, Slot)> = inner
                .live
                .iter()
                .map(|(path, slot)| (path.clone(), *slot))
                .collect();
            let names = current
                .iter()
                .fold(0u64, |n, (p, _)| n.saturating_add(p.len() as u64));
            let first = (PACK_MAGIC.len() as u64).saturating_add(index_len(current.len(), names));
            let mut offset = first;
            let mut live = BTreeMap::new();
            let mut records = Vec::with_capacity(current.len());
            for (path, slot) in &current {
                let stored = read_record(&mut inner.file, slot, bound)?;
                let record = encode_stored(
                    KIND_PUT,
                    slot.codec,
                    path,
                    &stored,
                    slot.raw,
                    bound.then_some(offset),
                )?;
                let body_at = offset + (HEAD_LEN + path.len()) as u64;
                live.insert(
                    path.clone(),
                    Slot {
                        start: offset,
                        offset: body_at,
                        stored: slot.stored,
                        raw: slot.raw,
                        codec: slot.codec,
                    },
                );
                offset += record.len() as u64;
                records.push(record);
            }
            let index = encode_index(offset, &live, bound.then_some(magic.len() as u64))?;
            if (PACK_MAGIC.len() as u64) + (index.len() as u64) != first {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "pack index does not fit in the reserved prefix",
                ));
            }
            out.write_all(&index)?;
            for record in &records {
                out.write_all(record)?;
            }
            out.sync_all()?;
            drop(out);
            fs::rename(&temp, &self.path)?;
            Ok((offset, live))
        })();
        let (offset, live) = match res {
            Ok(v) => v,
            Err(e) => {
                let _ = fs::remove_file(&temp);
                return Err(e);
            }
        };
        let file = match reopen_write(&self.path, &mut inner.file) {
            Ok(file) => file,
            Err(e) => {
                inner.dead = true;
                return Err(e);
            }
        };
        let live_bytes = offset;
        // The directory entry now names the new inode. A directory fsync
        // failure does not undo that, and must not report the compaction as
        // failed: the caller would keep writing a handle that is current.
        let dir_sync = sync_parent(&self.path).is_err();
        let turn = inner.turn.take();
        *inner = Inner {
            file,
            valid_len: offset,
            live,
            live_bytes,
            dead: false,
            dir_sync,
            torn: false,
            turn,
            bound,
        };
        Ok(Compacted {
            before,
            after: offset,
            paths: inner.live.len(),
        })
    }

    fn lock_inner(&self) -> io::Result<MutexGuard<'_, Inner>> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("pack store mutex poisoned"))?;
        if guard.dead {
            return Err(io::Error::other(
                "pack was replaced but the new file could not be opened",
            ));
        }
        Ok(guard)
    }

    fn open_with(path: PathBuf, writer: bool) -> io::Result<Self> {
        let inner = load(&path, writer)?;
        Ok(Self {
            path,
            writer,
            shared: None,
            read_retry: SHARED_LOCK_WAIT,
            inner: Arc::new(Mutex::new(inner)),
            lock_file: None,
        })
    }

    fn need_writer(&self) -> io::Result<()> {
        if self.writer {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is open for reading", self.path.display()),
            ))
        }
    }

    fn retry_dir(&self, inner: &mut Inner) {
        if inner.dir_sync && sync_parent(&self.path).is_ok() {
            inner.dir_sync = false;
        }
    }

    /// For a shared writer, takes the lock, reads what other writers appended
    /// and drops a torn tail a crashed writer left; the change follows while
    /// the returned lock is held. An exclusive writer, and one in a turn,
    /// which began with the same steps, has only a change of its own that
    /// failed to settle.
    fn begin(&self, inner: &mut Inner) -> io::Result<Option<ChangeLock>> {
        self.retry_dir(inner);
        let wait = match self.shared {
            Some(wait) if inner.turn.is_none() => wait,
            _ => {
                settle(inner)?;
                return Ok(None);
            }
        };
        let lock = acquire(&self.path, wait)?;
        self.follow(inner, &lock)?;
        Ok(Some(lock))
    }

    /// Reads what other writers appended and drops a torn tail, while `lock`
    /// is held.
    ///
    /// On a network file system another machine can have compacted the pack
    /// without this one knowing. The path is opened for that, since a look at
    /// it may be answered from memory. The number of the file that is open
    /// here tells nothing once the server deleted it, because the pack in its
    /// place can have the same one. A lock on it does: the server has none
    /// for a file that is gone.
    fn follow(&self, inner: &mut Inner, lock: &ChangeLock) -> io::Result<()> {
        self.retry_passing(inner, |inner| self.follow_once(inner, lock))
    }

    fn follow_once(&self, inner: &mut Inner, lock: &ChangeLock) -> io::Result<()> {
        check_fault(&self.path)?;
        let now = File::open(&self.path)?;
        let turn = lock.turn.is_some();
        // Without kernel locks an error may say no more than that.
        let gone = see_others(&inner.file).is_err_and(|e| turn || stale(&e));
        if gone || file_replaced(&self.path, &now.metadata()?, &inner.file)? {
            if turn {
                // Appending to less than what the others appended would
                // overwrite it, so a writer has to know that it sees all.
                see_others(&now)?;
            }
            self.reload(inner)?;
        } else if inner.file.metadata()?.len() > inner.valid_len {
            scan(inner)?;
        }
        if inner.file.metadata()?.len() > inner.valid_len {
            inner.torn = true;
        }
        settle(inner)
    }

    /// Reads the file the path names now in place of the one that is open.
    fn reload(&self, inner: &mut Inner) -> io::Result<()> {
        let fresh = load(&self.path, self.writer)?;
        let turn = inner.turn.take();
        *inner = Inner { turn, ..fresh };
        Ok(())
    }

    /// One attempt at a turn: `None` while another turn at this handle, or
    /// another writer of the pack, is there.
    fn try_turn(&self) -> io::Result<Option<StoreTurn>> {
        let mut inner = self.lock_inner()?;
        if inner.turn.is_some() {
            return Ok(None);
        }
        let Some(turn) = FileTurn::try_take(&turn_path(&self.path))? else {
            return Ok(None);
        };
        let order = turn.order().to_string();
        let held = if self.shared.is_some() {
            let Some(lock) = lock_in_turn(&self.path, &turn)? else {
                return Ok(None);
            };
            Some(lock)
        } else {
            None
        };
        let held = ChangeLock {
            _lock: held,
            turn: Some(turn),
        };
        self.follow(&mut inner, &held)?;
        inner.turn = Some(held);
        Ok(Some(StoreTurn::new(
            order,
            PackTurn(Arc::clone(&self.inner)),
        )))
    }

    /// Reads records a writer appended since, or reopens the pack when a
    /// compaction replaced the file. An exclusive writer's view is its own.
    fn refresh(&self, inner: &mut Inner) -> io::Result<()> {
        self.retry_passing(inner, |inner| self.refresh_once(inner))
    }

    fn refresh_once(&self, inner: &mut Inner) -> io::Result<()> {
        check_fault(&self.path)?;
        self.retry_dir(inner);
        let alone = self.writer && self.shared.is_none();
        if alone || inner.turn.is_some() {
            settle(inner)?;
        }
        if alone {
            return Ok(());
        }
        let meta = fs::metadata(&self.path)?;
        if file_replaced(&self.path, &meta, &inner.file)? {
            return self.reload(inner);
        }
        // Longer: another writer appended. Shorter than the records read from
        // it: a compacted pack that has the number of the file that is gone.
        if meta.len() != inner.valid_len {
            // Pages from before these records would make one of them look
            // damaged, and the scan would pass over it. Without the lock the
            // scan reads what there is, as on a local file system.
            if see_others(&inner.file).is_err_and(|e| stale(&e)) {
                return self.reload(inner);
            }
            scan(inner)?;
        }
        Ok(())
    }

    /// Runs `once`, and when the file system says the pack was replaced,
    /// opens it again until [`Self::read_retry`] is spent. An error that
    /// stays carries the file-system error as its cause.
    fn retry_passing(
        &self,
        inner: &mut Inner,
        mut once: impl FnMut(&mut Inner) -> io::Result<()>,
    ) -> io::Result<()> {
        let start = Instant::now();
        let mut pause = Duration::from_millis(1);
        loop {
            match once(inner) {
                Ok(()) => return Ok(()),
                Err(e) if passing(&e) => {
                    if self.read_retry.saturating_sub(start.elapsed()).is_zero() {
                        return Err(with_cause(e));
                    }
                    match self.reload(inner) {
                        Ok(()) => return Ok(()),
                        Err(re) if !passing(&re) => return Err(re),
                        Err(re) => {
                            let left = self.read_retry.saturating_sub(start.elapsed());
                            if left.is_zero() {
                                return Err(with_cause(re));
                            }
                            std::thread::sleep(pause.min(left));
                            pause = (pause * 2).min(Duration::from_millis(16));
                        }
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn append(&self, inner: &mut Inner, kind: u8, path: &str, body: &[u8]) -> io::Result<Slot> {
        self.need_writer()?;
        // `MAX_BODY_LEN` is this bound: what fits the four-byte raw length.
        let raw = u32::try_from(body.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "body over 4 GiB"))?;
        let (codec, stored) = if kind == KIND_PUT && body.len() >= COMPRESS_FROM {
            let packed = miniz_oxide::deflate::compress_to_vec(body, DEFLATE_LEVEL);
            if (packed.len() as u128) * 10 < (body.len() as u128) * 9 {
                (CODEC_DEFLATE, packed)
            } else {
                (CODEC_RAW, body.to_vec())
            }
        } else {
            (CODEC_RAW, body.to_vec())
        };
        let stored_len = u32::try_from(stored.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "stored body over 4 GiB"))?;
        let at = inner.valid_len;
        let record = encode_stored(kind, codec, path, &stored, raw, inner.bound.then_some(at))?;
        inner.torn = true;
        inner.file.seek(SeekFrom::Start(at))?;
        inner.file.write_all(&record)?;
        inner.file.sync_data()?;
        inner.torn = false;
        inner.valid_len = at + record.len() as u64;
        Ok(Slot {
            start: at,
            offset: at + (HEAD_LEN + path.len()) as u64,
            stored: stored_len,
            raw,
            codec,
        })
    }
}

/// After a record whose write or sync failed, takes the record in when it is
/// whole and cuts it off when it is not, and syncs the file. A record
/// appended over the head of a longer one that was cut short would leave the
/// rest of that one behind it, where nothing can be read as a record.
fn settle(inner: &mut Inner) -> io::Result<()> {
    if !inner.torn {
        return Ok(());
    }
    scan(inner)?;
    if inner.file.metadata()?.len() > inner.valid_len {
        inner.file.set_len(inner.valid_len)?;
    }
    inner.file.sync_all()?;
    inner.torn = false;
    Ok(())
}

/// Whether an error says that a network file system has no such file any
/// more. The pack is there as long as its path is, so another machine put a
/// new one in the place of this one.
fn stale(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::StaleNetworkFileHandle
}

/// Whether the path names another file than `file`, as far as their numbers
/// tell. See [`PackStore::follow`] for how far that is.
fn file_replaced(path: &Path, path_meta: &fs::Metadata, file: &File) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        let fd = match file.metadata() {
            Err(e) if stale(&e) => return Ok(true),
            fd => fd?,
        };
        Ok(path_meta.ino() != fd.ino() || path_meta.dev() != fd.dev())
    }
    #[cfg(windows)]
    {
        // The standard library gives the index of a file on nightly compilers only.
        use winapi_util::file::information;
        let _ = path_meta;
        let named = information(File::open(path)?)?;
        let open = information(file)?;
        Ok(named.file_index() != open.file_index()
            || named.volume_serial_number() != open.volume_serial_number())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, path_meta, file);
        Ok(true)
    }
}

/// Opens the pack file and reads its records.
fn load(path: &Path, writer: bool) -> io::Result<Inner> {
    check_fault(path)?;
    let file = OpenOptions::new()
        .read(true)
        .write(writer)
        .create(writer)
        .open(path)?;
    let mut inner = Inner {
        file,
        valid_len: 0,
        live: BTreeMap::new(),
        live_bytes: PACK_MAGIC.len() as u64 + index_len(0, 0),
        dead: false,
        dir_sync: false,
        torn: false,
        turn: None,
        bound: false,
    };
    let _ = see_others(&inner.file);
    let len = inner.file.metadata()?.len();
    if len < PACK_MAGIC.len() as u64 {
        // A file cut inside the magic holds no record. A writer takes it
        // over when its bytes are a prefix of a magic this code knows;
        // anything else, and every reader, leaves the file as it is.
        let mut got = vec![0u8; len as usize];
        if len > 0 {
            inner.file.seek(SeekFrom::Start(0))?;
            inner.file.read_exact(&mut got)?;
        }
        let prefix = [PACK_MAGIC, PACK_MAGIC_V1, PACK_MAGIC_V3]
            .iter()
            .any(|magic| magic.starts_with(&got));
        if !(writer && prefix) {
            let why = if len == 0 {
                "is empty, not a pack"
            } else {
                "is not a pack"
            };
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} {why}", path.display()),
            ));
        }
        inner.file.set_len(0)?;
        inner.file.seek(SeekFrom::Start(0))?;
        inner.file.write_all(PACK_MAGIC_V3)?;
        inner.file.sync_all()?;
        inner.valid_len = PACK_MAGIC_V3.len() as u64;
        inner.bound = true;
    } else {
        let mut magic = vec![0u8; PACK_MAGIC.len()];
        inner.file.seek(SeekFrom::Start(0))?;
        let (indexed, bound) = match inner.file.read_exact(&mut magic) {
            Ok(()) if magic == PACK_MAGIC_V3 => (true, true),
            Ok(()) if magic == PACK_MAGIC => (true, false),
            Ok(()) if magic == PACK_MAGIC_V1 => (false, false),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{} is not a pack", path.display()),
                ))
            }
        };
        inner.bound = bound;
        inner.valid_len = PACK_MAGIC.len() as u64;
        if indexed {
            read_index(&mut inner, len)?;
        }
        if indexed && inner.valid_len == PACK_MAGIC.len() as u64 {
            skip_unusable_index(&mut inner, len)?;
        }
        scan(&mut inner)?;
    }
    // `sync_all` on the pack fd does not persist its directory entry.
    if writer {
        sync_parent(path)?;
    }
    #[cfg(test)]
    crate::meanwhile::reached(crate::meanwhile::Place::Pack);
    same_file(path, &inner.file)?;
    Ok(inner)
}

impl Drop for PackStore {
    fn drop(&mut self) {
        if let Some(file) = self.lock_file.as_ref() {
            let path = lock_path(&self.path);
            release_lock(file, &path);
            let _ = sync_parent(&path);
        }
    }
}

impl TileStore for PackStore {
    fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        let mut inner = self.lock_inner()?;
        self.refresh(&mut inner)?;
        let Some(slot) = inner.live.get(path).copied() else {
            return Ok(None);
        };
        let bound = inner.bound;
        let stored = read_record(&mut inner.file, &slot, bound)?;
        Ok(Some(unpack(&slot, stored)?))
    }

    fn put(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        check_path(path)?;
        self.need_writer()?;
        let mut inner = self.lock_inner()?;
        let _lock = self.begin(&mut inner)?;
        let slot = self.append(&mut inner, KIND_PUT, path, bytes)?;
        record_live(&mut inner, path, slot);
        Ok(())
    }

    fn create_new(&self, path: &str, bytes: &[u8]) -> io::Result<bool> {
        check_path(path)?;
        self.need_writer()?;
        let mut inner = self.lock_inner()?;
        let _lock = self.begin(&mut inner)?;
        if inner.live.contains_key(path) {
            return Ok(false);
        }
        let slot = self.append(&mut inner, KIND_PUT, path, bytes)?;
        record_live(&mut inner, path, slot);
        Ok(true)
    }

    fn delete(&self, path: &str) -> io::Result<bool> {
        self.need_writer()?;
        let mut inner = self.lock_inner()?;
        let _lock = self.begin(&mut inner)?;
        if !inner.live.contains_key(path) {
            return Ok(false);
        }
        self.append(&mut inner, KIND_DELETE, path, &[])?;
        drop_live(&mut inner, path);
        Ok(true)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        check_path(to)?;
        self.need_writer()?;
        let mut inner = self.lock_inner()?;
        let _lock = self.begin(&mut inner)?;
        let Some(slot) = inner.live.get(from).copied() else {
            return Err(io::Error::new(io::ErrorKind::NotFound, from.to_string()));
        };
        self.append(&mut inner, KIND_RENAME, from, to.as_bytes())?;
        drop_live(&mut inner, from);
        record_live(&mut inner, to, slot);
        Ok(())
    }

    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        let mut inner = self.lock_inner()?;
        self.refresh(&mut inner)?;
        Ok(inner
            .live
            .keys()
            .filter(|k| under(k, prefix))
            .cloned()
            .collect())
    }

    fn exists(&self, path: &str) -> io::Result<bool> {
        let mut inner = self.lock_inner()?;
        self.refresh(&mut inner)?;
        Ok(inner.live.contains_key(path))
    }
}

/// A turn holds the kernel lock on `<pack>.turn`, and `<pack>.lock` unless
/// the handle does for good. The changes the turn is for go through the same
/// handle.
impl SharedStore for PackStore {
    fn turn(&self, wait: Duration) -> io::Result<StoreTurn> {
        self.need_writer()?;
        // The mutex is free between two attempts: the turn that is waited for
        // may be at this handle, and has changes to make through it.
        wait_for(
            self.path.display(),
            wait,
            || next_in_line(&self.path),
            || self.try_turn(),
        )
    }
}

/// The turn at a pack handle, given back on drop.
struct PackTurn(Arc<Mutex<Inner>>);

impl Drop for PackTurn {
    fn drop(&mut self) {
        // Under the mutex: a change that began as part of this turn ends
        // before the locks go.
        self.0.lock().unwrap_or_else(|e| e.into_inner()).turn = None;
    }
}

/// A new file beside the pack, named for what it is made for.
fn create_temp(pack_path: &Path, what: &str) -> io::Result<(PathBuf, File)> {
    let parent = pack_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base = pack_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("pack");
    loop {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp = parent.join(format!(".{base}.{what}-{}-{seq}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&temp) {
            Ok(file) => return Ok((temp, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

fn under(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    let prefix = prefix
        .strip_suffix('/')
        .filter(|p| !p.is_empty())
        .unwrap_or(prefix);
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn check_path(path: &str) -> io::Result<()> {
    if path.is_empty()
        || path.len() > u16::MAX as usize
        || path.contains('\0')
        || path.starts_with('/')
        || path
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("store path {path:?} is not a relative path of plain components"),
        ));
    }
    Ok(())
}

fn lock_path(pack: &Path) -> PathBuf {
    beside(pack, ".lock")
}

fn turn_path(pack: &Path) -> PathBuf {
    beside(pack, ".turn")
}

/// Takes the locks of `pack` for one change, waiting up to `wait` for them.
fn acquire(pack: &Path, wait: Duration) -> io::Result<ChangeLock> {
    let mut refused = None;
    let taken = wait_for(
        lock_path(pack).display(),
        wait,
        || next_in_line(pack),
        || {
            refused = None;
            match try_acquire(pack) {
                // While its holder removes the lock file, Windows refuses to
                // open that name. It may be free a moment later.
                Err(e) if cfg!(windows) && e.kind() == io::ErrorKind::PermissionDenied => {
                    refused = Some(e);
                    Ok(None)
                }
                attempt => attempt,
            }
        },
    );
    refused.map_or(taken, Err)
}

/// One attempt at the place next in line for a turn at `pack`, which is
/// nothing to wait for where there is no kernel lock.
fn next_in_line(pack: &Path) -> io::Result<Option<Option<FileTurn>>> {
    match FileTurn::try_next(&turn_path(pack)) {
        Err(e) if e.kind() == io::ErrorKind::Unsupported => Ok(Some(None)),
        next => Ok(next?.map(Some)),
    }
}

/// One attempt at the locks of `pack` for a change: `None` while another
/// writer has them. Without a kernel lock `<pack>.lock` is the only one, and
/// one that a crash left stays until [`PackStore::break_lock`].
fn try_acquire(pack: &Path) -> io::Result<Option<ChangeLock>> {
    let turn = match FileTurn::try_take(&turn_path(pack)) {
        Ok(Some(turn)) => turn,
        Ok(None) => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::Unsupported => {
            let path = lock_path(pack);
            return Ok(new_lock(&path, &lock_token())?.map(|file| ChangeLock {
                _lock: Some(LockFile { path, file }),
                turn: None,
            }));
        }
        Err(e) => return Err(e),
    };
    Ok(lock_in_turn(pack, &turn)?.map(|lock| ChangeLock {
        _lock: Some(lock),
        turn: Some(turn),
    }))
}

/// `<pack>.lock` for a writer whose turn it is: `None` while a writer that
/// takes no turns has it. One that an earlier turn left is removed first.
fn lock_in_turn(pack: &Path, turn: &FileTurn) -> io::Result<Option<LockFile>> {
    let path = lock_path(pack);
    let file = match link_lock(pack, &path, turn)? {
        Some(file) => Some(file),
        None if clear_left(&path, turn)? => link_lock(pack, &path, turn)?,
        None => None,
    };
    Ok(file.map(|file| LockFile { path, file }))
}

/// Puts `<pack>.lock` in place with the text of `turn` in it from the moment
/// it is there; `None` when something else is. The text goes to a file of its
/// own, which is then linked to the path and never written again: where a
/// kernel lock ends at the machine, a writer on another one has a turn at the
/// same time, and this lock is what keeps the two apart.
fn link_lock(pack: &Path, lock: &Path, turn: &FileTurn) -> io::Result<Option<File>> {
    if lock.symlink_metadata().is_ok() {
        return Ok(None);
    }
    let text = turn.lock_text();
    let (temp, mut file) = create_temp(pack, "locking")?;
    let linked = file
        .write_all(text.as_bytes())
        .map(|()| fs::hard_link(&temp, lock));
    let _ = fs::remove_file(&temp);
    match linked? {
        Ok(()) => Ok(Some(file)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(None),
        // A file system without hard links: the lock is there a moment
        // before its text, and a crash in that moment takes `break_lock`.
        Err(_) => new_lock(lock, &text),
    }
}

/// Removes the lock at `path` when an earlier turn left it, and says whether
/// the path is free.
fn clear_left(path: &Path, turn: &FileTurn) -> io::Result<bool> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e),
    };
    let mut text = Vec::new();
    file.read_to_end(&mut text)?;
    if !turn.follows(&text) {
        return Ok(false);
    }
    release_lock(&file, path);
    Ok(true)
}

/// `<pack>.lock` for the one writer of a pack. One that a crashed shared
/// writer left is removed first.
fn take_exclusive(pack: &Path) -> io::Result<File> {
    let lock = lock_path(pack);
    let refused = match take_lock(&lock) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => e,
        other => return other,
    };
    let left_in_a_turn = fs::read(&lock).is_ok_and(|text| text.starts_with(TURN_WORD.as_bytes()));
    if left_in_a_turn {
        // Where the turn cannot be had, nobody can tell that the lock is
        // left over, and it is respected.
        if let Ok(Some(turn)) = FileTurn::try_take(&turn_path(pack)) {
            if clear_left(&lock, &turn)? {
                return take_lock(&lock);
            }
        }
    }
    Err(refused)
}

fn take_lock(lock: &Path) -> io::Result<File> {
    new_lock(lock, &lock_token())?.ok_or_else(|| busy(lock.display()))
}

/// Text no other lock has.
fn lock_token() -> String {
    format!(
        "{} {} {}\n",
        std::process::id(),
        LOCK_SEQ.fetch_add(1, Ordering::Relaxed),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    )
}

/// Creates `lock` with `text` in it; `None` when it is there already.
fn new_lock(lock: &Path, text: &str) -> io::Result<Option<File>> {
    match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(lock)
    {
        Ok(mut file) => {
            if let Err(e) = file.write_all(text.as_bytes()) {
                let _ = fs::remove_file(lock);
                return Err(e);
            }
            if let Err(e) = file.sync_all().and_then(|()| sync_parent(lock)) {
                let _ = fs::remove_file(lock);
                return Err(e);
            }
            Ok(Some(file))
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(None),
        Err(e) => Err(e),
    }
}

/// The path whose lock and turn belong to the file `path` names.
fn prepare_path(path: PathBuf) -> io::Result<PathBuf> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir(parent)?;
        }
    }
    identity_of(&path)
}

/// Resolves symbolic links and `..`, then picks one hard link in that
/// directory. A link outside the directory, or two lock files, is refused.
fn identity_of(path: &Path) -> io::Result<PathBuf> {
    let canon = canonical_pack(path)?;
    let id = match file_id_path(&canon) {
        Ok(id) => id,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(canon),
        Err(e) => return Err(e),
    };
    if id.nlink == 1 {
        // The file has no other name, so its directory needs no search.
        return Ok(canon);
    }
    let parent = canon.parent().unwrap_or(Path::new("."));
    let entries = fs::read_dir(parent)?.collect::<io::Result<Vec<_>>>()?;
    #[cfg(test)]
    crate::meanwhile::reached(crate::meanwhile::Place::Names);
    let mut names = Vec::new();
    for entry in entries {
        let child = entry.path();
        // The temporary file of another writer can be gone by now.
        if !unless_gone(fs::symlink_metadata(&child))?.is_some_and(|meta| meta.is_file()) {
            continue;
        }
        let Ok(other) = file_id_path(&child) else {
            continue;
        };
        if other.dev == id.dev && other.ino == id.ino {
            names.push(entry.file_name());
        }
    }
    if names.is_empty() {
        return Ok(canon);
    }
    if id.nlink > names.len() as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} has {} hard links and this directory has {}",
                canon.display(),
                id.nlink,
                names.len()
            ),
        ));
    }
    names.sort();
    let locked: Vec<_> = names
        .iter()
        .filter(|name| lock_path(&parent.join(name)).exists())
        .cloned()
        .collect();
    if locked.len() > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} has more than one lock file", canon.display()),
        ));
    }
    let chosen = locked.first().unwrap_or(&names[0]);
    Ok(parent.join(chosen))
}

fn canonical_pack(path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "pack path has no file name"))?;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => match fs::canonicalize(path) {
            Ok(found) => Ok(found),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is a symbolic link", path.display()),
            )),
            Err(e) => Err(e),
        },
        Ok(meta) if meta.is_dir() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is a directory", path.display()),
        )),
        Ok(_) => fs::canonicalize(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let parent = match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => Path::new("."),
            };
            Ok(fs::canonicalize(parent)?.join(name))
        }
        Err(e) => Err(e),
    }
}

struct FileId {
    dev: u64,
    ino: u64,
    nlink: u64,
}

fn file_id_path(path: &Path) -> io::Result<FileId> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(path)?;
        Ok(FileId {
            dev: meta.dev(),
            ino: meta.ino(),
            nlink: meta.nlink(),
        })
    }
    #[cfg(windows)]
    {
        let file = File::open(path)?;
        file_id_file(&file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this platform does not report a device and inode, so two names of one pack cannot be told apart",
        ))
    }
}

fn file_id_file(file: &File) -> io::Result<FileId> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        Ok(FileId {
            dev: meta.dev(),
            ino: meta.ino(),
            nlink: meta.nlink(),
        })
    }
    #[cfg(windows)]
    {
        let info = winapi_util::file::information(file)?;
        Ok(FileId {
            dev: info.volume_serial_number(),
            ino: info.file_index(),
            nlink: info.number_of_links(),
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this platform does not report a device and inode, so two names of one pack cannot be told apart",
        ))
    }
}

const REPLACED: &str = "pack file changed while it was opened";

/// The open file is the one `path` names now. A replacement between the
/// lookup and the open is refused rather than locked under the old name.
fn same_file(path: &Path, file: &File) -> io::Result<()> {
    let named = file_id_path(path)?;
    let open = file_id_file(file)?;
    if named.dev != open.dev || named.ino != open.ino {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, REPLACED));
    }
    Ok(())
}

/// Whether a compaction replaced the pack while it was read. The pack at the
/// path now holds the same paths and is read in its place.
fn replaced(err: &io::Error) -> bool {
    err.to_string() == REPLACED
}

/// An error a reader can see for a moment after a compaction: the pack was
/// replaced while it was read, or, after one on another machine, the name is
/// gone, the handle is stale, or the new file was caught before its magic was
/// written.
fn passing(err: &io::Error) -> bool {
    replaced(err)
        || err.kind() == io::ErrorKind::NotFound
        || err.kind() == io::ErrorKind::StaleNetworkFileHandle
        || err.to_string().contains("is not a pack")
}

/// `err` returned again, with `err` itself as the cause.
fn with_cause(err: io::Error) -> io::Error {
    let message = err.to_string();
    let kind = err.kind();
    io::Error::new(
        kind,
        WithCause {
            message,
            source: err,
        },
    )
}

#[derive(Debug)]
struct WithCause {
    message: String,
    source: io::Error,
}

impl std::fmt::Display for WithCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for WithCause {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

#[cfg(test)]
#[derive(Clone, Copy)]
enum Fault {
    NotFound,
    Stale,
    NotAPack,
}

#[cfg(test)]
struct FaultPlan {
    once: VecDeque<Fault>,
}

#[cfg(test)]
thread_local! {
    static FAULTS: std::cell::RefCell<FaultPlan> =
        const { std::cell::RefCell::new(FaultPlan { once: VecDeque::new() }) };
}

#[cfg(test)]
fn push_fault(fault: Fault) {
    FAULTS.with(|slot| slot.borrow_mut().once.push_back(fault));
}

#[cfg(test)]
fn clear_faults() {
    FAULTS.with(|slot| {
        slot.borrow_mut().once.clear();
    });
}

fn check_fault(path: &Path) -> io::Result<()> {
    #[cfg(test)]
    {
        let fault = FAULTS.with(|slot| slot.borrow_mut().once.pop_front());
        if let Some(fault) = fault {
            return Err(match fault {
                Fault::NotFound => {
                    io::Error::new(io::ErrorKind::NotFound, "No such file or directory")
                }
                Fault::Stale => {
                    io::Error::new(io::ErrorKind::StaleNetworkFileHandle, "Stale file handle")
                }
                Fault::NotAPack => io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{} is not a pack", path.display()),
                ),
            });
        }
    }
    let _ = path;
    Ok(())
}

fn sync_parent(path: &Path) -> io::Result<()> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    PosixStore::sync_dir(parent)
}

fn release_lock(file: &File, path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(mine) = file.metadata() else { return };
        let Ok(cur) = fs::metadata(path) else { return };
        if mine.ino() == cur.ino() && mine.dev() == cur.dev() {
            let _ = fs::remove_file(path);
        }
    }
    #[cfg(not(unix))]
    {
        let Ok(mut mine) = file.try_clone() else {
            return;
        };
        let mut token = String::new();
        if mine.seek(SeekFrom::Start(0)).is_err() || mine.read_to_string(&mut token).is_err() {
            return;
        }
        if fs::read_to_string(path).ok().as_ref() == Some(&token) {
            let _ = fs::remove_file(path);
        }
    }
}

fn reopen_write(path: &Path, stale: &mut File) -> io::Result<File> {
    let open = || OpenOptions::new().read(true).write(true).open(path);
    match open() {
        Ok(file) => Ok(file),
        Err(first) => {
            let Ok(placeholder) = File::open(path) else {
                return Err(first);
            };
            drop(std::mem::replace(stale, placeholder));
            open()
        }
    }
}

/// The framing of a record whose stored body is already encoded. `at` is the
/// record's offset in the file when the pack binds digests to that offset.
fn encode_stored(
    kind: u8,
    codec: u8,
    path: &str,
    stored: &[u8],
    raw: u32,
    at: Option<u64>,
) -> io::Result<Vec<u8>> {
    let path_len = u16::try_from(path.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path over 64 KiB"))?;
    let stored_len = u32::try_from(stored.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "body over 4 GiB"))?;
    let mut out = Vec::with_capacity(HEAD_LEN + path.len() + stored.len() + DIGEST_LEN);
    out.push(kind);
    out.push(codec);
    out.extend_from_slice(&path_len.to_be_bytes());
    out.extend_from_slice(&stored_len.to_be_bytes());
    out.extend_from_slice(&raw.to_be_bytes());
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(stored);
    let mut hasher = Sha256::new();
    if let Some(at) = at {
        hasher.update(at.to_be_bytes());
    }
    hasher.update(&out);
    out.extend_from_slice(&hasher.finalize());
    Ok(out)
}

/// The stored body of the `PUT` record at `slot`, checked against the
/// record's digest and head: a record an index named was not read when the
/// pack opened, so it is checked here.
fn read_record(file: &mut File, slot: &Slot, bound: bool) -> io::Result<Vec<u8>> {
    let corrupt = || io::Error::new(io::ErrorKind::InvalidData, "pack record fails its digest");
    if slot.offset < slot.start {
        return Err(corrupt());
    }
    let gap = slot.offset - slot.start;
    let mut head = [0u8; HEAD_LEN];
    file.seek(SeekFrom::Start(slot.start))?;
    file.read_exact(&mut head).map_err(|_| corrupt())?;
    let path_len = u64::from(u16::from_be_bytes([head[2], head[3]]));
    let stored_len = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
    // The head is 12 bytes. A writer places the body immediately after the
    // path, and `path_len` is at most `u16::MAX`. Allocate nothing from the
    // slot's gap until that holds.
    if head[0] != KIND_PUT
        || head[1] != slot.codec
        || gap != HEAD_LEN as u64 + path_len
        || stored_len != slot.stored
    {
        return Err(corrupt());
    }
    let span = gap + u64::from(stored_len) + DIGEST_LEN as u64;
    if span_unallocated(file, span)? {
        return Err(corrupt());
    }
    let path_len = usize::try_from(path_len).map_err(|_| corrupt())?;
    let stored_len = usize::try_from(stored_len).map_err(|_| corrupt())?;
    let mut path = vec![0u8; path_len];
    file.read_exact(&mut path).map_err(|_| corrupt())?;
    let mut stored = vec![0u8; stored_len];
    file.read_exact(&mut stored).map_err(|_| corrupt())?;
    let mut digest = [0u8; DIGEST_LEN];
    file.read_exact(&mut digest).map_err(|_| corrupt())?;
    let mut hasher = Sha256::new();
    if bound {
        hasher.update(slot.start.to_be_bytes());
    }
    hasher.update(head);
    hasher.update(&path);
    hasher.update(&stored);
    if hasher.finalize().as_slice() != digest {
        return Err(corrupt());
    }
    Ok(stored)
}

fn unpack(slot: &Slot, stored: Vec<u8>) -> io::Result<Vec<u8>> {
    match slot.codec {
        CODEC_RAW => Ok(stored),
        CODEC_DEFLATE => {
            let max_raw = inflate_limit(slot, stored.len())?;
            // The inflater grows its output as bytes arrive and stops at
            // `max_raw`: a stream that holds more fails there, and one that
            // holds less never has the rest allocated for it.
            let raw = miniz_oxide::inflate::decompress_to_vec_with_limit(&stored, max_raw)
                .map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("pack record: {e:?}"))
                })?;
            if raw.len() != max_raw {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "pack record inflates to the wrong length",
                ));
            }
            Ok(raw)
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("pack record codec {other}"),
        )),
    }
}

/// How far a DEFLATE record may inflate: the length it states, when that is
/// no more than [`MAX_BODY_LEN`] and no more than [`MAX_INFLATE_RATIO`]
/// times the bytes it stores. A larger claim is refused here, before the
/// inflater runs.
fn inflate_limit(slot: &Slot, stored_len: usize) -> io::Result<usize> {
    let claimed = usize::try_from(slot.raw)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pack record size overflows"))?;
    let possible = stored_len
        .saturating_mul(MAX_INFLATE_RATIO)
        .min(MAX_BODY_LEN);
    if claimed > possible {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "pack record claims {claimed} bytes from {stored_len} stored, more than DEFLATE can produce"
            ),
        ));
    }
    Ok(claimed)
}

/// Bytes one live path costs a compacted pack: its record and its index row.
fn live_cost(path: &str, slot: &Slot) -> u64 {
    (HEAD_LEN + path.len() + DIGEST_LEN + INDEX_PER_PATH + path.len()) as u64
        + u64::from(slot.stored)
}

fn record_live(inner: &mut Inner, path: &str, slot: Slot) {
    if let Some(old) = inner.live.insert(path.to_string(), slot) {
        inner.live_bytes -= live_cost(path, &old);
    }
    inner.live_bytes += live_cost(path, &slot);
}

fn drop_live(inner: &mut Inner, path: &str) {
    if let Some(old) = inner.live.remove(path) {
        inner.live_bytes -= live_cost(path, &old);
    }
}

/// The index record of a compacted pack: the length it covers and, per live
/// path in path order, where the body sits.
fn encode_index(
    covered: u64,
    live: &BTreeMap<String, Slot>,
    at: Option<u64>,
) -> io::Result<Vec<u8>> {
    let mut body = Vec::with_capacity(INDEX_FIXED + live.len() * INDEX_PER_PATH);
    body.extend_from_slice(&covered.to_be_bytes());
    let n = u32::try_from(live.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many paths"))?;
    body.extend_from_slice(&n.to_be_bytes());
    for (path, slot) in live {
        let len = u16::try_from(path.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path over 64 KiB"))?;
        body.extend_from_slice(&len.to_be_bytes());
        body.extend_from_slice(path.as_bytes());
        body.extend_from_slice(&slot.start.to_be_bytes());
        body.extend_from_slice(&slot.offset.to_be_bytes());
        body.extend_from_slice(&slot.stored.to_be_bytes());
        body.extend_from_slice(&slot.raw.to_be_bytes());
        body.push(slot.codec);
    }
    let raw = u32::try_from(body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "index over 4 GiB"))?;
    encode_stored(KIND_INDEX, CODEC_RAW, "", &body, raw, at)
}

/// Takes the live table from a v2 pack's index record when its digest
/// holds, every slot lies inside the covered region and the covered region
/// lies inside the file; `valid_len` then moves to the end of that region.
/// A missing or unusable index leaves `inner` as it was, and the scan reads
/// every record.
fn read_index(inner: &mut Inner, file_len: u64) -> io::Result<()> {
    let at = inner.valid_len;
    let mut head = [0u8; HEAD_LEN];
    inner.file.seek(SeekFrom::Start(at))?;
    if inner.file.read_exact(&mut head).is_err() || head[0] != KIND_INDEX || head[1] != CODEC_RAW {
        return Ok(());
    }
    let path_len = u64::from(u16::from_be_bytes([head[2], head[3]]));
    let stored_len_u32 = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
    let record_len = (HEAD_LEN as u64)
        .checked_add(path_len)
        .and_then(|v| v.checked_add(u64::from(stored_len_u32)))
        .and_then(|v| v.checked_add(DIGEST_LEN as u64));
    let Some(end) = record_len.and_then(|n| at.checked_add(n)) else {
        return Ok(());
    };
    if path_len != 0 || end > file_len {
        return Ok(());
    }
    let framed_len = (HEAD_LEN as u64) + u64::from(stored_len_u32);
    // Hash in fixed chunks. A hole is not read into a `Vec` just because
    // the logical length reaches it.
    if span_unallocated(&inner.file, framed_len)?
        || !hash_matches(&mut inner.file, at, framed_len, inner.bound)?
    {
        return Ok(());
    }
    let Ok(stored_len) = usize::try_from(stored_len_u32) else {
        return Ok(());
    };
    let mut body = vec![0u8; stored_len];
    inner.file.seek(SeekFrom::Start(at + HEAD_LEN as u64))?;
    inner.file.read_exact(&mut body)?;
    let Some(table) = parse_index(&body, end) else {
        return Ok(());
    };
    let (covered, slots) = table;
    if covered > file_len {
        return Ok(());
    }
    let mut live = BTreeMap::new();
    let mut live_bytes = PACK_MAGIC.len() as u64 + index_len(0, 0);
    for (path, slot) in slots {
        live_bytes += live_cost(&path, &slot);
        live.insert(path, slot);
    }
    inner.live = live;
    inner.live_bytes = live_bytes;
    inner.valid_len = covered;
    Ok(())
}

/// Steps over a first record that says it is an index but could not be
/// used. The length in that head did not match its digest, so it is a
/// boundary only when it lands on EOF or on a span whose own digest matches.
/// Otherwise the file is left unchanged and this returns [`io::ErrorKind::InvalidData`].
fn skip_unusable_index(inner: &mut Inner, file_len: u64) -> io::Result<()> {
    let at = inner.valid_len;
    let mut head = [0u8; HEAD_LEN];
    inner.file.seek(SeekFrom::Start(at))?;
    if inner.file.read_exact(&mut head).is_err() || head[0] != KIND_INDEX {
        return Ok(());
    }
    let path_len = u16::from_be_bytes([head[2], head[3]]) as u64;
    let stored_len = u32::from_be_bytes([head[4], head[5], head[6], head[7]]) as u64;
    let Some(end) = (HEAD_LEN as u64)
        .checked_add(path_len)
        .and_then(|v| v.checked_add(stored_len))
        .and_then(|v| v.checked_add(DIGEST_LEN as u64))
        .and_then(|n| at.checked_add(n))
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "pack index length overflows",
        ));
    };
    if end > file_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "pack index length runs past the file",
        ));
    }
    let framed = end.saturating_sub(at).saturating_sub(DIGEST_LEN as u64);
    if span_unallocated(&inner.file, framed)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "pack index length is not backed by allocated blocks",
        ));
    }
    if end == file_len {
        inner.valid_len = end;
        return Ok(());
    }
    match probe_record(&mut inner.file, end, file_len, inner.bound)? {
        Probe::Good { .. } => {
            inner.valid_len = end;
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "pack index is corrupt and the next span is not a record",
        )),
    }
}

/// The covered length and the slots of an index body, or `None` when the
/// body is malformed or a slot does not lie between `first` and the covered
/// length.
fn parse_index(body: &[u8], first: u64) -> Option<(u64, Vec<(String, Slot)>)> {
    let covered = u64::from_be_bytes(body.get(..8)?.try_into().ok()?);
    let n = u32::from_be_bytes(body.get(8..12)?.try_into().ok()?) as usize;
    if covered < first || n > body.len() / INDEX_PER_PATH {
        return None;
    }
    let mut at = INDEX_FIXED;
    let mut slots = Vec::with_capacity(n);
    for _ in 0..n {
        let len = u16::from_be_bytes(body.get(at..at + 2)?.try_into().ok()?) as usize;
        at += 2;
        let path = std::str::from_utf8(body.get(at..at + len)?)
            .ok()?
            .to_string();
        at += len;
        let row = body.get(at..at + INDEX_PER_PATH - 2)?;
        at += INDEX_PER_PATH - 2;
        let slot = Slot {
            start: u64::from_be_bytes(row[..8].try_into().ok()?),
            offset: u64::from_be_bytes(row[8..16].try_into().ok()?),
            stored: u32::from_be_bytes(row[16..20].try_into().ok()?),
            raw: u32::from_be_bytes(row[20..24].try_into().ok()?),
            codec: row[24],
        };
        let stop = slot
            .offset
            .checked_add(u64::from(slot.stored) + DIGEST_LEN as u64)?;
        // The offsets are bytes of the file: a sum that does not fit in a
        // u64 is a slot outside any pack, refused like one out of bounds.
        // A writer places the body immediately after the 12-byte head and the
        // path (`path` fits in a `u16`). A wider gap is not allocatable.
        if slot.start < first
            || slot.offset.checked_sub(slot.start) != Some((HEAD_LEN + len) as u64)
            || stop > covered
        {
            return None;
        }
        slots.push((path, slot));
    }
    (at == body.len()).then_some((covered, slots))
}

/// Reads records from `valid_len` to the end of the file one at a time,
/// applying each whose digest holds.
///
/// A short head, or a head whose declared end runs past EOF, is a torn tail:
/// `valid_len` stays at the last good record so the writer can truncate it.
/// A full span whose digest does not match is corruption. The scan resyncs
/// to a later span whose digest matches and does not cut at the mismatch.
/// If that span cannot be found without ignoring an unsearched region, this
/// returns [`io::ErrorKind::InvalidData`] and does not move `valid_len`.
fn scan(inner: &mut Inner) -> io::Result<()> {
    let bound = inner.bound;
    let mut at = inner.valid_len;
    let end = inner.file.metadata()?.len();
    loop {
        if at >= end {
            break;
        }
        match probe_record(&mut inner.file, at, end, bound)? {
            Probe::Torn => break,
            Probe::Good {
                rec_end,
                kind,
                codec,
                path,
                stored,
                raw,
                rename_to,
            } => {
                if let Some(path) = path {
                    let slot = Slot {
                        start: at,
                        offset: at + HEAD_LEN as u64 + path.len() as u64,
                        stored,
                        raw,
                        codec,
                    };
                    match kind {
                        KIND_PUT => record_live(inner, &path, slot),
                        KIND_DELETE => drop_live(inner, &path),
                        KIND_RENAME => {
                            if let Some(to) = rename_to {
                                if let Some(moved) = inner.live.remove(&path) {
                                    inner.live_bytes -= live_cost(&path, &moved);
                                    record_live(inner, &to, moved);
                                }
                            }
                        }
                        KIND_INDEX => {}
                        _ => {}
                    }
                }
                at = rec_end;
            }
            Probe::Mismatch { rec_end } => {
                match resync(&mut inner.file, at, Some(rec_end), end, bound)? {
                    Resync::Found(next) if next > at => at = next,
                    Resync::NoneInFile => break,
                    Resync::Found(_) | Resync::Incomplete => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "pack record fails its digest; suffix left untouched",
                        ));
                    }
                }
            }
            Probe::Hostile { rec_end } => match resync(&mut inner.file, at, rec_end, end, bound)? {
                Resync::Found(next) if next > at => at = next,
                Resync::NoneInFile => break,
                Resync::Found(_) | Resync::Incomplete => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "pack record length is not backed by allocated blocks",
                    ));
                }
            },
        }
    }
    inner.valid_len = at;
    Ok(())
}

const HASH_CHUNK: usize = 8 * 1024;
/// Byte-scan budget used when a declared length is not trusted. The common
/// case (length intact, payload damaged) is the probe of the claimed next
/// offset and does not use this window.
const RESYNC_WINDOW: u64 = 64 * 1024;

enum Probe {
    /// The file ends before this header's declared span.
    Torn,
    /// The declared span was fully present and its digest did not match.
    Mismatch { rec_end: u64 },
    /// The span overflows, or it is a hole far larger than the blocks the
    /// file has allocated. `rec_end` is set when the declared end is known.
    Hostile { rec_end: Option<u64> },
    Good {
        rec_end: u64,
        kind: u8,
        codec: u8,
        path: Option<String>,
        stored: u32,
        raw: u32,
        rename_to: Option<String>,
    },
}

enum Resync {
    Found(u64),
    /// The suffix through EOF was searched and holds no digest-valid record.
    NoneInFile,
    /// Unsearched bytes remain. The caller must not truncate.
    Incomplete,
}

/// `true` when `span` is far larger than the blocks the file has allocated.
/// Logical size alone is not enough: a sparse hole reads back as zeros and
/// would otherwise be allocated in full before its digest is checked.
fn span_unallocated(file: &File, span: u64) -> io::Result<bool> {
    const MIN_SUSPECT: u64 = 1024 * 1024;
    if span < MIN_SUSPECT {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        let allocated = meta.blocks().saturating_mul(512);
        if allocated == 0 {
            return Ok(true);
        }
        // Factor of 4 leaves room for modest filesystem compression. A
        // punched multi-megabyte hole is still far below the claim.
        Ok(span > allocated.saturating_mul(4).saturating_add(MIN_SUSPECT))
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        Ok(false)
    }
}

/// SHA-256 of the `framed_len` bytes at `at`, compared with the 32 bytes
/// that follow them. The body is never buffered.
fn hash_matches(file: &mut File, at: u64, framed_len: u64, bound: bool) -> io::Result<bool> {
    file.seek(SeekFrom::Start(at))?;
    let mut hasher = Sha256::new();
    if bound {
        hasher.update(at.to_be_bytes());
    }
    let mut left = framed_len;
    let mut buf = [0u8; HASH_CHUNK];
    while left > 0 {
        let n = std::cmp::min(left, buf.len() as u64) as usize;
        file.read_exact(&mut buf[..n])?;
        hasher.update(&buf[..n]);
        left -= n as u64;
    }
    let mut digest = [0u8; DIGEST_LEN];
    file.read_exact(&mut digest)?;
    Ok(hasher.finalize().as_slice() == digest)
}

fn probe_record(file: &mut File, at: u64, end: u64, bound: bool) -> io::Result<Probe> {
    if end.saturating_sub(at) < HEAD_LEN as u64 {
        return Ok(Probe::Torn);
    }
    let mut head = [0u8; HEAD_LEN];
    file.seek(SeekFrom::Start(at))?;
    match file.read_exact(&mut head) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(Probe::Torn),
        Err(e) => return Err(e),
    }
    let kind = head[0];
    let codec = head[1];
    let path_len_u = u16::from_be_bytes([head[2], head[3]]);
    let stored_u = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
    let raw = u32::from_be_bytes([head[8], head[9], head[10], head[11]]);
    let path_len = u64::from(path_len_u);
    let stored_len = u64::from(stored_u);
    let Some(framed) = (HEAD_LEN as u64)
        .checked_add(path_len)
        .and_then(|v| v.checked_add(stored_len))
    else {
        return Ok(Probe::Hostile { rec_end: None });
    };
    let Some(rec_end) = at
        .checked_add(framed)
        .and_then(|v| v.checked_add(DIGEST_LEN as u64))
    else {
        return Ok(Probe::Hostile { rec_end: None });
    };
    if rec_end > end {
        return Ok(Probe::Torn);
    }
    if span_unallocated(file, framed)? {
        return Ok(Probe::Hostile {
            rec_end: Some(rec_end),
        });
    }
    if !hash_matches(file, at, framed, bound)? {
        return Ok(Probe::Mismatch { rec_end });
    }
    let mut path_buf = vec![0u8; path_len as usize];
    file.seek(SeekFrom::Start(at + HEAD_LEN as u64))?;
    file.read_exact(&mut path_buf)?;
    let path = String::from_utf8(path_buf).ok();
    let rename_to = if kind == KIND_RENAME && stored_len <= u64::from(u16::MAX) {
        let mut raw_to = vec![0u8; stored_len as usize];
        file.seek(SeekFrom::Start(at + HEAD_LEN as u64 + path_len))?;
        file.read_exact(&mut raw_to)?;
        String::from_utf8(raw_to).ok()
    } else {
        None
    };
    Ok(Probe::Good {
        rec_end,
        kind,
        codec,
        path,
        stored: stored_u,
        raw,
        rename_to,
    })
}

fn resync(
    file: &mut File,
    at: u64,
    claimed_end: Option<u64>,
    file_end: u64,
    bound: bool,
) -> io::Result<Resync> {
    if let Some(claimed) = claimed_end {
        if claimed > at && claimed < file_end {
            if let Probe::Good { .. } = probe_record(file, claimed, file_end, bound)? {
                return Ok(Resync::Found(claimed));
            }
        }
    }
    let window_end = file_end.min(at.saturating_add(1).saturating_add(RESYNC_WINDOW));
    let mut pos = at.saturating_add(1);
    let mut skipped_large = false;
    while pos < window_end && pos < file_end {
        if file_end.saturating_sub(pos) < HEAD_LEN as u64 {
            break;
        }
        let mut head = [0u8; HEAD_LEN];
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut head)?;
        let kind = head[0];
        if !matches!(kind, KIND_PUT | KIND_DELETE | KIND_RENAME | KIND_INDEX) {
            pos += 1;
            continue;
        }
        let codec = head[1];
        if codec != CODEC_RAW && codec != CODEC_DEFLATE {
            pos += 1;
            continue;
        }
        let stored = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
        if u64::from(stored) > RESYNC_WINDOW {
            // Hashing a large candidate at every offset is itself a cost
            // that grows with the file. Missing one means the suffix is not
            // proven empty.
            skipped_large = true;
            pos += 1;
            continue;
        }
        if let Probe::Good { .. } = probe_record(file, pos, file_end, bound)? {
            return Ok(Resync::Found(pos));
        }
        pos += 1;
    }
    if window_end >= file_end && !skipped_large {
        Ok(Resync::NoneInFile)
    } else {
        Ok(Resync::Incomplete)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meanwhile::{self, Place};

    fn body(i: usize) -> Vec<u8> {
        format!(
            "{{\"module\":\"PETSc/3.24.{i}-foss-2026.1\",\"pad\":\"{}\"}}",
            "x".repeat(200)
        )
        .into_bytes()
    }

    fn fill(store: &PackStore, n: usize) {
        for i in 0..n {
            store
                .put(&format!("tile/entries/{i:03}"), &body(i))
                .unwrap();
        }
        store.put("tile/entries/000", b"rewritten").unwrap();
        store.delete("tile/entries/001").unwrap();
        store.rename("tile/entries/002", "moved/two").unwrap();
    }

    fn check(store: &PackStore, n: usize) {
        assert_eq!(
            store.get("tile/entries/000").unwrap().as_deref(),
            Some(&b"rewritten"[..])
        );
        assert_eq!(store.get("tile/entries/001").unwrap(), None);
        assert_eq!(store.get("tile/entries/002").unwrap(), None);
        assert_eq!(store.get("moved/two").unwrap(), Some(body(2)));
        for i in 3..n {
            assert_eq!(
                store.get(&format!("tile/entries/{i:03}")).unwrap(),
                Some(body(i))
            );
        }
    }

    #[test]
    fn a_compacted_pack_opens_through_its_index_and_takes_later_records() {
        let dir = tempfile::tempdir().unwrap();
        let pack = dir.path().join("pack");
        let store = PackStore::open(&pack).unwrap();
        fill(&store, 50);
        let live = store.live_bytes().unwrap();
        let done = store.compact().unwrap();
        assert_eq!(done.after, live);
        store.put("after/compaction", b"tail").unwrap();
        store.rename("tile/entries/003", "moved/three").unwrap();
        drop(store);
        let reader = PackStore::open_read(&pack).unwrap();
        {
            let inner = reader.inner.lock().unwrap();
            assert_eq!(inner.valid_len, std::fs::metadata(&pack).unwrap().len());
        }
        assert_eq!(
            reader.get("after/compaction").unwrap().as_deref(),
            Some(&b"tail"[..])
        );
        assert_eq!(reader.get("moved/three").unwrap(), Some(body(3)));
        assert_eq!(reader.get("tile/entries/003").unwrap(), None);
        assert_eq!(reader.get("moved/two").unwrap(), Some(body(2)));
        assert_eq!(reader.get("tile/entries/049").unwrap(), Some(body(49)));
        let writer = PackStore::open(&pack).unwrap();
        let live = writer.live_bytes().unwrap();
        assert_eq!(writer.compact().unwrap().after, live);
        assert_eq!(writer.get("moved/three").unwrap(), Some(body(3)));
    }

    #[test]
    fn the_index_is_what_open_reads() {
        let dir = tempfile::tempdir().unwrap();
        let pack = dir.path().join("pack");
        let store = PackStore::open(&pack).unwrap();
        fill(&store, 20);
        store.compact().unwrap();
        drop(store);
        let mut file = OpenOptions::new().read(true).open(&pack).unwrap();
        let mut inner = Inner {
            file: file.try_clone().unwrap(),
            valid_len: PACK_MAGIC.len() as u64,
            live: BTreeMap::new(),
            live_bytes: 0,
            dead: false,
            dir_sync: false,
            torn: false,
            turn: None,
            bound: std::fs::read(&pack).unwrap().starts_with(PACK_MAGIC_V3),
        };
        let len = file.seek(SeekFrom::End(0)).unwrap();
        read_index(&mut inner, len).unwrap();
        assert_eq!(inner.valid_len, len);
        assert_eq!(inner.live.len(), 19);
    }

    #[test]
    fn a_damaged_index_falls_back_to_reading_every_record() {
        let dir = tempfile::tempdir().unwrap();
        let pack = dir.path().join("pack");
        let store = PackStore::open(&pack).unwrap();
        fill(&store, 30);
        store.compact().unwrap();
        drop(store);
        let mut bytes = std::fs::read(&pack).unwrap();
        // A byte inside the index body; its digest no longer holds.
        bytes[PACK_MAGIC.len() + HEAD_LEN + 3] ^= 0xff;
        std::fs::write(&pack, &bytes).unwrap();
        let reader = PackStore::open_read(&pack).unwrap();
        check(&reader, 30);
        let writer = PackStore::open(&pack).unwrap();
        assert_eq!(std::fs::metadata(&pack).unwrap().len(), bytes.len() as u64);
        check(&writer, 30);
    }

    #[test]
    fn a_damaged_record_behind_the_index_is_refused_when_read() {
        let dir = tempfile::tempdir().unwrap();
        let pack = dir.path().join("pack");
        let store = PackStore::open(&pack).unwrap();
        fill(&store, 10);
        store.compact().unwrap();
        let slot = store.inner.lock().unwrap().live["tile/entries/005"];
        drop(store);
        let mut bytes = std::fs::read(&pack).unwrap();
        bytes[slot.offset as usize] ^= 0xff;
        std::fs::write(&pack, &bytes).unwrap();
        let reader = PackStore::open_read(&pack).unwrap();
        let err = reader.get("tile/entries/005").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(reader.get("tile/entries/006").unwrap(), Some(body(6)));
    }

    #[test]
    fn a_v1_pack_opens_and_becomes_v2_at_compaction() {
        let dir = tempfile::tempdir().unwrap();
        let pack = dir.path().join("pack");
        let mut bytes = PACK_MAGIC_V1.to_vec();
        for i in 0..5 {
            let raw = body(i);
            bytes.extend(
                encode_stored(
                    KIND_PUT,
                    CODEC_RAW,
                    &format!("p/{i}"),
                    &raw,
                    raw.len() as u32,
                    None,
                )
                .unwrap(),
            );
        }
        std::fs::write(&pack, &bytes).unwrap();
        let store = PackStore::open(&pack).unwrap();
        for i in 0..5 {
            assert_eq!(store.get(&format!("p/{i}")).unwrap(), Some(body(i)));
        }
        store.put("p/5", &body(5)).unwrap();
        assert!(std::fs::read(&pack).unwrap().starts_with(PACK_MAGIC_V1));
        store.compact().unwrap();
        assert!(std::fs::read(&pack).unwrap().starts_with(PACK_MAGIC));
        drop(store);
        let reader = PackStore::open_read(&pack).unwrap();
        for i in 0..6 {
            assert_eq!(reader.get(&format!("p/{i}")).unwrap(), Some(body(i)));
        }
    }

    /// The writers of four machines, where a kernel lock ends at the machine:
    /// each has a turn whenever it wants one, and only `<pack>.lock` keeps
    /// them apart.
    #[cfg(all(unix, not(target_os = "solaris")))]
    #[test]
    fn writers_whose_turns_do_not_exclude_each_other_are_kept_apart_by_the_lock() {
        use std::os::unix::fs::MetadataExt;
        use std::sync::atomic::AtomicUsize;

        let dir = tempfile::tempdir().unwrap();
        let pack = dir.path().join("pack");
        let (turn, lock) = (turn_path(&pack), lock_path(&pack));
        let here = FileTurn::try_take(&turn).unwrap().unwrap();

        // The text of the lock is out of the reach of whoever has the turn's
        // file open, which is every writer.
        let held = lock_in_turn(&pack, &here).unwrap().unwrap();
        assert_eq!(fs::read_to_string(&lock).unwrap(), here.lock_text());
        let file = |path| fs::metadata(path).unwrap().ino();
        assert_ne!(file(&lock), file(&turn));
        drop(held);
        assert!(!lock.exists());

        let writing = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for machine in 0..4 {
                let turn = here.elsewhere(&format!("machine-{machine}"));
                let (pack, writing) = (&pack, &writing);
                scope.spawn(move || {
                    for _ in 0..50 {
                        let held = loop {
                            if let Some(held) = lock_in_turn(pack, &turn).unwrap() {
                                break held;
                            }
                            std::thread::yield_now();
                        };
                        assert_eq!(writing.fetch_add(1, Ordering::SeqCst), 0);
                        std::thread::yield_now();
                        writing.fetch_sub(1, Ordering::SeqCst);
                        drop(held);
                    }
                });
            }
        });
        let left: Vec<PathBuf> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(left, [turn], "nothing but the file of the turn stays");
    }

    /// A descriptor that only reads is enough for a kernel lock that nobody
    /// shares.
    #[cfg(target_os = "linux")]
    #[test]
    fn somebody_who_locks_a_pack_he_only_reads_keeps_no_writer_out() {
        let dir = tempfile::tempdir().unwrap();
        let pack = dir.path().join("pack");
        let store = PackStore::open_shared_waiting(&pack, Duration::ZERO).unwrap();
        let reads = File::open(&pack).unwrap();
        rustix::fs::flock(&reads, rustix::fs::FlockOperation::LockExclusive).unwrap();
        store.put("a", b"1").unwrap();
        let turn = store.turn(Duration::ZERO).unwrap();
        store.put("b", b"2").unwrap();
        drop(turn);
        let reader = PackStore::open_read(&pack).unwrap();
        assert_eq!(reader.list("").unwrap(), ["a", "b"]);
    }

    /// As on a network file system after another machine compacted the pack
    /// twice: the file that is open here is gone, and the pack has its
    /// number. A descriptor that only names the pack stands in for the one of
    /// such a file, since it has the number and gets no lock.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_pack_with_the_number_of_a_file_that_is_gone_is_read_again() {
        use std::os::unix::fs::OpenOptionsExt;

        let dir = tempfile::tempdir().unwrap();
        let pack = dir.path().join("pack");
        let open = || PackStore::open_shared_waiting(&pack, Duration::ZERO).unwrap();
        let (here, there) = (open(), open());
        here.put("a", b"1").unwrap();
        there.put("b", b"2").unwrap();
        there.compact().unwrap();

        let mut names = File::options();
        names
            .read(true)
            .custom_flags(rustix::fs::OFlags::PATH.bits() as i32);
        let gone = names.open(&pack).unwrap();
        assert!(!file_replaced(&pack, &fs::metadata(&pack).unwrap(), &gone).unwrap());
        assert!(see_others(&gone).is_err());
        here.inner.lock().unwrap().file = gone;

        here.compact().unwrap();
        here.put("c", b"3").unwrap();
        let reader = PackStore::open_read(&pack).unwrap();
        assert_eq!(reader.list("").unwrap(), ["a", "b", "c"]);
    }

    #[test]
    fn an_index_slot_whose_start_does_not_fit_is_refused_without_overflow() {
        let mut live = BTreeMap::new();
        live.insert(
            "p".to_string(),
            Slot {
                start: u64::MAX - 3,
                offset: 64,
                stored: 1,
                raw: 1,
                codec: CODEC_RAW,
            },
        );
        let record = encode_index(1024, &live, None).unwrap();
        let body = &record[HEAD_LEN..record.len() - DIGEST_LEN];
        assert!(parse_index(body, 32).is_none());

        // The same table with the slot inside the covered region parses.
        live.insert(
            "p".to_string(),
            Slot {
                start: 40,
                offset: 40 + (HEAD_LEN as u64) + 1,
                stored: 1,
                raw: 1,
                codec: CODEC_RAW,
            },
        );
        let record = encode_index(1024, &live, None).unwrap();
        let body = &record[HEAD_LEN..record.len() - DIGEST_LEN];
        assert_eq!(parse_index(body, 32).unwrap().1.len(), 1);
    }

    #[test]
    fn deflate_bomb_exceeding_declared_raw_length_is_rejected_without_unbounded_inflate() {
        let payload = vec![b'A'; 65_536];
        let compressed = miniz_oxide::deflate::compress_to_vec(&payload, 6);
        let slot = Slot {
            start: 0,
            offset: 0,
            stored: compressed.len() as u32,
            raw: 16,
            codec: CODEC_DEFLATE,
        };
        let err = unpack(&slot, compressed).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_record_claiming_more_than_deflate_can_produce_is_refused_before_inflating() {
        let payload = vec![b'A'; 65_536];
        let compressed = miniz_oxide::deflate::compress_to_vec(&payload, 6);
        let slot = |raw: usize| Slot {
            start: 0,
            offset: 0,
            stored: compressed.len() as u32,
            raw: raw as u32,
            codec: CODEC_DEFLATE,
        };
        // What the writer stored reads back.
        assert_eq!(
            unpack(&slot(payload.len()), compressed.clone()).unwrap(),
            payload
        );
        // One byte past the ratio, and the most the field can say.
        for claim in [compressed.len() * MAX_INFLATE_RATIO + 1, u32::MAX as usize] {
            let err = unpack(&slot(claim), compressed.clone()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(
                err.to_string().contains("more than DEFLATE can produce"),
                "{err}"
            );
        }
        // A claim DEFLATE could meet, which this stream does not, fails at
        // the length check after the inflater stops.
        let err = unpack(&slot(payload.len() + 1), compressed.clone()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(!err.to_string().contains("DEFLATE can produce"), "{err}");
    }

    #[test]
    fn a_pack_cut_inside_its_magic_is_taken_over_by_a_writer() {
        let dir = tempfile::tempdir().unwrap();
        let pack = dir.path().join("pack");
        // A prefix of v2 is also a prefix of v1 and v3 until the version digit.
        std::fs::write(&pack, &PACK_MAGIC[..8]).unwrap();
        let store = PackStore::open(&pack).unwrap();
        store.put("a", b"1").unwrap();
        drop(store);
        let bytes = std::fs::read(&pack).unwrap();
        assert!(bytes.starts_with(PACK_MAGIC_V3));
        let reader = PackStore::open_read(&pack).unwrap();
        assert_eq!(reader.get("a").unwrap().as_deref(), Some(&b"1"[..]));

        // The version digit itself, still shorter than the magic, and only a
        // prefix of v2. A writer takes that over too: it holds no record.
        std::fs::write(&pack, &PACK_MAGIC[..PACK_MAGIC.len() - 1]).unwrap();
        let store = PackStore::open(&pack).unwrap();
        store.put("b", b"2").unwrap();
        drop(store);
        assert_eq!(
            PackStore::open_read(&pack)
                .unwrap()
                .get("b")
                .unwrap()
                .unwrap(),
            b"2"
        );
    }

    #[test]
    fn a_short_file_that_is_not_a_magic_prefix_stays_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let pack = dir.path().join("pack");
        std::fs::write(&pack, b"not-magic").unwrap();
        let err = match PackStore::open(&pack) {
            Ok(_) => panic!("a short file that is not a magic prefix was opened"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("is not a pack"), "{err}");
        assert_eq!(std::fs::read(&pack).unwrap(), b"not-magic");
        assert!(PackStore::open_read(&pack).is_err());
        assert_eq!(std::fs::read(&pack).unwrap(), b"not-magic");
    }

    #[test]
    fn a_reader_does_not_take_over_a_magic_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let pack = dir.path().join("pack");
        let prefix = &PACK_MAGIC[..4];
        std::fs::write(&pack, prefix).unwrap();
        let err = match PackStore::open_read(&pack) {
            Ok(_) => panic!("a reader took over a magic prefix"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("is not a pack"), "{err}");
        assert_eq!(std::fs::read(&pack).unwrap(), prefix);
    }

    #[cfg(unix)]
    #[test]
    fn two_names_of_one_pack_share_one_lock() {
        let dir = tempfile::tempdir().unwrap();
        let pack = dir.path().join("pack");
        let store = PackStore::open(&pack).unwrap();
        store.put("a", b"1").unwrap();
        drop(store);

        let link = dir.path().join("pack.link");
        std::os::unix::fs::symlink(&pack, &link).unwrap();
        let held = PackStore::open(&pack).unwrap();
        let err = match PackStore::open(&link) {
            Ok(_) => panic!("second name took its own lock"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "{err}");
        drop(held);

        let also = dir.path().join("also");
        std::fs::hard_link(&pack, &also).unwrap();
        let held = PackStore::open(&pack).unwrap();
        let err = match PackStore::open(&also) {
            Ok(_) => panic!("hard link took its own lock"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "{err}");
        // The path with `..` is the same file and the same lock.
        let via = dir.path().join("sub");
        std::fs::create_dir(&via).unwrap();
        let via = via.join("..").join("pack");
        let err = match PackStore::open(&via) {
            Ok(_) => panic!("path with .. took its own lock"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "{err}");
        drop(held);
        let reader = PackStore::open_read(&also).unwrap();
        assert_eq!(reader.get("a").unwrap().unwrap(), b"1");
        drop(reader);

        let other = dir.path().join("other");
        std::fs::create_dir(&other).unwrap();
        let elsewhere = other.join("pack");
        std::fs::hard_link(&pack, &elsewhere).unwrap();
        let err = match PackStore::open(&elsewhere) {
            Ok(_) => panic!("hard link in another directory was opened"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        let err = match PackStore::open(&pack) {
            Ok(_) => panic!("a pack with a hard link elsewhere was opened"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
    }

    /// The directory of a pack with a second name is searched for it, and
    /// other writers put temporary files there and remove them.
    #[cfg(unix)]
    #[test]
    fn a_pack_with_two_names_opens_while_a_temporary_file_goes() {
        let dir = tempfile::tempdir().unwrap();
        let [pack, also] = ["pack", "also"].map(|name| dir.path().join(name));
        drop(PackStore::open(&pack).unwrap());
        fs::hard_link(&pack, &also).unwrap();
        let (temp, _) = create_temp(&pack, "locking").unwrap();
        meanwhile::at(Place::Names, move || fs::remove_file(temp).unwrap());
        let opened = PackStore::open_shared(&also);
        assert_eq!(opened.err().map(|e| e.to_string()), None);
        assert_eq!(meanwhile::left(), 0);
    }

    #[test]
    fn a_pack_stored_inside_a_pack_is_not_read_as_the_outer_one() {
        let dir = tempfile::tempdir().unwrap();
        let inner_path = dir.path().join("inner");
        let inner = PackStore::open(&inner_path).unwrap();
        inner.put("inner-key", b"inner-value").unwrap();
        drop(inner);
        let inner_bytes = std::fs::read(&inner_path).unwrap();

        let outer_path = dir.path().join("outer");
        let outer = PackStore::open(&outer_path).unwrap();
        outer.put("blob", &inner_bytes).unwrap();
        outer.put("outer-key", b"outer-value").unwrap();
        drop(outer);

        let mut bytes = std::fs::read(&outer_path).unwrap();
        // One bit of the first record's stored length. The record no longer
        // checks, and the bytes of the inner pack sit in what follows.
        bytes[PACK_MAGIC_V3.len() + 7] ^= 0x01;
        std::fs::write(&outer_path, &bytes).unwrap();

        let reader = PackStore::open_read(&outer_path).unwrap();
        assert_eq!(reader.get("inner-key").unwrap(), None);
        assert_eq!(
            reader.get("outer-key").unwrap().as_deref(),
            Some(&b"outer-value"[..])
        );
    }

    /// A reader holds no lock, so the pack can be compacted while it reads the
    /// records: when it opens the pack, and when it opens the one that an
    /// earlier compaction left.
    #[test]
    fn a_pack_that_is_compacted_while_it_is_read_is_read_again() {
        let dir = tempfile::tempdir().unwrap();
        let pack = dir.path().join("pack");
        let writer = Arc::new(PackStore::open_shared(&pack).unwrap());
        fill(&writer, 20);
        let compact = {
            let writer = Arc::clone(&writer);
            move || {
                writer.compact().unwrap();
            }
        };
        meanwhile::at(Place::Pack, compact.clone());
        let mut reader = PackStore::open_read(&pack).unwrap();
        assert_eq!(meanwhile::left(), 0);
        check(&reader, 20);

        compact();
        meanwhile::at(Place::Pack, compact.clone());
        check(&reader, 20);
        assert_eq!(meanwhile::left(), 0);

        reader.set_read_retry(Duration::ZERO);
        compact();
        meanwhile::at(Place::Pack, compact);
        let err = reader.get("moved/two").unwrap_err();
        assert_eq!(err.to_string(), REPLACED);
        check(&reader, 20);
    }

    #[test]
    fn a_reader_retries_a_passing_error_and_returns_one_that_stays() {
        let dir = tempfile::tempdir().unwrap();
        let pack = dir.path().join("pack");
        let store = PackStore::open(&pack).unwrap();
        store.put("a", b"1").unwrap();
        drop(store);
        let mut reader = PackStore::open_read(&pack).unwrap();
        reader.set_read_retry(Duration::from_secs(1));
        clear_faults();
        for fault in [Fault::NotFound, Fault::Stale, Fault::NotAPack] {
            push_fault(fault);
            assert_eq!(reader.get("a").unwrap().unwrap(), b"1");
        }
        reader.set_read_retry(Duration::ZERO);
        push_fault(Fault::NotFound);
        let err = reader.get("a").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        let source = std::error::Error::source(&err).unwrap();
        assert_eq!(source.to_string(), "No such file or directory");
        push_fault(Fault::Stale);
        let err = reader.get("a").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::StaleNetworkFileHandle);
        assert_eq!(
            std::error::Error::source(&err).unwrap().to_string(),
            "Stale file handle"
        );
        push_fault(Fault::NotAPack);
        let err = reader.get("a").unwrap_err();
        assert!(err.to_string().contains("is not a pack"), "{err}");
        assert!(
            std::error::Error::source(&err)
                .unwrap()
                .to_string()
                .contains("is not a pack"),
            "{err:?}"
        );
        clear_faults();
        assert_eq!(reader.get("a").unwrap().unwrap(), b"1");
    }
}
