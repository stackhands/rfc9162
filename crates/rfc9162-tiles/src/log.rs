//! The log on a store: a [`Writer`] appends entries, seals bundles, writes
//! tiles and then the tree state; any number of [`Reader`]s read entries and
//! check them against the tree.
//!
//! Write order follows Tessera's POSIX storage
//! (<https://github.com/transparency-dev/tessera/tree/v1.0.2/storage/posix>):
//! entry bundles, hash tiles,
//! index sidecars, the manifest, then `.state/treeState` last, every file
//! whole or not at all. On open the writer moves anything the tree state does
//! not cover to `.state/torn-<utc>` and never adopts it silently, and rebuilds
//! a sidecar or manifest row a sealed bundle lacks. A log whose published
//! checkpoint covers more than its tree state is refused instead: its tree
//! state is lost or older than the log.
//!
//! One writer changes the log at a time. A writer from [`Writer::open`] is
//! the only one from open to drop. Writers from [`Writer::open_shared`], in
//! one process or several, take turns ([`crate::turn`]): each append is one
//! turn, or several are after [`Writer::hold`]. Both kinds put
//! `.state/treeState.lock` in place while they change the log, so they
//! exclude each other, and an append that a shared writer did not live to
//! finish leaves that lock for the next turn, which repairs the log as open
//! does.

use std::io;
use std::ops::Range;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::bundle::{decode_bundle, encode_bundle};
use crate::checkpoint::{self, Checkpoint, Note, Signer, Verifier};
use crate::error::{Error, Result};
use crate::index::{identity, KeyFn, Manifest, Sidecar};
use crate::layout::{
    entries_path, index_path, parse_entries_path, parse_index_path, Layout, Tile, CHECKPOINT,
    MAX_ENTRY_LEN, PUBLISH_LOCK, TILE_WIDTH, TREE_STATE, TREE_STATE_LOCK,
};
use crate::store::TileStore;
use crate::tree::{encode_tile, read_widened, Frontier, Hash, TileHashReader};
use crate::turn::{Attempts, SharedStore, StoreTurn};

/// What `.state/treeState` holds: the size and the root the tiles are
/// complete to. Two lines, the decimal size and the lower-case hex root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeState {
    /// Entries the tiles are complete to.
    pub size: u64,
    /// The root at that size.
    pub root: Hash,
}

impl TreeState {
    /// The state the store holds, or nothing for a store without one.
    pub fn read(store: &impl TileStore) -> Result<Option<Self>> {
        let Some(bytes) = store.get(TREE_STATE)? else {
            return Ok(None);
        };
        let text = String::from_utf8(bytes).map_err(|_| Error::Corrupt {
            path: TREE_STATE.to_string(),
            reason: "not UTF-8".to_string(),
        })?;
        Self::parse(&text).map(Some)
    }

    /// The state of a log that has no entries.
    fn empty() -> Self {
        Self {
            size: 0,
            root: rfc9162::root(&[]),
        }
    }

    /// The state in its two-line text, exactly as [`TreeState::to_text`]
    /// writes it; anything after the root line is refused.
    pub fn parse(text: &str) -> Result<Self> {
        let mut lines = text.lines();
        let size_line = lines.next().ok_or_else(|| Error::Corrupt {
            path: TREE_STATE.to_string(),
            reason: "first line is not a size".to_string(),
        })?;
        if size_line.is_empty()
            || !size_line.bytes().all(|b| b.is_ascii_digit())
            || (size_line != "0" && size_line.starts_with('0'))
        {
            return Err(Error::Corrupt {
                path: TREE_STATE.to_string(),
                reason: "first line is not a size".to_string(),
            });
        }
        let size = size_line.parse::<u64>().map_err(|_| Error::Corrupt {
            path: TREE_STATE.to_string(),
            reason: "first line is not a size".to_string(),
        })?;
        let root = lines
            .next()
            .and_then(rfc9162::from_hex)
            .ok_or_else(|| Error::Corrupt {
                path: TREE_STATE.to_string(),
                reason: "second line is not a hex root".to_string(),
            })?;
        let state = Self { size, root };
        // The state is the two lines `to_text` writes and nothing else: a
        // third line, a carriage return or a missing final newline is a
        // file something other than the writer produced.
        if state.to_text() != text {
            return Err(Error::Corrupt {
                path: TREE_STATE.to_string(),
                reason: "bytes beyond the size line and the root line".to_string(),
            });
        }
        Ok(state)
    }

    /// The two-line text.
    #[must_use]
    pub fn to_text(&self) -> String {
        format!("{}\n{}\n", self.size, rfc9162::hex(&self.root))
    }

    /// Writes the state, whole or not at all.
    pub fn write(&self, store: &impl TileStore) -> Result<()> {
        store.put(TREE_STATE, self.to_text().as_bytes())?;
        Ok(())
    }

    /// Rebuilds the state from the entry bundles, checks it against the
    /// tiles, and writes it. There is nothing to rebuild when no bundle
    /// decodes to the tree the tiles hold.
    pub fn recover(store: &impl TileStore) -> Result<Self> {
        let entries = committed_entries(store)?;
        let mut frontier = Frontier::empty();
        let mut completed = Vec::new();
        for entry in &entries {
            frontier.push(rfc9162::leaf_hash(entry), &mut completed);
        }
        let state = Self {
            size: frontier.size(),
            root: frontier.root(),
        };
        state.write(store)?;
        Ok(state)
    }
}

/// A writer of a log: the only one from [`open`](Self::open) to drop, or one
/// of several that take turns ([`open_shared`](Self::open_shared)). Holds
/// `.state/treeState.lock` while it changes the log.
pub struct Writer<S: TileStore> {
    store: S,
    keys: KeyFn,
    frontier: Frontier,
    partial: Vec<Vec<u8>>,
    manifest: Manifest,
    quarantined: Vec<String>,
    torn_dir: Option<String>,
    /// A change did not end: the store may hold files the tree state does not
    /// cover, or a tree state ahead of the tree here. The next change reads
    /// the log again and moves the torn tail aside first, and a shared writer
    /// that gives the log back before that leaves its lock for the next turn
    /// to find.
    torn: bool,
    /// Nothing for a writer that holds the lock from open to drop.
    shared: Option<Shared<S>>,
}

/// How a shared writer takes its turns, and the turn it is in.
struct Shared<S> {
    take: fn(&S, Duration) -> io::Result<StoreTurn>,
    wait: Duration,
    turn: Option<StoreTurn>,
}

impl<S: TileStore> Writer<S> {
    /// Opens the log on `store`, takes the writer lock, quarantines a torn
    /// tail, loads the frontier and completes the sidecars and manifest of
    /// every sealed bundle. `keys` derives the lookup keys of an entry from
    /// its bytes ([`crate::index::no_keys`] for the identity hash alone); a
    /// reader has to use the same function. `Error::Locked` when another
    /// writer holds the lock; a lock left by a crashed writer has to be
    /// removed by hand, except that [`open_shared`](Self::open_shared) takes
    /// over the one a crashed shared writer left.
    pub fn open(store: S, keys: KeyFn) -> Result<Self> {
        let body = format!("{}\n", std::process::id());
        if !store.create_new(TREE_STATE_LOCK, body.as_bytes())? {
            return Err(Error::Locked(TREE_STATE_LOCK.to_string()));
        }
        match Self::load(&store, &keys, &Manifest::default(), true) {
            Ok(loaded) => Ok(Self {
                store,
                keys,
                frontier: loaded.frontier,
                partial: loaded.partial,
                manifest: loaded.manifest,
                quarantined: loaded.quarantined,
                torn_dir: loaded.torn_dir,
                torn: false,
                shared: None,
            }),
            Err(e) => {
                let _ = store.delete(TREE_STATE_LOCK);
                Err(e)
            }
        }
    }

    /// Opens the log on `store` as one of several writers, in this process
    /// or in others, each with the same `keys`. Between its turns the writer
    /// holds nothing: [`append_batch`](Self::append_batch) waits up to `wait`
    /// for the log, catches up with what the others appended, appends and
    /// gives the log back, so the indices it returns are the entries' places
    /// among everybody's. `Error::Locked` when the turn does not come in
    /// time, as while a writer from [`open`](Self::open) is there.
    ///
    /// A writer that dies during an append keeps nobody on its machine
    /// waiting. The kernel ends its turn, and the next writer moves aside
    /// what the tree state does not cover, as open does, and goes on from the
    /// last append that was whole. [`crate::turn`] says when a lock is left
    /// to be removed by hand.
    pub fn open_shared(store: S, keys: KeyFn, wait: Duration) -> Result<Self>
    where
        S: SharedStore,
    {
        let mut writer = Self {
            store,
            keys,
            frontier: Frontier::empty(),
            partial: Vec::new(),
            manifest: Manifest::default(),
            quarantined: Vec::new(),
            torn_dir: None,
            torn: false,
            shared: Some(Shared {
                take: S::turn,
                wait,
                turn: None,
            }),
        };
        writer.hold_after(true)?;
        writer.release();
        Ok(writer)
    }

    /// Takes the log for several changes in a row, up to
    /// [`release`](Self::release) or drop, after catching up with the other
    /// writers. [`size`](Self::size), [`root`](Self::root) and the rest are
    /// those of the log while it is held, and those this writer last saw
    /// otherwise. For a writer that holds the log already, as one from
    /// [`open`](Self::open) always does, there is something to do only after
    /// an append that failed: the log is read again and what the append left
    /// is moved aside.
    pub fn hold(&mut self) -> Result<()> {
        self.hold_after(false)
    }

    /// [`hold`](Self::hold), looking for a torn tail when `sweep` says so as
    /// well as when a change of this writer or of an earlier turn left one.
    fn hold_after(&mut self, sweep: bool) -> Result<()> {
        let held = self.held();
        if let Some(shared) = self.shared.as_mut().filter(|_| !held) {
            let (turn, left) = take_turn(&self.store, shared.take, shared.wait)?;
            shared.turn = Some(turn);
            self.torn = left;
        } else if !self.torn {
            return Ok(());
        }
        let caught_up = self.catch_up(sweep || self.torn);
        if caught_up.is_ok() {
            self.torn = false;
        } else if !held {
            self.release();
        }
        caught_up
    }

    /// Whether this writer holds the log: always for one from
    /// [`open`](Self::open), after [`hold`](Self::hold) for a shared one.
    #[must_use]
    pub fn held(&self) -> bool {
        self.shared.as_ref().is_none_or(|s| s.turn.is_some())
    }

    /// Gives the log to the next writer. Nothing to do for a writer that
    /// does not hold it, or that holds it from open to drop.
    pub fn release(&mut self) {
        let Some(shared) = &mut self.shared else {
            return;
        };
        let Some(turn) = shared.turn.take() else {
            return;
        };
        if !self.torn {
            // A lock that stays costs the next turn a sweep and nothing
            // else, so a failure here does not undo what this turn appended.
            let _ = self.store.delete(TREE_STATE_LOCK);
        }
        drop(turn);
    }

    /// Reads the log again when other writers changed it since this one last
    /// looked, and after a torn tail. The tree has to extend the one this
    /// writer knows.
    fn catch_up(&mut self, sweep: bool) -> Result<()> {
        let known = self.tree_state();
        if !sweep && TreeState::read(&self.store)?.unwrap_or_else(TreeState::empty) == known {
            return Ok(());
        }
        let loaded = Self::load(&self.store, &self.keys, &self.manifest, sweep)?;
        let now = TreeState {
            size: loaded.frontier.size(),
            root: loaded.frontier.root(),
        };
        if known.size > now.size || !extends(&self.store, &known, &now)? {
            return Err(Error::Corrupt {
                path: TREE_STATE.to_string(),
                reason: format!(
                    "the tree of size {} and root {} does not extend the tree of size {} and root {} this writer appended to",
                    now.size,
                    rfc9162::hex(&now.root),
                    known.size,
                    rfc9162::hex(&known.root)
                ),
            });
        }
        self.frontier = loaded.frontier;
        self.partial = loaded.partial;
        self.manifest = loaded.manifest;
        if loaded.torn_dir.is_some() {
            self.quarantined = loaded.quarantined;
            self.torn_dir = loaded.torn_dir;
        }
        Ok(())
    }

    /// The log at the tree state. `known` is a manifest of it read before.
    fn load(store: &S, keys: &KeyFn, known: &Manifest, sweep: bool) -> Result<Loaded> {
        let state = match TreeState::read(store)? {
            Some(state) => state,
            None if lost_log(store)? => {
                // A checkpoint that already covers entries has its own
                // refusal, the one quarantine reports. Without one, the
                // entries are still a log: starting again at 0 would hand
                // out indexes the log has already given out.
                if let Some(published) = published_size(store)?.filter(|n| *n > 0) {
                    return Err(Error::Corrupt {
                        path: TREE_STATE.to_string(),
                        reason: format!(
                            "covers 0 entries, and a checkpoint for {published} is published"
                        ),
                    });
                }
                return Err(Error::Corrupt {
                    path: TREE_STATE.to_string(),
                    reason: "entries or tiles are stored and the tree state is gone".into(),
                });
            }
            None => TreeState::empty(),
        };
        let (quarantined, torn_dir) = if sweep {
            quarantine(store, state.size)?
        } else {
            (Vec::new(), None)
        };
        let frontier = Frontier::load(store, state.size)?;
        if frontier.root() != state.root {
            return Err(Error::Corrupt {
                path: TREE_STATE.to_string(),
                reason: format!(
                    "root {} at size {}, the partial tiles fold to {}",
                    rfc9162::hex(&state.root),
                    state.size,
                    rfc9162::hex(&frontier.root())
                ),
            });
        }
        let partial = read_partial_bundle(store, &frontier)?;
        let manifest = repair_index(store, keys, &frontier, known)?;
        Ok(Loaded {
            frontier,
            partial,
            manifest,
            quarantined,
            torn_dir,
        })
    }

    /// The store the writer writes.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Entries in the log.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.frontier.size()
    }

    /// The root over every entry.
    #[must_use]
    pub fn root(&self) -> Hash {
        self.frontier.root()
    }

    /// The tree state the tiles are complete to.
    #[must_use]
    pub fn tree_state(&self) -> TreeState {
        TreeState {
            size: self.size(),
            root: self.root(),
        }
    }

    /// Store paths open moved aside because the tree state did not cover
    /// them, and the `.state/torn-<utc>` directory they went to. When this
    /// writer moved more later, after an append of its own that failed or, for
    /// a shared writer, after one another writer did not live to finish, the
    /// last ones it moved.
    #[must_use]
    pub fn quarantined(&self) -> (&[String], Option<&str>) {
        (&self.quarantined, self.torn_dir.as_deref())
    }

    /// Appends one entry and returns its index.
    pub fn append(&mut self, entry: &[u8]) -> Result<u64> {
        Ok(self.append_batch([entry.to_vec()])?.start)
    }

    /// Appends entries in order and returns their index range. Nothing is
    /// written when any entry is over 65535 bytes. Bundles, tiles and the
    /// tree state are each written once for the whole batch. The entries of
    /// a batch stand next to each other; a shared writer appends them in one
    /// turn.
    ///
    /// The batch is in the log as a whole or not at all. When the store
    /// fails ([`Error::Io`]) it can be either, since the tree state may have
    /// been written: a writer that has to know calls [`hold`](Self::hold) and
    /// looks at the [`size`](Self::size). The next append does the same first,
    /// so it goes after the batch when the batch is in the log.
    pub fn append_batch<I>(&mut self, entries: I) -> Result<Range<u64>>
    where
        I: IntoIterator<Item = Vec<u8>>,
    {
        let entries: Vec<Vec<u8>> = entries.into_iter().collect();
        if let Some(long) = entries.iter().find(|e| e.len() > MAX_ENTRY_LEN) {
            return Err(Error::EntryTooLong(long.len()));
        }
        if entries.is_empty() {
            let size = self.frontier.size();
            return Ok(size..size);
        }
        let held = self.held();
        self.hold()?;
        let turn = Turn { writer: self, held };
        turn.writer.torn = true;
        let appended = turn.writer.write_batch(entries)?;
        turn.writer.torn = false;
        Ok(appended)
    }

    fn write_batch(&mut self, entries: Vec<Vec<u8>>) -> Result<Range<u64>> {
        let start = self.frontier.size();
        let mut frontier = self.frontier.clone();
        let mut partial = self.partial.clone();
        let mut completed: Vec<(Tile, Vec<Hash>)> = Vec::new();
        let mut sealed: Vec<(u64, Vec<Vec<u8>>)> = Vec::new();
        for entry in entries {
            frontier.push(rfc9162::leaf_hash(&entry), &mut completed);
            partial.push(entry);
            if partial.len() as u64 == TILE_WIDTH {
                let index = frontier.size() / TILE_WIDTH - 1;
                sealed.push((index, std::mem::take(&mut partial)));
            }
        }
        let end = frontier.size();
        let layout = Layout::new(end);

        for (index, bundle) in &sealed {
            self.store.put(
                &entries_path(*index, TILE_WIDTH as u16),
                &encode_bundle(bundle)?,
            )?;
        }
        if !partial.is_empty() {
            self.store.put(
                &entries_path(layout.full_bundles(), layout.partial_bundle_width()),
                &encode_bundle(&partial)?,
            )?;
        }
        for (tile, hashes) in &completed {
            self.store.put(&tile.path(), &encode_tile(hashes))?;
        }
        for (tile, hashes) in frontier.partial_tiles() {
            self.store.put(&tile.path(), &encode_tile(hashes))?;
        }
        let mut manifest = self.manifest.clone();
        if !sealed.is_empty() {
            for (index, bundle) in &sealed {
                let sidecar = Sidecar::build(bundle, &self.keys)?;
                let bytes = sidecar.to_bytes()?;
                self.store.put(&index_path(*index), &bytes)?;
                manifest
                    .bundles
                    .push(Manifest::row(*index, &sidecar, &bytes));
            }
            manifest.write(&self.store)?;
        }
        let next_state = TreeState {
            size: end,
            root: frontier.root(),
        };
        next_state.write(&self.store)?;

        self.frontier = frontier;
        self.partial = partial;
        self.manifest = manifest;

        // Older partials of a tile that is full are covered by the full tile and
        // the tree state, so nothing needs them; the narrower partials of the
        // tail's tiles are covered by the widest one, which the tree state
        // names, so only that one stays.
        // The tree state is already durable. Failing this cleanup must not
        // return an error: the caller would retry and append the batch again.
        for (index, _) in &sealed {
            let _ = self.remove_partials(&entries_path(*index, TILE_WIDTH as u16));
        }
        for (tile, _) in &completed {
            let _ = self.remove_partials(&tile.path());
        }
        if !self.partial.is_empty() {
            let full = entries_path(layout.full_bundles(), TILE_WIDTH as u16);
            let keep = entries_path(layout.full_bundles(), layout.partial_bundle_width());
            let _ = self.remove_partials_but(&full, &keep);
        }
        for (tile, _) in self.frontier.partial_tiles() {
            let full = Tile {
                level: tile.level,
                index: tile.index,
                width: TILE_WIDTH as u16,
            };
            let _ = self.remove_partials_but(&full.path(), &tile.path());
        }
        Ok(start..end)
    }

    /// The manifest over the sealed bundles.
    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Signs the tree state as a C2SP checkpoint under `origin` and writes
    /// it at `checkpoint`, holding `.state/publish.lock` meanwhile. A
    /// checkpoint already published under `origin` is replaced only by one
    /// for a tree that extends it: the same root at its size, or a larger
    /// tree the tiles prove consistent with it. A larger published size is
    /// [`Error::OutOfRange`], any other tree [`Error::Corrupt`], so the
    /// signer never signs a checkpoint inconsistent with one it signed.
    /// Returns the note.
    ///
    /// A shared writer signs the tree it last saw, in a turn of its own when
    /// it does not hold the log; after [`hold`](Self::hold) that is the tree
    /// of every writer's entries.
    pub fn checkpoint(&self, signer: &Signer, origin: &str) -> Result<Note> {
        let own;
        let turn = match &self.shared {
            None => None,
            Some(Shared {
                turn: Some(turn), ..
            }) => Some(turn),
            Some(shared) => {
                own = turn_in_time((shared.take)(&self.store, shared.wait), PUBLISH_LOCK)?;
                Some(&own)
            }
        };
        let body = turn.map_or_else(|| format!("{}\n", std::process::id()), StoreTurn::lock_text);
        if !self.store.create_new(PUBLISH_LOCK, body.as_bytes())? {
            let left = match (turn, self.store.get(PUBLISH_LOCK)?) {
                (Some(turn), Some(lock)) => turn.follows(&lock),
                _ => false,
            };
            if !left {
                return Err(Error::Locked(PUBLISH_LOCK.to_string()));
            }
        }
        let result = self.publish(signer, origin);
        let _ = self.store.delete(PUBLISH_LOCK);
        result
    }

    fn publish(&self, signer: &Signer, origin: &str) -> Result<Note> {
        if let Some(bytes) = self.store.get(CHECKPOINT)? {
            let text = String::from_utf8(bytes).map_err(|_| Error::Corrupt {
                path: CHECKPOINT.to_string(),
                reason: "not UTF-8".to_string(),
            })?;
            let published = Checkpoint::parse(&Note::parse(&text)?.text)?;
            if published.origin == origin {
                if published.size > self.size() {
                    return Err(Error::OutOfRange(format!(
                        "a checkpoint for size {} is published, the log is at {}",
                        published.size,
                        self.size()
                    )));
                }
                let known = TreeState {
                    size: published.size,
                    root: published.root,
                };
                if !extends(&self.store, &known, &self.tree_state())? {
                    return Err(Error::Corrupt {
                        path: CHECKPOINT.to_string(),
                        reason: format!(
                            "the published tree of size {} and root {} is not a prefix of the log's tree of size {} and root {}",
                            published.size,
                            rfc9162::hex(&published.root),
                            self.size(),
                            rfc9162::hex(&self.root())
                        ),
                    });
                }
            }
        }
        if signer.name() != origin {
            return Err(Error::Signature(format!(
                "checkpoint origin {origin:?} is not {}",
                signer.name()
            )));
        }
        let note = signer.sign(&Checkpoint::new(origin, self.size(), self.root()));
        self.store.put(CHECKPOINT, note.to_text().as_bytes())?;
        Ok(note)
    }

    fn remove_partials(&self, full_path: &str) -> Result<()> {
        for path in self.store.list(&format!("{full_path}.p"))? {
            self.store.delete(&path)?;
        }
        Ok(())
    }

    fn remove_partials_but(&self, full_path: &str, keep: &str) -> Result<()> {
        for path in self.store.list(&format!("{full_path}.p"))? {
            if path != keep {
                self.store.delete(&path)?;
            }
        }
        Ok(())
    }
}

impl<S: TileStore> Drop for Writer<S> {
    fn drop(&mut self) {
        if self.shared.is_some() {
            self.release();
        } else {
            let _ = self.store.delete(TREE_STATE_LOCK);
        }
    }
}

/// One change of a writer that holds the log, which it gives back with the
/// change, however that ends, unless it held the log before.
struct Turn<'a, S: TileStore> {
    writer: &'a mut Writer<S>,
    held: bool,
}

impl<S: TileStore> Drop for Turn<'_, S> {
    fn drop(&mut self) {
        if !self.held {
            self.writer.release();
        }
    }
}

/// Whether the store holds a decodable entry bundle or a hash tile. An
/// undecodable bundle is a torn tail, not a log that lost its state.
fn lost_log(store: &impl TileStore) -> Result<bool> {
    for path in store.list("tile")? {
        if Tile::parse(&path).is_some() {
            return Ok(true);
        }
        if parse_entries_path(&path).is_some() {
            if let Some(bytes) = store.get(&path)? {
                if decode_bundle(&path, &bytes).is_ok_and(|entries| !entries.is_empty()) {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// The entries of the one tree the bundles and the tiles both fold to.
fn committed_entries(store: &impl TileStore) -> Result<Vec<Vec<u8>>> {
    let mut full = Vec::new();
    let mut index = 0u64;
    loop {
        let path = entries_path(index, TILE_WIDTH as u16);
        let Some(bytes) = store.get(&path)? else {
            break;
        };
        let bundle = decode_bundle(&path, &bytes)?;
        if bundle.len() != TILE_WIDTH as usize {
            return Err(Error::Corrupt {
                path,
                reason: format!("{} entries in a full bundle", bundle.len()),
            });
        }
        full.extend(bundle);
        index += 1;
    }
    let mut widths = Vec::new();
    for path in store.list("tile/entries")? {
        if let Some((got, width)) = parse_entries_path(&path) {
            if got == index && u64::from(width) != TILE_WIDTH {
                widths.push(width);
            }
        }
    }
    widths.sort_unstable();
    widths.dedup();
    widths.push(0);
    widths.sort_unstable_by(|a, b| b.cmp(a));
    for width in widths {
        let mut entries = full.clone();
        if width > 0 {
            let path = entries_path(index, width);
            let Some(bytes) = store.get(&path)? else {
                continue;
            };
            let Ok(bundle) = decode_bundle(&path, &bytes) else {
                continue;
            };
            if bundle.len() != usize::from(width) {
                continue;
            }
            entries.extend(bundle);
        }
        if entries.is_empty() {
            continue;
        }
        let mut frontier = Frontier::empty();
        let mut completed = Vec::new();
        for entry in &entries {
            frontier.push(rfc9162::leaf_hash(entry), &mut completed);
        }
        if Frontier::load(store, frontier.size()).is_ok_and(|tiles| tiles.root() == frontier.root())
        {
            return Ok(entries);
        }
    }
    Err(Error::Corrupt {
        path: TREE_STATE.to_string(),
        reason: "entries and tiles do not fold to one tree".into(),
    })
}

/// A turn at `store` with `.state/treeState.lock` in place for it, and
/// whether an earlier turn left that lock, which it does when it ends inside
/// an append.
fn take_turn<S: TileStore>(
    store: &S,
    take: fn(&S, Duration) -> io::Result<StoreTurn>,
    wait: Duration,
) -> Result<(StoreTurn, bool)> {
    let mut attempts = Attempts::over(wait);
    loop {
        let turn = turn_in_time(take(store, attempts.left()), TREE_STATE_LOCK)?;
        // Look before creating the lock. Creating it writes a temporary file
        // even when the lock is already there, and a writer that waits does
        // that on every attempt.
        match store.get(TREE_STATE_LOCK)? {
            Some(lock) if turn.follows(&lock) => return Ok((turn, true)),
            Some(_) => {
                drop(turn);
                if !attempts.pause_jittered() {
                    return Err(Error::Locked(TREE_STATE_LOCK.to_string()));
                }
            }
            None => {
                if store.create_new(TREE_STATE_LOCK, turn.lock_text().as_bytes())? {
                    return Ok((turn, false));
                }
                drop(turn);
                if !attempts.pause_jittered() {
                    return Err(Error::Locked(TREE_STATE_LOCK.to_string()));
                }
            }
        }
    }
}

/// A turn that did not come in time is `Error::Locked` on `path`.
fn turn_in_time(turn: io::Result<StoreTurn>, path: &str) -> Result<StoreTurn> {
    turn.map_err(|e| {
        if e.kind() == io::ErrorKind::WouldBlock {
            Error::Locked(path.to_string())
        } else {
            Error::Io(e)
        }
    })
}

/// Whether the tree `old`, at most as large as `new`, is a prefix of the
/// tree `new` the tiles are complete to: the empty tree's root, the same
/// root at the same size, or a consistency proof from the tiles that checks.
fn extends(store: &impl TileStore, old: &TreeState, new: &TreeState) -> Result<bool> {
    if old.size == 0 {
        return Ok(*old == TreeState::empty());
    }
    if old.size == new.size {
        return Ok(old.root == new.root);
    }
    let reader = TileHashReader::new(store, new.size, new.root);
    let proof = reader
        .consistency_proof(old.size)?
        .ok_or_else(|| Error::OutOfRange(format!("no consistency proof from size {}", old.size)))?;
    let width =
        |n: u64| usize::try_from(n).map_err(|_| Error::OutOfRange(format!("tree size {n}")));
    Ok(rfc9162::verify_consistency(
        width(old.size)?,
        &rfc9162::hex(&old.root),
        width(new.size)?,
        &rfc9162::hex(&new.root),
        &proof,
    ))
}

/// What open loads before the writer exists.
struct Loaded {
    frontier: Frontier,
    partial: Vec<Vec<u8>>,
    manifest: Manifest,
    quarantined: Vec<String>,
    torn_dir: Option<String>,
}

/// The manifest with a row and a sidecar for every sealed bundle: rows past
/// the sealed bundles are dropped, those that are missing are built from the
/// bundle along with its sidecar, and the manifest is rewritten when anything
/// changed. A row that is there and does not match its sidecar is refused.
fn repair_index(
    store: &impl TileStore,
    keys: &KeyFn,
    frontier: &Frontier,
    known: &Manifest,
) -> Result<Manifest> {
    let full = Layout::new(frontier.size()).full_bundles();
    let (mut manifest, mut changed) = Manifest::read_first(store, full, known)?;
    for index in manifest.bundles.len() as u64..full {
        let path = entries_path(index, TILE_WIDTH as u16);
        let bytes = store.get(&path)?.ok_or_else(|| Error::Corrupt {
            path: path.clone(),
            reason: "missing".to_string(),
        })?;
        let entries = decode_bundle(&path, &bytes)?;
        let sidecar = Sidecar::build(&entries, keys)?;
        let bytes = sidecar.to_bytes()?;
        if store.get(&index_path(index))?.as_deref() != Some(bytes.as_slice()) {
            store.put(&index_path(index), &bytes)?;
        }
        manifest
            .bundles
            .push(Manifest::row(index, &sidecar, &bytes));
        changed = true;
    }
    if changed {
        manifest.write(store)?;
    }
    Ok(manifest)
}

/// The entries of bundle `index` at `width`, for a partial bundle that a
/// writer has since widened from the front of the wider one.
fn read_bundle(store: &impl TileStore, index: u64, width: u16) -> Result<Vec<Vec<u8>>> {
    let path = entries_path(index, width);
    if let Some(bytes) = store.get(&path)? {
        return decode_bundle(&path, &bytes);
    }
    let reason = if u64::from(width) < TILE_WIDTH {
        let full = entries_path(index, TILE_WIDTH as u16);
        if let Some(entries) = read_widened(store, &full, width, decode_bundle)? {
            return Ok(entries);
        }
        "missing, and no wider bundle covers it"
    } else {
        "missing"
    };
    Err(Error::Corrupt {
        path,
        reason: reason.to_string(),
    })
}

fn read_partial_bundle(store: &impl TileStore, frontier: &Frontier) -> Result<Vec<Vec<u8>>> {
    let layout = Layout::new(frontier.size());
    let width = layout.partial_bundle_width();
    if width == 0 {
        return Ok(Vec::new());
    }
    let path = entries_path(layout.full_bundles(), width);
    let entries = read_bundle(store, layout.full_bundles(), width)?;
    if entries.len() != usize::from(width) {
        return Err(Error::Corrupt {
            path,
            reason: format!("{} entries, width {width}", entries.len()),
        });
    }
    let (_, level0) = frontier
        .partial_tiles()
        .into_iter()
        .find(|(tile, _)| tile.level == 0)
        .ok_or_else(|| Error::Corrupt {
            path: path.clone(),
            reason: "a partial bundle has no level-0 tile".to_string(),
        })?;
    for (i, (entry, hash)) in entries.iter().zip(level0).enumerate() {
        if rfc9162::leaf_hash(entry) != *hash {
            return Err(Error::Corrupt {
                path,
                reason: format!("entry {i} does not hash to its leaf"),
            });
        }
    }
    Ok(entries)
}

/// Whether a stored path is one the tree of `size` has.
fn covered(path: &str, layout: &Layout) -> bool {
    if let Some((index, width)) = parse_entries_path(path) {
        return covered_indexed(
            index,
            width,
            layout.full_bundles(),
            layout.partial_bundle_width(),
        );
    }
    if let Some(index) = parse_index_path(path) {
        return index < layout.full_bundles();
    }
    if let Some(tile) = Tile::parse(path) {
        return covered_indexed(
            tile.index,
            tile.width,
            layout.full_tiles_at(tile.level),
            layout.width_at(tile.level),
        );
    }
    false
}

fn covered_indexed(index: u64, width: u16, full: u64, partial_width: u16) -> bool {
    if u64::from(width) == TILE_WIDTH {
        index < full
    } else {
        index == full && width <= partial_width
    }
}

/// Moves every path under `tile/` that the tree of `size` does not cover to
/// `.state/torn-<utc>/`, returning the paths moved and that directory. An
/// append publishes nothing before its tree state, so entries a checkpoint
/// covers are not the tail of one that was cut short, and stay where they are.
fn quarantine(store: &impl TileStore, size: u64) -> Result<(Vec<String>, Option<String>)> {
    let layout = Layout::new(size);
    let torn: Vec<String> = store
        .list("tile")?
        .into_iter()
        .filter(|path| !covered(path, &layout))
        .collect();
    if torn.is_empty() {
        return Ok((Vec::new(), None));
    }
    if let Some(published) = published_size(store)?.filter(|published| *published > size) {
        return Err(Error::Corrupt {
            path: TREE_STATE.to_string(),
            reason: format!("covers {size} entries, and a checkpoint for {published} is published"),
        });
    }
    let dir = torn_dir(store)?;
    for path in &torn {
        store.rename(path, &format!("{dir}/{path}"))?;
    }
    Ok((torn, Some(dir)))
}

/// Entries of the tree the store's checkpoint is for; nothing when there is no
/// checkpoint, or something else in its place.
fn published_size(store: &impl TileStore) -> Result<Option<u64>> {
    Ok(store
        .get(CHECKPOINT)?
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|text| Note::parse(&text).ok())
        .and_then(|note| Checkpoint::parse(&note.text).ok())
        .map(|checkpoint| checkpoint.size))
}

/// `.state/torn-<utc>`, with a number after it when tails were already moved
/// there within the same second.
fn torn_dir(store: &impl TileStore) -> Result<String> {
    let base = format!(".state/torn-{}", utc_stamp());
    let mut dir = base.clone();
    let mut again = 0u32;
    while !store.list(&dir)?.is_empty() {
        again += 1;
        dir = format!("{base}-{again}");
    }
    Ok(dir)
}

/// Now as `YYYYMMDDTHHMMSSZ`.
fn utc_stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (date, time) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = date as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        time / 3600,
        (time % 3600) / 60,
        time % 60
    )
}

/// Reads a log at one tree state. Every entry it returns hashes to the leaf
/// the checked tiles hold for its index.
pub struct Reader<S: TileStore> {
    hashes: TileHashReader<S>,
    keys: KeyFn,
    manifest: Manifest,
}

impl<S: TileStore> Reader<S> {
    /// A reader at the tree state the store holds, with the log's key
    /// function; the empty tree for a store without a state.
    pub fn open(store: S, keys: KeyFn) -> Result<Self> {
        let state = TreeState::read(&store)?.unwrap_or_else(TreeState::empty);
        Self::at(store, state.size, state.root, keys)
    }

    /// A reader that trusts `root` to be the root at `size`, which is how a
    /// verified checkpoint opens a log.
    pub fn at(store: S, size: u64, root: Hash, keys: KeyFn) -> Result<Self> {
        let full = Layout::new(size).full_bundles();
        let (manifest, _) = Manifest::read_first(&store, full, &Manifest::default())?;
        Ok(Self {
            hashes: TileHashReader::new(store, size, root),
            keys,
            manifest,
        })
    }

    /// A reader at the store's published checkpoint, once a key in `trusted`
    /// has signed it; the checkpoint's origin has to be `origin`. This is how
    /// a reader that does not trust the writer's tree state opens a log.
    pub fn open_checkpoint(
        store: S,
        origin: &str,
        trusted: &[Verifier],
        keys: KeyFn,
    ) -> Result<Self> {
        let bytes = store.get(CHECKPOINT)?.ok_or_else(|| Error::Corrupt {
            path: CHECKPOINT.to_string(),
            reason: "missing".to_string(),
        })?;
        let text = String::from_utf8(bytes).map_err(|_| Error::Corrupt {
            path: CHECKPOINT.to_string(),
            reason: "not UTF-8".to_string(),
        })?;
        let note = Note::parse(&text)?;
        let (published, _) = checkpoint::verify_checkpoint(&note, trusted)?;
        if published.origin != origin {
            return Err(Error::Signature(format!(
                "checkpoint is for {}, not {origin}",
                published.origin
            )));
        }
        Self::at(store, published.size, published.root, keys)
    }

    /// The manifest rows for the sealed bundles the root covers.
    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Indices of every entry carrying `key`, ascending: through the
    /// manifest ranges, the filters and the sidecars for sealed bundles, then
    /// a scan of the unsealed one. A key is an identity hash or a value the
    /// key function derives; each hit is checked on the entry itself.
    pub fn find(&self, key: &[u8]) -> Result<Vec<u64>> {
        let mut found = Vec::new();
        for row in self.manifest.candidates(key) {
            let path = index_path(row.index);
            let bytes = self.store().get(&path)?.ok_or_else(|| Error::Corrupt {
                path: path.clone(),
                reason: "missing".to_string(),
            })?;
            if rfc9162::hex(&Sha256::digest(&bytes)) != row.sidecar {
                return Err(Error::Corrupt {
                    path,
                    reason: "does not hash to its manifest row".to_string(),
                });
            }
            let sidecar = Sidecar::from_bytes(&path, &bytes)?;
            let offsets = sidecar.lookup(key);
            if offsets.is_empty() {
                continue;
            }
            let entries = self.bundle(row.index)?;
            for offset in offsets {
                let entry = &entries[usize::from(offset)];
                if self.carries(entry, key) {
                    found.push(row.index * TILE_WIDTH + u64::from(offset));
                }
            }
        }
        let layout = Layout::new(self.size());
        if layout.partial_bundle_width() > 0 {
            let first = layout.full_bundles() * TILE_WIDTH;
            for (offset, entry) in self.bundle(layout.full_bundles())?.iter().enumerate() {
                if self.carries(entry, key) {
                    found.push(first + offset as u64);
                }
            }
        }
        Ok(found)
    }

    fn carries(&self, entry: &[u8], key: &[u8]) -> bool {
        identity(entry) == key || (self.keys)(entry).iter().any(|k| k == key)
    }

    /// The store behind the reader.
    pub fn store(&self) -> &S {
        self.hashes.store()
    }

    /// Entries the reader's root covers.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.hashes.size()
    }

    /// The trusted root.
    #[must_use]
    pub fn root(&self) -> Hash {
        self.hashes.trusted_root()
    }

    /// The checked tile reader.
    pub fn hashes(&self) -> &TileHashReader<S> {
        &self.hashes
    }

    /// Entry `index`, checked against its leaf hash; nothing past the size.
    pub fn get(&self, index: u64) -> Result<Option<Vec<u8>>> {
        if index >= self.size() {
            return Ok(None);
        }
        let (bundle, offset) = Layout::bundle_of(index);
        let entries = self.bundle(bundle)?;
        Ok(Some(entries[usize::from(offset)].clone()))
    }

    /// The entries with their indices in `range`, as far as the log goes, in
    /// order: what [`get`](Self::get) gives for each, with every bundle read
    /// and checked once for all of its entries.
    pub fn entries(&self, range: Range<u64>) -> impl Iterator<Item = Result<(u64, Vec<u8>)>> + '_ {
        let end = range.end.min(self.size());
        let mut next = range.start;
        let mut bundle = Vec::new().into_iter();
        std::iter::from_fn(move || {
            if next >= end {
                return None;
            }
            if bundle.len() == 0 {
                let (index, offset) = Layout::bundle_of(next);
                match self.bundle(index) {
                    Ok(mut entries) => bundle = entries.split_off(usize::from(offset)).into_iter(),
                    Err(e) => {
                        next = end;
                        return Some(Err(e));
                    }
                }
            }
            let entry = bundle.next()?;
            next += 1;
            Some(Ok((next - 1, entry)))
        })
    }

    /// The inclusion proof for entry `index`, from checked tiles; the bytes
    /// `rfc9162::inclusion_proof` gives over the flat leaf slice.
    pub fn inclusion(&self, index: u64) -> Result<Option<Vec<Hash>>> {
        self.hashes.inclusion_proof(index)
    }

    /// The consistency proof from a tree of `old` entries to this one, from
    /// checked tiles; the bytes `rfc9162::consistency_proof` gives.
    pub fn consistency(&self, old: u64) -> Result<Option<Vec<Hash>>> {
        self.hashes.consistency_proof(old)
    }

    /// Every entry of bundle `index`, each checked against its leaf hash.
    pub fn bundle(&self, index: u64) -> Result<Vec<Vec<u8>>> {
        let layout = Layout::new(self.size());
        let width = if index < layout.full_bundles() {
            TILE_WIDTH as u16
        } else if index == layout.full_bundles() && layout.partial_bundle_width() > 0 {
            layout.partial_bundle_width()
        } else {
            return Err(Error::OutOfRange(format!(
                "bundle {index} at size {}",
                self.size()
            )));
        };
        let path = entries_path(index, width);
        let entries = read_bundle(self.store(), index, width)?;
        if entries.len() != usize::from(width) {
            return Err(Error::Corrupt {
                path,
                reason: format!("{} entries, width {width}", entries.len()),
            });
        }
        let tile = self.hashes.tile(0, index)?;
        for (i, (entry, hash)) in entries.iter().zip(tile.iter()).enumerate() {
            if rfc9162::leaf_hash(entry) != *hash {
                return Err(Error::Corrupt {
                    path,
                    reason: format!("entry {i} does not hash to its leaf"),
                });
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(unix, not(target_os = "solaris")))]
    use crate::{
        index::no_keys,
        meanwhile::{self, Place},
        PosixStore,
    };

    #[test]
    fn a_tree_state_is_its_two_lines_and_nothing_after_them() {
        let state = TreeState {
            size: 7,
            root: [0xabu8; 32],
        };
        let text = state.to_text();
        assert_eq!(TreeState::parse(&text).unwrap(), state);
        let empty = TreeState {
            size: 0,
            root: rfc9162::root(&[]),
        };
        assert_eq!(TreeState::parse(&empty.to_text()).unwrap(), empty);

        let root = rfc9162::hex(&state.root);
        for other in [
            format!("{text}8\n"),
            format!("{text}\n"),
            format!("{text}trailing"),
            format!("7\n{root}"),
            format!("7\r\n{root}\r\n"),
            format!("7\n{root}\n{root}\n"),
        ] {
            assert!(
                matches!(TreeState::parse(&other), Err(Error::Corrupt { .. })),
                "{other:?}"
            );
        }
    }

    /// Two writers come to a new log. The other one opens it and appends after
    /// this one found nothing to lock there.
    #[cfg(all(unix, not(target_os = "solaris")))]
    #[test]
    fn a_new_log_that_another_writer_opens_first_is_opened() {
        let dir = tempfile::tempdir().unwrap();
        let open = {
            let root = dir.path().to_path_buf();
            move || {
                let store = PosixStore::open(&root).unwrap();
                Writer::open_shared(store, no_keys(), Duration::from_secs(60)).unwrap()
            }
        };
        let other = open.clone();
        meanwhile::at(Place::Create, move || {
            assert_eq!(other().append(b"other").unwrap(), 0);
        });
        let mut writer = open();
        assert_eq!(meanwhile::left(), 0);
        assert_eq!(writer.append(b"this").unwrap(), 1);
    }

    /// The writer keeps only the widest partial tile. The one of the reader's
    /// size is gone, and the wider one goes while the reader looks for it.
    #[cfg(all(unix, not(target_os = "solaris")))]
    #[test]
    fn a_reader_finds_its_entries_while_a_writer_widens_the_tail() {
        let dir = tempfile::tempdir().unwrap();
        let open = || PosixStore::open(dir.path()).unwrap();
        let mut writer = Writer::open(open(), no_keys()).unwrap();
        writer.append(b"first").unwrap();
        let reader = Reader::open(open(), no_keys()).unwrap();
        writer.append(b"second").unwrap();
        meanwhile::at(Place::Names, move || {
            writer.append(b"third").unwrap();
        });
        assert_eq!(reader.get(0).unwrap(), Some(b"first".to_vec()));
        assert_eq!(meanwhile::left(), 0);
    }

    #[cfg(all(unix, not(target_os = "solaris")))]
    #[test]
    fn a_log_whose_directory_is_gone_is_not_opened() {
        let dir = tempfile::tempdir().unwrap();
        let store = PosixStore::open(dir.path()).unwrap();
        dir.close().unwrap();
        let refused = Writer::open_shared(store, no_keys(), Duration::from_secs(60));
        assert!(matches!(
            refused.err(),
            Some(Error::Io(e)) if e.kind() == io::ErrorKind::NotFound
        ));
    }
}
