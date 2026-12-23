//! A log written through the writer reads back entry for entry, survives a
//! reopen, refuses a second writer, quarantines a torn tail on open, and goes
//! on after a store that failed.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use rfc9162::leaf_hash;
use rfc9162_tiles::index::{identity, no_keys, Manifest};
use rfc9162_tiles::layout::{CHECKPOINT, TREE_STATE, TREE_STATE_LOCK};
use rfc9162_tiles::log::TreeState;
use rfc9162_tiles::{
    Error, MemoryStore, PosixStore, Reader, SharedStore, Signer, StoreTurn, TileStore, Writer,
};

fn entry(i: u64) -> Vec<u8> {
    format!("record {i}").into_bytes()
}

fn entries(range: std::ops::Range<u64>) -> Vec<Vec<u8>> {
    range.map(entry).collect()
}

fn leaves(n: u64) -> Vec<[u8; 32]> {
    (0..n).map(|i| leaf_hash(&entry(i))).collect()
}

#[test]
fn a_posix_log_reads_back_after_a_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let store = PosixStore::open(dir.path()).unwrap();
    {
        let mut writer = Writer::open(store.clone(), no_keys()).unwrap();
        assert_eq!(writer.size(), 0);
        assert_eq!(writer.root(), rfc9162::root(&[]));
        assert_eq!(writer.append_batch(entries(0..300)).unwrap(), 0..300);
        assert_eq!(writer.append(&entry(300)).unwrap(), 300);
        assert!(store.exists(TREE_STATE_LOCK).unwrap());
        // A second writer is refused while the first holds the lock.
        assert!(matches!(
            Writer::open(store.clone(), no_keys()),
            Err(Error::Locked(_))
        ));
    }
    assert!(!store.exists(TREE_STATE_LOCK).unwrap());
    let mut writer = Writer::open(store.clone(), no_keys()).unwrap();
    assert_eq!(writer.size(), 301);
    assert_eq!(writer.root(), rfc9162::root(&leaves(301)));
    assert_eq!(
        (writer.quarantined().0.len(), writer.quarantined().1),
        (0, None)
    );
    writer.append_batch(entries(301..600)).unwrap();
    drop(writer);

    let reader = Reader::open(store.clone(), no_keys()).unwrap();
    assert_eq!(reader.size(), 600);
    assert_eq!(reader.root(), rfc9162::root(&leaves(600)));
    for i in [0u64, 1, 255, 256, 300, 301, 511, 512, 599] {
        assert_eq!(reader.get(i).unwrap(), Some(entry(i)), "entry {i}");
    }
    assert_eq!(reader.get(600).unwrap(), None);
    // Layout on disk: two full bundles, a partial of 88, and the partials of
    // the sealed bundles are gone.
    let files = store.list("tile/entries").unwrap();
    assert_eq!(
        files,
        vec![
            "tile/entries/000".to_string(),
            "tile/entries/001".to_string(),
            "tile/entries/002.p/88".to_string(),
        ]
    );
    let tiles = store.list("tile/0").unwrap();
    assert_eq!(
        tiles,
        vec![
            "tile/0/000".to_string(),
            "tile/0/001".to_string(),
            "tile/0/002.p/88".to_string(),
        ]
    );
    // The level-1 partial of size 301 went when the one of size 600 was
    // written: a tail tile keeps only its widest partial, the one the tree
    // state names.
    assert_eq!(
        store.list("tile/1").unwrap(),
        vec!["tile/1/000.p/2".to_string()]
    );
    assert_eq!(
        String::from_utf8(store.get(TREE_STATE).unwrap().unwrap()).unwrap(),
        format!("600\n{}\n", rfc9162::hex(&rfc9162::root(&leaves(600))))
    );
}

#[test]
fn a_torn_tail_is_quarantined_not_adopted() {
    let store = MemoryStore::new();
    let mut writer = Writer::open(store.clone(), no_keys()).unwrap();
    writer.append_batch(entries(0..300)).unwrap();
    let root = writer.root();
    drop(writer);

    // A crash after the bundles and tiles of a bigger append, before the
    // tree state: a wider partial bundle, a sealed bundle the state does not
    // know, its hash tile, and a wider partial tile.
    store.put("tile/entries/001.p/60", b"junk").unwrap();
    store.put("tile/entries/002", b"junk").unwrap();
    store.put("tile/0/002", b"junk").unwrap();
    store.put("tile/0/003.p/9", b"junk").unwrap();
    store.put("tile/1/000.p/3", b"junk").unwrap();
    store.put("tile/index/002", b"junk").unwrap();
    store.put("tile/odd", b"junk").unwrap();

    let mut writer = Writer::open(store.clone(), no_keys()).unwrap();
    assert_eq!(writer.size(), 300);
    assert_eq!(writer.root(), root);
    let (moved, dir) = writer.quarantined();
    let dir = dir.expect("a torn directory").to_string();
    assert!(dir.starts_with(".state/torn-"), "{dir}");
    assert_eq!(
        moved,
        &[
            "tile/0/002",
            "tile/0/003.p/9",
            "tile/1/000.p/3",
            "tile/entries/001.p/60",
            "tile/entries/002",
            "tile/index/002",
            "tile/odd",
        ]
    );
    for path in moved {
        assert!(!store.exists(path).unwrap(), "{path} still live");
        assert_eq!(
            store.get(&format!("{dir}/{path}")).unwrap(),
            Some(b"junk".to_vec()),
            "{path} not under {dir}"
        );
    }
    // The live partials of size 300 stay.
    assert!(store.exists("tile/entries/001.p/44").unwrap());
    assert!(store.exists("tile/0/001.p/44").unwrap());
    assert!(store.exists("tile/1/000.p/1").unwrap());

    // The log goes on from 300.
    assert_eq!(writer.append(&entry(300)).unwrap(), 300);
    drop(writer);
    let reader = Reader::open(store.clone(), no_keys()).unwrap();
    assert_eq!(reader.get(300).unwrap(), Some(entry(300)));
    assert_eq!(reader.root(), rfc9162::root(&leaves(301)));
}

/// An append writes the tree state last and the manifest right before it. One
/// that ends between the two leaves a manifest row for a bundle the log does
/// not have.
#[test]
fn a_manifest_ahead_of_the_tree_state_is_cut_back() {
    let store = MemoryStore::new();
    let mut writer = Writer::open(store.clone(), no_keys()).unwrap();
    writer.append_batch(entries(0..250)).unwrap();
    let root = writer.root();
    let before: Vec<(String, Vec<u8>)> = store
        .list("")
        .unwrap()
        .into_iter()
        .filter(|path| path != TREE_STATE_LOCK)
        .map(|path| {
            let bytes = store.get(&path).unwrap().unwrap();
            (path, bytes)
        })
        .collect();
    writer.append_batch(entries(250..260)).unwrap();
    drop(writer);
    for (path, bytes) in before {
        store.put(&path, &bytes).unwrap();
    }
    assert_eq!(Manifest::read(&store).unwrap().bundles.len(), 1);

    let reader = Reader::open(store.clone(), no_keys()).unwrap();
    assert_eq!((reader.size(), reader.manifest().bundles.len()), (250, 0));
    let mut writer = Writer::open(store.clone(), no_keys()).unwrap();
    assert_eq!((writer.size(), writer.root()), (250, root));
    let moved = writer.quarantined().0;
    assert!(moved.contains(&"tile/index/000".to_string()), "{moved:?}");
    assert!(Manifest::read(&store).unwrap().bundles.is_empty());

    assert_eq!(writer.append_batch(entries(250..260)).unwrap(), 250..260);
    drop(writer);
    let reader = Reader::open(store, no_keys()).unwrap();
    assert_eq!(reader.root(), rfc9162::root(&leaves(260)));
    assert_eq!(reader.find(&identity(&entry(3))).unwrap(), [3]);
}

#[test]
fn torn_tails_of_one_second_are_kept_apart() {
    let store = MemoryStore::new();
    let mut dirs = Vec::new();
    for junk in [&b"first"[..], b"second", b"third"] {
        store.put("tile/entries/000.p/1", junk).unwrap();
        let writer = Writer::open(store.clone(), no_keys()).unwrap();
        let dir = writer.quarantined().1.unwrap().to_string();
        dirs.push((format!("{dir}/tile/entries/000.p/1"), junk.to_vec()));
    }
    for (path, junk) in dirs {
        assert_eq!(store.get(&path).unwrap(), Some(junk), "{path}");
    }
}

#[test]
fn a_walk_over_the_entries_is_a_get_of_each() {
    let store = MemoryStore::new();
    let mut writer = Writer::open(store.clone(), no_keys()).unwrap();
    writer.append_batch(entries(0..600)).unwrap();
    let reader = Reader::open(store.clone(), no_keys()).unwrap();
    let ends = [
        (0, 600),
        (0, 0),
        (255, 257),
        (300, 513),
        (599, 700),
        (600, 601),
        (5, 2),
    ];
    for range in ends.map(|(from, to)| from..to) {
        let walked: Vec<(u64, Vec<u8>)> =
            reader.entries(range.clone()).map(Result::unwrap).collect();
        let got: Vec<(u64, Vec<u8>)> = range
            .clone()
            .filter_map(|i| Some((i, reader.get(i).unwrap()?)))
            .collect();
        assert_eq!(walked, got, "{range:?}");
    }
    // A bundle that does not check ends the walk with its error.
    store.put("tile/entries/001", b"junk").unwrap();
    let reader = Reader::open(store, no_keys()).unwrap();
    let mut walk = reader.entries(250..600);
    assert_eq!(walk.by_ref().take(6).filter(Result::is_ok).count(), 6);
    assert!(matches!(walk.next(), Some(Err(Error::Corrupt { .. }))));
    assert!(walk.next().is_none());
}

/// A store that keeps the paths of what was read from it.
#[derive(Default)]
struct Reads {
    store: MemoryStore,
    paths: RefCell<Vec<String>>,
}

impl TileStore for Reads {
    fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        self.paths.borrow_mut().push(path.to_string());
        self.store.get(path)
    }
    fn put(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        self.store.put(path, bytes)
    }
    fn create_new(&self, path: &str, bytes: &[u8]) -> io::Result<bool> {
        self.store.create_new(path, bytes)
    }
    fn delete(&self, path: &str) -> io::Result<bool> {
        self.store.delete(path)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.store.rename(from, to)
    }
    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        self.store.list(prefix)
    }
}

#[test]
fn a_walk_over_the_entries_reads_each_bundle_once() {
    let store = Reads::default();
    let mut writer = Writer::open(&store, no_keys()).unwrap();
    writer.append_batch(entries(0..600)).unwrap();
    let reader = Reader::open(&store, no_keys()).unwrap();
    store.paths.take();
    assert_eq!(reader.entries(250..600).filter(Result::is_ok).count(), 350);
    let mut read = store.paths.take();
    read.retain(|path| path.starts_with("tile/entries/"));
    let bundles = ["000", "001", "002.p/88"].map(|name| format!("tile/entries/{name}"));
    assert_eq!(read, bundles);
}

#[test]
fn tiles_without_a_tree_state_are_all_torn() {
    let store = MemoryStore::new();
    let mut writer = Writer::open(store.clone(), no_keys()).unwrap();
    let written = entries(0..10);
    writer.append_batch(written.clone()).unwrap();
    drop(writer);
    store.delete(TREE_STATE).unwrap();
    // Entries are stored and the tree state is gone. Appending would start
    // the log again at 0, so open refuses and leaves the files where they are.
    let err = match Writer::open(store.clone(), no_keys()) {
        Ok(writer) => panic!("opened at size {}", writer.size()),
        Err(err) => err,
    };
    match err {
        Error::Corrupt { path, reason } => {
            assert_eq!(path, TREE_STATE);
            assert!(reason.contains("tree state is gone"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
    assert!(!store.list("tile").unwrap().is_empty());
    let err = match Writer::open_shared(store.clone(), no_keys(), Duration::ZERO) {
        Ok(writer) => panic!("shared open at size {}", writer.size()),
        Err(err) => err,
    };
    match err {
        Error::Corrupt { path, reason } => {
            assert_eq!(path, TREE_STATE);
            assert!(reason.contains("tree state is gone"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
    let state = TreeState::recover(&store).unwrap();
    assert_eq!(state.size, 10);
    let writer = Writer::open(store.clone(), no_keys()).unwrap();
    assert_eq!(writer.size(), 10);
    let reader = Reader::open(&store, no_keys()).unwrap();
    let got: Vec<_> = (0..10).map(|i| reader.get(i).unwrap().unwrap()).collect();
    assert_eq!(got, written);
}

/// The files of a log, apart from the locks, with what they hold.
fn files(store: &MemoryStore) -> Vec<(String, Vec<u8>)> {
    let paths = store.list("").unwrap().into_iter();
    paths
        .filter(|path| !path.ends_with(".lock"))
        .map(|path| {
            let bytes = store.get(&path).unwrap().unwrap();
            (path, bytes)
        })
        .collect()
}

/// A checkpoint says that the entries it covers were in the log. Without a
/// tree state that covers them they are not the rest of a first append.
#[test]
fn a_tree_state_behind_the_published_checkpoint_is_refused_and_nothing_is_moved() {
    let origin = "example.org/log";
    let signer = Signer::new(origin, SigningKey::from_bytes(&[5u8; 32])).unwrap();
    let store = MemoryStore::new();
    let mut writer = Writer::open(store.clone(), no_keys()).unwrap();
    writer.append_batch(entries(0..200)).unwrap();
    let older = store.get(TREE_STATE).unwrap().unwrap();
    writer.append_batch(entries(200..300)).unwrap();
    writer.checkpoint(&signer, origin).unwrap();
    drop(writer);

    let whole = files(&store);
    for state in [None, Some(older)] {
        match &state {
            None => assert!(store.delete(TREE_STATE).unwrap()),
            Some(older) => store.put(TREE_STATE, older).unwrap(),
        }
        let before = files(&store);
        for refused in [
            Writer::open(store.clone(), no_keys()).err(),
            Writer::open_shared(store.clone(), no_keys(), Duration::ZERO).err(),
        ] {
            match refused {
                Some(Error::Corrupt { path, reason }) => {
                    assert_eq!(path, TREE_STATE);
                    assert!(reason.contains("a checkpoint for 300"), "{reason}");
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(files(&store), before);
        }
    }
    for (path, bytes) in &whole {
        store.put(path, bytes).unwrap();
    }
    assert_eq!(Writer::open(store, no_keys()).unwrap().size(), 300);
}

/// A checkpoint of the empty log covers nothing, and neither does a file that
/// is no checkpoint.
#[test]
fn a_first_append_that_was_cut_short_is_moved_aside_whatever_was_signed_before() {
    let origin = "example.org/log";
    let signer = Signer::new(origin, SigningKey::from_bytes(&[5u8; 32])).unwrap();
    let store = MemoryStore::new();
    let writer = Writer::open(store.clone(), no_keys()).unwrap();
    writer.checkpoint(&signer, origin).unwrap();
    drop(writer);
    let empty = store.get(CHECKPOINT).unwrap().unwrap();
    for checkpoint in [&empty[..], b"no checkpoint", b"\xff"] {
        store.put(CHECKPOINT, checkpoint).unwrap();
        store.put("tile/entries/000.p/1", b"torn").unwrap();
        let writer = Writer::open(store.clone(), no_keys()).unwrap();
        assert_eq!(writer.quarantined().0, ["tile/entries/000.p/1"]);
    }
}

/// A store that fails once: it does not make the change, or makes it and says
/// that it failed.
#[derive(Default)]
struct Fails {
    store: MemoryStore,
    /// Changes until the one that fails.
    left: Cell<Option<usize>>,
    made: bool,
}

impl Fails {
    fn change<T>(&self, change: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let left = self.left.get();
        self.left.set(left.and_then(|left| left.checked_sub(1)));
        match left {
            Some(0) if self.made => change().and(Err(io::Error::other("made"))),
            Some(0) => Err(io::Error::other("not made")),
            _ => change(),
        }
    }
}

impl TileStore for Fails {
    fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        self.store.get(path)
    }
    fn put(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        self.change(|| self.store.put(path, bytes))
    }
    fn create_new(&self, path: &str, bytes: &[u8]) -> io::Result<bool> {
        self.change(|| self.store.create_new(path, bytes))
    }
    fn delete(&self, path: &str) -> io::Result<bool> {
        self.change(|| self.store.delete(path))
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.change(|| self.store.rename(from, to))
    }
    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        self.store.list(prefix)
    }
}

impl SharedStore for Fails {
    fn turn(&self, wait: Duration) -> io::Result<StoreTurn> {
        self.store.turn(wait)
    }
}

/// How a writer has the log while its store fails.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Has {
    /// From open to drop.
    ItAlone,
    /// In a turn that outlasts the append.
    ItsTurn,
    /// For the append alone.
    ATurnForIt,
}

/// The store fails at each change of an append in turn. The same writer goes
/// on from the tree there is then, which somebody may have read or signed: the
/// batch is in the log as a whole or not at all, and nothing is left of it in
/// the second case.
#[test]
fn a_writer_goes_on_from_the_log_there_is_when_its_store_failed() {
    let (base, batch) = (entries(0..250), entries(250..260));
    for has in [Has::ItAlone, Has::ItsTurn, Has::ATurnForIt] {
        for (made, asks) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut sizes = Vec::new();
            for at in 0.. {
                let what = format!("{has:?}, change {at} made: {made}, asks: {asks}");
                let store = Fails {
                    made,
                    ..Fails::default()
                };
                let mut writer = match has {
                    Has::ItAlone => Writer::open(&store, no_keys()),
                    _ => Writer::open_shared(&store, no_keys(), Duration::ZERO),
                }
                .unwrap();
                writer.append_batch(base.clone()).unwrap();
                if has == Has::ItsTurn {
                    writer.hold().unwrap();
                }

                store.left.set(Some(at));
                let returned = writer.append_batch(batch.clone());
                let failed = store.left.replace(None).is_none();
                let there = TreeState::read(&store.store).unwrap().unwrap();
                if asks {
                    writer.hold().unwrap();
                    assert_eq!(writer.tree_state(), there, "{what}");
                }
                let whole = returned.is_ok();
                if let Ok(range) = returned {
                    assert_eq!((range, there.size), (250..260, 260), "{what}");
                }
                assert_eq!(writer.append(b"next").unwrap(), there.size, "{what}");
                assert_eq!(writer.append(b"last").unwrap(), there.size + 1, "{what}");
                drop(writer);

                let mut want = base.clone();
                if there.size != 250 {
                    want.extend(batch.clone());
                }
                want.extend([b"next".to_vec(), b"last".to_vec()]);
                let writer = Writer::open(store.store.clone(), no_keys()).unwrap();
                // What an append that went through failed to clean up is open's
                // to move, and no part of the batch.
                assert!(whole || writer.quarantined().0.is_empty(), "{what}");
                let reader = Reader::open(&store.store, no_keys()).unwrap();
                let found = reader.entries(0..u64::MAX).map(|e| e.unwrap().1);
                assert_eq!(found.collect::<Vec<_>>(), want, "{what}");
                let leaves: Vec<_> = want.iter().map(|e| leaf_hash(e)).collect();
                assert_eq!(reader.root(), rfc9162::root(&leaves), "{what}");
                sizes.push(there.size);
                if !failed {
                    break;
                }
            }
            // The tree state is one of the changes.
            assert!(sizes.is_sorted(), "{sizes:?}");
            assert_eq!((sizes.first(), sizes.last()), (Some(&250), Some(&260)));
        }
    }
}

#[test]
fn an_entry_past_65535_bytes_changes_nothing() {
    let store = MemoryStore::new();
    let mut writer = Writer::open(store.clone(), no_keys()).unwrap();
    writer.append_batch(entries(0..3)).unwrap();
    let before = store.list("").unwrap();
    let result = writer.append_batch(vec![entry(3), vec![0u8; 65536]]);
    assert!(matches!(result, Err(Error::EntryTooLong(65536))));
    assert_eq!(writer.size(), 3);
    assert_eq!(store.list("").unwrap(), before);
    assert_eq!(writer.append(&vec![1u8; 65535]).unwrap(), 3);
}

#[test]
fn a_reader_refuses_an_entry_that_does_not_hash_to_its_leaf() {
    let store = MemoryStore::new();
    let mut writer = Writer::open(store.clone(), no_keys()).unwrap();
    writer.append_batch(entries(0..5)).unwrap();
    drop(writer);
    let mut bytes = store.get("tile/entries/000.p/5").unwrap().unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    store.put("tile/entries/000.p/5", &bytes).unwrap();
    let reader = Reader::open(store.clone(), no_keys()).unwrap();
    assert!(matches!(reader.get(4), Err(Error::Corrupt { .. })));
    // The writer refuses to adopt it too.
    assert!(matches!(
        Writer::open(store.clone(), no_keys()),
        Err(Error::Corrupt { .. })
    ));
    assert!(!store.exists(TREE_STATE_LOCK).unwrap());
}

#[test]
fn a_reader_at_an_older_checkpoint_reads_through_the_widest_partial() {
    let dir = tempfile::tempdir().unwrap();
    let store = PosixStore::open(dir.path()).unwrap();
    let signer = Signer::new("example.org/log", SigningKey::from_bytes(&[5u8; 32])).unwrap();
    let mut writer = Writer::open(store.clone(), no_keys()).unwrap();
    writer.append_batch(entries(0..300)).unwrap();
    writer.checkpoint(&signer, "example.org/log").unwrap();
    // The tail grows past the checkpoint: its partial bundle and tiles are
    // now wider, and the width-44 ones are gone.
    writer.append_batch(entries(300..350)).unwrap();
    assert!(!store.exists("tile/entries/001.p/44").unwrap());
    assert!(!store.exists("tile/0/001.p/44").unwrap());
    let reader = Reader::open_checkpoint(
        store.clone(),
        "example.org/log",
        &[signer.verifier()],
        no_keys(),
    )
    .unwrap();
    assert_eq!(reader.size(), 300);
    assert_eq!(reader.hashes().root().unwrap(), rfc9162::root(&leaves(300)));
    assert_eq!(reader.bundle(1).unwrap().len(), 44);
    assert_eq!(reader.get(299).unwrap(), Some(entry(299)));
    assert_eq!(reader.get(300).unwrap(), None);
    let proof = reader.inclusion(299).unwrap().unwrap();
    assert!(rfc9162::verify_inclusion(
        &leaf_hash(&entry(299)),
        299,
        300,
        &proof,
        &rfc9162::hex(&reader.root())
    ));
}

/// A store whose log grows by one entry each time somebody lists files, before
/// the files that were found are read.
struct Growing {
    store: MemoryStore,
    writer: RefCell<Writer<MemoryStore>>,
}

impl TileStore for Growing {
    fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        self.store.get(path)
    }
    fn put(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        self.store.put(path, bytes)
    }
    fn create_new(&self, path: &str, bytes: &[u8]) -> io::Result<bool> {
        self.store.create_new(path, bytes)
    }
    fn delete(&self, path: &str) -> io::Result<bool> {
        self.store.delete(path)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.store.rename(from, to)
    }
    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        let found = self.store.list(prefix);
        let mut writer = self.writer.borrow_mut();
        let next = entry(writer.size());
        writer.append(&next).unwrap();
        found
    }
}

/// A writer widens the tail between a reader's look for the widest partial and
/// the read of it, again and again, and the reader still answers for its tree.
#[test]
fn a_reader_keeps_its_tree_while_a_writer_widens_the_tail() {
    let store = MemoryStore::new();
    let mut writer = Writer::open(store.clone(), no_keys()).unwrap();
    writer.append_batch(entries(0..300)).unwrap();
    let root = writer.root();
    writer.append(&entry(300)).unwrap();
    let growing = Growing {
        store,
        writer: RefCell::new(writer),
    };

    let reader = Reader::at(&growing, 300, root, no_keys()).unwrap();
    let read: Vec<Vec<u8>> = reader.entries(0..300).map(|e| e.unwrap().1).collect();
    assert_eq!(read, entries(0..300));
    let proof = reader.inclusion(299).unwrap().unwrap();
    assert!(rfc9162::verify_inclusion(
        &leaf_hash(&entry(299)),
        299,
        300,
        &proof,
        &rfc9162::hex(&root)
    ));
    // It was not the first look that found the tail: the bundle is full now.
    assert!(growing.writer.borrow().size() >= 512);
}

#[test]
fn a_tail_that_is_nowhere_is_an_error_with_a_tree_state_and_without() {
    for (path, reason) in [
        ("tile/0/001.p/44", "missing, and no wider tile covers it"),
        (
            "tile/entries/001.p/44",
            "missing, and no wider bundle covers it",
        ),
    ] {
        let store = MemoryStore::new();
        let mut writer = Writer::open(store.clone(), no_keys()).unwrap();
        writer.append_batch(entries(0..300)).unwrap();
        assert!(store.delete(path).unwrap());
        for _ in 0..2 {
            let reader = Reader::at(&store, 300, writer.root(), no_keys()).unwrap();
            match reader.get(299) {
                Err(Error::Corrupt {
                    path: at,
                    reason: why,
                }) => assert_eq!((at.as_str(), why.as_str()), (path, reason)),
                other => panic!("{other:?}"),
            }
            store.delete(TREE_STATE).unwrap();
        }
    }
}

/// Counts `create_new`, which is what writes a temporary file and then
/// deletes it when the path is already there.
struct Counted {
    inner: PosixStore,
    created: Arc<AtomicUsize>,
}

impl TileStore for Counted {
    fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        self.inner.get(path)
    }
    fn put(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        self.inner.put(path, bytes)
    }
    fn create_new(&self, path: &str, bytes: &[u8]) -> io::Result<bool> {
        self.created.fetch_add(1, Ordering::SeqCst);
        self.inner.create_new(path, bytes)
    }
    fn delete(&self, path: &str) -> io::Result<bool> {
        self.inner.delete(path)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }
    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

impl SharedStore for Counted {
    fn turn(&self, wait: Duration) -> io::Result<StoreTurn> {
        self.inner.turn(wait)
    }
}

#[test]
fn a_writer_that_waits_two_seconds_creates_no_temporary_file() {
    let dir = tempfile::tempdir().unwrap();
    let held = Writer::open(PosixStore::open(dir.path()).unwrap(), no_keys()).unwrap();
    let created = Arc::new(AtomicUsize::new(0));
    let waiter = Counted {
        inner: PosixStore::open(dir.path()).unwrap(),
        created: Arc::clone(&created),
    };
    let tmp = dir.path().join(".tmp");
    let names = Arc::new(std::sync::Mutex::new(HashSet::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let watch = thread::spawn({
        let (tmp, names, stop) = (tmp.clone(), Arc::clone(&names), Arc::clone(&stop));
        move || {
            while !stop.load(Ordering::Relaxed) {
                if let Ok(rd) = fs::read_dir(&tmp) {
                    for entry in rd.flatten() {
                        names.lock().unwrap().insert(entry.file_name());
                    }
                }
            }
        }
    });
    let err = match Writer::open_shared(waiter, no_keys(), Duration::from_secs(2)) {
        Ok(_) => panic!("the waiting writer took the log"),
        Err(err) => err,
    };
    stop.store(true, Ordering::Relaxed);
    watch.join().unwrap();
    drop(held);
    assert!(matches!(err, Error::Locked(_)), "{err:?}");
    let seen = names.lock().unwrap().len();
    let calls = created.load(Ordering::SeqCst);
    assert_eq!(seen, 0, "temporary files seen while waiting");
    assert_eq!(calls, 0, "create_new calls while waiting");
}
