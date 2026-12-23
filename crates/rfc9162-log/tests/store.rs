//! The store against the contract: proofs on every answer, logged manifests,
//! compaction that keeps replaced runs provable, tamper detection, recovery.

use std::sync::Arc;

use rfc9162::{hex, leaf_hash, verify_inclusion};
use rfc9162_log::{AuthenticatedLog, Error, Inclusion, Keys, Store};
use rfc9162_tiles::layout::TREE_STATE;
use rfc9162_tiles::{MemoryStore, PosixStore, Reader, TileStore};

/// Keys are the whitespace-separated fields of an entry.
fn fields() -> Keys {
    Arc::new(|entry: &[u8]| {
        entry
            .split(|b| *b == b' ')
            .filter(|f| !f.is_empty())
            .map(<[u8]>::to_vec)
            .collect()
    })
}

fn entry(i: u64) -> Vec<u8> {
    format!("module=m{} pkg=p{} target=t{}", i, i % 3, i % 2).into_bytes()
}

fn check(store: &Store<MemoryStore>, inc: &Inclusion, bytes: &[u8]) {
    assert_eq!(inc.tree_size, store.size());
    assert!(
        verify_inclusion(
            &leaf_hash(bytes),
            inc.index as usize,
            inc.tree_size as usize,
            &inc.path,
            &hex(&store.root()),
        ),
        "inclusion of {} fails",
        inc.index
    );
}

fn filled(n: u64) -> Store<MemoryStore> {
    let mut store = Store::open(MemoryStore::new(), fields()).expect("open");
    for i in 0..n {
        assert_eq!(store.append(&entry(i)).expect("append"), i);
    }
    store
}

#[test]
fn the_tail_is_found_by_scan_with_no_run() {
    let store = filled(5);
    let hits = store.find(b"module=m3").expect("find");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].entry.index, 3);
    assert!(hits[0].run.is_none());
    check(&store, &hits[0].entry, &entry(3));
    let by_hash = store
        .find(&rfc9162_tiles::index::identity(&entry(4)))
        .expect("find");
    assert_eq!(by_hash[0].entry.index, 4);
    assert!(store.find(b"module=m9").expect("find").is_empty());
}

#[test]
fn a_seal_logs_the_manifest_and_a_lookup_proves_entry_and_run() {
    let mut store = filled(6);
    let run = store.seal().expect("seal");
    assert_eq!(run.entries, 0..=5);
    assert_eq!(run.manifest_index, Some(6));
    assert_eq!(store.size(), 7, "the manifest is an entry of the log");
    assert_eq!(store.live_runs(), std::slice::from_ref(&run));
    assert!(run.key_lo < run.key_hi);

    let hits = store.find(b"pkg=p1").expect("find");
    assert_eq!(
        hits.iter().map(|h| h.entry.index).collect::<Vec<_>>(),
        vec![1, 4]
    );
    for hit in &hits {
        check(&store, &hit.entry, &entry(hit.entry.index));
        let run_inc = hit.run.as_ref().expect("located through a run");
        assert_eq!(run_inc.index, 6);
        let manifest = Reader::open(store.writer().store(), rfc9162_tiles::index::no_keys())
            .expect("reader")
            .get(6)
            .expect("get")
            .expect("manifest entry");
        assert!(manifest.starts_with(rfc9162_log::store::MANIFEST_MAGIC));
        check(&store, run_inc, &manifest);
    }
    assert!(store
        .find(b"pkg=p7")
        .expect("negative find is proven")
        .is_empty());
    assert!(
        matches!(store.seal(), Err(Error::Tree(_))),
        "nothing to seal"
    );
}

#[test]
fn entries_after_a_seal_come_from_the_tail_until_the_next_seal() {
    let mut store = filled(4);
    store.seal().expect("seal");
    store.append(&entry(10)).expect("append");
    let hits = store.find(b"module=m10").expect("find");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].entry.index, 5);
    assert!(hits[0].run.is_none());
    let run = store.seal().expect("second seal");
    assert_eq!(
        run.entries,
        4..=5,
        "the first manifest sits in the second run's range"
    );
    assert!(store.find(b"module=m10").expect("find")[0].run.is_some());
    assert!(store.find(b"module=m1").expect("find")[0].run.is_some());
}

#[test]
fn a_range_query_walks_runs_and_tail_in_key_order() {
    let mut store = filled(3);
    store.seal().expect("seal");
    store.append(b"module=a0 pkg=zz").expect("append");
    let hits = store
        .range(b"module=".as_slice()..=b"module=~".as_slice())
        .expect("range");
    let keys: Vec<u64> = hits.iter().map(|h| h.entry.index).collect();
    assert_eq!(keys, vec![4, 0, 1, 2], "a0 sorts before m0");
    assert!(hits[0].run.is_none());
    assert!(hits[1].run.is_some());
}

#[test]
fn compaction_merges_live_runs_and_keeps_the_replaced_ones_provable() {
    let mut store = filled(3);
    let first = store.seal().expect("seal");
    for i in 3..6 {
        store.append(&entry(i)).expect("append");
    }
    let second = store.seal().expect("seal");
    let done = store.compact().expect("compact");
    assert_eq!(
        done.replaced,
        vec![
            first.manifest_index.unwrap(),
            second.manifest_index.unwrap()
        ]
    );
    assert_eq!(store.live_runs().len(), 1);
    assert_eq!(
        store.live_runs()[0].entries,
        0..=6,
        "the second manifest sits after the merged range"
    );
    assert_eq!(store.live_runs()[0].manifest_index, Some(done.written));
    let hit = &store.find(b"module=m4").expect("find")[0];
    assert_eq!(hit.run.as_ref().unwrap().index, done.written);
    // the replaced run files are still there and still verify against the
    // manifest entries that stay in the tree
    let old = store
        .writer()
        .store()
        .get("runs/00000000000000000000-00000000000000000002")
        .expect("get");
    assert!(old.is_some());
    assert!(matches!(store.compact(), Err(Error::Tree(_))));
}

#[test]
fn a_doctored_run_file_is_refused() {
    let mut store = filled(4);
    let run = store.seal().expect("seal");
    let path = format!("runs/{:020}-{:020}", run.entries.start(), run.entries.end());
    let mut bytes = store
        .writer()
        .store()
        .get(&path)
        .expect("get")
        .expect("run file");
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    store.writer().store().put(&path, &bytes).expect("put");
    assert!(matches!(
        store.find(b"module=m1"),
        Err(Error::Tampered { what: "run file" })
    ));
    store.writer().store().delete(&path).expect("delete");
    assert!(matches!(
        store.find(b"module=m1"),
        Err(Error::Tampered { what: "run file" })
    ));
}

#[test]
fn an_entry_may_not_pose_as_a_manifest() {
    let mut store = filled(1);
    let mut fake = rfc9162_log::store::MANIFEST_MAGIC.to_vec();
    fake.extend_from_slice(b"junk");
    assert!(matches!(store.append(&fake), Err(Error::Tree(_))));
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("rfc9162-log-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

#[test]
fn reopening_rebuilds_the_live_set_from_the_log_when_the_cache_is_gone() {
    let dir = scratch("reopen");
    let (size, root, runs) = {
        let mut store =
            Store::open(PosixStore::open(&dir).expect("posix"), fields()).expect("open");
        for i in 0..5 {
            store.append(&entry(i)).expect("append");
        }
        store.seal().expect("seal");
        store.append(&entry(5)).expect("append");
        store.seal().expect("seal");
        (store.size(), store.root(), store.live_runs().to_vec())
    };
    let posix = PosixStore::open(&dir).expect("posix");
    posix.delete("runs/live").expect("drop the cache");
    let store = Store::open(posix, fields()).expect("reopen");
    assert_eq!(store.live_runs(), runs.as_slice());
    assert_eq!((store.size(), store.root()), (size, root));
    assert!(store.find(b"module=m5").expect("find")[0].run.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn recovery_proves_the_tree_consistent_with_the_trusted_checkpoint() {
    let dir = scratch("recover");
    let (size, root) = {
        let mut store =
            Store::open(PosixStore::open(&dir).expect("posix"), fields()).expect("open");
        for i in 0..3 {
            store.append(&entry(i)).expect("append");
        }
        (store.size(), store.root())
    };
    {
        let mut store =
            Store::open(PosixStore::open(&dir).expect("posix"), fields()).expect("open");
        store.append(&entry(3)).expect("append");
        store.seal().expect("seal");
    }
    let mut store =
        Store::open_trusting(PosixStore::open(&dir).expect("posix"), fields(), size, root)
            .expect("open");
    let done = store.recover().expect("recover");
    assert_eq!(done.checkpoint_size, 3);
    assert_eq!(done.replayed, 2, "the entry and the manifest");
    assert_eq!(done.quarantined, 0);
    assert!(!done.consistency.is_empty());
    drop(store);
    let mut wrong = Store::open_trusting(
        PosixStore::open(&dir).expect("posix"),
        fields(),
        size,
        [7u8; 32],
    )
    .expect("open");
    assert!(matches!(
        wrong.recover(),
        Err(Error::Tampered { what: "tree state" })
    ));
    drop(wrong);
    let mut none = Store::open(PosixStore::open(&dir).expect("posix"), fields()).expect("open");
    assert!(matches!(none.recover(), Err(Error::Tree(_))));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_index_at_a_checkpoint_answers_without_the_writer_lock() {
    let dir = scratch("index");
    let (size, root) = {
        let mut store =
            Store::open(PosixStore::open(&dir).expect("posix"), fields()).expect("open");
        for i in 0..6 {
            store.append(&entry(i)).expect("append");
        }
        store.seal().expect("seal");
        store.append(&entry(6)).expect("append");
        (store.size(), store.root())
    };
    // the writer lock is held again while the index answers
    let _writer = Store::open(PosixStore::open(&dir).expect("posix"), fields()).expect("open");
    let index =
        rfc9162_log::store::Index::at(PosixStore::open(&dir).expect("posix"), size, root, fields())
            .expect("index");
    assert_eq!(index.live_runs().len(), 1);
    let hits = index.find(b"pkg=p0").expect("find");
    assert_eq!(
        hits.iter().map(|h| h.entry.index).collect::<Vec<_>>(),
        vec![0, 3, 7]
    );
    assert!(hits[0].run.is_some());
    assert!(hits[2].run.is_none(), "entry 7 is in the tail");
    for hit in &hits {
        assert_eq!(hit.entry.tree_size, size);
        // entry 6 was appended after the manifest at index 6, so it sits at 7
        let content = if hit.entry.index == 7 {
            entry(6)
        } else {
            entry(hit.entry.index)
        };
        assert!(verify_inclusion(
            &leaf_hash(&content),
            hit.entry.index as usize,
            size as usize,
            &hit.entry.path,
            &hex(&root)
        ));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_batch_append_refuses_a_forged_manifest_and_writes_nothing() {
    let mut store = filled(2);
    let mut fake = rfc9162_log::store::MANIFEST_MAGIC.to_vec();
    fake.extend_from_slice(b"junk");
    assert!(matches!(
        store.append_batch([entry(2), fake]),
        Err(Error::Tree(_))
    ));
    assert_eq!(store.size(), 2);
    let range = store.append_batch([entry(2), entry(3)]).expect("batch");
    assert_eq!(range, 2..4);
    assert_eq!(store.find(b"module=m3").expect("find")[0].entry.index, 3);
}

#[test]
fn a_split_log_keeps_the_data_tree_as_the_entries_alone() {
    let data = MemoryStore::new();
    let index = MemoryStore::new();
    let mut store = Store::open_split(data.clone(), index.clone(), fields()).expect("open");
    for i in 0..6 {
        store.append(&entry(i)).expect("append");
    }
    let run = store.seal().expect("seal");
    assert_eq!(store.size(), 6, "no manifest in the data tree");
    assert_eq!(
        run.manifest_index,
        Some(0),
        "the first entry of the index log"
    );
    let index_writer = store.index_writer().expect("split store has an index log");
    assert_eq!(index_writer.size(), 1);
    let index_root = index_writer.root();
    store.append(&entry(6)).expect("append");

    let hits = store.find(b"pkg=p0").expect("find");
    assert_eq!(
        hits.iter().map(|h| h.entry.index).collect::<Vec<_>>(),
        vec![0, 3, 6]
    );
    // the entry proofs are against the data tree, the run proof against the index log
    for hit in &hits {
        assert_eq!(hit.entry.tree_size, 7);
        assert!(verify_inclusion(
            &leaf_hash(&entry(hit.entry.index)),
            hit.entry.index as usize,
            7,
            &hit.entry.path,
            &hex(&store.root())
        ));
    }
    let run_proof = hits[0].run.as_ref().expect("located through a run");
    assert_eq!(run_proof.tree_size, 1);
    let manifest = Reader::open(&index, rfc9162_tiles::index::no_keys())
        .expect("index reader")
        .get(0)
        .expect("get")
        .expect("manifest entry");
    assert!(verify_inclusion(
        &leaf_hash(&manifest),
        0,
        1,
        &run_proof.path,
        &hex(&index_root)
    ));
    assert!(hits[2].run.is_none(), "entry 6 is in the tail");
    let logged = rfc9162_log::store::Logged::decode(&manifest, 0, false).expect("decode");
    assert_eq!(
        logged.data_size, 6,
        "the manifest binds the data tree it indexed"
    );

    // a verifier opens both trees at their sizes without the writer locks
    drop(store);
    let reader = rfc9162_log::store::Index::at_split(
        data.clone(),
        7,
        Reader::open(&data, rfc9162_tiles::index::no_keys())
            .expect("data")
            .root(),
        index.clone(),
        1,
        index_root,
        fields(),
        Default::default(),
    )
    .expect("index");
    assert_eq!(reader.live_runs().len(), 1);
    assert_eq!(reader.find(b"module=m4").expect("find")[0].entry.index, 4);
}

#[test]
fn a_sealed_run_is_written_in_format_v3() {
    let memory = MemoryStore::new();
    let mut store = Store::open(memory.clone(), fields()).expect("open");
    for i in 0..5 {
        store.append(&entry(i)).expect("append");
    }
    store.seal().expect("seal");
    let runs: Vec<String> = memory
        .list("runs")
        .expect("list")
        .into_iter()
        .filter(|path| path != "runs/live")
        .collect();
    assert_eq!(runs.len(), 1, "{runs:?}");
    let bytes = memory.get(&runs[0]).expect("get").expect("the run");
    assert!(bytes.starts_with(rfc9162_log::store::RUN_MAGIC_V3));
}

#[test]
fn recovery_counts_the_paths_moved_aside() {
    let memory = MemoryStore::new();
    let (size, root) = {
        let mut store = Store::open(memory.clone(), fields()).expect("open");
        for i in 0..3 {
            store.append(&entry(i)).expect("append");
        }
        (store.size(), store.root())
    };
    // A crash while six more entries went in: their bundle and tile were
    // written, the tree state was not.
    memory.put("tile/entries/000.p/9", b"torn").expect("put");
    memory.put("tile/0/000.p/9", b"torn").expect("put");
    let mut store = Store::open_trusting(memory.clone(), fields(), size, root).expect("open");
    let done = store.recover().expect("recover");
    assert_eq!((done.checkpoint_size, done.replayed), (3, 0));
    assert_eq!(done.quarantined, 2);
    let moved = memory.list(".state").expect("list");
    assert_eq!(
        moved.iter().filter(|path| path.contains("/torn-")).count(),
        2,
        "{moved:?}"
    );
}

/// Every file of `memory` apart from the locks, with what it holds.
fn files(memory: &MemoryStore) -> Vec<(String, Vec<u8>)> {
    let paths = memory.list("").expect("list").into_iter();
    paths
        .filter(|path| !path.ends_with(".lock"))
        .map(|path| {
            let bytes = memory.get(&path).expect("get").expect("the file");
            (path, bytes)
        })
        .collect()
}

#[test]
fn a_store_that_has_runs_and_no_tree_state_is_refused_and_nothing_is_moved() {
    let memory = MemoryStore::new();
    let wait = std::time::Duration::ZERO;
    // A store without entries has no tree state, and opens.
    for _ in 0..2 {
        assert_eq!(
            Store::open(memory.clone(), fields()).expect("open").size(),
            0
        );
    }
    let mut store = Store::open(memory.clone(), fields()).expect("open");
    for i in 0..3 {
        store.append(&entry(i)).expect("append");
    }
    store.seal().expect("seal");
    drop(store);

    let state = memory.get(TREE_STATE).expect("get").expect("a state");
    assert!(memory.delete(TREE_STATE).expect("delete"));
    let before = files(&memory);
    for refused in [
        Store::open(memory.clone(), fields()).err(),
        Store::open_concurrent(memory.clone(), fields(), wait).err(),
    ] {
        assert!(
            matches!(refused, Some(Error::Tampered { what: "tree state" })),
            "{refused:?}"
        );
        assert_eq!(files(&memory), before);
    }
    memory.put(TREE_STATE, &state).expect("put");
    let store = Store::open(memory.clone(), fields()).expect("open");
    assert_eq!((store.size(), store.live_runs().len()), (4, 1));
}

/// A memory store whose next put of an entry bundle fails once armed.
#[derive(Clone)]
struct Flaky {
    inner: MemoryStore,
    armed: Arc<std::sync::atomic::AtomicBool>,
}

impl TileStore for Flaky {
    fn get(&self, path: &str) -> std::io::Result<Option<Vec<u8>>> {
        self.inner.get(path)
    }
    fn put(&self, path: &str, bytes: &[u8]) -> std::io::Result<()> {
        if path.starts_with("tile/entries/")
            && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(std::io::Error::other("injected put failure"));
        }
        self.inner.put(path, bytes)
    }
    fn create_new(&self, path: &str, bytes: &[u8]) -> std::io::Result<bool> {
        self.inner.create_new(path, bytes)
    }
    fn delete(&self, path: &str) -> std::io::Result<bool> {
        self.inner.delete(path)
    }
    fn rename(&self, from: &str, to: &str) -> std::io::Result<()> {
        self.inner.rename(from, to)
    }
    fn list(&self, prefix: &str) -> std::io::Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

#[test]
fn a_seal_whose_manifest_was_not_logged_is_retried() {
    let flaky = Flaky {
        inner: MemoryStore::new(),
        armed: Arc::default(),
    };
    let mut store = Store::open(flaky.clone(), fields()).expect("open");
    for i in 0..5 {
        store.append(&entry(i)).expect("append");
    }
    // The run file is stored, the bundle carrying its manifest is not.
    flaky.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(store.seal(), Err(Error::Store(_))));
    drop(store);

    let mut store = Store::open(flaky.clone(), fields()).expect("reopen");
    let run = store.seal().expect("seal again");
    assert_eq!(run.entries, 0..=4);
    assert_eq!(run.manifest_index, Some(5));
    let hits = store.find(b"module=m3").expect("find");
    assert_eq!(hits[0].run.as_ref().map(|r| r.index), Some(5));
}
