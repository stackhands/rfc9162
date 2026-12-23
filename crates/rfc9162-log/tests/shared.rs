//! Several writers of one store: in processes that append, seal and compact,
//! some of them killed, and in processes that end at any change of a seal or
//! of a compaction. Every append that returned is found at the index it
//! returned, and the lookups prove what a scan of the entries gives, whatever
//! became of the writers. A writer whose store failed can try again.
#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use rfc9162::{hex, leaf_hash, verify_inclusion};
use rfc9162_log::store::{Index, Logged, MANIFEST_MAGIC};
use rfc9162_log::{AuthenticatedLog, Error, Inclusion, Keys, Store};
use rfc9162_tiles::index::{identity, no_keys};
use rfc9162_tiles::{
    MemoryStore, PackStore, PosixStore, Reader, SharedStore, Signer, StoreTurn, TileStore, Writer,
};

/// Longer than anything here holds a log, so running into it is a failure.
const WAIT: Duration = Duration::from_secs(120);
/// For the turns that are not to come.
const SHORT: Duration = Duration::from_millis(50);
const LIVE: &str = "runs/live";

type AnyStore = Arc<dyn SharedStore + Send + Sync>;

/// Where a store keeps its logs: in packs or in directories, with the
/// manifests among the entries or in a log of their own.
#[derive(Debug, Clone, Copy)]
struct Place {
    packs: bool,
    split: bool,
}

const PLACES: [Place; 4] = [
    Place {
        packs: false,
        split: false,
    },
    Place {
        packs: false,
        split: true,
    },
    Place {
        packs: true,
        split: false,
    },
    Place {
        packs: true,
        split: true,
    },
];

impl Place {
    fn named(name: &str) -> Self {
        let mut places = PLACES.into_iter();
        places.find(|place| format!("{place:?}") == name).unwrap()
    }

    /// The log of the entries and, when split, the one of the manifests.
    fn logs(self, dir: &Path) -> Vec<AnyStore> {
        let names: &[&str] = if self.split {
            &["data", "index"]
        } else {
            &["data"]
        };
        let log = |name: &&str| -> AnyStore {
            let path = dir.join(name);
            if self.packs {
                Arc::new(PackStore::open_shared(path).unwrap())
            } else {
                Arc::new(PosixStore::open(path).unwrap())
            }
        };
        names.iter().map(log).collect()
    }

    fn store(self, dir: &Path) -> Store<AnyStore> {
        open(&self.logs(dir), WAIT).unwrap()
    }
}

/// One of several writers of the store on `logs`.
fn open(logs: &[AnyStore], wait: Duration) -> Result<Store<AnyStore>, Error> {
    match logs {
        [data] => Store::open_concurrent(data.clone(), fields(), wait),
        [data, index] => Store::open_split_concurrent(data.clone(), index.clone(), fields(), wait),
        more => panic!("{} logs", more.len()),
    }
}

/// The only writer of the store on `logs`.
fn open_alone(logs: &[AnyStore]) -> Result<Store<AnyStore>, Error> {
    match logs {
        [data] => Store::open(data.clone(), fields()),
        [data, index] => Store::open_split(data.clone(), index.clone(), fields()),
        more => panic!("{} logs", more.len()),
    }
}

/// Runs `test` for each of the places, at the same time.
fn everywhere(test: fn(Place)) {
    std::thread::scope(|scope| {
        for place in PLACES {
            scope.spawn(move || test(place));
        }
    });
}

/// The keys of an entry are its words.
fn fields() -> Keys {
    Arc::new(|entry: &[u8]| entry.split(|b| *b == b' ').map(<[u8]>::to_vec).collect())
}

fn entry(who: &str, n: u64) -> Vec<u8> {
    format!("who={who} n={n} third={}", n % 3).into_bytes()
}

// What holds of a store at any time.

fn entries_of(writer: &Writer<AnyStore>) -> Vec<Vec<u8>> {
    let reader = Reader::at(writer.store(), writer.size(), writer.root(), no_keys()).unwrap();
    let entries = reader.entries(0..writer.size());
    entries.map(|found| found.unwrap().1).collect()
}

fn prove(inclusion: &Inclusion, log: &[Vec<u8>], root: &[u8; 32]) {
    let (index, size) = (inclusion.index as usize, log.len());
    assert_eq!(inclusion.tree_size, size as u64);
    assert!(
        verify_inclusion(
            &leaf_hash(&log[index]),
            index,
            size,
            &inclusion.path,
            &hex(root)
        ),
        "entry {index} of {size}"
    );
}

/// The entries of the store as this writer last saw it, manifests included,
/// once every key is found where a scan finds it, with proofs, and every run
/// that was ever logged is there as its manifest describes it.
fn checked(store: &Store<AnyStore>) -> Vec<Vec<u8>> {
    let manifest_writer = store.index_writer().unwrap_or(store.writer());
    let log = entries_of(store.writer());
    let manifests = entries_of(manifest_writer);
    let leaves: Vec<[u8; 32]> = log.iter().map(|entry| leaf_hash(entry)).collect();
    assert_eq!(store.root(), rfc9162::root(&leaves));

    let mut places: BTreeMap<Vec<u8>, Vec<u64>> = BTreeMap::new();
    for (index, entry) in (0..).zip(&log) {
        if entry.starts_with(MANIFEST_MAGIC) {
            continue;
        }
        for key in fields()(entry).into_iter().chain([identity(entry).into()]) {
            places.entry(key).or_default().push(index);
        }
    }
    let sealed = store.live_runs().last().map(|run| *run.entries.end());
    let index = store.index().unwrap();
    for (key, places) in places {
        let hits = index.find(&key).unwrap();
        let found: Vec<u64> = hits.iter().map(|hit| hit.entry.index).collect();
        assert_eq!(found, places, "{}", String::from_utf8_lossy(&key));
        for hit in hits {
            prove(&hit.entry, &log, &store.root());
            assert_eq!(hit.run.is_some(), Some(hit.entry.index) <= sealed);
            if let Some(run) = hit.run {
                prove(&run, &manifests, &manifest_writer.root());
            }
        }
    }

    let shared = store.index_writer().is_none();
    for (index, entry) in (0..).zip(&manifests) {
        if !entry.starts_with(MANIFEST_MAGIC) {
            assert!(shared, "entry {index} of the index log is no manifest");
            continue;
        }
        let logged = Logged::decode(entry, index, shared).unwrap();
        // The tree it was sealed at is a prefix of the one there is.
        let prefix = &leaves[..logged.data_size as usize];
        assert_eq!(logged.data_root, rfc9162::root(prefix), "manifest {index}");
        let (lo, hi) = logged.run.entries.into_inner();
        let file = format!("runs/{lo:020}-{hi:020}");
        let file = manifest_writer.store().get(&file).unwrap().unwrap();
        assert_eq!(identity(&file), logged.run.run_hash, "manifest {index}");
    }
    log
}

/// What `runs/live` holds for the live runs of `store`.
fn live(store: &Store<AnyStore>) -> Vec<u8> {
    let runs = store.live_runs().iter();
    let lines = runs.map(|run| format!("{}\n", run.manifest_index.unwrap()));
    lines.collect::<String>().into_bytes()
}

/// The entries of `log` that the callers appended.
fn appended(log: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let entries = log.into_iter();
    entries.filter(|e| !e.starts_with(MANIFEST_MAGIC)).collect()
}

// What the child processes do.

/// The words that say what a child process is for, tab-separated.
const ROLE: &str = "RFC9162_LOG_TEST_ROLE";
/// The exit code of a process that ended where it was meant to.
const FELL: i32 = 75;

/// Runs in the processes the tests below start, which name it, and does
/// nothing in the test run itself.
#[test]
fn child() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    match role.split('\t').collect::<Vec<_>>()[..] {
        ["write", place, dir, who, n] => {
            let dir = Path::new(dir);
            let mut told = File::options()
                .create_new(true)
                .append(true)
                .open(dir.join(format!("{who}.told")))
                .unwrap();
            let mut store = Place::named(place).store(dir);
            write(&mut store, who, n.parse().unwrap(), |index| {
                told.write_all(format!("{index}\n").as_bytes()).unwrap();
            });
        }
        ["fall", place, dir, at] => {
            fall(Place::named(place), Path::new(dir), at.parse().unwrap());
        }
        ref other => panic!("no role {other:?}"),
    }
}

/// Appends `n` entries one at a time and tells the index of each once its
/// append returned, with a seal after every fourth and a compaction after
/// every sixteenth. There may be nothing left to do for them after those of
/// the other writers.
fn write(store: &mut Store<AnyStore>, who: &str, n: u64, mut tell: impl FnMut(u64)) {
    for i in 0..n {
        tell(store.append(&entry(who, i)).unwrap());
        if i % 4 == 3 {
            match store.seal() {
                Ok(_) | Err(Error::Tree("nothing to seal")) => {}
                Err(e) => panic!("seal: {e}"),
            }
        }
        if i % 16 == 15 {
            match store.compact() {
                Ok(_) | Err(Error::Tree("fewer than two runs to compact")) => {}
                Err(e) => panic!("compact: {e}"),
            }
        }
    }
}

/// Appends an entry, seals and compacts, and ends the process in place of
/// change `at` to either log, without running a destructor of the store.
fn fall(place: Place, dir: &Path, at: u64) {
    let left = Arc::new(AtomicU64::new(at));
    let falls = |store: AnyStore| -> AnyStore {
        let left = Arc::clone(&left);
        Arc::new(Through {
            store,
            change: Box::new(move |_| {
                if left.fetch_sub(1, Ordering::SeqCst) == 0 {
                    std::process::exit(FELL);
                }
                true
            }),
        })
    };
    let logs: Vec<AnyStore> = place.logs(dir).into_iter().map(falls).collect();
    let mut store = open(&logs, WAIT).unwrap();
    store.append(&entry("fall", 0)).unwrap();
    store.seal().unwrap();
    store.compact().unwrap();
}

/// A store that asks `change` before each change, which sees the path and
/// says whether the change is made.
struct Through {
    store: AnyStore,
    change: Box<dyn Fn(&str) -> bool + Send + Sync>,
}

impl TileStore for Through {
    fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        self.store.get(path)
    }
    fn put(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        if (self.change)(path) {
            self.store.put(path, bytes)?;
        }
        Ok(())
    }
    fn create_new(&self, path: &str, bytes: &[u8]) -> io::Result<bool> {
        Ok(!(self.change)(path) || self.store.create_new(path, bytes)?)
    }
    fn delete(&self, path: &str) -> io::Result<bool> {
        Ok(!(self.change)(path) || self.store.delete(path)?)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        if (self.change)(from) {
            self.store.rename(from, to)?;
        }
        Ok(())
    }
    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        self.store.list(prefix)
    }
}

impl SharedStore for Through {
    fn turn(&self, wait: Duration) -> io::Result<StoreTurn> {
        self.store.turn(wait)
    }
}

/// A child process, which does not outlive the test that started it.
struct Process(Child);

impl Process {
    fn start(role: &[&str]) -> Self {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child", "--nocapture", "--test-threads=1"])
            .env(ROLE, role.join("\t"))
            .stdout(Stdio::null())
            .spawn();
        Self(child.unwrap())
    }

    fn wait(&mut self) -> ExitStatus {
        self.0.wait().unwrap()
    }

    /// Ends it with SIGKILL, so that nothing in it gets to clean up.
    fn kill(&mut self) {
        self.0.kill().unwrap();
        assert!(!self.wait().success());
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The indices a writer was told, oldest first.
fn told(dir: &Path, who: &str) -> Vec<usize> {
    let text = fs::read_to_string(dir.join(format!("{who}.told"))).unwrap_or_default();
    text.split_inclusive('\n')
        .filter_map(|line| line.strip_suffix('\n'))
        .map(|line| line.parse().unwrap())
        .collect()
}

// The tests.

/// Writers in processes of their own, some of them killed between an append,
/// a seal and a compaction, or in one.
#[test]
fn processes_share_a_store_and_some_are_killed() {
    everywhere(|place| {
        const APPENDS: u64 = 36;
        let steady = ["a", "b", "c"];
        let killed = [("x", 3), ("y", 9), ("z", 18)];

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_str().unwrap();
        let place_name = format!("{place:?}");
        let write =
            |who: &str, n: u64| Process::start(&["write", &place_name, path, who, &n.to_string()]);
        let mut writing = steady.map(|who| write(who, APPENDS));
        let mut dying = killed.map(|(who, _)| write(who, u64::MAX));
        for (process, (who, after)) in dying.iter_mut().zip(killed) {
            let start = Instant::now();
            while told(dir.path(), who).len() < after {
                assert!(start.elapsed() < WAIT, "still waiting for {who}");
                std::thread::sleep(Duration::from_millis(2));
            }
            process.kill();
        }
        for process in &mut writing {
            assert!(process.wait().success());
        }

        // Whatever the last one left, the next writer goes on.
        let mut store = place.store(dir.path());
        let last = store.append(b"last").unwrap() as usize;
        store.seal().unwrap();
        let log = checked(&store);
        assert_eq!(log[last], b"last");
        let manifests = place.logs(dir.path()).pop().unwrap();
        assert_eq!(manifests.get(LIVE).unwrap(), Some(live(&store)));

        let mut places = BTreeSet::from([last]);
        let mut untold = 0;
        for who in steady.into_iter().chain(killed.map(|(who, _)| who)) {
            let told = told(dir.path(), who);
            for (n, index) in told.iter().enumerate() {
                assert_eq!(log[*index], entry(who, n as u64), "{who} {n}");
                assert!(places.insert(*index), "{index} was given twice");
            }
            // The one append a killed writer did not live to be told about
            // may be in the log, once.
            let next = entry(who, told.len() as u64);
            let extra = log.iter().filter(|entry| **entry == next).count();
            if steady.contains(&who) {
                assert_eq!((told.len() as u64, extra), (APPENDS, 0), "{who}");
            } else {
                assert!(extra <= 1, "{who}: {extra}");
            }
            untold += extra;
        }
        assert_eq!(appended(log).len(), places.len() + untold);
    });
}

/// One process for every change that an append, a seal and a compaction make,
/// which ends in place of it. The next writer finds the store before or after
/// one of the three, and goes on from there.
#[test]
fn a_death_at_any_change_of_a_seal_or_a_compaction_leaves_a_whole_store() {
    everywhere(|place| {
        const BASE: u64 = 9;
        let base: Vec<Vec<u8>> = (0..BASE).map(|n| entry("base", n)).collect();
        let place_name = format!("{place:?}");
        let mut states = Vec::new();
        for at in 0u64.. {
            // Two runs and a tail.
            let dir = tempfile::tempdir().unwrap();
            let mut store = place.store(dir.path());
            for (n, entries) in base.chunks(3).enumerate() {
                store.append_batch(entries.to_vec()).unwrap();
                if n < 2 {
                    store.seal().unwrap();
                }
            }
            drop(store);

            let path = dir.path().to_str().unwrap();
            let ended = Process::start(&["fall", &place_name, path, &at.to_string()]).wait();
            let whole = ended.success();
            assert!(whole || ended.code() == Some(FELL), "change {at}: {ended}");

            let mut store = place.store(dir.path());
            let mut want = base.clone();
            let found = appended(checked(&store));
            if found.len() > base.len() {
                want.push(entry("fall", 0));
            }
            assert_eq!(found, want, "change {at}");
            let state = (found.len(), store.live_runs().len());
            if states.last() != Some(&state) {
                states.push(state);
            }

            store.append(&entry("next", 0)).unwrap();
            want.push(entry("next", 0));
            store.seal().unwrap();
            store.compact().unwrap();
            assert_eq!(store.live_runs().len(), 1, "change {at}");
            assert_eq!(appended(checked(&store)), want, "change {at}");
            let logs = place.logs(dir.path());
            let manifests = logs.last().unwrap();
            assert_eq!(manifests.get(LIVE).unwrap(), Some(live(&store)));
            drop(store);

            // Nothing is in the way of a writer that wants it to itself.
            let alone = open_alone(&logs).unwrap();
            assert_eq!(appended(checked(&alone)), want, "change {at}");
            if whole {
                break;
            }
        }
        // As the changes go on: nothing yet, the entry, the run, the merger.
        assert_eq!(states, [(9, 2), (10, 2), (10, 3), (10, 1)], "{place:?}");
    });
}

/// A store that fails the change at which `left` runs out: it does not make
/// it, or makes it and says that it failed.
struct Fails {
    store: AnyStore,
    left: Arc<AtomicI64>,
    made: bool,
}

impl Fails {
    fn change<T>(&self, change: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        match self.left.fetch_sub(1, Ordering::SeqCst) {
            0 if self.made => change().and(Err(io::Error::other("made"))),
            0 => Err(io::Error::other("not made")),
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

/// `change` once more when it failed. It may have gone through all the same,
/// and then there is nothing left to do for it.
fn retried<T>(mut change: impl FnMut() -> Result<T, Error>, nothing_left: &str, what: &str) {
    if change().is_err() {
        match change() {
            Ok(_) => {}
            Err(Error::Tree(why)) if why == nothing_left => {}
            Err(e) => panic!("{what}: {e}"),
        }
    }
}

/// Appends an entry, seals and compacts, trying again after change `at` failed.
/// Says whether there was such a change.
fn fails_once(logs: usize, has: &str, made: bool, at: i64) -> bool {
    let what = format!("{logs} logs, {has}, change {at} made: {made}");
    let memory: Vec<AnyStore> = (0..logs)
        .map(|_| -> AnyStore { Arc::new(MemoryStore::new()) })
        .collect();
    let left = Arc::new(AtomicI64::new(i64::MAX));
    let fails = |store: &AnyStore| -> AnyStore {
        Arc::new(Fails {
            store: store.clone(),
            left: Arc::clone(&left),
            made,
        })
    };
    let failing: Vec<AnyStore> = memory.iter().map(fails).collect();
    let mut store = match has {
        "alone" => open_alone(&failing),
        _ => open(&failing, SHORT),
    }
    .unwrap();
    // Two runs and a tail.
    let mut want: Vec<Vec<u8>> = (0..9).map(|n| entry("base", n)).collect();
    for (n, entries) in want.chunks(3).enumerate() {
        store.append_batch(entries.to_vec()).unwrap();
        if n < 2 {
            store.seal().unwrap();
        }
    }
    if has == "held" {
        store.hold().unwrap();
    }

    left.store(at, Ordering::SeqCst);
    let size = store.size();
    if store.append(&entry("once", 0)).is_err() {
        // It is in the log or not, which a store that holds the log knows.
        store.hold().unwrap();
        if store.size() == size {
            store.append(&entry("once", 0)).unwrap();
        }
        if has == "in turns" {
            store.release();
        }
    }
    want.push(entry("once", 0));
    retried(|| store.seal(), "nothing to seal", &what);
    let few = "fewer than two runs to compact";
    retried(|| store.compact(), few, &what);
    let failed = left.swap(i64::MAX, Ordering::SeqCst) < 0;
    assert_eq!(appended(checked(&store)), want, "{what}");
    assert_eq!(store.live_runs().len(), 1, "{what}");

    store.append(&entry("next", 0)).unwrap();
    want.push(entry("next", 0));
    store.seal().unwrap();
    drop(store);
    let store = open_alone(&memory).unwrap();
    assert_eq!(appended(checked(&store)), want, "{what}");
    assert_eq!(store.live_runs().len(), 2, "{what}");
    failed
}

/// Every change that an append, a seal and a compaction make fails once, for
/// the only writer there is, for one that holds the log meanwhile and for one
/// that takes a turn for each. Nothing is in the log twice, and nothing that
/// was there is gone.
#[test]
fn a_store_that_failed_a_change_goes_on_from_the_log_there_is() {
    for logs in [1, 2] {
        for has in ["alone", "held", "in turns"] {
            for made in [false, true] {
                let changes = (0..).find(|at| !fails_once(logs, has, made, *at));
                // The entry, the run and the merged run are three changes each
                // at the least.
                assert!(changes > Some(9), "{changes:?}");
            }
        }
    }
}

#[test]
fn threads_share_a_store_and_each_finds_its_own_entries() {
    let memory = || -> AnyStore { Arc::new(MemoryStore::new()) };
    for logs in [vec![memory()], vec![memory(), memory()]] {
        std::thread::scope(|scope| {
            for who in ["a", "b", "c", "d"] {
                let logs = &logs;
                scope.spawn(move || {
                    let mut store = open(logs, WAIT).unwrap();
                    for n in 0..8 {
                        let mut index = 0;
                        write(&mut store, &format!("{who}{n}"), 5, |at| index = at);
                        // The store may have grown and lost runs to a
                        // compaction since this writer's last turn, in which
                        // it answers.
                        let last = identity(&entry(&format!("{who}{n}"), 4));
                        let hits = store.find(&last).unwrap();
                        assert_eq!(hits.len(), 1);
                        assert_eq!(hits[0].entry.index, index);
                        prove(&hits[0].entry, &entries_of(store.writer()), &store.root());
                    }
                });
            }
        });
        let mut found = appended(checked(&open(&logs, WAIT).unwrap()));
        let mut want: Vec<Vec<u8>> = ["a", "b", "c", "d"]
            .iter()
            .flat_map(|who| (0..8).map(move |n| format!("{who}{n}")))
            .flat_map(|who| (0..5).map(move |i| entry(&who, i)))
            .collect();
        found.sort();
        want.sort();
        assert_eq!(found, want);
    }
}

#[test]
fn a_writer_sees_the_runs_of_the_others_in_its_next_turn() {
    everywhere(|place| {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = (place.store(dir.path()), place.store(dir.path()));
        for n in 0..6 {
            a.append(&entry("a", n)).unwrap();
            if n % 2 == 1 {
                a.seal().unwrap();
            }
        }
        assert_eq!((b.size(), b.live_runs().len()), (0, 0));
        b.hold().unwrap();
        assert_eq!((b.size(), b.root()), (a.size(), a.root()));
        assert_eq!(b.live_runs(), a.live_runs());
        let done = b.compact().unwrap();
        assert_eq!(done.replaced.len(), 3);
        b.release();

        // The runs that are replaced stay, so that a goes on answering as of
        // its last turn, and takes up the new one with the next.
        assert_eq!(a.live_runs().len(), 3);
        assert_eq!(appended(checked(&a)).len(), 6);
        a.append(&entry("a", 6)).unwrap();
        a.seal().unwrap();
        assert_eq!(a.live_runs()[..1], *b.live_runs());
        assert_eq!(a.live_runs().len(), 2);
        assert_eq!(appended(checked(&a)).len(), 7);
    });
}

#[test]
fn a_list_of_live_runs_that_is_stale_or_gone_is_written_anew() {
    everywhere(|place| {
        let dir = tempfile::tempdir().unwrap();
        let mut store = place.store(dir.path());
        for n in 0..2 {
            store.append(&entry("a", n)).unwrap();
            store.seal().unwrap();
        }
        let manifests = place.logs(dir.path()).pop().unwrap();
        for stale in [None, Some("0\n"), Some("no index")] {
            match stale {
                None => assert!(manifests.delete(LIVE).unwrap()),
                Some(text) => manifests.put(LIVE, text.as_bytes()).unwrap(),
            }
            let again = place.store(dir.path());
            assert_eq!(again.live_runs(), store.live_runs());
            assert_eq!(manifests.get(LIVE).unwrap(), Some(live(&store)));
        }
    });
}

/// A run and the checkpoint that signs it in one turn: a verifier that has
/// the checkpoints finds the entry through the run, whatever came after.
#[test]
fn a_held_store_signs_the_run_it_has_sealed() {
    everywhere(|place| {
        let dir = tempfile::tempdir().unwrap();
        let logs = place.logs(dir.path());
        let mut a = open(&logs, SHORT).unwrap();
        let mut b = open(&logs, SHORT).unwrap();
        let signers = ["example.org/data", "example.org/index"]
            .map(|name| Signer::new(name, SigningKey::from_bytes(&[7u8; 32])).unwrap());

        a.hold().unwrap();
        a.append(&entry("a", 0)).unwrap();
        for refused in [
            b.append(&entry("b", 0)).err(),
            b.seal().err(),
            b.hold().err(),
            open(&logs, SHORT).err(),
        ] {
            assert!(matches!(refused, Some(Error::Tiles(_))), "{refused:?}");
        }
        a.seal().unwrap();
        for (writer, signer) in [Some(a.writer()), a.index_writer()].iter().zip(&signers) {
            if let Some(writer) = writer {
                writer.checkpoint(signer, signer.name()).unwrap();
            }
        }
        a.release();
        write(&mut b, "b", 20, |_| ());

        let heads: Vec<(u64, [u8; 32])> = logs
            .iter()
            .zip(&signers)
            .map(|(log, signer)| {
                let trusted = [signer.verifier()];
                let head = Reader::open_checkpoint(log, signer.name(), &trusted, no_keys());
                let head = head.unwrap();
                (head.size(), head.root())
            })
            .collect();
        let index = match (&logs[..], &heads[..]) {
            ([data], [(size, root)]) => Index::at(data.clone(), *size, *root, fields()),
            ([data, index], [(size, root), (index_size, index_root)]) => Index::at_split(
                data.clone(),
                *size,
                *root,
                index.clone(),
                *index_size,
                *index_root,
                fields(),
                Default::default(),
            ),
            _ => unreachable!(),
        }
        .unwrap();
        assert_eq!(index.live_runs().len(), 1);
        let hits = index.find(b"who=a").unwrap();
        assert_eq!(hits.len(), 1);
        let (size, root) = heads[0];
        let log = &entries_of(b.writer())[..size as usize];
        assert_eq!(log[0], entry("a", 0));
        prove(&hits[0].entry, log, &root);
        assert!(hits[0].run.is_some());
    });
}

#[test]
fn an_exclusive_store_and_shared_ones_keep_each_other_out() {
    everywhere(|place| {
        let dir = tempfile::tempdir().unwrap();
        let logs = place.logs(dir.path());
        let mut shared = open(&logs, SHORT).unwrap();
        shared.append(&entry("shared", 0)).unwrap();
        // Between two turns the store is free.
        let mut alone = open_alone(&logs).unwrap();
        for refused in [
            shared.append(&entry("early", 0)).err(),
            shared.seal().err(),
            shared.compact().err(),
            open(&logs, SHORT).err(),
        ] {
            assert!(matches!(refused, Some(Error::Tiles(_))), "{refused:?}");
        }
        alone.append(&entry("alone", 0)).unwrap();
        alone.seal().unwrap();
        drop(alone);
        shared.append(&entry("shared", 1)).unwrap();
        shared.hold().unwrap();
        assert_eq!(shared.live_runs().len(), 1);
        assert!(matches!(open_alone(&logs), Err(Error::Tiles(_))));
        shared.release();
        let log = checked(&open_alone(&logs).unwrap());
        let want = [("shared", 0), ("alone", 0), ("shared", 1)];
        assert_eq!(appended(log), want.map(|(who, n)| entry(who, n)));
    });
}

#[test]
fn a_store_that_gets_only_one_of_its_logs_gives_it_back() {
    let logs: Vec<AnyStore> = (0..2)
        .map(|_| -> AnyStore { Arc::new(MemoryStore::new()) })
        .collect();
    let mut store = open(&logs, SHORT).unwrap();
    store.append(&entry("a", 0)).unwrap();
    let taken = Writer::open(logs[1].clone(), no_keys()).unwrap();
    for refused in [store.hold().err(), store.seal().err()] {
        assert!(matches!(refused, Some(Error::Tiles(_))), "{refused:?}");
        assert!(Writer::open(logs[0].clone(), no_keys()).is_ok());
    }
    // An append needs the log of the entries alone.
    store.append(&entry("a", 1)).unwrap();
    drop(taken);
    assert_eq!(store.seal().unwrap().entries, 0..=1);
    assert_eq!(checked(&store).len(), 2);
}

/// The eight inputs whose roots Certificate Transparency implementations test
/// against (RFC 6962 hashing, which RFC 9162 keeps). Two writers append them
/// in turn and seal and compact in between: with the manifests in a log of
/// their own the tree over the entries stays the published one.
#[test]
fn seals_leave_the_published_trees_of_a_split_store_alone() {
    let inputs: [&[u8]; 8] = [
        &[],
        &[0x00],
        &[0x10],
        &[0x20, 0x21],
        &[0x30, 0x31],
        &[0x40, 0x41, 0x42, 0x43],
        &[0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57],
        &[
            0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
            0x6e, 0x6f,
        ],
    ];
    let roots = [
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    ];
    for place in PLACES.into_iter().filter(|place| place.split) {
        let dir = tempfile::tempdir().unwrap();
        let mut stores = [place.store(dir.path()), place.store(dir.path())];
        for (n, (input, root)) in inputs.iter().zip(roots).enumerate() {
            let store = &mut stores[n % 2];
            assert_eq!(store.append(input).unwrap(), n as u64);
            store.seal().unwrap();
            if n % 3 == 2 {
                store.compact().unwrap();
            }
            assert_eq!(hex(&store.root()), root, "tree of {}", n + 1);
        }
        assert_eq!(checked(&stores[1]), inputs.map(<[u8]>::to_vec));
    }
}

/// 800 000 bytes, twelve times what an entry holds.
fn long_record() -> Vec<u8> {
    (0..200_000u32).flat_map(u32::to_le_bytes).collect()
}

#[test]
fn a_record_too_long_for_an_entry_is_a_blob_that_an_entry_names() {
    everywhere(|place| {
        let long = long_record();
        let dir = tempfile::tempdir().unwrap();
        let (mut a, b) = (place.store(dir.path()), place.store(dir.path()));
        assert!(matches!(a.append(&long), Err(Error::Tiles(_))));
        let hash = a.put_blob(&long).unwrap();
        let naming = format!("blob={}", hex(&hash)).into_bytes();
        a.append(&naming).unwrap();
        // Another writer reads the bytes, which the tree commits to by hash.
        assert_eq!(b.put_blob(&long).unwrap(), hash);
        assert_eq!(b.blob(&hash).unwrap(), Some(long));
        assert_eq!(appended(checked(&a)), [naming]);
        assert_eq!(place.logs(dir.path())[0].list("blob").unwrap().len(), 1);
    });
}

#[test]
fn a_blob_is_written_once_and_read_as_its_hash_or_not_at_all() {
    let long = long_record();
    let hash = identity(&long);
    let written = Arc::new(AtomicU64::new(0));
    let count = Arc::clone(&written);
    let memory: AnyStore = Arc::new(MemoryStore::new());
    let counted: AnyStore = Arc::new(Through {
        store: memory.clone(),
        change: Box::new(move |path| {
            if path.starts_with("blob/") {
                count.fetch_add(1, Ordering::SeqCst);
            }
            true
        }),
    });
    let store = open(&[counted], SHORT).unwrap();
    assert_eq!(store.blob(&hash).unwrap(), None);
    for _ in 0..3 {
        assert_eq!(store.put_blob(&long).unwrap(), hash);
    }
    assert_eq!(written.load(Ordering::SeqCst), 1);

    // Bytes that are not those of the hash are refused, and replaced by the
    // next writer that has the right ones.
    for wrong in [&long[..100], b"", &[&long[..], b"more"].concat()] {
        memory.put(&format!("blob/{}", hex(&hash)), wrong).unwrap();
        assert!(matches!(
            store.blob(&hash),
            Err(Error::Tampered { what: "blob" })
        ));
        assert_eq!(store.put_blob(&long).unwrap(), hash);
        assert_eq!(store.blob(&hash).unwrap().as_ref(), Some(&long));
    }

    // A store that says it wrote a blob and did not is found out.
    let loses: AnyStore = Arc::new(Through {
        store: Arc::new(MemoryStore::new()),
        change: Box::new(|path| !path.starts_with("blob/")),
    });
    let store = open(&[loses], SHORT).unwrap();
    assert!(matches!(
        store.put_blob(&long),
        Err(Error::Tampered { what: "blob" })
    ));
}
