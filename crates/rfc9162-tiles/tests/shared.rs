//! Several writers of one log: in threads, in processes, and in processes that
//! die in the middle of an append. Every append that returned is in the log
//! once, at the index it returned, whatever became of the other writers, and
//! the tree is the RFC 9162 tree over the entries.
#![cfg(unix)]

use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use rfc9162::{hex, leaf_hash};
use rfc9162_tiles::index::no_keys;
use rfc9162_tiles::layout::{PUBLISH_LOCK, TREE_STATE_LOCK};
use rfc9162_tiles::{
    Error, MemoryStore, PackStore, PosixStore, Reader, SharedStore, Signer, StoreTurn, TileStore,
    Writer,
};
use sha2::{Digest, Sha256};

/// Longer than anything here holds a log, so running into it is a failure.
const WAIT: Duration = Duration::from_secs(120);
/// For the turns that are not to come.
const SHORT: Duration = Duration::from_millis(50);

/// The stores whose turns reach across processes.
#[derive(Debug, Clone, Copy)]
enum Kind {
    Directory,
    Pack,
}

type AnyStore = Arc<dyn SharedStore + Send + Sync>;

impl Kind {
    fn open(self, dir: &Path) -> AnyStore {
        match self {
            Self::Directory => Arc::new(PosixStore::open(dir.join("log")).unwrap()),
            Self::Pack => Arc::new(PackStore::open_shared(dir.join("pack")).unwrap()),
        }
    }

    fn writer(self, dir: &Path) -> Writer<AnyStore> {
        Writer::open_shared(self.open(dir), no_keys(), WAIT).unwrap()
    }

    fn named(name: &str) -> Self {
        match name {
            "Directory" => Self::Directory,
            "Pack" => Self::Pack,
            other => panic!("no store {other}"),
        }
    }
}

fn entry(who: &str, n: u64) -> Vec<u8> {
    format!("{who} {n}").into_bytes()
}

fn entries(who: &str, n: u64) -> Vec<Vec<u8>> {
    (0..n).map(|i| entry(who, i)).collect()
}

/// MTH of RFC 9162 section 2.1.1, written out from its definition.
fn mth(entries: &[Vec<u8>]) -> [u8; 32] {
    match entries {
        [] => Sha256::digest([]).into(),
        [one] => leaf(one),
        more => {
            let (left, right) = more.split_at(more.len().next_power_of_two() / 2);
            node(&mth(left), &mth(right))
        }
    }
}

fn leaf(entry: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update([0])
        .chain_update(entry)
        .finalize()
        .into()
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update([1])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

/// The entries of the log, once its root is that of the tree over them.
fn read<S: TileStore>(store: S) -> Vec<Vec<u8>> {
    let reader = Reader::open(store, no_keys()).unwrap();
    let log: Vec<Vec<u8>> = reader
        .entries(0..u64::MAX)
        .enumerate()
        .map(|(at, found)| {
            let (index, entry) = found.unwrap();
            assert_eq!(index, at as u64);
            entry
        })
        .collect();
    assert_eq!(reader.size(), log.len() as u64);
    assert_eq!(reader.root(), mth(&log));
    assert_eq!(reader.hashes().root().unwrap(), mth(&log));
    log
}

/// The entries of the log, once every one of them proves against its root and
/// every earlier tree proves to be a prefix of it.
fn checked<S: TileStore>(store: S) -> Vec<Vec<u8>> {
    let log = read(&store);
    let reader = Reader::open(store, no_keys()).unwrap();
    let (size, root) = (log.len(), hex(&reader.root()));
    for (index, entry) in log.iter().enumerate() {
        let path = reader.inclusion(index as u64).unwrap().unwrap();
        assert!(
            rfc9162::verify_inclusion(&leaf_hash(entry), index, size, &path, &root),
            "entry {index} of {size}"
        );
        let old = index + 1;
        let path = reader.consistency(old as u64).unwrap().unwrap();
        assert!(
            rfc9162::verify_consistency(old, &hex(&mth(&log[..old])), size, &root, &path),
            "tree of {old} in {size}"
        );
    }
    log
}

// What the child processes do.

/// The words that say what a child process is for, tab-separated.
const ROLE: &str = "RFC9162_TILES_TEST_ROLE";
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
        ["append", kind, dir, who, n] => {
            append_and_tell(Kind::named(kind), Path::new(dir), who, n.parse().unwrap());
        }
        ["fall", kind, dir, at] => {
            fall(Kind::named(kind), Path::new(dir), at.parse().unwrap(), None);
        }
        ["hang", kind, dir, at, marker] => {
            let marker = PathBuf::from(marker);
            fall(
                Kind::named(kind),
                Path::new(dir),
                at.parse().unwrap(),
                Some(marker),
            );
        }
        ["overrun", how, dir] => overrun(how, Path::new(dir)),
        ref other => panic!("no role {other:?}"),
    }
}

/// A child process, which does not outlive the test that started it.
struct Process(Child);

impl Process {
    fn start(role: &[&str]) -> Self {
        Self::run(Command::new(std::env::current_exe().unwrap()), role)
    }

    /// One whose files hold half a MiB, or one, by how its shell counts. What
    /// is written past that fails, as on a disk that is full.
    fn start_with_little_room(role: &[&str]) -> Self {
        let mut shell = Command::new("sh");
        shell
            .args(["-c", "trap '' XFSZ; ulimit -f 1024; exec \"$0\" \"$@\""])
            .arg(std::env::current_exe().unwrap());
        Self::run(shell, role)
    }

    fn run(mut command: Command, role: &[&str]) -> Self {
        let child = command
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

/// Appends `n` entries one at a time, and writes down what each append
/// returned, with the tree it saw, once it did.
fn append_and_tell(kind: Kind, dir: &Path, who: &str, n: u64) {
    let mut writer = kind.writer(dir);
    let mut told = File::options()
        .create_new(true)
        .append(true)
        .open(dir.join(format!("{who}.told")))
        .unwrap();
    for i in 0..n {
        let index = writer.append(&entry(who, i)).unwrap();
        let line = format!("{index} {} {}\n", writer.size(), hex(&writer.root()));
        told.write_all(line.as_bytes()).unwrap();
    }
}

/// What a writer was told, oldest first: the index, the tree's size and root.
fn told(dir: &Path, who: &str) -> Vec<(usize, usize, String)> {
    let text = fs::read_to_string(dir.join(format!("{who}.told"))).unwrap_or_default();
    text.split_inclusive('\n')
        .filter_map(|line| line.strip_suffix('\n'))
        .map(|line| {
            let mut words = line.split(' ');
            let mut number = || words.next().unwrap().parse().unwrap();
            let (index, size) = (number(), number());
            (index, size, words.next().unwrap().to_string())
        })
        .collect()
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < WAIT, "still waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// A store that does `left` more changes and ends its process in place of the
/// next: at once, or once somebody kills it when there is a marker to write.
struct Falls {
    store: AnyStore,
    left: AtomicU64,
    marker: Option<PathBuf>,
}

impl Falls {
    fn change(&self) {
        if self.left.fetch_sub(1, Ordering::SeqCst) > 0 {
            return;
        }
        let Some(marker) = &self.marker else {
            // Ends the process without running a destructor of the writer.
            std::process::exit(FELL);
        };
        fs::write(marker, b"").unwrap();
        loop {
            std::thread::park();
        }
    }
}

impl TileStore for Falls {
    fn get(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        self.store.get(path)
    }
    fn put(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        self.change();
        self.store.put(path, bytes)
    }
    fn create_new(&self, path: &str, bytes: &[u8]) -> io::Result<bool> {
        self.change();
        self.store.create_new(path, bytes)
    }
    fn delete(&self, path: &str) -> io::Result<bool> {
        self.change();
        self.store.delete(path)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.change();
        self.store.rename(from, to)
    }
    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        self.store.list(prefix)
    }
}

impl SharedStore for Falls {
    fn turn(&self, wait: Duration) -> io::Result<StoreTurn> {
        self.store.turn(wait)
    }
}

const BASE: u64 = 250;
const BATCH: u64 = 10;

/// Appends a batch that seals a bundle and starts the next one, and falls in
/// place of change `at`, counted from the opening of the log.
fn fall(kind: Kind, dir: &Path, at: u64, marker: Option<PathBuf>) {
    let store = Falls {
        store: kind.open(dir),
        left: AtomicU64::new(at),
        marker,
    };
    let mut writer = Writer::open_shared(store, no_keys(), WAIT).unwrap();
    writer.append_batch(entries("batch", BATCH)).unwrap();
}

/// A log of `BASE` entries in a new directory.
fn based(kind: Kind) -> (tempfile::TempDir, Vec<Vec<u8>>) {
    let dir = tempfile::tempdir().unwrap();
    let base = entries("base", BASE);
    let mut writer = kind.writer(dir.path());
    writer.append_batch(base.clone()).unwrap();
    (dir, base)
}

// The tests.

/// Writers in processes of their own, some of them killed while they append.
fn processes(kind: Kind) {
    const APPENDS: u64 = 40;
    let steady = ["a", "b", "c"];
    let killed = [("v", 1), ("w", 3), ("x", 7), ("y", 12), ("z", 20)];

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    let kind_name = format!("{kind:?}");
    let append =
        |who: &str, n: u64| Process::start(&["append", &kind_name, path, who, &n.to_string()]);
    let mut writing = steady.map(|who| append(who, APPENDS));
    let mut dying = killed.map(|(who, _)| append(who, u64::MAX));
    for (process, (who, after)) in dying.iter_mut().zip(killed) {
        wait_until("a writer to append", || {
            told(dir.path(), who).len() >= after
        });
        process.kill();
    }
    for process in &mut writing {
        assert!(process.wait().success());
    }

    // Whatever the last one left, the next writer goes on.
    let mut writer = kind.writer(dir.path());
    let last = writer.append(b"last").unwrap();
    assert_eq!(last + 1, writer.size());
    drop(writer);
    let store = kind.open(dir.path());
    assert!(!store.exists(TREE_STATE_LOCK).unwrap());
    let log = checked(&store);
    assert_eq!(log[last as usize], b"last");

    let mut places = BTreeSet::from([last as usize]);
    let mut untold = 0;
    let everyone = steady.into_iter().chain(killed.map(|(who, _)| who));
    for who in everyone {
        let told = told(dir.path(), who);
        for (n, (index, size, root)) in told.iter().enumerate() {
            assert_eq!(log[*index], entry(who, n as u64), "{who} {n}");
            assert!(places.insert(*index), "{index} was given twice");
            // The tree the writer saw is a prefix of the one in the end.
            assert_eq!(*root, hex(&mth(&log[..*size])), "{who} {n}");
        }
        // The one append a killed writer did not live to be told about may be
        // in the log, once.
        let mine = format!("{who} ");
        let theirs = log
            .iter()
            .filter(|e| e.starts_with(mine.as_bytes()))
            .count();
        let extra = theirs - told.len();
        if steady.contains(&who) {
            assert_eq!((told.len() as u64, extra), (APPENDS, 0), "{who}");
        } else {
            assert!(extra <= 1, "{who}: {extra}");
            if extra == 1 {
                assert!(log.contains(&entry(who, told.len() as u64)), "{who}");
            }
        }
        untold += extra;
    }
    assert_eq!(log.len(), places.len() + untold);
}

#[test]
fn processes_share_a_log_in_a_directory_and_some_are_killed() {
    processes(Kind::Directory);
}

#[test]
fn processes_share_a_log_in_a_pack_and_some_are_killed() {
    processes(Kind::Pack);
}

/// One process for every change an append makes, which ends in place of it.
fn falls(kind: Kind) {
    let kind_name = format!("{kind:?}");
    let mut sizes = Vec::new();
    for at in 0u64.. {
        let (dir, mut want) = based(kind);
        let path = dir.path().to_str().unwrap();
        let ended = Process::start(&["fall", &kind_name, path, &at.to_string()]).wait();
        let whole = ended.success();
        assert!(whole || ended.code() == Some(FELL), "change {at}: {ended}");

        // The batch is in the log as a whole or not at all, and the next
        // writer goes on from there.
        let mut writer = kind.writer(dir.path());
        let size = writer.size();
        if size != BASE {
            assert_eq!(size, BASE + BATCH, "change {at}");
            want.extend(entries("batch", BATCH));
        }
        assert_eq!(writer.append(b"next").unwrap(), size);
        want.push(b"next".to_vec());
        drop(writer);
        let store = kind.open(dir.path());
        assert_eq!(checked(&store), want, "change {at}");

        // Nothing is in the way of a writer that wants the log to itself.
        assert!(!store.exists(TREE_STATE_LOCK).unwrap());
        assert_eq!(Writer::open(store, no_keys()).unwrap().size(), size + 1);
        sizes.push(size);
        if whole {
            break;
        }
    }
    // The tree state is one of the changes: without the batch before it, with
    // the batch from then on.
    assert!(sizes.is_sorted(), "{sizes:?}");
    assert_eq!(
        (sizes.first(), sizes.last()),
        (Some(&BASE), Some(&(BASE + BATCH)))
    );
}

#[test]
fn a_death_at_any_change_leaves_a_log_in_a_directory_whole() {
    falls(Kind::Directory);
}

#[test]
fn a_death_at_any_change_leaves_a_log_in_a_pack_whole() {
    falls(Kind::Pack);
}

/// Where each record of `pack` from `at` on begins, and where the last ends.
fn records(pack: &[u8], mut at: usize) -> Vec<usize> {
    let mut starts = vec![at];
    while at < pack.len() {
        let path = u16::from_be_bytes(pack[at + 2..at + 4].try_into().unwrap());
        let stored = u32::from_be_bytes(pack[at + 4..at + 8].try_into().unwrap());
        at += 12 + usize::from(path) + stored as usize + 32;
        starts.push(at);
    }
    starts
}

/// A pack only grows between two compactions, so what a crash leaves of an
/// append is the pack cut somewhere in it: between two records, as in the
/// deaths above, or inside one.
#[test]
fn a_pack_cut_anywhere_in_an_append_goes_on_whole() {
    let (dir, base) = based(Kind::Pack);
    let pack = dir.path().join("pack");
    let before = fs::read(&pack).unwrap().len();
    let mut writer = Kind::Pack.writer(dir.path());
    writer.append_batch(entries("batch", BATCH)).unwrap();
    drop(writer);
    let left = Kind::Pack.open(dir.path()).turn(WAIT).unwrap().lock_text();
    let batch = [base.clone(), entries("batch", BATCH)].concat();
    let whole = fs::read(&pack).unwrap();
    let starts = records(&whole, before);
    assert_eq!(starts.last(), Some(&whole.len()));

    let mut sizes = Vec::new();
    for record in starts.windows(2) {
        let (start, end) = (record[0], record[1]);
        for cut in [start, start + 1, start.midpoint(end), end - 1, end] {
            // In place, so that the turns are still those of the writer that
            // was cut short, whose lock is left as well.
            fs::write(&pack, &whole[..cut]).unwrap();
            fs::write(dir.path().join("pack.lock"), &left).unwrap();
            let mut writer = Kind::Pack.writer(dir.path());
            let size = writer.size();
            let want = if size == BASE { &base } else { &batch };
            assert_eq!(read(writer.store()), *want, "cut at {cut}");
            assert_eq!(writer.append(b"next").unwrap(), size, "cut at {cut}");
            sizes.push(size);
        }
    }
    assert!(sizes.is_sorted(), "{sizes:?}");
    assert_eq!(
        (sizes.first(), sizes.last()),
        (Some(&BASE), Some(&(BASE + BATCH)))
    );
}

/// Two MiB that DEFLATE does not shrink.
fn long() -> Vec<u8> {
    let hashes = (0..65_536u32).map(|n| Sha256::digest(n.to_be_bytes()));
    hashes.flatten().collect()
}

/// Changes a pack that has no room for one of the records, which is cut short
/// each time, with small records after it.
fn overrun(how: &str, dir: &Path) {
    let pack = dir.join("pack");
    let store = match how {
        "alone" => PackStore::open(&pack).unwrap(),
        _ => PackStore::open_shared(&pack).unwrap(),
    };
    let turn = (how == "in a turn").then(|| store.turn(WAIT).unwrap());
    let long = long();
    for n in 0..3 {
        let before = store.len().unwrap();
        let refused = store.put("long", &long).unwrap_err();
        let cut = store.len().unwrap() - before;
        // More than a scan looks through for the next record.
        assert!(cut > 128 << 10, "{refused}: {cut} bytes are there");
        store.put(&format!("small/{n}"), b"small").unwrap();
        assert_eq!(store.get("small/0").unwrap().unwrap(), b"small");
        assert_eq!(store.get("long").unwrap(), None);
    }
    drop(turn);
}

#[test]
fn a_record_that_is_cut_short_spoils_none_after_it() {
    for how in ["alone", "in a turn", "in turns"] {
        let dir = tempfile::tempdir().unwrap();
        let role = ["overrun", how, dir.path().to_str().unwrap()];
        assert!(Process::start_with_little_room(&role).wait().success());
        let pack = dir.path().join("pack");
        for opened in [PackStore::open_read(&pack), PackStore::open(&pack)] {
            let small = opened.unwrap().list("").unwrap();
            assert_eq!(small, ["small/0", "small/1", "small/2"], "{how}");
        }
    }
}

/// Writers wait while another one is in the middle of an append, and go on
/// once it is killed there.
fn waits(kind: Kind) {
    let kind_name = format!("{kind:?}");
    let (dir, base) = based(kind);
    let path = dir.path().to_str().unwrap();
    // Opened before the others: a shared pack is opened in a turn.
    let store = kind.open(dir.path());
    let marker = dir.path().join("in-the-middle");
    // Past the lock and the bundles, before the tree state.
    let mut holder = Process::start(&["hang", &kind_name, path, "6", marker.to_str().unwrap()]);
    wait_until("the append to begin", || marker.exists());
    assert!(store.exists("tile/entries/000").unwrap(), "a sealed bundle");
    if matches!(kind, Kind::Pack) {
        assert!(dir.path().join("pack.lock").exists());
    }

    let mut waiting =
        ["a", "b", "c"].map(|who| Process::start(&["append", &kind_name, path, who, "4"]));
    std::thread::sleep(Duration::from_millis(300));
    for who in ["a", "b", "c"] {
        assert_eq!(told(dir.path(), who), [], "{who} went first");
    }
    let refused = Writer::open_shared(store.clone(), no_keys(), SHORT);
    assert!(matches!(refused.err(), Some(Error::Locked(_))));

    holder.kill();
    for process in &mut waiting {
        assert!(process.wait().success());
    }
    let log = checked(&store);
    assert_eq!(log[..base.len()], base);
    let mut rest = log[base.len()..].to_vec();
    rest.sort();
    let want: Vec<Vec<u8>> = ["a", "b", "c"]
        .iter()
        .flat_map(|who| entries(who, 4))
        .collect();
    assert_eq!(rest, want, "nothing of the batch");
    // What the killed writer had written is kept aside.
    assert!(store
        .list(".state")
        .unwrap()
        .iter()
        .any(|path| path.ends_with("/tile/entries/000")));
}

#[test]
fn writers_go_on_when_the_one_in_a_directory_is_killed() {
    waits(Kind::Directory);
}

#[test]
fn writers_go_on_when_the_one_in_a_pack_is_killed() {
    waits(Kind::Pack);
}

#[test]
fn an_exclusive_writer_takes_a_pack_a_killed_shared_one_held() {
    let (dir, _) = based(Kind::Pack);
    let path = dir.path().to_str().unwrap();
    let ended = Process::start(&["fall", "Pack", path, "6"]).wait();
    assert_eq!(ended.code(), Some(FELL));
    let pack = dir.path().join("pack");
    assert!(dir.path().join("pack.lock").exists());
    let store = PackStore::open(&pack).unwrap();
    // The log in it is for its turns to repair: the lock on the tree is left
    // too, and only a turn tells that nobody holds it.
    assert!(matches!(
        Writer::open(&store, no_keys()),
        Err(Error::Locked(_))
    ));
    let mut writer = Writer::open_shared(&store, no_keys(), WAIT).unwrap();
    assert_eq!(writer.append(b"next").unwrap(), BASE);
    drop(writer);
    assert!(Writer::open(&store, no_keys()).is_ok());
}

/// Threads that append `each` entries through a writer of their own.
fn threads<S>(stores: Vec<S>, each: u64) -> Vec<Vec<u8>>
where
    S: SharedStore + Clone + Send,
{
    let store = stores[0].clone();
    std::thread::scope(|scope| {
        for (w, store) in stores.into_iter().enumerate() {
            scope.spawn(move || {
                let who = format!("thread-{w}");
                let mut writer = Writer::open_shared(store.clone(), no_keys(), WAIT).unwrap();
                for n in 0..each {
                    let index = writer.append(&entry(&who, n)).unwrap();
                    assert_eq!(index + 1, writer.size());
                    let reader = Reader::open(&store, no_keys()).unwrap();
                    assert_eq!(reader.get(index).unwrap(), Some(entry(&who, n)));
                }
            });
        }
    });
    checked(store)
}

fn assert_from_threads(mut log: Vec<Vec<u8>>, writers: u64, each: u64) {
    let mut want: Vec<Vec<u8>> = (0..writers)
        .flat_map(|w| entries(&format!("thread-{w}"), each))
        .collect();
    want.sort();
    log.sort();
    assert_eq!(log, want);
}

#[test]
fn threads_share_a_log_in_memory() {
    let store = MemoryStore::new();
    assert_from_threads(threads(vec![store; 8], 50), 8, 50);
}

#[test]
fn threads_share_a_log_through_one_handle_and_through_several() {
    let dir = tempfile::tempdir().unwrap();
    let pack = Arc::new(PackStore::open(dir.path().join("exclusive")).unwrap());
    assert_from_threads(threads(vec![pack; 4], 25), 4, 25);
    let pack = Arc::new(PackStore::open_shared(dir.path().join("shared")).unwrap());
    assert_from_threads(threads(vec![pack; 4], 25), 4, 25);
    for kind in [Kind::Directory, Kind::Pack] {
        let stores = (0..4).map(|_| kind.open(dir.path())).collect();
        assert_from_threads(threads(stores, 25), 4, 25);
    }
}

/// Writers that come to a new log together, find no file to lock and create it.
#[test]
fn the_first_writers_of_a_log_all_get_a_turn() {
    for _ in 0..50 {
        let dir = tempfile::tempdir().unwrap();
        let start = Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let store = PosixStore::open(dir.path()).unwrap();
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    drop(store.turn(WAIT).unwrap());
                });
            }
        });
    }
}

/// Readers that stay at one size while a writer removes the partial tiles and
/// bundles of that size and of those after it.
#[test]
fn readers_of_an_earlier_size_read_on_while_a_writer_appends() {
    let dir = tempfile::tempdir().unwrap();
    let store = Kind::Directory.open(dir.path());
    let mut writer = Kind::Directory.writer(dir.path());
    writer.append(&entry("writer", 0)).unwrap();
    std::thread::scope(|scope| {
        let readers = [(); 4].map(|()| {
            scope.spawn(|| {
                for _ in 0..20 {
                    let reader = Reader::open(&store, no_keys()).unwrap();
                    let last = reader.size() - 1;
                    for _ in 0..100 {
                        let found = reader.get(last).unwrap();
                        assert_eq!(found, Some(entry("writer", last)));
                    }
                }
            })
        });
        while !readers.iter().all(|reader| reader.is_finished()) {
            writer.append(&entry("writer", writer.size())).unwrap();
        }
    });
}

#[test]
fn a_held_log_takes_several_changes_and_lets_nobody_between_them() {
    let store = MemoryStore::new();
    let mut a = Writer::open_shared(store.clone(), no_keys(), SHORT).unwrap();
    let mut b = Writer::open_shared(store.clone(), no_keys(), SHORT).unwrap();
    b.append(b"b0").unwrap();
    assert_eq!(a.size(), 0, "a has not looked since");
    a.hold().unwrap();
    assert!(a.held() && !b.held());
    assert_eq!(a.size(), 1);
    assert_eq!(a.append(b"a0").unwrap(), 1);
    assert!(matches!(b.append(b"b1"), Err(Error::Locked(_))));
    assert!(matches!(b.hold(), Err(Error::Locked(_))));
    assert_eq!(
        a.append_batch([b"a1".to_vec(), b"a2".to_vec()]).unwrap(),
        2..4
    );
    a.release();
    assert!(!store.exists(TREE_STATE_LOCK).unwrap());
    assert_eq!(b.append(b"b1").unwrap(), 4);
    // Dropping a writer that holds the log gives it back as well.
    a.hold().unwrap();
    drop(a);
    assert_eq!(b.append(b"b2").unwrap(), 5);
    let want: Vec<Vec<u8>> = ["b0", "a0", "a1", "a2", "b1", "b2"]
        .iter()
        .map(|e| e.as_bytes().to_vec())
        .collect();
    assert_eq!(checked(store), want);
}

/// A compaction puts a new file in the place of the pack, and so does somebody
/// who brings back a copy of it. The turn goes on with that one.
#[test]
fn a_turn_at_a_pack_outlasts_the_file_it_began_with() {
    let dir = tempfile::tempdir().unwrap();
    let [path, copy] = ["pack", "copy"].map(|name| dir.path().join(name));
    let open = || PackStore::open_shared(&path).unwrap();
    let (one, other) = (open(), open());
    let refused = || other.turn(SHORT).err().map(|e| e.kind());
    let turn = one.turn(SHORT).unwrap();
    one.put("a", b"first").unwrap();
    one.put("a", b"second").unwrap();
    one.compact().unwrap();
    one.put("b", b"third").unwrap();
    assert_eq!(refused(), Some(io::ErrorKind::WouldBlock));
    fs::copy(&path, &copy).unwrap();
    fs::rename(&copy, &path).unwrap();
    assert_eq!(one.get("b").unwrap(), Some(b"third".to_vec()));
    assert_eq!(refused(), Some(io::ErrorKind::WouldBlock));
    one.put("c", b"fourth").unwrap();
    drop(turn);
    let _turn = other.turn(SHORT).unwrap();
    let read = ["a", "b", "c"].map(|path| other.get(path).unwrap());
    let want: [&[u8]; 3] = [b"second", b"third", b"fourth"];
    assert_eq!(read, want.map(|bytes| Some(bytes.to_vec())));
}

#[test]
fn an_exclusive_writer_and_shared_ones_keep_each_other_out() {
    for kind in [Kind::Directory, Kind::Pack] {
        let dir = tempfile::tempdir().unwrap();
        let store = kind.open(dir.path());
        let mut shared = Writer::open_shared(store.clone(), no_keys(), SHORT).unwrap();
        shared.append(b"shared 0").unwrap();
        // Between two turns the log is free.
        let mut exclusive = Writer::open(store.clone(), no_keys()).unwrap();
        exclusive.append(b"exclusive").unwrap();
        assert!(matches!(shared.append(b"early"), Err(Error::Locked(_))));
        assert!(matches!(
            Writer::open_shared(store.clone(), no_keys(), SHORT),
            Err(Error::Locked(_))
        ));
        exclusive.append(b"exclusive too").unwrap();
        drop(exclusive);
        assert_eq!(shared.append(b"shared 1").unwrap(), 3);
        shared.hold().unwrap();
        assert!(matches!(
            Writer::open(store.clone(), no_keys()),
            Err(Error::Locked(_))
        ));
        shared.release();
        assert!(Writer::open(store.clone(), no_keys()).is_ok());
        assert_eq!(checked(store).len(), 4);
    }
}

#[test]
fn a_lock_that_no_turn_left_is_respected() {
    for kind in [Kind::Directory, Kind::Pack] {
        let (dir, _) = based(kind);
        let store = kind.open(dir.path());
        for lock in [
            // A writer that holds the log from open to drop.
            "4711\n",
            // A shared writer under another kernel.
            "turn 4711 00000000-0000-0000-0000-000000000000/1\n",
        ] {
            assert!(store.create_new(TREE_STATE_LOCK, lock.as_bytes()).unwrap());
            assert!(matches!(
                Writer::open_shared(store.clone(), no_keys(), SHORT),
                Err(Error::Locked(_))
            ));
            assert_eq!(
                store.get(TREE_STATE_LOCK).unwrap().as_deref(),
                Some(lock.as_bytes()),
                "{kind:?}"
            );
            assert!(store.delete(TREE_STATE_LOCK).unwrap());
        }
        assert!(Writer::open_shared(store, no_keys(), SHORT).is_ok());
    }
    // The pack's own lock, as an earlier release writes it.
    let (dir, _) = based(Kind::Pack);
    let (pack, lock) = (dir.path().join("pack"), dir.path().join("pack.lock"));
    fs::write(&lock, "4711 1 1766361600000000000\n").unwrap();
    for refused in [
        PackStore::open_shared_waiting(&pack, SHORT),
        PackStore::open(&pack),
    ] {
        let kind = refused.err().map(|e| e.kind());
        assert_eq!(kind, Some(io::ErrorKind::WouldBlock));
    }
    assert!(lock.exists());
    assert!(PackStore::break_lock(&pack).unwrap());
    assert!(PackStore::open_shared_waiting(&pack, SHORT).is_ok());
}

#[test]
fn a_writer_does_not_go_on_from_a_tree_that_is_not_an_extension() {
    let store = MemoryStore::new();
    let mut writer = Writer::open_shared(store.clone(), no_keys(), SHORT).unwrap();
    writer.append_batch(entries("one", 5)).unwrap();
    // Somebody puts another log in the place of this one.
    let other = MemoryStore::new();
    Writer::open(other.clone(), no_keys())
        .unwrap()
        .append_batch(entries("two", 9))
        .unwrap();
    for path in store.list("").unwrap() {
        store.delete(&path).unwrap();
    }
    for path in other.list("").unwrap() {
        store
            .put(&path, &other.get(&path).unwrap().unwrap())
            .unwrap();
    }
    assert!(matches!(
        writer.append(b"on top"),
        Err(Error::Corrupt { .. })
    ));
    assert_eq!(checked(&store), entries("two", 9), "nothing was written");
    assert!(!store.exists(TREE_STATE_LOCK).unwrap());
}

#[test]
fn shared_writers_sign_checkpoints_that_extend_each_other() {
    let origin = "example.org/log";
    let signer = Signer::new(origin, SigningKey::from_bytes(&[7u8; 32])).unwrap();
    for kind in [Kind::Directory, Kind::Pack] {
        let dir = tempfile::tempdir().unwrap();
        let store = kind.open(dir.path());
        let open = || Writer::open_shared(store.clone(), no_keys(), SHORT).unwrap();
        let (mut a, mut b) = (open(), open());
        a.append_batch(entries("a", 3)).unwrap();
        a.checkpoint(&signer, origin).unwrap();
        b.append_batch(entries("b", 300)).unwrap();
        b.checkpoint(&signer, origin).unwrap();
        // The tree a last saw is behind the one b signed.
        assert!(matches!(
            a.checkpoint(&signer, origin),
            Err(Error::OutOfRange(_))
        ));
        a.hold().unwrap();
        a.append(b"a last").unwrap();
        a.checkpoint(&signer, origin).unwrap();
        a.release();
        let trusted = [signer.verifier()];
        let reader = Reader::open_checkpoint(&store, origin, &trusted, no_keys()).unwrap();
        assert_eq!((reader.size(), reader.root()), (304, a.root()));

        // A lock on the checkpoint that a turn left is taken over, any other
        // one is not.
        assert!(store.create_new(PUBLISH_LOCK, b"4711\n").unwrap());
        assert!(matches!(
            a.checkpoint(&signer, origin),
            Err(Error::Locked(_))
        ));
        let turn = store.turn(SHORT).unwrap();
        store
            .put(PUBLISH_LOCK, turn.lock_text().as_bytes())
            .unwrap();
        drop(turn);
        a.checkpoint(&signer, origin).unwrap();
        assert!(!store.exists(PUBLISH_LOCK).unwrap());
    }
}

/// The eight inputs whose roots Certificate Transparency implementations test
/// against (RFC 6962 hashing, which RFC 9162 keeps), each appended by the
/// writer that did not append the one before.
#[test]
fn writers_that_take_turns_build_the_published_trees() {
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
    for kind in [Kind::Directory, Kind::Pack] {
        let dir = tempfile::tempdir().unwrap();
        let mut writers = [kind.writer(dir.path()), kind.writer(dir.path())];
        for (n, (input, root)) in inputs.iter().zip(roots).enumerate() {
            let writer = &mut writers[n % 2];
            assert_eq!(writer.append(input).unwrap(), n as u64);
            assert_eq!(hex(&writer.root()), root, "tree of {}", n + 1);
        }
        let log = checked(kind.open(dir.path()));
        assert_eq!(log, inputs.map(<[u8]>::to_vec));
    }
}

/// The seven-leaf tree of RFC 9162 section 2.1.5, with the proofs the section
/// lists, appended by two writers.
#[test]
fn writers_that_take_turns_give_the_proofs_of_the_rfc_example() {
    let store = MemoryStore::new();
    let mut writers =
        [(); 2].map(|()| Writer::open_shared(store.clone(), no_keys(), SHORT).unwrap());
    let d = entries("d", 7);
    for (n, entry) in d.iter().enumerate() {
        writers[n % 2].append(entry).unwrap();
    }
    let [a, b, c, dd, e, f, j] = [0, 1, 2, 3, 4, 5, 6].map(|n: usize| leaf(&d[n]));
    let (g, h, i) = (node(&a, &b), node(&c, &dd), node(&e, &f));
    let (k, l) = (node(&g, &h), node(&i, &j));
    let reader = Reader::open(store, no_keys()).unwrap();
    assert_eq!(reader.root(), node(&k, &l));
    let inclusion = |n| reader.inclusion(n).unwrap().unwrap();
    assert_eq!(inclusion(0), [b, h, l]);
    assert_eq!(inclusion(3), [c, g, l]);
    assert_eq!(inclusion(4), [f, j, k]);
    assert_eq!(inclusion(6), [i, k]);
    let consistency = |n| reader.consistency(n).unwrap().unwrap();
    assert_eq!(consistency(3), [c, dd, g, l]);
    assert_eq!(consistency(4), [l]);
    assert_eq!(consistency(6), [i, j, k]);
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
    let watch = std::thread::spawn({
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
