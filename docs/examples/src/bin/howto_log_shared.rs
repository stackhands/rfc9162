//! Two writers of one indexed log, and a record kept beside it as a blob.

use std::sync::Arc;
use std::time::Duration;

use rfc9162_log::{AuthenticatedLog, Keys, Store};
use rfc9162_tiles::PosixStore;

fn keys() -> Keys {
    Arc::new(|entry: &[u8]| {
        entry
            .split(|byte| *byte == b' ')
            .filter(|field| !field.is_empty())
            .map(<[u8]>::to_vec)
            .collect()
    })
}

fn main() {
    // ANCHOR: concurrent
    let dir = tempfile::tempdir().expect("temp dir");
    let wait = Duration::from_secs(10);
    let open = || {
        let store = PosixStore::open(dir.path()).expect("store");
        Store::open_concurrent(store, keys(), wait).expect("log")
    };
    let (mut one, mut other) = (open(), open());
    one.append(b"module=petsc pkg=petsc").expect("append");
    other.append(b"module=openmpi pkg=openmpi").expect("append");
    let run = one.seal().expect("seal");
    println!(
        "one sealed {}..={}, the other's entry too",
        run.entries.start(),
        run.entries.end()
    );
    other.hold().expect("hold");
    let found = other.find(b"module=petsc").expect("find");
    println!("the other finds {} through the run", found[0].entry.index);
    other.release();
    // ANCHOR_END: concurrent

    // ANCHOR: blob
    let listing = vec![b'x'; 100_000];
    let hash = one.put_blob(&listing).expect("blob");
    let entry = format!("module=petsc listing={}", rfc9162::hex(&hash));
    let index = one.append(entry.as_bytes()).expect("append");
    let read = one.blob(&hash).expect("blob").expect("stored");
    println!("entry {index} stands for {} bytes", read.len());
    // ANCHOR_END: blob
}
