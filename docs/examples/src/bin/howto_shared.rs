//! Two writers of one directory log, which take turns at it.

use std::time::Duration;

use ed25519_dalek::SigningKey;
use rfc9162_tiles::index::no_keys;
use rfc9162_tiles::{PosixStore, Reader, Signer, Writer};

fn main() {
    // ANCHOR: shared
    let dir = tempfile::tempdir().expect("temp dir");
    let wait = Duration::from_secs(10);
    let open = || {
        let store = PosixStore::open(dir.path()).expect("store");
        Writer::open_shared(store, no_keys(), wait).expect("writer")
    };
    let (mut one, mut other) = (open(), open());
    let first = one.append(b"from one").expect("append");
    let second = other.append(b"from the other").expect("append");
    let third = one.append(b"from one again").expect("append");
    println!("appended {first}, {second} and {third}");
    // ANCHOR_END: shared

    // ANCHOR: hold
    let origin = "example.org/log";
    let signer = Signer::new(origin, SigningKey::from_bytes(&[7u8; 32])).expect("signer");
    other.hold().expect("hold");
    let last = other.append(b"signed").expect("append");
    other.checkpoint(&signer, origin).expect("checkpoint");
    other.release();
    let store = PosixStore::open(dir.path()).expect("store");
    let trusted = [signer.verifier()];
    let reader = Reader::open_checkpoint(store, origin, &trusted, no_keys()).expect("reader");
    println!("entry {last} is in the signed tree of {}", reader.size());
    // ANCHOR_END: hold
}
