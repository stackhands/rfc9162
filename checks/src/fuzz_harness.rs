//! Bounded fuzz harness for the parsers and proof verifiers of the rfc9162
//! crates.
//!
//! Each target takes raw bytes, cuts them to `MAX_INPUT`, and feeds them to
//! one family of entry points. The cargo-fuzz binaries in `fuzz/` call these
//! targets, and `replay` runs the same targets in the normal test suite.
//! Only the pack target touches the file system, and it opens one fixed name
//! inside a temporary directory of its own.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use rfc9162::{
    consistency_proof, from_hex, hex, inclusion_proof, leaf_hash, root, verify_consistency,
    verify_inclusion, Head,
};
use rfc9162_log::ledger::{self, Ledger, SignedHead};
use rfc9162_log::sidecar::{check_sidecar_path, is_below, last_entries, sidecar_keys, under_dir};
use rfc9162_log::store::{Index, Logged, MANIFEST_MAGIC, RUN_MAGIC, RUN_MAGIC_V1, RUN_MAGIC_V3};
use rfc9162_log::{AuthenticatedLog, Change, Keys, Located, Store};
use rfc9162_tiles::bloom::BITS_PER_KEY;
use rfc9162_tiles::bundle::{decode_bundle, encode_bundle};
use rfc9162_tiles::checkpoint::{verify, verify_checkpoint, verify_cosignatures};
use rfc9162_tiles::index::{identity, no_keys};
use rfc9162_tiles::layout::{
    entries_path, index_path, parse_entries_path, parse_index_path, parse_path_elements,
    path_elements, MANIFEST, TILE_WIDTH,
};
use rfc9162_tiles::tree::{decode_tile, encode_tile, tile_root};
use rfc9162_tiles::{
    base64, Bloom, Checkpoint, Cosigner, Frontier, Hash, Layout, Manifest, MemoryStore, Note,
    PackStore, Reader, Sidecar, Signer, StoreTurn, Tile, TileHashReader, TileStore, TreeState,
    Verifier, Writer, PACK_MAGIC, PACK_MAGIC_V1, PACK_MAGIC_V3,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The longest input a target reads, in bytes.
pub const MAX_INPUT: usize = 64 * 1024;

/// The mutation count `limit_from` returns when a setting is absent, empty,
/// unparsable, zero, or above `MAX_LIMIT`.
pub const DEFAULT_LIMIT: usize = 128;

/// The largest value `RFC9162_FUZZ_LIMIT` accepts.
pub const MAX_LIMIT: usize = 1_000_000;

/// The seed of the mutation generator `replay` uses.
pub const SEED: u64 = 0x9e37_79b9_7f4a_7c15;

/// The most leaves a generated proof tree has.
pub const MAX_LEAVES: usize = 64;

/// The most input bytes `pack_file` reads.
///
/// Formats 0, 1 and 2 write a header and add a digest to each record, so
/// the pack file can be longer than this.
/// Format 3 returns the remaining bytes, and that file is shorter than this.
pub const MAX_PACK: usize = 2048;

/// The longest run file the runs target stores, in bytes.
pub const MAX_RUN: usize = 8192;

/// The fixed file name the pack target opens inside its temporary directory.
pub const PACK_NAME: &str = "pack";

const ORIGIN: &str = "example.com/log";
const WITNESS: &str = "example.org/witness";
const DOMAIN: &str = "log";

/// One fuzz target: its cargo-fuzz binary name, its seeds, and its body.
pub struct Target {
    /// The cargo-fuzz binary name.
    pub name: &'static str,
    /// The seed inputs the replay starts from.
    pub corpus: &'static [&'static [u8]],
    /// The body that feeds one input to the entry points.
    pub run: fn(&[u8]),
}

/// Every fuzz target, in the order `fuzz_bounded` runs them when no target
/// is named.
pub const TARGETS: &[Target] = &[
    Target {
        name: "head",
        corpus: &[
            b"0000000000000000000000000000000000000000000000000000000000000000",
            b"log\t7\t0000000000000000000000000000000000000000000000000000000000000000",
            b"log\t0\t0000000000000000000000000000000000000000000000000000000000000000",
        ],
        run: head,
    },
    Target {
        name: "inclusion",
        corpus: &[
            b"\x00\x04\x02\x00abc",
            b"\x00\x1f\x11\x03wide tree",
            b"\x01\x01\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00\x00\x00\x00\x00raw path bytes",
        ],
        run: inclusion,
    },
    Target {
        name: "consistency",
        corpus: &[
            b"\x00\x04\x02\x00abc",
            b"\x00\x07\x03\x01abcd",
            b"\x01\x04\x00\x00\x00\x00\x00\x00\x00\x09\x00\x00\x00\x00\x00\x00\x00raw path bytes",
        ],
        run: consistency,
    },
    Target {
        name: "checkpoint",
        corpus: &[
            b"example.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n\n\xe2\x80\x94 example.com/behind-the-sofa Az3grlgtzPICa5OS8npVmf1Myq/5IZniMp+ZJurmRDeOoRDe4URYN7u5/Zhcyv2q1gGzGku9nTo+zyWE+xeMcTOAYQ8=\n",
            b"example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k",
            b"This is an example message.\n\n\xe2\x80\x94 example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n",
            b"example.com/log\n12\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\nextension\n",
        ],
        run: checkpoint,
    },
    Target {
        name: "layout",
        corpus: &[
            b"tile/entries/x001/x234/067.p/9",
            b"tile/index/042",
            b"12\n0000000000000000000000000000000000000000000000000000000000000000\n",
            b"tile/1/003.p/200",
        ],
        run: layout,
    },
    Target {
        name: "tiles",
        corpus: &[
            b"\x00\x05alpha\x00\x04beta\x00\x00",
            br#"{"version":1,"bundles":[]}"#,
            b"\x01\x00\x00\x00\x00\x00\x20\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ],
        run: tiles,
    },
    Target {
        name: "reader",
        corpus: &[
            b"\x00\x00\x00\x01\x00\x03abc",
            b"\x01\x02\x05\x40",
            b"\x00\x01\x00\x00300\n0000000000000000000000000000000000000000000000000000000000000000\n",
        ],
        run: reader,
    },
    Target {
        name: "pack",
        corpus: &[
            b"\x00\x04\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x00\x4e\x00\x00\x00\x00\x01\x00\x01a\x03abc",
            b"\x01\x01\x00\x01a\x03abc\x03\x00\x01a\x01b\x02\x00\x01b\x00",
            b"\x03rfc9162-tiles/pack/v2\n\x01\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x02axy0123456789abcdef0123456789abcdef",
        ],
        run: pack,
    },
    Target {
        name: "runs",
        corpus: &[
            b"rfc9162-log/run/v1\n\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x20\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            b"rfc9162-log/run/v2\n\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x20\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            b"rfc9162-log/run/v3\n\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x20\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            b"rfc9162-log/manifest/v2\n\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01a\x00\x01z0123456789abcdef0123456789abcdef\x00\x00\x00\x00\x00\x00\x00\x030123456789abcdef0123456789abcdef\x00\x00\x00\x00",
        ],
        run: runs,
    },
    Target {
        name: "ledger",
        corpus: &[
            br#"{"kind":"build","tags":["a","b"],"n":-4}"#,
            br#"{"id":"0000000000000000000000000000000000000000000000000000000000000000","index":0,"kind":"build"}"#,
            br#"{"domain":"rfc9162-log-ledger-v1","size":1,"root":"0000000000000000000000000000000000000000000000000000000000000000","ts":"t","public_key":"0000000000000000000000000000000000000000000000000000000000000000","signature":"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"}"#,
        ],
        run: ledger,
    },
    Target {
        name: "sidecar",
        corpus: &[
            br#"{"sidecar":1,"op":"put","path":"ssh/keys/id","blob":"0000000000000000000000000000000000000000000000000000000000000000","size":1}"#,
            br#"{"sidecar":1,"op":"checkpoint","path":"child","size":2,"origin":"example.com/log","note":"x"}"#,
            b"ssh/keys/id\nssh/config\nsshd/x",
        ],
        run: sidecar,
    },
];

/// The part of `data` a target reads.
#[must_use]
pub fn bounded(data: &[u8]) -> &[u8] {
    &data[..data.len().min(MAX_INPUT)]
}

fn text_of(data: &[u8]) -> String {
    String::from_utf8_lossy(data).into_owned()
}

/// Reads fields from the front of an input; missing bytes read as zero.
struct Fields<'a> {
    data: &'a [u8],
}

impl<'a> Fields<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    fn byte(&mut self) -> u8 {
        match self.data.split_first() {
            Some((first, rest)) => {
                self.data = rest;
                *first
            }
            None => 0,
        }
    }

    fn take(&mut self, n: usize) -> &'a [u8] {
        let (front, rest) = self.data.split_at(n.min(self.data.len()));
        self.data = rest;
        front
    }

    fn u64(&mut self) -> u64 {
        let mut raw = [0u8; 8];
        let front = self.take(8);
        raw[..front.len()].copy_from_slice(front);
        u64::from_le_bytes(raw)
    }

    fn usize(&mut self) -> usize {
        usize::try_from(self.u64()).unwrap_or(usize::MAX)
    }

    fn hash(&mut self) -> Hash {
        let mut out = [0u8; 32];
        let front = self.take(32);
        out[..front.len()].copy_from_slice(front);
        out
    }

    fn hashes(&mut self, limit: usize) -> Vec<Hash> {
        let mut out = Vec::new();
        while !self.data.is_empty() && out.len() < limit {
            out.push(self.hash());
        }
        out
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

type Check<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

// Invalid input may be rejected. Once a target constructs a valid fixture,
// every required operation must succeed or fail the entire replay.
fn run_case(name: &str, data: &[u8], check: fn(&[u8]) -> Check) {
    let input = bounded(data);
    if let Err(error) = check(input) {
        panic!("{name} failed for {} input bytes: {error}", input.len());
    }
}

fn fixture<T>(cell: &'static OnceLock<Check<T>>, init: fn() -> Check<T>) -> Check<&'static T> {
    cell.get_or_init(init)
        .as_ref()
        .map_err(|error| format!("prepare fixture: {error}").into())
}

fn signer() -> Check<&'static Signer> {
    static SIGNER: OnceLock<Check<Signer>> = OnceLock::new();
    fixture(&SIGNER, || Ok(Signer::new(ORIGIN, key(1))?))
}

fn cosigner() -> Check<&'static Cosigner> {
    static COSIGNER: OnceLock<Check<Cosigner>> = OnceLock::new();
    fixture(&COSIGNER, || Ok(Cosigner::new(WITNESS, key(2))?))
}

fn leaves_of(count: usize, material: &[u8]) -> Vec<Hash> {
    (0..count)
        .map(|i| {
            let mut entry = (i as u64).to_be_bytes().to_vec();
            entry.extend_from_slice(&material[..material.len().min(16)]);
            leaf_hash(&entry)
        })
        .collect()
}

fn flipped(hash: &Hash, at: u8) -> Hash {
    let mut out = *hash;
    out[usize::from(at) % 32] ^= 1 << (at % 8);
    out
}

/// Hex roots and signed head material.
pub fn head(data: &[u8]) {
    let data = bounded(data);
    let text = text_of(data);
    if let Some(hash) = from_hex(&text) {
        assert_eq!(hex(&hash), text);
    }
    let hash = leaf_hash(data);
    assert_eq!(from_hex(&hex(&hash)), Some(hash));
    let lower = hex(&hash);
    let upper = lower.to_ascii_uppercase();
    assert_eq!(from_hex(&upper).is_some(), upper == lower);

    for domain in [DOMAIN, text.as_str()] {
        if let Ok(parsed) = Head::from_material(data, domain) {
            assert_eq!(parsed.checked_material(domain).as_deref(), Ok(data));
        }
    }
    let built = Head {
        size: data.len(),
        root: hex(&hash),
    };
    match built.checked_material(&text) {
        Ok(material) => {
            assert_eq!(material, built.material(&text));
            assert_eq!(Head::from_material(&material, &text), Ok(built));
        }
        Err(_) => assert!(text.chars().any(char::is_control)),
    }
    let loose = Head {
        size: 1,
        root: text.clone(),
    };
    if let Ok(material) = loose.checked_material(DOMAIN) {
        assert_eq!(Head::from_material(&material, DOMAIN), Ok(loose));
    }
}

/// Inclusion proofs over arbitrary paths and over generated trees.
pub fn inclusion(data: &[u8]) {
    run_case("inclusion", data, check_inclusion);
}

fn check_inclusion(data: &[u8]) -> Check {
    let mut fields = Fields::new(data);
    let first = fields.byte();
    if first % 2 == 1 {
        let index = fields.usize();
        let size = fields.usize();
        let leaf = fields.hash();
        let expected = fields.hash();
        let path = fields.hashes(128);
        let accepted = verify_inclusion(&leaf, index, size, &path, &hex(&expected));
        if index >= size {
            assert!(!accepted);
        }
        if accepted {
            let mut longer = path.clone();
            longer.push(leaf);
            assert!(!verify_inclusion(
                &leaf,
                index,
                size,
                &longer,
                &hex(&expected)
            ));
        }
        return Ok(());
    }
    let size = 1 + usize::from(fields.byte()) % MAX_LEAVES;
    let index = usize::from(fields.byte()) % size;
    let at = fields.byte();
    let leaves = leaves_of(size, fields.data);
    let top = hex(&root(&leaves));
    let path = inclusion_proof(&leaves, index)
        .ok_or_else(|| format!("missing proof at index {index} of {size}"))?;
    assert!(verify_inclusion(&leaves[index], index, size, &path, &top));
    assert!(!verify_inclusion(
        &flipped(&leaves[index], at),
        index,
        size,
        &path,
        &top
    ));
    assert!(!verify_inclusion(&leaves[index], size, size, &path, &top));
    assert!(inclusion_proof(&leaves, size).is_none());
    let mut longer = path.clone();
    longer.push(leaves[index]);
    assert!(!verify_inclusion(
        &leaves[index],
        index,
        size,
        &longer,
        &top
    ));
    if !path.is_empty() {
        let mut changed = path.clone();
        let step = usize::from(at) % changed.len();
        changed[step] = flipped(&changed[step], at);
        assert!(!verify_inclusion(
            &leaves[index],
            index,
            size,
            &changed,
            &top
        ));
        assert!(!verify_inclusion(
            &leaves[index],
            index,
            size,
            &path[..path.len() - 1],
            &top
        ));
    }
    if size > 1 {
        let other = (index + 1) % size;
        assert!(!verify_inclusion(&leaves[index], other, size, &path, &top));
    }
    Ok(())
}

/// Consistency proofs over arbitrary paths and over generated trees.
pub fn consistency(data: &[u8]) {
    run_case("consistency", data, check_consistency);
}

fn check_consistency(data: &[u8]) -> Check {
    let mut fields = Fields::new(data);
    let first = fields.byte();
    if first % 2 == 1 {
        let old = fields.usize();
        let new = fields.usize();
        let old_root = hex(&fields.hash());
        let new_root = hex(&fields.hash());
        let path = fields.hashes(128);
        let accepted = verify_consistency(old, &old_root, new, &new_root, &path);
        if old == 0 || old > new {
            assert!(!accepted);
        }
        if accepted {
            let mut longer = path.clone();
            longer.push([0u8; 32]);
            assert!(!verify_consistency(old, &old_root, new, &new_root, &longer));
        }
        return Ok(());
    }
    let new = 1 + usize::from(fields.byte()) % MAX_LEAVES;
    let old = 1 + usize::from(fields.byte()) % new;
    let at = fields.byte();
    let leaves = leaves_of(new, fields.data);
    let old_hash = root(&leaves[..old]);
    let new_hash = root(&leaves);
    let (old_root, new_root) = (hex(&old_hash), hex(&new_hash));
    let path = consistency_proof(&leaves, old)
        .ok_or_else(|| format!("missing proof for prefix {old} of {new}"))?;
    assert!(verify_consistency(old, &old_root, new, &new_root, &path));
    assert!(!verify_consistency(
        old,
        &hex(&flipped(&old_hash, at)),
        new,
        &new_root,
        &path
    ));
    assert!(!verify_consistency(
        old,
        &old_root,
        new,
        &hex(&flipped(&new_hash, at)),
        &path
    ));
    assert!(!verify_consistency(0, &old_root, new, &new_root, &path));
    assert!(consistency_proof(&leaves, 0).is_none());
    assert!(consistency_proof(&leaves, new + 1).is_none());
    let mut longer = path.clone();
    longer.push(new_hash);
    assert!(!verify_consistency(old, &old_root, new, &new_root, &longer));
    if !path.is_empty() {
        let mut changed = path.clone();
        let step = usize::from(at) % changed.len();
        changed[step] = flipped(&changed[step], at);
        assert!(!verify_consistency(
            old, &old_root, new, &new_root, &changed
        ));
        assert!(!verify_consistency(
            old,
            &old_root,
            new,
            &new_root,
            &path[..path.len() - 1]
        ));
    }
    Ok(())
}

/// Checkpoints, signed notes, verifier keys and cosignatures.
pub fn checkpoint(data: &[u8]) {
    run_case("checkpoint", data, check_checkpoint);
}

fn check_checkpoint(data: &[u8]) -> Check {
    let text = text_of(data);
    if let Some(bytes) = base64::decode(&text) {
        assert_eq!(base64::encode(&bytes), text);
    }
    assert_eq!(base64::decode(&base64::encode(data)).as_deref(), Some(data));

    if let Ok(parsed) = Checkpoint::parse(&text) {
        assert_eq!(parsed.to_text(), text);
    }
    let trusted = [signer()?.verifier(), signer()?.verifier()];
    let witnesses = [cosigner()?.verifier(), cosigner()?.verifier()];
    if let Ok(note) = Note::parse(&text) {
        assert_eq!(note.to_text(), text);
        if let Ok(verified) = verify(&note, &trusted) {
            assert_eq!(verified.len(), 1);
        }
        if let Ok((parsed, verified)) = verify_checkpoint(&note, &trusted) {
            assert!(verified.iter().all(|key| key.name() == parsed.origin));
        }
        if let Ok(cosigned) = verify_cosignatures(&note, &witnesses) {
            assert!(cosigned.len() <= 1);
        }
    }
    if let Ok(verifier) = Verifier::parse(&text) {
        assert_eq!(Verifier::parse(&verifier.to_text()).ok(), Some(verifier));
    }
    if let Ok(loaded) = Signer::from_pem(ORIGIN, &text) {
        assert_eq!(loaded.name(), ORIGIN);
    }

    let mut fields = Fields::new(data);
    let size = fields.u64();
    let stamp = fields.u64();
    let at = fields.byte();
    let mut built = Checkpoint::new(ORIGIN, size, leaf_hash(data));
    let line = text_of(fields.data);
    if !line.is_empty() && !line.chars().any(char::is_control) {
        built.extensions.push(line);
    }
    let mut note = signer()?.sign(&built);
    cosigner()?.cosign(&mut note, stamp);
    let reread = Note::parse(&note.to_text())?;
    assert_eq!(reread, note);
    let (parsed, verified) = verify_checkpoint(&reread, &trusted)?;
    assert_eq!(parsed, built);
    assert_eq!(verified.len(), 1);
    let cosigned = verify_cosignatures(&reread, &witnesses)?;
    assert_eq!(cosigned.len(), 1);
    assert_eq!(cosigned[0].timestamp, stamp);

    let mut changed = reread.clone();
    let payload = &mut changed.signatures[0].payload;
    let slot = usize::from(at) % payload.len();
    payload[slot] ^= 1 << (at % 8);
    assert!(verify(&changed, &trusted).is_err());
    let mut changed = reread.clone();
    let payload = &mut changed.signatures[1].payload;
    let slot = usize::from(at) % payload.len();
    payload[slot] ^= 1 << (at % 8);
    assert!(verify_cosignatures(&changed, &witnesses).is_err());

    let other = Checkpoint::new(WITNESS, size, built.root);
    assert!(signer()?.sign(&other).signatures.is_empty());
    Ok(())
}

/// Tile store paths, the tree state and turn lock text.
pub fn layout(data: &[u8]) {
    run_case("layout", data, check_layout);
}

fn check_layout(data: &[u8]) -> Check {
    let text = text_of(data);
    if let Some(tile) = Tile::parse(&text) {
        assert_eq!(tile.path(), text);
    }
    if let Some(index) = parse_path_elements(&text) {
        assert_eq!(path_elements(index), text);
    }
    if let Some((index, width)) = parse_entries_path(&text) {
        assert_eq!(entries_path(index, width), text);
    }
    if let Some(index) = parse_index_path(&text) {
        assert_eq!(index_path(index), text);
    }
    if let Ok(state) = TreeState::parse(&text) {
        assert_eq!(state.to_text(), text);
    }

    let mut fields = Fields::new(data);
    let size = fields.u64();
    let level = fields.byte() % 64;
    let width = 1 + u16::from(fields.byte());
    let tile = Tile::new(level, size, width)?;
    assert_eq!(Tile::parse(&tile.path()), Some(tile));
    assert_eq!(
        parse_entries_path(&entries_path(size, width)),
        Some((size, width))
    );
    assert_eq!(parse_index_path(&index_path(size)), Some(size));
    let tree = Layout::new(size);
    for partial in tree.partial_tiles() {
        assert!(!partial.is_full());
        assert_eq!(tree.tile(partial.level, partial.index), Some(partial));
        assert_eq!(Tile::parse(&partial.path()), Some(partial));
    }
    let (bundle, offset) = Layout::bundle_of(size);
    assert_eq!(bundle * TILE_WIDTH + u64::from(offset), size);

    let turn = StoreTurn::new("fuzz", ());
    let lock = turn.lock_text();
    assert!(turn.follows(lock.as_bytes()));
    let mut changed = lock.into_bytes();
    let order = changed.len() - 2;
    changed[order] ^= 1;
    assert!(!turn.follows(&changed));
    let _ = turn.follows(data);
    Ok(())
}

/// Hash tiles, entry bundles, Bloom filters, key sidecars and the manifest.
pub fn tiles(data: &[u8]) {
    run_case("tiles", data, check_tiles);
}

fn check_tiles(data: &[u8]) -> Check {
    if let Ok(hashes) = decode_tile("tile", data) {
        assert!((1..=256).contains(&hashes.len()));
        assert_eq!(encode_tile(&hashes), data);
        assert_eq!(tile_root(&hashes), root(&hashes));
    }
    if let Ok(entries) = decode_bundle("entries", data) {
        assert_eq!(encode_bundle(&entries).as_deref().ok(), Some(data));
    }
    if let Ok(filter) = Bloom::from_bytes(data) {
        assert_eq!(filter.to_bytes(), data);
        let _ = filter.contains(data);
    }
    if let Ok(sidecar) = Sidecar::from_bytes("index", data) {
        assert_eq!(sidecar.to_bytes().as_deref().ok(), Some(data));
        if let Some((lo, _)) = sidecar.key_range() {
            assert!(!sidecar.lookup(lo).is_empty());
        }
    }

    let entries: Vec<&[u8]> = data.chunks(8).take(32).collect();
    let bundle = encode_bundle(&entries)?;
    let decoded = decode_bundle("entries", &bundle)?;
    assert_eq!(decoded.len(), entries.len());
    let filter = Bloom::build(&entries, BITS_PER_KEY);
    assert!(entries.iter().all(|key| filter.contains(key)));
    let sidecar = Sidecar::build(&entries, &no_keys())?;
    let bytes = sidecar.to_bytes()?;
    assert_eq!(
        Sidecar::from_bytes("index", &bytes).ok(),
        Some(sidecar.clone())
    );
    for (offset, entry) in entries.iter().enumerate() {
        assert!(sidecar.lookup(&identity(entry)).contains(&(offset as u8)));
    }

    let store = MemoryStore::new();
    store.put(&index_path(0), &bytes)?;
    store.put(MANIFEST, data)?;
    if let Ok(manifest) = Manifest::read(&store) {
        assert_eq!(manifest.version, 1);
        for (i, row) in manifest.bundles.iter().enumerate() {
            assert_eq!(row.index, i as u64);
        }
        manifest.write(&store)?;
        assert_eq!(Manifest::read(&store).ok(), Some(manifest));
    }
    let manifest = Manifest {
        version: 1,
        bundles: vec![Manifest::row(0, &sidecar, &bytes)],
    };
    manifest.write(&store)?;
    assert_eq!(Manifest::read(&store).ok(), Some(manifest));
    Ok(())
}

type Files = Vec<(String, Vec<u8>)>;

fn snapshot(store: &MemoryStore) -> Check<Files> {
    store
        .list("")?
        .into_iter()
        .map(|path| {
            let bytes = store
                .get(&path)?
                .ok_or_else(|| format!("missing listed file {path}"))?;
            Ok((path, bytes))
        })
        .collect()
}

fn restore(files: &Files) -> Check<MemoryStore> {
    let store = MemoryStore::new();
    for (path, bytes) in files {
        store.put(path, bytes)?;
    }
    Ok(store)
}

fn log_entry(i: usize) -> Vec<u8> {
    format!("entry {i}").into_bytes()
}

const LOG_SIZE: usize = 300;

fn log_files() -> Check<&'static Files> {
    static FILES: OnceLock<Check<Files>> = OnceLock::new();
    fixture(&FILES, || {
        let store = MemoryStore::new();
        let mut writer = Writer::open(store.clone(), no_keys())?;
        writer.append_batch((0..LOG_SIZE).map(log_entry))?;
        writer.checkpoint(signer()?, ORIGIN)?;
        drop(writer);
        snapshot(&store)
    })
}

/// The tile reader and its proofs over a log with one file changed.
pub fn reader(data: &[u8]) {
    run_case("reader", data, check_reader);
}

fn check_reader(data: &[u8]) -> Check {
    let files = log_files()?;
    let store = restore(files)?;
    let mut fields = Fields::new(data);
    let mode = fields.byte();
    let pick = usize::from(fields.byte()) % files.len();
    let at = usize::from(fields.byte());
    let mask = fields.byte();
    let (path, bytes) = &files[pick];
    if mode % 2 == 0 {
        store.put(path, fields.data)?;
    } else if !bytes.is_empty() {
        let mut changed = bytes.clone();
        let slot = at % changed.len();
        changed[slot] ^= mask;
        store.put(path, &changed)?;
    }

    let leaves: Vec<Hash> = (0..LOG_SIZE).map(|i| leaf_hash(&log_entry(i))).collect();
    let top = root(&leaves);
    let size = LOG_SIZE as u64;
    let index = (at * 2 + usize::from(mask)) % LOG_SIZE;
    let old = 1 + at % LOG_SIZE;

    let hashes = TileHashReader::new(&store, size, top);
    if let Ok(Some(proof)) = hashes.inclusion_proof(index as u64) {
        assert_eq!(Some(proof), inclusion_proof(&leaves, index));
    }
    if let Ok(Some(proof)) = hashes.consistency_proof(old as u64) {
        assert_eq!(Some(proof), consistency_proof(&leaves, old));
    }
    if let Ok(hash) = hashes.hash(0, index as u64) {
        assert_eq!(hash, leaves[index]);
    }
    let (lo, hi) = (index.min(old - 1), index.max(old - 1) + 1);
    if let Ok(hash) = hashes.range_root(lo as u64, hi as u64) {
        assert_eq!(hash, root(&leaves[lo..hi]));
    }
    let _ = hashes.perfect(u64::from(mask), u32::from(mode));

    let fixed = Reader::at(&store, size, top, no_keys());
    let opened = Reader::open(&store, no_keys());
    let published = Reader::open_checkpoint(&store, ORIGIN, &[signer()?.verifier()], no_keys());
    for view in [fixed, opened, published].into_iter().flatten() {
        let known = view.size() == size && view.root() == top;
        let probe = if view.size() == 0 {
            0
        } else {
            index as u64 % view.size()
        };
        if let Ok(Some(entry)) = view.get(probe) {
            if known {
                assert_eq!(entry, log_entry(probe as usize));
            }
        }
        if let Ok(Some(proof)) = view.inclusion(probe) {
            if known {
                assert_eq!(Some(proof), inclusion_proof(&leaves, probe as usize));
            }
        }
        let _ = view.consistency(probe + 1);
        let _ = view.find(&identity(&log_entry(index)));
        for entry in view.entries(probe..probe.saturating_add(4)) {
            let _ = entry;
        }
    }
    if let Ok(Some(state)) = TreeState::read(&store) {
        let _ = Frontier::load(&store, state.size);
    }
    Ok(())
}

fn pack_record(out: &mut Vec<u8>, bound: bool, head: [u8; 2], path: &[u8], body: &[u8], raw: u32) {
    let start = out.len();
    out.extend_from_slice(&head);
    out.extend_from_slice(&(path.len() as u16).to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&raw.to_be_bytes());
    out.extend_from_slice(path);
    out.extend_from_slice(body);
    let mut hasher = Sha256::new();
    if bound {
        hasher.update((start as u64).to_be_bytes());
    }
    hasher.update(&out[start..]);
    out.extend_from_slice(&hasher.finalize());
}

/// The pack file the pack target opens for `data`.
///
/// At most `MAX_PACK` bytes of `data` are read.
/// The first byte modulo 4 picks the format, and a missing byte reads as 0.
/// Format 3 copies the unread tail unchanged.
/// Formats 0, 1 and 2 frame the remaining bytes as records with valid
/// digests, so the scan reads past the digest check.
#[must_use]
pub fn pack_file(data: &[u8]) -> Vec<u8> {
    let mut fields = Fields::new(&data[..data.len().min(MAX_PACK)]);
    let format = fields.byte() % 4;
    let (magic, bound) = match format {
        0 => (PACK_MAGIC_V3, true),
        1 => (PACK_MAGIC, false),
        2 => (PACK_MAGIC_V1, false),
        _ => return fields.data.to_vec(),
    };
    let mut out = magic.to_vec();
    while !fields.data.is_empty() {
        let kind = fields.byte() % 6;
        let codec = fields.byte() % 3;
        let path_len = usize::from(fields.byte() % 16);
        let path = fields.take(path_len);
        let body_len = usize::from(fields.byte());
        let body = fields.take(body_len);
        let raw = if codec == 0 {
            body.len() as u32
        } else {
            body.len() as u32 * u32::from(kind % 4)
        };
        pack_record(&mut out, bound, [kind, codec], path, body, raw);
    }
    out
}

/// Pack files opened inside a temporary directory.
pub fn pack(data: &[u8]) {
    run_case("pack", data, check_pack);
}

fn check_pack(data: &[u8]) -> Check {
    let dir = tempfile::tempdir().map_err(|e| format!("create pack directory: {e}"))?;
    let path = dir.path().join(PACK_NAME);
    std::fs::write(&path, pack_file(data)).map_err(|e| format!("write {PACK_NAME}: {e}"))?;
    let Ok(mut store) = PackStore::open(&path) else {
        return Ok(());
    };
    store.set_read_retry(Duration::ZERO);
    let Ok(paths) = store.list("") else {
        return Ok(());
    };
    let mut live = Vec::new();
    let mut intact = true;
    for name in &paths {
        match store.get(name) {
            Ok(Some(bytes)) => live.push((name.clone(), bytes)),
            Ok(None) => {}
            Err(_) => intact = false,
        }
    }
    let _ = store.live_bytes();
    if intact && store.compact().is_ok() {
        assert_eq!(store.list("").ok().as_ref(), Some(&paths));
        for (name, bytes) in &live {
            assert_eq!(store.get(name).ok().flatten().as_ref(), Some(bytes));
        }
    }
    drop(store);
    Ok(())
}

fn no_log_keys() -> Keys {
    Arc::new(|_: &[u8]| Vec::new())
}

fn manifest_entry(lo: u64, hi: u64, keys: (&[u8], &[u8]), run: &[u8], data_root: &Hash) -> Vec<u8> {
    let mut out = MANIFEST_MAGIC.to_vec();
    out.extend_from_slice(&lo.to_be_bytes());
    out.extend_from_slice(&hi.to_be_bytes());
    for key in [keys.0, keys.1] {
        out.extend_from_slice(&(key.len() as u16).to_be_bytes());
        out.extend_from_slice(key);
    }
    out.extend_from_slice(&identity(run));
    out.extend_from_slice(&(hi + 1).to_be_bytes());
    out.extend_from_slice(data_root);
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

fn reencode(logged: &Logged) -> Vec<u8> {
    let mut out = MANIFEST_MAGIC.to_vec();
    out.extend_from_slice(&logged.run.entries.start().to_be_bytes());
    out.extend_from_slice(&logged.run.entries.end().to_be_bytes());
    for key in [&logged.run.key_lo, &logged.run.key_hi] {
        out.extend_from_slice(&(key.len() as u16).to_be_bytes());
        out.extend_from_slice(key);
    }
    out.extend_from_slice(&logged.run.run_hash);
    out.extend_from_slice(&logged.data_size.to_be_bytes());
    out.extend_from_slice(&logged.data_root);
    out.extend_from_slice(&(logged.replaced.len() as u32).to_be_bytes());
    for index in &logged.replaced {
        out.extend_from_slice(&index.to_be_bytes());
    }
    out
}

fn check_located(view: &Index<&MemoryStore>, found: &[Located], top: &str) -> Check {
    for hit in found {
        for proof in std::iter::once(&hit.entry).chain(hit.run.as_ref()) {
            assert_eq!(proof.tree_size, view.size());
            let entry = view
                .reader()
                .get(proof.index)?
                .ok_or_else(|| format!("missing located entry {}", proof.index))?;
            assert!(verify_inclusion(
                &leaf_hash(&entry),
                proof.index as usize,
                proof.tree_size as usize,
                &proof.path,
                top,
            ));
        }
    }
    Ok(())
}

/// A v2 run over entries 0 to 2 with the keys `a`, `ab` and `z`.
fn sample_run() -> Vec<u8> {
    let mut out = RUN_MAGIC.to_vec();
    out.extend_from_slice(&0u64.to_be_bytes());
    out.extend_from_slice(&2u64.to_be_bytes());
    out.extend_from_slice(&[3, 0, 1, b'a', 0, 1, 1, b'b', 1, 0, 1, b'z', 2]);
    let keys: [&[u8]; 3] = [b"a", b"ab", b"z"];
    let filter = Bloom::build(&keys, BITS_PER_KEY).to_bytes();
    out.push(filter.len() as u8);
    out.extend_from_slice(&filter);
    out
}

/// Logs a manifest for `run` over three entries and looks keys up through
/// it. Returns whether the lookups accepted the run.
fn lookup_run(run: &[u8], keys: (&[u8], &[u8])) -> Check<bool> {
    let store = MemoryStore::new();
    let mut writer = Writer::open(store.clone(), no_keys())?;
    writer.append_batch((0..3).map(log_entry))?;
    let data_root = writer.root();
    writer.append(&manifest_entry(0, 2, keys, run, &data_root))?;
    let (size, top) = (writer.size(), writer.root());
    drop(writer);
    let path = format!("runs/{:020}-{:020}", 0, 2);
    store.put(&path, run)?;
    let view = Index::at(&store, size, top, no_log_keys())?;
    assert_eq!(view.live_runs().len(), 1);
    let top_hex = hex(&top);
    let found = view.find(keys.0);
    let ranged = view.range(keys.0..=keys.1);
    for hits in [&found, &ranged].into_iter().flatten() {
        check_located(&view, hits, &top_hex)?;
    }
    Ok(found.is_ok() && ranged.is_ok())
}

/// Logged run manifests and run files, read through the index.
pub fn runs(data: &[u8]) {
    run_case("runs", data, check_runs);
}

fn check_runs(data: &[u8]) -> Check {
    for shared in [false, true] {
        if let Ok(logged) = Logged::decode(data, u64::MAX, shared) {
            assert_eq!(reencode(&logged), data);
            assert!(*logged.run.entries.end() < logged.data_size);
        }
    }

    let run = &data[..data.len().min(MAX_RUN)];
    let known = [RUN_MAGIC, RUN_MAGIC_V1, RUN_MAGIC_V3]
        .iter()
        .any(|magic| run.starts_with(magic));
    if known {
        lookup_run(run, (b"", b""))?;
    } else {
        assert!(!lookup_run(run, (b"", b""))?);
        let mut changed = sample_run();
        for pair in run.chunks_exact(2).take(8) {
            let slot = usize::from(pair[0]) % changed.len();
            changed[slot] ^= pair[1];
        }
        lookup_run(&changed, (b"a", b"z"))?;
    }

    let store = MemoryStore::new();
    let mut log = Store::open(store.clone(), no_log_keys())?;
    log.append_batch((0..1 + data.len() % 8).map(log_entry))?;
    log.seal()?;
    let entry = log_entry(0);
    let found = log.find(&identity(&entry))?;
    assert_eq!(found.len(), 1);
    assert!(found[0].run.is_some());
    let view = log.index()?;
    check_located(&view, &found, &hex(&log.root()))?;
    Ok(())
}

/// Ledger records, sealed lines, signed heads and ledger proofs.
pub fn ledger(data: &[u8]) {
    run_case("ledger", data, check_ledger);
}

fn check_ledger(data: &[u8]) -> Check {
    let text = text_of(data);
    if let Ok(parsed) = ledger::parse_line::<Value>(&text, 0) {
        let whole: Value = serde_json::from_str(&text)?;
        let again = ledger::seal(&whole, 0)?;
        assert_eq!(again.line, parsed.line);
        assert_eq!(again.id, parsed.id);
    }
    let signing = key(3);
    let trusted = signing.verifying_key();
    if let Ok(head) = serde_json::from_slice::<SignedHead>(data) {
        if head.check(&trusted).is_ok() {
            assert_eq!(head.domain, ledger::DOMAIN);
        }
    }

    let fallback = serde_json::json!({ "bytes": hex(&data[..data.len().min(64)]) });
    let record = match serde_json::from_slice::<Value>(data) {
        Ok(value) => {
            if let Ok(canonical) = ledger::canonical(&value) {
                let reread: Value = serde_json::from_str(&canonical)?;
                assert_eq!(ledger::canonical(&reread).ok(), Some(canonical));
            }
            value
        }
        Err(_) => fallback.clone(),
    };
    let fits = ledger::seal(&record, 0).is_ok_and(|line| line.line.len() <= 8192);
    let record = if fits && record.get("index").is_none() && record.get("id").is_none() {
        record
    } else {
        fallback
    };

    let mut book = Ledger::open(MemoryStore::new(), no_log_keys())?;
    let count = 1 + data.len() % 4;
    let mut lines = Vec::new();
    let mut earlier = book.sign(&signing, "t0")?;
    for i in 0..count {
        let line = book.append(&record)?;
        let parsed = ledger::parse_line::<Value>(&line.line, i as u64)?;
        assert_eq!(parsed.id, line.id);
        lines.push(leaf_hash(line.line.as_bytes()));
        if i == 0 {
            earlier = book.sign(&signing, "t1")?;
        }
    }
    let later = book.sign(&signing, "t2")?;
    book.verify(&later, &trusted)?;
    let at = data.len() % count;
    let proof = book.inclusion(at as u64, &later, &trusted)?;
    assert!(verify_inclusion(&lines[at], at, count, &proof, &later.root));
    let proof = book.consistency(&earlier, &later, &trusted)?;
    assert!(verify_consistency(
        earlier.size,
        &earlier.root,
        later.size,
        &later.root,
        &proof
    ));

    let mut changed = later.clone();
    changed.size += 1;
    assert!(book.verify(&changed, &trusted).is_err());
    let wider = SignedHead::sign(count + 1, &later.root, &signing, "t3");
    assert!(book.verify(&wider, &trusted).is_err());
    assert!(book.inclusion(count as u64, &later, &trusted).is_err());
    Ok(())
}

/// Sidecar changes, sidecar paths and the selections over them.
pub fn sidecar(data: &[u8]) {
    run_case("sidecar", data, check_sidecar);
}

fn check_sidecar(data: &[u8]) -> Check {
    let text = text_of(data);
    if check_sidecar_path(&text).is_ok() {
        assert!(text
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != ".."));
    }
    let (dir, rest) = text.split_once('/').unwrap_or((text.as_str(), ""));
    for path in [text.as_str(), rest] {
        assert_eq!(is_below(path, dir), path.starts_with(&format!("{dir}/")));
    }
    let rows: BTreeMap<String, usize> = text
        .split('\n')
        .take(16)
        .enumerate()
        .map(|(i, row)| (row.to_string(), i))
        .collect();
    let selected = under_dir(rows.clone(), dir);
    let expected: Vec<&String> = rows.keys().filter(|row| is_below(row, dir)).collect();
    assert_eq!(selected.keys().collect::<Vec<_>>(), expected);
    let n = u64::from(data.first().copied().unwrap_or(0));
    let kept = last_entries(data, n);
    assert_eq!(kept.len() as u64, n.min(data.len() as u64));
    assert_eq!(kept, &data[data.len() - kept.len()..]);

    let keys = sidecar_keys();
    let derived = keys(data);
    let change = serde_json::from_slice::<Change>(data).ok();
    assert_eq!(derived.is_empty(), change.is_none());

    let store = MemoryStore::new();
    let mut log = Store::open(store.clone(), sidecar_keys())?;
    let entry = &data[..data.len().min(4096)];
    if log.append(entry).is_err() {
        return Ok(());
    }
    let _ = log.seal();
    drop(log);
    let Ok(mut side) = rfc9162_log::Sidecar::open(store) else {
        return Ok(());
    };
    if let Ok(found) = side.change(0) {
        assert_eq!(found, serde_json::from_slice::<Change>(entry).ok());
    }
    let _ = side.tree_at(side.size());
    let _ = side.under("");
    if let Some(change) = &change {
        let _ = side.history(&change.path);
        let _ = side.checkpoints(&change.path);
        if let Some(blob) = &change.blob {
            let _ = side.blob(blob);
        }
    }

    let leaves = leaves_of(4, data);
    let first = signer()?.sign(&Checkpoint::new(ORIGIN, 2, root(&leaves[..2])));
    let second = signer()?.sign(&Checkpoint::new(ORIGIN, 4, root(&leaves)));
    let trusted = [signer()?.verifier()];
    let proof = consistency_proof(&leaves, 2).ok_or("missing proof for the two entry prefix")?;
    if side
        .include_checkpoint("fuzz-child", &first, &trusted, &[], BTreeMap::new())
        .is_ok()
    {
        assert!(side
            .include_checkpoint("fuzz-child", &second, &trusted, &[], BTreeMap::new())
            .is_err());
        assert!(side
            .include_checkpoint("fuzz-child", &second, &trusted, &proof, BTreeMap::new())
            .is_ok());
    }
    Ok(())
}

/// The mutation count `replay` runs.
///
/// The count comes from `limit_from` applied to `RFC9162_FUZZ_LIMIT`.
/// An unset or non-Unicode variable is an absent setting.
/// `limit_from` trims the setting and parses it as a `usize`.
/// An absent, empty or unparsable setting, zero, or a value above
/// `MAX_LIMIT` gives `DEFAULT_LIMIT`.
#[must_use]
pub fn fuzz_limit() -> usize {
    limit_from(std::env::var("RFC9162_FUZZ_LIMIT").ok().as_deref())
}

/// The mutation count a setting of `RFC9162_FUZZ_LIMIT` gives.
///
/// The setting is trimmed, then parsed as a `usize`.
/// Surrounding whitespace, a leading plus and leading zeros still parse, so
/// `" 7 "`, `"+7"` and `"007"` are 7.
/// A value from 1 to `MAX_LIMIT` is kept.
/// An absent setting, an empty setting, a setting that does not parse,
/// zero, or a value above `MAX_LIMIT` gives `DEFAULT_LIMIT`.
#[must_use]
pub fn limit_from(setting: Option<&str>) -> usize {
    setting
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|limit| (1..=MAX_LIMIT).contains(limit))
        .unwrap_or(DEFAULT_LIMIT)
}

/// The cargo-fuzz run count when `RFC9162_FUZZ_LIMIT` is absent.
pub const FUZZ_RUNS: usize = 1_000;

/// The cargo-fuzz run count.
///
/// An absent setting uses `FUZZ_RUNS`.
/// The text must be decimal digits from 1 to `MAX_LIMIT`, with no sign and
/// no surrounding space.
/// Leading zeros still parse.
/// Any other text is refused, including `" 7 "` and `"+7"`.
/// `limit_from` reads the same variable for the replay.
/// It trims the setting, accepts a leading plus, and returns
/// `DEFAULT_LIMIT` for an absent, empty, unparsable, zero or too-large
/// setting.
#[must_use]
pub fn run_limit(setting: Option<&str>) -> Option<usize> {
    let Some(setting) = setting else {
        return Some(FUZZ_RUNS);
    };
    if setting.is_empty() || !setting.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let Ok(value) = setting.parse() else {
        return None;
    };
    (1..=MAX_LIMIT).contains(&value).then_some(value)
}

/// Writes each target's seeds as `seed-<index>` under `root/<target>`.
///
/// libFuzzer reads that directory as its starting corpus.
pub fn write_seeds(root: &std::path::Path) -> std::io::Result<()> {
    for target in TARGETS {
        let dir = root.join(target.name);
        std::fs::create_dir_all(&dir).map_err(|error| {
            std::io::Error::new(error.kind(), format!("{}: {error}", dir.display()))
        })?;
        for (index, seed) in target.corpus.iter().enumerate() {
            let path = dir.join(format!("seed-{index}"));
            std::fs::write(&path, seed).map_err(|error| {
                std::io::Error::new(error.kind(), format!("{}: {error}", path.display()))
            })?;
        }
    }
    Ok(())
}

/// A xorshift64* generator.
pub struct Rng(u64);

impl Rng {
    /// A generator that starts from `seed`, or from `SEED` when `seed` is zero.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self(if seed == 0 { SEED } else { seed })
    }

    /// The next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() % bound as u64) as usize
        }
    }
}

const INTERESTING: &[u8] = b"\0\n\r\t '\"\\/.,:=[]{}()%+-#@<>";

/// One deterministic mutation of the part of `input` that `bounded` keeps.
pub fn mutate(input: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = bounded(input).to_vec();
    let edits = 1 + rng.below(8);
    for _ in 0..edits {
        match rng.below(5) {
            0 if !out.is_empty() => {
                let at = rng.below(out.len());
                out[at] ^= 1 << rng.below(8);
            }
            1 if !out.is_empty() => {
                let at = rng.below(out.len());
                out[at] = INTERESTING[rng.below(INTERESTING.len())];
            }
            2 if out.len() < MAX_INPUT => {
                let at = rng.below(out.len() + 1);
                out.insert(at, INTERESTING[rng.below(INTERESTING.len())]);
            }
            3 if !out.is_empty() => {
                let at = rng.below(out.len());
                out.remove(at);
            }
            _ => {
                let at = rng.below(out.len() + 1);
                out.truncate(at);
            }
        }
    }
    out
}

/// The inputs `replay` feeds one target.
///
/// The prefix is the corpus, in order, followed by the empty input.
/// The mutations follow that prefix.
/// The mutation count is `limit` capped at `MAX_LIMIT`.
/// Each mutation starts from one entry of the prefix.
/// The bases cycle through the corpus and then the empty input.
/// A mutation is not a base for a later mutation.
#[must_use]
pub fn inputs(target: &Target, limit: usize) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = target.corpus.iter().map(|entry| entry.to_vec()).collect();
    out.push(Vec::new());
    let mut rng = Rng::new(SEED);
    let seeds = out.len();
    for step in 0..limit.min(MAX_LIMIT) {
        let base = out[step % seeds].clone();
        out.push(mutate(&base, &mut rng));
    }
    out
}

/// Run `target` on `inputs(target, limit)` and return how many inputs ran.
pub fn replay(target: &Target, limit: usize) -> usize {
    let inputs = inputs(target, limit);
    for input in &inputs {
        (target.run)(input);
    }
    inputs.len()
}
