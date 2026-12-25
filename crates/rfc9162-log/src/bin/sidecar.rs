//! `rfc9162-sidecar`: the sidecar from a shell. The sidecar of a project at
//! `DIR` is the pack at `DIR/.sidecar/pack`; every command opens it, takes
//! the writer lock for the moment it runs, and prints one line per thing.
//!
//! ```text
//! rfc9162-sidecar init    --dir DIR
//! rfc9162-sidecar sync    --dir DIR [--skip NAME]... [--meta K=V]...
//! rfc9162-sidecar snapshot --dir DIR --key KEY.pem --origin ORIGIN
//! rfc9162-sidecar history --dir DIR PATH [--last N]
//! rfc9162-sidecar tree    --dir DIR [SIZE] [--under DIRPATH]
//! rfc9162-sidecar diff    --dir DIR FROM TO
//! rfc9162-sidecar blob    --dir DIR HEX [--out FILE]
//! rfc9162-sidecar include --dir DIR PATH --note FILE --trusted KEYLINE... [--proof FILE] [--meta K=V]...
//! rfc9162-sidecar verify  --dir DIR --trusted KEYLINE... [--path REL_PATH] [--since NOTE_FILE]
//! rfc9162-sidecar prove   --dir DIR --path PATH [--index N]
//! rfc9162-sidecar verify-proof --proof FILE --trusted KEYLINE... [--blob-file FILE]
//! ```
//!
//! Status 0 is done, 2 is a command line this binary does not take, 1 is a
//! store or a proof that did not answer. The command line is checked before
//! the pack is opened, so one it does not take leaves nothing at `DIR`.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use sha2::{Digest, Sha256};

use ed25519_dalek::pkcs8::DecodePrivateKey;
use ed25519_dalek::SigningKey;
use rfc9162_log::{
    sidecar::{check_sidecar_path, last_entries, sidecar_keys, under_dir},
    store::{tiles_keys, Index, MANIFEST_MAGIC},
    Change, Op, Sidecar,
};
use rfc9162_tiles::{
    checkpoint, log::TreeState, Checkpoint, Note, PackStore, Reader, Signer, TileStore, Verifier,
};

const SIDECAR_DIR: &str = ".sidecar";

struct Args {
    dir: PathBuf,
    command: Command,
    out: Option<PathBuf>,
    skip: Vec<String>,
    meta: BTreeMap<String, String>,
}

/// A command with the arguments it takes, each checked.
enum Command {
    Init,
    Sync,
    Snapshot {
        key: PathBuf,
        origin: String,
    },
    History {
        path: String,
        last: Option<u64>,
    },
    Tree {
        size: Option<u64>,
        under: Option<String>,
    },
    Diff {
        from: u64,
        to: u64,
    },
    Blob {
        hex: String,
    },
    Include {
        path: String,
        note: PathBuf,
        trusted: Vec<Verifier>,
        proof: Option<PathBuf>,
    },
    Verify {
        trusted: Vec<Verifier>,
        path: Option<String>,
        since: Option<PathBuf>,
    },
    Prove {
        path: String,
        index: Option<u64>,
    },
    VerifyProof {
        proof: PathBuf,
        trusted: Vec<Verifier>,
        blob_file: Option<PathBuf>,
    },
}

fn usage(what: &str) -> ExitCode {
    eprintln!("rfc9162-sidecar: {what}");
    eprintln!(
        "usage: rfc9162-sidecar COMMAND --dir DIR [...]; commands: init sync snapshot history tree diff blob include verify prove verify-proof"
    );
    ExitCode::from(2)
}

fn parse(argv: Vec<String>) -> Result<Args, String> {
    let mut it = argv.into_iter();
    let name = it.next().ok_or("a command is needed")?;
    let (
        mut dir,
        mut key,
        mut origin,
        mut note,
        mut out,
        mut verify_path,
        mut index,
        mut proof,
        mut blob_file,
    ) = (None, None, None, None, None, None, None, None, None);
    let (mut skip, mut trusted, mut meta, mut rest) =
        (Vec::new(), Vec::new(), BTreeMap::new(), Vec::new());
    let mut since = None;
    let mut last = None;
    let mut under = None;
    while let Some(arg) = it.next() {
        let mut value = |flag: &str| it.next().ok_or(format!("{flag} needs a value"));
        match arg.as_str() {
            "--dir" => dir = Some(PathBuf::from(value("--dir")?)),
            "--last" if name == "history" => last = Some(value("--last")?),
            "--under" if name == "tree" => under = Some(value("--under")?),
            "--key" => key = Some(PathBuf::from(value("--key")?)),
            "--origin" => origin = Some(value("--origin")?),
            "--note" => note = Some(PathBuf::from(value("--note")?)),
            "--out" => out = Some(PathBuf::from(value("--out")?)),
            "--path" => verify_path = Some(value("--path")?),
            "--index" => index = Some(value("--index")?),
            "--proof" => proof = Some(PathBuf::from(value("--proof")?)),
            "--blob-file" => blob_file = Some(PathBuf::from(value("--blob-file")?)),
            "--since" => since = Some(PathBuf::from(value("--since")?)),
            "--skip" => skip.push(value("--skip")?),
            "--trusted" => trusted.push(value("--trusted")?),
            "--meta" => {
                let pair = value("--meta")?;
                let (k, v) = pair
                    .split_once('=')
                    .ok_or(format!("--meta {pair:?} is not K=V"))?;
                meta.insert(k.to_string(), v.to_string());
            }
            other if other.starts_with("--") => return Err(format!("unknown flag {other}")),
            _ => rest.push(arg),
        }
    }
    let number = |what: &str, text: &str| {
        text.parse::<u64>()
            .map_err(|_| format!("{what} {text:?} is not a number"))
    };
    let no_extra = |what: &str, items: &[String]| -> Result<(), String> {
        if items.is_empty() {
            Ok(())
        } else {
            Err(format!("{what} takes no extra argument {:?}", items[0]))
        }
    };
    let command = match name.as_str() {
        "init" => {
            no_extra("init", &rest)?;
            Command::Init
        }
        "sync" => {
            no_extra("sync", &rest)?;
            Command::Sync
        }
        "snapshot" => {
            no_extra("snapshot", &rest)?;
            Command::Snapshot {
                key: key.ok_or("--key KEY.pem is needed")?,
                origin: origin.ok_or("--origin ORIGIN is needed")?,
            }
        }
        "history" => {
            if rest.len() > 1 {
                return Err(format!("history takes one PATH, got extra {:?}", rest[1]));
            }
            Command::History {
                path: rest.first().cloned().ok_or("history needs a PATH")?,
                last: last.map(|text| number("--last", &text)).transpose()?,
            }
        }
        "tree" => {
            if rest.len() > 1 {
                return Err(format!(
                    "tree takes at most one SIZE, got extra {:?}",
                    rest[1]
                ));
            }
            if let Some(dirpath) = &under {
                check_sidecar_path(dirpath).map_err(|_| {
                    format!(
                        "--under {dirpath:?} is not a sidecar path: relative, with no empty, dot or dot-dot component and no trailing slash"
                    )
                })?;
            }
            Command::Tree {
                size: rest.first().map(|t| number("SIZE", t)).transpose()?,
                under,
            }
        }
        "diff" => match rest.as_slice() {
            [from, to] => Command::Diff {
                from: number("FROM", from)?,
                to: number("TO", to)?,
            },
            _ => return Err("diff needs exactly FROM TO".to_string()),
        },
        "blob" => {
            if rest.len() > 1 {
                return Err(format!("blob takes one HEX, got extra {:?}", rest[1]));
            }
            Command::Blob {
                hex: rest.first().cloned().ok_or("blob needs HEX")?,
            }
        }
        "include" => {
            if rest.len() > 1 {
                return Err(format!("include takes one PATH, got extra {:?}", rest[1]));
            }
            let path = rest.first().cloned().ok_or("include needs a PATH")?;
            let note = note.ok_or("--note FILE is needed")?;
            if trusted.is_empty() {
                return Err("--trusted KEYLINE is needed at least once".to_string());
            }
            let trusted = trusted
                .iter()
                .map(|line| Verifier::parse(line).map_err(|e| format!("--trusted {line:?}: {e}")))
                .collect::<Result<Vec<_>, _>>()?;
            Command::Include {
                path,
                note,
                trusted,
                proof,
            }
        }
        "verify" => {
            no_extra("verify", &rest)?;
            if trusted.is_empty() {
                return Err("--trusted KEYLINE is needed at least once".to_string());
            }
            let trusted = trusted
                .iter()
                .map(|line| Verifier::parse(line).map_err(|e| format!("--trusted {line:?}: {e}")))
                .collect::<Result<Vec<_>, _>>()?;
            Command::Verify {
                trusted,
                path: verify_path,
                since,
            }
        }
        "prove" => {
            let path = if let Some(p) = verify_path {
                no_extra("prove", &rest)?;
                p
            } else {
                if rest.len() > 1 {
                    return Err(format!("prove takes one PATH, got extra {:?}", rest[1]));
                }
                rest.first().cloned().ok_or("prove needs --path PATH")?
            };
            Command::Prove {
                path,
                index: index.as_deref().map(|t| number("INDEX", t)).transpose()?,
            }
        }
        "verify-proof" => {
            no_extra("verify-proof", &rest)?;
            let proof = proof.ok_or("--proof FILE is needed")?;
            if trusted.is_empty() {
                return Err("--trusted KEYLINE is needed at least once".to_string());
            }
            let trusted = trusted
                .iter()
                .map(|line| Verifier::parse(line).map_err(|e| format!("--trusted {line:?}: {e}")))
                .collect::<Result<Vec<_>, _>>()?;
            Command::VerifyProof {
                proof,
                trusted,
                blob_file,
            }
        }
        other => return Err(format!("unknown command {other}")),
    };
    let dir = match &command {
        Command::VerifyProof { .. } => dir.unwrap_or_default(),
        _ => dir.ok_or("--dir DIR is needed")?,
    };
    Ok(Args {
        dir,
        command,
        out,
        skip,
        meta,
    })
}

fn open(dir: &Path) -> Result<PackStore, String> {
    let pack = dir.join(SIDECAR_DIR).join("pack");
    PackStore::open(&pack).map_err(|e| format!("open {}: {e}", pack.display()))
}

fn open_read(dir: &Path) -> Result<PackStore, String> {
    let pack = dir.join(SIDECAR_DIR).join("pack");
    PackStore::open_read(&pack).map_err(|e| format!("open {}: {e}", pack.display()))
}

fn decode_change(bytes: &[u8]) -> Option<Change> {
    if bytes.starts_with(MANIFEST_MAGIC) {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

fn history_change(index_view: &Index<&PackStore>, index: u64) -> Result<Change, String> {
    let bytes = index_view
        .reader()
        .get(index)
        .map_err(|e| format!("history: read {index}: {e}"))?
        .ok_or_else(|| format!("history: entry {index} missing"))?;
    decode_change(&bytes).ok_or_else(|| format!("history: entry {index} is not a change"))
}

const MAX_WALK: u64 = 1_000_000;

/// Consistency hashes for `include`, one lower-case hex line each.
fn read_consistency_proof(path: &Path) -> Result<Vec<[u8; 32]>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("include: read {}: {e}", path.display()))?;
    if text.len() > 1 << 20 {
        return Err(format!("include: {} exceeds 1 MiB", path.display()));
    }
    let mut proof = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        if proof.len() == 64 {
            return Err("include: a consistency proof has at most 64 hashes".to_string());
        }
        proof.push(
            rfc9162::from_hex(line)
                .ok_or_else(|| format!("include: proof hash {line:?} is not 32 bytes"))?,
        );
    }
    Ok(proof)
}

fn read_diff(store: &PackStore, from: u64, to: Option<u64>) -> Result<Vec<(u64, Change)>, String> {
    let Some(state) = TreeState::read(store).map_err(|e| format!("read tree state: {e}"))? else {
        return Ok(Vec::new());
    };
    let end = to.map_or(state.size, |t| t.min(state.size));
    if from >= end {
        return Ok(Vec::new());
    }
    if end - from > MAX_WALK {
        return Err(format!("range {from}..{end} exceeds {MAX_WALK}"));
    }
    let keys = sidecar_keys();
    let reader = Reader::at(store, state.size, state.root, tiles_keys(&keys))
        .map_err(|e| format!("open reader: {e}"))?;
    let mut out = Vec::new();
    for index in from..end {
        let bytes = reader
            .get(index)
            .map_err(|e| format!("read entry {index}: {e}"))?
            .ok_or_else(|| format!("missing entry {index}"))?;
        if bytes.starts_with(MANIFEST_MAGIC) {
            continue;
        }
        let change = serde_json::from_slice(&bytes)
            .map_err(|_| format!("entry {index} is not a sidecar change"))?;
        out.push((index, change));
    }
    Ok(out)
}

/// Log indices of the entries carrying `key`, ascending, found through the
/// runs the log records as entries of its own. The tree the checkpoint signs
/// covers those runs, and a run withheld or cut short is an error, so the
/// answer is every entry or none: the tile sidecars and their manifest, which
/// no checkpoint signs, cannot hide a later entry behind an earlier one.
fn logged_hits(index: &Index<&PackStore>, key: &[u8]) -> Result<Vec<u64>, rfc9162_log::Error> {
    let mut hits: Vec<u64> = index
        .find(key)?
        .into_iter()
        .map(|located| located.entry.index)
        .collect();
    hits.sort_unstable();
    hits.dedup();
    Ok(hits)
}

/// Refuses a checkpoint whose origin is not the name of a trusted key that
/// signed it. A signature line names its key, and the name is not part of
/// the signed text: when one key signs two logs, the checkpoint of one
/// relabelled with the other's key name still verifies, and only the origin
/// line, which is signed, says which log it is. `snapshot` signs under the
/// origin as the key name, so its checkpoints always pass.
fn signed_for_origin(signed: &[&Verifier], origin: &str) -> Result<(), String> {
    if signed.iter().any(|key| key.name() == origin) {
        Ok(())
    } else {
        Err(format!(
            "checkpoint is for {origin}, and no trusted key of that name signed it"
        ))
    }
}

fn run(args: &Args) -> Result<(), String> {
    let dir = args.dir.as_path();
    let out = io::stdout();
    let mut out = out.lock();
    match &args.command {
        Command::Verify {
            trusted,
            path,
            since,
        } => {
            return verify(dir, trusted, path.as_deref(), since.as_deref(), &mut out);
        }
        Command::Prove { path, index } => return prove(dir, path, *index, &mut out),
        Command::VerifyProof {
            proof,
            trusted,
            blob_file,
        } => {
            return verify_proof(proof, trusted, blob_file.as_deref(), &mut out);
        }
        Command::History { path, last } => {
            let store = open_read(dir)?;
            let Some(state) =
                TreeState::read(&store).map_err(|e| format!("history: tree state: {e}"))?
            else {
                return Ok(());
            };
            let index_view = Index::at(&store, state.size, state.root, sidecar_keys())
                .map_err(|e| format!("history: index: {e}"))?;
            let key = format!("path={path}").into_bytes();
            let located = index_view
                .find(&key)
                .map_err(|e| format!("history: find: {e}"))?;
            if let Some(n) = *last {
                let mut indexes = Vec::with_capacity(located.len());
                for item in located {
                    indexes.push(item.entry.index);
                }
                // Log index is the age of a change.
                indexes.sort_unstable();
                for index in last_entries(&indexes, n) {
                    let change = history_change(&index_view, *index)?;
                    writeln!(out, "{}", describe(*index, &change))
                        .map_err(|e| format!("stdout: {e}"))?;
                }
            } else {
                for item in located {
                    let index = item.entry.index;
                    let change = history_change(&index_view, index)?;
                    writeln!(out, "{}", describe(index, &change))
                        .map_err(|e| format!("stdout: {e}"))?;
                }
            }
            return Ok(());
        }
        Command::Tree { size, under } => {
            let store = open_read(dir)?;
            let mut tree: BTreeMap<String, (u64, Change)> = BTreeMap::new();
            for (index, change) in read_diff(&store, 0, *size)? {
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
            let tree = match under {
                Some(dirpath) => under_dir(tree, dirpath),
                None => tree,
            };
            for (path, (index, change)) in tree {
                writeln!(
                    out,
                    "{path}\t{index}\t{}\t{}",
                    change.blob.as_deref().unwrap_or("-"),
                    change.size.unwrap_or(0)
                )
                .map_err(|e| format!("stdout: {e}"))?;
            }
            return Ok(());
        }
        Command::Diff { from, to } => {
            let store = open_read(dir)?;
            for (index, change) in read_diff(&store, *from, Some(*to))? {
                writeln!(out, "{}", describe(index, &change))
                    .map_err(|e| format!("stdout: {e}"))?;
            }
            return Ok(());
        }
        Command::Blob { hex } => {
            let store = open_read(dir)?;
            let bytes = store
                .get(&format!("blob/{hex}"))
                .map_err(|e| format!("blob: {e}"))?
                .ok_or(format!("no blob {hex}"))?;
            // The name is the content hash. Bytes that do not hash to it are
            // not the blob, whatever the store says, and are not handed out.
            let digest: [u8; 32] = Sha256::digest(&bytes).into();
            let got = rfc9162::hex(&digest);
            if got != *hex {
                return Err(format!("blob: the bytes stored for {hex} hash to {got}"));
            }
            match &args.out {
                Some(file) => std::fs::write(file, &bytes)
                    .map_err(|e| format!("write {}: {e}", file.display()))?,
                None => out.write_all(&bytes).map_err(|e| format!("stdout: {e}"))?,
            }
            return Ok(());
        }
        _ => {}
    }
    let store = open(dir)?;
    let mut sidecar = Sidecar::open(&store).map_err(|e| format!("sidecar: {e}"))?;
    match &args.command {
        Command::Init => {
            writeln!(
                out,
                "sidecar at {} size {}",
                dir.join(SIDECAR_DIR).display(),
                sidecar.size()
            )
            .map_err(|e| format!("stdout: {e}"))?;
        }
        Command::Sync => {
            let mut skip: Vec<&str> = vec![SIDECAR_DIR];
            skip.extend(args.skip.iter().map(String::as_str));
            let synced = sidecar
                .sync_dir(dir, &skip, &args.meta)
                .map_err(|e| format!("sync: {e}"))?;
            for path in &synced.added {
                writeln!(out, "added {path}").map_err(|e| format!("stdout: {e}"))?;
            }
            for path in &synced.changed {
                writeln!(out, "changed {path}").map_err(|e| format!("stdout: {e}"))?;
            }
            for path in &synced.deleted {
                writeln!(out, "deleted {path}").map_err(|e| format!("stdout: {e}"))?;
            }
            writeln!(
                out,
                "synced: {} added, {} changed, {} deleted, {} unchanged; entries {}..{}; size {}",
                synced.added.len(),
                synced.changed.len(),
                synced.deleted.len(),
                synced.unchanged,
                synced.entries.start,
                synced.entries.end,
                sidecar.size()
            )
            .map_err(|e| format!("stdout: {e}"))?;
        }
        Command::Snapshot { key, origin } => {
            let pem = std::fs::read_to_string(key)
                .map_err(|e| format!("read signing key {}: {e}", key.display()))?;
            let signing = SigningKey::from_pkcs8_pem(&pem)
                .map_err(|e| format!("read signing key {}: {e}", key.display()))?;
            let signer = Signer::new(origin, signing).map_err(|e| format!("signer: {e}"))?;
            let note = sidecar
                .snapshot(&signer, origin)
                .map_err(|e| format!("snapshot: {e}"))?;
            let checkpoint =
                Checkpoint::parse(&note.text).map_err(|e| format!("checkpoint: {e}"))?;
            writeln!(
                out,
                "snapshot {} size {} root {}",
                checkpoint.origin,
                checkpoint.size,
                rfc9162::hex(&checkpoint.root)
            )
            .map_err(|e| format!("stdout: {e}"))?;
        }
        Command::Include {
            path,
            note: note_path,
            trusted,
            proof,
        } => {
            let mut text = String::new();
            std::fs::File::open(note_path)
                .and_then(|mut f| f.read_to_string(&mut text))
                .map_err(|e| format!("read {}: {e}", note_path.display()))?;
            let note = Note::parse(&text).map_err(|e| format!("note: {e}"))?;
            // The same rule verify applies: the child's origin is the name
            // of a trusted key that signed it, so one key shared by two
            // child logs cannot pass one's checkpoint off as the other's.
            let signed = checkpoint::verify(&note, trusted).map_err(|e| format!("include: {e}"))?;
            let child =
                Checkpoint::parse(&note.text).map_err(|e| format!("include: checkpoint: {e}"))?;
            signed_for_origin(&signed, &child.origin).map_err(|e| format!("include: {e}"))?;
            let proof_hashes = match proof {
                Some(file) => read_consistency_proof(file)?,
                None => Vec::new(),
            };
            let index = sidecar
                .include_checkpoint(path, &note, trusted, &proof_hashes, args.meta.clone())
                .map_err(|e| format!("include: {e}"))?;
            writeln!(out, "included {path} at {index}").map_err(|e| format!("stdout: {e}"))?;
        }
        Command::Verify { .. }
        | Command::Prove { .. }
        | Command::VerifyProof { .. }
        | Command::History { .. }
        | Command::Tree { .. }
        | Command::Diff { .. }
        | Command::Blob { .. } => {
            unreachable!("read-only commands return early")
        }
    }
    Ok(())
}

fn prove(dir: &Path, path: &str, index: Option<u64>, out: &mut impl Write) -> Result<(), String> {
    let store = open_read(dir)?;
    let checkpoint_bytes = store
        .get("checkpoint")
        .map_err(|e| format!("prove: read checkpoint: {e}"))?
        .ok_or("prove: no signed checkpoint in sidecar pack".to_string())?;
    let checkpoint_text = String::from_utf8(checkpoint_bytes)
        .map_err(|_| "prove: checkpoint is not UTF-8".to_string())?;
    let note = Note::parse(&checkpoint_text).map_err(|e| format!("prove: note: {e}"))?;
    let checkpoint =
        Checkpoint::parse(&note.text).map_err(|e| format!("prove: checkpoint: {e}"))?;
    let index_view = Index::at(&store, checkpoint.size, checkpoint.root, sidecar_keys())
        .map_err(|e| format!("prove: find {path}: {e}"))?;
    let reader = index_view.reader();
    let key = format!("path={path}");
    let hits =
        logged_hits(&index_view, key.as_bytes()).map_err(|e| format!("prove: find {path}: {e}"))?;
    let index = match index {
        Some(index) => {
            if !hits.contains(&index) {
                return Err(format!("prove: index {index} is not an entry for {path}"));
            }
            if index >= checkpoint.size {
                return Err(format!(
                    "prove: index {index} is outside checkpoint size {}",
                    checkpoint.size
                ));
            }
            index
        }
        None => hits
            .iter()
            .copied()
            .filter(|index| *index < checkpoint.size)
            .max()
            .ok_or(format!(
                "prove: no entry for {path} at checkpoint size {}",
                checkpoint.size
            ))?,
    };
    let bytes = reader
        .get(index)
        .map_err(|e| format!("prove: read entry {index}: {e}"))?
        .ok_or(format!("prove: no entry at index {index}"))?;
    let change: Change = serde_json::from_slice(&bytes)
        .map_err(|_| format!("prove: entry {index} is not a sidecar change"))?;
    if change.path != path {
        return Err(format!(
            "prove: entry {index} records {}, not {path}",
            change.path
        ));
    }
    let inclusion = reader
        .inclusion(index)
        .map_err(|e| format!("prove: inclusion {index}: {e}"))?
        .ok_or(format!("prove: no inclusion proof for index {index}"))?;
    let entry =
        String::from_utf8(bytes).map_err(|_| format!("prove: entry {index} is not UTF-8"))?;
    let mut obj = serde_json::Map::new();
    if let Some(blob) = &change.blob {
        obj.insert("blob".into(), serde_json::Value::String(blob.clone()));
    }
    obj.insert(
        "checkpoint".into(),
        serde_json::Value::String(note.to_text()),
    );
    obj.insert("entry".into(), serde_json::Value::String(entry));
    obj.insert(
        "inclusion".into(),
        serde_json::Value::Array(
            inclusion
                .iter()
                .map(|hash| serde_json::Value::String(rfc9162::hex(hash)))
                .collect(),
        ),
    );
    obj.insert("index".into(), serde_json::json!(index));
    obj.insert(
        "op".into(),
        serde_json::Value::String(
            match change.op {
                Op::Put => "put",
                Op::Delete => "delete",
                Op::Checkpoint => "checkpoint",
            }
            .to_string(),
        ),
    );
    obj.insert(
        "origin".into(),
        serde_json::Value::String(checkpoint.origin),
    );
    obj.insert("path".into(), serde_json::Value::String(change.path));
    obj.insert(
        "root".into(),
        serde_json::Value::String(rfc9162::hex(&checkpoint.root)),
    );
    obj.insert("size".into(), serde_json::json!(checkpoint.size));
    let text = serde_json::to_string_pretty(&serde_json::Value::Object(obj))
        .map_err(|e| format!("prove: {e}"))?;
    writeln!(out, "{text}").map_err(|e| format!("stdout: {e}"))?;
    Ok(())
}

fn verify_proof(
    proof: &Path,
    trusted: &[Verifier],
    blob_file: Option<&Path>,
    out: &mut impl Write,
) -> Result<(), String> {
    let text = std::fs::read_to_string(proof)
        .map_err(|e| format!("verify-proof: read {}: {e}", proof.display()))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("verify-proof: {e}"))?;
    let field = |name: &str| {
        value
            .get(name)
            .and_then(|item| item.as_str())
            .map(str::to_string)
            .ok_or(format!("verify-proof: {name} must be a string"))
    };
    let checkpoint_text = field("checkpoint")?;
    let entry = field("entry")?;
    let origin = field("origin")?;
    let path = field("path")?;
    let root = field("root")?;
    let op = field("op")?;
    let number = |name: &str| {
        value
            .get(name)
            .and_then(serde_json::Value::as_u64)
            .ok_or(format!("verify-proof: {name} must be a number"))
    };
    let index = number("index")?;
    let size = number("size")?;
    let note = Note::parse(&checkpoint_text).map_err(|e| format!("verify-proof: note: {e}"))?;
    let signed =
        checkpoint::verify(&note, trusted).map_err(|e| format!("verify-proof: checkpoint: {e}"))?;
    let checkpoint =
        Checkpoint::parse(&note.text).map_err(|e| format!("verify-proof: checkpoint: {e}"))?;
    signed_for_origin(&signed, &checkpoint.origin).map_err(|e| format!("verify-proof: {e}"))?;
    let root_hex = rfc9162::hex(&checkpoint.root);
    if origin != checkpoint.origin || size != checkpoint.size || root != root_hex {
        return Err(
            "verify-proof: origin, size or root does not match the checkpoint note".to_string(),
        );
    }
    let inclusion = value
        .get("inclusion")
        .and_then(serde_json::Value::as_array)
        .ok_or("verify-proof: inclusion must be an array")?;
    let mut path_hashes = Vec::with_capacity(inclusion.len());
    for hash in inclusion {
        let text = hash
            .as_str()
            .ok_or("verify-proof: an inclusion hash must be a string")?;
        path_hashes.push(rfc9162::from_hex(text).ok_or(format!(
            "verify-proof: inclusion hash {text:?} is not 32 bytes"
        ))?);
    }
    // The proof functions count in usize. A size or index that does not fit
    // is refused; cut to the platform's width it would name another tree.
    let width = |n: u64| {
        usize::try_from(n)
            .map_err(|_| format!("verify-proof: {n} does not fit a tree size on this platform"))
    };
    let proves = rfc9162::verify_inclusion(
        &rfc9162::leaf_hash(entry.as_bytes()),
        width(index)?,
        width(size)?,
        &path_hashes,
        &root_hex,
    );
    if !proves {
        return Err(format!(
            "verify-proof: inclusion for {path} at index {index} does not verify against checkpoint root"
        ));
    }
    let change: Change = serde_json::from_slice(entry.as_bytes())
        .map_err(|_| "verify-proof: entry is not a sidecar change".to_string())?;
    if change.path != path {
        return Err(format!(
            "verify-proof: entry records {}, not {path}",
            change.path
        ));
    }
    let recorded = match change.op {
        Op::Put => "put",
        Op::Delete => "delete",
        Op::Checkpoint => "checkpoint",
    };
    if op != recorded {
        return Err(format!("verify-proof: entry op is {recorded}, not {op}"));
    }
    if let Some(blob) = value.get("blob").and_then(serde_json::Value::as_str) {
        if change.blob.as_deref() != Some(blob) {
            return Err("verify-proof: entry blob does not match the proof".to_string());
        }
    } else if change.blob.is_some() {
        return Err("verify-proof: entry names a blob the proof omits".to_string());
    }
    if let Some(file) = blob_file {
        let blob = value
            .get("blob")
            .and_then(serde_json::Value::as_str)
            .ok_or("verify-proof: --blob-file needs a blob in the proof")?;
        let bytes = std::fs::read(file)
            .map_err(|e| format!("verify-proof: read {}: {e}", file.display()))?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let hex = rfc9162::hex(&digest);
        if hex != blob {
            return Err(format!(
                "verify-proof: {} sha256 {hex} does not match blob {blob}",
                file.display()
            ));
        }
    }
    writeln!(
        out,
        "verified proof {path} index {index} size {size} root {root_hex} by {} trusted key(s)",
        signed.len()
    )
    .map_err(|e| format!("stdout: {e}"))?;
    Ok(())
}

/// Checks that `later`, the pack's checkpoint, extends `earlier`, one the
/// caller saw before: the same root at the same size, or a larger tree the
/// pack's tiles prove consistent with it. A smaller tree is a log rolled
/// back to an older signed head, which a signature check alone accepts.
fn extends(store: &PackStore, earlier: &Checkpoint, later: &Checkpoint) -> Result<(), String> {
    let refused = |why: &str| {
        format!(
            "verify: the pack's checkpoint of size {} does not extend the --since checkpoint of size {}: {why}",
            later.size, earlier.size
        )
    };
    if earlier.size > later.size {
        return Err(refused("the log is shorter than a checkpoint already seen"));
    }
    if earlier.size == later.size {
        return if earlier.root == later.root {
            Ok(())
        } else {
            Err(refused("two roots at one size"))
        };
    }
    if earlier.size == 0 {
        return if earlier.root == rfc9162::root(&[]) {
            Ok(())
        } else {
            Err(refused("the --since root is not the empty tree's"))
        };
    }
    let keys = sidecar_keys();
    let reader = Reader::at(store, later.size, later.root, tiles_keys(&keys))
        .map_err(|e| format!("verify: open reader at checkpoint: {e}"))?;
    let proof = reader
        .consistency(earlier.size)
        .map_err(|e| format!("verify: consistency from size {}: {e}", earlier.size))?
        .ok_or_else(|| refused("the pack has no consistency proof"))?;
    let width = |n: u64| {
        usize::try_from(n).map_err(|_| format!("verify: tree size {n} does not fit this platform"))
    };
    if rfc9162::verify_consistency(
        width(earlier.size)?,
        &rfc9162::hex(&earlier.root),
        width(later.size)?,
        &rfc9162::hex(&later.root),
        &proof,
    ) {
        Ok(())
    } else {
        Err(refused("the consistency proof does not verify"))
    }
}

fn verify(
    dir: &Path,
    trusted: &[Verifier],
    path: Option<&str>,
    since: Option<&Path>,
    out: &mut impl Write,
) -> Result<(), String> {
    let store = open_read(dir)?;
    let checkpoint_bytes = store
        .get("checkpoint")
        .map_err(|e| format!("verify: read checkpoint: {e}"))?
        .ok_or("verify: no signed checkpoint in sidecar pack".to_string())?;
    let checkpoint_text = String::from_utf8(checkpoint_bytes)
        .map_err(|_| "verify: checkpoint is not UTF-8".to_string())?;
    let note = Note::parse(&checkpoint_text).map_err(|e| format!("verify: note: {e}"))?;
    let signed = checkpoint::verify(&note, trusted).map_err(|e| format!("verify: {e}"))?;
    let checkpoint =
        Checkpoint::parse(&note.text).map_err(|e| format!("verify: checkpoint: {e}"))?;
    signed_for_origin(&signed, &checkpoint.origin).map_err(|e| format!("verify: {e}"))?;
    let root_hex = rfc9162::hex(&checkpoint.root);
    // Nothing is printed until every check asked for has passed: a run that
    // fails leaves no "verified" line on stdout for a caller to read.
    let mut lines = vec![format!(
        "verified checkpoint {} size {} root {} by {} trusted key(s)",
        checkpoint.origin,
        checkpoint.size,
        root_hex,
        signed.len()
    )];

    if let Some(file) = since {
        let text = std::fs::read_to_string(file)
            .map_err(|e| format!("verify: read {}: {e}", file.display()))?;
        let earlier_note = Note::parse(&text).map_err(|e| format!("verify: --since note: {e}"))?;
        let earlier_signed = checkpoint::verify(&earlier_note, trusted)
            .map_err(|e| format!("verify: --since: {e}"))?;
        let earlier = Checkpoint::parse(&earlier_note.text)
            .map_err(|e| format!("verify: --since checkpoint: {e}"))?;
        signed_for_origin(&earlier_signed, &earlier.origin)
            .map_err(|e| format!("verify: --since: {e}"))?;
        if earlier.origin != checkpoint.origin {
            return Err(format!(
                "verify: --since is a checkpoint of {}, the pack's is of {}",
                earlier.origin, checkpoint.origin
            ));
        }
        extends(&store, &earlier, &checkpoint)?;
        lines.push(format!(
            "verified extension of size {} root {}",
            earlier.size,
            rfc9162::hex(&earlier.root)
        ));
    }

    if let Some(path) = path {
        let index_view = Index::at(&store, checkpoint.size, checkpoint.root, sidecar_keys())
            .map_err(|e| format!("verify: find {path}: {e}"))?;
        let reader = index_view.reader();
        let key = format!("path={path}");
        let hits = logged_hits(&index_view, key.as_bytes())
            .map_err(|e| format!("verify: find {path}: {e}"))?;
        let index = hits.last().copied().ok_or(format!(
            "verify: no entry for {path} at checkpoint size {}",
            checkpoint.size
        ))?;
        let bytes = reader
            .get(index)
            .map_err(|e| format!("verify: read entry {index}: {e}"))?
            .ok_or(format!("verify: no entry at index {index}"))?;
        let change: Change = serde_json::from_slice(&bytes)
            .map_err(|_| format!("verify: entry {index} is not a sidecar change"))?;
        let inclusion = reader
            .inclusion(index)
            .map_err(|e| format!("verify: inclusion {index}: {e}"))?
            .ok_or(format!("verify: no inclusion proof for index {index}"))?;
        let width = |n: u64| {
            usize::try_from(n)
                .map_err(|_| format!("verify: {n} does not fit a tree size on this platform"))
        };
        let proves = rfc9162::verify_inclusion(
            &rfc9162::leaf_hash(&bytes),
            width(index)?,
            width(checkpoint.size)?,
            &inclusion,
            &root_hex,
        );
        if !proves {
            return Err(format!(
                "verify: inclusion for {path} at index {index} does not verify against checkpoint root"
            ));
        }
        lines.push(format!(
            "verified inclusion {path} index {index} op {} steps {}",
            match change.op {
                Op::Put => "put",
                Op::Delete => "delete",
                Op::Checkpoint => "checkpoint",
            },
            inclusion.len()
        ));
    }
    for line in lines {
        writeln!(out, "{line}").map_err(|e| format!("stdout: {e}"))?;
    }
    Ok(())
}

fn describe(index: u64, change: &rfc9162_log::Change) -> String {
    let op = match change.op {
        Op::Put => "put",
        Op::Delete => "delete",
        Op::Checkpoint => "checkpoint",
    };
    let mut line = format!("{index}\t{op}\t{}", change.path);
    if let Some(blob) = &change.blob {
        line.push_str(&format!("\t{blob}"));
    }
    if let Some(size) = change.size {
        line.push_str(&format!("\t{size}"));
    }
    if let Some(origin) = &change.origin {
        line.push_str(&format!("\t{origin}"));
    }
    line
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse(argv) {
        Ok(args) => args,
        Err(what) => return usage(&what),
    };
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(what) => {
            eprintln!("rfc9162-sidecar: {what}");
            ExitCode::from(1)
        }
    }
}
