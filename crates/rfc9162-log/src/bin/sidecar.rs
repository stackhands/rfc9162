//! `rfc9162-sidecar`: the sidecar from a shell. The sidecar of a project at
//! `DIR` is the pack at `DIR/.sidecar/pack`. Writers take the pack lock.
//! Commands that check a saved proof or statement work without a pack.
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
//! rfc9162-sidecar verify-proof --proof FILE --trusted KEYLINE... [--blob-file FILE] [--receipt FILE]
//! rfc9162-sidecar issue-receipt --proof FILE --trusted KEYLINE... --key KEY.pem --receipt FILE [--blob-file FILE]
//! rfc9162-sidecar provenance-slsa --dir DIR --path PATH --key KEY.pem --origin ORIGIN --builder-id URI [--build-type URI] [--subject-file FILE] [--source-file FILE --build-receipt FILE [--run-summary FILE]] [--out FILE]
//! rfc9162-sidecar verify-scitt --receipt FILE --trusted KEYLINE... [--payload-file FILE] [--leaf-file FILE] [--root HEX] [--artifact FILE [--source-file FILE --build-receipt FILE] [--proof FILE]]
//! rfc9162-sidecar cache-admit --dir DIR --cache-kind KIND --cache-key KEY --artifact FILE --builder-id URI --key KEY.pem --origin ORIGIN [--source-file FILE --build-receipt FILE] [--out FILE]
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
use rfc9162_log::provenance::receipt::Inclusion;
use rfc9162_log::{
    provenance::{
        issue_scitt_receipt, verify_scitt_receipt, CacheAdmissionRecord, CacheKind,
        InTotoStatement, MerkleInclusionProof, OciDescriptor, ProvenanceBundle,
        SlsaBuildDefinition, SlsaBuildMetadata, SlsaBuilder, SlsaProvenanceV1, SlsaRunDetails,
        Subject, MEDIA_TYPE_INTOTO_JSON,
    },
    sidecar::{check_sidecar_path, last_entries, sidecar_keys, under_dir},
    store::{tiles_keys, Index, MANIFEST_MAGIC},
    Change, Op, Sidecar,
};
use rfc9162_tiles::{
    checkpoint, log::TreeState, Checkpoint, Note, PackStore, Reader, Signer, TileStore, Verifier,
};

#[path = "sidecar/build_files.rs"]
mod build_files;

use build_files::{file_digest, BuildFiles, CheckBuild};

const SIDECAR_DIR: &str = ".sidecar";

struct Args {
    dir: PathBuf,
    command: Command,
    out: Option<PathBuf>,
    skip: Vec<String>,
    meta: BTreeMap<String, String>,
}

/// Issuing an inclusion receipt is separate from ordinary proof verification.
enum Receipt {
    None,
    Verify(PathBuf),
    Issue { key: PathBuf, destination: PathBuf },
}

impl Receipt {
    fn check(&self, signed: &[&Verifier], inclusion: &Inclusion<'_>) -> Result<(), String> {
        let mut signers = signed
            .iter()
            .filter(|v| v.name() == inclusion.checkpoint.origin)
            .map(|v| v.verifying_key());
        match self {
            Self::None => Ok(()),
            Self::Verify(file) => {
                let bytes = std::fs::read(file)
                    .map_err(|e| format!("verify-proof: read receipt {}: {e}", file.display()))?;
                if signers.any(|key| inclusion.verify(&bytes, key).is_ok()) {
                    Ok(())
                } else {
                    Err("verify-proof: no signed checkpoint key verifies this receipt".into())
                }
            }
            Self::Issue { key, destination } => {
                let pem = std::fs::read_to_string(key)
                    .map_err(|e| format!("issue-receipt: read signing key: {e}"))?;
                let signer = SigningKey::from_pkcs8_pem(&pem)
                    .map_err(|e| format!("issue-receipt: signing key: {e}"))?;
                if !signers.any(|k| k == &signer.verifying_key()) {
                    return Err("issue-receipt: key did not sign the trusted checkpoint".into());
                }
                let bytes = inclusion
                    .issue(&signer)
                    .map_err(|e| format!("issue-receipt: {e}"))?;
                let mut file = std::fs::File::create_new(destination)
                    .map_err(|e| format!("issue-receipt: create {}: {e}", destination.display()))?;
                file.write_all(&bytes)
                    .and_then(|()| file.sync_all())
                    .map_err(|e| format!("issue-receipt: write {}: {e}", destination.display()))
            }
        }
    }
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
        receipt: Receipt,
    },
    ProvenanceSlsa {
        path: String,
        key: PathBuf,
        origin: String,
        builder_id: String,
        build_type: String,
        subject_file: Option<PathBuf>,
        files: Option<BuildFiles>,
    },
    VerifyScitt {
        receipt: PathBuf,
        trusted: Vec<Verifier>,
        payload_file: Option<PathBuf>,
        leaf_file: Option<PathBuf>,
        root: Option<[u8; 32]>,
        check: Option<CheckBuild>,
    },
    CacheAdmit {
        cache_kind: CacheKind,
        cache_key: String,
        artifact: PathBuf,
        files: Option<BuildFiles>,
        builder_id: String,
        key: PathBuf,
        origin: String,
    },
}

fn usage(what: &str) -> ExitCode {
    eprintln!("rfc9162-sidecar: {what}");
    eprintln!(
        "usage: rfc9162-sidecar COMMAND --dir DIR [...]; commands: init sync snapshot history tree diff blob include verify prove verify-proof issue-receipt provenance-slsa verify-scitt cache-admit"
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
    let mut builder_id = None;
    let mut build_type = None;
    let mut subject_file = None;
    let mut receipt = None;
    let mut payload_file = None;
    let mut leaf_file = None;
    let mut root_hex = None;
    let mut cache_kind = None;
    let mut cache_key = None;
    let mut artifact = None;
    let mut source_file = None;
    let mut build_receipt = None;
    let mut run_summary = None;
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
            "--proof"
                if proof.is_none()
                    && matches!(
                        name.as_str(),
                        "include" | "verify-proof" | "issue-receipt" | "verify-scitt"
                    ) =>
            {
                proof = Some(PathBuf::from(value("--proof")?))
            }
            "--blob-file"
                if blob_file.is_none()
                    && matches!(name.as_str(), "verify-proof" | "issue-receipt") =>
            {
                blob_file = Some(PathBuf::from(value("--blob-file")?))
            }
            "--since" => since = Some(PathBuf::from(value("--since")?)),
            "--builder-id" => builder_id = Some(value("--builder-id")?),
            "--build-type" => build_type = Some(value("--build-type")?),
            "--subject-file" => subject_file = Some(PathBuf::from(value("--subject-file")?)),
            "--receipt"
                if receipt.is_none()
                    && matches!(
                        name.as_str(),
                        "verify-proof" | "issue-receipt" | "verify-scitt"
                    ) =>
            {
                receipt = Some(PathBuf::from(value("--receipt")?))
            }
            "--payload-file" => payload_file = Some(PathBuf::from(value("--payload-file")?)),
            "--leaf-file" => leaf_file = Some(PathBuf::from(value("--leaf-file")?)),
            "--root" => root_hex = Some(value("--root")?),
            "--cache-kind" => cache_kind = Some(value("--cache-kind")?),
            "--cache-key" => cache_key = Some(value("--cache-key")?),
            "--artifact"
                if matches!(name.as_str(), "cache-admit" | "verify-scitt")
                    && artifact.is_none() =>
            {
                artifact = Some(PathBuf::from(value("--artifact")?));
            }
            "--source-file" if source_file.is_none() => {
                source_file = Some(PathBuf::from(value("--source-file")?))
            }
            "--build-receipt" if build_receipt.is_none() => {
                build_receipt = Some(PathBuf::from(value("--build-receipt")?))
            }
            "--run-summary" if name == "provenance-slsa" && run_summary.is_none() => {
                run_summary = Some(PathBuf::from(value("--run-summary")?))
            }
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
    let files = match (source_file, build_receipt) {
        (None, None) if run_summary.is_none() => None,
        (Some(source), Some(receipt)) if matches!(name.as_str(), "cache-admit" | "provenance-slsa" | "verify-scitt") => {
            Some(BuildFiles { source, receipt, run: run_summary })
        }
        (None, None) => return Err(format!("{name}: --run-summary needs --source-file and --build-receipt")),
        _ => return Err(format!("{name}: --source-file and --build-receipt must form a pair on a build, admission or verification")),
    };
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
        "verify-proof" | "issue-receipt" => {
            no_extra(&name, &rest)?;
            let receipt = if name == "issue-receipt" {
                Receipt::Issue {
                    key: key.ok_or("--key KEY.pem is needed")?,
                    destination: receipt.ok_or("--receipt FILE is needed")?,
                }
            } else {
                if key.is_some() {
                    return Err("verify-proof accepts public keys through --trusted".into());
                }
                receipt.map_or(Receipt::None, Receipt::Verify)
            };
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
                receipt,
            }
        }
        "provenance-slsa" => {
            no_extra("provenance-slsa", &rest)?;
            Command::ProvenanceSlsa {
                path: verify_path.ok_or("--path PATH is needed")?,
                key: key.ok_or("--key KEY.pem is needed")?,
                origin: origin.ok_or("--origin ORIGIN is needed")?,
                builder_id: builder_id.ok_or("--builder-id URI is needed")?,
                build_type: build_type
                    .unwrap_or_else(|| "https://stackhands.dev/slurm-build/v1".to_string()),
                subject_file,
                files,
            }
        }
        "verify-scitt" => {
            no_extra("verify-scitt", &rest)?;
            let receipt = receipt.ok_or("--receipt FILE is needed")?;
            if trusted.is_empty() {
                return Err("--trusted KEYLINE is needed at least once".to_string());
            }
            let trusted = trusted
                .iter()
                .map(|line| Verifier::parse(line).map_err(|e| format!("--trusted {line:?}: {e}")))
                .collect::<Result<Vec<_>, _>>()?;
            let root = match root_hex {
                Some(h) => Some(
                    rfc9162::from_hex(&h)
                        .ok_or_else(|| format!("--root {h:?} is not a 32-byte hex hash"))?,
                ),
                None => None,
            };
            let check = match artifact {
                Some(artifact) => Some(CheckBuild {
                    artifact,
                    files,
                    proof,
                }),
                None if files.is_none() && proof.is_none() => None,
                None => {
                    return Err("verify-scitt needs --artifact FILE to check build files".into())
                }
            };
            Command::VerifyScitt {
                check,
                receipt,
                trusted,
                payload_file,
                leaf_file,
                root,
            }
        }
        "cache-admit" => {
            no_extra("cache-admit", &rest)?;
            let kind_str = cache_kind.ok_or("--cache-kind KIND is needed")?;
            let cache_kind = CacheKind::parse(&kind_str).map_err(|e| e.to_string())?;
            Command::CacheAdmit {
                cache_kind,
                cache_key: cache_key.ok_or("--cache-key KEY is needed")?,
                artifact: artifact.ok_or("--artifact FILE is needed")?,
                files,
                builder_id: builder_id.ok_or("--builder-id URI is needed")?,
                key: key.ok_or("--key KEY.pem is needed")?,
                origin: origin.ok_or("--origin ORIGIN is needed")?,
            }
        }
        other => return Err(format!("unknown command {other}")),
    };
    let dir = match &command {
        Command::VerifyProof { .. } | Command::VerifyScitt { .. } => dir.unwrap_or_default(),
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
            receipt,
        } => {
            let result = verify_proof(proof, trusted, blob_file.as_deref(), receipt)?;
            return writeln!(
                out,
                "verified proof {} index {} size {} root {} by {} trusted key(s)",
                result.change.path,
                result.inclusion.leaf_index,
                result.inclusion.tree_size,
                rfc9162::hex(&result.inclusion.root),
                result.signers,
            )
            .map_err(|e| format!("stdout: {e}"));
        }
        Command::ProvenanceSlsa {
            path,
            key,
            origin,
            builder_id,
            build_type,
            subject_file,
            files,
        } => {
            return provenance_slsa(
                dir,
                path,
                key,
                origin,
                builder_id,
                build_type,
                subject_file.as_deref(),
                files.as_ref(),
                args.out.as_deref(),
                &mut out,
            );
        }
        Command::VerifyScitt {
            receipt,
            trusted,
            payload_file,
            leaf_file,
            root,
            check,
        } => {
            return verify_scitt_cmd(
                receipt,
                trusted,
                payload_file.as_deref(),
                leaf_file.as_deref(),
                root.as_ref(),
                check.as_ref(),
                &mut out,
            );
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
        Command::CacheAdmit {
            cache_kind,
            cache_key,
            artifact,
            files,
            builder_id,
            key,
            origin,
        } => {
            cache_admit(
                dir,
                &mut sidecar,
                *cache_kind,
                cache_key,
                artifact,
                files.as_ref(),
                builder_id,
                key,
                origin,
                args.out.as_deref(),
                &mut out,
            )?;
        }
        Command::Verify { .. }
        | Command::Prove { .. }
        | Command::VerifyProof { .. }
        | Command::ProvenanceSlsa { .. }
        | Command::VerifyScitt { .. }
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

struct CheckedProof {
    origin: String,
    change: Change,
    inclusion: MerkleInclusionProof,
    signers: usize,
}

fn verify_proof(
    proof: &Path,
    trusted: &[Verifier],
    blob_file: Option<&Path>,
    receipt: &Receipt,
) -> Result<CheckedProof, String> {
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
        let (hex, _) = file_digest(file).map_err(|e| format!("verify-proof: {e}"))?;
        if hex != blob {
            return Err(format!(
                "verify-proof: {} sha256 {hex} does not match blob {blob}",
                file.display()
            ));
        }
    }
    receipt.check(
        &signed,
        &Inclusion {
            checkpoint: &checkpoint,
            entry: entry.as_bytes(),
            index,
            path: &path_hashes,
        },
    )?;
    Ok(CheckedProof {
        change,
        origin,
        inclusion: MerkleInclusionProof {
            tree_size: size,
            leaf_index: index,
            path: path_hashes,
            root: checkpoint.root,
        },
        signers: signed.len(),
    })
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

#[allow(clippy::too_many_arguments)]
fn provenance_slsa(
    dir: &Path,
    path: &str,
    key_path: &Path,
    origin: &str,
    builder_id: &str,
    build_type: &str,
    subject_file: Option<&Path>,
    files: Option<&BuildFiles>,
    out_path: Option<&Path>,
    out: &mut impl Write,
) -> Result<(), String> {
    let store = open_read(dir)?;
    let checkpoint_bytes = store
        .get("checkpoint")
        .map_err(|e| format!("provenance-slsa: read checkpoint: {e}"))?
        .ok_or_else(|| "provenance-slsa: no signed checkpoint in sidecar pack".to_string())?;
    let checkpoint_text = String::from_utf8(checkpoint_bytes)
        .map_err(|_| "provenance-slsa: checkpoint is not UTF-8".to_string())?;
    let note = Note::parse(&checkpoint_text).map_err(|e| format!("provenance-slsa: note: {e}"))?;
    let checkpoint =
        Checkpoint::parse(&note.text).map_err(|e| format!("provenance-slsa: checkpoint: {e}"))?;
    let index_view = Index::at(&store, checkpoint.size, checkpoint.root, sidecar_keys())
        .map_err(|e| format!("provenance-slsa: index: {e}"))?;
    let key = format!("path={path}");
    let hits = logged_hits(&index_view, key.as_bytes())
        .map_err(|e| format!("provenance-slsa: find {path}: {e}"))?;
    let index = hits
        .iter()
        .copied()
        .filter(|i| *i < checkpoint.size)
        .max()
        .ok_or_else(|| {
            format!(
                "provenance-slsa: no entry for {path} at checkpoint size {}",
                checkpoint.size
            )
        })?;
    let reader = index_view.reader();
    let entry_bytes = reader
        .get(index)
        .map_err(|e| format!("provenance-slsa: read {index}: {e}"))?
        .ok_or_else(|| format!("provenance-slsa: entry {index} missing"))?;
    let change: Change = serde_json::from_slice(&entry_bytes)
        .map_err(|_| format!("provenance-slsa: entry {index} is not a sidecar change"))?;
    let inclusion_path = reader
        .inclusion(index)
        .map_err(|e| format!("provenance-slsa: inclusion {index}: {e}"))?
        .ok_or_else(|| format!("provenance-slsa: missing inclusion proof for {index}"))?;

    let (subject_name, subject_hex, subject_size) = if let Some(file) = subject_file {
        let (digest, size) = file_digest(file).map_err(|e| format!("provenance-slsa: {e}"))?;
        (path.to_string(), digest, size)
    } else if let Some(blob) = &change.blob {
        (path.to_string(), blob.clone(), change.size.unwrap_or(0))
    } else {
        let digest: [u8; 32] = Sha256::digest(&entry_bytes).into();
        (
            path.to_string(),
            rfc9162::hex(&digest),
            entry_bytes.len() as u64,
        )
    };

    let mut external_parameters = BTreeMap::new();
    external_parameters.insert("path".into(), serde_json::Value::String(path.to_string()));
    external_parameters.insert(
        "origin".into(),
        serde_json::Value::String(origin.to_string()),
    );
    let mut internal_parameters = BTreeMap::new();
    internal_parameters.insert("logIndex".into(), serde_json::json!(index));
    internal_parameters.insert("treeSize".into(), serde_json::json!(checkpoint.size));
    internal_parameters.insert(
        "rootSha256".into(),
        serde_json::Value::String(rfc9162::hex(&checkpoint.root)),
    );

    let mut predicate = SlsaProvenanceV1 {
        build_definition: SlsaBuildDefinition {
            build_type: build_type.to_string(),
            external_parameters,
            internal_parameters,
            resolved_dependencies: Vec::new(),
        },
        run_details: SlsaRunDetails {
            builder: SlsaBuilder {
                id: builder_id.to_string(),
                version: BTreeMap::new(),
            },
            metadata: SlsaBuildMetadata {
                invocation_id: format!("{origin}#{index}"),
                started_on: None,
                finished_on: None,
            },
            byproducts: Vec::new(),
        },
    };
    if let Some(files) = files {
        files.measure()?.attach(&mut predicate);
    }
    let statement = InTotoStatement::slsa_v1(
        vec![Subject::sha256(&subject_name, &subject_hex)],
        predicate,
    )
    .map_err(|e| format!("provenance-slsa: {e}"))?;
    let stmt_jcs = statement
        .to_jcs()
        .map_err(|e| format!("provenance-slsa: {e}"))?;

    let pem = std::fs::read_to_string(key_path)
        .map_err(|e| format!("provenance-slsa: read {}: {e}", key_path.display()))?;
    let signing = SigningKey::from_pkcs8_pem(&pem)
        .map_err(|e| format!("provenance-slsa: signing key: {e}"))?;
    let inclusion = MerkleInclusionProof {
        tree_size: checkpoint.size,
        leaf_index: index,
        path: inclusion_path,
        root: checkpoint.root,
    };
    let receipt_cbor = issue_scitt_receipt(
        &signing,
        origin,
        MEDIA_TYPE_INTOTO_JSON,
        stmt_jcs.as_bytes(),
        true,
        &inclusion,
    )
    .map_err(|e| format!("provenance-slsa: {e}"))?;

    let subject_desc = OciDescriptor {
        media_type: "application/octet-stream".into(),
        digest: format!("sha256:{subject_hex}"),
        size: subject_size,
        annotations: BTreeMap::new(),
    };
    let bundle = ProvenanceBundle::build(
        &statement,
        &receipt_cbor,
        subject_desc,
        origin,
        &inclusion,
        Some(note.to_text()),
    )
    .map_err(|e| format!("provenance-slsa: {e}"))?;
    let text = bundle
        .to_jcs()
        .map_err(|e| format!("provenance-slsa: {e}"))?;

    if let Some(file) = out_path {
        std::fs::write(file, format!("{text}\n"))
            .map_err(|e| format!("provenance-slsa: write {}: {e}", file.display()))?;
        writeln!(
            out,
            "wrote provenance bundle {} origin={} index={} size={}",
            file.display(),
            origin,
            index,
            checkpoint.size
        )
        .map_err(|e| format!("stdout: {e}"))?;
    } else {
        writeln!(out, "{text}").map_err(|e| format!("stdout: {e}"))?;
    }
    Ok(())
}

fn verify_scitt_cmd(
    receipt_path: &Path,
    trusted: &[Verifier],
    payload_file: Option<&Path>,
    leaf_file: Option<&Path>,
    expected_root: Option<&[u8; 32]>,
    check: Option<&CheckBuild>,
    out: &mut impl Write,
) -> Result<(), String> {
    let raw = std::fs::read(receipt_path)
        .map_err(|e| format!("verify-scitt: read {}: {e}", receipt_path.display()))?;
    // Accept either raw CBOR bytes or a ProvenanceBundle JSON carrying `scittReceiptCborB64`.
    let (cbor_bytes, bundle_root) = if raw.first() == Some(&b'{') {
        let bundle: ProvenanceBundle = serde_json::from_slice(&raw)
            .map_err(|e| format!("verify-scitt: parse bundle JSON: {e}"))?;
        let root = rfc9162::from_hex(&bundle.root_hex)
            .ok_or_else(|| "verify-scitt: bundle rootHex is not a 32-byte hex hash".to_string())?;
        if let Some(cli_root) = expected_root {
            if cli_root != &root {
                return Err(format!(
                    "verify-scitt: --root {} does not match bundle rootHex {}",
                    rfc9162::hex(cli_root),
                    bundle.root_hex
                ));
            }
        }
        let cbor = bundle
            .decode_scitt_cbor()
            .map_err(|e| format!("verify-scitt: {e}"))?;
        (cbor, Some(root))
    } else {
        (raw, None)
    };
    let effective_root = expected_root.or(bundle_root.as_ref());
    let detached = match payload_file {
        Some(p) => {
            Some(std::fs::read(p).map_err(|e| format!("verify-scitt: read {}: {e}", p.display()))?)
        }
        None => None,
    };
    let leaf = match leaf_file {
        Some(p) => {
            Some(std::fs::read(p).map_err(|e| format!("verify-scitt: read {}: {e}", p.display()))?)
        }
        None => None,
    };

    let mut last_err = String::from("no trusted verifier matched");
    for v in trusted {
        match verify_scitt_receipt(
            &cbor_bytes,
            v.verifying_key(),
            Some(v.name()),
            detached.as_deref(),
            effective_root,
            leaf.as_deref(),
        ) {
            Ok(verified) => {
                if let Some(check) = check {
                    let signed = verified
                        .payload
                        .as_deref()
                        .or(detached.as_deref())
                        .ok_or("verify-scitt: missing signed statement")?;
                    let logged = check
                        .proof
                        .as_deref()
                        .map(|p| verify_proof(p, std::slice::from_ref(v), None, &Receipt::None))
                        .transpose()?;
                    check
                        .verify(signed, &verified, logged.as_ref())
                        .map_err(|e| format!("verify-scitt: {e}"))?;
                }
                writeln!(
                    out,
                    "verified scitt origin={} index={} size={} root={}",
                    verified.origin,
                    verified.inclusion.leaf_index,
                    verified.inclusion.tree_size,
                    rfc9162::hex(&verified.inclusion.root)
                )
                .map_err(|e| format!("stdout: {e}"))?;
                return Ok(());
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(format!("verify-scitt: {last_err}"))
}

#[allow(clippy::too_many_arguments)]
fn cache_admit(
    dir: &Path,
    sidecar: &mut Sidecar<&PackStore>,
    cache_kind: CacheKind,
    cache_key: &str,
    artifact: &Path,
    files: Option<&BuildFiles>,
    builder_id: &str,
    key_path: &Path,
    origin: &str,
    out_path: Option<&Path>,
    out: &mut impl Write,
) -> Result<(), String> {
    let (artifact_hex, artifact_size) =
        file_digest(artifact).map_err(|e| format!("cache-admit: {e}"))?;
    let evidence = files.map(BuildFiles::measure).transpose()?;
    let record = CacheAdmissionRecord {
        cache_kind,
        cache_key: cache_key.to_string(),
        artifact_sha256: artifact_hex.clone(),
        artifact_size,
        builder_id: builder_id.to_string(),
        source_digest: evidence.as_ref().map(|e| e.source.clone()),
        receipt_sha256: evidence.map(|e| e.receipt),
        admitted_at: format!(
            "{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        ),
    };
    let statement =
        InTotoStatement::cache_admission(vec![Subject::sha256(cache_key, &artifact_hex)], &record)
            .map_err(|e| format!("cache-admit: {e}"))?;
    let stmt_jcs = statement
        .to_jcs()
        .map_err(|e| format!("cache-admit: {e}"))?;

    let rel_path = build_files::admission_path(cache_key);
    let full_path = dir.join(&rel_path);
    if let Some(parent) = full_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("cache-admit: create_dir_all: {e}"))?;
    }
    std::fs::write(&full_path, stmt_jcs.as_bytes())
        .map_err(|e| format!("cache-admit: write {}: {e}", full_path.display()))?;

    let mut meta = BTreeMap::new();
    meta.insert("cache_key".into(), cache_key.to_string());
    meta.insert("artifact_sha256".into(), artifact_hex.clone());
    sidecar
        .sync_dir(dir, &[SIDECAR_DIR], &meta)
        .map_err(|e| format!("cache-admit: sync: {e}"))?;

    let pem = std::fs::read_to_string(key_path)
        .map_err(|e| format!("cache-admit: read {}: {e}", key_path.display()))?;
    let signing =
        SigningKey::from_pkcs8_pem(&pem).map_err(|e| format!("cache-admit: signing key: {e}"))?;
    let signer = Signer::new(origin, signing.clone()).map_err(|e| format!("cache-admit: {e}"))?;
    let note = sidecar
        .snapshot(&signer, origin)
        .map_err(|e| format!("cache-admit: snapshot: {e}"))?;
    let checkpoint =
        Checkpoint::parse(&note.text).map_err(|e| format!("cache-admit: checkpoint: {e}"))?;

    let store = open_read(dir)?;
    let index_view = Index::at(&store, checkpoint.size, checkpoint.root, sidecar_keys())
        .map_err(|e| format!("cache-admit: index: {e}"))?;
    let hits = logged_hits(&index_view, format!("path={rel_path}").as_bytes())
        .map_err(|e| format!("cache-admit: find: {e}"))?;
    let index = hits
        .iter()
        .copied()
        .filter(|i| *i < checkpoint.size)
        .max()
        .ok_or_else(|| "cache-admit: admitted entry missing from index".to_string())?;
    let inclusion_path = index_view
        .reader()
        .inclusion(index)
        .map_err(|e| format!("cache-admit: inclusion: {e}"))?
        .ok_or_else(|| "cache-admit: missing inclusion proof".to_string())?;

    let inclusion = MerkleInclusionProof {
        tree_size: checkpoint.size,
        leaf_index: index,
        path: inclusion_path,
        root: checkpoint.root,
    };
    let receipt_cbor = issue_scitt_receipt(
        &signing,
        origin,
        MEDIA_TYPE_INTOTO_JSON,
        stmt_jcs.as_bytes(),
        true,
        &inclusion,
    )
    .map_err(|e| format!("cache-admit: {e}"))?;
    let subject_desc = OciDescriptor {
        media_type: "application/octet-stream".into(),
        digest: format!("sha256:{artifact_hex}"),
        size: artifact_size,
        annotations: BTreeMap::new(),
    };
    let bundle = ProvenanceBundle::build(
        &statement,
        &receipt_cbor,
        subject_desc,
        origin,
        &inclusion,
        Some(note.to_text()),
    )
    .map_err(|e| format!("cache-admit: {e}"))?;
    let bundle_text = bundle.to_jcs().map_err(|e| format!("cache-admit: {e}"))?;

    if let Some(file) = out_path {
        std::fs::write(file, format!("{bundle_text}\n"))
            .map_err(|e| format!("cache-admit: write {}: {e}", file.display()))?;
    }
    writeln!(
        out,
        "admitted cache_key={} sha256={} index={} size={} root={}",
        cache_key,
        artifact_hex,
        index,
        checkpoint.size,
        rfc9162::hex(&checkpoint.root)
    )
    .map_err(|e| format!("stdout: {e}"))?;
    Ok(())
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
