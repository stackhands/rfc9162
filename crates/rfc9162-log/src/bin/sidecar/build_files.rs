//! Relate a cache admission and a build statement by file content.
//! Local paths stay with the caller. Verification reads the signed payload.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use rfc9162_log::provenance::{
    CacheAdmissionRecord, InTotoStatement, SlsaProvenanceV1, SlsaResourceDescriptor,
    VerifiedScittReceipt, CACHE_ADMISSION_PREDICATE_V1, INTOTO_STATEMENT_V1, SLSA_PROVENANCE_V1,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::{CheckedProof, Op};

/// Bound memory use when checking a multi-gigabyte source or binary.
pub(super) fn file_digest(path: &Path) -> Result<(String, u64), String> {
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut size = 0;
    let mut block = [0; 64 * 1024];
    loop {
        match file.read(&mut block) {
            Ok(0) => break,
            Ok(n) => {
                size += n as u64;
                hasher.update(&block[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read {}: {e}", path.display())),
        }
    }
    Ok((rfc9162::hex(&hasher.finalize()), size))
}

pub(super) struct BuildFiles {
    pub source: PathBuf,
    pub receipt: PathBuf,
    /// What `bless verify RECEIPT --json` printed about that receipt.
    pub run: Option<PathBuf>,
}

impl BuildFiles {
    pub fn measure(&self) -> Result<BuildDigests, String> {
        let (source, _) = file_digest(&self.source)?;
        let (receipt, _) = file_digest(&self.receipt)?;
        let run = match &self.run {
            Some(path) => Some(Run::read(path, &receipt)?),
            None => None,
        };
        Ok(BuildDigests {
            source,
            receipt,
            run,
        })
    }
}

pub(super) struct BuildDigests {
    pub source: String,
    pub receipt: String,
    run: Option<Run>,
}

/// The run that made the output.
#[derive(Deserialize)]
struct Run {
    summary_version: u64,
    receipt_sha256: String,
    run_uuid: String,
    started_at: String,
    finished_at: String,
    exit_code: u8,
}

impl Run {
    /// Read the summary in `path`. It has to be about the receipt with the
    /// digest `receipt`, and about a run that succeeded.
    fn read(path: &Path, receipt: &str) -> Result<Self, String> {
        let shown = path.display();
        let text = std::fs::read(path).map_err(|e| format!("read {shown}: {e}"))?;
        let run: Self = serde_json::from_slice(&text).map_err(|e| format!("read {shown}: {e}"))?;
        if run.summary_version != 1 {
            return Err(format!(
                "{shown}: summary_version {} is not 1",
                run.summary_version
            ));
        }
        if run.receipt_sha256 != receipt {
            return Err(format!("{shown} is about another build receipt"));
        }
        if run.exit_code != 0 {
            return Err(format!(
                "{shown}: the build ended with exit code {}",
                run.exit_code
            ));
        }
        Ok(run)
    }
}

fn descriptor(name: &str, digest: &str) -> SlsaResourceDescriptor {
    SlsaResourceDescriptor {
        uri: None,
        name: Some(name.into()),
        digest: BTreeMap::from([("sha256".into(), digest.into())]),
        media_type: None,
    }
}

impl BuildDigests {
    pub fn attach(&self, predicate: &mut SlsaProvenanceV1) {
        predicate
            .build_definition
            .resolved_dependencies
            .push(descriptor("source", &self.source));
        predicate
            .run_details
            .byproducts
            .push(descriptor("build-receipt", &self.receipt));
        if let Some(run) = &self.run {
            let metadata = &mut predicate.run_details.metadata;
            metadata.invocation_id.clone_from(&run.run_uuid);
            metadata.started_on = Some(run.started_at.clone());
            metadata.finished_on = Some(run.finished_at.clone());
        }
    }
}

pub(super) fn admission_path(cache_key: &str) -> String {
    let safe_key: String = cache_key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("admissions/{safe_key}.intoto.json")
}

/// Check the output alone, or all three files from one build.
pub(super) struct CheckBuild {
    pub artifact: PathBuf,
    pub files: Option<BuildFiles>,
    pub proof: Option<PathBuf>,
}

impl CheckBuild {
    pub fn verify(
        &self,
        signed: &[u8],
        receipt: &VerifiedScittReceipt,
        proof: Option<&CheckedProof>,
    ) -> Result<(), String> {
        let statement: InTotoStatement =
            serde_json::from_slice(signed).map_err(|e| format!("read signed statement: {e}"))?;
        let (artifact, size) = file_digest(&self.artifact)?;
        if statement.statement_type != INTOTO_STATEMENT_V1
            || !statement
                .subject
                .iter()
                .any(|s| s.digest.get("sha256") == Some(&artifact))
        {
            return Err("artifact does not match a signed in-toto subject".into());
        }
        if let Some(log) = proof {
            if log.origin != receipt.origin
                || log.inclusion != receipt.inclusion
                || !matches!(log.change.op, Op::Put)
            {
                return Err("proof does not cover this statement's log entry".into());
            }
        }
        let files = self.files.as_ref().map(BuildFiles::measure).transpose()?;
        match statement.predicate_type.as_str() {
            CACHE_ADMISSION_PREDICATE_V1 => {
                let record: CacheAdmissionRecord = serde_json::from_value(statement.predicate)
                    .map_err(|e| format!("read cache admission: {e}"))?;
                if record.artifact_sha256 != artifact || record.artifact_size != size {
                    return Err("artifact does not match the cache admission".into());
                }
                if let Some(digests) = files {
                    if record.source_digest.as_ref() != Some(&digests.source)
                        || record.receipt_sha256.as_ref() != Some(&digests.receipt)
                    {
                        return Err(
                            "source or build receipt differs from the cache admission".into()
                        );
                    }
                }
                // An admission logs the statement itself, including the artifact digest.
                if let Some(log) = proof {
                    let digest = rfc9162::hex(&Sha256::digest(signed));
                    if log.change.path != admission_path(&record.cache_key)
                        || log.change.blob.as_ref() != Some(&digest)
                    {
                        return Err(
                            "the log does not contain this exact admission statement".into()
                        );
                    }
                }
            }
            SLSA_PROVENANCE_V1 => {
                let build: SlsaProvenanceV1 = serde_json::from_value(statement.predicate)
                    .map_err(|e| format!("read build provenance: {e}"))?;
                if let Some(digests) = files {
                    if !build
                        .build_definition
                        .resolved_dependencies
                        .contains(&descriptor("source", &digests.source))
                        || !build
                            .run_details
                            .byproducts
                            .contains(&descriptor("build-receipt", &digests.receipt))
                    {
                        return Err(
                            "source or build receipt differs from the build provenance".into()
                        );
                    }
                }
                // Build statements refer to the logged output.
                if let Some(log) = proof {
                    let def = &build.build_definition;
                    let params = &def.internal_parameters;
                    let inputs = &def.external_parameters;
                    let digest = rfc9162::hex(&log.inclusion.root);
                    if log.change.blob.as_ref() != Some(&artifact)
                        || inputs.get("path").and_then(|v| v.as_str())
                            != Some(log.change.path.as_str())
                        || inputs.get("origin").and_then(|v| v.as_str())
                            != Some(log.origin.as_str())
                        || params.get("rootSha256").and_then(|v| v.as_str())
                            != Some(digest.as_str())
                        || params.get("logIndex").and_then(|v| v.as_u64())
                            != Some(log.inclusion.leaf_index)
                        || params.get("treeSize").and_then(|v| v.as_u64())
                            != Some(log.inclusion.tree_size)
                    {
                        return Err(
                            "build provenance does not identify this output in the log".into()
                        );
                    }
                }
            }
            _ => return Err("expected a cache admission or build provenance".into()),
        }
        Ok(())
    }
}
