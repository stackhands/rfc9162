//! Canonical provenance envelopes, detached COSE inclusion receipts, OCI
//! Distribution v1.1 Referrers descriptors, and build-cache admission records
//! over [`rfc9162`] inclusion proofs and [`rfc9162_tiles`] checkpoints.
//!
//! Standards implemented directly without extra cryptographic or CBOR
//! runtime dependencies:
//! - **RFC 8785 (JCS):** JSON Canonicalization Scheme (UTF-16 code-unit key
//!   ordering, compact serialization, finite numbers only).
//! - **RFC 8949 (§4.2):** Deterministic CBOR encoder and decoder (minimal
//!   argument widths, bytewise-canonical map key ordering, semantic tags).
//! - **in-toto `Statement/v1` + SLSA v1.2 (`https://slsa.dev/provenance/v1`):**
//!   canonical provenance statements mapping build receipts and artifacts.
//! - **RFC 9942:** [`receipt`] and [`issue_scitt_receipt`] sign the detached
//!   32-byte Merkle root with fully-specified Ed25519 (RFC 9864, `alg = -19`)
//!   and carry an `RFC9162_SHA256` (`vds = 1`) inclusion proof under `vdp` (`396`).
//! - **RFC 9943 (SCITT Transparent Statements):** [`issue_scitt_receipt`] and
//!   [`verify_scitt_receipt`] wrap signed statements (`alg = -19`, `CWT_Claims`
//!   with `iss` and `sub`) with an inner RFC 9942 receipt in the unprotected
//!   `receipts` (`394`) header.
//! - **OCI Distribution v1.1 Referrers:** `application/vnd.oci.image.manifest.v1+json`
//!   manifests referring to an artifact `subject` from its provenance.
//! - **Build-cache admissions:** statements recording the artifact and builder.
//!   Callers check the signer and enforce their own admission policy.

pub mod receipt;

use std::collections::BTreeMap;

use ed25519_dalek::{
    Signature, Signer as DalekSigner, SigningKey, Verifier as DalekVerifier, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use rfc9162_tiles::base64;

/// in-toto Statement v1 media/type URI.
pub const INTOTO_STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";
/// SLSA Provenance v1 (covers v1.0–v1.2) predicateType URI.
pub const SLSA_PROVENANCE_V1: &str = "https://slsa.dev/provenance/v1";
/// OCI Image Manifest v1 mediaType.
pub const OCI_IMAGE_MANIFEST_V1: &str = "application/vnd.oci.image.manifest.v1+json";
/// OCI empty config descriptor mediaType (Distribution v1.1 Referrers).
pub const OCI_EMPTY_CONFIG_V1: &str = "application/vnd.oci.empty.v1+json";
/// Media type for in-toto Statement JSON payloads.
pub const MEDIA_TYPE_INTOTO_JSON: &str = "application/vnd.in-toto+json";
/// Media type for SCITT Transparent Statements (RFC 9943).
pub const MEDIA_TYPE_SCITT_STATEMENT_COSE: &str = "application/scitt-statement+cose";
/// Media type for SCITT COSE Receipts (RFC 9943).
pub const MEDIA_TYPE_SCITT_RECEIPT_COSE: &str = "application/scitt-receipt+cose";
/// Legacy media type constant kept for API compatibility.
pub const MEDIA_TYPE_SCITT_RECEIPT_CBOR: &str = "application/scitt-receipt+cbor";
/// Build-cache admission predicate URI.
pub const CACHE_ADMISSION_PREDICATE_V1: &str = "https://stackhands.dev/cache-admission/v1";

/// CBOR Tag 18 (`COSE_Sign1`, RFC 9052 §4.2).
pub const CBOR_TAG_COSE_SIGN1: u64 = 18;
/// COSE header label `alg` (RFC 9052).
pub const COSE_HEADER_ALG: i64 = 1;
/// COSE header label `content type` (RFC 9052).
pub const COSE_HEADER_CONTENT_TYPE: i64 = 3;
/// COSE header label `kid` (RFC 9052).
pub const COSE_HEADER_KID: i64 = 4;
/// COSE header label `CWT claims` (RFC 9597, used by SCITT for `iss` and `sub`).
pub const COSE_HEADER_CWT_CLAIMS: i64 = 15;
/// COSE header label `receipts` (SCITT Transparent Statement, RFC 9943 §7.1).
pub const COSE_HEADER_RECEIPTS: i64 = 394;
/// COSE header label `vds` (Verifiable Data Structure, RFC 9942 §4.2).
pub const COSE_HEADER_VDS: i64 = 395;
/// COSE header label `vdp` (Verifiable Data Structure Proofs, RFC 9942 §4.3).
pub const COSE_HEADER_VDP: i64 = 396;
/// COSE algorithm identifier for fully-specified Ed25519 (RFC 9864 §2.2).
pub const COSE_ALG_ED25519: i64 = -19;
/// Deprecated polymorphic EdDSA algorithm identifier (RFC 9053; rejected per RFC 9864).
pub const COSE_ALG_EDDSA: i64 = -8;
/// Verifiable Data Structure identifier for RFC 9162 SHA-256 Merkle tree (RFC 9942 §5.2).
pub const VDS_RFC9162_SHA256: i64 = 1;
/// VDP map key for RFC 9162 inclusion proofs (RFC 9942 §5.2.1).
pub const VDP_INCLUSION_PROOF: i64 = -1;
/// CWT claim key `iss` (RFC 8392).
pub const CWT_CLAIM_ISS: i64 = 1;
/// CWT claim key `sub` (RFC 8392 / RFC 9943 §6.1).
pub const CWT_CLAIM_SUB: i64 = 2;

/// Errors returned by provenance encoding, decoding, or verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvenanceError {
    /// Input violates canonical JSON or schema constraints.
    Format(String),
    /// Malformed or non-deterministic CBOR stream.
    Cbor(String),
    /// Signature, origin, digest, or Merkle inclusion check failed.
    Verify(String),
}

impl std::fmt::Display for ProvenanceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Format(msg) => write!(f, "provenance format error: {msg}"),
            Self::Cbor(msg) => write!(f, "cbor error: {msg}"),
            Self::Verify(msg) => write!(f, "provenance verification failed: {msg}"),
        }
    }
}

impl std::error::Error for ProvenanceError {}

// ---------------------------------------------------------------------------
// RFC 8785 JSON Canonicalization Scheme (JCS)
// ---------------------------------------------------------------------------

/// Compare two strings by their UTF-16 code-unit sequences (RFC 8785 §3.2.3).
fn cmp_utf16(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Serialize `value` into RFC 8785 canonical JSON (JCS).
///
/// Object keys are sorted by UTF-16 code units, insignificant whitespace is
/// omitted, and non-finite floating-point numbers are rejected.
pub fn jcs_canonicalize(value: &Value) -> Result<String, ProvenanceError> {
    let mut out = String::new();
    write_jcs(value, &mut out)?;
    Ok(out)
}

fn write_jcs(value: &Value, out: &mut String) -> Result<(), ProvenanceError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(ProvenanceError::Format(
                        "non-finite numbers are forbidden in JCS".into(),
                    ));
                }
                if f == 0.0 {
                    out.push('0');
                } else {
                    out.push_str(&serde_json::to_string(&f).map_err(|e| {
                        ProvenanceError::Format(format!("number serialization: {e}"))
                    })?);
                }
            } else {
                return Err(ProvenanceError::Format("unsupported JSON number".into()));
            }
        }
        Value::String(s) => {
            out.push_str(
                &serde_json::to_string(s)
                    .map_err(|e| ProvenanceError::Format(format!("string serialization: {e}")))?,
            );
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| cmp_utf16(a, b));
            out.push('{');
            for (idx, key) in keys.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(
                    &serde_json::to_string(key)
                        .map_err(|e| ProvenanceError::Format(format!("key serialization: {e}")))?,
                );
                out.push(':');
                write_jcs(&map[key], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// RFC 8949 Deterministic CBOR (§4.2)
// ---------------------------------------------------------------------------

/// A CBOR data item supporting deterministic RFC 8949 encoding and decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborValue {
    /// Unsigned integer (major type 0).
    Unsigned(u64),
    /// Negative integer `-1 - n` (major type 1).
    Negative(i64),
    /// Byte string (major type 2).
    Bytes(Vec<u8>),
    /// UTF-8 text string (major type 3).
    Text(String),
    /// Array (major type 4).
    Array(Vec<CborValue>),
    /// Map (major type 5). Keys are sorted canonically on encode.
    Map(Vec<(CborValue, CborValue)>),
    /// Semantic tag (major type 6).
    Tag(u64, Box<CborValue>),
    /// Boolean (major type 7).
    Bool(bool),
    /// Null (major type 7).
    Null,
}

impl CborValue {
    /// Construct a CBOR integer from an `i64`.
    #[must_use]
    pub fn int(v: i64) -> Self {
        if v >= 0 {
            Self::Unsigned(v as u64)
        } else {
            Self::Negative(v)
        }
    }

    /// Return the integer value if this item is `Unsigned` or `Negative` fitting in `i64`.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::Unsigned(u) => i64::try_from(u).ok(),
            Self::Negative(i) => Some(i),
            _ => None,
        }
    }

    /// Return the unsigned integer value if this item is `Unsigned`.
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::Unsigned(u) => Some(u),
            _ => None,
        }
    }

    /// Return a slice if this item is `Bytes`.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }

    /// Return a string slice if this item is `Text`.
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s),
            _ => None,
        }
    }

    /// Return array items if this item is `Array`.
    #[must_use]
    pub fn as_array(&self) -> Option<&[CborValue]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Return map entries if this item is `Map`.
    #[must_use]
    pub fn as_map(&self) -> Option<&[(CborValue, CborValue)]> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }

    /// Look up an integer-keyed entry in a `Map`.
    #[must_use]
    pub fn map_get_int(&self, key: i64) -> Option<&CborValue> {
        let entries = self.as_map()?;
        entries
            .iter()
            .find(|(k, _)| k.as_i64() == Some(key))
            .map(|(_, v)| v)
    }
}

fn push_cbor_head(major: u8, val: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if val <= 23 {
        out.push(prefix | (val as u8));
    } else if val <= u64::from(u8::MAX) {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= u64::from(u16::MAX) {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u64::from(u32::MAX) {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

/// Encode `value` into deterministic CBOR bytes per RFC 8949 §4.2.
///
/// Rejects maps with duplicate keys after canonical key encoding.
pub fn cbor_encode_deterministic(value: &CborValue) -> Result<Vec<u8>, ProvenanceError> {
    let mut out = Vec::new();
    encode_cbor(value, &mut out)?;
    Ok(out)
}

fn encode_cbor(value: &CborValue, out: &mut Vec<u8>) -> Result<(), ProvenanceError> {
    match value {
        CborValue::Unsigned(u) => push_cbor_head(0, *u, out),
        CborValue::Negative(i) => {
            if *i >= 0 {
                return Err(ProvenanceError::Cbor(format!(
                    "Negative variant holds non-negative value {i}"
                )));
            }
            // -1 - n = i => n = (-1 - i) safely via i128.
            let n = (-1_i128 - i128::from(*i)) as u64;
            push_cbor_head(1, n, out);
        }
        CborValue::Bytes(bytes) => {
            push_cbor_head(2, bytes.len() as u64, out);
            out.extend_from_slice(bytes);
        }
        CborValue::Text(text) => {
            push_cbor_head(3, text.len() as u64, out);
            out.extend_from_slice(text.as_bytes());
        }
        CborValue::Array(items) => {
            push_cbor_head(4, items.len() as u64, out);
            for item in items {
                encode_cbor(item, out)?;
            }
        }
        CborValue::Map(entries) => {
            let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let mut kb = Vec::new();
                encode_cbor(k, &mut kb)?;
                let mut vb = Vec::new();
                encode_cbor(v, &mut vb)?;
                encoded.push((kb, vb));
            }
            // RFC 8949 §4.2.1: bytewise lexicographical sort of encoded keys.
            encoded.sort_by(|a, b| a.0.cmp(&b.0));
            for pair in encoded.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(ProvenanceError::Cbor("duplicate CBOR map key".into()));
                }
            }
            push_cbor_head(5, encoded.len() as u64, out);
            for (kb, vb) in encoded {
                out.extend_from_slice(&kb);
                out.extend_from_slice(&vb);
            }
        }
        CborValue::Tag(tag, inner) => {
            push_cbor_head(6, *tag, out);
            encode_cbor(inner, out)?;
        }
        CborValue::Bool(false) => out.push(0xf4),
        CborValue::Bool(true) => out.push(0xf5),
        CborValue::Null => out.push(0xf6),
    }
    Ok(())
}

/// Decode a single deterministic CBOR item, ensuring no trailing bytes remain.
pub fn cbor_decode(bytes: &[u8]) -> Result<CborValue, ProvenanceError> {
    let mut pos = 0usize;
    let val = decode_cbor_at(bytes, &mut pos, 0)?;
    if pos != bytes.len() {
        return Err(ProvenanceError::Cbor(format!(
            "trailing {} byte(s) after CBOR item",
            bytes.len() - pos
        )));
    }
    Ok(val)
}

const MAX_CBOR_DEPTH: usize = 32;

fn read_cbor_arg(bytes: &[u8], pos: &mut usize, ai: u8) -> Result<u64, ProvenanceError> {
    match ai {
        0..=23 => Ok(u64::from(ai)),
        24 => {
            let b = *bytes
                .get(*pos)
                .ok_or_else(|| ProvenanceError::Cbor("truncated 1-byte argument".into()))?;
            *pos += 1;
            if b < 24 {
                return Err(ProvenanceError::Cbor(
                    "non-canonical 1-byte argument".into(),
                ));
            }
            Ok(u64::from(b))
        }
        25 => {
            let slice = bytes
                .get(*pos..*pos + 2)
                .ok_or_else(|| ProvenanceError::Cbor("truncated 2-byte argument".into()))?;
            *pos += 2;
            let v = u16::from_be_bytes([slice[0], slice[1]]);
            if v <= u16::from(u8::MAX) {
                return Err(ProvenanceError::Cbor(
                    "non-canonical 2-byte argument".into(),
                ));
            }
            Ok(u64::from(v))
        }
        26 => {
            let slice = bytes
                .get(*pos..*pos + 4)
                .ok_or_else(|| ProvenanceError::Cbor("truncated 4-byte argument".into()))?;
            *pos += 4;
            let v = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
            if v <= u32::from(u16::MAX) {
                return Err(ProvenanceError::Cbor(
                    "non-canonical 4-byte argument".into(),
                ));
            }
            Ok(u64::from(v))
        }
        27 => {
            let slice = bytes
                .get(*pos..*pos + 8)
                .ok_or_else(|| ProvenanceError::Cbor("truncated 8-byte argument".into()))?;
            *pos += 8;
            let v = u64::from_be_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ]);
            if v <= u64::from(u32::MAX) {
                return Err(ProvenanceError::Cbor(
                    "non-canonical 8-byte argument".into(),
                ));
            }
            Ok(v)
        }
        _ => Err(ProvenanceError::Cbor(format!(
            "unsupported CBOR additional info {ai}"
        ))),
    }
}

fn decode_cbor_at(
    bytes: &[u8],
    pos: &mut usize,
    depth: usize,
) -> Result<CborValue, ProvenanceError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(ProvenanceError::Cbor("CBOR nesting limit exceeded".into()));
    }
    let head = *bytes
        .get(*pos)
        .ok_or_else(|| ProvenanceError::Cbor("unexpected EOF in CBOR".into()))?;
    *pos += 1;
    let major = head >> 5;
    let ai = head & 0x1f;

    match major {
        0 => Ok(CborValue::Unsigned(read_cbor_arg(bytes, pos, ai)?)),
        1 => {
            let n = read_cbor_arg(bytes, pos, ai)?;
            let v = -1_i128 - i128::from(n);
            let i = i64::try_from(v)
                .map_err(|_| ProvenanceError::Cbor("negative integer out of i64 range".into()))?;
            Ok(CborValue::Negative(i))
        }
        2 => {
            let len = usize::try_from(read_cbor_arg(bytes, pos, ai)?)
                .map_err(|_| ProvenanceError::Cbor("byte string length overflow".into()))?;
            let end = pos
                .checked_add(len)
                .ok_or_else(|| ProvenanceError::Cbor("byte string length overflow".into()))?;
            let slice = bytes
                .get(*pos..end)
                .ok_or_else(|| ProvenanceError::Cbor("truncated byte string".into()))?;
            *pos = end;
            Ok(CborValue::Bytes(slice.to_vec()))
        }
        3 => {
            let len = usize::try_from(read_cbor_arg(bytes, pos, ai)?)
                .map_err(|_| ProvenanceError::Cbor("text string length overflow".into()))?;
            let end = pos
                .checked_add(len)
                .ok_or_else(|| ProvenanceError::Cbor("text string length overflow".into()))?;
            let slice = bytes
                .get(*pos..end)
                .ok_or_else(|| ProvenanceError::Cbor("truncated text string".into()))?;
            *pos = end;
            let text = std::str::from_utf8(slice)
                .map_err(|e| ProvenanceError::Cbor(format!("invalid UTF-8: {e}")))?
                .to_string();
            Ok(CborValue::Text(text))
        }
        4 => {
            let count = usize::try_from(read_cbor_arg(bytes, pos, ai)?)
                .map_err(|_| ProvenanceError::Cbor("array length overflow".into()))?;
            if count > bytes.len().saturating_sub(*pos) {
                return Err(ProvenanceError::Cbor("truncated CBOR array".into()));
            }
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                items.push(decode_cbor_at(bytes, pos, depth + 1)?);
            }
            Ok(CborValue::Array(items))
        }
        5 => {
            let count = usize::try_from(read_cbor_arg(bytes, pos, ai)?)
                .map_err(|_| ProvenanceError::Cbor("map length overflow".into()))?;
            if count.saturating_mul(2) > bytes.len().saturating_sub(*pos) {
                return Err(ProvenanceError::Cbor("truncated CBOR map".into()));
            }
            let mut entries = Vec::with_capacity(count);
            let mut prev_key: Option<&[u8]> = None;
            for _ in 0..count {
                let kstart = *pos;
                let k = decode_cbor_at(bytes, pos, depth + 1)?;
                let kbytes = &bytes[kstart..*pos];
                if let Some(prev) = prev_key {
                    if kbytes <= prev {
                        return Err(ProvenanceError::Cbor(
                            "CBOR map keys are not in canonical bytewise order".into(),
                        ));
                    }
                }
                prev_key = Some(kbytes);
                let v = decode_cbor_at(bytes, pos, depth + 1)?;
                entries.push((k, v));
            }
            Ok(CborValue::Map(entries))
        }
        6 => {
            let tag = read_cbor_arg(bytes, pos, ai)?;
            let inner = decode_cbor_at(bytes, pos, depth + 1)?;
            Ok(CborValue::Tag(tag, Box::new(inner)))
        }
        7 => match ai {
            20 => Ok(CborValue::Bool(false)),
            21 => Ok(CborValue::Bool(true)),
            22 => Ok(CborValue::Null),
            _ => Err(ProvenanceError::Cbor(format!(
                "unsupported CBOR simple value {ai}"
            ))),
        },
        _ => unreachable!(),
    }
}

// ---------------------------------------------------------------------------
// in-toto Statement/v1 & SLSA Provenance v1.2
// ---------------------------------------------------------------------------

/// An artifact subject inside an in-toto `Statement/v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    /// Human-readable artifact path or OCI reference.
    pub name: String,
    /// Digest map (e.g. `{"sha256": "<64-hex>"}`).
    pub digest: BTreeMap<String, String>,
}

impl Subject {
    /// Build a subject identified by its SHA-256 hex digest.
    #[must_use]
    pub fn sha256(name: impl Into<String>, hex_digest: impl Into<String>) -> Self {
        let mut digest = BTreeMap::new();
        digest.insert("sha256".to_string(), hex_digest.into());
        Self {
            name: name.into(),
            digest,
        }
    }
}

/// An in-toto `Statement/v1` wrapping a structured predicate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InTotoStatement {
    #[serde(rename = "_type")]
    pub statement_type: String,
    pub subject: Vec<Subject>,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub predicate: Value,
}

impl InTotoStatement {
    /// Build a SLSA v1 (`https://slsa.dev/provenance/v1`) statement.
    pub fn slsa_v1(
        subject: Vec<Subject>,
        predicate: SlsaProvenanceV1,
    ) -> Result<Self, ProvenanceError> {
        let pred_val = serde_json::to_value(predicate)
            .map_err(|e| ProvenanceError::Format(format!("serialize SLSA predicate: {e}")))?;
        Ok(Self {
            statement_type: INTOTO_STATEMENT_V1.to_string(),
            subject,
            predicate_type: SLSA_PROVENANCE_V1.to_string(),
            predicate: pred_val,
        })
    }

    /// Build a build-cache admission in-toto statement.
    pub fn cache_admission(
        subject: Vec<Subject>,
        record: &CacheAdmissionRecord,
    ) -> Result<Self, ProvenanceError> {
        let pred_val = serde_json::to_value(record)
            .map_err(|e| ProvenanceError::Format(format!("serialize admission record: {e}")))?;
        Ok(Self {
            statement_type: INTOTO_STATEMENT_V1.to_string(),
            subject,
            predicate_type: CACHE_ADMISSION_PREDICATE_V1.to_string(),
            predicate: pred_val,
        })
    }

    /// Serialize this statement to canonical RFC 8785 JCS JSON.
    pub fn to_jcs(&self) -> Result<String, ProvenanceError> {
        let val = serde_json::to_value(self)
            .map_err(|e| ProvenanceError::Format(format!("serialize statement: {e}")))?;
        jcs_canonicalize(&val)
    }

    /// Compute the SHA-256 hex digest of the canonical JCS bytes.
    pub fn jcs_sha256_hex(&self) -> Result<String, ProvenanceError> {
        let jcs = self.to_jcs()?;
        let digest: [u8; 32] = Sha256::digest(jcs.as_bytes()).into();
        Ok(rfc9162::hex(&digest))
    }
}

/// SLSA Provenance v1.0–v1.2 predicate (`https://slsa.dev/provenance/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaProvenanceV1 {
    pub build_definition: SlsaBuildDefinition,
    pub run_details: SlsaRunDetails,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaBuildDefinition {
    pub build_type: String,
    pub external_parameters: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub internal_parameters: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_dependencies: Vec<SlsaResourceDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaRunDetails {
    pub builder: SlsaBuilder,
    pub metadata: SlsaBuildMetadata,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub byproducts: Vec<SlsaResourceDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaBuilder {
    pub id: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub version: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaBuildMetadata {
    pub invocation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_on: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_on: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaResourceDescriptor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub digest: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
}

// ---------------------------------------------------------------------------
// SCITT Transparent Statement (RFC 9943) + RFC 9942 Inclusion Receipt + RFC 9864
// ---------------------------------------------------------------------------

/// An RFC 9162 Merkle inclusion proof carried by a verified SCITT receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleInclusionProof {
    pub tree_size: u64,
    pub leaf_index: u64,
    pub path: Vec<[u8; 32]>,
    pub root: [u8; 32],
}

/// Fields extracted from a verified RFC 9943 SCITT Transparent Statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedScittReceipt {
    pub origin: String,
    pub content_type: String,
    pub key_id: Vec<u8>,
    pub payload: Option<Vec<u8>>,
    pub inclusion: MerkleInclusionProof,
}

/// Deterministic 8-byte key identifier bound to `(origin, verifying_key)`.
#[must_use]
pub fn scitt_key_id(origin: &str, key: &VerifyingKey) -> [u8; 8] {
    let mut hasher = Sha256::new();
    hasher.update(origin.as_bytes());
    hasher.update(b"\n");
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    let mut kid = [0u8; 8];
    kid.copy_from_slice(&digest[..8]);
    kid
}

fn encode_rfc9942_inclusion_proof(
    tree_size: u64,
    leaf_index: u64,
    path: &[[u8; 32]],
) -> Result<Vec<u8>, ProvenanceError> {
    let hashes = path.iter().map(|h| CborValue::Bytes(h.to_vec())).collect();
    let triple = CborValue::Array(vec![
        CborValue::Unsigned(tree_size),
        CborValue::Unsigned(leaf_index),
        CborValue::Array(hashes),
    ]);
    cbor_encode_deterministic(&triple)
}

fn decode_rfc9942_inclusion_proof(
    bytes: &[u8],
) -> Result<(u64, u64, Vec<[u8; 32]>), ProvenanceError> {
    let val = cbor_decode(bytes)?;
    let items = val.as_array().ok_or_else(|| {
        ProvenanceError::Verify("RFC 9942 inclusion proof must be a 3-element CBOR array".into())
    })?;
    if items.len() != 3 {
        return Err(ProvenanceError::Verify(format!(
            "RFC 9942 inclusion proof expects 3 elements, got {}",
            items.len()
        )));
    }
    let tree_size = items[0]
        .as_u64()
        .ok_or_else(|| ProvenanceError::Verify("inclusion proof missing uint tree_size".into()))?;
    let leaf_index = items[1]
        .as_u64()
        .ok_or_else(|| ProvenanceError::Verify("inclusion proof missing uint leaf_index".into()))?;
    let hash_items = items[2]
        .as_array()
        .ok_or_else(|| ProvenanceError::Verify("inclusion proof missing hash path array".into()))?;
    let mut path = Vec::with_capacity(hash_items.len());
    for item in hash_items {
        let b = item
            .as_bytes()
            .ok_or_else(|| ProvenanceError::Verify("inclusion path entry must be bstr".into()))?;
        let arr: [u8; 32] = b.try_into().map_err(|_| {
            ProvenanceError::Verify("inclusion sibling hash must be 32 bytes".into())
        })?;
        path.push(arr);
    }
    if tree_size == 0 || leaf_index >= tree_size {
        return Err(ProvenanceError::Verify(format!(
            "invalid Merkle position: index {leaf_index} for tree_size {tree_size}"
        )));
    }
    if tree_size > 1 && path.is_empty() {
        return Err(ProvenanceError::Verify(
            "non-trivial Merkle tree requires at least one sibling hash".into(),
        ));
    }
    if tree_size == 1 && !path.is_empty() {
        return Err(ProvenanceError::Verify(
            "single-leaf Merkle tree must have an empty inclusion path".into(),
        ));
    }
    Ok((tree_size, leaf_index, path))
}

fn compute_merkle_root(
    leaf: &[u8; 32],
    leaf_index: u64,
    tree_size: u64,
    path: &[[u8; 32]],
) -> Result<[u8; 32], ProvenanceError> {
    if tree_size == 0 || leaf_index >= tree_size {
        return Err(ProvenanceError::Verify(
            "RFC 9162 Merkle inclusion proof failed verification".into(),
        ));
    }
    let mut hash = *leaf;
    let (mut at, mut last) = (leaf_index, tree_size - 1);
    let mut steps = path.iter();
    while last > 0 {
        let Some(step) = steps.next() else {
            return Err(ProvenanceError::Verify(
                "RFC 9162 Merkle inclusion proof failed verification".into(),
            ));
        };
        if at % 2 == 1 || at == last {
            hash = rfc9162::node_hash(step, &hash);
            while at != 0 && at % 2 == 0 {
                at /= 2;
                last /= 2;
            }
        } else {
            hash = rfc9162::node_hash(&hash, step);
        }
        at /= 2;
        last /= 2;
    }
    if steps.next().is_some() {
        return Err(ProvenanceError::Verify(
            "RFC 9162 Merkle inclusion proof failed verification".into(),
        ));
    }
    Ok(hash)
}

fn cose_sig_structure(protected_bstr: &[u8], payload: &[u8]) -> Result<Vec<u8>, ProvenanceError> {
    // RFC 9052 §4.4: Sig_structure = ["Signature1", body_protected, external_aad, payload]
    let sig_struct = CborValue::Array(vec![
        CborValue::Text("Signature1".into()),
        CborValue::Bytes(protected_bstr.to_vec()),
        CborValue::Bytes(Vec::new()),
        CborValue::Bytes(payload.to_vec()),
    ]);
    cbor_encode_deterministic(&sig_struct)
}

/// Issue an RFC 9943 SCITT Transparent Statement (CBOR tag `18`, RFC 9864
/// `alg = -19`) carrying a nested RFC 9942 inclusion receipt under the
/// unprotected `receipts` (`394`) header.
///
/// The inner RFC 9942 receipt signs the detached 32-byte Merkle root with
/// `alg = -19`, `vds = 1` (`RFC9162_SHA256`), and `vdp = 396` encoding
/// `[tree_size, leaf_index, [sibling_hashes...]]` per RFC 9942 §5.2.1.
///
/// When `embed_payload` is `false`, the outer COSE payload slot is `null`
/// (detached statement) and `payload` is signed via `Sig_structure` so
/// verifiers supply the external statement bytes.
pub fn issue_scitt_receipt(
    signing_key: &SigningKey,
    origin: &str,
    content_type: &str,
    payload: &[u8],
    embed_payload: bool,
    inclusion: &MerkleInclusionProof,
) -> Result<Vec<u8>, ProvenanceError> {
    if origin.is_empty() {
        return Err(ProvenanceError::Format(
            "SCITT origin must be non-empty".into(),
        ));
    }
    if inclusion.tree_size == 0 || inclusion.leaf_index >= inclusion.tree_size {
        return Err(ProvenanceError::Format(format!(
            "invalid Merkle position: index {} for tree_size {}",
            inclusion.leaf_index, inclusion.tree_size
        )));
    }
    if inclusion.tree_size > 1 && inclusion.path.is_empty() {
        return Err(ProvenanceError::Format(
            "non-trivial Merkle tree requires at least one sibling hash".into(),
        ));
    }
    if inclusion.tree_size == 1 && !inclusion.path.is_empty() {
        return Err(ProvenanceError::Format(
            "single-leaf Merkle tree must have an empty inclusion path".into(),
        ));
    }

    let verifying = signing_key.verifying_key();
    let kid = scitt_key_id(origin, &verifying);

    // Inner RFC 9942 Receipt (#6.18 COSE_Sign1) signing the detached 32-byte Merkle root.
    let receipt_protected_map = CborValue::Map(vec![
        (
            CborValue::int(COSE_HEADER_ALG),
            CborValue::int(COSE_ALG_ED25519),
        ),
        (
            CborValue::int(COSE_HEADER_CWT_CLAIMS),
            CborValue::Map(vec![(
                CborValue::int(CWT_CLAIM_ISS),
                CborValue::Text(origin.to_string()),
            )]),
        ),
        (
            CborValue::int(COSE_HEADER_VDS),
            CborValue::int(VDS_RFC9162_SHA256),
        ),
    ]);
    let receipt_protected_bstr = cbor_encode_deterministic(&receipt_protected_map)?;
    let proof_cbor =
        encode_rfc9942_inclusion_proof(inclusion.tree_size, inclusion.leaf_index, &inclusion.path)?;
    let vdp_map = CborValue::Map(vec![(
        CborValue::int(VDP_INCLUSION_PROOF),
        CborValue::Array(vec![CborValue::Bytes(proof_cbor)]),
    )]);
    let receipt_unprotected_map = CborValue::Map(vec![(CborValue::int(COSE_HEADER_VDP), vdp_map)]);
    let receipt_tbs = cose_sig_structure(&receipt_protected_bstr, &inclusion.root)?;
    let receipt_sig: Signature = signing_key.sign(&receipt_tbs);
    let inner_receipt = CborValue::Tag(
        CBOR_TAG_COSE_SIGN1,
        Box::new(CborValue::Array(vec![
            CborValue::Bytes(receipt_protected_bstr),
            receipt_unprotected_map,
            CborValue::Null,
            CborValue::Bytes(receipt_sig.to_bytes().to_vec()),
        ])),
    );
    let inner_receipt_cbor = cbor_encode_deterministic(&inner_receipt)?;

    // Outer RFC 9943 Transparent Statement (#6.18 COSE_Sign1) carrying receipts (394).
    let sub = format!("{origin}#{}", inclusion.leaf_index);
    let protected_map = CborValue::Map(vec![
        (
            CborValue::int(COSE_HEADER_ALG),
            CborValue::int(COSE_ALG_ED25519),
        ),
        (
            CborValue::int(COSE_HEADER_CONTENT_TYPE),
            CborValue::Text(content_type.to_string()),
        ),
        (
            CborValue::int(COSE_HEADER_KID),
            CborValue::Bytes(kid.to_vec()),
        ),
        (
            CborValue::int(COSE_HEADER_CWT_CLAIMS),
            CborValue::Map(vec![
                (
                    CborValue::int(CWT_CLAIM_ISS),
                    CborValue::Text(origin.to_string()),
                ),
                (CborValue::int(CWT_CLAIM_SUB), CborValue::Text(sub)),
            ]),
        ),
    ]);
    let protected_bstr = cbor_encode_deterministic(&protected_map)?;
    let unprotected_map = CborValue::Map(vec![(
        CborValue::int(COSE_HEADER_RECEIPTS),
        CborValue::Array(vec![CborValue::Bytes(inner_receipt_cbor)]),
    )]);

    let to_be_signed = cose_sig_structure(&protected_bstr, payload)?;
    let sig: Signature = signing_key.sign(&to_be_signed);

    let payload_item = if embed_payload {
        CborValue::Bytes(payload.to_vec())
    } else {
        CborValue::Null
    };

    let cose_sign1 = CborValue::Tag(
        CBOR_TAG_COSE_SIGN1,
        Box::new(CborValue::Array(vec![
            CborValue::Bytes(protected_bstr),
            unprotected_map,
            payload_item,
            CborValue::Bytes(sig.to_bytes().to_vec()),
        ])),
    );
    cbor_encode_deterministic(&cose_sign1)
}

/// Verify an RFC 9943 SCITT Transparent Statement (CBOR tag `18`).
///
/// 1. Validates deterministic CBOR structure, outer COSE headers (`alg = -19`
///    per RFC 9864, `cty`, `kid`, `CWT_Claims { iss, sub }`), and rejects
///    deprecated `alg = -8` or legacy outer `vds (395)` / `vdp (396)` layouts.
/// 2. Checks the outer Ed25519 signature over `Sig_structure` with strict
///    verification using `verifying_key`.
/// 3. Extracts the nested RFC 9942 COSE Receipt from unprotected header
///    `receipts (394)` and checks its headers (`alg = -19`, `vds = 1`, `iss`),
///    detached `null` payload, and RFC 9942 §5.2.1 `vdp (396)` proof triple
///    `[tree_size, leaf_index, path]`.
/// 4. Reconstructs the 32-byte Merkle root from `leaf_bytes` when supplied (and
///    cross-checks `expected_root` if also given) or uses `expected_root`, then
///    strictly verifies the inner RFC 9942 Ed25519 signature over that root.
pub fn verify_scitt_receipt(
    receipt_cbor: &[u8],
    verifying_key: &VerifyingKey,
    expected_origin: Option<&str>,
    detached_payload: Option<&[u8]>,
    expected_root: Option<&[u8; 32]>,
    leaf_bytes: Option<&[u8]>,
) -> Result<VerifiedScittReceipt, ProvenanceError> {
    let root_item = cbor_decode(receipt_cbor)?;
    let CborValue::Tag(tag, inner) = root_item else {
        return Err(ProvenanceError::Verify(
            "SCITT statement must be CBOR tag 18 (COSE_Sign1)".into(),
        ));
    };
    if tag != CBOR_TAG_COSE_SIGN1 {
        return Err(ProvenanceError::Verify(format!(
            "unexpected CBOR tag {tag}, expected {CBOR_TAG_COSE_SIGN1}"
        )));
    }
    let items = inner
        .as_array()
        .ok_or_else(|| ProvenanceError::Verify("COSE_Sign1 body must be 4-element array".into()))?;
    if items.len() != 4 {
        return Err(ProvenanceError::Verify(format!(
            "COSE_Sign1 expects 4 elements, got {}",
            items.len()
        )));
    }

    let protected_bstr = items[0]
        .as_bytes()
        .ok_or_else(|| ProvenanceError::Verify("COSE_Sign1 protected must be bstr".into()))?;
    let protected_map = cbor_decode(protected_bstr)?;
    let alg = protected_map
        .map_get_int(COSE_HEADER_ALG)
        .and_then(CborValue::as_i64);
    if alg != Some(COSE_ALG_ED25519) {
        return Err(ProvenanceError::Verify(format!(
            "unsupported COSE alg {alg:?}, expected Ed25519 (-19)"
        )));
    }
    if protected_map.map_get_int(COSE_HEADER_VDS).is_some() {
        return Err(ProvenanceError::Verify(
            "outer SCITT statement must not carry vds (395); use nested RFC 9942 receipts (394)"
                .into(),
        ));
    }
    if items[1].map_get_int(COSE_HEADER_VDP).is_some() {
        return Err(ProvenanceError::Verify(
            "outer SCITT statement must not carry flat vdp (396); use nested receipts (394)".into(),
        ));
    }
    let content_type = protected_map
        .map_get_int(COSE_HEADER_CONTENT_TYPE)
        .and_then(CborValue::as_text)
        .ok_or_else(|| ProvenanceError::Verify("missing content type header".into()))?
        .to_string();
    let key_id = protected_map
        .map_get_int(COSE_HEADER_KID)
        .and_then(CborValue::as_bytes)
        .ok_or_else(|| ProvenanceError::Verify("missing kid header".into()))?
        .to_vec();
    let cwt = protected_map
        .map_get_int(COSE_HEADER_CWT_CLAIMS)
        .ok_or_else(|| ProvenanceError::Verify("missing CWT claims (15) header".into()))?;
    let origin = cwt
        .map_get_int(CWT_CLAIM_ISS)
        .and_then(CborValue::as_text)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProvenanceError::Verify("missing CWT iss (origin) claim".into()))?
        .to_string();
    let _sub = cwt
        .map_get_int(CWT_CLAIM_SUB)
        .and_then(CborValue::as_text)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProvenanceError::Verify("missing CWT sub (subject) claim".into()))?;

    if let Some(want) = expected_origin {
        if origin != want {
            return Err(ProvenanceError::Verify(format!(
                "origin mismatch: statement has {origin:?}, expected {want:?}"
            )));
        }
    }

    let expected_kid = scitt_key_id(&origin, verifying_key);
    if key_id != expected_kid {
        return Err(ProvenanceError::Verify(
            "statement kid does not match (origin, verifying_key)".into(),
        ));
    }

    let embedded_payload = match &items[2] {
        CborValue::Bytes(b) => Some(b.clone()),
        CborValue::Null => None,
        _ => {
            return Err(ProvenanceError::Verify(
                "COSE_Sign1 payload must be bstr or null".into(),
            ))
        }
    };
    let signed_payload = match (&embedded_payload, detached_payload) {
        (Some(p), None) => p.as_slice(),
        (Some(p), Some(ext)) => {
            if p.as_slice() != ext {
                return Err(ProvenanceError::Verify(
                    "embedded COSE payload does not match supplied payload".into(),
                ));
            }
            p.as_slice()
        }
        (None, Some(ext)) => ext,
        (None, None) => {
            return Err(ProvenanceError::Verify(
                "detached COSE statement requires external payload bytes".into(),
            ))
        }
    };

    let sig_bytes = items[3]
        .as_bytes()
        .ok_or_else(|| ProvenanceError::Verify("COSE_Sign1 signature must be bstr".into()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| ProvenanceError::Verify("Ed25519 signature must be 64 bytes".into()))?;
    let signature = Signature::from_bytes(&sig_arr);
    let to_be_signed = cose_sig_structure(protected_bstr, signed_payload)?;
    verifying_key
        .verify_strict(&to_be_signed, &signature)
        .map_err(|e| ProvenanceError::Verify(format!("outer Ed25519 signature invalid: {e}")))?;

    // Extract and verify nested RFC 9942 Receipt from unprotected header 394 (`receipts`).
    let receipts = items[1]
        .map_get_int(COSE_HEADER_RECEIPTS)
        .and_then(CborValue::as_array)
        .ok_or_else(|| {
            ProvenanceError::Verify("unprotected header missing SCITT receipts (394)".into())
        })?;
    let first_receipt = receipts
        .first()
        .and_then(CborValue::as_bytes)
        .ok_or_else(|| ProvenanceError::Verify("SCITT receipts (394) array is empty".into()))?;

    let inner_root = cbor_decode(first_receipt)?;
    let CborValue::Tag(inner_tag, inner_body) = inner_root else {
        return Err(ProvenanceError::Verify(
            "nested RFC 9942 receipt must be CBOR tag 18 (COSE_Sign1)".into(),
        ));
    };
    if inner_tag != CBOR_TAG_COSE_SIGN1 {
        return Err(ProvenanceError::Verify(format!(
            "unexpected nested receipt CBOR tag {inner_tag}, expected {CBOR_TAG_COSE_SIGN1}"
        )));
    }
    let inner_items = inner_body.as_array().ok_or_else(|| {
        ProvenanceError::Verify("nested RFC 9942 receipt must be 4-element array".into())
    })?;
    if inner_items.len() != 4 {
        return Err(ProvenanceError::Verify(format!(
            "nested RFC 9942 receipt expects 4 elements, got {}",
            inner_items.len()
        )));
    }

    let inner_protected_bstr = inner_items[0]
        .as_bytes()
        .ok_or_else(|| ProvenanceError::Verify("nested receipt protected must be bstr".into()))?;
    let inner_protected_map = cbor_decode(inner_protected_bstr)?;
    let inner_alg = inner_protected_map
        .map_get_int(COSE_HEADER_ALG)
        .and_then(CborValue::as_i64);
    if inner_alg != Some(COSE_ALG_ED25519) {
        return Err(ProvenanceError::Verify(format!(
            "unsupported nested receipt alg {inner_alg:?}, expected Ed25519 (-19)"
        )));
    }
    let inner_vds = inner_protected_map
        .map_get_int(COSE_HEADER_VDS)
        .and_then(CborValue::as_i64);
    if inner_vds != Some(VDS_RFC9162_SHA256) {
        return Err(ProvenanceError::Verify(format!(
            "unsupported nested receipt vds {inner_vds:?}, expected RFC9162_SHA256 (1)"
        )));
    }
    let inner_iss = inner_protected_map
        .map_get_int(COSE_HEADER_CWT_CLAIMS)
        .and_then(|c| c.map_get_int(CWT_CLAIM_ISS))
        .and_then(CborValue::as_text)
        .ok_or_else(|| {
            ProvenanceError::Verify("nested RFC 9942 receipt missing CWT iss claim".into())
        })?;
    if inner_iss != origin {
        return Err(ProvenanceError::Verify(format!(
            "nested receipt issuer {inner_iss:?} does not match statement origin {origin:?}"
        )));
    }
    if let Some(inner_kid) = inner_protected_map.map_get_int(COSE_HEADER_KID) {
        if inner_kid.as_bytes() != Some(expected_kid.as_slice()) {
            return Err(ProvenanceError::Verify(
                "nested receipt kid does not match (origin, verifying_key)".into(),
            ));
        }
    }
    if inner_items[2] != CborValue::Null {
        return Err(ProvenanceError::Verify(
            "nested RFC 9942 receipt must have detached null payload".into(),
        ));
    }

    let vdp = inner_items[1]
        .map_get_int(COSE_HEADER_VDP)
        .ok_or_else(|| ProvenanceError::Verify("nested receipt missing VDP (396)".into()))?;
    let proofs = vdp
        .map_get_int(VDP_INCLUSION_PROOF)
        .and_then(CborValue::as_array)
        .ok_or_else(|| ProvenanceError::Verify("VDP missing inclusion proof list (-1)".into()))?;
    let first_proof = proofs
        .first()
        .and_then(CborValue::as_bytes)
        .ok_or_else(|| ProvenanceError::Verify("VDP inclusion proof list is empty".into()))?;
    let (tree_size, leaf_index, path) = decode_rfc9942_inclusion_proof(first_proof)?;

    let verified_root = match (leaf_bytes, expected_root) {
        (Some(leaf), maybe_want) => {
            let leaf_h = rfc9162::leaf_hash(leaf);
            let computed = compute_merkle_root(&leaf_h, leaf_index, tree_size, &path)?;
            if let Some(want) = maybe_want {
                if &computed != want {
                    return Err(ProvenanceError::Verify(format!(
                        "Merkle root mismatch: computed {}, expected {}",
                        rfc9162::hex(&computed),
                        rfc9162::hex(want)
                    )));
                }
            }
            computed
        }
        (None, Some(want)) => *want,
        (None, None) => {
            return Err(ProvenanceError::Verify(
                "detached RFC 9942 receipt requires leaf bytes or expected Merkle root".into(),
            ));
        }
    };

    let inner_sig_bytes = inner_items[3]
        .as_bytes()
        .ok_or_else(|| ProvenanceError::Verify("nested receipt signature must be bstr".into()))?;
    let inner_sig_arr: [u8; 64] = inner_sig_bytes
        .try_into()
        .map_err(|_| ProvenanceError::Verify("nested Ed25519 signature must be 64 bytes".into()))?;
    let inner_sig = Signature::from_bytes(&inner_sig_arr);
    let inner_tbs = cose_sig_structure(inner_protected_bstr, &verified_root)?;
    verifying_key
        .verify_strict(&inner_tbs, &inner_sig)
        .map_err(|e| {
            ProvenanceError::Verify(format!(
                "nested RFC 9942 receipt Ed25519 signature invalid: {e}"
            ))
        })?;

    Ok(VerifiedScittReceipt {
        origin,
        content_type,
        key_id,
        payload: embedded_payload,
        inclusion: MerkleInclusionProof {
            tree_size,
            leaf_index,
            path,
            root: verified_root,
        },
    })
}

// ---------------------------------------------------------------------------
// OCI Distribution v1.1 Referrers Descriptor & Manifest
// ---------------------------------------------------------------------------

/// An OCI content descriptor (`application/vnd.oci.descriptor.v1+json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciDescriptor {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

impl OciDescriptor {
    /// Construct a descriptor from raw bytes and media type.
    #[must_use]
    pub fn from_bytes(media_type: impl Into<String>, bytes: &[u8]) -> Self {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        Self {
            media_type: media_type.into(),
            digest: format!("sha256:{}", rfc9162::hex(&digest)),
            size: bytes.len() as u64,
            annotations: BTreeMap::new(),
        }
    }

    /// Standard OCI Distribution v1.1 empty config descriptor (`{}`).
    #[must_use]
    pub fn empty_config() -> Self {
        Self::from_bytes(OCI_EMPTY_CONFIG_V1, b"{}")
    }
}

/// An OCI Image Manifest v1 with `artifactType` + `subject` for Distribution
/// v1.1 Referrers API attachment (compatible with Spack CI and kache OCI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciReferrerManifest {
    pub schema_version: u32,
    pub media_type: String,
    pub artifact_type: String,
    pub config: OciDescriptor,
    pub layers: Vec<OciDescriptor>,
    pub subject: OciDescriptor,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

impl OciReferrerManifest {
    /// Build a Referrers manifest attaching a canonical SLSA/in-toto statement
    /// and its SCITT COSE Receipt to `subject`.
    #[must_use]
    pub fn for_scitt_provenance(
        subject: OciDescriptor,
        statement_jcs: &[u8],
        scitt_receipt_cbor: &[u8],
        origin: &str,
        tree_size: u64,
        leaf_index: u64,
    ) -> Self {
        let mut annotations = BTreeMap::new();
        annotations.insert(
            "org.opencontainers.image.title".into(),
            "SCITT SLSA v1.2 Provenance".into(),
        );
        annotations.insert("dev.stackhands.rfc9162.origin".into(), origin.to_string());
        annotations.insert(
            "dev.stackhands.rfc9162.treeSize".into(),
            tree_size.to_string(),
        );
        annotations.insert(
            "dev.stackhands.rfc9162.leafIndex".into(),
            leaf_index.to_string(),
        );

        let mut stmt_layer = OciDescriptor::from_bytes(MEDIA_TYPE_INTOTO_JSON, statement_jcs);
        stmt_layer.annotations.insert(
            "org.opencontainers.image.title".into(),
            "statement.intoto.jcs.json".into(),
        );
        let mut rcpt_layer =
            OciDescriptor::from_bytes(MEDIA_TYPE_SCITT_STATEMENT_COSE, scitt_receipt_cbor);
        rcpt_layer.annotations.insert(
            "org.opencontainers.image.title".into(),
            "statement.scitt.cose".into(),
        );

        Self {
            schema_version: 2,
            media_type: OCI_IMAGE_MANIFEST_V1.to_string(),
            artifact_type: MEDIA_TYPE_SCITT_STATEMENT_COSE.to_string(),
            config: OciDescriptor::empty_config(),
            layers: vec![stmt_layer, rcpt_layer],
            subject,
            annotations,
        }
    }

    /// Serialize the OCI Referrers manifest to canonical RFC 8785 JCS JSON.
    pub fn to_jcs(&self) -> Result<String, ProvenanceError> {
        let val = serde_json::to_value(self)
            .map_err(|e| ProvenanceError::Format(format!("serialize OCI manifest: {e}")))?;
        jcs_canonicalize(&val)
    }
}

// ---------------------------------------------------------------------------
// Build-Cache Admission Logging & Self-Contained Provenance Bundle
// ---------------------------------------------------------------------------

/// Supported shared build-cache classes covered by admission logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CacheKind {
    Kache,
    Nix,
    Spack,
    Easybuild,
}

impl CacheKind {
    /// Parse a cache kind name.
    pub fn parse(s: &str) -> Result<Self, ProvenanceError> {
        match s {
            "kache" => Ok(Self::Kache),
            "nix" => Ok(Self::Nix),
            "spack" => Ok(Self::Spack),
            "easybuild" => Ok(Self::Easybuild),
            other => Err(ProvenanceError::Format(format!(
                "unknown cache kind {other:?} (expected kache|nix|spack|easybuild)"
            ))),
        }
    }
}

/// Artifact and builder claims for a cache admission.
/// The reader checks authorization and inclusion separately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheAdmissionRecord {
    pub cache_kind: CacheKind,
    pub cache_key: String,
    pub artifact_sha256: String,
    pub artifact_size: u64,
    pub builder_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// SHA-256 of the source archive or measured input index, in lowercase hex.
    pub source_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// SHA-256 of the exact build receipt bytes, in lowercase hex.
    pub receipt_sha256: Option<String>,
    pub admitted_at: String,
}

impl CacheAdmissionRecord {
    /// Serialize the admission record into RFC 8785 canonical JSON.
    pub fn to_jcs(&self) -> Result<String, ProvenanceError> {
        let val = serde_json::to_value(self)
            .map_err(|e| ProvenanceError::Format(format!("serialize admission: {e}")))?;
        jcs_canonicalize(&val)
    }
}

/// Self-contained bundle exportable alongside `deedar` deeds and `kitline` kits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvenanceBundle {
    pub schema_version: u32,
    pub origin: String,
    pub tree_size: u64,
    pub leaf_index: u64,
    pub root_hex: String,
    pub statement_jcs: String,
    pub scitt_receipt_cbor_b64: String,
    pub oci_referrer_manifest: OciReferrerManifest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_note: Option<String>,
}

impl ProvenanceBundle {
    /// Construct a complete bundle from an in-toto statement, signed SCITT
    /// receipt, subject descriptor, and optional C2SP checkpoint note.
    pub fn build(
        statement: &InTotoStatement,
        scitt_receipt_cbor: &[u8],
        subject: OciDescriptor,
        origin: &str,
        inclusion: &MerkleInclusionProof,
        checkpoint_note: Option<String>,
    ) -> Result<Self, ProvenanceError> {
        let statement_jcs = statement.to_jcs()?;
        let oci_referrer_manifest = OciReferrerManifest::for_scitt_provenance(
            subject,
            statement_jcs.as_bytes(),
            scitt_receipt_cbor,
            origin,
            inclusion.tree_size,
            inclusion.leaf_index,
        );
        Ok(Self {
            schema_version: 1,
            origin: origin.to_string(),
            tree_size: inclusion.tree_size,
            leaf_index: inclusion.leaf_index,
            root_hex: rfc9162::hex(&inclusion.root),
            statement_jcs,
            scitt_receipt_cbor_b64: base64::encode(scitt_receipt_cbor),
            oci_referrer_manifest,
            checkpoint_note,
        })
    }

    /// Decode the embedded statement envelope.
    pub fn decode_scitt_cbor(&self) -> Result<Vec<u8>, ProvenanceError> {
        base64::decode(&self.scitt_receipt_cbor_b64)
            .ok_or_else(|| ProvenanceError::Format("invalid base64 in scittReceiptCborB64".into()))
    }

    /// Serialize the entire bundle into canonical RFC 8785 JCS JSON.
    pub fn to_jcs(&self) -> Result<String, ProvenanceError> {
        let val = serde_json::to_value(self)
            .map_err(|e| ProvenanceError::Format(format!("serialize bundle: {e}")))?;
        jcs_canonicalize(&val)
    }

    /// Convert to a `serde_json::Map` for embedding inside external JSON records.
    pub fn to_json_map(&self) -> Result<Map<String, Value>, ProvenanceError> {
        match serde_json::to_value(self) {
            Ok(Value::Object(map)) => Ok(map),
            Ok(_) => Err(ProvenanceError::Format(
                "bundle did not serialize to object".into(),
            )),
            Err(e) => Err(ProvenanceError::Format(format!("serialize bundle: {e}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rfc9162_tiles::{index::no_keys, MemoryStore, Reader, Writer};

    fn test_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x42u8; 32])
    }

    #[test]
    fn jcs_sorts_keys_by_utf16_code_units() {
        // RFC 8785 §3.2.3: U+E000 (0xE000) sorts before U+1F600 (surrogate 0xD83D 0xDE00)?
        // Wait: 0xD83D < 0xE000 in UTF-16 even though U+1F600 > U+E000 in UTF-8!
        let mut map = Map::new();
        map.insert("\u{e000}".into(), Value::from(1));
        map.insert("\u{1f600}".into(), Value::from(2));
        map.insert("b".into(), Value::from(3));
        map.insert("a".into(), Value::from(4));
        let jcs = jcs_canonicalize(&Value::Object(map)).unwrap();
        assert_eq!(jcs, "{\"a\":4,\"b\":3,\"\u{1f600}\":2,\"\u{e000}\":1}");
    }

    #[test]
    fn cbor_deterministic_roundtrip_and_canonical_map_ordering() {
        let val = CborValue::Tag(
            18,
            Box::new(CborValue::Map(vec![
                (CborValue::Text("zz".into()), CborValue::Bool(true)),
                (CborValue::int(100), CborValue::Null),
                (CborValue::int(-8), CborValue::Bytes(vec![1, 2, 3])),
                (CborValue::int(1), CborValue::Text("eddsa".into())),
            ])),
        );
        let bytes = cbor_encode_deterministic(&val).unwrap();
        let decoded = cbor_decode(&bytes).unwrap();
        // Re-encoding decoded value must be byte-for-byte identical.
        let bytes2 = cbor_encode_deterministic(&decoded).unwrap();
        assert_eq!(bytes, bytes2);
        // Verify canonical key order inside map: 1 (0x01), 100 (0x18 0x64), -8 (0x27), "zz" (0x62 ...).
        let CborValue::Tag(18, inner) = decoded else {
            panic!("expected tag 18");
        };
        let entries = inner.as_map().unwrap();
        assert_eq!(entries[0].0.as_i64(), Some(1));
        assert_eq!(entries[1].0.as_i64(), Some(100));
        assert_eq!(entries[2].0.as_i64(), Some(-8));
        assert_eq!(entries[3].0.as_text(), Some("zz"));
    }

    #[test]
    fn cbor_rejects_non_canonical_and_duplicate_keys() {
        // Non-canonical 1-byte encoding of integer 5: 0x18 0x05 instead of 0x05.
        assert!(cbor_decode(&[0x18, 0x05]).is_err());
        // Duplicate keys on encode.
        let dup = CborValue::Map(vec![
            (CborValue::int(1), CborValue::Bool(true)),
            (CborValue::int(1), CborValue::Bool(false)),
        ]);
        assert!(cbor_encode_deterministic(&dup).is_err());
    }

    #[test]
    fn slsa_scitt_oci_and_cache_admission_end_to_end() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();
        let origin = "example.org/build-log";

        let builder_id = "https://example.org/slurm-builder/v1";
        let predicate = SlsaProvenanceV1 {
            build_definition: SlsaBuildDefinition {
                build_type: "https://example.org/slurm-cargo/v1".into(),
                external_parameters: BTreeMap::new(),
                internal_parameters: BTreeMap::new(),
                resolved_dependencies: Vec::new(),
            },
            run_details: SlsaRunDetails {
                builder: SlsaBuilder {
                    id: builder_id.into(),
                    version: BTreeMap::new(),
                },
                metadata: SlsaBuildMetadata {
                    invocation_id: "01944000-0000-7000-8000-000000000001".into(),
                    started_on: Some("2026-12-31T18:00:00Z".into()),
                    finished_on: Some("2026-12-31T18:01:00Z".into()),
                },
                byproducts: Vec::new(),
            },
        };
        let artifact = b"compiled-binary-bytes";
        let artifact_digest: [u8; 32] = Sha256::digest(artifact).into();
        let artifact_hex = rfc9162::hex(&artifact_digest);
        let stmt = InTotoStatement::slsa_v1(
            vec![Subject::sha256("target/release/demo", &artifact_hex)],
            predicate,
        )
        .unwrap();
        let stmt_jcs = stmt.to_jcs().unwrap();

        // Append canonical statement + cache admission to a real RFC 9162 tile log.
        let store = MemoryStore::new();
        let mut writer = Writer::open(store.clone(), no_keys()).unwrap();
        let stmt_idx = writer.append(stmt_jcs.as_bytes()).unwrap();
        let admit = CacheAdmissionRecord {
            cache_kind: CacheKind::Kache,
            cache_key: "rustc:demo:v1".into(),
            artifact_sha256: artifact_hex.clone(),
            artifact_size: artifact.len() as u64,
            builder_id: builder_id.into(),
            source_digest: Some("bb".repeat(32)),
            receipt_sha256: Some("aa".repeat(32)),
            admitted_at: "2026-12-31T18:01:01Z".into(),
        };
        let admit_stmt = InTotoStatement::cache_admission(
            vec![Subject::sha256("kache/rustc:demo:v1", &artifact_hex)],
            &admit,
        )
        .unwrap();
        let admit_jcs = admit_stmt.to_jcs().unwrap();
        let admit_idx = writer.append(admit_jcs.as_bytes()).unwrap();
        drop(writer);

        let reader = Reader::open(store, no_keys()).unwrap();
        let path = reader.inclusion(stmt_idx).unwrap().unwrap();
        let inclusion = MerkleInclusionProof {
            tree_size: reader.size(),
            leaf_index: stmt_idx,
            path,
            root: reader.root(),
        };

        // Issue & verify embedded SCITT COSE_Sign1 receipt.
        let receipt_cbor = issue_scitt_receipt(
            &sk,
            origin,
            MEDIA_TYPE_INTOTO_JSON,
            stmt_jcs.as_bytes(),
            true,
            &inclusion,
        )
        .unwrap();
        let verified = verify_scitt_receipt(
            &receipt_cbor,
            &vk,
            Some(origin),
            None,
            Some(&reader.root()),
            Some(stmt_jcs.as_bytes()),
        )
        .unwrap();
        assert_eq!(verified.origin, origin);
        assert_eq!(verified.inclusion.leaf_index, stmt_idx);
        assert_eq!(verified.inclusion.tree_size, 2);

        // Tampering with leaf bytes must fail RFC 9162 inclusion check.
        assert!(verify_scitt_receipt(
            &receipt_cbor,
            &vk,
            Some(origin),
            None,
            Some(&reader.root()),
            Some(b"tampered-statement"),
        )
        .is_err());

        // Tampering with origin must fail.
        assert!(
            verify_scitt_receipt(&receipt_cbor, &vk, Some("wrong.org/log"), None, None, None,)
                .is_err()
        );

        // Verify OCI Distribution v1.1 Referrers manifest & ProvenanceBundle.
        let subject_desc = OciDescriptor::from_bytes("application/octet-stream", artifact);
        let bundle =
            ProvenanceBundle::build(&stmt, &receipt_cbor, subject_desc, origin, &inclusion, None)
                .unwrap();
        assert_eq!(bundle.oci_referrer_manifest.schema_version, 2);
        assert_eq!(
            bundle.oci_referrer_manifest.media_type,
            OCI_IMAGE_MANIFEST_V1
        );
        assert_eq!(bundle.oci_referrer_manifest.layers.len(), 2);
        assert_eq!(bundle.decode_scitt_cbor().unwrap(), receipt_cbor);
        let bundle_jcs = bundle.to_jcs().unwrap();
        assert!(bundle_jcs.contains(SLSA_PROVENANCE_V1));

        // Verify cache admission leaf inclusion proof as well.
        let admit_path = reader.inclusion(admit_idx).unwrap().unwrap();
        let admit_inc = MerkleInclusionProof {
            tree_size: reader.size(),
            leaf_index: admit_idx,
            path: admit_path,
            root: reader.root(),
        };
        let admit_receipt = issue_scitt_receipt(
            &sk,
            origin,
            MEDIA_TYPE_INTOTO_JSON,
            admit_jcs.as_bytes(),
            false,
            &admit_inc,
        )
        .unwrap();
        let verified_admit = verify_scitt_receipt(
            &admit_receipt,
            &vk,
            Some(origin),
            Some(admit_jcs.as_bytes()),
            Some(&reader.root()),
            Some(admit_jcs.as_bytes()),
        )
        .unwrap();
        assert_eq!(verified_admit.payload, None);
        assert_eq!(verified_admit.inclusion.leaf_index, admit_idx);
        assert_eq!(verified_admit.inclusion.root, reader.root());

        // Inspect wire CBOR against RFC 9864, RFC 9942, and RFC 9943.
        let CborValue::Tag(CBOR_TAG_COSE_SIGN1, outer_body) = cbor_decode(&receipt_cbor).unwrap()
        else {
            panic!("expected tagged outer COSE_Sign1");
        };
        let outer_fields = outer_body.as_array().unwrap();
        let outer_prot = cbor_decode(outer_fields[0].as_bytes().unwrap()).unwrap();
        assert_eq!(
            outer_prot
                .map_get_int(COSE_HEADER_ALG)
                .and_then(CborValue::as_i64),
            Some(COSE_ALG_ED25519)
        );
        assert!(outer_prot.map_get_int(COSE_HEADER_VDS).is_none());
        let outer_cwt = outer_prot.map_get_int(COSE_HEADER_CWT_CLAIMS).unwrap();
        assert_eq!(
            outer_cwt
                .map_get_int(CWT_CLAIM_ISS)
                .and_then(CborValue::as_text),
            Some(origin)
        );
        assert_eq!(
            outer_cwt
                .map_get_int(CWT_CLAIM_SUB)
                .and_then(CborValue::as_text),
            Some(format!("{origin}#{stmt_idx}").as_str())
        );
        assert!(outer_fields[1].map_get_int(COSE_HEADER_VDP).is_none());
        let nested_receipts = outer_fields[1]
            .map_get_int(COSE_HEADER_RECEIPTS)
            .and_then(CborValue::as_array)
            .unwrap();
        assert_eq!(nested_receipts.len(), 1);
        let nested_bytes = nested_receipts[0].as_bytes().unwrap();

        // The nested RFC 9942 receipt must match receipt::Inclusion byte-for-byte.
        let checkpoint = rfc9162_tiles::Checkpoint::new(origin, reader.size(), reader.root());
        let standalone = receipt::Inclusion {
            checkpoint: &checkpoint,
            index: stmt_idx,
            entry: stmt_jcs.as_bytes(),
            path: &inclusion.path,
        };
        assert_eq!(nested_bytes, standalone.issue(&sk).unwrap().as_slice());
        standalone.verify(nested_bytes, &vk).unwrap();

        // Detached RFC 9942 receipt verification requires leaf_bytes or expected_root.
        assert!(verify_scitt_receipt(&receipt_cbor, &vk, Some(origin), None, None, None).is_err());

        // Root-only verification succeeds with real root and fails on wrong root.
        let by_root = verify_scitt_receipt(
            &receipt_cbor,
            &vk,
            Some(origin),
            None,
            Some(&reader.root()),
            None,
        )
        .unwrap();
        assert_eq!(by_root.inclusion.root, reader.root());
        let wrong_root = [0xffu8; 32];
        assert!(verify_scitt_receipt(
            &receipt_cbor,
            &vk,
            Some(origin),
            None,
            Some(&wrong_root),
            None,
        )
        .is_err());
    }

    #[test]
    fn scitt_rejects_deprecated_alg_flat_vdp_empty_receipts_and_tampered_inner_receipt() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();
        let origin = "example.org/strict-log";
        let payload = b"canonical-statement";
        let sibling = rfc9162::leaf_hash(b"other-leaf");
        let root = rfc9162::node_hash(&rfc9162::leaf_hash(payload), &sibling);
        let inclusion = MerkleInclusionProof {
            tree_size: 2,
            leaf_index: 0,
            path: vec![sibling],
            root,
        };
        let kid = scitt_key_id(origin, &vk);

        // 1. Reject deprecated alg = -8 on outer statement (even with valid signature).
        let legacy_protected = cbor_encode_deterministic(&CborValue::Map(vec![
            (
                CborValue::int(COSE_HEADER_ALG),
                CborValue::int(COSE_ALG_EDDSA),
            ),
            (
                CborValue::int(COSE_HEADER_CONTENT_TYPE),
                CborValue::Text(MEDIA_TYPE_INTOTO_JSON.into()),
            ),
            (
                CborValue::int(COSE_HEADER_KID),
                CborValue::Bytes(kid.to_vec()),
            ),
            (
                CborValue::int(COSE_HEADER_CWT_CLAIMS),
                CborValue::Map(vec![
                    (
                        CborValue::int(CWT_CLAIM_ISS),
                        CborValue::Text(origin.into()),
                    ),
                    (
                        CborValue::int(CWT_CLAIM_SUB),
                        CborValue::Text(format!("{origin}#0")),
                    ),
                ]),
            ),
            (
                CborValue::int(COSE_HEADER_VDS),
                CborValue::int(VDS_RFC9162_SHA256),
            ),
        ]))
        .unwrap();
        let legacy_sig = sk.sign(&cose_sig_structure(&legacy_protected, payload).unwrap());
        let legacy_cbor = cbor_encode_deterministic(&CborValue::Tag(
            CBOR_TAG_COSE_SIGN1,
            Box::new(CborValue::Array(vec![
                CborValue::Bytes(legacy_protected),
                CborValue::Map(vec![(
                    CborValue::int(COSE_HEADER_VDP),
                    CborValue::Map(vec![(
                        CborValue::int(VDP_INCLUSION_PROOF),
                        CborValue::Array(vec![CborValue::Bytes(
                            encode_rfc9942_inclusion_proof(2, 0, &[sibling]).unwrap(),
                        )]),
                    )]),
                )]),
                CborValue::Bytes(payload.to_vec()),
                CborValue::Bytes(legacy_sig.to_bytes().to_vec()),
            ])),
        ))
        .unwrap();
        assert!(verify_scitt_receipt(
            &legacy_cbor,
            &vk,
            Some(origin),
            None,
            Some(&root),
            Some(payload),
        )
        .is_err());

        // 2. Reject outer statement with alg = -19 but flat outer vdp (396) instead of receipts (394).
        let valid_outer_prot = cbor_encode_deterministic(&CborValue::Map(vec![
            (
                CborValue::int(COSE_HEADER_ALG),
                CborValue::int(COSE_ALG_ED25519),
            ),
            (
                CborValue::int(COSE_HEADER_CONTENT_TYPE),
                CborValue::Text(MEDIA_TYPE_INTOTO_JSON.into()),
            ),
            (
                CborValue::int(COSE_HEADER_KID),
                CborValue::Bytes(kid.to_vec()),
            ),
            (
                CborValue::int(COSE_HEADER_CWT_CLAIMS),
                CborValue::Map(vec![
                    (
                        CborValue::int(CWT_CLAIM_ISS),
                        CborValue::Text(origin.into()),
                    ),
                    (
                        CborValue::int(CWT_CLAIM_SUB),
                        CborValue::Text(format!("{origin}#0")),
                    ),
                ]),
            ),
        ]))
        .unwrap();
        let outer_sig = sk.sign(&cose_sig_structure(&valid_outer_prot, payload).unwrap());
        let flat_vdp_cbor = cbor_encode_deterministic(&CborValue::Tag(
            CBOR_TAG_COSE_SIGN1,
            Box::new(CborValue::Array(vec![
                CborValue::Bytes(valid_outer_prot.clone()),
                CborValue::Map(vec![(
                    CborValue::int(COSE_HEADER_VDP),
                    CborValue::Map(vec![(
                        CborValue::int(VDP_INCLUSION_PROOF),
                        CborValue::Array(vec![CborValue::Bytes(
                            encode_rfc9942_inclusion_proof(2, 0, &[sibling]).unwrap(),
                        )]),
                    )]),
                )]),
                CborValue::Bytes(payload.to_vec()),
                CborValue::Bytes(outer_sig.to_bytes().to_vec()),
            ])),
        ))
        .unwrap();
        assert!(verify_scitt_receipt(
            &flat_vdp_cbor,
            &vk,
            Some(origin),
            None,
            Some(&root),
            Some(payload),
        )
        .is_err());

        // 3. Reject empty receipts (394) array.
        let empty_receipts_cbor = cbor_encode_deterministic(&CborValue::Tag(
            CBOR_TAG_COSE_SIGN1,
            Box::new(CborValue::Array(vec![
                CborValue::Bytes(valid_outer_prot.clone()),
                CborValue::Map(vec![(
                    CborValue::int(COSE_HEADER_RECEIPTS),
                    CborValue::Array(Vec::new()),
                )]),
                CborValue::Bytes(payload.to_vec()),
                CborValue::Bytes(outer_sig.to_bytes().to_vec()),
            ])),
        ))
        .unwrap();
        assert!(verify_scitt_receipt(
            &empty_receipts_cbor,
            &vk,
            Some(origin),
            None,
            Some(&root),
            Some(payload),
        )
        .is_err());

        // 4. Tampering with the inner RFC 9942 receipt signature must fail verification.
        let good = issue_scitt_receipt(
            &sk,
            origin,
            MEDIA_TYPE_INTOTO_JSON,
            payload,
            true,
            &inclusion,
        )
        .unwrap();
        let CborValue::Tag(18, outer) = cbor_decode(&good).unwrap() else {
            panic!("expected outer tag 18");
        };
        let mut outer_arr = outer.as_array().unwrap().to_vec();
        let mut inner_bytes = outer_arr[1]
            .map_get_int(COSE_HEADER_RECEIPTS)
            .unwrap()
            .as_array()
            .unwrap()[0]
            .as_bytes()
            .unwrap()
            .to_vec();
        *inner_bytes.last_mut().unwrap() ^= 0x01;
        outer_arr[1] = CborValue::Map(vec![(
            CborValue::int(COSE_HEADER_RECEIPTS),
            CborValue::Array(vec![CborValue::Bytes(inner_bytes)]),
        )]);
        let tampered_inner =
            cbor_encode_deterministic(&CborValue::Tag(18, Box::new(CborValue::Array(outer_arr))))
                .unwrap();
        assert!(verify_scitt_receipt(
            &tampered_inner,
            &vk,
            Some(origin),
            None,
            Some(&root),
            Some(payload),
        )
        .is_err());

        // 5. Single-entry tree (size=1, index=0, path=[]) round-trips cleanly.
        let single_root = rfc9162::leaf_hash(payload);
        let single_inc = MerkleInclusionProof {
            tree_size: 1,
            leaf_index: 0,
            path: Vec::new(),
            root: single_root,
        };
        let single_cbor = issue_scitt_receipt(
            &sk,
            origin,
            MEDIA_TYPE_INTOTO_JSON,
            payload,
            true,
            &single_inc,
        )
        .unwrap();
        let single_v = verify_scitt_receipt(
            &single_cbor,
            &vk,
            Some(origin),
            None,
            Some(&single_root),
            Some(payload),
        )
        .unwrap();
        assert_eq!(single_v.inclusion.tree_size, 1);
        assert!(single_v.inclusion.path.is_empty());
    }
}
