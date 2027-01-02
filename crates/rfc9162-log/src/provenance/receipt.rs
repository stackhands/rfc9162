//! Detached RFC 9942 inclusion receipts for sidecar proofs.
//!
//! This profile uses Ed25519 (RFC 9864), a protected issuer and one
//! RFC9162_SHA256 proof. A reader supplies the signed checkpoint, the
//! original entry bytes and the path from the sidecar proof. Neither the
//! receipt nor the proof supplies the reader's trust policy.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rfc9162_tiles::Checkpoint;

use super::{
    cbor_decode, cbor_encode_deterministic as encode, cose_sig_structure, CborValue as Cbor,
    ProvenanceError as Error, CBOR_TAG_COSE_SIGN1, COSE_ALG_ED25519, COSE_HEADER_ALG,
    COSE_HEADER_CWT_CLAIMS, COSE_HEADER_VDP, COSE_HEADER_VDS, CWT_CLAIM_ISS, VDP_INCLUSION_PROOF,
    VDS_RFC9162_SHA256,
};

/// One sidecar entry at a checkpoint authenticated by the caller.
pub struct Inclusion<'a> {
    /// The checkpoint whose origin, size and root the reader trusts.
    pub checkpoint: &'a Checkpoint,
    /// Zero-based position in this tree.
    pub index: u64,
    /// Exact bytes of the logged change before hashing.
    pub entry: &'a [u8],
    /// Sibling hashes from the entry towards the root.
    pub path: &'a [[u8; 32]],
}

impl Inclusion<'_> {
    fn headers(&self) -> Result<(Vec<u8>, Cbor), Error> {
        let head = self.checkpoint;
        if head.origin.is_empty() || self.path.is_empty() {
            return Err(Error::Format(
                "a receipt needs an issuer and at least one sibling hash".into(),
            ));
        }
        let width = |n| {
            usize::try_from(n).map_err(|_| Error::Format("tree exceeds platform limits".into()))
        };
        if !rfc9162::verify_inclusion(
            &rfc9162::leaf_hash(self.entry),
            width(self.index)?,
            width(head.size)?,
            self.path,
            &rfc9162::hex(&head.root),
        ) {
            return Err(Error::Verify("entry does not reach checkpoint root".into()));
        }
        let issuer = Cbor::Map(vec![(
            Cbor::int(CWT_CLAIM_ISS),
            Cbor::Text(head.origin.clone()),
        )]);
        let protected = encode(&Cbor::Map(vec![
            (Cbor::int(COSE_HEADER_ALG), Cbor::int(COSE_ALG_ED25519)),
            (Cbor::int(COSE_HEADER_CWT_CLAIMS), issuer),
            (Cbor::int(COSE_HEADER_VDS), Cbor::int(VDS_RFC9162_SHA256)),
        ]))?;

        // RFC 9942 section 5.2.1 carries an array of CBOR byte strings.
        // The root is the detached payload and stays out of the proof.
        let hashes = self.path.iter().map(|hash| Cbor::Bytes(hash.to_vec()));
        let proof = encode(&Cbor::Array(vec![
            Cbor::Unsigned(head.size),
            Cbor::Unsigned(self.index),
            Cbor::Array(hashes.collect()),
        ]))?;
        let proofs = Cbor::Map(vec![(
            Cbor::int(VDP_INCLUSION_PROOF),
            Cbor::Array(vec![Cbor::Bytes(proof)]),
        )]);
        Ok((
            protected,
            Cbor::Map(vec![(Cbor::int(COSE_HEADER_VDP), proofs)]),
        ))
    }

    /// Sign the root after verifying that the entry reaches it.
    /// The caller authorizes the signer for this checkpoint.
    pub fn issue(&self, key: &SigningKey) -> Result<Vec<u8>, Error> {
        let (protected, proofs) = self.headers()?;
        let message = cose_sig_structure(&protected, &self.checkpoint.root)?;
        let signature = key.sign(&message);
        let fields = Cbor::Array(vec![
            Cbor::Bytes(protected),
            proofs,
            Cbor::Null,
            Cbor::Bytes(signature.to_bytes().to_vec()),
        ]);
        encode(&Cbor::Tag(CBOR_TAG_COSE_SIGN1, Box::new(fields)))
    }

    /// Verify the detached signature and the exact inclusion for this entry.
    /// Accept only the sidecar profile with the expected issuer and proof.
    pub fn verify(&self, receipt: &[u8], key: &VerifyingKey) -> Result<(), Error> {
        let (protected, proofs) = self.headers()?;
        let Cbor::Tag(CBOR_TAG_COSE_SIGN1, body) = cbor_decode(receipt)? else {
            return Err(Error::Format("expected a tagged COSE Sign1 receipt".into()));
        };
        let Some([Cbor::Bytes(header), witness, Cbor::Null, Cbor::Bytes(raw)]) = body.as_array()
        else {
            return Err(Error::Format(
                "expected a detached COSE Sign1 receipt".into(),
            ));
        };
        if header != &protected || witness != &proofs {
            return Err(Error::Verify(
                "receipt does not match the sidecar proof".into(),
            ));
        }
        let signature = Signature::from_slice(raw)
            .map_err(|_| Error::Format("expected an Ed25519 signature".into()))?;
        let message = cose_sig_structure(header, &self.checkpoint.root)?;
        key.verify_strict(&message, &signature)
            .map_err(|_| Error::Verify("invalid checkpoint receipt signature".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rfc9162::{hex, leaf_hash, node_hash, verify_inclusion};

    #[test]
    fn a_single_entry_still_has_an_ordinary_empty_path() {
        let entry = b"input";
        let root = leaf_hash(entry);
        assert!(verify_inclusion(&root, 0, 1, &[], &hex(&root)));
        let head = Checkpoint::new("example.org/inputs", 1, root);
        let one = Inclusion {
            checkpoint: &head,
            index: 0,
            entry,
            path: &[],
        };
        let key = SigningKey::from_bytes(&[31; 32]);
        assert!(matches!(one.issue(&key), Err(Error::Format(_))));
    }

    #[test]
    fn a_root_signature_and_a_specific_entry_must_both_check() {
        let key = SigningKey::from_bytes(&[32; 32]);
        let (a, b, c) = (leaf_hash(b"a"), leaf_hash(b"b"), leaf_hash(b"c"));
        let left = node_hash(&a, &b);
        let root = node_hash(&left, &c);
        let head = Checkpoint::new("example.org/log", 3, root);
        let first = Inclusion {
            checkpoint: &head,
            index: 0,
            entry: b"a",
            path: &[b, c],
        };
        let last = Inclusion {
            checkpoint: &head,
            index: 2,
            entry: b"c",
            path: &[left],
        };
        let signature = first.issue(&key).unwrap();
        first.verify(&signature, &key.verifying_key()).unwrap();
        let other = last.issue(&key).unwrap();
        last.verify(&other, &key.verifying_key()).unwrap();
        assert!(last.verify(&signature, &key.verifying_key()).is_err());

        let different = Checkpoint::new("example.org/other", 3, root);
        let unrelated = Inclusion {
            checkpoint: &different,
            ..last
        };
        assert!(unrelated.verify(&other, &key.verifying_key()).is_err());
        let mut changed = signature;
        *changed.last_mut().unwrap() ^= 1;
        assert!(first.verify(&changed, &key.verifying_key()).is_err());
        let wrong = Inclusion {
            entry: b"d",
            ..first
        };
        assert!(wrong.issue(&key).is_err());
    }
}
