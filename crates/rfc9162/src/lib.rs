//! An append-only Merkle log hashed as RFC 9162 (doi:10.17487/RFC9162):
//! leaf `SHA-256(0x00 || entry)`, node `SHA-256(0x01 || left || right)`.
//! An inclusion proof ties one leaf to a root. A consistency proof ties an
//! older root to a later root that appends. [`Head::material`] is the bytes
//! a signature covers.
//!
//! The functions take leaf hashes. Each caller chooses its record bytes.
//! Storage and a signed-note envelope live in `rfc9162-tiles` and
//! `rfc9162-log`. Comparing two logs shown to two readers is a gossip step
//! outside this crate.
//!
//! ```
//! use rfc9162::{inclusion_proof, leaf_hash, verify_inclusion, Head};
//!
//! let leaves: Vec<[u8; 32]> = ["alpha", "beta", "gamma"]
//!     .iter()
//!     .map(|record| leaf_hash(record.as_bytes()))
//!     .collect();
//! let head = Head::over(&leaves);
//! let path = inclusion_proof(&leaves, 1).unwrap();
//! assert!(verify_inclusion(&leaves[1], 1, head.size, &path, &head.root));
//! ```

use sha2::{Digest, Sha256};

/// Leaf hash, `SHA-256(0x00 || entry)`.
#[must_use]
pub fn leaf_hash(material: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(material);
    hasher.finalize().into()
}

/// Interior hash, `SHA-256(0x01 || left || right)`.
#[must_use]
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// The Merkle root over `leaves`, RFC 9162 section 2.1: the tree splits at
/// the largest power of two below the width, which is the shape the proofs
/// below are sound over.
#[must_use]
pub fn root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves {
        [] => Sha256::digest([]).into(),
        [one] => *one,
        _ => {
            let split = split_point(leaves.len());
            node_hash(&root(&leaves[..split]), &root(&leaves[split..]))
        }
    }
}

/// The largest power of two strictly below `width`, which is where a tree of
/// that width divides.
fn split_point(width: usize) -> usize {
    if width <= 2 {
        return 1;
    }
    1usize << (usize::BITS - 1 - (width - 1).leading_zeros())
}

/// What a store publishes: how many entries it has, and the root over them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// Number of entries the root covers.
    pub size: usize,
    /// Merkle root, in the lower-case hex [`hex`] writes. The verify
    /// functions compare roots as that text, so the same root in upper case
    /// does not verify, and [`Head::material`] covers it as written.
    pub root: String,
}

impl Head {
    /// The head over a set of leaves.
    #[must_use]
    pub fn over(leaves: &[[u8; 32]]) -> Self {
        Self {
            size: leaves.len(),
            root: hex(&root(leaves)),
        }
    }

    /// Bytes for a signature to cover: `domain`, size and root, tab-separated.
    /// The domain names the log, so a head signed for one log is not a head of
    /// another. A log with its own signed format, as deedar's is, need not
    /// call this.
    ///
    /// This joins the fields as they are and checks neither. A domain with a
    /// tab in it moves the field boundaries: `"a\t5"` with size 6 and `"a"`
    /// with size 5 and a root that starts `6\t` are the same bytes. Sign and
    /// verify through [`Head::checked_material`], which gives these bytes
    /// for every well-formed head and refuses the rest.
    #[must_use]
    pub fn material(&self, domain: &str) -> Vec<u8> {
        format!("{domain}\t{}\t{}", self.size, self.root).into_bytes()
    }

    /// [`Head::material`], refused when the bytes would not read back as
    /// this head under this domain: a `domain` holding a tab, a newline, a
    /// carriage return or any other control character, or a `root` that is
    /// not the 64 lower-case hex characters [`hex`] writes. A signer signs
    /// these bytes and a verifier rebuilds them the same way, so neither
    /// side accepts a domain the other would split differently.
    pub fn checked_material(&self, domain: &str) -> Result<Vec<u8>, MaterialError> {
        check_domain(domain)?;
        if from_hex(&self.root).is_none() {
            return Err(MaterialError::Root);
        }
        Ok(self.material(domain))
    }

    /// The head that signed bytes spell under `domain`: exactly `domain`, a
    /// tab, the decimal size without leading zeros, a tab and the root, with
    /// nothing after it. The domain is held to the rule of
    /// [`Head::checked_material`], so the bytes have one reading.
    pub fn from_material(material: &[u8], domain: &str) -> Result<Self, MaterialError> {
        check_domain(domain)?;
        let text = std::str::from_utf8(material).map_err(|_| MaterialError::Form)?;
        let rest = text
            .strip_prefix(domain)
            .and_then(|rest| rest.strip_prefix('\t'))
            .ok_or(MaterialError::Form)?;
        let (size, root) = rest.split_once('\t').ok_or(MaterialError::Form)?;
        if size.is_empty()
            || !size.bytes().all(|b| b.is_ascii_digit())
            || (size != "0" && size.starts_with('0'))
        {
            return Err(MaterialError::Form);
        }
        let size: usize = size.parse().map_err(|_| MaterialError::Form)?;
        if from_hex(root).is_none() {
            return Err(MaterialError::Root);
        }
        Ok(Self {
            size,
            root: root.to_string(),
        })
    }
}

/// Why a head and a domain are not bytes a signature may cover, or why
/// bytes are not a head under a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaterialError {
    /// The domain holds a tab, a newline, a carriage return or another
    /// control character.
    Domain,
    /// The root is not 64 lower-case hex characters.
    Root,
    /// The bytes are not the domain, a canonical decimal size and a root,
    /// tab-separated.
    Form,
}

impl std::fmt::Display for MaterialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Domain => "the domain holds a tab, a line break or another control character",
            Self::Root => "the root is not 64 lower-case hex characters",
            Self::Form => "the bytes are not the domain, a decimal size and a root, tab-separated",
        })
    }
}

impl std::error::Error for MaterialError {}

/// A domain is one field of tab-separated text: no control character, which
/// covers the tab that separates fields and the line breaks a log line or a
/// note would end on.
fn check_domain(domain: &str) -> Result<(), MaterialError> {
    if domain.chars().any(char::is_control) {
        return Err(MaterialError::Domain);
    }
    Ok(())
}

/// The audit path for the leaf at `index`, RFC 9162 section 2.1.3: sibling
/// subtree roots, innermost first.
#[must_use]
pub fn inclusion_proof(leaves: &[[u8; 32]], index: usize) -> Option<Vec<[u8; 32]>> {
    if index >= leaves.len() {
        return None;
    }
    if leaves.len() == 1 {
        return Some(Vec::new());
    }
    let split = split_point(leaves.len());
    Some(if index < split {
        let mut path = inclusion_proof(&leaves[..split], index)?;
        path.push(root(&leaves[split..]));
        path
    } else {
        let mut path = inclusion_proof(&leaves[split..], index - split)?;
        path.push(root(&leaves[..split]));
        path
    })
}

/// Whether `leaf` sits at `index` of a tree of `size` leaves with that root.
/// `root_hex` is the lower-case hex [`hex`] writes, as in [`Head::root`];
/// any other spelling of the root does not verify.
#[must_use]
pub fn verify_inclusion(
    leaf: &[u8; 32],
    index: usize,
    size: usize,
    path: &[[u8; 32]],
    root_hex: &str,
) -> bool {
    if index >= size {
        return false;
    }
    let mut hash = *leaf;
    let (mut at, mut last) = (index, size - 1);
    let mut steps = path.iter();
    while last > 0 {
        let Some(step) = steps.next() else {
            return false;
        };
        // A right-hand node, or the last node at this level, joins from the
        // left; anything else joins from the right.
        if at % 2 == 1 || at == last {
            hash = node_hash(step, &hash);
            while at != 0 && at % 2 == 0 {
                at /= 2;
                last /= 2;
            }
        } else {
            hash = node_hash(&hash, step);
        }
        at /= 2;
        last /= 2;
    }
    steps.next().is_none() && hex(&hash) == root_hex
}

/// The consistency proof that a tree of `old` leaves is a prefix of these,
/// RFC 9162 section 2.1.4. The nodes recompute both roots; a rewritten log
/// cannot produce a set that yields both. `None` when `old` is zero or wider
/// than the tree.
#[must_use]
pub fn consistency_proof(leaves: &[[u8; 32]], old: usize) -> Option<Vec<[u8; 32]>> {
    if old == 0 || old > leaves.len() {
        return None;
    }
    Some(subproof(leaves, old, true))
}

/// The RFC's SUBPROOF. `known` is whether the reader already holds the root of
/// the subtree being described, which is true exactly when it is the old tree
/// itself and so never needs sending.
fn subproof(leaves: &[[u8; 32]], old: usize, known: bool) -> Vec<[u8; 32]> {
    if old == leaves.len() {
        return if known {
            Vec::new()
        } else {
            vec![root(leaves)]
        };
    }
    let split = split_point(leaves.len());
    if old <= split {
        let mut path = subproof(&leaves[..split], old, known);
        path.push(root(&leaves[split..]));
        path
    } else {
        let mut path = subproof(&leaves[split..], old - split, false);
        path.push(root(&leaves[..split]));
        path
    }
}

/// Whether the tree of `old` leaves with `old_root` is a prefix of the tree of
/// `new` leaves with `new_root`; both roots are recomputed from `path`. Both
/// are the lower-case hex [`hex`] writes, as in [`Head::root`]; any other
/// spelling does not verify.
#[must_use]
pub fn verify_consistency(
    old: usize,
    old_root: &str,
    new: usize,
    new_root: &str,
    path: &[[u8; 32]],
) -> bool {
    if old == 0 || old > new {
        return false;
    }
    if old == new {
        // Nothing was added, so there is nothing to send and the two heads
        // have to be the same head.
        return path.is_empty() && old_root == new_root;
    }
    // When the old tree is a whole subtree its root was never sent, because
    // the reader is the one holding it.
    let (seed, rest) = if old.is_power_of_two() {
        let Some(seed) = from_hex(old_root) else {
            return false;
        };
        (seed, path)
    } else {
        let Some((head, rest)) = path.split_first() else {
            return false;
        };
        (*head, rest)
    };

    let (mut at, mut last) = (old - 1, new - 1);
    while at % 2 == 1 {
        at /= 2;
        last /= 2;
    }
    let (mut from_old, mut from_new) = (seed, seed);
    for step in rest {
        if last == 0 {
            return false;
        }
        if at % 2 == 1 || at == last {
            from_old = node_hash(step, &from_old);
            from_new = node_hash(step, &from_new);
            while at != 0 && at % 2 == 0 {
                at /= 2;
                last /= 2;
            }
        } else {
            from_new = node_hash(&from_new, step);
        }
        at /= 2;
        last /= 2;
    }
    last == 0 && hex(&from_old) == old_root && hex(&from_new) == new_root
}

/// A 32 byte hash from the lower-case hex [`hex`] writes, or nothing when the
/// text is not that.
#[must_use]
pub fn from_hex(text: &str) -> Option<[u8; 32]> {
    // `from_str_radix` alone also reads `+b` as `0b` and `B` as `b`, so a
    // proof with a changed byte would still check.
    if text.len() != 64 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        let pair = std::str::from_utf8(pair).ok()?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

/// Hex, lower case, fixed width.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<[u8; 32]> {
        (0..n)
            .map(|i| leaf_hash(format!("deed-{i}").as_bytes()))
            .collect()
    }

    /// A leaf and a node hash differently over the same bytes, which is what
    /// stops a leaf being presented as an interior node.
    #[test]
    fn a_leaf_is_not_a_node() {
        let left = leaf_hash(b"a");
        let right = leaf_hash(b"b");
        let parent = node_hash(&left, &right);
        let mut joined = Vec::new();
        joined.extend_from_slice(&left);
        joined.extend_from_slice(&right);
        assert_ne!(parent, leaf_hash(&joined));
    }

    /// Every leaf proves in, at every tree size, including the odd ones where
    /// a node is carried up a level with no sibling.
    #[test]
    fn every_leaf_proves_in() {
        for size in 1..=33usize {
            let set = leaves(size);
            let head = Head::over(&set);
            assert_eq!(head.size, size);
            for index in 0..size {
                let path = inclusion_proof(&set, index).expect("a path");
                assert!(
                    verify_inclusion(&set[index], index, size, &path, &head.root),
                    "size {size} index {index}"
                );
            }
        }
    }

    /// The proof is for one leaf at one place. A verifier that accepted it for
    /// another would be checking nothing.
    #[test]
    fn a_proof_does_not_travel() {
        let set = leaves(8);
        let head = Head::over(&set);
        let path = inclusion_proof(&set, 3).expect("a path");
        assert!(verify_inclusion(&set[3], 3, 8, &path, &head.root));
        // Same path, different leaf.
        assert!(!verify_inclusion(&set[4], 3, 8, &path, &head.root));
        // Same leaf, different place.
        assert!(!verify_inclusion(&set[3], 4, 8, &path, &head.root));
        // Same everything, a root the store did not publish.
        assert!(!verify_inclusion(&set[3], 3, 8, &path, &"0".repeat(64)));
        // A truncated path leaves the hash short of the root.
        assert!(!verify_inclusion(&set[3], 3, 8, &path[..2], &head.root));
    }

    /// Every prefix of every tree up to the bound proves it is a prefix.
    #[test]
    fn every_prefix_proves_it_is_one() {
        for new in 1..=33usize {
            let all = leaves(new);
            let later = Head::over(&all);
            for old in 1..=new {
                let earlier = Head::over(&all[..old]);
                let path = consistency_proof(&all, old).expect("a proof");
                assert!(
                    verify_consistency(old, &earlier.root, new, &later.root, &path),
                    "size {old} is not proving a prefix of {new}"
                );
            }
        }
    }

    /// A log rewritten wholesale passes inclusion and fails consistency.
    #[test]
    fn a_rewritten_log_cannot_extend_the_head_it_replaced() {
        let honest = leaves(8);
        let published = Head::over(&honest);

        // The store drops what it published at index 2 and appends two more,
        // so the tree is the same width it would honestly have been.
        let mut rewritten: Vec<[u8; 32]> = honest.clone();
        rewritten.remove(2);
        rewritten.push(leaf_hash(b"deed-8"));
        rewritten.push(leaf_hash(b"deed-9"));
        let now = Head::over(&rewritten);

        // Inclusion against the new head is fine for everything in it, which
        // is exactly why inclusion alone does not answer this.
        let path = inclusion_proof(&rewritten, 0).expect("a path");
        assert!(verify_inclusion(
            &rewritten[0],
            0,
            now.size,
            &path,
            &now.root
        ));

        // Consistency is not: no proof the store can offer makes the head it
        // published an ancestor of the one it publishes now.
        let offered = consistency_proof(&rewritten, published.size).expect("a proof");
        assert!(
            !verify_consistency(
                published.size,
                &published.root,
                now.size,
                &now.root,
                &offered
            ),
            "a rewritten log passed as an extension"
        );
    }

    /// A proof for one pair of heads does not check another, and a shortened
    /// or padded one does not check at all.
    #[test]
    fn a_consistency_proof_does_not_travel() {
        let all = leaves(12);
        let later = Head::over(&all);
        let earlier = Head::over(&all[..5]);
        let path = consistency_proof(&all, 5).expect("a proof");
        assert!(verify_consistency(5, &earlier.root, 12, &later.root, &path));

        // A different old size.
        let other = Head::over(&all[..6]);
        assert!(!verify_consistency(6, &other.root, 12, &later.root, &path));
        // A root nobody published.
        assert!(!verify_consistency(
            5,
            &"0".repeat(64),
            12,
            &later.root,
            &path
        ));
        // Truncated, and padded.
        assert!(!verify_consistency(
            5,
            &earlier.root,
            12,
            &later.root,
            &path[..1]
        ));
        let mut padded = path.clone();
        padded.push([0u8; 32]);
        assert!(!verify_consistency(
            5,
            &earlier.root,
            12,
            &later.root,
            &padded
        ));
        // Backwards is not a prefix.
        assert!(!verify_consistency(
            12,
            &later.root,
            5,
            &earlier.root,
            &path
        ));
        // And an empty tree has no prefix to speak of.
        assert!(consistency_proof(&all, 0).is_none());
        assert!(consistency_proof(&all, 13).is_none());
    }

    /// Dropping a deed changes the root, which is the whole point: a store
    /// that removes one cannot publish a head that still covers it.
    #[test]
    fn removing_an_entry_moves_the_root() {
        let set = leaves(6);
        let full = Head::over(&set);
        let mut short = set.clone();
        short.remove(2);
        let missing = Head::over(&short);
        assert_ne!(full.root, missing.root);
        assert_ne!(full.size, missing.size);
        // And the proof the store issued before the removal no longer checks.
        let path = inclusion_proof(&set, 2).expect("a path");
        assert!(!verify_inclusion(
            &set[2],
            2,
            short.len(),
            &path,
            &missing.root
        ));
    }

    /// The empty tree has a defined root rather than a panic, because a store
    /// publishes a head before it holds anything.
    #[test]
    fn an_empty_log_still_has_a_head() {
        let head = Head::over(&[]);
        assert_eq!(head.size, 0);
        assert_eq!(head.root.len(), 64);
        assert!(inclusion_proof(&[], 0).is_none());
    }

    /// A well-formed head gives the same bytes checked and unchecked, and
    /// reads back from them. A domain with a tab, a line break or another
    /// control character is refused on the signing side and on the
    /// verifying side, and so is a root that is not the hex [`hex`] writes.
    #[test]
    fn material_is_checked_on_both_sides_and_unchanged_for_a_sound_head() {
        let head = Head::over(&leaves(8));
        let bytes = head.checked_material("example.org/log").expect("sound");
        assert_eq!(bytes, head.material("example.org/log"));
        assert_eq!(
            bytes,
            format!("example.org/log\t8\t{}", head.root).into_bytes()
        );
        assert_eq!(
            Head::from_material(&bytes, "example.org/log"),
            Ok(head.clone())
        );
        let empty = Head::over(&[]);
        let bytes = empty.checked_material("").expect("sound");
        assert_eq!(Head::from_material(&bytes, ""), Ok(empty));

        for domain in ["a\t5", "a\n", "a\rb", "a\u{0}b", "\u{85}", "\u{1b}[0m"] {
            assert_eq!(
                head.checked_material(domain),
                Err(MaterialError::Domain),
                "{domain:?}"
            );
            assert_eq!(
                Head::from_material(&head.material(domain), domain),
                Err(MaterialError::Domain),
                "{domain:?}"
            );
        }
        // The bytes a tab in the domain makes do not read as a head of the
        // shorter domain either.
        assert!(Head::from_material(&head.material("a\t5"), "a").is_err());

        let upper = Head {
            size: head.size,
            root: head.root.to_uppercase(),
        };
        assert_eq!(upper.checked_material("a-log"), Err(MaterialError::Root));
        let sound = head.material("a-log");
        assert_eq!(
            Head::from_material(&upper.material("a-log"), "a-log"),
            Err(MaterialError::Root)
        );
        assert!(Head::from_material(&sound, "another-log").is_err());
        let mut trailing = sound.clone();
        trailing.push(b'\n');
        assert!(Head::from_material(&trailing, "a-log").is_err());
        let padded = format!("a-log\t08\t{}", head.root).into_bytes();
        assert_eq!(
            Head::from_material(&padded, "a-log"),
            Err(MaterialError::Form)
        );
        assert_eq!(
            Head::from_material(&sound[..sound.len() - 1], "a-log"),
            Err(MaterialError::Root)
        );
    }

    /// A root is the lower-case hex a signature over [`Head::material`]
    /// covers. The same root in upper case is not that head and verifies
    /// nothing, on either path the consistency check takes.
    #[test]
    fn a_root_in_upper_case_does_not_verify() {
        let all = leaves(12);
        let later = Head::over(&all);
        let upper = later.root.to_uppercase();
        assert_ne!(upper, later.root);
        let path = inclusion_proof(&all, 3).expect("a path");
        assert!(verify_inclusion(&all[3], 3, 12, &path, &later.root));
        assert!(!verify_inclusion(&all[3], 3, 12, &path, &upper));
        for old in [4, 5] {
            let earlier = Head::over(&all[..old]);
            let proof = consistency_proof(&all, old).expect("a proof");
            let earlier_upper = earlier.root.to_uppercase();
            assert!(verify_consistency(
                old,
                &earlier.root,
                12,
                &later.root,
                &proof
            ));
            assert!(!verify_consistency(
                old,
                &earlier_upper,
                12,
                &later.root,
                &proof
            ));
            assert!(!verify_consistency(old, &earlier.root, 12, &upper, &proof));
        }
        assert!(!verify_consistency(12, &upper, 12, &later.root, &[]));
        assert!(from_hex(&upper).is_none());
    }

    #[test]
    fn a_wide_split_does_not_overflow() {
        fn checked(width: usize) -> Option<usize> {
            let mut split = 1usize;
            loop {
                let prod = split.checked_mul(2)?;
                if prod >= width {
                    return Some(split);
                }
                split = prod;
            }
        }

        for width in 0..=4096 {
            assert_eq!(split_point(width), checked(width).unwrap(), "{width}");
        }
        let half = 1usize << (usize::BITS - 1);
        assert_eq!(split_point(half), checked(half).unwrap());
        assert_eq!(split_point(half), half >> 1);
        assert!(checked(half + 1).is_none());
        assert_eq!(split_point(half + 1), half);
        assert!(checked(usize::MAX).is_none());
        assert_eq!(split_point(usize::MAX), half);
    }
}
