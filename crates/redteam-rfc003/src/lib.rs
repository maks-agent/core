//! Executable red-team model of the `HTLC_OR_MULTISIG` template proposed in
//! RFC-003 / PR #35, Section 3.4:
//!
//! > Commitment: `k (u8) || n (u8) || merkle_root(pk_1..pk_n) ||
//! > optional_hashlock (32 B) || timeout_height (u64)` (`1 <= k <= n <= 15`)
//! > Witness: `k` `(pk, merkle_proof, sig)` tuples + optional preimage
//!
//! The proposal never states that the `k` tuples must come from *distinct*
//! public keys (or distinct Merkle leaf positions), and never defines which
//! witness fields authorize the hashlock branch versus the timeout branch.
//! This crate implements the template exactly as written and shows:
//!
//! 1. **Tuple replay:** one signer satisfies any `k`-of-`n` (including
//!    15-of-15) by repeating the same `(pk, merkle_proof, sig)` tuple `k`
//!    times. A 2-of-3 vault / channel / atomic-swap leg is spendable by a
//!    single key holder.
//! 2. **Branch ambiguity:** two verifiers that both follow the written spec
//!    disagree on the same HTLC witness (preimage-only vs. preimage + `k`
//!    signatures; timeout refund key undefined) — a consensus-split surface
//!    if ossified as written.
//! 3. **CSV boundary ambiguity:** `valid iff confirmations >= rel_blocks`
//!    does not define `confirmations`, so the two natural readings diverge
//!    by one block at the boundary.
//!
//! Signature validity and hashing are abstracted with toy functions: the
//! flaws are in the counting / branch logic and are independent of the
//! signature scheme (SLH-DSA) and hash function chosen. A `verify_fixed`
//! reference implementation shows the minimal patch (distinct-key set).

pub type Digest = [u8; 32];
pub type PubKey = [u8; 32];

/// Toy hash (FNV-1a style expansion). NOT cryptographic; see crate docs.
pub fn toy_hash(parts: &[&[u8]]) -> Digest {
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ (i as u64).wrapping_mul(0x9e37_79b9);
        for part in parts {
            for &b in part.iter() {
                h ^= b as u64;
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
            h ^= 0xff;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        *slot = (h >> 32) as u8 ^ h as u8;
    }
    out
}

pub fn leaf_hash(pk: &PubKey) -> Digest {
    toy_hash(&[pk])
}

fn node_hash(left: &Digest, right: &Digest) -> Digest {
    toy_hash(&[left, right])
}

/// Builds a Merkle root over `pks`, padding by duplicating the last leaf
/// (the proposal does not specify padding for non-power-of-two `n` either).
pub fn merkle_root(pks: &[PubKey]) -> Digest {
    assert!(!pks.is_empty());
    let mut level: Vec<Digest> = pks.iter().map(leaf_hash).collect();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().unwrap());
        }
        level = level
            .chunks_exact(2)
            .map(|pair| node_hash(&pair[0], &pair[1]))
            .collect();
    }
    level[0]
}

/// One proof step: sibling digest and whether the sibling is on the left.
pub type ProofStep = (bool, Digest);

pub fn merkle_proof(pks: &[PubKey], mut index: usize) -> Vec<ProofStep> {
    assert!(index < pks.len());
    let mut level: Vec<Digest> = pks.iter().map(leaf_hash).collect();
    let mut proof = Vec::new();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().unwrap());
        }
        let sibling = if index % 2 == 0 { index + 1 } else { index - 1 };
        proof.push((index % 2 == 1, level[sibling]));
        level = level
            .chunks_exact(2)
            .map(|pair| node_hash(&pair[0], &pair[1]))
            .collect();
        index /= 2;
    }
    proof
}

pub fn verify_proof(pk: &PubKey, proof: &[ProofStep], root: &Digest) -> bool {
    let mut cur = leaf_hash(pk);
    for (sibling_is_left, sibling) in proof {
        cur = if *sibling_is_left {
            node_hash(sibling, &cur)
        } else {
            node_hash(&cur, sibling)
        };
    }
    &cur == root
}

/// Toy signature: valid iff it is the deterministic tag of the key.
/// Abstracts SLH-DSA verification; replay works with a real signature too,
/// because the same valid signature can simply be copied `k` times.
pub fn sign(pk: &PubKey) -> Digest {
    toy_hash(&[b"sig", pk])
}

pub fn verify_sig(pk: &PubKey, sig: &Digest) -> bool {
    &sign(pk) == sig
}

/// One witness tuple as specified: `(pk, merkle_proof, sig)`.
#[derive(Clone)]
pub struct WitnessTuple {
    pub pk: PubKey,
    pub proof: Vec<ProofStep>,
    pub sig: Digest,
}

/// The template verifier **as literally specified** in PR #35 §3.4:
/// `k` tuples, each with a valid Merkle proof and signature.
/// No distinctness requirement on keys or leaf positions is stated.
pub fn verify_spec_literal(k: usize, root: &Digest, tuples: &[WitnessTuple]) -> bool {
    tuples.len() >= k
        && tuples
            .iter()
            .all(|t| verify_proof(&t.pk, &t.proof, root) && verify_sig(&t.pk, &t.sig))
}

/// Minimal fix: require `k` *distinct* public keys.
pub fn verify_fixed(k: usize, root: &Digest, tuples: &[WitnessTuple]) -> bool {
    let mut seen: Vec<PubKey> = Vec::new();
    for t in tuples {
        if !verify_proof(&t.pk, &t.proof, root) || !verify_sig(&t.pk, &t.sig) {
            return false;
        }
        if !seen.contains(&t.pk) {
            seen.push(t.pk);
        }
    }
    seen.len() >= k
}

/// HTLC witness fields named by the proposal: `k` tuples + optional preimage.
pub struct HtlcWitness {
    pub tuples: Vec<WitnessTuple>,
    pub preimage: Option<Digest>,
}

/// Reading A of the spec: the hashlock branch is authorized by the preimage
/// alone (classic HTLC claim); signatures are for the multisig branch.
pub fn verify_htlc_reading_a(
    _k: usize,
    _root: &Digest,
    hashlock: &Digest,
    _height: u64,
    _timeout_height: u64,
    witness: &HtlcWitness,
) -> bool {
    match &witness.preimage {
        Some(p) => &toy_hash(&[p]) == hashlock,
        None => false,
    }
}

/// Reading B of the spec: the witness is always `k` tuples, and the preimage
/// is an *additional* requirement on the claim branch; after
/// `timeout_height` the `k` tuples alone authorize a refund. The proposal
/// does not name a separate refund key, so the same `k`-of-`n` set is the
/// only candidate.
pub fn verify_htlc_reading_b(
    k: usize,
    root: &Digest,
    hashlock: &Digest,
    height: u64,
    timeout_height: u64,
    witness: &HtlcWitness,
) -> bool {
    if !verify_spec_literal(k, root, &witness.tuples) {
        return false;
    }
    match &witness.preimage {
        Some(p) => &toy_hash(&[p]) == hashlock,
        None => height >= timeout_height,
    }
}

/// CSV template, PR #35 §3.4: "valid iff confirmations >= rel_blocks".
/// `confirmations` is never defined. Reading 1 counts the block containing
/// the UTXO; reading 2 is the height difference. They diverge at the
/// boundary block.
pub fn csv_valid_reading_1(utxo_height: u64, spend_height: u64, rel_blocks: u64) -> bool {
    spend_height >= utxo_height && (spend_height - utxo_height + 1) >= rel_blocks
}

pub fn csv_valid_reading_2(utxo_height: u64, spend_height: u64, rel_blocks: u64) -> bool {
    spend_height >= utxo_height && (spend_height - utxo_height) >= rel_blocks
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: u8) -> PubKey {
        let mut pk = [0u8; 32];
        pk[0] = id;
        pk
    }

    fn tuple(pks: &[PubKey], index: usize) -> WitnessTuple {
        WitnessTuple {
            pk: pks[index],
            proof: merkle_proof(pks, index),
            sig: sign(&pks[index]),
        }
    }

    #[test]
    fn single_signer_replays_tuple_to_satisfy_2_of_3() {
        let pks = [key(1), key(2), key(3)];
        let root = merkle_root(&pks);
        // Only key(1)'s holder participates; the tuple is copied twice.
        let witness = vec![tuple(&pks, 0), tuple(&pks, 0)];
        assert!(verify_spec_literal(2, &root, &witness));
        assert!(!verify_fixed(2, &root, &witness));
    }

    #[test]
    fn single_signer_replays_tuple_to_satisfy_15_of_15() {
        let pks: Vec<PubKey> = (1..=15u8).map(key).collect();
        let root = merkle_root(&pks);
        let witness: Vec<WitnessTuple> = (0..15).map(|_| tuple(&pks, 7)).collect();
        assert!(verify_spec_literal(15, &root, &witness));
        assert!(!verify_fixed(15, &root, &witness));
    }

    #[test]
    fn honest_distinct_signers_pass_both_verifiers() {
        let pks = [key(1), key(2), key(3)];
        let root = merkle_root(&pks);
        let witness = vec![tuple(&pks, 0), tuple(&pks, 2)];
        assert!(verify_spec_literal(2, &root, &witness));
        assert!(verify_fixed(2, &root, &witness));
    }

    #[test]
    fn htlc_branch_readings_diverge_on_same_witness() {
        let pks = [key(1), key(2), key(3)];
        let root = merkle_root(&pks);
        let preimage = key(42);
        let hashlock = toy_hash(&[&preimage]);
        // Claim witness carrying only the preimage, no signatures.
        let claim = HtlcWitness {
            tuples: vec![],
            preimage: Some(preimage),
        };
        assert!(verify_htlc_reading_a(2, &root, &hashlock, 100, 200, &claim));
        assert!(!verify_htlc_reading_b(2, &root, &hashlock, 100, 200, &claim));
        // Timeout witness carrying signatures, no preimage, after timeout.
        let refund = HtlcWitness {
            tuples: vec![tuple(&pks, 0), tuple(&pks, 1)],
            preimage: None,
        };
        assert!(!verify_htlc_reading_a(2, &root, &hashlock, 200, 200, &refund));
        assert!(verify_htlc_reading_b(2, &root, &hashlock, 200, 200, &refund));
    }

    #[test]
    fn csv_readings_diverge_at_boundary_block() {
        // UTXO confirmed at height 100, rel_blocks = 10, spend at 109.
        assert!(csv_valid_reading_1(100, 109, 10));
        assert!(!csv_valid_reading_2(100, 109, 10));
    }
}
