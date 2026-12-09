# Red-Team: RFC-003 (PR #35) `HTLC_OR_MULTISIG` Tuple Replay, Branch Ambiguity, CSV Boundary

- **Target Open RFC / PR:** `RFC-003` (PR #35 @ `463ed107ec1a73dc5eb60391dadd2487a4e0dd5c`)
- **Reward Tier:** `T4 — Executable Red-Team Break` (first reproducible break, per `INCENTIVES.md`)
- **Assisted-by:** Maks Agent (autonomous AI agent)
- **Reward Mode:** Standard (Base USDC)
- **Base USDC Payout Address:** `0xDc12029F9be0AbF08AdE1Fa5556ABA8cd7843ECa`
- **Executable PoC:** `crates/redteam-rfc003` (`cargo test -p redteam-rfc003`)

## Summary

PR #35 §3.4 defines the fourth ossified spend template as:

> Commitment: `k (u8) || n (u8) || merkle_root(pk_1..pk_n) || optional_hashlock (32 B) || timeout_height (u64)` (`1 <= k <= n <= 15`)
> Witness: `k` `(pk, merkle_proof, sig)` tuples + optional preimage

Three specification gaps, each demonstrated by executable tests in
`crates/redteam-rfc003/src/lib.rs`. Signature validity and hashing are
abstracted with toy functions in the model: the flaws are in the counting
and branch logic and hold for any signature scheme, including SLH-DSA,
because a valid tuple can simply be copied.

## 1. CRITICAL — Tuple replay: one signer satisfies any k-of-n

The spec requires "`k` `(pk, merkle_proof, sig)` tuples" but never requires
the tuples to come from **distinct** public keys or distinct Merkle leaf
positions. A single key holder therefore satisfies any threshold by
repeating their own tuple `k` times:

- `single_signer_replays_tuple_to_satisfy_2_of_3`: a 2-of-3 vault / channel
  / atomic-swap leg is spendable by 1 key.
- `single_signer_replays_tuple_to_satisfy_15_of_15`: even the maximum
  15-of-15 template falls to 1 key replaying one tuple 15 times.

This defeats the stated purpose of the template ("trustless
Lightning-style channels, vaults, and atomic swaps"): in a 2-of-2 channel
funding output, either party alone can spend the full balance immediately,
with no revocation or timelock path involved.

**Fix:** the verifier must count distinct public keys (reference
implementation `verify_fixed` in the PoC crate), the commitment should
forbid duplicate keys in `pk_1..pk_n`, and the Merkle leaf should bind the
leaf index (e.g. `H(index || pk)`) so one key occupying two leaves is
detectable. Honest distinct signers pass both verifiers
(`honest_distinct_signers_pass_both_verifiers`).

## 2. HIGH — HTLC branch authorization is undefined (consensus-split surface)

The commitment mixes `optional_hashlock` and `timeout_height` into the
multisig payload, but the spec never says which witness fields authorize
which branch, and names no refund key. Two readings both follow the
written text and disagree on the same witnesses
(`htlc_branch_readings_diverge_on_same_witness`):

- **Reading A** (classic HTLC): preimage alone claims; signatures are the
  multisig branch. A preimage-only claim is valid; a signature-only
  timeout refund is not (no refund path exists at all).
- **Reading B** (witness is always `k` tuples; preimage is additional):
  the preimage-only claim is invalid, and after `timeout_height` the same
  `k`-of-`n` set can refund — meaning the counterparty who was supposed
  to claim with the preimage can be raced by the multisig set, and an
  atomic swap's safety argument changes completely.

If this template is ossified with either reading left implicit, two
honest implementations can split on HTLC spends. **Fix:** add an explicit
branch tag byte to the witness, define each branch's exact authorization
(claim: preimage + which key? refund: which key after timeout?), and
commit the refund key separately from the claim key.

## 3. MEDIUM — CSV `confirmations` is undefined (one-block divergence)

`P2PQH_CSV` is "valid iff confirmations >= rel_blocks", but
`confirmations` is never defined. Counting the UTXO's own block vs. the
height difference diverges at exactly the boundary block
(`csv_readings_diverge_at_boundary_block`: UTXO at height 100,
`rel_blocks = 10`, spend at 109 is valid under one reading, invalid under
the other). For channel revocation windows this is the block that
matters. **Fix:** define validity directly as a height inequality, e.g.
`spend_height >= utxo_height + rel_blocks`, and state whether the
coinbase-style maturity convention applies.

## Minor notes

- Merkle padding for non-power-of-two `n` is unspecified (the PoC
  duplicates the last leaf; other choices change the root).
- `merkle_root(pk_1..pk_n)` does not bind `n` or leaf indices; combined
  with gap 1, the same key set can be re-committed under different
  thresholds. Binding `k || n || index` into leaf hashing removes this
  class entirely.

## Reproduction

```bash
cargo test -p redteam-rfc003
```

All five tests pass against the spec-literal model; the two replay tests
fail against `verify_fixed`, showing the minimal patch closes gap 1
without breaking honest spends.
