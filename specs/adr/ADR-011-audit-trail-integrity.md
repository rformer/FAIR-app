# ADR-011 Audit trail integrity: a hash chain with signed Merkle segment checkpoints
Status: Accepted (Robert Former, 2026-11-04; F-002 design D1, T-01). Amendment 1 (declared restore gaps, F-014 T-27) Proposed, pending acceptance by Robert Former.
Date: 2026-11-04

## Context
Constitution S4 requires a tamper-evident, hash-chained audit trail. F-002 also requires two further things:
- **Signed checkpoints copied outside the platform** (F-002-AC-07, AC-09, AC-10). This catches rewrites and truncation by someone who controls the database.
- **Evidence exports of any filtered set of records** that an auditor can verify offline (AC-11, AC-32). An example is one user's records for a year.

A plain hash chain detects any change to a contiguous range. But it can prove a *filtered* record against a checkpoint only if the export also ships the leaf hash of every record in between, which is about 32 bytes per record of the whole range. That is gigabytes for a year's export of a busy instance.

A full transparency log would also work: one RFC 9162 tree over all records, with consistency proofs between tree heads. But it needs consistency proofs and tree-head bookkeeping that F-002 does not need while checkpoints are chained and copied outside the platform.

## Decision
Records are hash-chained, and every 15 minutes the chain is cut into a **segment** that a signed checkpoint covers with a Merkle root. The primitives live in `internal/audit/integrity`. They use only the standard library, with SHA-256 and ECDSA P-256 from the FIPS 140 module, so `fair-audit-verify` can use them without network access or other dependencies.

- **Body.** A record's body is its event serialized once: JSON with object keys sorted, no insignificant whitespace, no HTML escaping, and numbers kept exactly as given. The trail stores and exports these bytes. Verifiers hash them as they are and never re-serialize.
- **Leaf.** `leaf = SHA-256(0x00 ‖ body)`. This is the RFC 9162 leaf hash.
- **Chain.** `chain(seq) = SHA-256(0x01 ‖ chain(seq−1) ‖ seq as 8 bytes, big-endian ‖ leaf)`, with `chain(0) = SHA-256("fair-audit-v1" ‖ instance id)`.
  - A chain input is always 73 bytes. A Merkle interior-node input (`0x01 ‖ left ‖ right`) is always 65 bytes. So the shared prefix byte cannot make one be taken for the other.
- **Segment root.** The RFC 9162 Merkle tree hash over the segment's leaves. For an empty segment this is `SHA-256("")`.
- **Checkpoint statement.**
  - Its fields are `{v, instance, segment, seq_from, seq_to, merkle_root, chain_hash, prev_checkpoint_hash, issued_at, key_id}`, serialized as bodies are. Hashes are lowercase hex, and `issued_at` is RFC 3339 UTC.
  - An empty segment has `seq_to = seq_from − 1`.
  - Segments are numbered from 1, and each `seq_from` is the previous `seq_to + 1`.
  - `prev_checkpoint_hash` is `SHA-256` of the previous statement's bytes, or `chain(0)` for segment 1.
- **Signature.** ECDSA P-256 over `SHA-256(statement)`, ASN.1 encoded. `key_id` is the hex SHA-256 of the key's PKIX encoding, the same form as posture exports.
- **Proofs.**
  - A record in an export is proven by its body, its RFC 9162 inclusion path within its segment, and the signed checkpoint chain.
  - A contiguous range is proven by replaying the chain between two checkpoints.

## Consequences
- Proofs for filtered exports grow with log₂(segment size) per record, plus one statement per 15 minutes covered (about 35,000 a year).
- The checkpoint chain alone does not prove consistency between two *divergent* copies. The external copies (the SIEM stream, plus write-once storage in SaaS) do that: `fair-audit-verify compare` reports the first segment where they differ.
- Moving to a full transparency log later needs no change to bodies or leaves, because the leaves are already RFC 9162 leaf hashes.
- The format is versioned (`v: 1`, `fair-audit-v1`). A change of algorithm means a new version with a new genesis. Records already written keep their version.

## Amendment 1 (2026-12-12, F-014 T-27; F-014 design §3.12, D-OQ15): declared restore gaps
Status: Proposed, pending acceptance by Robert Former.

**Context.** A restore to an earlier point (F-014 AC-39, ADR-022) returns the trail to a head behind checkpoints already copied outside the platform: the write-once copies and the SIEM. Under the decision above every one of those copies is a failure (the full verification reports a copy past the platform's last checkpoint as a cut-back trail), and numbering on from the restored head would give records and segments numbers the SIEM already holds.

**Decision.**
- **Gap declaration.** The restore declares the loss once, as a statement serialized as bodies are: `{v: 1, kind: "restore_gap", instance, restore_id, restored_segment, restored_link, restored_prev_chain, restored_seq_from, restored_seq_to, restored_merkle_root, restored_chain, lost_segment_from, lost_segment_to, lost_seq_to, lost_checkpoints, declared_at}` (`integrity.Gap`).
  - The **restored head**: `restored_segment` is the last segment number used before the restored open segment (0 at the genesis); `restored_link` is what the next checkpoint would have linked to (the last statement's hash, an earlier gap's hash, or the genesis); `restored_prev_chain` is the chain hash before the open segment's first record; the open segment's restored records `restored_seq_from..restored_seq_to` (none when `restored_seq_to = restored_seq_from − 1`) have the Merkle root `restored_merkle_root` and end at chain hash `restored_chain`.
  - The **lost range**: segments `lost_segment_from = restored_segment + 1` to `lost_segment_to`, at least one, ending at record `lost_seq_to`, and `lost_checkpoints`, the SHA-256 of each lost statement, in order.
- **Continuation.** `gap_hash = SHA-256(declaration)`. The trail continues after the lost range: the next record is `lost_seq_to + 1` and its chain hash is `chain(lost_seq_to + 1)` computed from `gap_hash` as the previous chain hash; the next segment is `lost_segment_to + 1` and its checkpoint's `prev_checkpoint_hash` is `gap_hash` (for an empty segment, `chain_hash` is `gap_hash`). No sequence or segment number is used twice, and changing the declaration breaks every later link, including the next signed checkpoint's.
- **Restored records.** Their own checkpoint was lost, so the gap's restored fields act as an unsigned statement for them (segment `lost_segment_from`, records `restored_seq_from..restored_seq_to`, `restored_merkle_root`, `restored_chain`, from `restored_prev_chain`): they replay and prove by inclusion as any segment's do. The gap is vouched for by the signed checkpoint after it.
- **Acceptance rule.** A verifier accepts a break in the checkpoint chain, or write-once copies past the platform's checkpoints, only where a gap covers exactly that range: the declaration canonical, of the instance, starting exactly at the link point (`restored_segment`, `restored_link`, `restored_prev_chain`, the next record), and its lost checkpoints' copies (kept with the gap) signed by trusted keys, numbered on from `lost_segment_from` without a break, the first linked to `restored_link` and covering the restored records, each linked to the one before, matching `lost_checkpoints` one by one and ending at `lost_seq_to`. Where the external copies are available, each must equal the copy the gap holds, and each copy the gap holds must be there. Anything else stays a failure: an undeclared gap, a gap whose copies do not chain or do not match, an edited gap, or a record numbered within a lost range.
- **Evidence files.** In a checkpoints file a gap is a line `{"gap": {"declaration": <base64>, "copies": [<checkpoint>…]}}` in its place in the chain, after the restored segment's checkpoint and before the next one; `compare` treats the copies a gap holds as the platform's for those segments. `fair-audit-verify` reports every gap it crosses, so the loss stays visible.

**Consequences.**
- A restore is distinguishable from tampering: it leaves a declared, chained gap whose lost checkpoints are signed copies; tampering leaves none, and a gap cannot be forged or edited without breaking the next signed checkpoint.
- Records sent to a SIEM after the last lost checkpoint and before the restore are distinguishable from new records by their chain hashes, not by their numbers (the external copies are the write-once checkpoints).
- A restore to a point before an earlier gap cannot be declared (the lost copies would cross that gap, whose declaration was lost with the database); restores go to a point after the latest gap. The restored records of a gap stay online (they have no checkpoint of their own to archive under).
- The format version is unchanged (`v: 1`): trails without a gap verify as before.
