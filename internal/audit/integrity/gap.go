package integrity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// GapKind marks a gap declaration, so it can never be read as a statement.
const GapKind = "restore_gap"

// Gap is a declared restore gap (ADR-011 amendment 1; F-014 design §3.12,
// D-OQ15). After a restore to an earlier point the trail's head is behind
// checkpoints already copied outside the platform (the write-once copies,
// the SIEM). The restore declares that loss once, as this statement:
//
//   - the restored head: the segment number before the restored open segment
//     (RestoredSegment, 0 at the genesis), the hash the next checkpoint would
//     have linked to (RestoredLink: the last statement's hash, an earlier
//     gap's hash, or the genesis), the chain hash before the open segment's
//     first record (RestoredPrevChain), and the open segment's restored
//     records RestoredSeqFrom..RestoredSeqTo with their Merkle root and the
//     chain hash at RestoredSeqTo;
//   - the lost range: segments LostSegmentFrom (= RestoredSegment + 1) to
//     LostSegmentTo, ending at record LostSeqTo, and the hash of each lost
//     checkpoint's statement, in order.
//
// The trail continues after the lost range: the next segment is
// LostSegmentTo + 1, its first record LostSeqTo + 1, and both the next
// checkpoint's prev_checkpoint_hash and the next record's previous chain
// hash are GapHash(declaration). So no number is used twice, the gap is
// chained into the trail, and changing it breaks every later link.
type Gap struct {
	V                  int       `json:"v"`
	Kind               string    `json:"kind"`
	Instance           string    `json:"instance"`
	RestoreID          string    `json:"restore_id"`
	RestoredSegment    uint64    `json:"restored_segment"`
	RestoredLink       Hash      `json:"restored_link"`
	RestoredPrevChain  Hash      `json:"restored_prev_chain"`
	RestoredSeqFrom    uint64    `json:"restored_seq_from"`
	RestoredSeqTo      uint64    `json:"restored_seq_to"` // RestoredSeqFrom − 1 when no record of the open segment was restored
	RestoredMerkleRoot Hash      `json:"restored_merkle_root"`
	RestoredChain      Hash      `json:"restored_chain"`
	LostSegmentFrom    uint64    `json:"lost_segment_from"`
	LostSegmentTo      uint64    `json:"lost_segment_to"`
	LostSeqTo          uint64    `json:"lost_seq_to"`
	LostCheckpoints    []Hash    `json:"lost_checkpoints"`
	DeclaredAt         time.Time `json:"declared_at"` // UTC
}

// Lost is the number of lost checkpoints.
func (g Gap) Lost() uint64 { return g.LostSegmentTo + 1 - g.LostSegmentFrom }

// Marshal serializes the declaration as a body (sorted keys, compact) after
// checking its rules.
func (g Gap) Marshal() ([]byte, error) {
	switch {
	case g.V != Version:
		return nil, fmt.Errorf("integrity: gap version %d, want %d", g.V, Version)
	case g.Kind != GapKind:
		return nil, fmt.Errorf("integrity: gap kind %q, want %q", g.Kind, GapKind)
	case g.Instance == "" || g.RestoreID == "":
		return nil, errors.New("integrity: a gap names its instance and restore")
	case g.RestoredSeqFrom == 0 || g.RestoredSeqTo+1 < g.RestoredSeqFrom:
		return nil, errors.New("integrity: a gap's restored records need restored_seq_from ≥ 1 and restored_seq_to ≥ restored_seq_from − 1")
	case g.LostSegmentFrom != g.RestoredSegment+1 || g.LostSegmentTo < g.LostSegmentFrom:
		return nil, errors.New("integrity: a gap's lost segments start right after the restored segment, at least one")
	case uint64(len(g.LostCheckpoints)) != g.Lost():
		return nil, fmt.Errorf("integrity: a gap of %d segments lists %d checkpoints", g.Lost(), len(g.LostCheckpoints))
	case g.LostSeqTo < g.RestoredSeqTo:
		return nil, errors.New("integrity: a gap's lost range ends before its restored head")
	case g.RestoredSeqTo < g.RestoredSeqFrom && (g.RestoredChain != g.RestoredPrevChain || g.RestoredMerkleRoot != EmptyRoot):
		return nil, errors.New("integrity: a gap with no restored records keeps the previous chain hash and the empty root")
	}
	g.DeclaredAt = g.DeclaredAt.UTC()
	return Body(g)
}

// ParseGap parses a serialized declaration and refuses any byte form other
// than the one Marshal produces, so a gap has one hash.
func ParseGap(b []byte) (Gap, error) {
	var g Gap
	if err := strictUnmarshal(b, &g); err != nil {
		return g, fmt.Errorf("integrity: gap: %w", err)
	}
	again, err := g.Marshal()
	if err != nil {
		return g, err
	}
	if string(again) != string(b) {
		return g, errors.New("integrity: gap is not in canonical form")
	}
	return g, nil
}

func strictUnmarshal(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

// GapHash is the hash a gap is linked by: SHA-256 of its declaration.
func GapHash(declaration []byte) Hash { return sha256.Sum256(declaration) }

// Restored is the statement the gap makes for the open segment's restored
// records (their checkpoint was lost): segment LostSegmentFrom, records
// RestoredSeqFrom..RestoredSeqTo, their Merkle root and final chain hash.
// It is not signed; the gap is vouched for by the checkpoint after it.
// VerifySegment checks the restored records against it from
// RestoredPrevChain.
func (g Gap) Restored() Statement {
	return Statement{V: Version, Instance: g.Instance, Segment: g.LostSegmentFrom, SeqFrom: g.RestoredSeqFrom, SeqTo: g.RestoredSeqTo,
		MerkleRoot: g.RestoredMerkleRoot, ChainHash: g.RestoredChain, PrevCheckpointHash: g.RestoredLink, IssuedAt: g.DeclaredAt}
}

// GapRecord is a gap as stored and exported: the declaration and the
// external copies of the checkpoints it declares lost. In a checkpoints
// file it is a line {"gap": {...}} in its place in the chain, after the
// restored segment's checkpoint and before the next one.
type GapRecord struct {
	Declaration []byte       `json:"declaration"`
	Copies      []Checkpoint `json:"copies"`
}

// VerifyGap checks a gap at a link point of the chain: segment prevSegment
// last, linked by prev, the chain hash prevChain before the next record,
// which is nextSeq. The declaration must be canonical, of instance, and
// start exactly there; its lost checkpoints must be signed by known keys,
// chain from prev, be numbered on without a break, match the declaration's
// digests one by one, cover the restored records and end at LostSeqTo.
// prevChain nil trusts the declaration's own RestoredPrevChain (a run that
// starts with the gap). It returns the gap, or a *Failure.
func VerifyGap(instance string, prevSegment uint64, prev Hash, prevChain *Hash, nextSeq uint64, rec GapRecord, keys map[string]*ecdsa.PublicKey) (Gap, error) {
	at := prevSegment + 1
	fail := func(seg uint64, format string, a ...any) (Gap, error) {
		return Gap{}, &Failure{Segment: seg, Reason: "restore gap: " + fmt.Sprintf(format, a...)}
	}
	g, err := ParseGap(rec.Declaration)
	if err != nil {
		return fail(at, "%v", err)
	}
	switch {
	case g.Instance != instance:
		return fail(at, "belongs to instance %q", g.Instance)
	case g.RestoredSegment != prevSegment:
		return fail(at, "declared after segment %d, found after segment %d", g.RestoredSegment, prevSegment)
	case g.RestoredLink != prev:
		return fail(at, "not linked to the previous checkpoint")
	case prevChain != nil && g.RestoredPrevChain != *prevChain:
		return fail(at, "its restored records do not follow the previous chain hash")
	case g.RestoredSeqFrom != nextSeq:
		return fail(at, "its restored records start at %d, want %d", g.RestoredSeqFrom, nextSeq)
	case len(rec.Copies) != len(g.LostCheckpoints):
		return fail(at, "declares %d lost checkpoints and carries %d copies", len(g.LostCheckpoints), len(rec.Copies))
	}
	for _, cp := range rec.Copies {
		if cp.Gap != nil {
			return fail(at, "a lost checkpoint copy is itself a gap")
		}
	}
	sts, err := VerifyCheckpoints(instance, prev, nextSeq, rec.Copies, keys)
	if err != nil {
		var f *Failure
		if errors.As(err, &f) {
			return fail(f.Segment, "lost checkpoint copy: %s", f.Reason)
		}
		return fail(at, "%v", err)
	}
	if sts[0].Segment != g.LostSegmentFrom {
		return fail(at, "the first lost checkpoint copy is segment %d", sts[0].Segment)
	}
	for i, cp := range rec.Copies {
		if StatementHash(cp.Statement) != g.LostCheckpoints[i] {
			return fail(sts[i].Segment, "the lost checkpoint copy does not match the declared digest")
		}
	}
	if sts[0].SeqTo < g.RestoredSeqTo {
		return fail(g.LostSegmentFrom, "the first lost checkpoint ends at record %d, before the restored head (record %d)", sts[0].SeqTo, g.RestoredSeqTo)
	}
	if last := sts[len(sts)-1]; last.SeqTo != g.LostSeqTo {
		return fail(last.Segment, "the lost checkpoints end at record %d, the gap declares %d", last.SeqTo, g.LostSeqTo)
	}
	return g, nil
}
