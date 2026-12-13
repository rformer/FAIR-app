package evidencetest

import (
	"crypto/ecdsa"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/audit/integrity"
)

// Restored is a trail as a restore to an earlier point leaves it, then
// continued (F-014 T-27; ADR-011 amendment 1): the first checkpoints and
// some records of the next segment kept, the later checkpoints lost (known
// from their copies, Lost) and declared as a gap, then more segments closed
// after the gap.
type Restored struct {
	Instance string
	Keys     []*ecdsa.PrivateKey
	// Checkpoints is the platform's run: the kept checkpoints, the gap,
	// the checkpoints after it.
	Checkpoints []integrity.Checkpoint
	Lost        []integrity.Checkpoint // the lost checkpoints' copies
	Gap         integrity.Gap
	Record      integrity.GapRecord
	records     map[uint64]integrity.Record
	statements  map[uint64]integrity.Statement // by segment, the gap's restored records included
	segmentOf   map[uint64]uint64
	original    *Trail
}

// Restore cuts tr back to keep checkpoints plus partial records of the next
// segment, declares the rest lost and closes segments of sizes more after
// the gap, signed with the first key.
func (tr *Trail) Restore(t testing.TB, keep, partial int, more []int) *Restored {
	t.Helper()
	r := &Restored{Instance: tr.Instance, Keys: tr.Keys, records: map[uint64]integrity.Record{}, statements: map[uint64]integrity.Statement{},
		segmentOf: map[uint64]uint64{}, original: tr}
	link, prevChain, seqFrom := integrity.Genesis(tr.Instance), integrity.Genesis(tr.Instance), uint64(1)
	if keep > 0 {
		s := tr.Statements[keep-1]
		link, prevChain, seqFrom = integrity.StatementHash(tr.Checkpoints[keep-1].Statement), s.ChainHash, s.SeqTo+1
	}
	for i := 0; i < keep; i++ {
		s := tr.Statements[i]
		r.statements[s.Segment] = s
		for _, rec := range tr.SegmentRecords(s.Segment) {
			r.records[rec.Seq], r.segmentOf[rec.Seq] = rec, s.Segment
		}
	}
	head := prevChain
	var leaves []integrity.Hash
	for _, rec := range tr.Records[seqFrom-1 : seqFrom-1+uint64(partial)] { // #nosec G115 -- test sizes
		head = rec.Chain
		leaves = append(leaves, rec.Leaf)
		r.records[rec.Seq], r.segmentOf[rec.Seq] = rec, uint64(keep)+1 // #nosec G115
	}
	r.Lost = append([]integrity.Checkpoint(nil), tr.Checkpoints[keep:]...)
	g := integrity.Gap{V: integrity.Version, Kind: integrity.GapKind, Instance: tr.Instance, RestoreID: "6f1c0a52-3c7e-4d39-9b51-0d2f8f4b9a10",
		RestoredSegment: uint64(keep), RestoredLink: link, RestoredPrevChain: prevChain, RestoredSeqFrom: seqFrom, // #nosec G115
		RestoredSeqTo: seqFrom - 1 + uint64(partial), RestoredMerkleRoot: integrity.Root(leaves), RestoredChain: head, // #nosec G115
		LostSegmentFrom: uint64(keep) + 1, LostSegmentTo: uint64(len(tr.Checkpoints)), LostSeqTo: tr.Statements[len(tr.Statements)-1].SeqTo, // #nosec G115
		DeclaredAt: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	for _, cp := range r.Lost {
		g.LostCheckpoints = append(g.LostCheckpoints, integrity.StatementHash(cp.Statement))
	}
	decl, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	r.Gap, r.Record = g, integrity.GapRecord{Declaration: decl, Copies: r.Lost}
	r.statements[g.LostSegmentFrom] = g.Restored()
	r.Checkpoints = append(append([]integrity.Checkpoint(nil), tr.Checkpoints[:keep]...), integrity.Checkpoint{Gap: &r.Record})

	key := tr.Keys[0]
	id, err := integrity.KeyID(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	chain, prevStmt, seq := integrity.GapHash(decl), integrity.GapHash(decl), g.LostSeqTo
	for i, n := range more {
		segment := g.LostSegmentTo + 1 + uint64(i) // #nosec G115
		from := seq + 1
		var leaves []integrity.Hash
		for j := 0; j < n; j++ {
			seq++
			body, err := integrity.Body(map[string]any{"id": fmt.Sprintf("after-%d", seq), "type": "db.migrated", "severity": "info",
				"actor": "x", "producer": "app_rw", "received_at": "2026-12-01T10:00:00Z"})
			if err != nil {
				t.Fatal(err)
			}
			leaf := integrity.Leaf(body)
			chain = integrity.Chain(chain, seq, leaf)
			r.records[seq], r.segmentOf[seq] = integrity.Record{Seq: seq, Body: body, Leaf: leaf, Chain: chain}, segment
			leaves = append(leaves, leaf)
		}
		st := integrity.Statement{V: integrity.Version, Instance: tr.Instance, Segment: segment, SeqFrom: from, SeqTo: seq,
			MerkleRoot: integrity.Root(leaves), ChainHash: chain, PrevCheckpointHash: prevStmt,
			IssuedAt: time.Date(2026, 12, 1, 10, i, 0, 0, time.UTC), KeyID: id}
		b, err := st.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		sig, err := integrity.Sign(key, b)
		if err != nil {
			t.Fatal(err)
		}
		r.Checkpoints = append(r.Checkpoints, integrity.Checkpoint{Statement: b, Signature: sig})
		r.statements[segment] = st
		prevStmt = integrity.StatementHash(b)
	}
	return r
}

// PublicKeys maps the trail's key ids to their public keys.
func (r *Restored) PublicKeys() map[string]*ecdsa.PublicKey { return r.original.PublicKeys() }

// Seqs are the platform's record numbers, ascending.
func (r *Restored) Seqs() []uint64 {
	out := make([]uint64, 0, len(r.records))
	for s := range r.records {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Body is record seq's body.
func (r *Restored) Body(seq uint64) []byte { return r.records[seq].Body }

// Checkpoint is segment n's checkpoint on the platform (ok false for the
// gap's restored segment and the lost ones).
func (r *Restored) Checkpoint(n uint64) (integrity.Checkpoint, bool) {
	for _, cp := range r.Checkpoints {
		if cp.Gap != nil {
			continue
		}
		if s, err := integrity.ParseStatement(cp.Statement); err == nil && s.Segment == n {
			return cp, true
		}
	}
	return integrity.Checkpoint{}, false
}

// SegmentRecords are segment n's records on the platform.
func (r *Restored) SegmentRecords(n uint64) []integrity.Record {
	st := r.statements[n]
	var out []integrity.Record
	for s := st.SeqFrom; s <= st.SeqTo; s++ {
		out = append(out, r.records[s])
	}
	return out
}

// Proof places record seq in its segment (for the gap's restored records,
// under the gap's restored statement).
func (r *Restored) Proof(t testing.TB, seq uint64) (uint64, []integrity.Hash) {
	t.Helper()
	seg := r.segmentOf[seq]
	st := r.statements[seg]
	var leaves []integrity.Hash
	for _, rec := range r.SegmentRecords(seg) {
		leaves = append(leaves, rec.Leaf)
	}
	path, err := integrity.NewTree(leaves).Path(seq - st.SeqFrom)
	if err != nil {
		t.Fatal(err)
	}
	return seg, path
}
