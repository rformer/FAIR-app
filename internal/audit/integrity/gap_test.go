package integrity

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// F-014 T-27 (F-014-AC-39; design §3.12, D-OQ15; ADR-011 amendment 1): a
// trail restored to an earlier point continues after a declared gap.

// restored is a trail cut back by a restore: the original trail (whose
// checkpoints after keep are lost, known only from their copies), the
// records of the open segment the restore kept, the gap, and the trail
// continued after it.
type restored struct {
	orig     *trail
	keep     uint64 // checkpoints the restore kept
	restored []Record
	gap      Gap
	rec      GapRecord
	after    []Checkpoint // the checkpoints closed after the gap
	afterSt  []Statement
	afterRec [][]Record
}

// restoreTrail builds a trail of segments sizes, restores it to keep
// checkpoints plus partial records of the next segment, declares the gap
// and closes more segments of the given sizes after it.
func restoreTrail(t *testing.T, sizes []int, keep, partial uint64, more ...int) *restored {
	t.Helper()
	tr := newTrail(t, sizes...)
	r := &restored{orig: tr, keep: keep}
	link, prevChain, seqFrom := Genesis(tr.instance), Genesis(tr.instance), uint64(1)
	if keep > 0 {
		s := tr.stmts[keep-1]
		link, prevChain, seqFrom = StatementHash(tr.cps[keep-1].Statement), s.ChainHash, s.SeqTo+1
	}
	r.restored = append([]Record(nil), tr.recs[seqFrom-1:seqFrom-1+partial]...)
	head := prevChain
	var leaves []Hash
	for _, rec := range r.restored {
		head = rec.Chain
		leaves = append(leaves, rec.Leaf)
	}
	lost := tr.cps[keep:]
	g := Gap{V: Version, Kind: GapKind, Instance: tr.instance, RestoreID: "11111111-2222-3333-4444-555555555555",
		RestoredSegment: keep, RestoredLink: link, RestoredPrevChain: prevChain,
		RestoredSeqFrom: seqFrom, RestoredSeqTo: seqFrom - 1 + partial, RestoredMerkleRoot: Root(leaves), RestoredChain: head,
		LostSegmentFrom: keep + 1, LostSegmentTo: uint64(len(tr.cps)), LostSeqTo: tr.stmts[len(tr.stmts)-1].SeqTo,
		DeclaredAt: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	for _, cp := range lost {
		g.LostCheckpoints = append(g.LostCheckpoints, StatementHash(cp.Statement))
	}
	decl, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	r.gap, r.rec = g, GapRecord{Declaration: decl, Copies: append([]Checkpoint(nil), lost...)}

	// The trail continues after the lost range, chained through the gap.
	chain, prevCP, seq := GapHash(decl), GapHash(decl), g.LostSeqTo+1
	for i, n := range more {
		from := seq
		var leaves []Hash
		var recs []Record
		for j := 0; j < n; j++ {
			body, err := Body(map[string]any{"id": fmt.Sprintf("after%d", seq), "type": "test.event", "n": seq})
			if err != nil {
				t.Fatal(err)
			}
			leaf := Leaf(body)
			chain = Chain(chain, seq, leaf)
			recs = append(recs, Record{Seq: seq, Body: body, Leaf: leaf, Chain: chain})
			leaves = append(leaves, leaf)
			seq++
		}
		s := Statement{V: Version, Instance: tr.instance, Segment: g.LostSegmentTo + 1 + uint64(i), SeqFrom: from, SeqTo: seq - 1,
			MerkleRoot: Root(leaves), ChainHash: chain, PrevCheckpointHash: prevCP, IssuedAt: time.Date(2026, 12, 1, 10, i, 0, 0, time.UTC), KeyID: tr.keyID}
		r.addAfter(t, s, recs)
		prevCP = StatementHash(r.after[len(r.after)-1].Statement)
	}
	return r
}

func (r *restored) addAfter(t *testing.T, s Statement, recs []Record) {
	t.Helper()
	b, err := s.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := Sign(r.orig.key, b)
	if err != nil {
		t.Fatal(err)
	}
	r.after = append(r.after, Checkpoint{Statement: b, Signature: sig})
	r.afterSt = append(r.afterSt, s)
	r.afterRec = append(r.afterRec, recs)
}

// entries is the platform's run after the restore: the kept checkpoints,
// the gap, the checkpoints after it.
func (r *restored) entries(rec GapRecord) []Checkpoint {
	out := append([]Checkpoint(nil), r.orig.cps[:r.keep]...)
	out = append(out, Checkpoint{Gap: &rec})
	return append(out, r.after...)
}

func (r *restored) verify(cps []Checkpoint) error {
	run, err := VerifyRun(r.orig.instance, Genesis(r.orig.instance), 1, cps, r.orig.keys())
	if err != nil {
		return err
	}
	for i, s := range run.Statements {
		recs := r.orig.segments()
		if s.Segment > r.keep {
			recs = r.afterRec
			i -= len(r.orig.cps[:r.keep])
		}
		prev, ok := run.PrevChain[s.Segment]
		if !ok {
			return fmt.Errorf("no previous chain hash for segment %d", s.Segment)
		}
		if err := VerifySegment(s, prev, recs[i]); err != nil {
			return err
		}
	}
	for _, g := range run.Gaps {
		if err := VerifySegment(g.Restored(), run.PrevChain[g.LostSegmentFrom], r.restored); err != nil {
			return err
		}
	}
	return nil
}

func failureAt(t *testing.T, err error, segment uint64, reason string) {
	t.Helper()
	var f *Failure
	if !errors.As(err, &f) || f.Segment != segment || !strings.Contains(f.Reason, reason) {
		t.Fatalf("got %v, want a failure at segment %d (%q)", err, segment, reason)
	}
}

func TestDeclaredGapVerifies(t *testing.T) {
	r := restoreTrail(t, []int{3, 2, 4, 5}, 2, 2, 3, 0)
	if err := r.verify(r.entries(r.rec)); err != nil {
		t.Fatalf("declared gap: %v", err)
	}
	run, err := VerifyRun(r.orig.instance, Genesis(r.orig.instance), 1, r.entries(r.rec), r.orig.keys())
	if err != nil {
		t.Fatal(err)
	}
	// Numbering resumes after the lost range, chained through the gap.
	if len(run.Gaps) != 1 || run.Statements[2].Segment != 5 || run.Statements[2].SeqFrom != r.gap.LostSeqTo+1 ||
		run.PrevChain[5] != GapHash(r.rec.Declaration) || run.Statements[2].PrevCheckpointHash != GapHash(r.rec.Declaration) {
		t.Fatalf("run %+v", run)
	}
	if run.Next.Segment != 6 || run.Next.NextSeq != r.afterSt[1].SeqTo+1 || !run.Next.ChainKnown {
		t.Fatalf("next %+v", run.Next)
	}
	// The gap as the last entry: the trail continues from its hash.
	run, err = VerifyRun(r.orig.instance, Genesis(r.orig.instance), 1, r.entries(r.rec)[:3], r.orig.keys())
	if err != nil || run.Next.Segment != 4 || run.Next.Hash != GapHash(r.rec.Declaration) || run.Next.Chain != run.Next.Hash ||
		run.Next.NextSeq != r.gap.LostSeqTo+1 {
		t.Fatalf("gap last: %+v %v", run.Next, err)
	}
	// A restore before any checkpoint: the gap links to the genesis.
	g0 := restoreTrail(t, []int{2, 3}, 0, 1, 1)
	if err := g0.verify(g0.entries(g0.rec)); err != nil {
		t.Fatalf("gap at the genesis: %v", err)
	}
	// A restore that kept no record of the open segment.
	none := restoreTrail(t, []int{2, 3, 1}, 1, 0, 2)
	if err := none.verify(none.entries(none.rec)); err != nil {
		t.Fatalf("no restored records: %v", err)
	}
}

func TestUndeclaredOrMismatchedGapFails(t *testing.T) {
	r := restoreTrail(t, []int{3, 2, 4, 5}, 2, 2, 3)
	// Undeclared: the checkpoints after the restore do not follow.
	undeclared := append(append([]Checkpoint(nil), r.orig.cps[:2]...), r.after...)
	failureAt(t, r.verify(undeclared), 3, "missing or out of order")

	redeclare := func(change func(*Gap)) GapRecord {
		g := r.gap
		g.LostCheckpoints = append([]Hash(nil), g.LostCheckpoints...)
		change(&g)
		b, err := g.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return GapRecord{Declaration: b, Copies: r.rec.Copies}
	}
	cases := []struct {
		name   string
		rec    GapRecord
		seg    uint64
		reason string
	}{
		{"a copy missing", GapRecord{Declaration: r.rec.Declaration, Copies: r.rec.Copies[:1]}, 3, "carries 1 copies"},
		{"copies out of order", GapRecord{Declaration: r.rec.Declaration, Copies: []Checkpoint{r.rec.Copies[1], r.rec.Copies[0]}}, 4, "lost checkpoint copy"},
		{"a copy re-signed by another key", GapRecord{Declaration: r.rec.Declaration, Copies: []Checkpoint{r.rec.Copies[0], {Statement: r.rec.Copies[1].Statement, Signature: r.rec.Copies[0].Signature}}},
			4, "signature does not verify"},
		{"a digest that does not match", redeclare(func(g *Gap) { g.LostCheckpoints[1] = Leaf([]byte("x")) }), 4, "declared digest"},
		{"declared after another segment", redeclare(func(g *Gap) {
			g.RestoredSegment, g.LostSegmentFrom = 1, 2
			g.LostCheckpoints = append(g.LostCheckpoints, g.LostCheckpoints[0])
		}), 3, "declared after segment 1"},
		{"a wrong restored head", redeclare(func(g *Gap) { g.RestoredPrevChain = Leaf([]byte("x")) }), 3, "previous chain hash"},
		{"a wrong link", redeclare(func(g *Gap) { g.RestoredLink = Leaf([]byte("x")) }), 3, "not linked"},
		{"records past the first lost checkpoint", redeclare(func(g *Gap) { g.RestoredSeqTo = r.orig.stmts[2].SeqTo + 1 }), 3, "before the restored head"},
		{"a short lost range", redeclare(func(g *Gap) { g.LostSeqTo-- }), 4, "the gap declares"},
		{"a non-canonical declaration", GapRecord{Declaration: append([]byte(" "), r.rec.Declaration...), Copies: r.rec.Copies}, 3, "restore gap"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			failureAt(t, r.verify(r.entries(c.rec)), c.seg, c.reason)
		})
	}
	// A forged gap (any change, even one that verifies on its own) breaks
	// the link of the checkpoint after it.
	t.Run("an edited gap", func(t *testing.T) {
		g := r.gap
		g.DeclaredAt = g.DeclaredAt.Add(time.Second)
		b, _ := g.Marshal()
		failureAt(t, r.verify(r.entries(GapRecord{Declaration: b, Copies: r.rec.Copies})), 5, "not linked")
	})
	// Numbers within the lost range are never reused.
	t.Run("a reused number", func(t *testing.T) {
		re := restoreTrail(t, []int{3, 2, 4, 5}, 2, 2)
		s := r.afterSt[0]
		s.SeqFrom, s.SeqTo = re.gap.RestoredSeqTo+1, re.gap.RestoredSeqTo
		s.MerkleRoot, s.ChainHash = EmptyRoot, GapHash(re.rec.Declaration)
		s.PrevCheckpointHash = GapHash(re.rec.Declaration)
		re.addAfter(t, s, nil)
		failureAt(t, re.verify(re.entries(re.rec)), 5, "starts at record")
		seg := r.afterSt[0]
		seg.Segment, seg.SeqFrom, seg.SeqTo = 3, re.gap.LostSeqTo+1, re.gap.LostSeqTo
		seg.MerkleRoot, seg.ChainHash, seg.PrevCheckpointHash = EmptyRoot, GapHash(re.rec.Declaration), GapHash(re.rec.Declaration)
		re2 := restoreTrail(t, []int{3, 2, 4, 5}, 2, 2)
		seg.Instance, seg.KeyID = re2.orig.instance, re2.orig.keyID
		re2.addAfter(t, seg, nil)
		failureAt(t, re2.verify(re2.entries(re2.rec)), 5, "found segment 3")
	})
	// The restored records must be the ones the gap declares.
	t.Run("restored records changed", func(t *testing.T) {
		bad := *r
		bad.restored = append([]Record(nil), r.restored...)
		bad.restored[1].Body = []byte(`{"id":"forged"}`)
		var f *Failure
		if err := bad.verify(bad.entries(bad.rec)); !errors.As(err, &f) || f.Seq != bad.restored[1].Seq {
			t.Fatalf("restored record: %v", err)
		}
		bad.restored = r.restored[:1]
		failureAt(t, bad.verify(bad.entries(bad.rec)), 3, "has 1 records")
	})
}

func TestGapRules(t *testing.T) {
	r := restoreTrail(t, []int{1, 1}, 1, 0)
	if _, err := ParseGap(r.rec.Declaration); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseStatement(r.rec.Declaration); err == nil {
		t.Fatal("a gap parsed as a statement")
	}
	if _, err := ParseGap(r.orig.cps[0].Statement); err == nil {
		t.Fatal("a statement parsed as a gap")
	}
	for name, change := range map[string]func(*Gap){
		"version":             func(g *Gap) { g.V = 2 },
		"kind":                func(g *Gap) { g.Kind = "checkpoint" },
		"no restore id":       func(g *Gap) { g.RestoreID = "" },
		"lost range not next": func(g *Gap) { g.LostSegmentFrom = 3 },
		"no lost segment":     func(g *Gap) { g.LostSegmentTo = 1 },
		"digests":             func(g *Gap) { g.LostCheckpoints = nil },
		"lost before head":    func(g *Gap) { g.LostSeqTo = g.RestoredSeqTo - 1 },
		"empty, other chain":  func(g *Gap) { g.RestoredChain = Leaf(nil) },
		"seq from zero":       func(g *Gap) { g.RestoredSeqFrom = 0 },
	} {
		g := r.gap
		change(&g)
		if _, err := g.Marshal(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// An entry that is both is refused; a gap first anchors at the genesis
	// only when declared there.
	both := Checkpoint{Statement: r.orig.cps[0].Statement, Signature: r.orig.cps[0].Signature, Gap: &r.rec}
	if _, err := VerifyRun(r.orig.instance, Genesis(r.orig.instance), 1, []Checkpoint{r.orig.cps[0], both}, r.orig.keys()); err == nil {
		t.Fatal("an entry that is both")
	}
	nested := GapRecord{Declaration: r.rec.Declaration, Copies: []Checkpoint{{Gap: &r.rec}}}
	failureAt(t, r.verify(r.entries(nested)), 2, "itself a gap")
}
