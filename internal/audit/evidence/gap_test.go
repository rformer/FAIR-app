package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/rformer/fair-app/internal/audit/evidence/evidencetest"
	"github.com/rformer/fair-app/internal/audit/integrity"
)

// F-014 T-27 (F-014-AC-39; design §3.12; ADR-011 amendment 1): evidence
// across a declared restore gap.

func restoredTrail(t *testing.T) *evidencetest.Restored {
	t.Helper()
	// Segments 1..5; the restore kept 1 and 2 and two records of 3; 3 to 5
	// are lost; 6 and 7 were closed after the gap.
	return evidencetest.New(t, []int{3, 2, 4, 1, 5}, 0).Restore(t, 2, 2, []int{3, 2})
}

func restoredExport(t *testing.T, r *evidencetest.Restored, seqs []uint64, cps []integrity.Checkpoint) []byte {
	t.Helper()
	in := ExportInput{Manifest: Manifest{Instance: r.Instance, ExportID: "exp-gap", CreatedAt: time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC),
		RequestedBy: "auditor-1", Reason: "restore review", Filter: Filter{Description: "all", Data: json.RawMessage(`{}`)}, BUScope: []string{"bu-root"}},
		Checkpoints: cps, Keys: Keys(r.PublicKeys())}
	for _, seq := range seqs {
		seg, path := r.Proof(t, seq)
		in.Bodies = append(in.Bodies, r.Body(seq))
		in.Proofs = append(in.Proofs, Proof{Seq: seq, Segment: seg, Path: path})
	}
	var buf bytes.Buffer
	if err := WriteExport(&buf, in, r.Keys[0]); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCheckpointsFileWithGap(t *testing.T) {
	r := restoredTrail(t)
	var file bytes.Buffer
	if err := WriteCheckpoints(&file, r.Checkpoints); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(file.String(), `{"gap":{"declaration":`) {
		t.Fatalf("no gap line: %s", file.String())
	}
	cps, err := ReadCheckpoints(bytes.NewReader(file.Bytes()))
	if err != nil || len(cps) != len(r.Checkpoints) || cps[2].Gap == nil {
		t.Fatalf("read back: %d %v", len(cps), err)
	}
	chain, err := VerifyChain(cps, Keys(r.PublicKeys()))
	if err != nil {
		t.Fatal(err)
	}
	if !chain.Anchored || len(chain.Statements) != 4 || len(chain.Gaps) != 1 || chain.Next.Segment != 7 {
		t.Fatalf("chain: %+v", chain)
	}
	if s, ok := chain.Segment(3); !ok || s.SeqTo != r.Gap.RestoredSeqTo {
		t.Fatalf("restored segment: %+v %v", s, ok)
	}
	if _, ok := chain.Raw(3); ok {
		t.Fatal("the restored segment has no checkpoint")
	}
	if p, ok := chain.PrevChain(6); !ok || p != integrity.GapHash(r.Record.Declaration) {
		t.Fatal("segment 6 continues from the gap")
	}
	// Malformed gap lines are refused as lines.
	for name, line := range map[string]string{
		"gap without copies":  `{"gap":{"declaration":"e30=","copies":[]}}`,
		"gap and statement":   `{"statement":"e30=","signature":"e30=","gap":{"declaration":"e30=","copies":[{"statement":"e30=","signature":"e30="}]}}`,
		"copy without a sign": `{"gap":{"declaration":"e30=","copies":[{"statement":"e30="}]}}`,
		"unknown field":       `{"gap":{"declaration":"e30=","copies":[{"statement":"e30=","signature":"e30="}],"note":"x"}}`,
	} {
		if _, err := ReadCheckpoints(strings.NewReader(line + "\n")); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestExportAcrossGap(t *testing.T) {
	r := restoredTrail(t)
	// Records before the gap, restored by it and after it.
	seqs := r.Seqs()
	bundle := restoredExport(t, r, seqs, r.Checkpoints)
	res, err := VerifyExport(bytes.NewReader(bundle), int64(len(bundle)), Keys(r.PublicKeys()))
	if err != nil {
		t.Fatal(err)
	}
	if res.Records != len(seqs) || res.Segments != 4 || !res.Anchored {
		t.Fatalf("%+v", res)
	}
	// The same export without the gap: the run breaks where it was.
	var undeclared []integrity.Checkpoint
	for _, cp := range r.Checkpoints {
		if cp.Gap == nil {
			undeclared = append(undeclared, cp)
		}
	}
	bundle = restoredExport(t, r, seqs[:3], undeclared)
	if _, err := VerifyExport(bytes.NewReader(bundle), int64(len(bundle)), Keys(r.PublicKeys())); err == nil || !strings.Contains(err.Error(), "segment 3") {
		t.Fatalf("undeclared: %v", err)
	}
	// A gap edited after the fact: the checkpoint after it no longer links.
	edited := append([]integrity.Checkpoint(nil), r.Checkpoints...)
	g := r.Gap
	g.LostSeqTo++
	g.LostCheckpoints = append([]integrity.Hash(nil), g.LostCheckpoints...)
	if decl, err := g.Marshal(); err == nil {
		rec := integrity.GapRecord{Declaration: decl, Copies: r.Record.Copies}
		edited[2] = integrity.Checkpoint{Gap: &rec}
	}
	bundle = restoredExport(t, r, seqs[:3], edited)
	if _, err := VerifyExport(bytes.NewReader(bundle), int64(len(bundle)), Keys(r.PublicKeys())); err == nil {
		t.Fatal("an edited gap verified")
	}
	// A restored record changed in the export: it no longer proves into
	// the gap's restored statement.
	in := r.Gap.RestoredSeqFrom
	idx := -1
	for i, s := range seqs {
		if s == in {
			idx = i
		}
	}
	bundle = restoredExport(t, r, seqs, r.Checkpoints)
	bundle = rezip(t, bundle, func(files map[string][]byte) {
		files[FileRecords] = editLines(files[FileRecords], func(ls [][]byte) [][]byte {
			ls[idx] = bytes.Replace(ls[idx], []byte(`"actor":"x"`), []byte(`"actor":"y"`), 1)
			return ls
		})
	})
	var f *integrity.Failure
	if _, err := VerifyExport(bytes.NewReader(bundle), int64(len(bundle)), Keys(r.PublicKeys())); !errors.As(err, &f) || f.Seq != in {
		t.Fatalf("changed restored record: %v", err)
	}
}

func TestArchivesAcrossGap(t *testing.T) {
	r := restoredTrail(t)
	var archives []NamedArchive
	for _, n := range []uint64{1, 6} {
		cp, _ := r.Checkpoint(n)
		archives = append(archives, named(fmt.Sprintf("%d.jsonl.gz", n), archiveBytes(t, Segment{Checkpoint: cp, Records: r.SegmentRecords(n)})))
	}
	res, err := VerifyArchives(archives, r.Checkpoints, Keys(r.PublicKeys()))
	if err != nil || len(res.Segments) != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	// An archive claiming a lost segment is not in the checkpoints.
	lost := archiveBytes(t, Segment{Checkpoint: r.Lost[0], Records: nil})
	if _, err := VerifyArchives([]NamedArchive{named("3.jsonl.gz", lost)}, r.Checkpoints, Keys(r.PublicKeys())); !errors.Is(err, ErrInsufficient) {
		t.Fatalf("lost segment: %v", err)
	}
}

func TestCompareAcrossGap(t *testing.T) {
	r := restoredTrail(t)
	var file bytes.Buffer
	if err := WriteCheckpoints(&file, r.Checkpoints); err != nil {
		t.Fatal(err)
	}
	platform, err := ReadCheckpointStream(bytes.NewReader(file.Bytes()), "checkpoints.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	// The write-once copies hold every segment, the lost ones included.
	dir := fstest.MapFS{}
	add := func(cp integrity.Checkpoint) {
		s, _ := integrity.ParseStatement(cp.Statement)
		b, _ := json.Marshal(cp)
		dir[fmt.Sprintf("%d.json", s.Segment)] = &fstest.MapFile{Data: b}
	}
	for _, cp := range r.Checkpoints {
		if cp.Gap == nil {
			add(cp)
		}
	}
	for _, cp := range r.Lost {
		add(cp)
	}
	worm, err := ReadCheckpointDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if d := Compare(platform, worm, 0, 0); d != nil {
		t.Fatalf("with the gap: %v", d)
	}
	// Without the gap the lost copies are missing in the platform's.
	var undeclared bytes.Buffer
	for _, cp := range r.Checkpoints {
		if cp.Gap == nil {
			_ = WriteCheckpoints(&undeclared, []integrity.Checkpoint{cp})
		}
	}
	p2, _ := ReadCheckpointStream(&undeclared, "checkpoints.jsonl")
	if d := Compare(p2, worm, 0, 0); d == nil || d.Segment != 3 {
		t.Fatalf("undeclared: %v", d)
	}
	// A write-once copy that is not the one the gap holds.
	other := evidencetest.New(t, []int{3, 2, 4, 1, 5}, 0)
	b, _ := json.Marshal(other.Checkpoints[3])
	dir["4.json"] = &fstest.MapFile{Data: b}
	worm, _ = ReadCheckpointDir(dir)
	if d := Compare(platform, worm, 0, 0); d == nil || d.Segment != 4 {
		t.Fatalf("another copy: %v", d)
	}
}
