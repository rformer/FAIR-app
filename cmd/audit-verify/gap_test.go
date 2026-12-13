package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/audit/evidence"
	"github.com/rformer/fair-app/internal/audit/evidence/evidencetest"
	"github.com/rformer/fair-app/internal/audit/integrity"
)

// F-014 T-27 (F-014-AC-39; design §3.12; ADR-011 amendment 1): the evidence
// of a trail restored to an earlier point verifies with its declared gap,
// and fails without it or with a gap that does not match.
func TestRestoreGapEvidence(t *testing.T) {
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }
	write := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(p(name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := evidencetest.New(t, []int{3, 2, 4, 1, 5}, 0).Restore(t, 2, 2, []int{3, 2})
	checkpoints := func(cps []integrity.Checkpoint) []byte {
		var buf bytes.Buffer
		if err := evidence.WriteCheckpoints(&buf, cps); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	write("checkpoints.jsonl", checkpoints(r.Checkpoints))
	var undeclared []integrity.Checkpoint
	for _, cp := range r.Checkpoints {
		if cp.Gap == nil {
			undeclared = append(undeclared, cp)
		}
	}
	write("undeclared.jsonl", checkpoints(undeclared))
	keys, err := evidence.EncodeKeys(r.PublicKeys())
	if err != nil {
		t.Fatal(err)
	}
	write("keys.pem", keys)

	// The write-once copies: the platform's checkpoints and the lost ones.
	if err := os.Mkdir(p("worm"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, cp := range append(append([]integrity.Checkpoint(nil), undeclared...), r.Lost...) {
		s, _ := integrity.ParseStatement(cp.Statement)
		b, _ := json.Marshal(cp)
		write(filepath.Join("worm", fmt.Sprintf("%d.json", s.Segment)), b)
	}
	// Archives on either side of the gap.
	for _, n := range []uint64{1, 6} {
		cp, _ := r.Checkpoint(n)
		var buf bytes.Buffer
		if err := evidence.WriteSegment(&buf, evidence.Segment{Checkpoint: cp, Records: r.SegmentRecords(n)}); err != nil {
			t.Fatal(err)
		}
		write(fmt.Sprintf("%d.jsonl.gz", n), buf.Bytes())
	}
	// An export of every record, the gap's restored records included.
	export := func(cps []integrity.Checkpoint) []byte {
		in := evidence.ExportInput{Manifest: evidence.Manifest{Instance: r.Instance, ExportID: "exp-gap", CreatedAt: time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC),
			RequestedBy: "auditor-1", Reason: "review", Filter: evidence.Filter{Description: "everything"}}, Checkpoints: cps, Keys: r.PublicKeys()}
		for _, seq := range r.Seqs() {
			seg, path := r.Proof(t, seq)
			in.Bodies = append(in.Bodies, r.Body(seq))
			in.Proofs = append(in.Proofs, evidence.Proof{Seq: seq, Segment: seg, Path: path})
		}
		var buf bytes.Buffer
		if err := evidence.WriteExport(&buf, in, r.Keys[0]); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	write("bundle.zip", export(r.Checkpoints))
	forged := append([]integrity.Checkpoint(nil), r.Checkpoints...)
	g := r.Gap
	g.RestoredSeqTo-- // claims one restored record fewer
	g.LostCheckpoints = append([]integrity.Hash(nil), g.LostCheckpoints...)
	decl, err := g.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	rec := integrity.GapRecord{Declaration: decl, Copies: r.Lost}
	forged[2] = integrity.Checkpoint{Gap: &rec}
	write("forged.jsonl", checkpoints(forged))

	note := fmt.Sprintf("restore %s declared segments 3 to 5", r.Gap.RestoreID)
	cases := []struct {
		name   string
		args   []string
		code   int
		stdout string
	}{
		{"export across the gap", []string{"verify-export", "-keys", p("keys.pem"), p("bundle.zip")}, 0, note},
		{"archives across the gap", []string{"verify-archive", "-checkpoints", p("checkpoints.jsonl"), "-keys", p("keys.pem"), p("1.jsonl.gz"), p("6.jsonl.gz")}, 0, note},
		{"write-once copies agree with the gap", []string{"compare", "-platform", p("checkpoints.jsonl"), "-external", p("worm")}, 0, "the copies agree"},
		{"undeclared: copies past the platform's", []string{"compare", "-platform", p("undeclared.jsonl"), "-external", p("worm")}, 1, "DIFFERENT at segment 3"},
		{"undeclared: the chain breaks", []string{"verify-archive", "-checkpoints", p("undeclared.jsonl"), "-keys", p("keys.pem"), p("6.jsonl.gz")}, 1, "FAILED at segment 3"},
		{"a forged gap", []string{"verify-archive", "-checkpoints", p("forged.jsonl"), "-keys", p("keys.pem"), p("6.jsonl.gz")}, 1, "FAILED at segment 6"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, out, errOut := runCmd(c.args...)
			if code != c.code || !strings.Contains(out, c.stdout) {
				t.Fatalf("exit %d (want %d)\nstdout: %s\nstderr: %s", code, c.code, out, errOut)
			}
		})
	}
	// A lost copy that is not the one the gap holds.
	other := evidencetest.New(t, []int{3, 2, 4, 1, 5}, 0)
	b, _ := json.Marshal(other.Checkpoints[3])
	write(filepath.Join("worm", "4.json"), b)
	if code, out, _ := runCmd("compare", "-platform", p("checkpoints.jsonl"), "-external", p("worm")); code != 1 || !strings.Contains(out, "DIFFERENT at segment 4") {
		t.Fatalf("another lost copy: %d %s", code, out)
	}
}
