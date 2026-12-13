package tests

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	auditsvc "github.com/rformer/fair-app/internal/audit"
	"github.com/rformer/fair-app/internal/audit/integrity"
	"github.com/rformer/fair-app/pkg/audit"
)

// F-014 T-27 (F-014-AC-39; design §3.12, D-OQ15; ADR-011 amendment 1): the
// audit trail across a restore to an earlier point.

// restoreFixture builds a trail (segments 1 and 2 closed, records in 3),
// records the point a restore returns to, continues (3 and 4 closed, more
// records), then restores the trail to that point as a point-in-time
// recovery would: the later records, checkpoints and head are gone, the
// lost checkpoints are known only from their copies. The installation is
// restoring.
type restoreFixture struct {
	e       *env
	pool    *pgxpool.Pool // app_audit
	seq     auditsvc.Sequencer
	c       auditsvc.Checkpointer
	v       auditsvc.Verifier
	gap     auditsvc.RestoreGap
	lost    []integrity.Checkpoint
	headSeq string // the restored head's sequence number
}

func newRestoreFixture(t *testing.T) *restoreFixture {
	t.Helper()
	e := setup(t)
	ctx := context.Background()
	f := &restoreFixture{e: e, pool: e.auditPool()}
	f.seq = auditsvc.Sequencer{DB: f.pool}
	f.c = checkpointer(t, f.pool, newCheckpointKey(t))
	for i, n := range []int{4, 2} {
		submitN(t, e, fmt.Sprintf("kept%d", i), n)
		drainTrail(t, f.seq)
		if _, err := f.c.Close(ctx); err != nil {
			t.Fatal(err)
		}
	}
	submitN(t, e, "partial", 3)
	drainTrail(t, f.seq)
	// The point the restore returns to.
	f.headSeq = e.adminQuery("SELECT seq FROM audit.head")
	headChain := e.adminQuery("SELECT encode(chain_hash, 'hex') FROM audit.head")
	// Later work, lost by the restore.
	for i, n := range []int{2, 5} {
		submitN(t, e, fmt.Sprintf("lost%d", i), n)
		drainTrail(t, f.seq)
		if _, err := f.c.Close(ctx); err != nil {
			t.Fatal(err)
		}
	}
	submitN(t, e, "lostopen", 2)
	drainTrail(t, f.seq)
	for _, cp := range e.checkpoints() {
		if cp.segment > 2 {
			f.lost = append(f.lost, integrity.Checkpoint{Statement: cp.statement, Signature: cp.signature})
		}
	}
	// The restore.
	e.tamper(fmt.Sprintf(`DELETE FROM audit.record WHERE seq > %[1]s; DELETE FROM audit.checkpoint WHERE segment > 2;
		DELETE FROM audit.verification; DELETE FROM audit.intake;
		UPDATE audit.head SET seq = %[1]s, chain_hash = decode('%[2]s', 'hex'), open_segment = 3`, f.headSeq, headChain))
	c := installer(t, e)
	for _, sql := range []string{
		fmt.Sprintf("SELECT install.record_installation('%s', 'acme', 'self-hosted', 'Ops Olga')", testInstallation),
		"SELECT install.set_state('open', 'installed', 'Ops Olga')",
		"SELECT install.set_state('restoring', 'restore drill', 'Ops Olga')",
	} {
		if _, err := c.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	mig := rolePool(t, e, "app_migrator")
	keys, err := auditsvc.PlatformKeys(ctx, mig)
	if err != nil {
		t.Fatal(err)
	}
	f.gap = auditsvc.RestoreGap{DB: mig, Keys: keys}
	f.v = auditsvc.Verifier{DB: f.pool, Audit: audit.WithTrail(audit.NewMemory(), audit.Trail{DB: f.pool}), Batch: 4}
	return f
}

const restoreID = "0c9d8e7f-6a5b-4c3d-8e1f-2a3b4c5d6e7f"

func (f *restoreFixture) declare(t *testing.T) integrity.Gap {
	t.Helper()
	g, err := f.gap.Declare(context.Background(), restoreID, "Ops Olga", f.lost)
	if err != nil {
		t.Fatalf("declare: %v", err)
	}
	return g
}

func wantFailed(t *testing.T, res auditsvc.VerifyResult, seq, seg uint64, reason string) {
	t.Helper()
	if res.OK || (seq != 0 && res.FailedSeq != seq) || (seg != 0 && res.FailedSegment != seg) || !strings.Contains(res.Reason, reason) {
		t.Fatalf("want a failure at record %d / segment %d (%q), got %+v", seq, seg, reason, res)
	}
}

// TestSTRIDEF014RestoreGap: a restore is not a way to delete audit records
// unseen (design §7, R and T). A declared gap whose copies chain from the
// restored head verifies, and the trail continues after it without reusing
// a number; an undeclared gap, a gap whose copies do not chain or match,
// an edited gap, or a number reused within the lost range fails.
func TestSTRIDEF014RestoreGap(t *testing.T) {
	ctx := context.Background()
	f := newRestoreFixture(t)
	e := f.e

	// The restored trail verifies as it is (the gap is not yet declared).
	if res := mustVerify(t, f.v, auditsvc.KindFull); !res.OK {
		t.Fatalf("restored: %+v", res)
	}
	// Only a restore declares, as app_migrator, with the operator named.
	for _, role := range []string{"app_rw", "app_audit", "app_posture", "app_gateway"} {
		if got := e.adminState("SET ROLE " + role + "; PERFORM audit.declare_restore_gap(gen_random_uuid(), '\\x', '{}', '{}', 'x')"); got != "42501" {
			t.Errorf("%s declares a gap: %s", role, got)
		}
	}
	if _, err := f.gap.Declare(ctx, restoreID, " ", f.lost); err == nil || !strings.Contains(err.Error(), "operator") {
		t.Fatalf("no operator: %v", err)
	}
	// Copies that do not chain or match are refused before anything is
	// recorded: one missing, out of order, re-signed by another key.
	resigned, _ := integrity.Sign(newCheckpointKey(t), f.lost[1].Statement)
	for name, copies := range map[string][]integrity.Checkpoint{
		"a copy missing in the middle": {f.lost[1]},
		"copies out of order":          {f.lost[1], f.lost[0]},
		"a copy signed by another key": {f.lost[0], {Statement: f.lost[1].Statement, Signature: resigned}},
	} {
		if _, err := f.gap.Declare(ctx, restoreID, "Ops Olga", copies); err == nil {
			t.Errorf("%s: declared", name)
		}
	}
	// The database checks the copies too (signatures are the verifiers').
	mig := f.gap.DB
	state, ok, err := auditsvc.ReadRestoreHead(ctx, mig)
	if err != nil || !ok {
		t.Fatal(err)
	}
	if fmt.Sprint(state.RestoredSeqTo) != f.headSeq || state.RestoredSegment != 2 || uint64(len(state.Leaves)) != state.RestoredSeqTo-state.RestoredSeqFrom+1 || len(state.Leaves) < 3 {
		t.Fatalf("restored head %+v", state)
	}
	if _, err := mig.Exec(ctx, "SELECT audit.declare_restore_gap($1, $2, $3, $4, 'Ops Olga')", restoreID, []byte(`{"v":1}`),
		[][]byte{f.lost[0].Statement}, [][]byte{f.lost[0].Signature}); err == nil || !strings.Contains(err.Error(), "PF014") {
		t.Fatalf("a bare declaration: %v", err)
	}

	// Declared: the trail verifies, numbering resumes after the lost range.
	g := f.declare(t)
	lostTo, _ := integrity.ParseStatement(f.lost[len(f.lost)-1].Statement)
	if g.LostSegmentFrom != 3 || g.LostSegmentTo != 4 || g.LostSeqTo != lostTo.SeqTo || fmt.Sprint(g.RestoredSeqTo) != f.headSeq {
		t.Fatalf("gap %+v", g)
	}
	if got := e.adminQuery("SELECT seq || ':' || open_segment || ':' || encode(chain_hash, 'hex') FROM audit.head"); got !=
		fmt.Sprintf("%d:5:%s", g.LostSeqTo, integrity.GapHash(mustDeclaration(t, e))) {
		t.Fatalf("head after the gap: %s", got)
	}
	if _, err := f.gap.Declare(ctx, restoreID, "Ops Olga", f.lost); err == nil {
		t.Fatal("declared twice")
	}
	if res := mustVerify(t, f.v, auditsvc.KindFull); !res.OK {
		t.Fatalf("declared gap: %+v", res)
	}
	drainTrail(t, f.seq)
	first := e.adminQuery("SELECT min(seq) || ':' || min(segment) FROM audit.record WHERE seq > " + f.headSeq)
	if first != fmt.Sprintf("%d:5", g.LostSeqTo+1) {
		t.Fatalf("the first record after the gap: %s", first)
	}
	ev := e.adminQuery(`SELECT producer || '|' || actor || '|' || severity || '|' || (convert_from(body, 'UTF8')::jsonb->'attributes'->>'digest')
		FROM audit.record WHERE type = 'audit.restore_gap_declared'`)
	if ev != "app_migrator|operator:Ops Olga|high|"+integrity.GapHash(mustDeclaration(t, e)).String() {
		t.Fatalf("the declaration's event: %s", ev)
	}
	st, err := f.c.Close(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Segment != 5 || st.SeqFrom != g.LostSeqTo+1 || st.PrevCheckpointHash != integrity.GapHash(mustDeclaration(t, e)) {
		t.Fatalf("the first checkpoint after the gap: %+v", st)
	}
	submitN(t, e, "after", 3)
	drainTrail(t, f.seq)
	if _, err := f.c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	drainTrail(t, f.seq)
	for _, kind := range []string{auditsvc.KindFull, auditsvc.KindIncremental, auditsvc.KindIncremental} {
		if res := mustVerify(t, f.v, kind); !res.OK || res.ToSegment != 6 {
			t.Fatalf("%s after the gap: %+v", kind, res)
		}
	}
	// The restored records are served for proofs under the gap.
	var from int64
	var leaves [][]byte
	if err := f.pool.QueryRow(ctx, "SELECT seq_from, leaves FROM audit.segment_leaves(3)").Scan(&from, &leaves); err != nil ||
		uint64(from) != g.RestoredSeqFrom || uint64(len(leaves)) != g.RestoredSeqTo-g.RestoredSeqFrom+1 { // #nosec G115
		t.Fatalf("restored segment leaves: %d %d %v", from, len(leaves), err)
	}
	// The gap is append-only, even for a superuser who keeps the triggers.
	for _, sql := range []string{"UPDATE audit.restore_gap SET operator = 'x'", "DELETE FROM audit.restore_gap", "TRUNCATE audit.restore_gap"} {
		if got := e.adminState(sql); !strings.HasPrefix(got, "PF012") {
			t.Errorf("%s: %s", sql, got)
		}
	}

	// Tampering after the fact, as a superuser.
	tampers := []struct {
		name, sql string
		seq, seg  uint64
		reason    string
		repair    string
	}{
		{"the gap removed", "CREATE TABLE public.saved_gap AS SELECT * FROM audit.restore_gap; DELETE FROM audit.restore_gap", 0, 3, "missing",
			"INSERT INTO audit.restore_gap SELECT * FROM public.saved_gap; DROP TABLE public.saved_gap"},
		{"the declaration edited", "UPDATE audit.restore_gap SET declaration = convert_to(replace(convert_from(declaration, 'UTF8'), '\"lost_seq_to\":', '\"lost_seq_to\": '), 'UTF8')",
			0, 3, "restore gap", "UPDATE audit.restore_gap SET declaration = convert_to(replace(convert_from(declaration, 'UTF8'), '\"lost_seq_to\": ', '\"lost_seq_to\":'), 'UTF8')"},
		{"a lost copy replaced", "UPDATE audit.restore_gap SET copy_statements[2] = copy_statements[1]", 0, 0, "restore gap",
			fmt.Sprintf("UPDATE audit.restore_gap SET copy_statements[2] = decode('%x', 'hex')", f.lost[1].Statement)},
		{"a lost copy's signature replaced", "UPDATE audit.restore_gap SET copy_signatures[1] = copy_signatures[2]", 0, 3, "signature",
			fmt.Sprintf("UPDATE audit.restore_gap SET copy_signatures[1] = decode('%x', 'hex')", f.lost[0].Signature)},
		{"a restored record removed", fmt.Sprintf("CREATE TABLE public.saved_record AS SELECT * FROM audit.record WHERE seq = %s; DELETE FROM audit.record WHERE seq = %s", f.headSeq, f.headSeq),
			0, 0, "", "INSERT INTO audit.record SELECT * FROM public.saved_record; DROP TABLE public.saved_record"},
		{"a number reused within the lost range", fmt.Sprintf(`CREATE TABLE public.saved_record AS SELECT * FROM audit.record WHERE seq = %[1]s;
			UPDATE public.saved_record SET seq = %[2]d, event_id = event_id || '-reused';
			INSERT INTO audit.record SELECT * FROM public.saved_record`, f.headSeq, g.LostSeqTo), g.LostSeqTo, 0, "declared lost",
			fmt.Sprintf("DELETE FROM audit.record WHERE seq = %d; DROP TABLE public.saved_record", g.LostSeqTo)},
	}
	for _, c := range tampers {
		e.tamper(c.sql)
		res := mustVerify(t, f.v, auditsvc.KindFull)
		if c.reason == "" {
			if res.OK {
				t.Errorf("%s: verified", c.name)
			}
		} else if res.OK || (c.seq != 0 && res.FailedSeq != c.seq) || (c.seg != 0 && res.FailedSegment != c.seg) || !strings.Contains(res.Reason, c.reason) {
			t.Errorf("%s: %+v", c.name, res)
		}
		e.tamper(c.repair)
		if res := mustVerify(t, f.v, auditsvc.KindFull); !res.OK {
			t.Fatalf("after repairing %s: %+v", c.name, res)
		}
	}
}

func mustDeclaration(t *testing.T, e *env) []byte {
	t.Helper()
	b, err := hex.DecodeString(e.adminQuery("SELECT encode(declaration, 'hex') FROM audit.restore_gap"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An undeclared gap fails: the head moved past lost numbers with no gap,
// or a restore declared outside a restore.
func TestRestoreGapUndeclared(t *testing.T) {
	ctx := context.Background()
	f := newRestoreFixture(t)
	e := f.e
	lostTo, _ := integrity.ParseStatement(f.lost[len(f.lost)-1].Statement)
	// Skipping the lost numbers without declaring them.
	e.tamper(fmt.Sprintf("UPDATE audit.head SET seq = %d, open_segment = 5", lostTo.SeqTo))
	wantFailed(t, mustVerify(t, f.v, auditsvc.KindFull), 0, 3, "missing")
	e.tamper(fmt.Sprintf("UPDATE audit.head SET seq = %s, open_segment = 3", f.headSeq))
	// Not while restoring: refused.
	if _, err := installer(t, e).Exec(ctx, "SELECT install.set_state('open', 'restored', 'Ops Olga')"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.gap.Declare(ctx, restoreID, "Ops Olga", f.lost); err == nil || !strings.Contains(err.Error(), "restoring") {
		t.Fatalf("declared while open: %v", err)
	}
	// Nothing lost: nothing to declare.
	if _, err := f.gap.Declare(ctx, restoreID, "Ops Olga", nil); !errors.Is(err, auditsvc.ErrNothingLost) {
		t.Fatalf("nothing lost: %v", err)
	}
}

// With write-once copies (FAIR_TEST_S3=1): the restore reads the lost
// copies from the store, full runs accept them under the gap, and a copy
// that is not the one the gap holds, or a lost copy missing, fails.
func TestRestoreGapWORMCopies(t *testing.T) {
	worm, _, _ := testWORM(t)
	ctx := context.Background()
	e := setup(t)
	pool := e.auditPool()
	seq := auditsvc.Sequencer{DB: pool}
	c := checkpointer(t, pool, newCheckpointKey(t))
	c.WORM = worm
	submitN(t, e, "kept", 3)
	drainTrail(t, seq)
	if _, err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	submitN(t, e, "partial", 1)
	drainTrail(t, seq)
	head := e.adminQuery("SELECT seq || ',' || encode(chain_hash, 'hex') FROM audit.head")
	hs, hc, _ := strings.Cut(head, ",")
	for i := 0; i < 2; i++ {
		submitN(t, e, fmt.Sprintf("lost%d", i), 2)
		drainTrail(t, seq)
		if _, err := c.Close(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.SaveCopies(ctx); err != nil {
		t.Fatal(err)
	}
	instance := e.adminQuery("SELECT instance FROM audit.head")
	e.tamper(fmt.Sprintf(`DELETE FROM audit.record WHERE seq > %[1]s; DELETE FROM audit.checkpoint WHERE segment > 1; DELETE FROM audit.intake;
		UPDATE audit.head SET seq = %[1]s, chain_hash = decode('%[2]s', 'hex'), open_segment = 2`, hs, hc))
	conn := installer(t, e)
	for _, sql := range []string{fmt.Sprintf("SELECT install.record_installation('%s', 'acme', 'self-hosted', 'Ops Olga')", testInstallation),
		"SELECT install.set_state('open', 'installed', 'Ops Olga')", "SELECT install.set_state('restoring', 'drill', 'Ops Olga')"} {
		if _, err := conn.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	v := auditsvc.Verifier{DB: pool, Audit: audit.WithTrail(audit.NewMemory(), audit.Trail{DB: pool}), WORM: worm}
	// Undeclared, the copies past the restored head are a difference.
	wantFailed(t, mustVerify(t, v, auditsvc.KindFull), 0, 2, "platform's checkpoint does not")
	lost, err := auditsvc.LostCopies(ctx, worm, instance, 1)
	if err != nil || len(lost) != 2 {
		t.Fatalf("lost copies: %d %v", len(lost), err)
	}
	mig := rolePool(t, e, "app_migrator")
	keys, _ := auditsvc.PlatformKeys(ctx, mig)
	if _, err := (auditsvc.RestoreGap{DB: mig, Keys: keys}).Declare(ctx, restoreID, "Ops Olga", lost); err != nil {
		t.Fatal(err)
	}
	if res := mustVerify(t, v, auditsvc.KindFull); !res.OK {
		t.Fatalf("declared: %+v", res)
	}
	drainTrail(t, seq)
	if _, err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SaveCopies(ctx); err != nil {
		t.Fatal(err)
	}
	if res := mustVerify(t, v, auditsvc.KindFull); !res.OK || res.ToSegment != 4 {
		t.Fatalf("after the gap: %+v", res)
	}
	// Another version over a lost copy.
	other := lost[1]
	other.Signature, _ = integrity.Sign(newCheckpointKey(t), other.Statement)
	b, _ := json.Marshal(other)
	if _, err := worm.Put(ctx, auditsvc.CopyKey(instance, 3), b, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	wantFailed(t, mustVerify(t, v, auditsvc.KindFull), 0, 3, "declared lost")
}
