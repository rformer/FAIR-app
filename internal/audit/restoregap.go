package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/rformer/fair-app/internal/audit/evidence"
	"github.com/rformer/fair-app/internal/audit/integrity"
	"github.com/rformer/fair-app/internal/objstore"
)

// ErrNothingLost is returned by DeclareRestoreGap when no external copy is
// past the restored head: the restore lost no checkpoint, and no gap is
// declared.
var ErrNothingLost = errors.New("audit restore gap: no checkpoint copy past the restored head")

// RestoreHead is the trail as a restore left it (audit.restore_gap_state):
// where the chain continues and the open segment's restored records.
type RestoreHead struct {
	Instance          string
	RestoredSegment   uint64 // the last segment number used (0: none)
	RestoredLink      integrity.Hash
	RestoredPrevChain integrity.Hash
	RestoredSeqFrom   uint64
	RestoredSeqTo     uint64 // the head
	RestoredChain     integrity.Hash
	OpenSegment       uint64
	Leaves            []integrity.Hash
}

// ReadRestoreHead reads the restored trail's head (as app_migrator). ok is
// false when nothing was ever recorded.
func ReadRestoreHead(ctx context.Context, db *pgxpool.Pool) (RestoreHead, bool, error) {
	var h RestoreHead
	var inst *string
	var seg, from, to, open *int64
	var link, prev, chain []byte
	var leaves [][]byte
	err := db.QueryRow(ctx, `SELECT instance, restored_segment, restored_link, restored_prev_chain, restored_seq_from, restored_seq_to,
		restored_chain, open_segment, leaves FROM audit.restore_gap_state()`).Scan(&inst, &seg, &link, &prev, &from, &to, &chain, &open, &leaves)
	if err != nil {
		return h, false, fmt.Errorf("audit restore gap: %w", err)
	}
	if inst == nil {
		return h, false, nil
	}
	h.Instance = *inst
	h.RestoredSegment, h.RestoredSeqFrom, h.RestoredSeqTo, h.OpenSegment = uint64(*seg), uint64(*from), uint64(*to), uint64(*open) // #nosec G115 -- positions
	copy(h.RestoredLink[:], link)
	copy(h.RestoredPrevChain[:], prev)
	copy(h.RestoredChain[:], chain)
	for _, l := range leaves {
		var x integrity.Hash
		copy(x[:], l)
		h.Leaves = append(h.Leaves, x)
	}
	return h, true, nil
}

// CopyReader lists and reads write-once copies (objstore.Store).
type CopyReader interface {
	List(ctx context.Context, prefix string) ([]objstore.Object, error)
	Get(ctx context.Context, v objstore.Version) ([]byte, error)
}

// LostCopies reads the write-once checkpoint copies of instance after
// segment after (F-014 design §3.12): every version of each copy must be
// the same checkpoint, filed under its own segment. They are returned in
// segment order; whether they chain is VerifyGap's to say.
func LostCopies(ctx context.Context, worm CopyReader, instance string, after uint64) ([]integrity.Checkpoint, error) {
	objs, err := worm.List(ctx, "checkpoints/"+instance+"/")
	if err != nil {
		return nil, fmt.Errorf("audit restore gap: write-once copies: %w", err)
	}
	bySeg := map[uint64]integrity.Checkpoint{}
	for _, o := range objs {
		data, err := worm.Get(ctx, o.Version)
		if err != nil {
			return nil, fmt.Errorf("audit restore gap: write-once copy %s: %w", o.Key, err)
		}
		var cp integrity.Checkpoint
		if err := json.Unmarshal(data, &cp); err != nil || cp.Gap != nil {
			return nil, fmt.Errorf("audit restore gap: the write-once copy %s is not a checkpoint", o.Key)
		}
		s, err := integrity.ParseStatement(cp.Statement)
		if err != nil {
			return nil, fmt.Errorf("audit restore gap: the write-once copy %s: %w", o.Key, err)
		}
		if o.Key != CopyKey(instance, int64(s.Segment)) { // #nosec G115 -- a segment number
			return nil, fmt.Errorf("audit restore gap: the write-once copy %s holds segment %d", o.Key, s.Segment)
		}
		if s.Segment <= after {
			continue
		}
		if old, ok := bySeg[s.Segment]; ok && (!bytes.Equal(old.Statement, cp.Statement) || !bytes.Equal(old.Signature, cp.Signature)) {
			return nil, fmt.Errorf("audit restore gap: two different write-once copies of segment %d", s.Segment)
		}
		bySeg[s.Segment] = cp
	}
	segs := make([]uint64, 0, len(bySeg))
	for s := range bySeg {
		segs = append(segs, s)
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i] < segs[j] })
	out := make([]integrity.Checkpoint, 0, len(segs))
	for _, s := range segs {
		out = append(out, bySeg[s])
	}
	return out, nil
}

// PlatformKeys reads the checkpoint public keys the trail knows
// (audit.verify_keys).
func PlatformKeys(ctx context.Context, db *pgxpool.Pool) (evidence.Keys, error) {
	rows, err := db.Query(ctx, "SELECT key_id, public_pem FROM audit.verify_keys()")
	if err != nil {
		return nil, fmt.Errorf("audit keys: %w", err)
	}
	type keyRow struct{ ID, PEM string }
	krs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[keyRow])
	if err != nil {
		return nil, fmt.Errorf("audit keys: %w", err)
	}
	keys := evidence.Keys{}
	for _, k := range krs {
		parsed, err := evidence.ParseKeys([]byte(k.PEM))
		if err != nil || parsed[k.ID] == nil {
			return nil, fmt.Errorf("%w: signing key %s does not match its id", evidence.ErrInvalid, k.ID)
		}
		keys[k.ID] = parsed[k.ID]
	}
	return keys, nil
}

// RestoreGap declares a restore's gap (F-014 T-27, AC-39; design §3.12,
// D-OQ15; ADR-011 amendment 1). Run it as app_migrator while the
// installation is restoring, after the database is restored and before
// any service runs.
type RestoreGap struct {
	DB *pgxpool.Pool // app_migrator
	// Keys verify the lost copies' signatures: the trail's own
	// (PlatformKeys) and any checkpoint key in use after the restored point.
	Keys evidence.Keys
	Now  func() time.Time
}

// Declare builds the gap from the restored head and copies (the write-once
// copies after it, LostCopies), verifies that the copies are signed, chain
// from the restored head without a break and cover its records, and
// records it with audit.restore_gap_declared in one transaction. It
// returns ErrNothingLost when no copy is past the head.
func (r RestoreGap) Declare(ctx context.Context, restoreID, operator string, copies []integrity.Checkpoint) (integrity.Gap, error) {
	head, ok, err := ReadRestoreHead(ctx, r.DB)
	if err != nil {
		return integrity.Gap{}, err
	}
	if !ok || len(copies) == 0 {
		return integrity.Gap{}, ErrNothingLost
	}
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	g := integrity.Gap{V: integrity.Version, Kind: integrity.GapKind, Instance: head.Instance, RestoreID: restoreID,
		RestoredSegment: head.RestoredSegment, RestoredLink: head.RestoredLink, RestoredPrevChain: head.RestoredPrevChain,
		RestoredSeqFrom: head.RestoredSeqFrom, RestoredSeqTo: head.RestoredSeqTo, RestoredMerkleRoot: integrity.Root(head.Leaves),
		RestoredChain: head.RestoredChain, LostSegmentFrom: head.RestoredSegment + 1,
		LostSegmentTo: head.RestoredSegment + uint64(len(copies)), DeclaredAt: now().UTC().Truncate(time.Microsecond)}
	for _, cp := range copies {
		g.LostCheckpoints = append(g.LostCheckpoints, integrity.StatementHash(cp.Statement))
	}
	if s, err := integrity.ParseStatement(copies[len(copies)-1].Statement); err == nil {
		g.LostSeqTo = s.SeqTo
	}
	decl, err := g.Marshal()
	if err != nil {
		return g, fmt.Errorf("audit restore gap: %w", err)
	}
	rec := integrity.GapRecord{Declaration: decl, Copies: copies}
	prevChain := head.RestoredPrevChain
	if _, err := integrity.VerifyGap(head.Instance, head.RestoredSegment, head.RestoredLink, &prevChain, head.RestoredSeqFrom, rec, r.Keys); err != nil {
		return g, err
	}
	stmts := make([][]byte, len(copies))
	sigs := make([][]byte, len(copies))
	for i, cp := range copies {
		stmts[i], sigs[i] = cp.Statement, cp.Signature
	}
	if _, err := r.DB.Exec(ctx, "SELECT audit.declare_restore_gap($1, $2, $3, $4, $5)", restoreID, decl, stmts, sigs, operator); err != nil {
		return g, fmt.Errorf("audit restore gap: %w", err)
	}
	return g, nil
}

// gapRow is a declared gap as the verifier and exports read it.
type gapRow struct {
	restoredSegment, lostFrom, lostTo, restoredSeqTo, lostSeqTo uint64
	record                                                      integrity.GapRecord
}

// readGaps reads every declared gap (audit.verify_gaps), in trail order.
func readGaps(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}) ([]gapRow, error) {
	rows, err := q.Query(ctx, `SELECT restored_segment, lost_segment_from, lost_segment_to, restored_seq_to, lost_seq_to, declaration, statements, signatures
		FROM audit.verify_gaps()`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []gapRow
	for rows.Next() {
		var rs, lf, lt, rst, lst int64
		var decl []byte
		var stmts, sigs [][]byte
		if err := rows.Scan(&rs, &lf, &lt, &rst, &lst, &decl, &stmts, &sigs); err != nil {
			return nil, err
		}
		g := gapRow{restoredSegment: uint64(rs), lostFrom: uint64(lf), lostTo: uint64(lt), restoredSeqTo: uint64(rst), lostSeqTo: uint64(lst), // #nosec G115 -- positions
			record: integrity.GapRecord{Declaration: decl}}
		for i := range stmts {
			var sig []byte
			if i < len(sigs) {
				sig = sigs[i]
			}
			g.record.Copies = append(g.record.Copies, integrity.Checkpoint{Statement: stmts[i], Signature: sig})
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// withGaps places the gaps whose lost range starts after segment after
// among checkpoints cps (ascending): each before the first checkpoint
// numbered at or after its first lost segment.
func withGaps(cps []integrity.Checkpoint, gaps []gapRow, after uint64) []integrity.Checkpoint {
	out := make([]integrity.Checkpoint, 0, len(cps)+len(gaps))
	gi := 0
	for _, cp := range cps {
		s, err := integrity.ParseStatement(cp.Statement)
		if err != nil {
			// The verifier reports it at its place; keep the order.
			out = append(out, cp)
			continue
		}
		for gi < len(gaps) && gaps[gi].lostFrom <= s.Segment {
			if gaps[gi].lostFrom > after {
				rec := gaps[gi].record
				out = append(out, integrity.Checkpoint{Gap: &rec})
			}
			gi++
		}
		out = append(out, cp)
	}
	for ; gi < len(gaps); gi++ {
		if gaps[gi].lostFrom > after {
			rec := gaps[gi].record
			out = append(out, integrity.Checkpoint{Gap: &rec})
		}
	}
	return out
}
