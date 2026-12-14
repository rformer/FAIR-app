package audit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/internal/audit/integrity"
	"github.com/rformer/fair-app/internal/objstore"
	events "github.com/rformer/fair-app/pkg/audit"
)

// F-014 T-30 (F-014-AC-49; design §3.14, §10 item 6: an F-002 amendment):
// the archiver's final run, before an installation's database is
// destroyed.

// FinalArchive is one archive the final run leaves in the audit store.
type FinalArchive struct {
	Segment      uint64           `json:"segment"`
	Object       objstore.Version `json:"-"`
	ObjectKey    string           `json:"object_key"`
	VersionID    string           `json:"version_id"`
	Digest       string           `json:"sha256"`
	Records      int64            `json:"records"`
	DestroyAfter time.Time        `json:"destroy_after"`
	LegalHold    bool             `json:"legal_hold"`
}

// FinalResult is what a final run did and left.
type FinalResult struct {
	// Archived are the segments this run archived; Archives every live
	// archive afterwards (earlier runs' too).
	Archived []ArchiveResult
	Archives []FinalArchive
	// Last is the last checkpoint: the trail ends there.
	Last integrity.Statement
	// Events are the run's own events (the last checkpoint, the archives,
	// the verification), which no later segment can hold: they go into the
	// decommissioning record instead of the trail.
	Events []events.Event
	// Verified is the full verification that followed.
	Verified VerifyResult
}

// ErrRecordsOnline is returned when records remain only in the database
// after the final run: destroying it would destroy records within their
// retention (AC-49).
var ErrRecordsOnline = errors.New("audit: records remain only in the database")

// ErrLegalHold is returned while a legal hold is active (AC-49).
var ErrLegalHold = errors.New("audit: a legal hold is active")

// FinalState is what is left in the database (audit.final_state).
type FinalState struct {
	Intake, Online, Holds int64
}

// ReadFinalState reads audit.final_state() (app_audit).
func ReadFinalState(ctx context.Context, db interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}) (FinalState, error) {
	var s FinalState
	err := db.QueryRow(ctx, "SELECT intake, online, holds FROM audit.final_state()").Scan(&s.Intake, &s.Online, &s.Holds)
	return s, err
}

// FinalRun archives the whole trail while the installation decommissions
// (install.state() decommissioning, the platform's writers stopped): it
// sequences what is waiting, closes the open segment with a signed
// checkpoint and saves its write-once copy, archives every closed segment
// with records whatever its age, each locked until the later of its
// ordinary destroy_after and its newest record's time plus the total
// retention (no record leaves its retention early), then runs a full
// verification over the archives. It refuses while a legal hold is active
// and fails when any record is left only in the database. The run's own
// events are kept in FinalResult.Events: they are given an emitter that
// keeps them, so nothing is added to the trail after its last checkpoint.
type FinalRun struct {
	Sequencer    Sequencer
	Checkpointer Checkpointer // its Audit is replaced by the run's
	Archiver     Archiver     // likewise
	Verifier     Verifier     // likewise; Archive must read the archive store
}

// Run runs the final archive once.
func (f FinalRun) Run(ctx context.Context) (res FinalResult, err error) {
	db := f.Archiver.DB
	if db == nil || f.Archiver.Store == nil || f.Checkpointer.Key == nil || f.Verifier.Archive == nil {
		return res, errors.New("audit final run: the database, checkpoint key and archive store are required")
	}
	st, err := ReadFinalState(ctx, db)
	if err != nil {
		return res, fmt.Errorf("audit final run: %w", err)
	}
	if st.Holds > 0 {
		return res, fmt.Errorf("%w (%d): release it before destroying the installation", ErrLegalHold, st.Holds)
	}
	keep := events.NewMemory()
	cp, arc, ver := f.Checkpointer, f.Archiver, f.Verifier
	cp.Audit, arc.Audit, ver.Audit = keep, keep, keep
	ver.DB = db
	defer func() { res.Events = keep.Events() }()

	// What is waiting joins the trail, then the open segment closes.
	for {
		n, err := f.Sequencer.Step(ctx)
		if err != nil {
			return res, fmt.Errorf("audit final run: sequencing: %w", err)
		}
		if n == 0 {
			break
		}
	}
	if res.Last, err = cp.Close(ctx); err != nil {
		return res, fmt.Errorf("audit final run: %w", err)
	}
	if _, err := cp.SaveCopies(ctx); err != nil {
		return res, fmt.Errorf("audit final run: %w", err)
	}
	// Every closed segment with records moves to the archive.
	arc.final = true
	for {
		rows, err := db.Query(ctx, "SELECT segment, seq_from, seq_to, newest FROM audit.archive_final_candidates(10)")
		if err != nil {
			return res, fmt.Errorf("audit final run: candidates: %w", err)
		}
		type cand struct {
			Segment, From, To int64
			Newest            time.Time
		}
		cs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[cand])
		if err != nil {
			return res, fmt.Errorf("audit final run: candidates: %w", err)
		}
		if len(cs) == 0 {
			break
		}
		for _, c := range cs {
			arc.newest = c.Newest
			r, err := arc.archive(ctx, c.Segment, c.From, c.To)
			if err != nil {
				return res, err
			}
			res.Archived = append(res.Archived, r)
		}
	}
	if st, err = ReadFinalState(ctx, db); err != nil {
		return res, fmt.Errorf("audit final run: %w", err)
	}
	if st.Online > 0 || st.Intake > 0 {
		return res, fmt.Errorf("%w: %d records and %d events not sequenced", ErrRecordsOnline, st.Online, st.Intake)
	}
	if st.Holds > 0 {
		return res, fmt.Errorf("%w (%d)", ErrLegalHold, st.Holds)
	}
	// The archives verify, chained from the first retained checkpoint.
	if res.Verified, err = ver.Full(ctx); err != nil {
		return res, fmt.Errorf("audit final run: verification: %w", err)
	}
	if !res.Verified.OK {
		return res, fmt.Errorf("audit final run: the trail does not verify (segment %d, seq %d): %s",
			res.Verified.FailedSegment, res.Verified.FailedSeq, res.Verified.Reason)
	}
	if res.Archives, err = FinalArchives(ctx, db); err != nil {
		return res, err
	}
	return res, nil
}

// FinalArchives lists the live archives (audit.final_archives()).
func FinalArchives(ctx context.Context, db interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}) ([]FinalArchive, error) {
	rows, err := db.Query(ctx, "SELECT segment, object_key, version_id, digest, record_count, destroy_after, legal_hold FROM audit.final_archives()")
	if err != nil {
		return nil, fmt.Errorf("audit final run: archives: %w", err)
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (FinalArchive, error) {
		var a FinalArchive
		var seg int64
		var d []byte
		if err := r.Scan(&seg, &a.ObjectKey, &a.VersionID, &d, &a.Records, &a.DestroyAfter, &a.LegalHold); err != nil {
			return a, err
		}
		a.Segment = uint64(seg) // #nosec G115 -- positions
		a.Object = objstore.Version{Key: a.ObjectKey, VersionID: a.VersionID}
		var h integrity.Hash
		copy(h[:], d)
		a.Digest, a.DestroyAfter = h.String(), a.DestroyAfter.UTC()
		return a, nil
	})
}

// FinalExportRequest records the whole trail's evidence export at
// decommissioning (audit.final_export_request, app_audit); Exporter.Run
// makes it.
func FinalExportRequest(ctx context.Context, db interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, reason string) (string, error) {
	var id string
	if err := db.QueryRow(ctx, "SELECT audit.final_export_request($1)::text", reason).Scan(&id); err != nil {
		return "", fmt.Errorf("audit final export: %w", err)
	}
	return id, nil
}
