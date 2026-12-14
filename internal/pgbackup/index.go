package pgbackup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	fbackup "github.com/rformer/fair-app/internal/backup"
)

// IndexFormat is the PostgreSQL index's format: the plaintext of the set at
// T's component postgres (kind pg-index), which pins the base backup and
// every WAL file from the backup's start to T by their manifests' digests
// (docs/formats/fair-backup-v1.md). The referenced sets are this
// installation's, signed with the same key and wrapped under the same
// backup key; the index is inside the signed, encrypted set, so the set at
// T covers them.
const IndexFormat = "fair.backup.pg-index.v1"

// Index is the PostgreSQL index.
type Index struct {
	Format string `json:"format"`
	// Base is the base backup.
	Base SetRef `json:"base"`
	// TargetTime, TargetLSN: T, and the WAL position recovery stops at.
	TargetTime time.Time `json:"target_time"`
	TargetLSN  string    `json:"target_lsn"`
	Timeline   int64     `json:"timeline"`
	// WAL are the WAL files from the base backup's first segment to T's,
	// in order, with the timeline's history file when the timeline is
	// above 1.
	WAL []SetRef `json:"wal"`
	// RowCounts are every table's rows at T (base backups since F-014
	// T-26; absent in older indexes): the restore compares the recovered
	// database with them.
	RowCounts map[string]int64 `json:"row_counts,omitempty"`
}

// SetRef pins one set.
type SetRef struct {
	File           string `json:"file,omitempty"`
	SetID          string `json:"set_id"`
	ManifestDigest string `json:"manifest_digest"`
}

// Encode is the index's canonical JSON.
func (x *Index) Encode() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	if err := enc.Encode(x); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// DecodeIndex reads an index strictly.
func DecodeIndex(b []byte) (*Index, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var x Index
	if err := dec.Decode(&x); err != nil {
		return nil, fmt.Errorf("pgbackup: the index: %w", err)
	}
	if x.Format != IndexFormat || x.Base.SetID == "" || len(x.WAL) == 0 {
		return nil, errors.New("pgbackup: not a " + IndexFormat + " index")
	}
	return &x, nil
}

// Segments are the WAL segment names from first to last inclusive on
// their timeline, for a segment size in bytes.
func Segments(first, last string, segSize int64) ([]string, error) {
	if WALName(first) != nil || WALName(last) != nil || len(first) != 24 || len(last) != 24 || first[:8] != last[:8] {
		return nil, fmt.Errorf("pgbackup: %q to %q is not a range of one timeline", first, last)
	}
	if segSize <= 0 || segSize&(segSize-1) != 0 || segSize > 1<<30 {
		return nil, fmt.Errorf("pgbackup: WAL segment size %d", segSize)
	}
	perLog := uint64(0x100000000) / uint64(segSize)
	parse := func(s string) (uint64, error) {
		hi, err := strconv.ParseUint(s[8:16], 16, 32)
		if err != nil {
			return 0, err
		}
		lo, err := strconv.ParseUint(s[16:24], 16, 32)
		if err != nil {
			return 0, err
		}
		if lo >= perLog {
			return 0, fmt.Errorf("pgbackup: segment %s beyond the segments per log", s)
		}
		return hi*perLog + lo, nil
	}
	a, err := parse(first)
	if err != nil {
		return nil, err
	}
	z, err := parse(last)
	if err != nil {
		return nil, err
	}
	if z < a || z-a > 1<<20 {
		return nil, fmt.Errorf("pgbackup: %s to %s is not a range", first, last)
	}
	out := make([]string, 0, z-a+1)
	for n := a; n <= z; n++ {
		out = append(out, fmt.Sprintf("%s%08X%08X", first[:8], n/perLog, n%perLog))
	}
	return out, nil
}

// HistoryFile is a timeline's history file name ("" for timeline 1).
func HistoryFile(timeline int64) string {
	if timeline <= 1 {
		return ""
	}
	return fmt.Sprintf("%08X.history", timeline)
}

// BuildIndex finds and verifies the base set and every WAL set from the
// base backup's first segment to T's, pinning each by its digest. Every
// referenced set is read back whole (Verify), so the set at T references
// only sets that verify.
func BuildIndex(ctx context.Context, d fbackup.Destination, t fbackup.Trust, baseSetID string) (*Index, error) {
	base, err := fbackup.Open(ctx, d, baseSetID, t)
	if err != nil {
		return nil, fmt.Errorf("pgbackup: the base backup %s: %w", baseSetID, err)
	}
	if _, err := base.Verify(ctx); err != nil {
		return nil, fmt.Errorf("pgbackup: the base backup %s: %w", baseSetID, err)
	}
	_, c, ok := base.Manifest().Component(ComponentBase)
	if !ok || c.Kind != KindBase {
		return nil, fmt.Errorf("pgbackup: set %s is not a base backup", baseSetID)
	}
	a := c.Attributes
	tt, err := time.Parse(time.RFC3339Nano, a[MetaTargetTime])
	if err != nil {
		return nil, fmt.Errorf("pgbackup: the base backup's target time: %w", err)
	}
	tl, err := strconv.ParseInt(a[MetaTimeline], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("pgbackup: the base backup's timeline: %w", err)
	}
	seg, err := strconv.ParseInt(a[MetaSegmentSize], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("pgbackup: the base backup's segment size: %w", err)
	}
	names, err := Segments(a["begin_wal"], a[MetaTargetWAL], seg)
	if err != nil {
		return nil, err
	}
	if h := HistoryFile(tl); h != "" {
		names = append([]string{h}, names...)
	}
	x := &Index{Format: IndexFormat, Base: SetRef{SetID: baseSetID, ManifestDigest: base.Digest()}, TargetTime: tt.UTC(), TargetLSN: a[MetaTargetLSN], Timeline: tl}
	if _, rc, ok := base.Manifest().Component(ComponentRowCounts); ok {
		if rc.Kind != KindRowCounts || rc.Attributes[MetaTargetLSN] != x.TargetLSN {
			return nil, fmt.Errorf("pgbackup: the base backup %s's row counts are not at its target", baseSetID)
		}
		r, err := base.Component(ctx, ComponentRowCounts)
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(r, 64<<20))
		_ = r.Close()
		if err != nil {
			return nil, err
		}
		counts, err := DecodeRowCounts(b)
		if err != nil {
			return nil, err
		}
		x.RowCounts = counts.Tables
	}
	for _, n := range names {
		s, err := FindWAL(ctx, d, t, t.InstallationID, n)
		if err != nil {
			return nil, fmt.Errorf("pgbackup: WAL %s: %w", n, err)
		}
		if _, err := s.Verify(ctx); err != nil {
			return nil, fmt.Errorf("pgbackup: WAL %s: %w", n, err)
		}
		x.WAL = append(x.WAL, SetRef{File: n, SetID: s.Manifest().SetID, ManifestDigest: s.Digest()})
	}
	return x, nil
}

// VerifyIndex opens and verifies every set an index pins, by its digest.
func VerifyIndex(ctx context.Context, d fbackup.Destination, t fbackup.Trust, x *Index) error {
	for _, r := range append([]SetRef{x.Base}, x.WAL...) {
		tt := t
		tt.ManifestDigest = r.ManifestDigest
		if _, err := fbackup.Verify(ctx, d, r.SetID, tt); err != nil {
			what := "the base backup"
			if r.File != "" {
				what = "WAL " + r.File
			}
			return fmt.Errorf("pgbackup: %s (set %s): %w", what, r.SetID, err)
		}
	}
	return nil
}
