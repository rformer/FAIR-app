// Package evidence defines the audit trail's evidence files and verifies
// them offline (F-002 T-10, AC-11; design §11; ADR-011): export bundles
// (§6.6), segment archives (§6.7), checkpoint files and the external copies
// of checkpoints (the SIEM stream and the write-once copies, AC-10).
//
// It is what fair-audit-verify runs, so it uses only the standard library
// and internal/audit/integrity (SHA-256 and ECDSA P-256 from the FIPS 140
// module), and never touches the network. The writers here are the ones the
// audit service uses, so what it produces is what the verifier reads.
package evidence

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/rformer/fair-app/internal/audit/integrity"
)

// MaxLine bounds one line of an evidence file (a record body, a proof or a
// checkpoint).
const MaxLine = 16 << 20

// ErrInvalid marks evidence that is malformed or does not verify. Failures
// at a record or checkpoint are *integrity.Failure (which names it); other
// failures wrap ErrInvalid.
var ErrInvalid = errors.New("evidence")

// ErrInsufficient is returned when the input cannot decide the question,
// for example checkpoints that do not reach back far enough.
var ErrInsufficient = errors.New("evidence: insufficient input")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Keys maps key ids (ADR-011) to public keys.
type Keys map[string]*ecdsa.PublicKey

// IDs lists the key ids, sorted.
func (k Keys) IDs() []string {
	ids := make([]string, 0, len(k))
	for id := range k {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// ParseKeys reads PEM "PUBLIC KEY" blocks (ECDSA P-256) and indexes them by
// key id. Anything else in the input is refused.
func ParseKeys(b []byte) (Keys, error) {
	keys := Keys{}
	rest := bytes.TrimSpace(b)
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return nil, invalid("keys: not PEM")
		}
		if blk.Type != "PUBLIC KEY" {
			return nil, invalid("keys: a %s block; only public keys belong here", blk.Type)
		}
		k, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return nil, invalid("keys: %v", err)
		}
		pub, ok := k.(*ecdsa.PublicKey)
		if !ok {
			return nil, invalid("keys: not an ECDSA key")
		}
		id, err := integrity.KeyID(pub)
		if err != nil {
			return nil, invalid("keys: %v", err)
		}
		keys[id] = pub
		rest = bytes.TrimSpace(rest)
	}
	if len(keys) == 0 {
		return nil, invalid("keys: none")
	}
	return keys, nil
}

// EncodeKeys writes keys as PEM, in key id order.
func EncodeKeys(keys Keys) ([]byte, error) {
	var buf bytes.Buffer
	for _, id := range keys.IDs() {
		der, err := x509.MarshalPKIXPublicKey(keys[id])
		if err != nil {
			return nil, err
		}
		if err := pem.Encode(&buf, &pem.Block{Type: "PUBLIC KEY", Bytes: der}); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

// lines calls fn with each line of r (without its newline) and its number
// from 1. A final line without a newline counts; an empty last line does
// not.
func lines(r io.Reader, fn func(n int, line []byte) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), MaxLine)
	n := 0
	for sc.Scan() {
		n++
		if err := fn(n, sc.Bytes()); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return invalid("line %d: %v", n+1, err)
	}
	return nil
}

// WriteCheckpoints writes a checkpoints file: one JSON checkpoint
// (integrity.Checkpoint) per line; a declared restore gap is a line
// {"gap": {"declaration", "copies"}} in its place (ADR-011 amendment 1).
func WriteCheckpoints(w io.Writer, cps []integrity.Checkpoint) error {
	for _, cp := range cps {
		b, err := json.Marshal(cp)
		if err != nil {
			return err
		}
		if _, err := w.Write(append(b, '\n')); err != nil {
			return err
		}
	}
	return nil
}

// ReadCheckpoints reads a checkpoints file.
func ReadCheckpoints(r io.Reader) ([]integrity.Checkpoint, error) {
	var cps []integrity.Checkpoint
	err := lines(r, func(n int, line []byte) error {
		var cp integrity.Checkpoint
		if err := strictJSON(line, &cp); err != nil || !wellFormed(cp) {
			return invalid("checkpoints line %d: not a checkpoint", n)
		}
		cps = append(cps, cp)
		return nil
	})
	return cps, err
}

// wellFormed: a checkpoint with a statement and signature, or a gap with a
// declaration and copies that are checkpoints.
func wellFormed(cp integrity.Checkpoint) bool {
	if cp.Gap == nil {
		return len(cp.Statement) > 0 && len(cp.Signature) > 0
	}
	if len(cp.Statement) > 0 || len(cp.Signature) > 0 || len(cp.Gap.Declaration) == 0 || len(cp.Gap.Copies) == 0 {
		return false
	}
	for _, c := range cp.Gap.Copies {
		if c.Gap != nil || len(c.Statement) == 0 || len(c.Signature) == 0 {
			return false
		}
	}
	return true
}

// strictJSON decodes one JSON value, refusing unknown fields and trailing
// data.
func strictJSON(b []byte, v any) error {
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

// Chain is a verified run of consecutive checkpoints, with any declared
// restore gaps among them (ADR-011 amendment 1).
type Chain struct {
	Statements []integrity.Statement
	// Gaps are the declared restore gaps in the run, in order.
	Gaps []integrity.Gap
	// Anchored is true when the run starts at segment 1, so it is linked
	// all the way to the instance's genesis. A run starting later is
	// anchored on its first statement's own link, which is signed but not
	// checked against anything earlier.
	Anchored bool
	// Next is where the trail continues after the run.
	Next      integrity.Link
	bySegment map[uint64]int
	restored  map[uint64]integrity.Statement
	raw       map[uint64][]byte
	prevChain map[uint64]integrity.Hash
}

// Segment returns the verified statement of a segment: a checkpoint's, or
// for a gap's restored records (whose checkpoint was lost) the statement
// the gap makes for them (integrity.Gap.Restored).
func (c Chain) Segment(n uint64) (integrity.Statement, bool) {
	if i, ok := c.bySegment[n]; ok {
		return c.Statements[i], true
	}
	s, ok := c.restored[n]
	return s, ok
}

// Raw returns a checkpoint's serialized statement (not a gap's restored
// records).
func (c Chain) Raw(n uint64) ([]byte, bool) {
	b, ok := c.raw[n]
	return b, ok
}

// PrevChain is the chain hash before segment n's first record: the chain
// hash of the checkpoint or gap before it, or the genesis for segment 1.
func (c Chain) PrevChain(n uint64) (integrity.Hash, bool) {
	if h, ok := c.prevChain[n]; ok {
		return h, true
	}
	if n == 1 && len(c.Statements) > 0 {
		return integrity.Genesis(c.Statements[0].Instance), true
	}
	return integrity.Hash{}, false
}

// Instance is the chain's instance.
func (c Chain) Instance() string {
	switch {
	case len(c.Statements) > 0:
		return c.Statements[0].Instance
	case len(c.Gaps) > 0:
		return c.Gaps[0].Instance
	}
	return ""
}

// VerifyChain checks a run of consecutive checkpoints: canonical, signed by
// one of keys, numbered on, contiguous, and each linked to the one before;
// segment 1 to the genesis. A declared restore gap in the run must link
// there and carry its lost checkpoints' copies, signed by one of keys,
// chained from the gap's restored head and matching its digests; the run
// then continues after the lost range (integrity.VerifyGap).
func VerifyChain(cps []integrity.Checkpoint, keys Keys) (Chain, error) {
	if len(cps) == 0 {
		return Chain{}, invalid("no checkpoints")
	}
	var instance string
	var prev integrity.Hash
	var next uint64
	var anchored bool
	if g := cps[0].Gap; g != nil {
		first, err := integrity.ParseGap(g.Declaration)
		if err != nil {
			return Chain{}, &integrity.Failure{Segment: 1, Reason: "restore gap: " + err.Error()}
		}
		instance, prev, next = first.Instance, first.RestoredLink, first.RestoredSeqFrom
		anchored = first.RestoredSegment == 0
		if anchored && (prev != integrity.Genesis(instance) || next != 1) {
			return Chain{}, &integrity.Failure{Segment: 1, Reason: "restore gap: not linked to the genesis"}
		}
	} else {
		first, err := integrity.ParseStatement(cps[0].Statement)
		if err != nil {
			return Chain{}, invalid("checkpoints line 1: %v", err)
		}
		instance, prev, next = first.Instance, first.PrevCheckpointHash, first.SeqFrom
		anchored = first.Segment == 1
		if anchored {
			prev, next = integrity.Genesis(first.Instance), 1
		}
	}
	run, err := integrity.VerifyRun(instance, prev, next, cps, keys)
	if err != nil {
		return Chain{}, err
	}
	c := Chain{Statements: run.Statements, Gaps: run.Gaps, Anchored: anchored, Next: run.Next, bySegment: make(map[uint64]int, len(run.Statements)),
		restored: map[uint64]integrity.Statement{}, raw: run.Raw, prevChain: run.PrevChain}
	for i, s := range run.Statements {
		c.bySegment[s.Segment] = i
	}
	for _, g := range run.Gaps {
		c.restored[g.LostSegmentFrom] = g.Restored()
	}
	return c, nil
}
