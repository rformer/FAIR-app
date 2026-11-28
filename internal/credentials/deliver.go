package credentials

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/rformer/fair-app/internal/installer"
)

// States of a group in the summary.
const (
	StateCreated   = "created"   // generated (or copied) and delivered now
	StateExisting  = "existing"  // every entry was in the store already: nothing generated
	StateCompleted = "completed" // an interrupted delivery finished from its staging entry
)

// GroupSummary is what the summary says of a group: names, states and
// public facts only (fingerprints, key ids, public keys), never a value.
type GroupSummary struct {
	Name      string            `json:"name"`
	What      string            `json:"what"`
	Algorithm string            `json:"algorithm"`
	Generated bool              `json:"generated"`
	State     string            `json:"state"`
	Entries   []EntrySummary    `json:"entries"`
	Public    map[string]string `json:"public,omitempty"`
}

// EntrySummary names an entry and its keys.
type EntrySummary struct {
	Location Location `json:"location"`
	Keys     []string `json:"keys"`
}

// Summary is the credentials step's record for the install report (AC-13):
// what was provisioned, where.
type Summary struct {
	Groups []GroupSummary `json:"groups"`
}

// Deliver generates and delivers every group of the plan that is not yet in
// its store. It never replaces an entry: an existing one is kept, and a
// group found partly delivered is completed from its staging entry; a
// partly delivered group without one (its staging entry deleted by hand)
// is refused, as is an entry whose content differs from its staging copy.
func Deliver(ctx context.Context, s Stores, d *installer.Decisions, plan []Group, now time.Time) (Summary, error) {
	g := &generator{now: now, d: d}
	var sum Summary
	for _, grp := range plan {
		entries, state, err := deliverGroup(ctx, s, g, grp)
		if err != nil {
			return sum, fmt.Errorf("credentials: %s: %w", grp.Name, err)
		}
		if grp.after != nil {
			if err := grp.after(g, entries); err != nil {
				return sum, fmt.Errorf("credentials: %s: %w", grp.Name, err)
			}
		}
		gs := GroupSummary{Name: grp.Name, What: grp.What, Algorithm: grp.Algorithm, Generated: grp.Generated, State: state}
		for _, e := range entries {
			gs.Entries = append(gs.Entries, EntrySummary{Location: e.Location, Keys: slices.Sorted(maps.Keys(e.Data))})
		}
		if grp.public != nil {
			if gs.Public, err = grp.public(entries); err != nil {
				return sum, fmt.Errorf("credentials: %s: %w", grp.Name, err)
			}
		}
		sum.Groups = append(sum.Groups, gs)
	}
	return sum, nil
}

func deliverGroup(ctx context.Context, s Stores, g *generator, grp Group) ([]Entry, string, error) {
	have := make([]map[string][]byte, len(grp.Entries))
	n := 0
	for i, l := range grp.Entries {
		d, ok, err := s.get(ctx, l)
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", l, err)
		}
		if ok {
			have[i], n = d, n+1
		}
	}
	existing := func() []Entry {
		out := make([]Entry, len(grp.Entries))
		for i, l := range grp.Entries {
			out[i] = Entry{Location: l, Data: have[i]}
		}
		return out
	}
	if n == len(grp.Entries) {
		return existing(), StateExisting, nil
	}
	staging := stagingLocation(grp)
	if len(grp.Entries) == 1 {
		es, err := generate(g, grp)
		if err != nil {
			return nil, "", err
		}
		if err := s.create(ctx, es[0]); err != nil {
			return nil, "", fmt.Errorf("%s: %w", es[0].Location, err)
		}
		return es, StateCreated, nil
	}
	// Several entries: generated once, kept whole in the staging entry
	// until each is delivered.
	state := StateCreated
	var es []Entry
	if raw, ok, err := s.get(ctx, staging); err != nil {
		return nil, "", fmt.Errorf("%s: %w", staging, err)
	} else if ok {
		if es, err = decodeStaging(raw, grp); err != nil {
			return nil, "", err
		}
		state = StateCompleted
	} else {
		if n > 0 {
			return nil, "", fmt.Errorf("partly delivered (%d of %d entries) and its staging entry %s is gone: remove the group's entries (fairctl install remove) and run again", n, len(grp.Entries), staging)
		}
		if es, err = generate(g, grp); err != nil {
			return nil, "", err
		}
		raw, err := encodeStaging(es)
		if err != nil {
			return nil, "", err
		}
		if err := s.create(ctx, Entry{Location: staging, Type: typeOpaque, Data: raw}); err != nil {
			return nil, "", fmt.Errorf("%s: %w", staging, err)
		}
	}
	for i, e := range es {
		if have[i] != nil {
			if !equalData(have[i], e.Data) {
				return nil, "", fmt.Errorf("%s exists with other content than its group's: refusing to continue", e.Location)
			}
			continue
		}
		if err := s.create(ctx, e); err != nil {
			return nil, "", fmt.Errorf("%s: %w", e.Location, err)
		}
	}
	if err := s.remove(ctx, staging); err != nil {
		return nil, "", fmt.Errorf("%s: %w", staging, err)
	}
	return es, state, nil
}

func generate(g *generator, grp Group) ([]Entry, error) {
	es, err := grp.gen(g)
	if err != nil {
		return nil, err
	}
	if len(es) != len(grp.Entries) {
		return nil, errors.New("generated entries do not match the plan")
	}
	for i := range es {
		if es[i].Location != grp.Entries[i] || len(es[i].Data) == 0 {
			return nil, errors.New("generated entries do not match the plan")
		}
	}
	return es, nil
}

// stagingLocation is a group's staging entry: in the store and namespace
// of its first entry, read by no workload (no policy grants
// fair/installer/; no Pod mounts fair-install-staging-*).
func stagingLocation(grp Group) Location {
	first := grp.Entries[0]
	if first.Store == StoreOpenBao {
		return Location{Store: StoreOpenBao, Path: "fair/installer/staging/" + grp.Name}
	}
	return Location{Store: StoreSecret, Namespace: first.Namespace, Name: "fair-install-staging-" + grp.Name}
}

const stagingKey = "staging.json"

type stagedEntry struct {
	Location Location          `json:"location"`
	Type     string            `json:"type"`
	Data     map[string]string `json:"data"` // base64
}

func encodeStaging(es []Entry) (map[string][]byte, error) {
	out := make([]stagedEntry, len(es))
	for i, e := range es {
		m := map[string]string{}
		for k, v := range e.Data {
			m[k] = base64.StdEncoding.EncodeToString(v)
		}
		out[i] = stagedEntry{Location: e.Location, Type: e.Type, Data: m}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{stagingKey: b}, nil
}

func decodeStaging(raw map[string][]byte, grp Group) ([]Entry, error) {
	var in []stagedEntry
	if err := json.Unmarshal(raw[stagingKey], &in); err != nil || len(in) != len(grp.Entries) {
		return nil, errors.New("its staging entry is unreadable")
	}
	out := make([]Entry, len(in))
	for i, se := range in {
		if se.Location != grp.Entries[i] {
			return nil, errors.New("its staging entry is for other entries")
		}
		d := map[string][]byte{}
		for k, v := range se.Data {
			b, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				return nil, errors.New("its staging entry is unreadable")
			}
			d[k] = b
		}
		out[i] = Entry{Location: se.Location, Type: se.Type, Data: d}
	}
	return out, nil
}

// Print writes the summary as plain lines: one per entry, names only.
func (s Summary) Print(o *installer.Output) {
	for _, g := range s.Groups {
		for _, e := range g.Entries {
			o.Fact("credential "+g.Name, fmt.Sprintf("%s %s (%s)", g.State, e.Location, g.Algorithm))
		}
		for _, k := range slices.Sorted(maps.Keys(g.Public)) {
			if v := g.Public[k]; len(v) <= 100 {
				o.Fact("credential "+g.Name+" "+k, v)
			}
		}
	}
}
