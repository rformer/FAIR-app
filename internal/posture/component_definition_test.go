package posture

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/airgap"
	"github.com/rformer/fair-app/internal/compliance"
	"github.com/rformer/fair-app/internal/oscal"
)

// F-014 T-29 (F-014-AC-46; design §3.13): the Assessment Results and POA&M
// exports reference the component definition of the release the
// installation runs, by version and digest: the back-matter resource names
// the release and the document's UUID, and links the release's file with
// its SHA-256; the platform component links to that resource. Built from
// the repository's statements, the component definition resolves: its UUID
// and digest are the ones the exports carry, and it defines the platform
// component. Both exports validate against the pinned schema.
func TestExportsReferenceComponentDefinition(t *testing.T) {
	const version = "1.4.0"
	all, err := compliance.LoadDir(filepath.Join("..", "..", compliance.StatementsDir), filepath.Join("..", ".."), false)
	if err != nil {
		t.Fatal(err)
	}
	cd, err := compliance.ComponentDefinition(compliance.PlatformComponentUUID, version, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), all...)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cd)
	digest := hex.EncodeToString(sum[:])
	doc, _, err := oscal.Parse(cd)
	if err != nil {
		t.Fatal(err)
	}
	if ComponentDefinitionUUID(version) != compliance.ComponentDefinitionUUID(version) || doc.ComponentDefinition.UUID != ComponentDefinitionUUID(version) ||
		(*doc.ComponentDefinition.Components)[0].UUID != PlatformComponentUUID || ComponentDefinitionPath != airgap.ComponentDefinitionPath {
		t.Fatal("the exports and the component definition disagree on its names")
	}

	check := func(t *testing.T, kind string, res *[]oscal.Resource, comps *[]oscal.SystemComponent, rel *SnapshotRelease) {
		t.Helper()
		if comps == nil || len(*comps) != 1 || (*comps)[0].Links == nil || (*(*comps)[0].Links)[0].Href != "#"+componentDefinitionUUID {
			t.Fatalf("%s: the platform component does not link the resource", kind)
		}
		var r *oscal.Resource
		for i := range *res {
			if (*res)[i].UUID == componentDefinitionUUID {
				r = &(*res)[i]
			}
		}
		if r == nil {
			t.Fatalf("%s: no component definition resource", kind)
		}
		if rel == nil {
			if r.Props != nil || r.Rlinks != nil {
				t.Fatalf("%s: a reference without a release: %+v", kind, r)
			}
			return
		}
		if v := propValue(r.Props, "fair-release"); len(v) != 1 || v[0] != version {
			t.Fatalf("%s: release %v", kind, v)
		}
		if v := propValue(r.Props, "fair-component-definition-uuid"); len(v) != 1 || v[0] != doc.ComponentDefinition.UUID {
			t.Fatalf("%s: component definition uuid %v", kind, v)
		}
		if rel.ComponentDefinitionDigest == "" {
			if r.Rlinks != nil {
				t.Fatalf("%s: an rlink without a digest", kind)
			}
			return
		}
		if r.Rlinks == nil || len(*r.Rlinks) != 1 {
			t.Fatalf("%s: rlinks %+v", kind, r.Rlinks)
		}
		l := (*r.Rlinks)[0]
		if l.Href != airgap.ComponentDefinitionPath || l.Hashes == nil || (*l.Hashes)[0].Algorithm != "SHA-256" || (*l.Hashes)[0].Value != digest {
			t.Fatalf("%s: rlink %+v", kind, l)
		}
	}
	for _, rel := range []*SnapshotRelease{{Version: version, ComponentDefinitionDigest: digest}, {Version: version}, nil} {
		s := arFixture()
		s.Release = rel
		_, ar := exportAR(t, s)
		check(t, "assessment results", ar.BackMatter.Resources, ar.Results[0].LocalDefinitions.Components, rel)
		p := poamFixture()
		p.Release = rel
		_, poam := exportPOAM(t, p)
		check(t, "poam", poam.BackMatter.Resources, poam.LocalDefinitions.Components, rel)
	}
}
