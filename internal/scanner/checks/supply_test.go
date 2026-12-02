package checks

import (
	"context"
	"slices"
	"testing"

	"github.com/rformer/fair-app/internal/releasemanifest"
	"github.com/rformer/fair-app/internal/scanner"
)

// F-014 T-18d (F-014-AC-11; design §3.4): an installation pulls the
// release's images from its own registry (the decisions' registry, the
// chart's global.registry). image_digests recognises such an image as the
// release's by its repository path's suffix, and only with the manifest's
// digest; anything else is still reported.
func TestImageDigestsUnderRegistry(t *testing.T) {
	var r releaseImages
	r.add("ghcr.io/rformer/fair-iam@sha256:aaaa")
	r.add("ghcr.io/rformer/mirror/nats@sha256:bbbb")
	for _, c := range []struct {
		repo, digest, want string
		known              bool
	}{
		{"ghcr.io/rformer/fair-iam", "sha256:aaaa", "sha256:aaaa", true},
		{"registry.customer.example:5000/fair/fair-iam", "sha256:aaaa", "sha256:aaaa", true},
		{"10.0.0.5:5000/fair-iam", "sha256:cccc", "sha256:aaaa", true}, // known, digest differs
		{"10.0.0.5:5000/fair-iam", "", "sha256:aaaa", true},            // known, by tag
		{"registry.customer.example/fair/mirror/nats", "sha256:bbbb", "sha256:bbbb", true},
		{"registry.customer.example/fair/fair-gateway", "sha256:aaaa", "", false},
		{"fair-iam", "sha256:aaaa", "", false}, // no registry host to drop
	} {
		got, known := r.lookup(c.repo, c.digest)
		if got != c.want || known != c.known {
			t.Errorf("lookup(%s, %s) = %q, %v; want %q, %v", c.repo, c.digest, got, known, c.want, c.known)
		}
	}

	// Through the check: the kind fixture's pods run ghcr.io/rformer images;
	// a manifest naming the same images under another registry accepts
	// them, and reports one whose digest differs.
	f := loadFixture(t, "kind", "pass")
	rbac, err := releasemanifest.RBACFromDir("../../../deploy/k8s")
	if err != nil {
		t.Fatal(err)
	}
	run := func(iam string) []scanner.Finding {
		m := &releasemanifest.Manifest{Format: releasemanifest.Format, Release: "1.0.0", RBAC: rbac, Images: map[string]string{
			"posture-scanner": "registry.customer.example:5000/fair/fair-posture-scanner@" + scannerDigest}}
		for c, d := range referenceDigests {
			m.Images[c] = "registry.customer.example:5000/fair/fair-" + c + "@" + d
		}
		m.Images["iam"] = "registry.customer.example:5000/fair/fair-iam@" + iam
		for _, c := range Catalog(Config{Manifest: m}) {
			if c.ID() != "image_digests" {
				continue
			}
			res, err := c.Run(context.Background(), f, scanner.Scope{Namespaces: []string{"fair-platform"}, ProbeNamespace: "fair-fips-probe"})
			if err != nil {
				t.Fatal(err)
			}
			return res.Findings
		}
		t.Fatal("no image_digests check")
		return nil
	}
	if got := run(iamDigest); len(got) != 0 {
		t.Errorf("the release under another registry: %v", subjects(got))
	}
	got := run(scannerDigest)
	if !slices.Contains(subjects(got), "workload/fair-platform/Deployment/iam") {
		t.Fatalf("another digest under another registry: %v", subjects(got))
	}
	for _, fd := range got {
		if fd.Subject == "workload/fair-platform/Deployment/iam" && fd.Severity != "critical" {
			t.Errorf("digest differs: severity %s", fd.Severity)
		}
	}
}
