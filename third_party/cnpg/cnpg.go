// Package cnpgpin carries the CustomResourceDefinitions of the pinned
// CloudNativePG release (F-014 T-18b; design §3.3): the bundled
// PostgreSQL's operator is namespace-scoped and holds no cluster-wide
// rights, so fairctl installs its CRDs with cluster administration during
// install. MANIFEST.json records the release manifest they come from and
// each file's SHA-256 (fetch.sh writes them; TestCNPGPin checks them).
package cnpgpin

import _ "embed"

// CRDs are the release's CustomResourceDefinitions (YAML documents).
//
//go:embed crds.yaml
var CRDs []byte

// Manifest records the pinned release, its source and the files' digests.
//
//go:embed MANIFEST.json
var Manifest []byte
