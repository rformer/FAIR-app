// Package pgbackup is the bundled PostgreSQL's backup plugin (F-014 T-24;
// AC-35, AC-36; design §3.11, D-OQ2; ADR-022): a CloudNativePG plugin
// (CNPG-I, github.com/cloudnative-pg/cnpg-i) that encrypts every WAL
// segment and every base backup with internal/backup (fair.backup.v1:
// AES-256-GCM in the FIPS 140-3 module under the customer's backup key,
// signed manifests) before it leaves the instance's pod, and writes it to
// the backup destination (an S3 bucket through internal/objstore).
//
// It runs as two processes of cmd/pgbackup (image target pgbackup):
//
//   - operator: a Deployment beside the CloudNativePG operator in
//     fair-data, which the operator discovers by its Service's label and
//     annotations and reaches over mutual TLS 1.3 (the server certificate
//     pinned by the operator, the operator's client certificate pinned
//     here). It implements the operator lifecycle hook that injects the
//     instance sidecar into every PostgreSQL pod (Operator).
//   - instance: the sidecar in each PostgreSQL pod (a restartable init
//     container, sharing the pod's data volume and the instance manager's
//     socket directory /plugins), serving the WAL and Backup services on a
//     Unix socket the instance manager connects to (Instance): WAL
//     archiving (archive_command, through the instance manager) and base
//     backups (a CloudNativePG Backup of method plugin).
//
// Each WAL segment is its own backup set with a deterministic set id
// (WALSetID: the installation, the file name and an attempt number), so
// that a reader finds a segment without a listing and an archive retried
// after an interruption never overwrites anything; each base backup is a
// set whose id the Backup's status reports (backupId) with the manifest's
// digest (pluginMetadata). fairctl backup run (internal/backuprun) writes
// the set at T that pins the base backup and the WAL segments to T by
// their manifests' digests (Index).
package pgbackup

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// PluginName is the plugin's name: the Service's cnpg.io/pluginName label,
// the Cluster's spec.plugins entry, the socket's file name in /plugins.
const PluginName = "pgbackup.fair-platform.io"

// SocketDir is where the instance manager looks for plugin sockets.
const SocketDir = "/plugins"

// SidecarName is the injected container's name.
const SidecarName = "pgbackup"

// ConfigDir is where the sidecar's keys and store credentials are mounted
// (a projected volume of the Secrets pgbackup-key, pgbackup-signing and
// backup-store in fair-data, mode 0440).
const ConfigDir = "/etc/pgbackup" // not /pgbackup: the binary's own path

// Files in ConfigDir.
const (
	FileBackupKey  = "backup.key"
	FileSigningKey = "backup-signing.pem"
	FileAccessKey  = "access-key"
	FileSecretKey  = "secret-key"
	FileCA         = "ca.crt"
)

// Component kinds of the sets this package writes, and of the set at T's
// PostgreSQL index (docs/formats/fair-backup-v1.md).
const (
	KindWAL   = "pg-wal"
	KindBase  = "pg-base"
	KindIndex = "pg-index"
	// ComponentWAL and ComponentBase name the one component of a WAL set
	// and of a base backup set.
	ComponentWAL  = "postgres/wal"
	ComponentBase = "postgres/base"
	// MaxWALAttempts bounds the attempts of one segment's set id.
	MaxWALAttempts = 16
)

// Environment of both processes.
const (
	// EnvStoreEndpoint, EnvStoreBucket, EnvStoreRegion, EnvStorePrefix:
	// the backup destination (host:port, no scheme).
	EnvStoreEndpoint = "FAIR_BACKUP_STORE_ENDPOINT"
	EnvStoreBucket   = "FAIR_BACKUP_STORE_BUCKET"
	EnvStoreRegion   = "FAIR_BACKUP_STORE_REGION"
	// EnvDatabase names the database holding the install schema: the
	// Cluster's bootstrap database, which the operator process reads from
	// the Cluster it injects into (CloudNativePG's default "app").
	EnvDatabase = "FAIR_PGBACKUP_DATABASE"
	// EnvSidecarImage is the image the operator process injects (its own).
	EnvSidecarImage = "FAIR_PGBACKUP_IMAGE"
)

// WALSetID is the set id of attempt n of WAL file name for an
// installation: a UUID from SHA-256 of the three (version nibble 8, RFC
// 9562's custom form), so a reader computes it.
func WALSetID(installationID, name string, attempt int) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("fair.backup.v1 wal\x00%s\x00%s\x00%d", installationID, name, attempt)))
	h[6] = h[6]&0x0f | 0x80
	h[8] = h[8]&0x3f | 0x80
	x := hex.EncodeToString(h[:16])
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

// WALName checks a file name PostgreSQL archives: a segment
// (24 hex digits, optionally .partial), a timeline history file or a
// backup history file.
func WALName(name string) error {
	base := strings.TrimSuffix(name, ".partial")
	switch {
	case len(base) == 24 && isHex(base):
	case strings.HasSuffix(name, ".history") && len(name) == 16 && isHex(name[:8]):
	case strings.HasSuffix(name, ".backup") && len(name) > 25 && isHex(name[:24]):
	default:
		return fmt.Errorf("pgbackup: %q is not a WAL file name", name)
	}
	return nil
}

func isHex(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return s != ""
}

// readFile reads a mounted file (keys, credentials).
func readFile(dir, name string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- the mounted configuration
	if err != nil {
		return nil, fmt.Errorf("pgbackup: %w", err)
	}
	if len(b) == 0 {
		return nil, errors.New("pgbackup: " + name + " is empty")
	}
	return b, nil
}
