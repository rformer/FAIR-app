package restorerun

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rformer/fair-app/internal/backuprun"
	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/pgbackup"
)

func releaseCluster() map[string]any {
	return map[string]any{"apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster", "spec": map[string]any{
		"bootstrap": map[string]any{"initdb": map[string]any{"database": "fair", "owner": "fair_db_owner", "postInitSQL": []any{"ALTER ROLE fair_db_owner NOLOGIN"}}},
	}}
}

// F-014 T-26: the release's Cluster becomes a recovery from the staged
// base to T's position, exclusive, read back by the plugin.
func TestRecoveryCluster(t *testing.T) {
	s := &Staged{Params: pgbackup.RecoveryParameters{InstallationID: "6f1c1f0e-1a2b-4c3d-8e9f-0a1b2c3d4e5f", BaseSetID: "0b6f4c1e-2a3b-4c5d-8e6f-7a8b9c0d1e2f",
		BaseDigest: strings.Repeat("ab", 32), RestoreID: "5a4b3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d"}, TargetLSN: "0/3000060"}
	c := releaseCluster()
	if err := RecoveryCluster(c, s); err != nil {
		t.Fatal(err)
	}
	rec := c["spec"].(map[string]any)["bootstrap"].(map[string]any)["recovery"].(map[string]any)
	if rec["database"] != "fair" || rec["owner"] != "fair_db_owner" || rec["source"] != RecoverySource {
		t.Errorf("recovery %v", rec)
	}
	if tg := rec["recoveryTarget"].(map[string]any); tg["targetLSN"] != "0/3000060" || tg["exclusive"] != true {
		t.Errorf("target %v", tg)
	}
	b, _ := json.Marshal(c)
	if p, ok := pgbackup.RecoveryParams(b); !ok || p != s.Params {
		t.Errorf("the plugin reads %+v %v", p, ok)
	}
	bad := *s
	bad.TargetLSN = "0/3000060'; DROP"
	if err := RecoveryCluster(releaseCluster(), &bad); err == nil {
		t.Error("a malformed position accepted")
	}
	if err := RecoveryCluster(map[string]any{"spec": map[string]any{"bootstrap": map[string]any{"recovery": map[string]any{}}}}, s); err == nil {
		t.Error("a Cluster without initdb accepted")
	}
}

// The snapshot's entries go to their own store before the plan's delivery
// and are never replaced: an entry with other data refuses the restore.
func TestWriteSecrets(t *testing.T) {
	ctx := context.Background()
	m := credentials.NewMemoryStore()
	o := &Opened{Secrets: []backuprun.Secret{
		{Namespace: credentials.NSPlatform, Name: "fair-iam-jwt", Data: map[string][]byte{"jwt.pem": []byte("k")}},
		{Namespace: "openbao", Name: "fair/platform/x", Data: map[string][]byte{"password": []byte("p")}},
	}}
	escrow := []credentials.Location{{Store: credentials.StoreSecret, Namespace: credentials.NSPlatform, Name: "fair-backup-key-escrow"}}
	st := credentials.Stores{Secrets: m, KV: m}
	c, k, err := o.WriteSecrets(ctx, st, credentials.StoreSecret, escrow, []byte("escrow\n"))
	if err != nil || c != 2 || k != 0 {
		t.Fatalf("secrets: %d %d %v", c, k, err)
	}
	if c, k, err = o.WriteSecrets(ctx, st, credentials.StoreOpenBao, escrow, []byte("escrow\n")); err != nil || c != 1 || k != 0 {
		t.Fatalf("openbao: %d %d %v", c, k, err)
	}
	if c, k, err = o.WriteSecrets(ctx, st, credentials.StoreSecret, escrow, []byte("escrow\n")); err != nil || c != 0 || k != 2 {
		t.Fatalf("again: %d %d %v", c, k, err)
	}
	o.Secrets[0].Data = map[string][]byte{"jwt.pem": []byte("other")}
	if _, _, err := o.WriteSecrets(ctx, st, credentials.StoreSecret, escrow, []byte("escrow\n")); err == nil {
		t.Error("an entry with other data replaced")
	}
}

func TestReport(t *testing.T) {
	now := time.Now()
	if NewReport("r", now).OK {
		t.Error("a report without checks passed")
	}
	if r := NewReport("r", now, Check{Name: "a", OK: true}, AuditCheck(false, "segment 3: chain", nil)); r.OK {
		t.Error("a failed audit verification passed")
	}
	if c := AuditCheck(true, "", errors.New("store unreachable")); c.OK {
		t.Error("an unfinished verification passed")
	}
	if !NewReport("r", now, Check{Name: "a", OK: true}, AuditCheck(true, "", nil)).OK {
		t.Error("passing checks failed")
	}
}
