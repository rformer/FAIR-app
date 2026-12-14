package provision

import (
	"context"
	"errors"
	"fmt"

	"github.com/rformer/fair-app/internal/backup"
	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/installer"
)

// Restore makes the credentials step a restore's (F-014 T-26; design
// §3.11): the same installation on a new cluster. Its keys come from the
// key snapshot, written before the credentials plan is delivered (Deliver
// keeps an entry that exists, so only what a snapshot never holds is
// generated: the backup signing keys); the bundled PostgreSQL is not
// bootstrapped but recovered to T from the base backup and WAL the
// restore stages into the new backup bucket, under the restored backup key
// and the new signing key.
type Restore struct {
	// Secrets writes the snapshot's entries that go to store
	// (credentials.StoreSecret before the first delivery,
	// credentials.StoreOpenBao once the KV mount exists).
	Secrets func(ctx context.Context, st credentials.Stores, store string) error
	// Postgres stages the base backup and WAL into the backup bucket and
	// returns the release's Cluster turned into a recovery
	// (restorerun.RecoveryCluster). Nil: a brought database, which the
	// customer restores.
	Postgres func(ctx context.Context, bucket backup.Destination, cluster map[string]any) (map[string]any, error)

	cluster map[string]any // the release's Cluster, held back by dependencies
}

// EscrowLocations are where the key-escrow key goes (the administrator's
// copy is written back by a restore: the snapshot never holds its own key).
func EscrowLocations(d *installer.Decisions) ([]credentials.Location, error) {
	plan, err := credentials.Plan(d)
	if err != nil {
		return nil, err
	}
	for _, g := range plan {
		if g.Name == "key-escrow" {
			return g.Entries, nil
		}
	}
	return nil, errors.New("provision: the credentials plan has no key-escrow key")
}

func (e *Env) restoreCheck() error {
	if e.Restore == nil {
		return nil
	}
	if e.Decisions.Dependencies.OpenBao.Bundled {
		return errors.New("provision: a restore with the bundled OpenBao needs its raft snapshot, which this build does not take")
	}
	if e.Decisions.Dependencies.Postgres.Bundled && e.Restore.Postgres == nil {
		return errors.New("provision: a restore of the bundled PostgreSQL needs its staging")
	}
	return nil
}

func (e *Env) restoreSecrets(ctx context.Context, store string) error {
	if e.Restore == nil || e.Restore.Secrets == nil {
		return nil
	}
	st := credentials.Stores{Secrets: e.Cluster}
	if store == credentials.StoreOpenBao {
		st.KV = e.KV
	}
	return e.Restore.Secrets(ctx, st, store)
}

// recoverPostgres applies the held-back Cluster as a recovery, once: the
// buckets are created first (the provisioning step asserts them again),
// then the base backup and WAL staged into the backup bucket.
func (e *Env) recoverPostgres(ctx context.Context) error {
	if e.Restore == nil || !e.Decisions.Dependencies.Postgres.Bundled {
		return nil
	}
	if e.Restore.cluster == nil {
		return errors.New("provision: the release's bundled PostgreSQL has no Cluster")
	}
	if _, found, err := e.Cluster.Get(ctx, "postgresql.cnpg.io/v1", "Cluster", credentials.NSData, nameOf(e.Restore.cluster)); err != nil {
		return err
	} else if found {
		e.fact("postgres", "the recovering Cluster exists (resumed)")
		return nil
	}
	if err := e.stores(ctx); err != nil {
		return err
	}
	bucket, _, err := e.BackupStores(ctx)
	if err != nil {
		return err
	}
	c, err := e.Restore.Postgres(ctx, bucket, e.Restore.cluster)
	if err != nil {
		return fmt.Errorf("provision: staging the database: %w", err)
	}
	if err := e.applyThroughWebhook(ctx, []map[string]any{c}); err != nil {
		return err
	}
	e.fact("postgres", "the bundled PostgreSQL's Cluster applied as a recovery to T")
	return nil
}

// endRecovery puts the recovered Cluster back to the release's own spec
// before the chart takes it over: the chart's Cluster bootstraps by
// initdb, and a merge of it into the recovering one would name two
// bootstrap methods, which the operator's webhook refuses. Applied by the
// same field manager, the release's Cluster drops the recovery source and
// its external cluster (bootstrap is read only when a Cluster is created).
func (e *Env) endRecovery(ctx context.Context) error {
	if e.Restore == nil || !e.Decisions.Dependencies.Postgres.Bundled || e.Restore.cluster == nil {
		return nil
	}
	live, found, err := e.Cluster.Get(ctx, "postgresql.cnpg.io/v1", "Cluster", credentials.NSData, nameOf(e.Restore.cluster))
	if err != nil || !found {
		return err
	}
	spec, _ := live["spec"].(map[string]any)
	b, _ := spec["bootstrap"].(map[string]any)
	if _, recovering := b["recovery"]; !recovering {
		return nil
	}
	if err := e.applyThroughWebhook(ctx, []map[string]any{e.Restore.cluster}); err != nil {
		return fmt.Errorf("provision: ending the recovery: %w", err)
	}
	e.fact("postgres", "recovered; the Cluster carries the release's spec again")
	return nil
}
