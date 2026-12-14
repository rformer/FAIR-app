package provision

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/internal/backup"
	"github.com/rformer/fair-app/internal/backuprun"
	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/objstore"
)

// BackupSources are what `fairctl backup` reads from the administrator's
// machine (F-014 T-24; design §3.11): the installation's database as
// app_migrator, the backup bucket (where cmd/pgbackup writes too), the
// platform's stores, the backup keys, and the bundled database's base
// backup through CloudNativePG.
type BackupSources struct {
	DB *pgx.Conn
	// Bucket is the backup bucket (the default destination and the
	// plugin's).
	Bucket backup.Destination
	Stores []backuprun.Store
	// BackupKey, Signer: the data sets' keys. EscrowKey is read only for
	// a key snapshot (nil otherwise).
	BackupKey []byte
	Signer    *ecdsa.PrivateKey
	EscrowKey []byte
	// BaseBackup is nil for a brought database.
	BaseBackup func(ctx context.Context) (string, error)
}

// BackupStoreNames are the stores a data set copies, by their Secret
// (design §3.11: the audit store, the WORM copy, the report store).
var BackupStoreNames = []string{"audit-store", "audit-worm", "report-store"}

// BackupSources opens the sources; withEscrow reads the key-escrow key as
// well (fairctl backup keys only). Close the Env when done.
func (e *Env) BackupSources(ctx context.Context, withEscrow bool) (*BackupSources, error) {
	if err := e.openBao(ctx); err != nil {
		return nil, err
	}
	d := e.Decisions
	s := &BackupSources{}
	var err error
	if s.BackupKey, s.Signer, s.EscrowKey, err = e.BackupKeys(ctx, withEscrow); err != nil {
		return nil, err
	}
	if s.Bucket, s.Stores, err = e.BackupStores(ctx); err != nil {
		return nil, err
	}
	if d.Dependencies.Postgres.Bundled {
		s.BaseBackup = backuprun.BaseBackup(e.Cluster, e.Now, e.poll(), 0)
	}
	conn, err := e.MigratorConn(ctx)
	if err != nil {
		return nil, err
	}
	s.DB = conn
	return s, nil
}

// BackupKeys reads the backup key and the backup signing key from the key
// store, and the key-escrow key when withEscrow.
func (e *Env) BackupKeys(ctx context.Context, withEscrow bool) (backupKey []byte, signer *ecdsa.PrivateKey, escrow []byte, err error) {
	d := e.Decisions
	keys := credentials.Stores{Secrets: e.Cluster, KV: e.KV}
	loc := func(dir string) credentials.Location {
		if d.KeyStore.Kind == "openbao" {
			return credentials.Location{Store: credentials.StoreOpenBao, Path: "fair/backup/" + dir}
		}
		return credentials.Location{Store: credentials.StoreSecret, Namespace: credentials.NSPlatform, Name: "fair-backup-" + dir}
	}
	read := func(dir, file string) ([]byte, error) {
		m, ok, err := keys.Get(ctx, loc(dir))
		if err != nil {
			return nil, err
		}
		if !ok || len(m[file]) == 0 {
			return nil, fmt.Errorf("provision: the backup %s is not delivered (%s)", dir, loc(dir))
		}
		return m[file], nil
	}
	b, err := read("key", "backup.key")
	if err != nil {
		return nil, nil, nil, err
	}
	if backupKey, err = backup.ParseKey(b); err != nil {
		return nil, nil, nil, err
	}
	if b, err = read("signing", "backup-signing.pem"); err != nil {
		return nil, nil, nil, err
	}
	if signer, err = backup.ParseSigningKey(b); err != nil {
		return nil, nil, nil, err
	}
	if withEscrow {
		if b, err = read("key-escrow", "key-escrow.key"); err != nil {
			return nil, nil, nil, err
		}
		if escrow, err = backup.ParseKey(b); err != nil {
			return nil, nil, nil, err
		}
	}
	return backupKey, signer, escrow, nil
}

// BackupStores opens the backup bucket and the stores a data set copies
// (BackupStoreNames, in that order) through OpenStores.
func (e *Env) BackupStores(ctx context.Context) (backup.Destination, []backuprun.Store, error) {
	opened, _, err := e.OpenStores(ctx)
	if err != nil {
		return nil, nil, err
	}
	var bucket backup.Destination
	var stores []backuprun.Store
	for _, bs := range bucketsOf(e.Decisions) {
		switch {
		case bs.secret == "backup-store":
			if bucket, err = backup.NewS3(ctx, opened[bs.secret], backup.S3Options{}); err != nil {
				return nil, nil, err
			}
		case slices.Contains(BackupStoreNames, bs.secret):
			stores = append(stores, backuprun.Store{Name: bs.secret, Store: opened[bs.secret]})
		}
	}
	if bucket == nil {
		return nil, nil, errors.New("provision: no backup bucket")
	}
	slices.SortFunc(stores, func(a, b backuprun.Store) int {
		return slices.Index(BackupStoreNames, a.Name) - slices.Index(BackupStoreNames, b.Name)
	})
	return bucket, stores, nil
}

// OpenStores opens every bucket of the installation (audit-store,
// audit-worm, report-store, backup-store) with its own account: the
// bundled store through a port-forward (its certificate names 127.0.0.1),
// a brought one at its endpoint. labels name each bucket and endpoint
// (never a credential).
func (e *Env) OpenStores(ctx context.Context) (stores map[string]*objstore.Store, labels map[string]string, err error) {
	d := e.Decisions
	st := d.Dependencies.ObjectStore
	endpoint, region := hostOnly(st.Endpoint), st.Region
	where := endpoint
	var ca []byte
	if st.Bundled {
		if err := e.waitReady(ctx, "apps/v1", "Deployment", credentials.NSObjects, "versitygw"); err != nil {
			return nil, nil, err
		}
		if endpoint, _, err = e.Cluster.Forward(ctx, credentials.NSObjects, "versitygw", 443); err != nil {
			return nil, nil, err
		}
		where = "the bundled object store (" + credentials.NSObjects + "/versitygw)"
	} else if st.CAFile != "" {
		if ca, err = readDecisionFile(d, st.CAFile); err != nil {
			return nil, nil, err
		}
	}
	stores, labels = map[string]*objstore.Store{}, map[string]string{}
	for _, bs := range bucketsOf(d) {
		acct, err := e.entry(ctx, credentials.NSPlatform, bs.secret)
		if err != nil {
			return nil, nil, err
		}
		c := ca
		if len(acct["ca.crt"]) > 0 {
			c = acct["ca.crt"]
		}
		o, err := objstore.NewStatic(objstore.Config{Endpoint: endpoint, Bucket: bs.bucket, Region: region}, trim(acct["access-key"]), trim(acct["secret-key"]), c)
		if err != nil {
			return nil, nil, err
		}
		stores[bs.secret], labels[bs.secret] = o, "bucket "+bs.bucket+" at "+where
	}
	return stores, labels, nil
}

// KeySecrets are the key store's entries a key snapshot holds (design
// §3.11, AC-36): every entry of the credentials plan but the key-escrow
// key (the snapshot's own key) and the backup signing key (it signs).
func (e *Env) KeySecrets(ctx context.Context) ([]backuprun.Secret, error) {
	if err := e.openBao(ctx); err != nil {
		return nil, err
	}
	plan, err := credentials.Plan(e.Decisions)
	if err != nil {
		return nil, err
	}
	keys := credentials.Stores{Secrets: e.Cluster, KV: e.KV}
	var out []backuprun.Secret
	seen := map[string]bool{}
	for _, g := range plan {
		if g.Name == "key-escrow" || g.Name == "backup-signing" {
			continue
		}
		for _, l := range g.Entries {
			ns, name := l.Namespace, l.Name
			if l.Store == credentials.StoreOpenBao {
				ns, name = "openbao", l.Path
			}
			if seen[ns+"/"+name] {
				continue
			}
			seen[ns+"/"+name] = true
			m, ok, err := keys.Get(ctx, l)
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, fmt.Errorf("provision: %s is not delivered", l)
			}
			out = append(out, backuprun.Secret{Namespace: ns, Name: name, Data: m})
		}
	}
	return out, nil
}
