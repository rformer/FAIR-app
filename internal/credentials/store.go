package credentials

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sync"
)

// Stores an entry is delivered to (design §3.6): a Kubernetes Secret, or an
// OpenBao KV v2 entry. Nothing else is ever written.
const (
	StoreSecret  = "kubernetes-secret" // #nosec G101 -- a store's name, not a credential
	StoreOpenBao = "openbao"
)

// Location is where one entry lives: a Secret by namespace and name, or an
// OpenBao KV v2 path under the KV mount (fair/<service>/<dir>, as the
// agents' templates and policies in deploy/k8s/keys/openbao read them).
type Location struct {
	Store     string `json:"store"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
	Path      string `json:"path,omitempty"`
}

func (l Location) String() string {
	if l.Store == StoreOpenBao {
		return "openbao " + l.Path
	}
	return "secret " + l.Namespace + "/" + l.Name
}

// Secret is a Kubernetes Secret as fairctl creates it.
type Secret struct {
	Namespace, Name string
	Type            string // Opaque, kubernetes.io/tls or kubernetes.io/basic-auth
	Labels          map[string]string
	Data            map[string][]byte
}

// Secrets reads and creates Kubernetes Secrets. fairctl's implementation
// (T-18) writes through the Helm SDK's Kubernetes client, as every write to
// the cluster does; tests use MemoryStore.
type Secrets interface {
	// GetSecret returns the Secret, or found false.
	GetSecret(ctx context.Context, namespace, name string) (s Secret, found bool, err error)
	// CreateSecret creates the Secret; ErrExists when it exists (it is
	// never replaced).
	CreateSecret(ctx context.Context, s Secret) error
	// DeleteSecret deletes the Secret; a missing one is not an error.
	DeleteSecret(ctx context.Context, namespace, name string) error
}

// KV reads and creates OpenBao KV v2 entries (OpenBao implements it over
// the HTTP API; tests use MemoryStore).
type KV interface {
	// GetKV returns the entry's current version, or found false.
	GetKV(ctx context.Context, path string) (data map[string]string, found bool, err error)
	// CreateKV writes the entry only if it has none (check-and-set 0);
	// ErrExists otherwise.
	CreateKV(ctx context.Context, path string, data map[string]string) error
	// DeleteKV deletes the entry and its versions; a missing one is not an
	// error.
	DeleteKV(ctx context.Context, path string) error
}

// ErrExists is returned when an entry to create exists.
var ErrExists = errors.New("credentials: the entry exists")

// Labels fairctl puts on every Secret it creates.
var secretLabels = map[string]string{
	"app.kubernetes.io/managed-by": "fairctl",
	"app.kubernetes.io/part-of":    "fair-platform",
}

var (
	nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	keyRE  = regexp.MustCompile(`^[-._a-zA-Z0-9]{1,253}$`)
	pathRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*(/[a-z0-9][a-z0-9-]*)*$`)
)

func (l Location) check() error {
	switch l.Store {
	case StoreSecret:
		if !nameRE.MatchString(l.Namespace) || !nameRE.MatchString(l.Name) || l.Path != "" {
			return fmt.Errorf("credentials: bad Secret location %s", l)
		}
	case StoreOpenBao:
		if !pathRE.MatchString(l.Path) || l.Namespace != "" || l.Name != "" {
			return fmt.Errorf("credentials: bad OpenBao location %s", l)
		}
	default:
		return fmt.Errorf("credentials: unknown store %q", l.Store)
	}
	return nil
}

// Stores are the stores one install delivers to: Kubernetes Secrets always
// (the bundled dependencies' credentials and the Secrets the reference
// manifests mount), and OpenBao when it is the key store.
type Stores struct {
	Secrets Secrets
	KV      KV // nil unless key_store.kind is openbao
}

// get reads an entry; data are the Secret's data or the KV entry's fields.
func (s Stores) get(ctx context.Context, l Location) (map[string][]byte, bool, error) {
	switch l.Store {
	case StoreSecret:
		if s.Secrets == nil {
			return nil, false, errors.New("credentials: no Kubernetes client")
		}
		sec, ok, err := s.Secrets.GetSecret(ctx, l.Namespace, l.Name)
		return sec.Data, ok, err
	case StoreOpenBao:
		if s.KV == nil {
			return nil, false, errors.New("credentials: no OpenBao client")
		}
		kv, ok, err := s.KV.GetKV(ctx, l.Path)
		if err != nil || !ok {
			return nil, ok, err
		}
		out := make(map[string][]byte, len(kv))
		for k, v := range kv {
			out[k] = []byte(v)
		}
		return out, true, nil
	}
	return nil, false, fmt.Errorf("credentials: unknown store %q", l.Store)
}

func (s Stores) create(ctx context.Context, e Entry) error {
	for k := range e.Data {
		if !keyRE.MatchString(k) {
			return fmt.Errorf("credentials: %s: bad key name %q", e.Location, k)
		}
	}
	switch e.Store {
	case StoreSecret:
		if s.Secrets == nil {
			return errors.New("credentials: no Kubernetes client")
		}
		t := e.Type
		if t == "" {
			t = "Opaque"
		}
		return s.Secrets.CreateSecret(ctx, Secret{Namespace: e.Namespace, Name: e.Name, Type: t, Labels: maps.Clone(secretLabels), Data: e.Data})
	case StoreOpenBao:
		if s.KV == nil {
			return errors.New("credentials: no OpenBao client")
		}
		kv := make(map[string]string, len(e.Data))
		for k, v := range e.Data {
			kv[k] = string(v)
		}
		return s.KV.CreateKV(ctx, e.Path, kv)
	}
	return fmt.Errorf("credentials: unknown store %q", e.Store)
}

func (s Stores) remove(ctx context.Context, l Location) error {
	switch l.Store {
	case StoreSecret:
		return s.Secrets.DeleteSecret(ctx, l.Namespace, l.Name)
	case StoreOpenBao:
		return s.KV.DeleteKV(ctx, l.Path)
	}
	return fmt.Errorf("credentials: unknown store %q", l.Store)
}

// MemoryStore is an in-memory Secrets and KV store, for tests (and for
// T-18's install tests). It records every write.
type MemoryStore struct {
	mu      sync.Mutex
	secrets map[string]Secret
	kv      map[string]map[string]string
	// FailAfter, when positive, makes the FailAfter-th create from now on
	// fail (an interrupted install), then resets.
	FailAfter int
	Writes    []string // "create secret ns/name", "create openbao path", "delete ..."
}

// NewMemoryStore returns an empty store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{secrets: map[string]Secret{}, kv: map[string]map[string]string{}}
}

var errInterrupted = errors.New("credentials: interrupted (test)")

func (m *MemoryStore) interrupted() bool {
	if m.FailAfter <= 0 {
		return false
	}
	m.FailAfter--
	return m.FailAfter == 0
}

// GetSecret implements Secrets.
func (m *MemoryStore) GetSecret(_ context.Context, ns, name string) (Secret, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.secrets[ns+"/"+name]
	if ok {
		s.Data = cloneData(s.Data)
	}
	return s, ok, nil
}

// CreateSecret implements Secrets.
func (m *MemoryStore) CreateSecret(_ context.Context, s Secret) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.interrupted() {
		return errInterrupted
	}
	k := s.Namespace + "/" + s.Name
	if _, ok := m.secrets[k]; ok {
		return ErrExists
	}
	s.Data = cloneData(s.Data)
	m.secrets[k] = s
	m.Writes = append(m.Writes, "create secret "+k)
	return nil
}

// DeleteSecret implements Secrets.
func (m *MemoryStore) DeleteSecret(_ context.Context, ns, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.secrets, ns+"/"+name)
	m.Writes = append(m.Writes, "delete secret "+ns+"/"+name)
	return nil
}

// GetKV implements KV.
func (m *MemoryStore) GetKV(_ context.Context, path string) (map[string]string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.kv[path]
	return maps.Clone(d), ok, nil
}

// CreateKV implements KV.
func (m *MemoryStore) CreateKV(_ context.Context, path string, data map[string]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.interrupted() {
		return errInterrupted
	}
	if _, ok := m.kv[path]; ok {
		return ErrExists
	}
	m.kv[path] = maps.Clone(data)
	m.Writes = append(m.Writes, "create openbao "+path)
	return nil
}

// DeleteKV implements KV.
func (m *MemoryStore) DeleteKV(_ context.Context, path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.kv, path)
	m.Writes = append(m.Writes, "delete openbao "+path)
	return nil
}

// SecretList returns every Secret, sorted by namespace and name.
func (m *MemoryStore) SecretList() []Secret {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := slices.Sorted(maps.Keys(m.secrets))
	out := make([]Secret, 0, len(keys))
	for _, k := range keys {
		s := m.secrets[k]
		s.Data = cloneData(s.Data)
		out = append(out, s)
	}
	return out
}

// KVList returns every KV entry by path.
func (m *MemoryStore) KVList() map[string]map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]map[string]string{}
	for k, v := range m.kv {
		out[k] = maps.Clone(v)
	}
	return out
}

func cloneData(d map[string][]byte) map[string][]byte {
	if d == nil {
		return nil
	}
	out := make(map[string][]byte, len(d))
	for k, v := range d {
		out[k] = bytes.Clone(v)
	}
	return out
}

func equalData(a, b map[string][]byte) bool {
	return maps.EqualFunc(a, b, bytes.Equal)
}

// Get reads a delivered entry (fairctl backup keys, F-014 T-24).
func (s Stores) Get(ctx context.Context, l Location) (map[string][]byte, bool, error) {
	return s.get(ctx, l)
}

// Remove destroys a delivered entry (fairctl decommission destroy, F-014
// T-30); a missing one is not an error.
func (s Stores) Remove(ctx context.Context, l Location) error {
	return s.remove(ctx, l)
}

// Restore writes an entry a key snapshot held (fairctl restore, F-014
// T-26) before the credentials step runs, which then keeps it: created when
// missing, accepted when it holds the same data, refused when it differs
// (a restore never replaces a credential). A Secret's type is
// kubernetes.io/tls for a certificate and key, kubernetes.io/basic-auth for
// a username and password, Opaque otherwise, as the plan delivers them.
func (s Stores) Restore(ctx context.Context, l Location, data map[string][]byte) (created bool, err error) {
	if err := l.check(); err != nil {
		return false, err
	}
	old, ok, err := s.get(ctx, l)
	if err != nil {
		return false, err
	}
	if ok {
		if !equalData(old, data) {
			return false, fmt.Errorf("credentials: %s exists with other data; a restore does not replace it", l)
		}
		return false, nil
	}
	e := Entry{Location: l, Type: typeOpaque, Data: data}
	switch {
	case len(data) == 3 && data["tls.crt"] != nil && data["tls.key"] != nil && data["ca.crt"] != nil:
		e.Type = typeTLS
	case len(data) == 2 && data["username"] != nil && data["password"] != nil:
		e.Type = typeBasic
	}
	return true, s.create(ctx, e)
}
