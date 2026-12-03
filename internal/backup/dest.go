package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/rformer/fair-app/internal/objstore"
)

// Destination is where a set's objects are written: an S3 bucket, a
// directory, or removable media. Objects are written once; a name that
// already exists is refused.
type Destination interface {
	// Label describes the destination for records and messages, without
	// credentials.
	Label() string
	// Put writes one object and returns its version id ("" where the
	// destination has no versions).
	Put(ctx context.Context, name string, data []byte) (string, error)
	// Versions lists an object's versions (one "" for a destination
	// without versions); none when it does not exist.
	Versions(ctx context.Context, name string) ([]string, error)
	// Get reads one version of an object, at most limit bytes.
	Get(ctx context.Context, name, version string, limit int64) ([]byte, error)
}

var objectNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)

func checkName(name string) error {
	if !objectNameRE.MatchString(name) || len(name) > 512 || path.Clean(name) != name {
		return fmt.Errorf("backup: object name %q is not a relative path of plain segments", name)
	}
	return nil
}

// Directory is a filesystem destination: a directory, or removable media
// mounted at a path (NewRemovable). Files are created exclusively (never
// overwritten), 0600 in 0700 directories, and synced with their directory
// before Put returns, so a set whose manifest and signature are present
// (written last) is complete on the medium.
type Directory struct {
	root  string
	media bool
}

// NewDirectory is a directory destination; the directory is created if
// missing.
func NewDirectory(root string) (*Directory, error) {
	if root == "" {
		return nil, errors.New("backup: a directory is required")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	return &Directory{root: filepath.Clean(root)}, nil
}

// NewRemovable is a destination on removable media: the mount point must
// already exist as a directory (it is never created, so an unmounted
// medium is not silently replaced by a local directory).
func NewRemovable(mount string) (*Directory, error) {
	st, err := os.Stat(mount)
	if err != nil {
		return nil, fmt.Errorf("backup: removable media at %s: %w", mount, err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("backup: removable media at %s is not a directory", mount)
	}
	return &Directory{root: filepath.Clean(mount), media: true}, nil
}

// Label is the directory's path.
func (d *Directory) Label() string {
	if d.media {
		return "media:" + d.root
	}
	return "dir:" + d.root
}

func (d *Directory) path(name string) (string, error) {
	if err := checkName(name); err != nil {
		return "", err
	}
	return filepath.Join(d.root, filepath.FromSlash(name)), nil
}

// Put writes name exclusively and syncs it and its directories.
func (d *Directory) Put(_ context.Context, name string, data []byte) (string, error) {
	p, err := d.path(name)
	if err != nil {
		return "", err
	}
	if err := d.mkdirs(filepath.Dir(p)); err != nil {
		return "", err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- a checked name under the destination
	if err != nil {
		return "", fmt.Errorf("backup: writing %s: %w", name, err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(p)
		return "", fmt.Errorf("backup: writing %s: %w", name, err)
	}
	if err := syncDir(filepath.Dir(p)); err != nil {
		return "", fmt.Errorf("backup: syncing %s: %w", name, err)
	}
	return "", nil
}

// mkdirs creates dir and its missing parents below the root, syncing each
// parent so the new entries survive a power loss or the medium's removal.
func (d *Directory) mkdirs(dir string) error {
	if dir == d.root {
		return nil
	}
	if st, err := os.Stat(dir); err == nil {
		if !st.IsDir() {
			return fmt.Errorf("backup: %s is not a directory", dir)
		}
		return nil
	}
	if err := d.mkdirs(filepath.Dir(dir)); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("backup: %w", err)
	}
	return syncDir(filepath.Dir(dir))
}

// syncDir syncs a directory's entries. Windows cannot sync a directory
// handle; there the file's own sync is what is available.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(dir) // #nosec G304 -- a directory under the destination
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// Versions is [""] when the file exists.
func (d *Directory) Versions(_ context.Context, name string) ([]string, error) {
	p, err := d.path(name)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(p); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("backup: %w", err)
	}
	return []string{""}, nil
}

// Get reads the file (version must be "").
func (d *Directory) Get(_ context.Context, name, version string, limit int64) ([]byte, error) {
	if version != "" {
		return nil, fmt.Errorf("backup: %s: a directory has no version %q", name, version)
	}
	p, err := d.path(name)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p) // #nosec G304 -- a checked name under the destination
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, name)
		}
		return nil, fmt.Errorf("backup: %w", err)
	}
	defer func() { _ = f.Close() }()
	return readLimited(f, name, limit)
}

func readLimited(r io.Reader, name string, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("backup: reading %s: %w", name, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%w: %s is larger than %d bytes", ErrTampered, name, limit)
	}
	return b, nil
}

// S3 is a bucket destination through internal/objstore: the bucket must be
// versioned, so every object written has a version the manifest records;
// with a retention, objects are written under compliance-mode Object Lock
// until then (the bucket must then have Object Lock).
type S3 struct {
	store     *objstore.Store
	prefix    string
	retention time.Duration
	now       func() time.Time
}

// S3Options configure an S3 destination.
type S3Options struct {
	// Prefix is prepended to every object name ("" or ending in "/").
	Prefix string
	// Retention locks each object for this long after it is written (zero:
	// no lock).
	Retention time.Duration
	// Now is the clock (tests).
	Now func() time.Time
}

// NewS3 checks the bucket (versioned; with a retention, also Object Lock)
// and returns the destination.
func NewS3(ctx context.Context, store *objstore.Store, o S3Options) (*S3, error) {
	if store == nil {
		return nil, errors.New("backup: no object store")
	}
	if o.Prefix != "" && (!strings.HasSuffix(o.Prefix, "/") || checkName(strings.TrimSuffix(o.Prefix, "/")) != nil) {
		return nil, fmt.Errorf("backup: prefix %q must be plain path segments ending in /", o.Prefix)
	}
	if o.Retention < 0 {
		return nil, errors.New("backup: a negative retention")
	}
	check := store.CheckVersioned
	if o.Retention > 0 {
		check = store.CheckBucket
	}
	if err := check(ctx); err != nil {
		return nil, fmt.Errorf("backup: destination bucket: %w", err)
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &S3{store: store, prefix: o.Prefix, retention: o.Retention, now: now}, nil
}

// Label is the bucket and prefix.
func (s *S3) Label() string { return "s3:" + s.store.Bucket() + "/" + s.prefix }

// Put writes one object and returns its version.
func (s *S3) Put(ctx context.Context, name string, data []byte) (string, error) {
	if err := checkName(name); err != nil {
		return "", err
	}
	var until time.Time
	if s.retention > 0 {
		until = s.now().Add(s.retention).UTC()
	}
	if vs, err := s.Versions(ctx, name); err != nil {
		return "", err
	} else if len(vs) > 0 {
		return "", fmt.Errorf("backup: %s already exists at the destination", name)
	}
	v, err := s.store.Put(ctx, s.prefix+name, data, until)
	if err != nil {
		return "", fmt.Errorf("backup: %w", err)
	}
	return v.VersionID, nil
}

// Versions lists the object's versions.
func (s *S3) Versions(ctx context.Context, name string) ([]string, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	objs, err := s.store.List(ctx, s.prefix+name)
	if err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	var out []string
	for _, o := range objs {
		if o.Key == s.prefix+name {
			out = append(out, o.VersionID)
		}
	}
	return out, nil
}

// Get reads one version ("": the only one).
func (s *S3) Get(ctx context.Context, name, version string, limit int64) ([]byte, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	if version == "" {
		v, err := only(ctx, s, name)
		if err != nil {
			return nil, err
		}
		version = v
	}
	r, err := s.store.Open(ctx, objstore.Version{Key: s.prefix + name, VersionID: version})
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrNotFound, name, err)
	}
	defer func() { _ = r.Close() }()
	return readLimited(r, name, limit)
}

// only is an object's one version: a second version of a set's object is
// not something a writer makes, so it is refused, not chosen from.
func only(ctx context.Context, d Destination, name string) (string, error) {
	vs, err := d.Versions(ctx, name)
	if err != nil {
		return "", err
	}
	switch len(vs) {
	case 0:
		return "", fmt.Errorf("%w: %s", ErrNotFound, name)
	case 1:
		return vs[0], nil
	}
	return "", fmt.Errorf("%w: %s (%d versions)", ErrAmbiguous, name, len(vs))
}
