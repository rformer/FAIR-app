package preflight

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// TestFIPSRefusal: the server answers that mean MD5 is refused by OpenSSL
// in FIPS mode, md5()'s and pgcrypto digest()'s (F-014 T-28: the bundled
// image answers the second, which postgres_fips reported as an error).
func TestFIPSRefusal(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{&pgconn.PgError{Code: "XX000", Message: "could not compute MD5 hash: unsupported"}, true},
		{&pgconn.PgError{Code: "XX000", Message: "disabled for FIPS"}, true},
		{&pgconn.PgError{Code: "22023", Message: `Cannot use "md5": Cipher cannot be initialized`}, true},
		{fmt.Errorf("query: %w", &pgconn.PgError{Code: "22023", Message: `Cannot use "md5": Cipher cannot be initialized`}), true},
		{&pgconn.PgError{Code: "22023", Message: `Cannot use "md6": No such hash algorithm`}, false},
		{&pgconn.PgError{Code: "42501", Message: "permission denied for function digest"}, false},
		{errors.New("could not compute MD5 hash"), false}, // not a server answer
	}
	for _, c := range cases {
		if got := fipsRefusal(c.err); got != c.want {
			t.Errorf("fipsRefusal(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}
