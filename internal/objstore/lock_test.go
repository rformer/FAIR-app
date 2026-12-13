package objstore

import (
	"errors"
	"fmt"
	"testing"

	"github.com/minio/minio-go/v7"
)

// A bucket without Object Lock (the report store) has versions neither
// retained nor held; any other error stays an error (F-014 T-24).
func TestNoLockConfiguration(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{minio.ErrorResponse{Code: "NoSuchObjectLockConfiguration"}, true},
		{fmt.Errorf("wrapped: %w", minio.ErrorResponse{Code: "InvalidRequest", Message: "Bucket is missing Object Lock Configuration"}), true},
		{minio.ErrorResponse{Code: "InvalidRequest", Message: "something else"}, false},
		{minio.ErrorResponse{Code: "AccessDenied", Message: "Object Lock Configuration"}, false},
		{errors.New("Bucket is missing Object Lock Configuration"), false},
	} {
		if got := noLockConfiguration(c.err); got != c.want {
			t.Errorf("%v: %v, want %v", c.err, got, c.want)
		}
	}
}
