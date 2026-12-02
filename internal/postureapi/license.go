package postureapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/rformer/fair-app/internal/install"
	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/internal/server"
	"github.com/rformer/fair-app/pkg/authz"
)

// The licence (F-014 T-21, design §3.9, §6.1): its state and dates for
// holders of posture.view; a new licence file installed by a holder of
// license.manage at the root, with a reason, verified offline and applied
// at once (AC-27).

func (a *API) verifier() (*license.Verifier, error) {
	if a.License != nil {
		return a.License, nil
	}
	return license.NewVerifier()
}

func (a *API) licenseStatus(w http.ResponseWriter, r *http.Request, p authz.Principal) {
	if !a.view(w, r, p, "") {
		return
	}
	s, err := install.LicenseStatus(r.Context(), a.DB)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s)
}

func (a *API) putLicense(w http.ResponseWriter, r *http.Request, p authz.Principal) {
	var body struct {
		LicenseFile json.RawMessage `json:"license_file"`
		Reason      string          `json:"reason"`
	}
	if !a.view(w, r, p, "") || !decode(w, r, &body) {
		return
	}
	root, err := a.rootBU(r.Context())
	if err != nil {
		problem(w, http.StatusServiceUnavailable, "unavailable", "", nil)
		return
	}
	if err := a.Authz.Check(r.Context(), p, "license.manage", root); err != nil {
		server.WriteAuthzError(w, err)
		return
	}
	if len(body.LicenseFile) == 0 || string(body.LicenseFile) == "null" {
		problem(w, http.StatusBadRequest, "invalid_request", "license_file is the licence file (fair.license-file.v1)", nil)
		return
	}
	if strings.TrimSpace(body.Reason) == "" || len(body.Reason) > 1000 {
		problem(w, http.StatusBadRequest, "reason_required", "installing a licence takes a reason (at most 1,000 characters)", nil)
		return
	}
	ctx := r.Context()
	bind, err := install.Binding(ctx, a.DB)
	if errors.Is(err, install.ErrNotInstalled) {
		problem(w, http.StatusConflict, "not_installed", "no installation is recorded; the first licence comes with fairctl install", nil)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	v, err := a.verifier()
	if err != nil {
		fail(w, err)
		return
	}
	ver, err := v.Verify(body.LicenseFile, bind)
	if err == nil {
		var st install.Stored
		err = authz.WithDBContext(ctx, a.DB, p.DBToken, func(tx pgx.Tx) error {
			var serr error
			st, serr = install.StoreAsUser(ctx, tx, ver, body.Reason)
			return serr
		})
		if err == nil {
			s, serr := install.LicenseStatus(ctx, a.DB)
			if serr != nil {
				fail(w, serr)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"outcome": st.Outcome, "status": s})
			return
		}
	}
	// A refusal is recorded (AC-23, AC-28), with its reason, never the file.
	if ev, ok := install.RefusedEvent(err, p.UserID, body.Reason); ok {
		if aerr := a.Audit.Emit(ctx, ev); aerr != nil {
			problem(w, http.StatusServiceUnavailable, "audit_unavailable", "the refusal could not be recorded", nil) // fail closed
			return
		}
		problem(w, http.StatusUnprocessableEntity, "license_refused", err.Error(), map[string]any{"reason": string(license.ReasonOf(err))})
		return
	}
	var pg *pgconn.PgError
	switch {
	case errors.Is(err, install.ErrNotInstalled):
		problem(w, http.StatusConflict, "not_installed", "no installation is recorded; the first licence comes with fairctl install", nil)
	case errors.Is(err, authz.ErrNoDBContext):
		problem(w, http.StatusUnauthorized, "unauthenticated", "", nil)
	case errors.As(err, &pg) && pg.Code == "PF035" && pg.Hint == "forbidden":
		problem(w, http.StatusForbidden, "forbidden", "license.manage is required", nil)
	case errors.As(err, &pg) && pg.Code == "PF035" && (pg.Hint == "reason" || pg.Hint == "secret"):
		problem(w, http.StatusBadRequest, "reason_required", "installing a licence takes a reason that is not a secret", nil)
	case errors.As(err, &pg) && pg.Code == "PF035" && pg.Hint == "no_context":
		problem(w, http.StatusUnauthorized, "unauthenticated", "", nil)
	default:
		fail(w, err)
	}
}
