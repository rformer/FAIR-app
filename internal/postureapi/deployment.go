package postureapi

import (
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/internal/posture"
	"github.com/rformer/fair-app/pkg/audit"
	"github.com/rformer/fair-app/pkg/authz"
)

// Deployment exceptions and preflight runs (F-014 T-16; design §3.8, §6.1):
// preflight overrides recorded as expiring exceptions, listed with their
// re-check, renewed only with dual approval.

func (a *API) deploymentExceptions(w http.ResponseWriter, r *http.Request, p authz.Principal) {
	if !a.view(w, r, p, "") {
		return
	}
	ds, err := posture.DeploymentExceptions(r.Context(), a.DB)
	if err != nil {
		fail(w, err)
		return
	}
	if ds == nil {
		ds = []posture.DeploymentException{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"deployment_exceptions": ds})
}

func (a *API) deploymentException(w http.ResponseWriter, r *http.Request, p authz.Principal) {
	if !a.view(w, r, p, "") || !a.found(w, r, "deployment_exception", r.PathValue("id")) {
		return
	}
	d, err := posture.GetDeploymentException(r.Context(), a.DB, r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (a *API) renewDeploymentException(w http.ResponseWriter, r *http.Request, p authz.Principal) {
	var body struct {
		Justification string `json:"justification"`
		Duration      string `json:"duration"`
	}
	if !a.view(w, r, p, "") || !a.found(w, r, "deployment_exception", r.PathValue("id")) || !decode(w, r, &body) {
		return
	}
	d, ok := duration(w, body.Duration)
	if !ok {
		return
	}
	rn, err := a.evaluator().RequestDeploymentRenewal(r.Context(), p, r.PathValue("id"), body.Justification, d)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"renewal_id": rn.ID, "approval_id": rn.ApprovalID})
}

func (a *API) applyDeploymentRenewal(w http.ResponseWriter, r *http.Request, p authz.Principal) {
	var body reasonBody
	if !a.view(w, r, p, "") || !a.found(w, r, "deployment_exception", r.PathValue("id")) || !decodeOptional(w, r, &body) {
		return
	}
	d, err := a.evaluator().ApplyDeploymentRenewal(audit.WithReason(r.Context(), body.Reason), p, r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// preflight lists the recorded preflight runs and the deployment exceptions.
func (a *API) preflight(w http.ResponseWriter, r *http.Request, p authz.Principal) {
	if !a.view(w, r, p, "") {
		return
	}
	type run struct {
		RunID      string    `json:"run_id"`
		Release    string    `json:"release"`
		Purpose    string    `json:"purpose"`
		StartedAt  time.Time `json:"started_at"`
		FinishedAt time.Time `json:"finished_at"`
		Result     string    `json:"result"`
		Digest     string    `json:"digest"`
		RecordedAt time.Time `json:"recorded_at"`
	}
	rows, err := a.DB.Query(r.Context(), `SELECT run_id::text, release, purpose, started_at, finished_at, result, digest, recorded_at
		FROM install.preflight_runs(50)`)
	if err != nil {
		fail(w, err)
		return
	}
	runs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (run, error) {
		var x run
		err := row.Scan(&x.RunID, &x.Release, &x.Purpose, &x.StartedAt, &x.FinishedAt, &x.Result, &x.Digest, &x.RecordedAt)
		return x, err
	})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		fail(w, err)
		return
	}
	if runs == nil {
		runs = []run{}
	}
	ds, err := posture.DeploymentExceptions(r.Context(), a.DB)
	if err != nil {
		fail(w, err)
		return
	}
	if ds == nil {
		ds = []posture.DeploymentException{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs, "deployment_exceptions": ds})
}
