package server

import (
	"context"
	"net/http"
	"path"
	"sync"

	"github.com/rformer/fair-app/internal/license"
)

// F-014 T-22 (AC-24, AC-26; design §3.9, D-OQ5): the limited state's gate as
// middleware, for the risk and integrate services. It refuses exactly
// license.GatedOperations with 409 license_limited while the licence is
// limited, and passes everything else through unchanged.

// LicenseGate wraps next with the gate over the licence state read by state
// (install.LicenseCache.State): a gated operation in the limited state
// answers 409 license_limited; any other request, or any request in any
// other state, reaches next. When the state cannot be read the last state
// read decides, and with none the request continues (license.Gate.Refuses).
func LicenseGate(state func(context.Context) (license.State, error)) func(http.Handler) http.Handler {
	g := license.Gate{State: state}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := r.URL.Path
			if p != "" {
				p = path.Clean(p) // as the mux will route it (a redirect to the clean path is gated again)
			}
			if g.Refuses(r.Context(), r.Method, p) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": license.ErrorLimited, "detail": license.LimitedDetail})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// licenseGate is the server's gate, set by UseLicenseGate.
type licenseGate struct {
	mu    sync.Mutex
	state func(context.Context) (license.State, error)
}

func (l *licenseGate) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		state := l.state
		l.mu.Unlock()
		if state == nil {
			next.ServeHTTP(w, r)
			return
		}
		LicenseGate(state)(next).ServeHTTP(w, r)
	})
}

// UseLicenseGate makes the server refuse license.GatedOperations while the
// licence state read by state is limited (the risk and integrate services,
// F-014 T-22). Call it before serving.
func (s *Server) UseLicenseGate(state func(context.Context) (license.State, error)) {
	s.license.mu.Lock()
	defer s.license.mu.Unlock()
	s.license.state = state
}
