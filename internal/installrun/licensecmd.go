package installrun

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/rformer/fair-app/internal/install"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/license"
	"github.com/rformer/fair-app/pkg/audit"
)

// InstallLicenseFile is `fairctl license install` (F-014 T-21; design
// §3.9): the file verified offline against the recorded installation and
// mode, then stored and applied at once (install.install_license, as
// app_migrator on conn). A refusal is recorded in the trail
// (license.refused, actor operator:<operator>) and returned as a
// *license.Refusal; install.ErrNotInstalled before an installation exists.
func InstallLicenseFile(ctx context.Context, conn *pgx.Conn, v *license.Verifier, file []byte, operator, reason string) (install.Stored, error) {
	actor, err := installer.OperatorActor(operator)
	if err != nil {
		return install.Stored{}, err
	}
	bind, err := install.Binding(ctx, conn)
	if err != nil {
		return install.Stored{}, err
	}
	ver, err := v.Verify(file, bind)
	if err == nil {
		var st install.Stored
		if st, err = install.StoreAsOperator(ctx, conn, ver, strings.TrimSpace(operator), reason); err == nil {
			return st, nil
		}
	}
	ev, ok := install.RefusedEvent(err, actor, reason)
	if !ok {
		return install.Stored{}, err
	}
	cat, cerr := audit.DefaultCatalog()
	if cerr != nil {
		return install.Stored{}, errors.Join(err, cerr)
	}
	em := audit.WithTrail(audit.Validating{Next: audit.NewMemory(), Catalog: cat}, audit.Trail{DB: conn, Role: "fair_owner"})
	if aerr := em.Emit(ctx, ev); aerr != nil {
		return install.Stored{}, errors.Join(err, aerr) // audit failures fail closed
	}
	return install.Stored{}, err
}
