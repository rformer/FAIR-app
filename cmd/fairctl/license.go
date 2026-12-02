package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/install"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/installrun"
	"github.com/rformer/fair-app/internal/license"
	provisionpkg "github.com/rformer/fair-app/internal/provision"
)

// F-014 T-21 (AC-22, AC-23, AC-27; design §3.9, §6.2): `fairctl license
// install FILE` verifies a licence file offline with the release's licence
// keys against the recorded installation and mode, and applies it at once;
// `fairctl license show` prints the licence's state and dates. Both reach
// the database as app_migrator through the cluster, as install does (the
// decisions file names the key store and the database).

// licenseKeys are the keys licences are verified with: the release's
// embedded ones (tests give throwaway keys).
var licenseKeys = license.Embedded

func licenseVerifier() (*license.Verifier, error) {
	k, err := licenseKeys()
	if err != nil {
		return nil, err
	}
	return &license.Verifier{Keys: k}, nil
}

// licenseDB connects to the installation's database as app_migrator
// through the cluster (tests replace it).
var licenseDB = func(d *installer.Decisions, kf kubeFlags) (installrun.Database, func(context.Context) error, error) {
	h := provisionpkg.NewHelm(kf.kubeconfig, kf.context)
	cfg, err := h.Getter.ToRESTConfig()
	if err != nil {
		return nil, nil, fmt.Errorf("the cluster is unreachable: %w", err)
	}
	k, err := provisionpkg.NewKube(cfg)
	if err != nil {
		return nil, nil, err
	}
	e := &provisionpkg.Env{Decisions: d, Cluster: k}
	if ks := d.KeyStore; ks.Kind == "openbao" && !d.Dependencies.OpenBao.Bundled {
		kv, err := credentials.NewOpenBao(ks.Address, d.Path(ks.CAFile), d.Path(ks.TokenFile))
		if err != nil {
			return nil, nil, err
		}
		e.KV = kv
	}
	return installrun.DatabaseFunc(e.MigratorConn), e.Close, nil
}

// licenseOutput is `fairctl license install|show -output json`
// (docs/formats/fairctl-license.schema.json).
type licenseOutput struct {
	Command string          `json:"command"`
	OK      bool            `json:"ok"`
	Outcome string          `json:"outcome,omitempty"`
	Status  *install.Status `json:"status"`
}

func licenseFlags(fs *flag.FlagSet) {
	clusterFlags(fs)
	decisionsFlag(fs)
}

// licenseSetup parses a licence command's line and connects.
func licenseSetup(e *env, name string, fs *flag.FlagSet, args []string, nargs int) (*installer.Output, *installer.Decisions, installrun.Database,
	func(context.Context) error, int, bool) {
	o := outputFlags(fs)
	licenseFlags(fs)
	out, code, ok := parse(e, name, fs, o, args)
	if !ok {
		return out, nil, nil, nil, code, false
	}
	usage := "usage: fairctl " + name + " " + argsOf(name)
	if fs.Lookup("decisions").Value.String() == "" {
		return out, nil, nil, nil, out.Fail(name, exitUsage, installer.CodeUsage, "-decisions is required (it names the database and the key store)\n"+usage), false
	}
	if fs.NArg() != nargs {
		return out, nil, nil, nil, out.Fail(name, exitUsage, installer.CodeUsage, usage), false
	}
	d, code, ok := loadDecisions(out, name, fs.Lookup("decisions").Value.String())
	if !ok {
		return out, nil, nil, nil, code, false
	}
	kf := kubeFlags{kubeconfig: fs.Lookup("kubeconfig").Value.String(), context: fs.Lookup("context").Value.String()}
	db, closer, err := licenseDB(d, kf)
	if err != nil {
		return out, nil, nil, nil, out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, err.Error()), false
	}
	return out, d, db, closer, 0, true
}

func licenseInstallCmd(e *env, args []string) int {
	const name = "license install"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	reason := fs.String("reason", "", "why the licence is installed (recorded with the event)")
	out, d, db, closer, code, ok := licenseSetup(e, name, fs, args, 1)
	if !ok {
		return code
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if closer != nil {
		defer func() { _ = closer(context.WithoutCancel(ctx)) }()
	}
	file, err := installrun.ReadLicenseFile(fs.Arg(0))
	if err != nil {
		return out.Fail(name, exitUsage, installer.CodeUsage, err.Error())
	}
	v, err := licenseVerifier()
	if err != nil {
		return out.Fail(name, exitRefused, installer.CodeRefused, err.Error())
	}
	conn, err := db.Connect(ctx)
	if err != nil {
		return out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, "the database: "+err.Error())
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	st, err := installrun.InstallLicenseFile(ctx, conn, v, file, d.Operator, *reason)
	switch {
	case errors.Is(err, install.ErrNotInstalled):
		return out.Fail(name, exitRefused, installer.CodeRefused, err.Error())
	case license.ReasonOf(err) != "":
		return out.Fail(name, exitRefused, installer.CodeRefused, err.Error()+" (recorded as license.refused)")
	case err != nil:
		return out.Fail(name, exitRefused, installer.CodeRefused, err.Error())
	}
	s, err := install.LicenseStatus(ctx, conn)
	if err != nil {
		return out.Fail(name, exitRefused, installer.CodeRefused, err.Error())
	}
	if out.JSON {
		_ = out.Document(licenseOutput{Command: name, OK: true, Outcome: st.Outcome, Status: &s})
		return exitOK
	}
	out.Fact("outcome", st.Outcome)
	writeLicense(out, s)
	return exitOK
}

func licenseShowCmd(e *env, args []string) int {
	const name = "license show"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	out, _, db, closer, code, ok := licenseSetup(e, name, fs, args, 0)
	if !ok {
		return code
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if closer != nil {
		defer func() { _ = closer(context.WithoutCancel(ctx)) }()
	}
	conn, err := db.Connect(ctx)
	if err != nil {
		return out.Fail(name, installer.ExitUnreachable, installer.CodeUnreachable, "the database: "+err.Error())
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	s, err := install.LicenseStatus(ctx, conn)
	if err != nil {
		return out.Fail(name, exitRefused, installer.CodeRefused, err.Error())
	}
	if out.JSON {
		_ = out.Document(licenseOutput{Command: name, OK: true, Status: &s})
		return exitOK
	}
	writeLicense(out, s)
	return exitOK
}

// writeLicense prints the licence one fact per line.
func writeLicense(out *installer.Output, s install.Status) {
	out.Fact("state", s.State)
	l := s.License
	if l == nil {
		out.Line("no licence is installed")
		return
	}
	ts := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	out.Fact("license", l.LicenseID)
	out.Fact("installation", l.InstallationID)
	out.Fact("modes", strings.Join(l.Modes, ", "))
	out.Fact("not_before", ts(l.NotBefore))
	out.Fact("not_after", ts(l.NotAfter))
	out.Fact("days_left", strconv.Itoa(l.DaysLeft))
	out.Fact("grace_ends", ts(l.GraceEnds))
	out.Fact("updates_until", l.UpdatesUntil)
	if l.NamedUsers != nil {
		out.Fact("named_users", strconv.Itoa(*l.NamedUsers)+" (shown, never enforced)")
	}
	out.Fact("key", l.KeyID)
	out.Fact("installed", ts(l.InstalledAt)+" by "+l.InstalledBy)
	for _, ev := range l.Events {
		out.Fact("event", ev.Kind+" "+ts(ev.At))
	}
}
