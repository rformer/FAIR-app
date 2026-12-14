package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/migrate"
	"github.com/rformer/fair-app/internal/upgrade"
)

// F-014 T-28: fairctl upgrade and rollback's command lines and their JSON
// documents (docs/formats/fairctl-upgrade.schema.json, -rollback).
func TestUpgradeCommandLine(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"upgrade"}, "-package is required"},
		{[]string{"upgrade", "-package", "p", "-decisions", "d"}, "-key is required"},
		{[]string{"upgrade", "-package", "p", "-decisions", "d", "-key", "k", "extra"}, "usage: fairctl upgrade"},
		{[]string{"rollback"}, "-decisions and -reason are required"},
		{[]string{"rollback", "-decisions", "d", "-reason", " "}, "-decisions and -reason are required"},
	} {
		r := fairctl(t, nil, c.args...)
		if r.code != exitUsage || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%v: exit %d %q", c.args, r.code, r.stderr)
		}
	}

	up := compileSchema(t, "fairctl-upgrade.schema.json")
	rep := &upgrade.Report{From: "v1.2.0", To: "v1.3.0", Notes: []upgrade.Note{{Release: "v1.3.0", Text: "# v1.3.0\n"}},
		Plan:   migrate.Plan{Pending: []string{"0200_x"}, Applied: 199, Packages: []migrate.PackagePlan{{Package: "enterprise-baseline@1.12.0", State: "new"}}, ProfileChanges: []migrate.SettingChange{{Key: "auth.lockout_threshold", Change: "changed", FromDefault: json.RawMessage("5"), ToDefault: json.RawMessage("4")}}},
		Backup: "set-1", BackupTaken: true, Consent: upgrade.ConsentKeep, Interruption: "writes pause for the migrations", ReleaseID: "r1",
		Applied: []string{"0200_x"}}
	for _, doc := range []any{
		upgradeOutput{Command: "upgrade", OK: true, Report: rep},
		upgradeOutput{Command: "upgrade", Error: &installer.ErrorBody{Code: installer.CodeRefused, Message: "upgrade refused (preflight_refused)"}},
	} {
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		validateAgainst(t, up, "fairctl-upgrade.schema.json", string(b))
	}
	b, _ := json.Marshal(rollbackOutput{Command: "rollback", OK: true, ReleaseID: "r2", From: "v1.3.0", To: "v1.2.0"})
	validateAgainst(t, compileSchema(t, "fairctl-rollback.schema.json"), "fairctl-rollback.schema.json", string(b))
}
