package fleet

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSTRIDEF014ChartValues (F-014 design §7, "T: chart values or a bare
// helm install weaken the reference hardening"; T-35): the values schema is
// closed at every level and has no field named like a security setting, any
// attempt to add one is refused at render time, and a bare render with the
// example values keeps the reference hardening (no privileged container,
// host namespaces or privilege escalation). The option combinations
// (TestChartOptionsPassChecks), the equality with the fleet render
// (TestChartMatchesFleet) and the in-cluster hook complete the row.
func TestSTRIDEF014ChartValues(t *testing.T) {
	chart := renderChart(t)
	b, err := os.ReadFile(filepath.Join(chart, "values.schema.json")) // #nosec G304 -- a test directory
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(b, &schema); err != nil {
		t.Fatal(err)
	}
	// Closed at every object and no security-named field (schemaLeaves).
	schemaLeaves(t, schema, "", map[string]map[string]any{})

	vals, _ := exampleValues(t)
	for _, path := range []string{
		"securityContext", "podSecurityContext.runAsUser", "global.hostNetwork",
		"gateway.privileged", "rbac.create", "global.imagePullPolicy",
	} {
		m := cloneJSON(vals)
		setPath(m, path, true)
		if _, _, err := helmRender(chart, m); err == nil {
			t.Errorf("the schema accepts a value at %s", path)
		}
	}

	objs := chartObjects(t, chart, vals)
	bb, _ := json.Marshal(objs)
	text := string(bb)
	for _, bad := range []string{`"privileged":true`, `"hostNetwork":true`, `"hostPID":true`, `"hostIPC":true`, `"allowPrivilegeEscalation":true`} {
		if strings.Contains(text, bad) {
			t.Errorf("the bare render contains %s", bad)
		}
	}
	if !strings.Contains(text, `"allowPrivilegeEscalation":false`) {
		t.Error("the bare render has no hardened container")
	}
}
