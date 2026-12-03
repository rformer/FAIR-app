package preflight

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/scanner/kube"
)

type fakeGetter struct {
	obj *kube.Object
	err error
	got []string
}

func (f *fakeGetter) Get(_ context.Context, r kube.Resource, ns, name string) (kube.Object, error) {
	f.got = append(f.got, r.Plural+"/"+ns+"/"+name)
	if f.err != nil {
		return kube.Object{}, f.err
	}
	if f.obj == nil {
		return kube.Object{}, kube.ErrNotFound
	}
	return *f.obj, nil
}

func configMap(t *testing.T, data map[string]string) *kube.Object {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": InstallDecisionsConfigMap},
		"data": data})
	if err != nil {
		t.Fatal(err)
	}
	return &kube.Object{Raw: raw}
}

// F-014 T-18d (design §3.4): the install's overrides and attestations for
// the in-cluster hook, written by fairctl and read by name; never a secret.
func TestInstallDecisions(t *testing.T) {
	d := &installer.Decisions{Mode: ModeSelfHosted, Profile: "enterprise-baseline", NodeFIPS: installer.NodeFIPS{Evidence: "attest", Reason: "nodes attested"},
		Attestations: installer.Attestations{SecretsEncryption: &installer.Attestation{Reason: "etcd encrypted"},
			StorageEncryption: []installer.ClassAttestation{{Class: "standard", Reason: "encrypted class"}}}}
	ovs := []Override{{Check: "network_plugin", Subject: "cluster/network-plugin", Reason: "kind test"}}
	data, err := InstallDecisionsOf(d, ovs).Data()
	if err != nil {
		t.Fatal(err)
	}
	g := &fakeGetter{obj: configMap(t, data)}
	got, err := ReadInstallDecisions(context.Background(), g)
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != ModeSelfHosted || got.Profile != "enterprise-baseline" || len(got.Overrides) != 1 || got.Overrides[0] != ovs[0] ||
		got.Attestations[AttestSecretsEncryption] != "etcd encrypted" || got.Attestations[AttestNodeFIPS] != "nodes attested" ||
		got.Attestations["attestation.storage_encryption.standard"] != "encrypted class" {
		t.Errorf("read back %+v", got)
	}
	if len(g.got) != 1 || g.got[0] != "configmaps/fair-platform/fair-install-decisions" {
		t.Errorf("reads %v, want the one ConfigMap by name", g.got)
	}

	// A bare helm install: none.
	if got, err := ReadInstallDecisions(context.Background(), &fakeGetter{}); err != nil || got != nil {
		t.Errorf("absent: %+v %v", got, err)
	}
	// Forbidden is an error, not "none".
	if _, err := ReadInstallDecisions(context.Background(), &fakeGetter{err: kube.ErrForbidden}); err == nil {
		t.Error("a refused read was taken as no decisions")
	}
	// A secret-looking value is refused, writing and reading.
	bad := InstallDecisionsOf(d, []Override{{Check: "network_plugin", Subject: "x", Reason: "-----BEGIN PRIVATE KEY-----"}})
	if _, err := bad.Data(); !errors.Is(err, ErrSecretLooking) {
		t.Errorf("a secret-looking reason written: %v", err)
	}
	raw, _ := json.Marshal(bad)
	if _, err := ParseInstallDecisions(raw); !errors.Is(err, ErrSecretLooking) {
		t.Errorf("a secret-looking reason read: %v", err)
	}
	// Strict: unknown fields and other formats refused.
	for _, doc := range []string{
		strings.Replace(data[InstallDecisionsKey], `"format"`, `"extra":1,"format"`, 1),
		strings.Replace(data[InstallDecisionsKey], InstallDecisionsFormat, "fair.other.v1", 1),
		strings.Replace(data[InstallDecisionsKey], `"self-hosted"`, `"elsewhere"`, 1),
	} {
		if _, err := ParseInstallDecisions([]byte(doc)); err == nil {
			t.Errorf("accepted %s", doc)
		}
	}
}

// The hook reads fair-install-decisions and nothing else of ConfigMaps: a
// namespaced Role in fair-platform with get on that one name, bound to the
// hook's ServiceAccount, deleted with the hook (F-014 T-18d).
func TestHookDecisionsRole(t *testing.T) {
	var role, binding map[string]any
	for _, d := range yamlFile(t, filepath.Join(root, "deploy/k8s/hooks/preflight.yaml")) {
		switch d["kind"] {
		case "Role":
			if role != nil {
				t.Fatal("more than one Role in the hook")
			}
			role = d
		case "RoleBinding":
			binding = d
		}
	}
	if role == nil || binding == nil {
		t.Fatal("no Role and RoleBinding for fair-install-decisions in the hook")
	}
	want := `[{"apiGroups":[""],"resourceNames":["fair-install-decisions"],"resources":["configmaps"],"verbs":["get"]}]`
	if b, _ := json.Marshal(role["rules"]); string(b) != want {
		t.Errorf("the hook's Role: %s, want %s", b, want)
	}
	md, _ := role["metadata"].(map[string]any)
	ann, _ := md["annotations"].(map[string]any)
	if md["namespace"] != InstallDecisionsNamespace || ann["helm.sh/hook-delete-policy"] != "before-hook-creation,hook-succeeded,hook-failed" {
		t.Errorf("the hook's Role: %v", md)
	}
	b, _ := json.Marshal(binding)
	for _, s := range []string{`"kind":"Role"`, `"name":"fair-preflight-decisions"`, `"kind":"ServiceAccount","name":"fair-preflight","namespace":"fair-platform"`} {
		if !strings.Contains(string(b), s) {
			t.Errorf("the hook's RoleBinding lacks %s: %s", s, b)
		}
	}
}
