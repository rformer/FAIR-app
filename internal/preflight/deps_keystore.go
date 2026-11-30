package preflight

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strings"

	"github.com/rformer/fair-app/internal/config"
	"github.com/rformer/fair-app/internal/keys"
	"github.com/rformer/fair-app/internal/scanner"
)

// DefaultSecretMode is the mode Kubernetes gives a Secret volume's files
// when the volume names none (0644: readable by every user in the pod).
const DefaultSecretMode = 0o644

// runKeystoreAccess: the credential files the decisions name are present,
// readable and not open to other users (internal/keys' rule: 0600 or 0640;
// open to others is on the hard floor); the CA and certificate files are
// present certificates; a brought OpenBao accepts the administrative token
// (its own lookup, read only; reachability and seal state are
// secret_store's); and every Secret the release mounts gives its files a
// mode closed to other users (defaultMode 0440 or 0400; Kubernetes' default
// 0644 is on the hard floor). Other Secrets (TLS certificates, CAs) are
// outside the key store and not checked here.
func runKeystoreAccess(ctx context.Context, in Input) (scanner.Result, error) {
	var res scanner.Result
	c := keystoreAccessCheck
	if in.Deps == nil {
		return res, errNoDeps
	}
	for _, field := range sortedKeys(in.Deps.CredentialFiles) {
		path := in.Deps.CredentialFiles[field]
		subject := "file/" + field
		detail := map[string]any{"field": field}
		fi, err := os.Stat(path)
		var problem string
		switch {
		case err != nil:
			problem = "cannot be read: " + strings.TrimPrefix(err.Error(), "stat ")
		case !fi.Mode().IsRegular():
			problem = "is not a regular file"
		default:
			detail["mode"] = fmt.Sprintf("%04o", fi.Mode().Perm())
			if _, err := config.ReadSecretFile(path); err != nil {
				problem = "cannot be read: " + err.Error()
			} else if runtime.GOOS != "windows" && fi.Mode().Perm()&0o007 != 0 {
				problem, detail["readable_by_others"] = "readable by other users", true
			}
		}
		if problem != "" {
			detail["problems"] = []string{problem}
			res.Findings = append(res.Findings, finding(c, "high", subject, detail))
		} else {
			res.Observations = append(res.Observations, observation(c, subject, "verified", detail))
		}
	}
	for _, field := range sortedKeys(in.Deps.CAFiles) {
		subject := "file/" + field
		b, err := os.ReadFile(in.Deps.CAFiles[field]) // #nosec G304 -- a file the decisions name
		var problem string
		switch {
		case err != nil:
			problem = "cannot be read"
		default:
			if blk, _ := pem.Decode(b); blk == nil || blk.Type != "CERTIFICATE" {
				problem = "holds no PEM certificate"
			}
		}
		if problem != "" {
			res.Findings = append(res.Findings, finding(c, "high", subject, map[string]any{"field": field, "problems": []string{problem}}))
		} else {
			res.Observations = append(res.Observations, observation(c, subject, "verified", map[string]any{"field": field}))
		}
	}
	if ks := in.Cluster.KeyStore; ks.Kind == KeyStoreOpenBao && !ks.Bundled && in.Deps.KeyStoreTokenFile != "" {
		if f, o := openBaoToken(ctx, in); f != nil {
			res.Findings = append(res.Findings, *f)
		} else if o != nil {
			res.Observations = append(res.Observations, *o)
		}
	}
	res.Findings = append(res.Findings, mountedModes(c, in.Release)...)
	return res, nil
}

// openBaoToken looks the administrative token up at the key store
// (GET /v1/auth/token/lookup-self over verified TLS 1.2+, sent to the
// decisions' address only, no redirects).
func openBaoToken(ctx context.Context, in Input) (*scanner.Finding, *scanner.Observation) {
	c := keystoreAccessCheck
	ks := in.Cluster.KeyStore
	const subject = "keystore/openbao-token"
	fail := func(p string) (*scanner.Finding, *scanner.Observation) {
		f := finding(c, "high", subject, map[string]any{"problems": []string{p}})
		return &f, nil
	}
	tok, err := config.ReadSecretFile(in.Deps.KeyStoreTokenFile)
	if err != nil {
		return fail("the token file cannot be read")
	}
	u, err := url.Parse(ks.Address)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fail("the OpenBao address is not an https URL")
	}
	client, err := openBaoClient(in.Cluster, ks.CA)
	if err != nil {
		return fail("the OpenBao CA: " + err.Error())
	}
	lu := *u
	lu.Path, lu.RawQuery = strings.TrimSuffix(u.Path, "/")+"/v1/auth/token/lookup-self", ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, lu.String(), nil)
	if err != nil {
		return fail(err.Error())
	}
	req.Header.Set("X-Vault-Token", tok)
	resp, err := client.Do(req) // #nosec G704 -- the decisions' key store address
	if err != nil {
		return fail("unreachable: " + err.Error())
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden, http.StatusUnauthorized:
		return fail("the administrative token is not accepted")
	default:
		return fail(fmt.Sprintf("the token lookup answered %d", resp.StatusCode))
	}
	var body struct {
		Data struct {
			Policies []string `json:"policies"`
			TTL      int64    `json:"ttl"`
		} `json:"data"`
	}
	_ = json.Unmarshal(b, &body)
	sort.Strings(body.Data.Policies)
	o := observation(c, subject, "verified", map[string]any{"policies": body.Data.Policies, "ttl_seconds": body.Data.TTL})
	return nil, &o
}

// keyStoreSecrets are the key store's Secrets (fair-<service>-<dir>, one
// per keys.Mounts entry), the files the services' keys are delivered in.
func keyStoreSecrets() map[string]bool {
	out := map[string]bool{}
	for _, m := range keys.Mounts {
		out["fair-"+m.Service+"-"+m.Dir] = true
	}
	return out
}

// mountedModes checks the modes of the key store's Secret files the
// release's workloads mount (volumes of kind secret, and secret sources of
// projected volumes).
func mountedModes(c Check, release []map[string]any) []scanner.Finding {
	var out []scanner.Finding
	ks := keyStoreSecrets()
	for _, o := range release {
		kind, _ := o["kind"].(string)
		var spec any
		switch kind {
		case "Deployment", "StatefulSet", "DaemonSet", "Job":
			spec = dig(o, "spec", "template", "spec")
		case "CronJob":
			spec = dig(o, "spec", "jobTemplate", "spec", "template", "spec")
		default:
			continue // pods are the workloads' own (objreader.Applied)
		}
		vols, _ := dig(spec, "volumes").([]any)
		for _, v := range vols {
			name := str(v, "name")
			var bad []string
			if sec, ok := dig(v, "secret").(map[string]any); ok && ks[str(sec, "secretName")] {
				bad = append(bad, openModes(sec, dig(sec, "defaultMode"), str(sec, "secretName"))...)
			}
			if pr, ok := dig(v, "projected").(map[string]any); ok {
				srcs, _ := dig(pr, "sources").([]any)
				for _, s := range srcs {
					if sec, ok := dig(s, "secret").(map[string]any); ok && ks[str(sec, "name")] {
						bad = append(bad, openModes(sec, dig(pr, "defaultMode"), str(sec, "name"))...)
					}
				}
			}
			if len(bad) == 0 {
				continue
			}
			subject := fmt.Sprintf("workload/%s/%s/%s", str(o, "metadata", "namespace"), strings.ToLower(kind), str(o, "metadata", "name"))
			out = append(out, finding(c, "high", subject, map[string]any{"volume": name, "readable_by_others": true,
				"problems": bad}))
		}
	}
	return out
}

// openModes returns the files of a secret source open to other users: its
// items' modes, else the volume's default mode, else Kubernetes' 0644.
func openModes(src map[string]any, defaultMode any, secret string) []string {
	mode := DefaultSecretMode
	if m, ok := asInt(defaultMode); ok {
		mode = m
	}
	var out []string
	items, _ := dig(src, "items").([]any)
	if len(items) > 0 {
		for _, it := range items {
			m := mode
			if im, ok := asInt(dig(it, "mode")); ok {
				m = im
			}
			if m&0o007 != 0 {
				out = append(out, fmt.Sprintf("secret %s key %s mode %04o readable by other users", secret, str(it, "key"), m))
			}
		}
		return out
	}
	if mode&0o007 != 0 {
		out = append(out, fmt.Sprintf("secret %s mode %04o readable by other users", secret, mode))
	}
	return out
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case uint64:
		return int(n), true // #nosec G115 -- a file mode
	case float64:
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	}
	return 0, false
}
