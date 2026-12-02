package credentials

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"regexp"
	"strings"
)

// The no-secrets scan of design §7 (I: generated credentials leak through
// output, values, Helm records, ConfigMaps, reports or logs): every
// generated secret value, in every encoding it could be printed in, is
// searched for in what an install leaves readable. TestSTRIDEF014NoSecrets
// runs it over the steps with fakes, and TestInstallKind (cmd/fairctl, F-014
// T-18c) over a kind install's output, install log, ConfigMaps, Helm
// release records, chart values, report and pod logs.

// Needle is a secret value to search for, with the entry it came from.
type Needle struct {
	From  string
	Value string
}

var natsSeedRE = regexp.MustCompile(`(?m)^SU[A-Z0-9]+$`)

// NeedlesOf returns every secret value of the Secrets fairctl delivered
// and the key store's entries, in every form it could be printed in: as
// is, base64 standard and URL, hex, and a PEM private key's body. Public
// material is left out: certificates, public keys, pins, key ids, user
// names and the NATS JWTs (signed, public); so are the install's staging
// entries.
func NeedlesOf(secrets []Secret, kv map[string]map[string]string) []Needle {
	var out []Needle
	add := func(from string, v []byte) {
		v = bytes.TrimSpace(v)
		if len(v) < 12 {
			return
		}
		for _, s := range []string{string(v), base64.StdEncoding.EncodeToString(v), base64.RawURLEncoding.EncodeToString(v), hex.EncodeToString(v)} {
			out = append(out, Needle{from, s})
		}
	}
	value := func(from, key string, v []byte) {
		switch {
		case strings.HasSuffix(key, ".id"), strings.HasSuffix(key, ".sha256"), key == "username", key == "resolver.conf", key == "access-key-id", key == "access-key":
			return
		case bytes.Contains(v, []byte("-----BEGIN NATS USER JWT-----")):
			add(from, natsSeedRE.Find(v))
			return
		case bytes.Contains(v, []byte("-----BEGIN ")):
			rest := v
			for {
				var blk *pem.Block
				blk, rest = pem.Decode(rest)
				if blk == nil {
					return
				}
				if strings.Contains(blk.Type, "PRIVATE") {
					add(from, blk.Bytes)
					body := pem.EncodeToMemory(blk)
					lines := strings.Split(strings.TrimSpace(string(body)), "\n")
					add(from, []byte(strings.Join(lines[1:len(lines)-1], "")))
				}
			}
		}
		add(from, v)
	}
	for _, s := range secrets {
		if strings.HasPrefix(s.Name, "fair-install-staging-") {
			continue
		}
		for k, v := range s.Data {
			value(s.Namespace+"/"+s.Name+":"+k, k, v)
		}
	}
	for p, d := range kv {
		for k, v := range d {
			value(p+":"+k, k, []byte(v))
		}
	}
	return out
}

// Needles is NeedlesOf over a MemoryStore.
func Needles(m *MemoryStore) []Needle { return NeedlesOf(m.SecretList(), m.KVList()) }

// ManagedSecret reports whether a Secret is one fairctl delivered (its
// label).
func ManagedSecret(labels map[string]string) bool {
	for k, v := range secretLabels {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// ScanForSecrets returns which needle text holds (its entry, never the
// value), or "".
func ScanForSecrets(text string, needles []Needle) string {
	for _, n := range needles {
		if strings.Contains(text, n.Value) {
			return n.From
		}
	}
	return ""
}
