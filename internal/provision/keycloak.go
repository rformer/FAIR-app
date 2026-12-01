package provision

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/rformer/fair-app/internal/credentials"
)

// The bundled Keycloak's key store (design §3.3, §3.6; T-17's open item):
// Keycloak in FIPS strict mode reads its TLS key only from a BCFKS key
// store, a BouncyCastle format the Go standard library cannot write, so a
// Job in the release's Keycloak image (BC-FIPS 2.1.3) converts the key
// pair fairctl generated (Secret keycloak-tls-source: tls.key PKCS#8,
// tls.crt, ca.crt, keystore-password) into keystore.bcfks in an in-memory
// volume. The Job holds no ServiceAccount token, no network access (the
// namespace's default deny) and no write right: fairctl reads the file
// through the API (exec) and creates Secret keycloak-tls itself, then
// deletes the Job. Hardened like the release's other Jobs.
const (
	keystoreJob    = "keycloak-keystore"
	keystoreTool   = "keycloak-keystore-tool"
	keystoreSource = "keycloak-tls-source"
	keystoreSecret = "keycloak-tls" // #nosec G101 -- a Secret's name, not a credential
	keystoreFile   = "keystore.bcfks"
	maxKeystore    = 64 << 10
)

// keystoreJava converts the PEM key pair into a BCFKS key store with the
// BC-FIPS provider in approved-only mode (java's single-file source
// launcher; no build output is written).
const keystoreJava = `import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

// F-014 T-18b: keycloak-tls-source (PEM) to keystore.bcfks (BCFKS).
public class Keystore {
    public static void main(String[] args) throws Exception {
        Provider p = (Provider) Class.forName("org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider").getDeclaredConstructor().newInstance();
        Security.insertProviderAt(p, 1);
        Path in = Path.of(args[0]);
        char[] password = Files.readString(in.resolve("keystore-password"), StandardCharsets.UTF_8).trim().toCharArray();
        String pem = Files.readString(in.resolve("tls.key"), StandardCharsets.US_ASCII);
        String b64 = pem.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "").replaceAll("\\s", "");
        PrivateKey key = KeyFactory.getInstance("EC", p).generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(b64)));
        CertificateFactory cf = CertificateFactory.getInstance("X.509", p);
        List<Certificate> chain = new ArrayList<>();
        for (String f : new String[] {"tls.crt", "ca.crt"}) {
            try (var s = Files.newInputStream(in.resolve(f))) {
                chain.addAll(cf.generateCertificates(s));
            }
        }
        KeyStore ks = KeyStore.getInstance("BCFKS", p);
        ks.load(null, null);
        ks.setKeyEntry("server", key, password, chain.toArray(new Certificate[0]));
        try (var o = Files.newOutputStream(Path.of(args[1]))) {
            ks.store(o, password);
        }
    }
}
`

// keystoreScript runs the tool, marks the file written and waits to be
// deleted (fairctl reads the file first).
const keystoreScript = `set -eu
java -XX:-UsePerfData -Dorg.bouncycastle.native.cpu_variant=java -Dorg.bouncycastle.fips.approved_only=true \
  -cp '/opt/keycloak/providers/*' /tool/Keystore.java /in /out/keystore.bcfks
touch /out/done
exec sleep 900`

// KeystoreObjects are the tool's ConfigMap and the Job, in the image.
func KeystoreObjects(image string) []map[string]any {
	labels := map[string]any{"app.kubernetes.io/name": keystoreJob, "app.kubernetes.io/part-of": "fair-platform", "app.kubernetes.io/managed-by": FieldManager}
	cm := map[string]any{"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"name": keystoreTool, "namespace": credentials.NSIdentity, "labels": maps.Clone(labels)},
		"data":     map[string]any{"Keystore.java": keystoreJava}}
	job := map[string]any{"apiVersion": "batch/v1", "kind": "Job",
		"metadata": map[string]any{"name": keystoreJob, "namespace": credentials.NSIdentity, "labels": maps.Clone(labels)},
		"spec": map[string]any{
			"backoffLimit": int64(0), "activeDeadlineSeconds": int64(900), "ttlSecondsAfterFinished": int64(300),
			"template": map[string]any{
				"metadata": map[string]any{"labels": maps.Clone(labels)},
				"spec": map[string]any{
					"restartPolicy": "Never", "automountServiceAccountToken": false, "enableServiceLinks": false,
					"securityContext": map[string]any{"runAsNonRoot": true, "runAsUser": int64(65532), "runAsGroup": int64(65532),
						"fsGroup": int64(65532), "seccompProfile": map[string]any{"type": "RuntimeDefault"}},
					"containers": []any{map[string]any{
						"name": "keystore", "image": image, "command": []any{"/bin/bash", "-c", keystoreScript},
						"securityContext": map[string]any{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
							"capabilities": map[string]any{"drop": []any{"ALL"}}},
						"resources": map[string]any{"requests": map[string]any{"cpu": "100m", "memory": "256Mi"}, "limits": map[string]any{"memory": "512Mi"}},
						"volumeMounts": []any{
							map[string]any{"name": "in", "mountPath": "/in", "readOnly": true},
							map[string]any{"name": "tool", "mountPath": "/tool", "readOnly": true},
							map[string]any{"name": "out", "mountPath": "/out"},
							map[string]any{"name": "tmp", "mountPath": "/tmp"},
						},
					}},
					"volumes": []any{
						map[string]any{"name": "in", "secret": map[string]any{"secretName": keystoreSource, "defaultMode": int64(0o440)}},
						map[string]any{"name": "tool", "configMap": map[string]any{"name": keystoreTool}},
						map[string]any{"name": "out", "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "1Mi"}},
						map[string]any{"name": "tmp", "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "64Mi"}},
					},
				},
			},
		}}
	return []map[string]any{cm, job}
}

// keystore builds Secret keycloak-tls unless it exists.
func (e *Env) keystore(ctx context.Context) error {
	if s, ok, err := e.Cluster.GetSecret(ctx, credentials.NSIdentity, keystoreSecret); err != nil {
		return err
	} else if ok && len(s.Data[keystoreFile]) > 0 {
		e.fact("keycloak key store", "existing")
		return nil
	}
	pw, err := secretData(ctx, e.Cluster, credentials.NSIdentity, keystoreSource, "keystore-password")
	if err != nil {
		return err
	}
	image, err := containerImage(e.Release, "Deployment", credentials.NSIdentity, "keycloak", "keycloak")
	if err != nil {
		return err
	}
	// A Job left by an interrupted run is replaced.
	if err := e.Cluster.Delete(ctx, "Job", credentials.NSIdentity, keystoreJob); err != nil {
		return err
	}
	if err := e.waitGone(ctx, "batch/v1", "Job", credentials.NSIdentity, keystoreJob); err != nil {
		return err
	}
	if err := e.Cluster.Apply(ctx, KeystoreObjects(image)); err != nil {
		return err
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		_ = e.Cluster.Delete(cctx, "Job", credentials.NSIdentity, keystoreJob)
		_ = e.Cluster.Delete(cctx, "ConfigMap", credentials.NSIdentity, keystoreTool)
	}()
	ks, err := e.readJobFile(ctx, credentials.NSIdentity, keystoreJob, "keystore", "/out/done", "/out/"+keystoreFile)
	if err != nil {
		return err
	}
	if len(ks) < 64 || ks[0] != 0x30 { // a DER SEQUENCE
		return errors.New("provision: the Keycloak key store Job wrote no BCFKS key store")
	}
	err = e.Cluster.CreateSecret(ctx, credentials.Secret{Namespace: credentials.NSIdentity, Name: keystoreSecret, Type: "Opaque",
		Labels: map[string]string{"app.kubernetes.io/managed-by": FieldManager, "app.kubernetes.io/part-of": "fair-platform"},
		Data:   map[string][]byte{keystoreFile: ks, "keystore-password": pw}})
	if err != nil && !errors.Is(err, credentials.ErrExists) {
		return err
	}
	e.fact("keycloak key store", "created (BCFKS, by Job "+keystoreJob+" in the release's Keycloak image)")
	return nil
}

// readJobFile waits for a Job's pod to write done, then reads file.
func (e *Env) readJobFile(ctx context.Context, ns, job, container, done, file string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, e.timeout())
	defer cancel()
	t := time.NewTicker(e.poll())
	defer t.Stop()
	for {
		o, found, err := e.Cluster.Get(ctx, "batch/v1", "Job", ns, job)
		if err == nil && found {
			if _, failed := Ready(o); failed != "" {
				return nil, fmt.Errorf("provision: Job %s/%s: %s", ns, job, failed)
			}
		}
		pods, err := e.Cluster.Pods(ctx, ns, "job-name="+job)
		if err == nil {
			for _, p := range pods {
				if _, err := e.Cluster.ReadFile(ctx, ns, p, container, done, 16); err == nil {
					return e.Cluster.ReadFile(ctx, ns, p, container, file, maxKeystore)
				}
			}
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("provision: waiting for Job %s/%s: %w", ns, job, ctx.Err())
		case <-t.C:
		}
	}
}

// waitGone polls until an object no longer exists.
func (e *Env) waitGone(ctx context.Context, apiVersion, kind, ns, name string) error {
	ctx, cancel := context.WithTimeout(ctx, e.timeout())
	defer cancel()
	t := time.NewTicker(e.poll())
	defer t.Stop()
	for {
		if _, found, err := e.Cluster.Get(ctx, apiVersion, kind, ns, name); err == nil && !found {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("provision: waiting for %s %s/%s to go: %w", kind, ns, name, ctx.Err())
		case <-t.C:
		}
	}
}
