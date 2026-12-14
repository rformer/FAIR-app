package provision

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"
	"k8s.io/client-go/tools/portforward"
	"k8s.io/client-go/tools/remotecommand"
	"k8s.io/client-go/transport/spdy"

	"github.com/rformer/fair-app/internal/credentials"
	"github.com/rformer/fair-app/internal/installer"
	"github.com/rformer/fair-app/internal/preflight"
	"github.com/rformer/fair-app/internal/scanner/checks"
)

// FieldManager is fairctl's server-side apply field manager.
const FieldManager = "fairctl"

// Cluster is the write access provisioning needs (design §3.4 steps 4 to 7):
// Kube implements it over the administrator's kubeconfig; tests use a
// fake. It is also T-12's ConfigMaps (the step ConfigMap), T-17's Secrets
// (credentials.Stores) and T-14's ProbeCluster (the network probe).
type Cluster interface {
	installer.ConfigMaps
	credentials.Secrets
	preflight.ProbeCluster
	// Apply creates or updates objects by server-side apply (FieldManager).
	Apply(ctx context.Context, objs []map[string]any) error
	// Get reads an object, or found false.
	Get(ctx context.Context, apiVersion, kind, namespace, name string) (obj map[string]any, found bool, err error)
	// ReadFile reads a file of a running pod's container (exec cat), at
	// most limit bytes.
	ReadFile(ctx context.Context, namespace, pod, container, path string, limit int) ([]byte, error)
	// Forward forwards a local port on 127.0.0.1 to port of a ready pod
	// behind the Service; it returns host:port and the function stopping it.
	Forward(ctx context.Context, namespace, service string, port int) (addr string, stop func(), err error)
	// ForwardPod forwards a local port on 127.0.0.1 to port of a running
	// pod, ready or not (a sealed OpenBao server is not ready).
	ForwardPod(ctx context.Context, namespace, pod string, port int) (addr string, stop func(), err error)
	// IssuerKeys returns the cluster's service-account token issuer and
	// its public keys (the JWKS of /openid/v1/jwks).
	IssuerKeys(ctx context.Context) (issuer string, jwks []byte, err error)
	// ServiceAccountToken requests a token for a ServiceAccount
	// (TokenRequest) with one audience, valid for ttl; it is never
	// written anywhere.
	ServiceAccountToken(ctx context.Context, namespace, name, audience string, ttl time.Duration) (string, error)
	// Pods names the running pods a label selector matches.
	Pods(ctx context.Context, namespace, selector string) ([]string, error)
}

// The attestations the cluster carries (design §3.6; F-015's checks read
// them): node FIPS mode by label, a storage class's encryption by
// annotation, each with the reason beside it.
const (
	LabelFIPS            = checks.LabelFIPS
	AnnotationEncrypted  = checks.AnnotationEncrypted
	AnnotationAttestedBy = "fair-platform.io/attestation-reason"
)

// AttestNodeFIPS labels every node fair-platform.io/fips=attested
// (installrun.ClusterAttester; the decisions' node_fips attest).
func (k *Kube) AttestNodeFIPS(ctx context.Context, reason string) error {
	nodes, err := k.cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	for _, n := range nodes.Items {
		p, err := attestPatch(map[string]string{LabelFIPS: "attested"}, reason)
		if err != nil {
			return err
		}
		if _, err := k.cs.CoreV1().Nodes().Patch(ctx, n.Name, types.MergePatchType, p, metav1.PatchOptions{FieldManager: FieldManager}); err != nil {
			return fmt.Errorf("provision: attesting node %s: %w", n.Name, err)
		}
	}
	return nil
}

// AttestStorageClass annotates a storage class as encrypted at rest
// (installrun.ClusterAttester; the decisions' storage_encryption).
func (k *Kube) AttestStorageClass(ctx context.Context, class, reason string) error {
	p, err := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": map[string]string{AnnotationEncrypted: "true", AnnotationAttestedBy: reason}}})
	if err != nil {
		return err
	}
	if _, err := k.cs.StorageV1().StorageClasses().Patch(ctx, class, types.MergePatchType, p, metav1.PatchOptions{FieldManager: FieldManager}); err != nil {
		return fmt.Errorf("provision: attesting storage class %s: %w", class, err)
	}
	return nil
}

func attestPatch(labels map[string]string, reason string) ([]byte, error) {
	return json.Marshal(map[string]any{"metadata": map[string]any{"labels": labels, "annotations": map[string]string{AnnotationAttestedBy: reason}}})
}

// Pods implements Cluster.
func (k *Kube) Pods(ctx context.Context, namespace, selector string) ([]string, error) {
	l, err := k.cs.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: selector})
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range l.Items {
		if p.Status.Phase == corev1.PodRunning {
			out = append(out, p.Name)
		}
	}
	return out, nil
}

// Kube is Cluster over client-go (linked into fairctl only: ADR-019,
// TestSDKLinkedOnlyIntoTools).
type Kube struct {
	cs     kubernetes.Interface
	dyn    dynamic.Interface
	mapper meta.RESTMapper
	cfg    *rest.Config // nil in tests: no exec, no port-forward
}

// NewKube returns a Kube for a REST configuration (fairctl builds it from
// the administrator's kubeconfig with the Helm SDK's client getter).
func NewKube(cfg *rest.Config) (*Kube, error) {
	if cfg == nil {
		return nil, errors.New("provision: no Kubernetes configuration")
	}
	if cfg.Insecure || strings.HasPrefix(cfg.Host, "http://") {
		return nil, errors.New("provision: the Kubernetes API is reached over verified TLS only")
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	m := restmapper.NewDeferredDiscoveryRESTMapper(memory.NewMemCacheClient(cs.Discovery()))
	return &Kube{cs: cs, dyn: dyn, mapper: m, cfg: cfg}, nil
}

// GetConfigMap implements installer.ConfigMaps.
func (k *Kube) GetConfigMap(ctx context.Context, namespace, name string) (map[string]string, bool, error) {
	cm, err := k.cs.CoreV1().ConfigMaps(namespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return cm.Data, true, nil
}

// ApplyConfigMap implements installer.ConfigMaps: created, or its labels
// and data replaced.
func (k *Kube) ApplyConfigMap(ctx context.Context, namespace, name string, labels, data map[string]string) error {
	c := k.cs.CoreV1().ConfigMaps(namespace)
	cm, err := c.Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = c.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: maps.Clone(labels)}, Data: maps.Clone(data)}, metav1.CreateOptions{FieldManager: FieldManager})
		if apierrors.IsNotFound(err) {
			if _, nerr := k.cs.CoreV1().Namespaces().Get(ctx, namespace, metav1.GetOptions{}); apierrors.IsNotFound(nerr) {
				return fmt.Errorf("%w: %s", installer.ErrNoNamespace, namespace)
			}
		}
		return err
	}
	if err != nil {
		return err
	}
	if cm.Labels == nil {
		cm.Labels = map[string]string{}
	}
	maps.Copy(cm.Labels, labels)
	cm.Data = maps.Clone(data)
	_, err = c.Update(ctx, cm, metav1.UpdateOptions{FieldManager: FieldManager})
	return err
}

// GetSecret implements credentials.Secrets.
func (k *Kube) GetSecret(ctx context.Context, namespace, name string) (credentials.Secret, bool, error) {
	s, err := k.cs.CoreV1().Secrets(namespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return credentials.Secret{}, false, nil
	}
	if err != nil {
		return credentials.Secret{}, false, err
	}
	return credentials.Secret{Namespace: s.Namespace, Name: s.Name, Type: string(s.Type), Labels: s.Labels, Data: s.Data}, true, nil
}

// CreateSecret implements credentials.Secrets: never a replacement.
func (k *Kube) CreateSecret(ctx context.Context, s credentials.Secret) error {
	_, err := k.cs.CoreV1().Secrets(s.Namespace).Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: s.Name, Namespace: s.Namespace, Labels: maps.Clone(s.Labels)},
		Type:       corev1.SecretType(s.Type), Data: s.Data, Immutable: nil,
	}, metav1.CreateOptions{FieldManager: FieldManager})
	if apierrors.IsAlreadyExists(err) {
		return credentials.ErrExists
	}
	return err
}

// DeleteSecret implements credentials.Secrets.
func (k *Kube) DeleteSecret(ctx context.Context, namespace, name string) error {
	err := k.cs.CoreV1().Secrets(namespace).Delete(ctx, name, metav1.DeleteOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// kindGroups are the API groups of the kinds fairctl names by kind alone
// (Delete; the probe).
var kindGroups = map[string]string{
	"Namespace": "", "Pod": "", "ConfigMap": "", "Secret": "", "Service": "", "ServiceAccount": "",
	"NetworkPolicy": "networking.k8s.io", "Job": "batch", "Deployment": "apps", "StatefulSet": "apps",
	"Role": "rbac.authorization.k8s.io", "RoleBinding": "rbac.authorization.k8s.io",
	"ClusterRole": "rbac.authorization.k8s.io", "ClusterRoleBinding": "rbac.authorization.k8s.io",
	"MutatingWebhookConfiguration": "admissionregistration.k8s.io", "ValidatingWebhookConfiguration": "admissionregistration.k8s.io",
	"CustomResourceDefinition": "apiextensions.k8s.io", "Cluster": "postgresql.cnpg.io",
	"CronJob": "batch", "PersistentVolumeClaim": "",
}

func (k *Kube) resource(gvk schema.GroupVersionKind, namespace string) (dynamic.ResourceInterface, error) {
	m, err := k.mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
	if err != nil {
		// A CustomResourceDefinition applied in this run: discovery is
		// cached; reset it once.
		if r, ok := k.mapper.(meta.ResettableRESTMapper); ok {
			r.Reset()
			m, err = k.mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
		}
		if err != nil {
			return nil, fmt.Errorf("provision: %s: %w", gvk.Kind, err)
		}
	}
	if m.Scope.Name() == meta.RESTScopeNameNamespace {
		if namespace == "" {
			return nil, fmt.Errorf("provision: %s needs a namespace", gvk.Kind)
		}
		return k.dyn.Resource(m.Resource).Namespace(namespace), nil
	}
	return k.dyn.Resource(m.Resource), nil
}

func gvkOf(obj map[string]any) (schema.GroupVersionKind, string, string, error) {
	u := unstructured.Unstructured{Object: obj}
	gvk := u.GroupVersionKind()
	if gvk.Kind == "" || gvk.Version == "" || u.GetName() == "" {
		return gvk, "", "", errors.New("provision: an object without apiVersion, kind or name")
	}
	return gvk, u.GetNamespace(), u.GetName(), nil
}

// Create implements preflight.ProbeCluster: the object must not exist.
func (k *Kube) Create(ctx context.Context, obj map[string]any) error {
	gvk, ns, _, err := gvkOf(obj)
	if err != nil {
		return err
	}
	r, err := k.resource(gvk, ns)
	if err != nil {
		return err
	}
	_, err = r.Create(ctx, &unstructured.Unstructured{Object: obj}, metav1.CreateOptions{FieldManager: FieldManager})
	return err
}

// Apply implements Cluster.
func (k *Kube) Apply(ctx context.Context, objs []map[string]any) error {
	for _, obj := range objs {
		gvk, ns, name, err := gvkOf(obj)
		if err != nil {
			return err
		}
		r, err := k.resource(gvk, ns)
		if err != nil {
			return err
		}
		if _, err := r.Apply(ctx, name, &unstructured.Unstructured{Object: obj}, metav1.ApplyOptions{FieldManager: FieldManager, Force: true}); err != nil {
			return fmt.Errorf("provision: applying %s %s/%s: %w", gvk.Kind, ns, name, err)
		}
	}
	return nil
}

// Get implements Cluster.
func (k *Kube) Get(ctx context.Context, apiVersion, kind, namespace, name string) (map[string]any, bool, error) {
	gv, err := schema.ParseGroupVersion(apiVersion)
	if err != nil {
		return nil, false, err
	}
	r, err := k.resource(gv.WithKind(kind), namespace)
	if err != nil {
		return nil, false, err
	}
	u, err := r.Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return u.Object, true, nil
}

// Delete implements preflight.ProbeCluster and Cluster: a missing object is
// not an error; dependents go in the background.
func (k *Kube) Delete(ctx context.Context, kind, namespace, name string) error {
	g, ok := kindGroups[kind]
	if !ok {
		return fmt.Errorf("provision: cannot delete a %s", kind)
	}
	m, err := k.mapper.RESTMapping(schema.GroupKind{Group: g, Kind: kind})
	if err != nil {
		return err
	}
	var r dynamic.ResourceInterface = k.dyn.Resource(m.Resource)
	if m.Scope.Name() == meta.RESTScopeNameNamespace {
		r = k.dyn.Resource(m.Resource).Namespace(namespace)
	}
	bg := metav1.DeletePropagationBackground
	err = r.Delete(ctx, name, metav1.DeleteOptions{PropagationPolicy: &bg})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// Pod implements preflight.ProbeCluster.
func (k *Kube) Pod(ctx context.Context, namespace, name string) (preflight.PodState, error) {
	p, err := k.cs.CoreV1().Pods(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return preflight.PodState{}, err
	}
	return preflight.PodState{Phase: string(p.Status.Phase), IP: p.Status.PodIP}, nil
}

// Exec runs a command in a container and returns its standard output (at
// most limit bytes) and exit status; err is set only when the command
// could not be run or did not end with a status. Standard error is kept
// out of the result and the logs.
func (k *Kube) Exec(ctx context.Context, namespace, pod, container string, command []string, limit int) ([]byte, int, error) {
	if k.cfg == nil {
		return nil, 0, errors.New("provision: no exec without a REST configuration")
	}
	req := k.cs.CoreV1().RESTClient().Post().Resource("pods").Namespace(namespace).Name(pod).SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{Container: container, Command: command, Stdout: true, Stderr: true}, scheme.ParameterCodec)
	ex, err := remotecommand.NewSPDYExecutor(k.cfg, http.MethodPost, req.URL())
	if err != nil {
		return nil, 0, err
	}
	out := &limitWriter{n: limit}
	err = ex.StreamWithContext(ctx, remotecommand.StreamOptions{Stdout: out, Stderr: io.Discard})
	var exit interface{ ExitStatus() int }
	switch {
	case err == nil:
		return out.b.Bytes(), 0, nil
	case errors.As(err, &exit):
		return out.b.Bytes(), exit.ExitStatus(), nil
	default:
		return nil, 0, fmt.Errorf("provision: running %s in %s/%s: %w", command[0], namespace, pod, err)
	}
}

// limitWriter keeps at most n bytes and fails past them.
type limitWriter struct {
	b bytes.Buffer
	n int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if l.b.Len()+len(p) > l.n {
		return 0, errors.New("provision: the file is larger than allowed")
	}
	return l.b.Write(p)
}

// ReadFile implements Cluster (exec of cat in the container; nothing is
// written to the output or logs).
func (k *Kube) ReadFile(ctx context.Context, namespace, pod, container, path string, limit int) ([]byte, error) {
	if k.cfg == nil {
		return nil, errors.New("provision: no exec without a REST configuration")
	}
	req := k.cs.CoreV1().RESTClient().Post().Resource("pods").Namespace(namespace).Name(pod).SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{Container: container, Command: []string{"cat", path}, Stdout: true, Stderr: true}, scheme.ParameterCodec)
	ex, err := remotecommand.NewSPDYExecutor(k.cfg, http.MethodPost, req.URL())
	if err != nil {
		return nil, err
	}
	out := &limitWriter{n: limit}
	var errOut limitWriter
	errOut.n = 4096
	if err := ex.StreamWithContext(ctx, remotecommand.StreamOptions{Stdout: out, Stderr: &errOut}); err != nil {
		return nil, fmt.Errorf("provision: reading %s in %s/%s: %w (%s)", path, namespace, pod, err, strings.TrimSpace(errOut.b.String()))
	}
	return out.b.Bytes(), nil
}

// Forward implements Cluster.
func (k *Kube) Forward(ctx context.Context, namespace, service string, port int) (string, func(), error) {
	if k.cfg == nil {
		return "", nil, errors.New("provision: no port-forward without a REST configuration")
	}
	svc, err := k.cs.CoreV1().Services(namespace).Get(ctx, service, metav1.GetOptions{})
	if err != nil {
		return "", nil, err
	}
	target, named := port, ""
	for _, p := range svc.Spec.Ports {
		if int(p.Port) != port {
			continue
		}
		if p.TargetPort.IntValue() > 0 {
			target = p.TargetPort.IntValue()
		} else if p.TargetPort.StrVal != "" {
			named = p.TargetPort.StrVal // a container port's name, resolved in the pod
		}
	}
	sel := metav1.FormatLabelSelector(&metav1.LabelSelector{MatchLabels: svc.Spec.Selector})
	resolve := func(ctx context.Context) (string, int, error) {
		return k.servicePod(ctx, namespace, service, sel, named, target)
	}
	if _, _, err := resolve(ctx); err != nil {
		return "", nil, err
	}
	return k.forward(ctx, namespace, resolve)
}

// servicePod picks a ready pod behind a Service and the container port.
func (k *Kube) servicePod(ctx context.Context, namespace, service, sel, named string, target int) (string, int, error) {
	pods, err := k.cs.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: sel})
	if err != nil {
		return "", 0, err
	}
	for _, p := range pods.Items {
		if p.Status.Phase != corev1.PodRunning || !ready(p) {
			continue
		}
		if named != "" {
			found := false
			for _, c := range p.Spec.Containers {
				for _, cp := range c.Ports {
					if cp.Name == named {
						target, found = int(cp.ContainerPort), true
					}
				}
			}
			if !found {
				return "", 0, fmt.Errorf("provision: %s/%s: pod %s has no port named %s", namespace, service, p.Name, named)
			}
		}
		return p.Name, target, nil
	}
	return "", 0, fmt.Errorf("provision: no ready pod behind %s/%s", namespace, service)
}

// ForwardPod implements Cluster.
func (k *Kube) ForwardPod(ctx context.Context, namespace, pod string, port int) (string, func(), error) {
	if k.cfg == nil {
		return "", nil, errors.New("provision: no port-forward without a REST configuration")
	}
	return k.forward(ctx, namespace, func(context.Context) (string, int, error) { return pod, port, nil })
}

// forward listens on a local port and carries each connection over a
// port-forward to the pod resolve names. A port-forward ends when one of
// its streams fails (client-go), and a long restore opens many
// connections: a connection that finds it ended starts a new one, to a
// pod resolved again, so one failure does not take every later
// connection with it.
func (k *Kube) forward(ctx context.Context, namespace string, resolve func(context.Context) (string, int, error)) (string, func(), error) {
	f := &forwarder{k: k, namespace: namespace, resolve: resolve}
	if _, err := f.current(ctx); err != nil {
		return "", nil, err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		f.close()
		return "", nil, err
	}
	fctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(fctx, c)
		}
	}()
	stop := func() {
		cancel()
		_ = ln.Close()
		f.close()
	}
	return ln.Addr().String(), stop, nil
}

// forwarder holds the live port-forward behind a local listener.
type forwarder struct {
	k         *Kube
	namespace string
	resolve   func(context.Context) (string, int, error)
	mu        sync.Mutex
	addr      string
	done      <-chan struct{}
	stop      func()
}

// current returns the live port-forward's address, starting one when
// there is none or it has ended.
func (f *forwarder) current(ctx context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.done != nil {
		select {
		case <-f.done:
		default:
			return f.addr, nil
		}
		f.stop()
	}
	pod, target, err := f.resolve(ctx)
	if err != nil {
		return "", err
	}
	addr, done, stop, err := f.k.forwardOnce(ctx, f.namespace, pod, target)
	if err != nil {
		return "", err
	}
	f.addr, f.done, f.stop = addr, done, stop
	return addr, nil
}

// restart ends the port-forward at addr (if it is still the current one).
func (f *forwarder) restart(addr string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.addr == addr && f.stop != nil {
		f.stop()
		f.done, f.stop = nil, nil
	}
}

func (f *forwarder) close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stop != nil {
		f.stop()
		f.done, f.stop = nil, nil
	}
}

func (f *forwarder) serve(ctx context.Context, c net.Conn) {
	defer func() { _ = c.Close() }()
	var up net.Conn
	for attempt := 0; attempt < 3 && up == nil; attempt++ {
		addr, err := f.current(ctx)
		if err != nil {
			time.Sleep(time.Second)
			continue
		}
		var d net.Dialer
		if up, err = d.DialContext(ctx, "tcp", addr); err != nil {
			up = nil
			f.restart(addr)
		}
	}
	if up == nil {
		return
	}
	defer func() { _ = up.Close() }()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); closeWrite(up); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); closeWrite(c); done <- struct{}{} }()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if t, ok := c.(*net.TCPConn); ok {
		_ = t.CloseWrite()
	}
}

// forwardOnce starts one port-forward to a pod; done is closed when it ends.
func (k *Kube) forwardOnce(ctx context.Context, namespace, pod string, target int) (string, <-chan struct{}, func(), error) {
	rt, upgrader, err := spdy.RoundTripperFor(k.cfg)
	if err != nil {
		return "", nil, nil, err
	}
	u := k.cs.CoreV1().RESTClient().Post().Resource("pods").Namespace(namespace).Name(pod).SubResource("portforward").URL()
	dialer := spdy.NewDialer(upgrader, &http.Client{Transport: rt}, http.MethodPost, &url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path})
	fctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	readyCh := make(chan struct{})
	pf, err := portforward.NewOnAddressesWithContext(fctx, dialer, []string{"127.0.0.1"}, []string{"0:" + strconv.Itoa(target)}, readyCh, io.Discard, io.Discard)
	if err != nil {
		cancel()
		return "", nil, nil, err
	}
	errCh := make(chan error, 1)
	done := make(chan struct{})
	go func() { errCh <- pf.ForwardPorts(); close(done) }()
	select {
	case <-readyCh:
	case err := <-errCh:
		cancel()
		return "", nil, nil, fmt.Errorf("provision: forwarding to %s/%s: %w", namespace, pod, err)
	case <-time.After(30 * time.Second):
		cancel()
		return "", nil, nil, fmt.Errorf("provision: forwarding to %s/%s timed out", namespace, pod)
	}
	ports, err := pf.GetPorts()
	if err != nil || len(ports) != 1 {
		cancel()
		return "", nil, nil, fmt.Errorf("provision: forwarding to %s/%s: no local port: %w", namespace, pod, err)
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(int(ports[0].Local))), done, cancel, nil
}

func ready(p corev1.Pod) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// ServiceAccountToken implements Cluster.
func (k *Kube) ServiceAccountToken(ctx context.Context, namespace, name, audience string, ttl time.Duration) (string, error) {
	secs := int64(ttl / time.Second)
	tr, err := k.cs.CoreV1().ServiceAccounts(namespace).CreateToken(ctx, name, &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{Audiences: []string{audience}, ExpirationSeconds: &secs}}, metav1.CreateOptions{})
	if err != nil {
		return "", fmt.Errorf("provision: a token for ServiceAccount %s/%s: %w", namespace, name, err)
	}
	if tr.Status.Token == "" {
		return "", fmt.Errorf("provision: no token for ServiceAccount %s/%s", namespace, name)
	}
	return tr.Status.Token, nil
}

// IssuerKeys implements Cluster.
func (k *Kube) IssuerKeys(ctx context.Context) (string, []byte, error) {
	rc := k.cs.Discovery().RESTClient()
	if rc == nil {
		return "", nil, errors.New("provision: no discovery client")
	}
	b, err := rc.Get().AbsPath("/.well-known/openid-configuration").DoRaw(ctx)
	if err != nil {
		return "", nil, fmt.Errorf("provision: the service-account issuer's discovery document: %w", err)
	}
	issuer, err := issuerOf(b)
	if err != nil {
		return "", nil, err
	}
	jwks, err := rc.Get().AbsPath("/openid/v1/jwks").DoRaw(ctx)
	if err != nil {
		return "", nil, fmt.Errorf("provision: the service-account issuer's keys: %w", err)
	}
	return issuer, jwks, nil
}
