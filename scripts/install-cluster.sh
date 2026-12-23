#!/usr/bin/env bash
# F-014 T-33 (F-014-AC-06; design §3.17, D-OQ7): the install matrix's
# non-kind clusters, on a CI runner (Linux, sudo; never a workstation's own
# cluster). Test infrastructure only.
#
#   scripts/install-cluster.sh rke2 up DIR         RKE2 (CIS profile; its binaries are
#                                                  FIPS builds) on this host
#   scripts/install-cluster.sh microshift up DIR   MicroShift (OKD payload) in a
#                                                  privileged bootc container (podman)
#   scripts/install-cluster.sh rke2|microshift down DIR
#
# `up` writes DIR/kubeconfig and DIR/env, the parameters TestInstallKind and
# TestSTRIDEF014NoEgress read for an existing cluster (cmd/fairctl
# matrix_test.go): source it with `set -a; . DIR/env; set +a`. The cluster
# pulls the release's images over HTTP from a registry at this host's
# address, port 5000, which the test starts.
set -euo pipefail

RKE2_VERSION=v1.36.7+rke2r1
RKE2_SHA256=0248a218604ad73efc65fe76563abc80e4dde4283164a3e20d2af5a78b363bbf
MICROSHIFT_IMAGE=ghcr.io/microshift-io/microshift:5.0.0_202610291612.p0_g0f0de241c_5.0.0_okd_scos.7@sha256:890c406f989388d744620cafc48ed184e2b5c3236608be08b80325ae6a8c2dfa
LOCAL_PATH_IMAGE=rancher/local-path-provisioner:v0.0.32@sha256:9289da488b07912cb4128eb96928a331a5f3e60c28c5cfc5790f354a4ad0cc68
HELPER_IMAGE=busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
REGISTRY_PORT=5000
MS=fair-microshift

kind=${1:-}
action=${2:-}
dir=${3:-}
if [ -z "$kind" ] || [ -z "$action" ] || [ -z "$dir" ]; then
  echo "usage: $0 rke2|microshift up|down DIR" >&2
  exit 2
fi
mkdir -p "$dir"

# This host's address on its default route, and that interface's subnet.
host=$(ip -4 route get 1.1.1.1 | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
dev=$(ip -4 route get 1.1.1.1 | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}')
hostnet=$(ip -4 -o addr show dev "$dev" | awk '{print $4}' | head -n1)
hostnet=$(python3 -c 'import ipaddress, sys; print(ipaddress.ip_network(sys.argv[1], strict=False))' "$hostnet")

wait_for() { # seconds command...
  local n=$1
  shift
  for _ in $(seq 1 "$n"); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  echo "timed out: $*" >&2
  return 1
}

write_env() { # api-server-address storage-class pod-cidr service-cidr distribution
  cat >"$dir/env" <<ENV
FAIR_INSTALL_CLUSTER=existing
FAIR_INSTALL_DISTRIBUTION=$5
FAIR_INSTALL_KUBECONFIG=$dir/kubeconfig
FAIR_INSTALL_REGISTRY=$host:$REGISTRY_PORT
FAIR_INSTALL_API_SERVER_CIDR=$1/32
FAIR_INSTALL_STORAGE_CLASS=$2
FAIR_INSTALL_HOST_ADDRESS=$host
FAIR_INSTALL_POD_CIDR=$3
FAIR_INSTALL_INTERNAL_CIDRS=$hostnet,$3,$4
ENV
}

rke2_up() {
  local tgz=$dir/rke2.linux-amd64.tar.gz
  curl -fsSL -o "$tgz" "https://github.com/rancher/rke2/releases/download/${RKE2_VERSION//+/%2B}/rke2.linux-amd64.tar.gz"
  echo "$RKE2_SHA256  $tgz" | sha256sum -c -
  sudo tar xzf "$tgz" -C /usr/local
  # The CIS profile's host requirements: its kernel parameters and the etcd user.
  sudo cp /usr/local/share/rke2/rke2-cis-sysctl.conf /etc/sysctl.d/60-rke2-cis.conf
  sudo systemctl restart systemd-sysctl
  id etcd >/dev/null 2>&1 || sudo useradd -r -c "etcd user" -s /sbin/nologin -M -U etcd
  sudo mkdir -p /etc/rancher/rke2
  sudo tee /etc/rancher/rke2/config.yaml >/dev/null <<CFG
profile: cis
write-kubeconfig-mode: "0600"
node-ip: $host
disable: [rke2-ingress-nginx]
CFG
  sudo tee /etc/rancher/rke2/registries.yaml >/dev/null <<REG
mirrors:
  "$host:$REGISTRY_PORT":
    endpoint: ["http://$host:$REGISTRY_PORT"]
REG
  sudo systemctl daemon-reload
  sudo systemctl enable --now rke2-server.service
  wait_for 600 sudo test -f /etc/rancher/rke2/rke2.yaml
  sudo install -m 0600 -o "$(id -u)" -g "$(id -g)" /etc/rancher/rke2/rke2.yaml "$dir/kubeconfig"
  export KUBECONFIG=$dir/kubeconfig
  wait_for 600 kubectl get --raw /readyz
  kubectl wait --for=condition=Ready node --all --timeout=600s
  # A local volume class (RKE2 has none), in kube-system: the CIS profile's
  # Pod Security admission exempts it, and the helper pods mount host paths.
  kubectl apply -f - <<YAML
apiVersion: v1
kind: ServiceAccount
metadata: { name: local-path-provisioner, namespace: kube-system }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: local-path-provisioner }
rules:
  - { apiGroups: [""], resources: [nodes, persistentvolumeclaims, configmaps, pods, pods/log], verbs: [get, list, watch] }
  - { apiGroups: [""], resources: [pods], verbs: [create, patch, update, delete] }
  - { apiGroups: [""], resources: [persistentvolumes], verbs: [get, list, watch, create, patch, update, delete] }
  - { apiGroups: [""], resources: [events], verbs: [create, patch] }
  - { apiGroups: [storage.k8s.io], resources: [storageclasses], verbs: [get, list, watch] }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: local-path-provisioner }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: local-path-provisioner }
subjects: [{ kind: ServiceAccount, name: local-path-provisioner, namespace: kube-system }]
---
apiVersion: v1
kind: ConfigMap
metadata: { name: local-path-config, namespace: kube-system }
data:
  config.json: '{"nodePathMap": [{"node": "DEFAULT_PATH_FOR_NON_LISTED_NODES", "paths": ["/opt/local-path-provisioner"]}]}'
  setup: |-
    #!/bin/sh
    set -eu
    mkdir -m 0777 -p "\$VOL_DIR"
  teardown: |-
    #!/bin/sh
    set -eu
    rm -rf "\$VOL_DIR"
  helperPod.yaml: |-
    apiVersion: v1
    kind: Pod
    metadata: { name: helper-pod }
    spec:
      containers:
        - name: helper-pod
          image: $HELPER_IMAGE
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: local-path-provisioner, namespace: kube-system }
spec:
  replicas: 1
  selector: { matchLabels: { app: local-path-provisioner } }
  template:
    metadata: { labels: { app: local-path-provisioner } }
    spec:
      serviceAccountName: local-path-provisioner
      containers:
        - name: local-path-provisioner
          image: $LOCAL_PATH_IMAGE
          command: [local-path-provisioner, start, --config, /etc/config/config.json]
          env:
            - { name: POD_NAMESPACE, valueFrom: { fieldRef: { fieldPath: metadata.namespace } } }
            - { name: CONFIG_MOUNT_PATH, value: /etc/config/ }
          volumeMounts: [{ name: config, mountPath: /etc/config/ }]
      volumes: [{ name: config, configMap: { name: local-path-config } }]
---
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: local-path
  annotations: { storageclass.kubernetes.io/is-default-class: "true" }
provisioner: rancher.io/local-path
volumeBindingMode: WaitForFirstConsumer
reclaimPolicy: Delete
YAML
  kubectl -n kube-system rollout status deployment/local-path-provisioner --timeout=300s
  write_env "$host" local-path 10.42.0.0/16 10.43.0.0/16 rke2
}

rke2_down() {
  if [ -x /usr/local/bin/rke2-killall.sh ]; then sudo /usr/local/bin/rke2-killall.sh || true; fi
  if [ -x /usr/local/bin/rke2-uninstall.sh ]; then sudo /usr/local/bin/rke2-uninstall.sh || true; fi
}

microshift_up() {
  # TopoLVM's volume group on a loop device (MicroShift's volume class).
  sudo truncate --size=40G /var/lib/fair-microshift-lvm.img
  local loopdev
  loopdev=$(sudo losetup --find --show --nooverlap /var/lib/fair-microshift-lvm.img)
  sudo vgcreate -f -y myvg1 "$loopdev"
  sudo modprobe openvswitch || true
  sudo podman pull "$MICROSHIFT_IMAGE"
  sudo podman network exists "$MS" || sudo podman network create "$MS"
  sudo podman create --privileged --ulimit nofile=524288:524288 --tty -v /dev:/dev --tmpfs /var/lib/containers \
    --network "$MS" -p 6443:6443 --name "$MS" --hostname "$MS" "$MICROSHIFT_IMAGE"
  sudo podman start "$MS"
  wait_for 120 sudo podman exec "$MS" systemctl is-active -q dbus.service
  # The release's registry, over HTTP.
  sudo podman exec -i "$MS" sh -c "cat > /etc/containers/registries.conf.d/99-fair.conf" <<REG
[[registry]]
location = "$host:$REGISTRY_PORT"
insecure = true
REG
  sudo podman exec "$MS" systemctl restart crio
  wait_for 900 sudo podman exec "$MS" test -f /var/lib/microshift/resources/kubeadmin/kubeconfig
  sudo podman exec "$MS" cat /var/lib/microshift/resources/kubeadmin/kubeconfig >"$dir/kubeconfig"
  chmod 0600 "$dir/kubeconfig"
  export KUBECONFIG=$dir/kubeconfig
  wait_for 900 kubectl get --raw /readyz
  # The node object appears a little after readyz; waiting on none fails at once.
  wait_for 900 sh -c 'test -n "$(kubectl get nodes -o name)"'
  kubectl wait --for=condition=Ready node --all --timeout=900s
  local node
  node=$(sudo podman inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$MS")
  write_env "$node" topolvm-provisioner 10.42.0.0/16 10.43.0.0/16 openshift
}

microshift_down() {
  sudo podman rm -f "$MS" >/dev/null 2>&1 || true
  sudo vgremove -f -y myvg1 >/dev/null 2>&1 || true
  for d in $(sudo losetup -j /var/lib/fair-microshift-lvm.img | cut -d: -f1); do sudo losetup -d "$d" || true; done
  sudo rm -f /var/lib/fair-microshift-lvm.img
}

case "$kind $action" in
"rke2 up") rke2_up ;;
"rke2 down") rke2_down ;;
"microshift up") microshift_up ;;
"microshift down") microshift_down ;;
*)
  echo "usage: $0 rke2|microshift up|down DIR" >&2
  exit 2
  ;;
esac
