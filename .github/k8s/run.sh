#!/usr/bin/env bash
# Runs deploy/kubernetes/verify-cluster.sh on a two-node kind cluster on a
# disposable GitHub-hosted runner (.github/workflows/k8s-verify.yml), with the
# base resources unchanged (analysis 6 GiB, two concurrent scans, 2048 MB
# workers), then the manual memory check from docs/KUBERNETES.md: two
# concurrent inert scans and the analysis container's memory.peak.
#
#   .github/k8s/run.sh CNI STORAGE
#     CNI      calico | cilium
#     STORAGE  local-path (kind's default class) | csi-hostpath (CSI driver)
#
# Inputs are generated inert files only. Test keys, tokens and certificates live
# in $RUNNER_TEMP/k8s-secrets and are never uploaded; only text evidence is
# written to $RUNNER_TEMP/k8s-evidence. Every download is pinned by version and
# checked against a SHA-256 or a commit.
set -euo pipefail
cni="${1:?CNI}" storage="${2:?STORAGE}"
case "$cni" in calico|cilium) ;; *) echo "unknown CNI $cni" >&2; exit 2 ;; esac
case "$storage" in local-path|csi-hostpath) ;; *) echo "unknown storage $storage" >&2; exit 2 ;; esac

repo="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="${RUNNER_TEMP:?}"
ev="$tmp/k8s-evidence" sec="$tmp/k8s-secrets" dl="$tmp/k8s-downloads" ov="$tmp/k8s-overlay"
mkdir -p "$ev" "$dl" "$ov"
(umask 077 && mkdir -p "$sec")
cluster=aegis ctx=kind-aegis ns=aegis-verify cns=aegis-verify-control
intel_ip=10.96.123.45 server_name=aegis.test
k() { kubectl --context "$ctx" "$@"; }
log() { echo "== $*"; }

KIND_VERSION=v0.33.0
KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
CALICO_VERSION=v3.33.1
CALICO_SHA256=3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495
CILIUM_VERSION=1.20.5
CILIUM_CHART_SHA256=0c7592eb75179ecf46dd3ec22145916f0164c4401214ea15afb5b230b1d11a21
HOSTPATH_COMMIT=6fab18ae4fc4f486193b618114eeb817d9929242      # csi-driver-host-path v1.19.0
SNAPSHOTTER_COMMIT=9aea5b81a82aa262567bb4345c1caf2510d026dc   # external-snapshotter v8.7.1

fetch() {  # url file sha256
  curl -fsSL --retry 3 -o "$2" "$1"
  echo "$3  $2" | sha256sum -c - >/dev/null
}
clone_at() {  # url commit dir
  git init -q "$3" && git -C "$3" fetch -q --depth 1 "$1" "$2" && git -C "$3" checkout -q FETCH_HEAD
  [ "$(git -C "$3" rev-parse HEAD)" = "$2" ]
}

{
  echo "revision: $(git -C "$repo" rev-parse HEAD)"
  echo "cni: $cni  storage: $storage"
  echo "runner: $(nproc) CPU, $(free -g | awk '/^Mem:/ {print $2}') GiB RAM, $(uname -m)"
  echo "kind $KIND_VERSION, calico $CALICO_VERSION, cilium $CILIUM_VERSION, csi-driver-host-path v1.19.0, external-snapshotter v8.7.1"
} | tee "$ev/00-setup.txt"

log "kind"
fetch "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VERSION/kind-linux-amd64" "$dl/kind" "$KIND_SHA256"
sudo install -m 0755 "$dl/kind" /usr/local/bin/kind

log "images"
docker build -q --target server -t aegis-sentinel:ci "$repo" >/dev/null
docker build -q --target proxy -t aegis-sentinel-proxy:ci "$repo" >/dev/null

log "cluster"
pod_subnet=10.244.0.0/16
[ "$cni" = calico ] && pod_subnet=192.168.0.0/16
cat >"$dl/kind.yaml" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  podSubnet: $pod_subnet
kubeadmConfigPatches:
  - |
    kind: KubeletConfiguration
    podPidsLimit: 512
nodes:
  - role: control-plane
  - role: worker
EOF
kind create cluster --name "$cluster" --config "$dl/kind.yaml" --wait 0s

log "network plugin: $cni"
if [ "$cni" = calico ]; then
  fetch "https://raw.githubusercontent.com/projectcalico/calico/$CALICO_VERSION/manifests/calico.yaml" "$dl/calico.yaml" "$CALICO_SHA256"
  k apply -f "$dl/calico.yaml" >/dev/null
  k -n kube-system rollout status daemonset/calico-node --timeout=10m
  k -n kube-system rollout status deployment/calico-kube-controllers --timeout=10m
else
  fetch "https://helm.cilium.io/cilium-$CILIUM_VERSION.tgz" "$dl/cilium.tgz" "$CILIUM_CHART_SHA256"
  helm --kube-context "$ctx" install cilium "$dl/cilium.tgz" --namespace kube-system \
    --set image.pullPolicy=IfNotPresent --set ipam.mode=kubernetes >/dev/null
  k -n kube-system rollout status daemonset/cilium --timeout=10m
  k -n kube-system rollout status deployment/cilium-operator --timeout=10m
fi
k wait --for=condition=Ready nodes --all --timeout=10m
k -n kube-system rollout status deployment/coredns --timeout=10m

storage_class=standard
if [ "$storage" = csi-hostpath ]; then
  log "storage: csi-driver-host-path"
  clone_at https://github.com/kubernetes-csi/external-snapshotter.git "$SNAPSHOTTER_COMMIT" "$dl/snapshotter"
  clone_at https://github.com/kubernetes-csi/csi-driver-host-path.git "$HOSTPATH_COMMIT" "$dl/hostpath"
  k kustomize "$dl/snapshotter/client/config/crd" | k apply -f - >/dev/null
  k -n kube-system kustomize "$dl/snapshotter/deploy/kubernetes/snapshot-controller" | k apply -f - >/dev/null
  k -n kube-system rollout status deployment/snapshot-controller --timeout=10m
  kubectl config use-context "$ctx" >/dev/null   # deploy.sh uses the current context
  bash "$dl/hostpath/deploy/kubernetes-latest/deploy.sh" >"$ev/csi-deploy.txt" 2>&1
  k apply -f "$dl/hostpath/examples/csi-storageclass.yaml" >/dev/null
  k rollout status statefulset/csi-hostpathplugin --timeout=10m
  storage_class=csi-hostpath-sc
fi

{
  k version
  k get nodes -o wide
  k get storageclass
  k get csidriver -o custom-columns=NAME:.metadata.name,FSGROUP:.spec.fsGroupPolicy
  for n in "$cluster-control-plane" "$cluster-worker"; do
    echo "$n kubelet: $(docker exec "$n" grep -E '^podPidsLimit' /var/lib/kubelet/config.yaml)"
  done
  k get nodes -o custom-columns=NAME:.metadata.name,CPU:.status.allocatable.cpu,MEMORY:.status.allocatable.memory
} >"$ev/01-cluster.txt" 2>&1

log "load images"
kind load docker-image --name "$cluster" aegis-sentinel:ci aegis-sentinel-proxy:ci
image_id() {  # docs/KUBERNETES.md, Verify, step 1
  docker exec "$cluster-worker" crictl inspecti -o json "docker.io/library/$1" | python3 -c \
    'import json,sys; s=json.load(sys.stdin)["status"]; print((s["repoDigests"] or [s["id"]])[0].split("@")[-1])'
}
server_digest="$(image_id aegis-sentinel:ci)" proxy_digest="$(image_id aegis-sentinel-proxy:ci)"
echo "server image $server_digest, proxy image $proxy_digest" | tee -a "$ev/00-setup.txt"

log "test secrets"
token() { python3 -c 'import secrets; print(secrets.token_urlsafe(40))'; }
ca() {  # name
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=aegis test $1 CA" -keyout "$sec/$1-ca.key" -out "$sec/$1-ca.pem" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
}
leaf() {  # ca name dns
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$3" \
    -keyout "$sec/$2.key" -out "$sec/$2.csr" 2>/dev/null
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n' "$3" >"$sec/$2.ext"
  openssl x509 -req -in "$sec/$2.csr" -CA "$sec/$1-ca.pem" -CAkey "$sec/$1-ca.key" -CAcreateserial \
    -days 2 -extfile "$sec/$2.ext" -out "$sec/$2.pem" 2>/dev/null
}
ca api && leaf api api "$server_name"
ca intel && leaf intel intel "aegis-intel.$ns.svc"
token >"$sec/api_token"
token >"$sec/intel_token"
for f in virustotal_api_key openai_api_key sandbox_token smtp_password; do : >"$sec/$f"; done

log "overlay and render"
sc_patch=""
if [ "$storage" = csi-hostpath ]; then
  sc_patch="  - target: {kind: PersistentVolumeClaim}
    patch: |-
      - op: add
        path: /spec/storageClassName
        value: $storage_class"
fi
# kustomize refuses an absolute path for a base or component: relative ones
rel() { python3 -c 'import os,sys; print(os.path.relpath(os.path.realpath(sys.argv[1]), os.path.realpath(sys.argv[2])))' "$1" "$ov"; }
base_rel="$(rel "$repo/deploy/kubernetes/base")" intel_rel="$(rel "$repo/deploy/kubernetes/components/intel")"
cat >"$ov/kustomization.yaml" <<EOF
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: $ns
resources:
  - $base_rel
components:
  - $intel_rel
images:
  - {name: aegis-sentinel, newName: docker.io/library/aegis-sentinel, newTag: ci}
  - {name: aegis-sentinel-proxy, newName: docker.io/library/aegis-sentinel-proxy, newTag: ci}
labels:
  - pairs: {aegis-sentinel.io/verification: disposable}
    includeSelectors: false
    includeTemplates: true
patches:
$sc_patch
  - patch: |-
      apiVersion: v1
      kind: ConfigMap
      metadata: {name: aegis-intel-config}
      data:
        LLM_PROVIDER: none
        VT_UPLOAD_UNKNOWN: "false"
        SMTP_HOST: ""
        ALERT_EMAIL_FROM: ""
        ALERT_EMAIL_TO: ""
  - target: {kind: Service, name: aegis-intel}
    patch: |-
      - op: replace
        path: /spec/clusterIP
        value: $intel_ip
  - patch: |-
      apiVersion: apps/v1
      kind: Deployment
      metadata: {name: aegis-analysis}
      spec:
        template:
          spec:
            containers:
              - name: analysis
                env:
                  - {name: AEGIS_INTEL_URL, value: "https://$intel_ip:9443"}
                  - {name: AEGIS_INTEL_SERVER_NAME, value: aegis-intel.$ns.svc}
EOF
k kustomize "$ov" >"$tmp/aegis.yaml"
python3 "$repo/deploy/kubernetes/check_manifests.py" "$tmp/aegis.yaml" | tee "$ev/02-check-manifests.txt"
# the base resources, unchanged: printed from the render
python3 - "$tmp/aegis.yaml" <<'PY' | tee -a "$ev/02-check-manifests.txt"
import sys, yaml
for d in yaml.safe_load_all(open(sys.argv[1])):
    if not d:
        continue
    if d["kind"] == "ConfigMap" and d["metadata"]["name"].startswith("aegis-analysis-config"):
        keys = ("AEGIS_API_MAX_CONCURRENT_SCANS", "AEGIS_API_SPARE_WORKERS", "WORKER_MEMORY_MB")
        print("analysis config:", {key: d["data"][key] for key in keys})
    if d["kind"] == "Deployment":
        for c in d["spec"]["template"]["spec"]["containers"]:
            print(d["metadata"]["name"], c["name"], c["resources"])
    if d["kind"] == "PersistentVolumeClaim":
        print("claim", d["metadata"]["name"], d["spec"]["accessModes"], d["spec"].get("storageClassName", "(default)"))
PY

log "namespaces, secrets, deploy"
python3 -c 'import sys,yaml; print(yaml.safe_dump(next(d for d in yaml.safe_load_all(open(sys.argv[1])) if d and d["kind"] == "Namespace")))' \
  "$tmp/aegis.yaml" | k apply -f - >/dev/null
k create namespace "$cns" >/dev/null
k label namespace "$ns" "$cns" aegis-sentinel.io/verification=disposable \
  pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
k -n "$ns" create secret generic aegis-api-token --from-file=api_token="$sec/api_token" >/dev/null
k -n "$ns" create secret tls aegis-tls --cert="$sec/api.pem" --key="$sec/api.key" >/dev/null
k -n "$ns" create secret tls aegis-intel-tls --cert="$sec/intel.pem" --key="$sec/intel.key" >/dev/null
k -n "$ns" create configmap aegis-intel-ca --from-file=ca.crt="$sec/intel-ca.pem" >/dev/null
k -n "$ns" create secret generic aegis-intel-token --from-file=intel_token="$sec/intel_token" >/dev/null
k -n "$ns" create secret generic aegis-intel-credentials \
  --from-file=virustotal_api_key="$sec/virustotal_api_key" --from-file=openai_api_key="$sec/openai_api_key" \
  --from-file=sandbox_token="$sec/sandbox_token" --from-file=smtp_password="$sec/smtp_password" >/dev/null
k apply -f "$tmp/aegis.yaml" >/dev/null
started=$SECONDS
k -n "$ns" rollout status deployment/aegis-intel --timeout=15m
k -n "$ns" rollout status deployment/aegis-analysis --timeout=15m
echo "both Deployments ready $((SECONDS - started)) s after apply" | tee "$ev/03-deploy.txt"
{
  k -n "$ns" get pods,pvc -o wide
  k get pv -o custom-columns=NAME:.metadata.name,CLASS:.spec.storageClassName,MODES:.spec.accessModes,CLAIM:.spec.claimRef.name
  echo "analysis Pod resources:"
  k -n "$ns" get pod -l app.kubernetes.io/component=analysis -o jsonpath='{range .items[0].spec.containers[*]}{.name}: {.resources}{"\n"}{end}'
} >>"$ev/03-deploy.txt" 2>&1

log "verify-cluster.sh"
set +e
"$repo/deploy/kubernetes/verify-cluster.sh" --context "$ctx" --namespace "$ns" \
  --token-file "$sec/api_token" --ca-file "$sec/api-ca.pem" \
  --image-digest "$server_digest" --proxy-digest "$proxy_digest" \
  --server-name "$server_name" --control-namespace "$cns" \
  --drift-test --restart-test --yes 2>&1 | tee "$ev/04-verify-cluster.txt"
verify_rc=${PIPESTATUS[0]}
set -e
echo "verify-cluster.sh exit $verify_rc" | tee -a "$ev/04-verify-cluster.txt"
echo "PASS $(grep -c '^PASS' "$ev/04-verify-cluster.txt") FAIL $(grep -c '^FAIL' "$ev/04-verify-cluster.txt") INCONCLUSIVE $(grep -c '^INCONCLUSIVE' "$ev/04-verify-cluster.txt")" \
  | tee -a "$ev/04-verify-cluster.txt"

log "two concurrent scans at the base memory limit"
pod="$(k -n "$ns" get pod -l app.kubernetes.io/component=analysis -o jsonpath='{.items[0].metadata.name}')"
cg() { k -n "$ns" exec "$pod" -c analysis -- python3 -c "print(open('/sys/fs/cgroup/$1').read().strip())" || echo "(unreadable)"; }
port=18443
k -n "$ns" port-forward service/aegis-sentinel "$port:8443" >"$tmp/pf.log" 2>&1 &
pf=$!
trap 'kill $pf 2>/dev/null || true' EXIT
for _ in $(seq 30); do
  curl -s -o /dev/null --cacert "$sec/api-ca.pem" --resolve "$server_name:$port:127.0.0.1" \
    "https://$server_name:$port/health" && break
  sleep 1
done
(umask 077 && printf 'Authorization: Bearer %s\n' "$(cat "$sec/api_token")" >"$sec/auth")
python3 -c 'import sys; open(sys.argv[1], "w").write("inert line of plain text for a memory check\n" * 1100000)' "$tmp/text.txt"
head -c 47185920 /dev/urandom >"$tmp/random.bin"
scan() {  # file out
  curl -s -o "$2" -w '%{http_code} %{time_total}s\n' --max-time 400 --cacert "$sec/api-ca.pem" \
    --resolve "$server_name:$port:127.0.0.1" -H "@$sec/auth" -F "file=@$1" "https://$server_name:$port/scan"
}
summary() { python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); print(r["verdict"], r["scan_status"])' "$1" 2>/dev/null || echo "no JSON"; }
{
  echo "memory.max $(cg memory.max)"
  echo "idle memory.current $(cg memory.current), memory.peak $(cg memory.peak)"
  echo "uploads: $(stat -c %s "$tmp/text.txt") bytes of text, $(stat -c %s "$tmp/random.bin") random bytes, at once"
  scan "$tmp/text.txt" "$tmp/text.json" >"$tmp/text.code" &
  a=$!
  scan "$tmp/random.bin" "$tmp/random.json" >"$tmp/random.code" &
  b=$!
  wait $a $b
  echo "text:   $(cat "$tmp/text.code") $(summary "$tmp/text.json")"
  echo "random: $(cat "$tmp/random.code") $(summary "$tmp/random.json")"
  echo "after: memory.current $(cg memory.current), memory.peak $(cg memory.peak)"
  echo "memory.events: $(cg memory.events | tr '\n' ' ')"
  echo "restarts: $(k -n "$ns" get pod "$pod" -o jsonpath='{range .status.containerStatuses[*]}{.name}={.restartCount} {end}')"
} 2>&1 | tee "$ev/05-concurrent-scans.txt"

log "storage ownership (fsGroup)"
{
  echo "analysis state claim root and folders (uid gid mode):"
  k -n "$ns" exec "$pod" -c analysis -- python3 -c '
import os
for p in ("/var/lib/aegis", "/var/lib/aegis/RansomwareScanner", "/var/lib/aegis/RansomwareScanner/data"):
    s = os.stat(p); print(p, s.st_uid, s.st_gid, oct(s.st_mode & 0o7777))'
  ipod="$(k -n "$ns" get pod -l app.kubernetes.io/component=intel -o jsonpath='{.items[0].metadata.name}')"
  echo "intel state claim root (uid gid mode):"
  k -n "$ns" exec "$ipod" -c intel -- python3 -c '
import os; s = os.stat("/var/lib/aegis-intel"); print("/var/lib/aegis-intel", s.st_uid, s.st_gid, oct(s.st_mode & 0o7777))'
} 2>&1 | tee "$ev/06-storage.txt"

k -n "$ns" get events --sort-by=.lastTimestamp >"$ev/07-events.txt" 2>&1 || true
[ "$verify_rc" = 0 ] || { echo "verify-cluster.sh exit $verify_rc" >&2; exit 1; }
grep -q '^text:   200 ' "$ev/05-concurrent-scans.txt" && grep -q '^random: 200 ' "$ev/05-concurrent-scans.txt" \
  || { echo "a concurrent scan did not return 200" >&2; exit 1; }
