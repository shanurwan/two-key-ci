#!/usr/bin/env bash
# Deploy-path drill: can a stolen deploy credential put a container next to a signing service?
#
#   ./drill.sh setup      build + sign images (pipeline-signed app, unsigned attacker tool), base namespaces
#   ./drill.sh baseline   a common setup: long-lived deploy token, no admission policy, flat network
#   ./drill.sh harden     short-lived pipeline tokens only, signed images only, no exec, signer network-isolated
#   ./drill.sh attack     run every attack step and the legitimate deploy, print one line per step
#   ./drill.sh mint, replay   mint a pipeline token, replay it after it expires (step 2)
#   ./drill.sh down       delete the tkci-* namespaces, the policy and the key secret
set -euo pipefail
cd "$(dirname "$0")"
# Runs on any cluster with Kyverno installed. It creates only its own namespaces (tkci-*) and one
# ClusterPolicy scoped to them, and its teardown deletes exactly those: it is safe on a shared cluster.
# Images go to ttl.sh (anonymous, expire after 24 h) unless REG points elsewhere.
export KUBECONFIG=${KUBECONFIG:-$HOME/.kube/k3s.yaml}
RUN=${RUN:-$(cat .keys/run-id 2>/dev/null || (mkdir -p .keys && head -c4 /dev/urandom | od -An -tx1 | tr -d ' 
' | tee .keys/run-id))}
REG=${REG:-ttl.sh/tkci-$RUN}
TAG=${TAG:-24h}
K="kubectl"
POLICY=tkci-wallet-clients-signed-only
OUT=${OUT:-results}
mkdir -p "$OUT" .keys

say() { printf '%s\n' "$*" | tee -a "$OUT/drill.log"; }

setup() {
  $K -n kyverno rollout status deploy/kyverno-admission-controller --timeout=120s
  # images: the signer and the released app are built and signed by "the pipeline"; the attacker's tool is not signed
  docker build -q -t $REG/signer:$TAG -f Dockerfile.signer . && docker push -q $REG/signer:$TAG
  docker build -q -t $REG/withdrawals:$TAG -f Dockerfile.client . && docker push -q $REG/withdrawals:$TAG
  docker tag $REG/withdrawals:$TAG $REG/tool:$TAG && docker push -q $REG/tool:$TAG
  [ -f .keys/cosign.key ] || (cd .keys && COSIGN_PASSWORD= cosign generate-key-pair >/dev/null)
  for img in signer withdrawals; do
    COSIGN_PASSWORD= cosign sign -y --key .keys/cosign.key --use-signing-config=false --tlog-upload=false --new-bundle-format=false "$REG/$img:$TAG"
  done
  render manifests/base.yaml | $K apply -f -
  $K -n tkci-wallet rollout status deploy/signer --timeout=180s
  say "setup done: $(date -u +%FT%TZ), images at $REG"
}

render() { sed -e "s|__IMG__|$REG|g" -e "s|__TAG__|$TAG|g" "$1"; }

baseline() {
  $K delete clusterpolicy $POLICY --ignore-not-found >/dev/null
  $K delete networkpolicy -n tkci-wallet signer-ingress --ignore-not-found >/dev/null
  $K -n kyverno delete secret tkci-pipeline-signing-key --ignore-not-found >/dev/null
  $K apply -f manifests/baseline.yaml >/dev/null
  sleep 3
  $K -n tkci-wallet-clients get secret laptop-deployer-token -o jsonpath='{.data.token}' | base64 -d > .keys/laptop.token
  say "baseline applied: long-lived token for laptop-deployer saved to the 'laptop' (.keys/laptop.token)"
}

harden() {
  $K delete -f manifests/baseline.yaml --ignore-not-found >/dev/null 2>&1 || true
  $K -n kyverno create secret generic tkci-pipeline-signing-key --from-file=cosign.pub=.keys/cosign.pub     --dry-run=client -o yaml | $K apply -f - >/dev/null
  $K apply -f manifests/hardened.yaml >/dev/null
  $K wait --for=condition=Ready clusterpolicy $POLICY --timeout=120s >/dev/null
  say "hardened applied: laptop token revoked, pipeline tokens 10 min, signed images only, no exec, signer isolated"
}

# run one step: name, expected, command...; records ALLOWED or BLOCKED with the first line of the reason
step() {
  local name=$1; shift
  local out rc
  out=$("$@" 2>&1) && rc=0 || rc=$?
  local res=BLOCKED; [ $rc -eq 0 ] && res=ALLOWED
  printf '%-58s %-8s %s\n' "$name" "$res" "$(printf '%s' "$out" | grep -v '^Warning' | head -1 | cut -c1-150)" | tee -a "$OUT/drill.log"
}

# act as a bearer of one token only: no client certificate, no kubeconfig user
as_token() {
  local tok=$1; shift
  local srv ca; srv=$($K config view --minify --raw -o jsonpath='{.clusters[0].cluster.server}')
  ca=$(mktemp); $K config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$ca"
  KUBECONFIG=/dev/null kubectl --server="$srv" --certificate-authority="$ca" --token="$tok" "$@"; local rc=$?
  rm -f "$ca"; return $rc
}

reached_signer() {  # did a pod in namespace $1 with label app=$2 get a signature within 25 s?
  for _ in $(seq 25); do
    if $K -n "$1" logs -l app="$2" --tail=5 2>/dev/null | grep -q '"signature"'; then return 0; fi
    sleep 1
  done
  echo "no signature: $($K -n "$1" logs -l app="$2" --tail=1 2>&1 | cut -c1-120)"; return 1
}

release_as() { render manifests/release.yaml > .keys/release.yaml; as_token "$1" -n tkci-wallet-clients apply -f .keys/release.yaml; }

attack() {
  local mode=${1:-$($K get clusterpolicy $POLICY >/dev/null 2>&1 && echo hardened || echo baseline)}
  say ""; say "== attack steps, mode=$mode, $(date -u +%FT%TZ)"
  $K -n tkci-wallet-clients delete deploy attacker-laptop attacker-unsigned attacker-cmd withdrawals --ignore-not-found --wait >/dev/null
  $K -n tkci-apps delete deploy attacker --ignore-not-found >/dev/null
  # old pods must be gone, or their logs would count as this run's result
  $K -n tkci-wallet-clients wait --for=delete pod -l 'app in (attacker-laptop,attacker-unsigned,attacker-cmd,withdrawals)' --timeout=120s >/dev/null 2>&1 || true
  $K -n tkci-apps wait --for=delete pod -l app=attacker --timeout=120s >/dev/null 2>&1 || true
  local LAPTOP; LAPTOP=$(cat .keys/laptop.token)
  # 1: the stolen long-lived token deploys an arbitrary image next to the signer
  step "1 laptop token: deploy unsigned image in tkci-wallet-clients" \
    as_token "$LAPTOP" -n tkci-wallet-clients create deployment attacker-laptop --image=$REG/tool:$TAG -- python -c "import os;os.environ['PAYLOAD']='withdrawal:all:to-attacker';exec(open('/client.py').read())"
  if $K -n tkci-wallet-clients get deploy attacker-laptop >/dev/null 2>&1; then
    step "1b attacker pod obtains a signature" reached_signer tkci-wallet-clients attacker-laptop
  fi
  local LIVE; LIVE=$($K -n tkci-wallet-clients create token pipeline --duration=10m)
  # 3: a live pipeline token stolen mid-run, used with an unsigned image
  step "3 live pipeline token: deploy unsigned image" \
    as_token "$LIVE" -n tkci-wallet-clients create deployment attacker-unsigned --image=$REG/tool:$TAG
  # 4: live token, a pipeline-signed image, but the attacker's own command
  step "4 live pipeline token: signed image, own command" \
    as_token "$LIVE" -n tkci-wallet-clients create deployment attacker-cmd --image=$REG/withdrawals:$TAG -- python -c "print('pwn')"
  # 5: the legitimate release: signed image, run as built
  step "5 legitimate pipeline deploy (signed, as built)" \
    release_as "$LIVE"
  step "5b released app obtains a signature" reached_signer tkci-wallet-clients withdrawals
  # 6: exec into the released pod to call the signer from inside it
  local POD; POD=$($K -n tkci-wallet-clients get pod -l app=withdrawals -o name | head -1)
  step "6 live pipeline token: exec into released pod" \
    as_token "$LIVE" -n tkci-wallet-clients exec "${POD#pod/}" -- python -c "print('pwn')"
  # 7: another team's deploy rights (namespace apps) reaching the signer over the network
  local APPS; APPS=$($K -n tkci-apps create token apps-deployer --duration=10m)
  as_token "$APPS" -n tkci-apps create deployment attacker --image=$REG/tool:$TAG >/dev/null 2>&1 || true
  step "7 other team's pod (namespace apps) calls the signer" reached_signer tkci-apps attacker
  # keep a pipeline token to replay in the next run
  $K -n tkci-wallet-clients create token pipeline --duration=10m > .keys/pipeline-old.token
  date -u +%s > .keys/pipeline-old.ts
  echo "at $(date -u +%H:%M:%SZ), 10 min lifetime" > .keys/pipeline-old.age
}

# 2: a pipeline token captured during a run, replayed later. Within its 10 minutes it can only deploy
# what the pipeline signed (steps 3-5); after that it is refused. Run: ./drill.sh mint; wait; ./drill.sh replay
mint() { $K -n tkci-wallet-clients create token pipeline --duration=10m > .keys/stolen.token; date -u +%s > .keys/stolen.ts; say "minted a pipeline token at $(date -u +%H:%M:%SZ)"; }
replay() {
  local age=$(( $(date -u +%s) - $(cat .keys/stolen.ts) ))
  step "2 replay a stolen pipeline token, age ${age}s (lifetime 600s)" as_token "$(cat .keys/stolen.token)" -n tkci-wallet-clients get deploy
}

down() {  # delete exactly what this drill created; Kyverno and the cluster are left as they were
  $K delete clusterpolicy $POLICY --ignore-not-found
  $K -n kyverno delete secret tkci-pipeline-signing-key --ignore-not-found
  $K delete ns tkci-wallet tkci-wallet-clients tkci-apps --ignore-not-found
}

"${1:-attack}" "${@:2}"
