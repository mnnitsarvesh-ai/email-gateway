#!/usr/bin/env bash
# Applies the single-node overlay phase by phase, waiting for readiness in between (step K3S-1 D1;
# docs/deployment/single-node-k3s.md "Install" and "Upgrade and rollback").
#
#   scripts/deploy.sh --kubeconfig <file> [options] <phase>
#
# Phases:
#   cluster     namespaces, Traefik config, cert-manager (waits for its CRDs and webhook),
#               ClusterIssuer
#   data        generated Secrets (refused while a key-bearing value differs from the live Secret,
#               scripts/check-live-keys.sh), data tier and mail edge; re-runs mysql-replica-setup
#               and rabbitmq-init; waits for the StatefulSets and both Jobs (Postfix waits for
#               mx-tls, see apps)
#   migrate     deletes and recreates Job db-migrate, waits for it (a failure stops here, the old
#               app pods keep running), then Job mysql-grants
#   apps        base + patches; waits for every Deployment and both Postfix StatefulSets
#   monitoring  eg-monitoring: Prometheus, Alertmanager (Secret alertmanager-config from the data
#               phase's Secrets), exporters; waits for every Deployment and node-exporter
#   backup      CronJob mysql-backup + Deployment binlog-shipper; refuses while site.env
#               BACKUP_AGE_RECIPIENTS is a placeholder; waits for the shipper. Run the CronJob once
#               by hand after the first install (guide "Backup")
#   all         cluster data migrate apps monitoring backup
#   upgrade     migrate then apps (new release: pass --tag)
#
# Options:
#   --kubeconfig <file>   required unless KUBECONFIG is set; the current context is printed first
#   --tag <tag>           release tag substituted for the email-gateway image placeholder
#   --registry <host/ns>  registry prefix substituted for registry.replace-per-environment.invalid
#   --secrets <file>      Secrets to apply in the data phase (default ../generated/secrets.yaml)
#   --overlay <dir>       overlay with the same phase layout (default: this overlay)
#   --timeout <seconds>   per wait (default 900)
#   --allow-key-change    data phase: apply although key-bearing values differ from the live
#                         Secrets (a deliberate rotation only; export a new key bundle after it)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
overlay="$here/.."
secrets="$here/../generated/secrets.yaml"
kubeconfig="${KUBECONFIG:-}"
tag=''
registry=''
timeout=900
allow_key_change=0
phase=''
NS=email-gateway

die() {
  echo "deploy: $*" >&2
  exit 1
}
log() { printf '%s [deploy] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

while (($# > 0)); do
  case "$1" in
    --kubeconfig) kubeconfig="${2:?--kubeconfig needs a file}"; shift 2 ;;
    --tag) tag="${2:?--tag needs a value}"; shift 2 ;;
    --registry) registry="${2:?--registry needs a value}"; shift 2 ;;
    --secrets) secrets="${2:?--secrets needs a file}"; shift 2 ;;
    --overlay) overlay="${2:?--overlay needs a directory}"; shift 2 ;;
    --timeout) timeout="${2:?--timeout needs seconds}"; shift 2 ;;
    --allow-key-change) allow_key_change=1; shift ;;
    -h | --help) sed -n '2,33p' "$0"; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) [[ -z "$phase" ]] || die "one phase at a time"; phase="$1"; shift ;;
  esac
done
[[ -n "$phase" ]] || die "no phase given (cluster|data|migrate|apps|monitoring|backup|all|upgrade)"
[[ -n "$kubeconfig" ]] || die "refusing to run without --kubeconfig <file> or KUBECONFIG"
[[ -r "$kubeconfig" ]] || die "kubeconfig $kubeconfig is not readable"
[[ "$tag" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ || -z "$tag" ]] || die "invalid --tag"
[[ "$registry" =~ ^[A-Za-z0-9.:/_-]+$ || -z "$registry" ]] || die "invalid --registry"

K=(kubectl --kubeconfig "$kubeconfig")
log "kubeconfig $kubeconfig, context $("${K[@]}" config current-context), server $("${K[@]}" config view --minify -o jsonpath='{.clusters[0].cluster.server}')"

# Renders a phase, substitutes the release image placeholders, refuses leftovers.
render() {
  local out
  out="$("$here/render.sh" "$1" "$overlay")"
  if [[ -n "$tag" ]]; then out="${out//:replace-with-release-tag/:$tag}"; fi
  if [[ -n "$registry" ]]; then
    out="${out//registry.replace-per-environment.invalid\/email-gateway/$registry}"
  fi
  if grep -qE 'registry\.replace-per-environment\.invalid|:replace-with-release-tag' <<<"$out"; then
    die "phase $1: image placeholders left; pass --registry and --tag (or pin them in components/images)"
  fi
  printf '%s\n' "$out"
}

apply_phase() { # phase [extra kubectl apply args...]
  local p="$1"
  shift
  render "$p" | "${K[@]}" apply "$@" -f -
}

wait_rollouts() { # kind names... (namespace $WAIT_NS, default email-gateway)
  local kind="$1"
  shift
  for name in "$@"; do
    log "waiting for $kind/$name"
    "${K[@]}" -n "${WAIT_NS:-$NS}" rollout status "$kind/$name" --timeout="${timeout}s"
  done
}

# Waits until a Job completes; returns non-zero (with its last logs) when it fails.
wait_job() { # name
  local name="$1" waited=0 succeeded failed
  log "waiting for job/$name"
  while ((waited < timeout)); do
    succeeded="$("${K[@]}" -n "$NS" get job "$name" -o jsonpath='{.status.succeeded}' 2>/dev/null || true)"
    failed="$("${K[@]}" -n "$NS" get job "$name" -o jsonpath='{.status.conditions[?(@.type=="Failed")].status}' 2>/dev/null || true)"
    if [[ "${succeeded:-0}" -ge 1 ]]; then
      log "job/$name complete"
      return 0
    fi
    if [[ "$failed" == "True" ]]; then
      "${K[@]}" -n "$NS" logs "job/$name" --tail=40 >&2 || true
      echo "deploy: job/$name failed" >&2
      return 1
    fi
    sleep 5
    waited=$((waited + 5))
  done
  echo "deploy: job/$name did not complete within ${timeout}s" >&2
  return 1
}

delete_jobs() {
  "${K[@]}" -n "$NS" delete job "$@" --ignore-not-found --wait=true >/dev/null
}

wait_crd() { # name
  log "waiting for CRD $1"
  local waited=0
  until "${K[@]}" get crd "$1" >/dev/null 2>&1; do
    ((waited < timeout)) || die "CRD $1 not installed within ${timeout}s"
    sleep 5
    waited=$((waited + 5))
  done
  "${K[@]}" wait --for=condition=Established "crd/$1" --timeout="${timeout}s" >/dev/null
}

phase_cluster() {
  # First pass creates the namespaces and the HelmChart; the ClusterIssuer needs the CRDs.
  # (an error of this pass is surfaced by the strict apply at the end).
  render cluster | "${K[@]}" apply -f - >/dev/null 2>&1 ||
    log "first pass incomplete (expected until the cert-manager CRDs exist)"
  wait_crd certificates.cert-manager.io
  wait_crd clusterissuers.cert-manager.io
  log "waiting for cert-manager"
  "${K[@]}" -n cert-manager rollout status deploy/cert-manager-webhook --timeout="${timeout}s"
  "${K[@]}" -n cert-manager rollout status deploy/cert-manager --timeout="${timeout}s"
  apply_phase cluster
}

phase_data() {
  [[ -r "$secrets" ]] || die "no Secrets at $secrets (run scripts/generate-secrets.mjs)"
  local guard=("$here/check-live-keys.sh" --kubeconfig "$kubeconfig" --secrets "$secrets")
  if ((allow_key_change == 1)); then guard+=(--allow-key-change); fi
  "${guard[@]}" || die "data phase stopped: key-bearing Secrets differ from the live ones"
  log "applying Secrets from $secrets"
  "${K[@]}" apply -f "$secrets" >/dev/null
  delete_jobs mysql-replica-setup rabbitmq-init
  apply_phase data
  wait_rollouts statefulset mysql redis redis-dkim rabbitmq opensearch
  wait_job rabbitmq-init
  wait_job mysql-replica-setup
  wait_rollouts statefulset mysql-replica
  wait_rollouts deployment rspamd rspamd-outbound
  log "data phase ready (postfix and postfix-outbound start once mx-tls exists: apps phase)"
}

phase_migrate() {
  delete_jobs db-migrate mysql-grants
  apply_phase migrate -l 'app.kubernetes.io/name notin (mysql-grants)'
  wait_job db-migrate || die "migration failed: stopping before the apps (old pods keep running)"
  apply_phase migrate -l 'app.kubernetes.io/name=mysql-grants'
  wait_job mysql-grants || die "mysql-grants failed"
}

phase_apps() {
  wait_crd middlewares.traefik.io
  apply_phase apps
  local deployments
  deployments="$("${K[@]}" -n "$NS" get deploy -o jsonpath='{range .items[?(@.spec.replicas>0)]}{.metadata.name}{"\n"}{end}')"
  # shellcheck disable=SC2086 # one name per line
  wait_rollouts deployment $deployments
  wait_rollouts statefulset postfix postfix-outbound
}

phase_monitoring() {
  apply_phase monitoring
  WAIT_NS=eg-monitoring wait_rollouts deployment prometheus alertmanager kube-state-metrics \
    blackbox-exporter mysqld-exporter mysqld-exporter-replica redis-exporter redis-dkim-exporter
  WAIT_NS=eg-monitoring wait_rollouts daemonset node-exporter
}

phase_backup() {
  # The age recipients are public keys generated offline; a placeholder would make every backup
  # fail (and is caught here rather than at 02:15).
  if render backup | grep -q 'BACKUP_AGE_RECIPIENTS: REPLACE_ME_'; then
    die "site.env BACKUP_AGE_RECIPIENTS is a placeholder: generate the backup age key offline (guide \"Backup\")"
  fi
  apply_phase backup
  wait_rollouts deployment binlog-shipper
  log "backup phase ready; run the first full backup now:"
  log "  kubectl -n $NS create job --from=cronjob/mysql-backup mysql-backup-initial"
}

started=$(date +%s)
case "$phase" in
  cluster) phase_cluster ;;
  data) phase_data ;;
  migrate) phase_migrate ;;
  apps) phase_apps ;;
  monitoring) phase_monitoring ;;
  backup) phase_backup ;;
  all)
    phase_cluster
    phase_data
    phase_migrate
    phase_apps
    phase_monitoring
    phase_backup
    ;;
  upgrade)
    phase_migrate
    phase_apps
    ;;
  *) die "unknown phase $phase" ;;
esac
log "phase $phase done in $(($(date +%s) - started))s"
