#!/usr/bin/env bash
# TEST-ONLY smoke install of the single-node overlay on a throwaway k3s in Docker (step K3S-1 §7).
#
#   smoke.sh up       create network eg-k3s-smoke, volume eg-k3s-smoke-data, container eg-k3s-smoke
#                     (rancher/k3s pinned; host ports on 127.0.0.1 only) and the scratch kubeconfig
#   smoke.sh images   import the needed local images into the k3s containerd, one at a time
#   smoke.sh deploy   generate smoke Secrets, then deploy.sh cluster -> data -> migrate -> apps
#                     with this TEST-ONLY overlay
#   smoke.sh test     synthetic org/domain/destination, one message through the whole mail path
#                     into the mail sink, HTTPS checks through Traefik
#   smoke.sh down     remove the container, volume and network (and the scratch files)
#
# WP2 restore drill (design §6/§7; phases cluster, data, migrate, backup, monitoring; apps off):
#   smoke.sh drill-images   import the backup image and the monitoring images, one at a time
#   smoke.sh drill-deploy   Secrets, cluster -> data -> migrate, a self-signed mx-tls, the MinIO
#                           backups bucket (versioning + object lock + lifecycle) with a write-only
#                           and a read-only user, a per-run backup age key pair (private key only
#                           in the scratch directory), then backup and monitoring
#   smoke.sh drill          full backup -> marker row -> binlog ship -> DROP DATABASE -> restore into
#                           a fresh primary -> PITR replay excluding the DROP -> checks; timings
#   smoke.sh drill-keys     export-key-bundle.sh / verify-key-bundle.sh round trip (two custodian
#                           keys generated in the scratch directory), then the replacement-host
#                           path: fresh keys refused by check-live-keys.sh, import-key-bundle.sh,
#                           imported keys accepted
#   smoke.sh drill-netpol   the apps phase's NetworkPolicies on the drill cluster: every scrape
#                           target up through them, exporter -> Alertmanager / MySQL and
#                           email-gateway pod -> Alertmanager / Prometheus refused
#
# Every kubectl call uses the scratch kubeconfig below, never the default context. Scratch files
# live in $EG_SMOKE_DIR (default ${TMPDIR:-/tmp}/eg-k3s-smoke). Before `up`, stop the Compose
# apps/smtp-test containers by hand (docker stop <names>); after `down`, docker start them.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHIPPED="$HERE/../../overlays/single-node"
SMOKE_DIR="${EG_SMOKE_DIR:-${TMPDIR:-/tmp}/eg-k3s-smoke}"
KUBECONFIG_FILE="$SMOKE_DIR/kubeconfig"
K3S_IMAGE=rancher/k3s:v1.32.5-k3s1
NAME=eg-k3s-smoke
K=(kubectl --kubeconfig "$KUBECONFIG_FILE")
NS=email-gateway
DOMAIN=smoke-k3s.test

log() { printf '%s [smoke] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die() {
  echo "smoke: $*" >&2
  exit 1
}

cmd_up() {
  docker inspect "$NAME" >/dev/null 2>&1 && die "container $NAME already exists"
  mkdir -p "$SMOKE_DIR"
  chmod 700 "$SMOKE_DIR"
  docker network create "$NAME" >/dev/null
  docker volume create "$NAME-data" >/dev/null
  docker run -d --name "$NAME" --hostname "$NAME" --privileged --network "$NAME" \
    -v "$NAME-data:/var/lib/rancher/k3s" \
    -p 127.0.0.1:26443:6443 -p 127.0.0.1:28080:80 -p 127.0.0.1:28443:443 \
    -p 127.0.0.1:22525:25 -p 127.0.0.1:22587:587 \
    --tmpfs /run --tmpfs /var/run \
    "$K3S_IMAGE" server --secrets-encryption --write-kubeconfig-mode 0600 \
    --tls-san 127.0.0.1 --default-local-storage-path /var/lib/rancher/k3s/storage >/dev/null
  log "waiting for the k3s kubeconfig"
  until docker exec "$NAME" test -s /etc/rancher/k3s/k3s.yaml 2>/dev/null; do sleep 2; done
  docker exec "$NAME" cat /etc/rancher/k3s/k3s.yaml |
    sed 's#https://127.0.0.1:6443#https://127.0.0.1:26443#' >"$KUBECONFIG_FILE"
  chmod 600 "$KUBECONFIG_FILE"
  log "waiting for the node"
  until "${K[@]}" get nodes 2>/dev/null | grep -q ' Ready'; do sleep 3; done
  "${K[@]}" get nodes -o wide
}

# Images the smoke workloads use (non-zero replicas): one `docker save | ctr import` at a time.
IMAGES=(
  email-gateway/api:local email-gateway/admin-portal:local email-gateway/smtp-adapter:local
  email-gateway/email-worker:local email-gateway/policy-engine:local
  email-gateway/delivery-worker:local email-gateway/event-relay:local
  email-gateway/db-migrate:local email-gateway/url-browser-worker:local
  email-gateway/postfix:local email-gateway/postfix-outbound:local email-gateway/mail-sink:local
  mysql:8.4 redis:7.4-alpine rabbitmq:4.1-management-alpine rspamd/rspamd:3.12
  clamav/clamav-debian:1.4 node:22-bookworm-slim
)
cmd_images() {
  for image in "${IMAGES[@]}"; do
    log "importing $image"
    docker save "$image" | docker exec -i "$NAME" ctr -n k8s.io images import - >/dev/null
  done
}

cmd_deploy() {
  local gen="$SMOKE_DIR/gen"
  mkdir -p "$gen"
  if [[ ! -f "$gen/owner-inputs.env" ]]; then
    # Smoke owner inputs: random MinIO root credentials double as the app's S3 key.
    umask 077
    {
      echo "S3_APP_ACCESS_KEY_ID=smoke$(openssl rand -hex 8)"
      echo "S3_APP_SECRET_ACCESS_KEY=$(openssl rand -hex 24)"
      echo "S3_ARCHIVE_JOBS_ACCESS_KEY_ID=smoke-unused"
      echo "S3_ARCHIVE_JOBS_SECRET_ACCESS_KEY=$(openssl rand -hex 24)"
      echo "S3_BACKUP_ACCESS_KEY_ID=smokebackup$(openssl rand -hex 6)"
      echo "S3_BACKUP_SECRET_ACCESS_KEY=$(openssl rand -hex 24)"
      echo "NOTIFY_SMTP_PASSWORD=$(openssl rand -hex 24)"
    } >"$gen/owner-inputs.env"
  fi
  node "$SHIPPED/scripts/generate-secrets.mjs" --out "$gen" --allow-placeholders
  local deploy=("$SHIPPED/scripts/deploy.sh" --kubeconfig "$KUBECONFIG_FILE" --overlay "$HERE"
    --secrets "$gen/secrets.yaml" --timeout 1500)
  "${deploy[@]}" cluster
  "${deploy[@]}" data
  "${K[@]}" -n "$NS" wait --for=condition=complete job/minio-buckets --timeout=600s
  "${deploy[@]}" migrate
  "${deploy[@]}" apps
}

mysql_root() { # SQL on stdin; the variables expand inside the pod (its own env)
  # shellcheck disable=SC2016
  "${K[@]}" -n "$NS" exec -i mysql-0 -c mysql -- \
    bash -c 'MYSQL_PWD="$(cat /run/secrets/mysql/root-password)" mysql -uroot --batch --skip-column-names "$MYSQL_DATABASE"'
}

cmd_test() {
  local sink_ip token
  sink_ip="$("${K[@]}" -n "$NS" get svc mail-sink -o jsonpath='{.spec.clusterIP}')"
  log "seeding org/domain $DOMAIN -> destination $sink_ip:25 (mail-sink Service)"
  mysql_root <<SQL
INSERT IGNORE INTO organization_plans (code, name, default_limits, default_features, created_at, updated_at)
  VALUES ('smoke-k3s', 'k3s smoke', '{}', '{}', NOW(3), NOW(3));
INSERT IGNORE INTO organizations (public_id, slug, name, plan_id, deployment_mode, data_region, status, created_at, updated_at)
  SELECT UUID(), 'smoke-k3s', 'k3s smoke', id, 'dedicated', 'ap-south-1', 'active', NOW(3), NOW(3)
  FROM organization_plans WHERE code = 'smoke-k3s';
INSERT IGNORE INTO domains (public_id, organization_id, name, status, inbound_enabled, outbound_enabled, verified_at, activated_at, created_at, updated_at)
  SELECT UUID(), id, '$DOMAIN', 'active', 1, 0, NOW(3), NOW(3), NOW(3), NOW(3)
  FROM organizations WHERE slug = 'smoke-k3s';
DELETE FROM domain_mail_servers WHERE domain_id = (SELECT id FROM domains WHERE name = '$DOMAIN');
INSERT INTO domain_mail_servers (public_id, organization_id, domain_id, role, host, port, priority, tls_mode, provider, enabled, created_at, updated_at)
  SELECT UUID(), organization_id, id, 'inbound_destination', '$sink_ip', 25, 10, 'opportunistic', 'custom', 1, NOW(3), NOW(3)
  FROM domains WHERE name = '$DOMAIN';
SQL
  token="k3s-smoke-$(openssl rand -hex 6)"
  log "sending one message to user@$DOMAIN through 127.0.0.1:22525 (Postfix hostPort 25), token $token"
  python3 - "$DOMAIN" "$token" <<'PY'
import smtplib, sys
from email.message import EmailMessage
domain, token = sys.argv[1], sys.argv[2]
msg = EmailMessage()
msg['From'] = 'sender@smoke-sender.test'
msg['To'] = f'user@{domain}'
msg['Subject'] = f'single-node smoke {token}'
msg['Message-ID'] = f'<{token}@smoke-sender.test>'
msg.set_content(f'Hello from the k3s smoke ({token}). Plain text, no links.\n')
with smtplib.SMTP('127.0.0.1', 22525, timeout=60) as s:
    s.ehlo('smoke-client.test')
    print('banner/ehlo ok; STARTTLS offered:', s.has_extn('starttls'))
    s.send_message(msg)
print('accepted')
PY
  log "waiting for the mail sink to receive it"
  local waited=0
  until "${K[@]}" -n "$NS" exec deploy/mail-sink -- grep -rlq "$token" /var/mail/sink 2>/dev/null; do
    ((waited < 600)) || die "message not in the mail sink after 600s"
    sleep 5
    waited=$((waited + 5))
  done
  log "mail sink received it after ~${waited}s:"
  "${K[@]}" -n "$NS" exec deploy/mail-sink -- grep -rl "$token" /var/mail/sink
  mysql_root <<SQL
SELECT CONCAT('email_messages: status=', status, ' reason=', IFNULL(status_reason, '-'))
  FROM email_messages WHERE internet_message_id = '<$token@smoke-sender.test>';
SQL
  log "HTTPS through Traefik (127.0.0.1:28443, self-signed certificate)"
  local portal api
  portal="$("${K[@]}" -n "$NS" get ingress admin-portal -o jsonpath='{.spec.rules[0].host}')"
  api="$("${K[@]}" -n "$NS" get ingress api -o jsonpath='{.spec.rules[0].host}')"
  curl -sk -o /dev/null -w "portal https://$portal/login -> %{http_code}\n" \
    --resolve "$portal:28443:127.0.0.1" "https://$portal:28443/login"
  curl -sk -o /dev/null -w "api https://$api/api/v1/auth/me -> %{http_code} (unauthenticated)\n" \
    --resolve "$api:28443:127.0.0.1" "https://$api:28443/api/v1/auth/me"
  curl -s -o /dev/null -w "http://$portal/ -> %{http_code} (redirect to https)\n" \
    --resolve "$portal:28080:127.0.0.1" "http://$portal:28080/"
  log "api /health (in-cluster; the public Ingress routes only /api/v1/)"
  "${K[@]}" -n "$NS" exec deploy/api -- node -e \
    "fetch('http://127.0.0.1:3000/health/ready').then(async r=>console.log('api /health/ready', r.status, await r.text()))"
}

cmd_down() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  docker volume rm "$NAME-data" >/dev/null 2>&1 || true
  docker network rm "$NAME" >/dev/null 2>&1 || true
  rm -rf "$SMOKE_DIR"
  if docker ps -a --format '{{.Names}}' | grep -q eg-k3s; then die "eg-k3s containers remain"; fi
  log "smoke cluster removed"
}


# ======================================================================== WP2 restore drill
DRILL_IMAGES=(
  email-gateway/backup:local prom/prometheus:v3.6.0 prom/alertmanager:v0.28.1
  prom/node-exporter:v1.9.1 prom/blackbox-exporter:v0.27.0
  registry.k8s.io/kube-state-metrics/kube-state-metrics:v2.16.0 prom/mysqld-exporter:v0.21.0
  oliver006/redis_exporter:v1.97.0-alpine
)
cmd_drill_images() {
  for image in "${DRILL_IMAGES[@]}" mysql:8.4 redis:7.4-alpine rabbitmq:4.1-management-alpine \
    rspamd/rspamd:3.12 email-gateway/postfix:local email-gateway/postfix-outbound:local \
    email-gateway/db-migrate:local email-gateway/mail-sink:local node:22-bookworm-slim; do
    log "importing $image"
    docker save "$image" | docker exec -i "$NAME" ctr -n k8s.io images import - >/dev/null
  done
}

owner_input() { # NAME -> value from the smoke owner-inputs.env (never printed by callers)
  sed -n "s/^$1=//p" "$SMOKE_DIR/gen/owner-inputs.env" | tail -n1
}

# Runs a shell script (stdin) inside the MinIO pod with the root alias `s3` set up.
minio_sh() {
  local root_user root_pass
  root_user="$(owner_input S3_APP_ACCESS_KEY_ID)"
  root_pass="$(owner_input S3_APP_SECRET_ACCESS_KEY)"
  { printf 'export MC_CONFIG_DIR=/tmp/mc\nmc alias set s3 http://127.0.0.1:9000 %s %s >/dev/null\n' "$root_user" "$root_pass"; cat; } |
    "${K[@]}" -n "$NS" exec -i deploy/minio -- sh -s
}

cmd_drill_deploy() {
  local deploy=("$SHIPPED/scripts/deploy.sh" --kubeconfig "$KUBECONFIG_FILE" --overlay "$HERE"
    --secrets "$SMOKE_DIR/gen/secrets.yaml" --timeout 1500)
  local t0 t
  t0=$(date +%s)
  mkdir -p "$SMOKE_DIR/gen"
  if [[ ! -f "$SMOKE_DIR/gen/owner-inputs.env" ]]; then
    cmd_deploy_inputs_only
  fi
  node "$SHIPPED/scripts/generate-secrets.mjs" --out "$SMOKE_DIR/gen" --allow-placeholders
  "${deploy[@]}" cluster
  "${deploy[@]}" data
  "${K[@]}" -n "$NS" wait --for=condition=complete job/minio-buckets --timeout=600s
  "${deploy[@]}" migrate
  log "self-signed mx-tls (the apps phase's Certificate; apps stay off in the drill)"
  "${K[@]}" apply -f - <<'YAML'
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: mx-tls, namespace: email-gateway }
spec:
  secretName: mx-tls
  dnsNames: [mx.smoke-k3s.test]
  issuerRef: { kind: ClusterIssuer, name: letsencrypt-http01 }
YAML
  "${K[@]}" -n "$NS" wait --for=condition=Ready certificate/mx-tls --timeout=300s
  WAIT_NS="$NS" "${K[@]}" -n "$NS" rollout status statefulset/postfix --timeout=600s
  "${K[@]}" -n "$NS" rollout status statefulset/postfix-outbound --timeout=600s

  log "MinIO backups bucket: object lock (implies versioning), 35 d governance default, lifecycle"
  local bk_user bk_pass rs_user rs_pass
  bk_user="$(owner_input S3_BACKUP_ACCESS_KEY_ID)"
  bk_pass="$(owner_input S3_BACKUP_SECRET_ACCESS_KEY)"
  rs_user="smokerestore$(openssl rand -hex 4)"
  rs_pass="$(openssl rand -hex 24)"
  printf 'S3_RESTORE_ACCESS_KEY_ID=%s\nS3_RESTORE_SECRET_ACCESS_KEY=%s\n' "$rs_user" "$rs_pass" >"$SMOKE_DIR/restore.env"
  chmod 600 "$SMOKE_DIR/restore.env"
  minio_sh <<EOF
set -e
mc mb --ignore-existing --with-lock s3/smoke-backups >/dev/null
mc version info s3/smoke-backups
mc retention set --default GOVERNANCE 35d s3/smoke-backups >/dev/null
mc ilm rule add --expire-days 35 --noncurrent-expire-days 1 s3/smoke-backups >/dev/null || echo "ilm rule not set"
cat >/tmp/w.json <<'J'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject","s3:AbortMultipartUpload"],"Resource":["arn:aws:s3:::smoke-backups/email-gateway/*"]}]}
J
cat >/tmp/r.json <<'J'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:GetObjectVersion"],"Resource":["arn:aws:s3:::smoke-backups/email-gateway/*"]},{"Effect":"Allow","Action":["s3:ListBucket"],"Resource":["arn:aws:s3:::smoke-backups"]}]}
J
mc admin policy create s3 eg-backup-write /tmp/w.json >/dev/null
mc admin policy create s3 eg-backup-restore /tmp/r.json >/dev/null
mc admin user add s3 $bk_user $bk_pass >/dev/null
mc admin user add s3 $rs_user $rs_pass >/dev/null
mc admin policy attach s3 eg-backup-write --user $bk_user >/dev/null || true
mc admin policy attach s3 eg-backup-restore --user $rs_user >/dev/null || true
rm -f /tmp/w.json /tmp/r.json
echo "backups bucket and users ready"
EOF

  log "backup age key pair (private key only in $SMOKE_DIR, mode 600)"
  (umask 077 && docker run --rm --network none email-gateway/backup:local age-keygen 2>/dev/null >"$SMOKE_DIR/backup-age.key")
  local pub
  pub="$(docker run -i --rm --network none email-gateway/backup:local age-keygen -y <"$SMOKE_DIR/backup-age.key")"
  "${K[@]}" -n "$NS" create configmap smoke-backup-age --from-literal=BACKUP_AGE_RECIPIENTS="$pub" \
    --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null
  t=$(date +%s)
  "${deploy[@]}" backup
  log "backup phase applied in $(($(date +%s) - t))s"
  t=$(date +%s)
  "${deploy[@]}" monitoring
  log "monitoring phase applied in $(($(date +%s) - t))s; drill-deploy total $(($(date +%s) - t0))s"
}

# Smoke owner inputs without deploying (drill-deploy uses its own phase list).
cmd_deploy_inputs_only() {
  umask 077
  {
    echo "S3_APP_ACCESS_KEY_ID=smoke$(openssl rand -hex 8)"
    echo "S3_APP_SECRET_ACCESS_KEY=$(openssl rand -hex 24)"
    echo "S3_ARCHIVE_JOBS_ACCESS_KEY_ID=smoke-unused"
    echo "S3_ARCHIVE_JOBS_SECRET_ACCESS_KEY=$(openssl rand -hex 24)"
    echo "S3_BACKUP_ACCESS_KEY_ID=smokebackup$(openssl rand -hex 6)"
    echo "S3_BACKUP_SECRET_ACCESS_KEY=$(openssl rand -hex 24)"
    echo "NOTIFY_SMTP_PASSWORD=$(openssl rand -hex 24)"
  } >"$SMOKE_DIR/gen/owner-inputs.env"
}

# The operator's restore pod (docs/database/backup-restore.md): backup image, root password, the
# RESTORE key and the age private key from a temporary Secret, work space on an emptyDir.
start_restore_pod() {
  set -a
  # shellcheck disable=SC1091 # scratch file written by drill-deploy
  . "$SMOKE_DIR/restore.env"
  set +a
  "${K[@]}" -n "$NS" create secret generic mysql-restore-material \
    --from-literal=s3-access-key-id="$S3_RESTORE_ACCESS_KEY_ID" \
    --from-literal=s3-secret-access-key="$S3_RESTORE_SECRET_ACCESS_KEY" \
    --from-file=age-identity="$SMOKE_DIR/backup-age.key" --dry-run=client -o yaml |
    "${K[@]}" apply -f - >/dev/null
  unset S3_RESTORE_ACCESS_KEY_ID S3_RESTORE_SECRET_ACCESS_KEY
  "${K[@]}" -n "$NS" delete pod mysql-restore --ignore-not-found --wait=true >/dev/null
  "${K[@]}" apply -f - >/dev/null <<'YAML'
apiVersion: v1
kind: Pod
metadata:
  name: mysql-restore
  namespace: email-gateway
  labels: { app.kubernetes.io/name: mysql-restore }
spec:
  automountServiceAccountToken: false
  enableServiceLinks: false
  restartPolicy: Never
  securityContext: { runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001, fsGroup: 10001 }
  containers:
    - name: restore
      image: email-gateway/backup:local
      imagePullPolicy: Never
      command: [sleep, '86400']
      env:
        - { name: BACKUP_S3_BUCKET, value: smoke-backups }
        - { name: BACKUP_S3_PREFIX, value: email-gateway }
        - { name: BACKUP_S3_REGION, value: us-east-1 }
        - { name: BACKUP_S3_ENDPOINT, value: 'http://minio:9000' }
        - { name: BACKUP_S3_FORCE_PATH_STYLE, value: 'true' }
        - { name: MYSQL_ROOT_PASSWORD_FILE, value: /run/secrets/mysql/root-password }
        - { name: S3_RESTORE_ACCESS_KEY_ID_FILE, value: /run/secrets/restore/s3-access-key-id }
        - { name: S3_RESTORE_SECRET_ACCESS_KEY_FILE, value: /run/secrets/restore/s3-secret-access-key }
      volumeMounts:
        - { name: mysql, mountPath: /run/secrets/mysql, readOnly: true }
        - { name: restore, mountPath: /run/secrets/restore, readOnly: true }
        - { name: work, mountPath: /restore }
        - { name: tmp, mountPath: /run/eg-backup }
      resources: { requests: { cpu: 100m, memory: 128Mi }, limits: { memory: 1Gi } }
      securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: [ALL] } }
  volumes:
    - name: mysql
      secret: { secretName: email-gateway-mysql, items: [{ key: root-password, path: root-password }] }
    - name: restore
      secret: { secretName: mysql-restore-material, defaultMode: 0440 }
    - name: work
      emptyDir: {}
    - name: tmp
      emptyDir: { medium: Memory, sizeLimit: 16Mi }
YAML
  "${K[@]}" -n "$NS" wait --for=condition=Ready pod/mysql-restore --timeout=300s >/dev/null
}

# SQL (stdin-free argument) as root on a MySQL pod, without a default schema.
# shellcheck disable=SC2016 # the variables expand inside the pod
root_sql() { "${K[@]}" -n "$NS" exec -i "$1" -c mysql -- bash -c 'MYSQL_PWD="$(cat /run/secrets/mysql/root-password)" mysql -uroot -N -B' <<<"$2"; }

textfile() { docker exec "$NAME" sh -c 'cat /var/lib/eg-node-exporter/textfile/*.prom' 2>/dev/null; }
metric() { textfile | awk -v m="$1" '$1 == m || index($1, m "{") == 1 { print $2; exit }'; }

wait_shipped() { # waits until the shipper reports nothing pending after at least one more file
  local before="$1" waited=0 total pending
  while ((waited < 300)); do
    total="$(metric eg_binlog_shipped_files_total)"
    pending="$(metric eg_binlog_pending_files)"
    if [[ "${total:-0}" -gt "$before" && "${pending:-1}" == 0 ]]; then return 0; fi
    sleep 5
    waited=$((waited + 5))
  done
  die "binlogs not shipped within 300s"
}

prom_query() { # PromQL -> compact JSON result
  "${K[@]}" -n eg-monitoring exec deploy/prometheus -- \
    wget -qO- "http://127.0.0.1:9090/api/v1/query?query=$(printf '%s' "$1" | jq -sRr @uri)" |
    jq -c '[.data.result[] | {m: .metric, v: .value[1]}]'
}

cmd_drill() {
  local t0 tb tr tp shipped before_tables before_migrations ts drop_gtid g_before g_after
  t0=$(date +%s)
  before_tables="$(mysql_root <<<"SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = 'email_gateway'")"
  before_migrations="$(mysql_root <<<'SELECT COUNT(*) FROM _prisma_migrations')"
  log "drill start: $before_tables tables, $before_migrations applied migrations"

  log "1. full backup (kubectl create job --from=cronjob/mysql-backup)"
  tb=$(date +%s)
  "${K[@]}" -n "$NS" delete job mysql-backup-drill --ignore-not-found >/dev/null
  "${K[@]}" -n "$NS" create job --from=cronjob/mysql-backup mysql-backup-drill >/dev/null
  "${K[@]}" -n "$NS" wait --for=condition=complete job/mysql-backup-drill --timeout=900s >/dev/null ||
    { "${K[@]}" -n "$NS" logs job/mysql-backup-drill --tail=50; die "backup job failed"; }
  tb=$(($(date +%s) - tb))
  "${K[@]}" -n "$NS" logs job/mysql-backup-drill | tail -n 4
  ts="$(minio_sh <<<'mc ls --recursive s3/smoke-backups/email-gateway/mysql/full/' | awk '/manifest.json/ { print $NF }' | sort | tail -n1 | cut -d/ -f1)"
  [[ -n "$ts" ]] || die "no manifest.json in the backups bucket"
  log "backup $ts complete (manifest.json present) in ${tb}s; replica threads after it: $(
    root_sql mysql-replica-0 'SHOW REPLICA STATUS\G' | grep -E 'Replica_(IO|SQL)_Running:' | tr -s ' ' | tr '\n' ' ')"

  log "2. marker row after the backup (only in the binlogs)"
  mysql_root <<'SQL'
CREATE TABLE k3s_drill_marker (id INT PRIMARY KEY, note VARCHAR(100) NOT NULL);
INSERT INTO k3s_drill_marker VALUES (1, 'written after the full backup');
SQL
  shipped="$(metric eg_binlog_shipped_files_total)"
  mysql_root <<<'FLUSH BINARY LOGS'
  wait_shipped "${shipped:-0}"
  log "marker binlog shipped"

  log "3. the incident: DROP DATABASE email_gateway"
  g_before="$(mysql_root <<<'SELECT @@GLOBAL.gtid_executed' | tr -d '\n')"
  mysql_root <<<'DROP DATABASE email_gateway'
  g_after="$(root_sql mysql-0 'SELECT @@GLOBAL.gtid_executed' | tr -d '\n')"
  drop_gtid="$(root_sql mysql-0 "SELECT GTID_SUBTRACT('$g_after', '$g_before')" | tr -d '\n')"
  log "recorded GTID of the DROP: $drop_gtid"
  shipped="$(metric eg_binlog_shipped_files_total)"
  root_sql mysql-0 'FLUSH BINARY LOGS'
  wait_shipped "${shipped:-0}"
  log "binlog with the DROP shipped"

  log "4. restore pod (restore key + age private key from a temporary Secret)"
  start_restore_pod
  "${K[@]}" -n "$NS" exec mysql-restore -- /opt/eg-backup/pitr-replay.sh --backup "$ts" \
    --identity /run/secrets/restore/age-identity --decode-to /restore/decoded.sql
  local found
  found="$("${K[@]}" -n "$NS" exec mysql-restore -- sh -c \
    "grep -B12 -i '^DROP DATABASE' /restore/decoded.sql | sed -n \"s/^SET @@SESSION.GTID_NEXT= '\\([^']*\\)'.*/\\1/p\" | tail -n1")"
  log "GTID of the DROP found in the decoded binlogs: $found"
  [[ "$found" == "$drop_gtid" ]] || die "decoded GTID ($found) differs from the recorded one ($drop_gtid)"

  log "5. fresh primary data directory (new server_uuid): scale 0, delete the PVC, scale 1"
  tr=$(date +%s)
  "${K[@]}" -n "$NS" scale statefulset/mysql --replicas=0 >/dev/null
  "${K[@]}" -n "$NS" wait --for=delete pod/mysql-0 --timeout=300s >/dev/null 2>&1 || true
  "${K[@]}" -n "$NS" delete pvc data-mysql-0 --wait=true >/dev/null
  "${K[@]}" -n "$NS" scale statefulset/mysql --replicas=1 >/dev/null
  "${K[@]}" -n "$NS" rollout status statefulset/mysql --timeout=900s >/dev/null
  local t_fresh=$(($(date +%s) - tr))
  log "fresh primary ready in ${t_fresh}s"
  tr=$(date +%s)
  "${K[@]}" -n "$NS" exec mysql-restore -- /opt/eg-backup/restore-full.sh --backup "$ts" \
    --identity /run/secrets/restore/age-identity --yes
  tr=$(($(date +%s) - tr))
  tp=$(date +%s)
  "${K[@]}" -n "$NS" exec mysql-restore -- /opt/eg-backup/pitr-replay.sh --backup "$ts" \
    --identity /run/secrets/restore/age-identity --apply --exclude-gtids "$drop_gtid"
  tp=$(($(date +%s) - tp))

  log "6. checks"
  mysql_root <<<'SELECT CONCAT("marker: ", id, " ", note) FROM k3s_drill_marker'
  local after_tables after_migrations
  after_tables="$(mysql_root <<<"SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = 'email_gateway'")"
  after_migrations="$(mysql_root <<<'SELECT COUNT(*) FROM _prisma_migrations')"
  log "tables $before_tables -> $after_tables (+1 marker), migrations $before_migrations -> $after_migrations"
  [[ "$after_tables" == $((before_tables + 1)) && "$after_migrations" == "$before_migrations" ]] || die "row/table counts differ"
  local tm
  tm=$(date +%s)
  "$SHIPPED/scripts/deploy.sh" --kubeconfig "$KUBECONFIG_FILE" --overlay "$HERE" \
    --secrets "$SMOKE_DIR/gen/secrets.yaml" --timeout 1500 migrate
  "${K[@]}" -n "$NS" logs job/db-migrate | grep -E 'No pending migrations|migrations? (found|applied)' || true
  log "migrate + grants after the restore: $(($(date +%s) - tm))s"
  local trs
  trs=$(date +%s)
  # The restored data was loaded without binlogging: a replica that simply resumes against the new
  # primary diverges (drill finding). Forget the replication config so mysql-replica-setup clones.
  root_sql mysql-replica-0 'STOP REPLICA; RESET REPLICA ALL'
  "$SHIPPED/scripts/deploy.sh" --kubeconfig "$KUBECONFIG_FILE" --overlay "$HERE" \
    --secrets "$SMOKE_DIR/gen/secrets.yaml" --timeout 1500 data
  "${K[@]}" -n "$NS" logs job/mysql-replica-setup | tail -n 4
  root_sql mysql-replica-0 "SELECT CONCAT('replica marker: ', note) FROM email_gateway.k3s_drill_marker"
  trs=$(($(date +%s) - trs))
  "${K[@]}" -n "$NS" delete pod mysql-restore --wait=false >/dev/null
  "${K[@]}" -n "$NS" delete secret mysql-restore-material >/dev/null

  log "7. a backup after the restore, then the metrics in Prometheus"
  "${K[@]}" -n "$NS" delete job mysql-backup-drill2 --ignore-not-found >/dev/null
  "${K[@]}" -n "$NS" create job --from=cronjob/mysql-backup mysql-backup-drill2 >/dev/null
  "${K[@]}" -n "$NS" wait --for=condition=complete job/mysql-backup-drill2 --timeout=900s >/dev/null
  sleep 75
  log "textfile metrics on the node:"
  textfile | grep -v '^#' | grep -E '^(eg_|postfix_queue_metrics_up|postfix_queue_messages\{instance_role="outbound",queue="deferred"\})'
  log "Prometheus:"
  prom_query 'postfix_queue_messages{queue="deferred"}'
  prom_query 'postfix_queue_metrics_up'
  prom_query 'eg_backup_last_success_timestamp_seconds'
  prom_query 'eg_binlog_stream_up'
  prom_query 'time() - eg_binlog_last_shipped_timestamp_seconds'
  prom_query 'ALERTS{alertname=~"BackupMissing|BackupMetricsMissing|BinlogShippingLagging|BinlogStreamDown|PostfixQueueMetricsMissing|RedisDkimDown"}'
  prom_query 'up{job=~"mysql|mysql-replica|redis|redis-dkim|rabbitmq|rspamd|node-exporter|kube-state-metrics|blackbox-smtp"}'
  prom_query 'probe_success{job="blackbox-smtp"}'
  log "TIMINGS: backup ${tb}s, fresh primary ${t_fresh}s, restore ${tr}s, replay ${tp}s, replica re-seed ${trs}s, drill total $(($(date +%s) - t0))s"
}

cmd_drill_keys() {
  local d="$SMOKE_DIR/keys"
  mkdir -p "$d"
  chmod 700 "$d"
  # TEST-ONLY: hosts without age get a shim running the backup image's age (scratch files mounted
  # at the same path).
  if ! command -v age >/dev/null; then
    mkdir -p "$SMOKE_DIR/bin"
    printf '#!/bin/sh\nexec docker run -i --rm --network none -v "%s:%s:ro" email-gateway/backup:local age "$@"\n' \
      "$SMOKE_DIR" "$SMOKE_DIR" >"$SMOKE_DIR/bin/age"
    chmod 755 "$SMOKE_DIR/bin/age"
    export PATH="$SMOKE_DIR/bin:$PATH"
  fi
  (umask 077 && docker run --rm --network none email-gateway/backup:local age-keygen 2>/dev/null >"$d/custodian-a.key")
  (umask 077 && docker run --rm --network none email-gateway/backup:local age-keygen 2>/dev/null >"$d/custodian-b.key")
  local pa pb
  pa="$(docker run -i --rm --network none email-gateway/backup:local age-keygen -y <"$d/custodian-a.key")"
  pb="$(docker run -i --rm --network none email-gateway/backup:local age-keygen -y <"$d/custodian-b.key")"
  # The k3s files as the operator passes them (copied out of the k3s container: the "host").
  (umask 077 && docker exec "$NAME" cat /var/lib/rancher/k3s/server/cred/encryption-config.json >"$d/encryption-config.json")
  (umask 077 && docker exec "$NAME" cat /var/lib/rancher/k3s/server/token >"$d/server-token")
  # The drill has no apps phase: the archive root key id as the apps ConfigMap carries it.
  if ! "${K[@]}" -n "$NS" get deploy api >/dev/null 2>&1; then
    "${K[@]}" -n "$NS" create configmap email-gateway-config --from-literal=ARCHIVE_ROOT_KEY_ID=r1 \
      --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null
  fi
  "$SHIPPED/scripts/export-key-bundle.sh" --kubeconfig "$KUBECONFIG_FILE" \
    --custodian-a "$pa" --custodian-b "$pb" \
    --encryption-config "$d/encryption-config.json" --server-token "$d/server-token" \
    --backup-age-identity "$SMOKE_DIR/backup-age.key" --out "$d/bundle.age"
  log "single custodian cannot decrypt (expected failure):"
  if docker run -i --rm --network none -v "$d:/k:ro" email-gateway/backup:local age -d -i /k/custodian-a.key /k/bundle.age >/dev/null 2>&1; then
    die "custodian A alone decrypted the bundle"
  fi
  log "  custodian A alone: refused"
  "$SHIPPED/scripts/verify-key-bundle.sh" --kubeconfig "$KUBECONFIG_FILE" --bundle "$d/bundle.age" \
    --identity-b "$d/custodian-b.key" --identity-a "$d/custodian-a.key" \
    --encryption-config "$d/encryption-config.json" --server-token "$d/server-token"

  # Machine loss (runbook "Machine loss"): a replacement host's first generate-secrets run makes NEW
  # keys; the deploy guard refuses them against the live cluster; the bundle import restores them.
  local fresh="$SMOKE_DIR/gen-replacement"
  rm -rf "$fresh"
  mkdir -p "$fresh"
  cp "$SMOKE_DIR/gen/owner-inputs.env" "$fresh/owner-inputs.env"
  node "$SHIPPED/scripts/generate-secrets.mjs" --out "$fresh" --allow-placeholders >/dev/null 2>&1
  if "$SHIPPED/scripts/check-live-keys.sh" --kubeconfig "$KUBECONFIG_FILE" \
    --secrets "$fresh/secrets.yaml"; then
    die "check-live-keys accepted freshly generated keys over the live ones"
  fi
  log "  fresh keys over the live cluster: refused"
  "$SHIPPED/scripts/import-key-bundle.sh" --bundle "$d/bundle.age" \
    --identity-b "$d/custodian-b.key" --identity-a "$d/custodian-a.key" --out "$fresh" \
    --allow-placeholders
  "$SHIPPED/scripts/check-live-keys.sh" --kubeconfig "$KUBECONFIG_FILE" --secrets "$fresh/secrets.yaml"
  log "  imported keys: accepted"
  rm -rf "$fresh"
}

# Ingress isolation (D12, review 2026-12-05): the apps phase's NetworkPolicies on the drill cluster
# (no apps), then every scrape target up through them, and the negative paths refused.
cmd_drill_netpol() {
  "$SHIPPED/scripts/render.sh" apps "$HERE" |
    node -e '
      const YAML = require(process.argv[1]);
      const docs = YAML.parseAllDocuments(require("node:fs").readFileSync(0, "utf8"))
        .map((d) => d.toJS()).filter((d) => d && d.kind === "NetworkPolicy");
      process.stdout.write(docs.map((d) => YAML.stringify(d)).join("---\n"));
    ' "$(cd "$HERE/../../../.." && pwd)/apps/api/node_modules/yaml" |
    "${K[@]}" apply -f - >/dev/null
  log "applied $("${K[@]}" get networkpolicy -A --no-headers | wc -l | tr -d ' ') NetworkPolicies"
  sleep 75 # two scrape intervals through the policies
  local down
  down="$(prom_query 'up{job=~"mysql|mysql-replica|redis|redis-dkim|rabbitmq|rspamd|node-exporter|kube-state-metrics|alertmanager|blackbox-smtp"} == 0')"
  [[ "$down" == '[]' ]] || die "scrape targets down behind the policies: $down"
  prom_query 'up{job=~"mysql|mysql-replica|redis|redis-dkim|rabbitmq|rspamd|alertmanager|blackbox-smtp"}'
  log "  every scrape target up behind the policies"
  # An exporter that is not Prometheus: no Alertmanager, no other datastore.
  if "${K[@]}" -n eg-monitoring exec deploy/redis-exporter -- \
    wget -q -T 3 -O- http://alertmanager.eg-monitoring.svc:9093/-/ready >/dev/null 2>&1; then
    die "redis-exporter reached Alertmanager"
  fi
  log "  redis-exporter -> alertmanager:9093 refused"
  if "${K[@]}" -n eg-monitoring exec deploy/redis-exporter -- \
    nc -z -w 3 mysql.email-gateway.svc 3306 >/dev/null 2>&1; then
    die "redis-exporter reached MySQL"
  fi
  log "  redis-exporter -> mysql:3306 refused"
  # A pod of email-gateway (the binlog shipper, backup image): no Alertmanager, no Prometheus.
  for target in alertmanager.eg-monitoring.svc:9093 prometheus.eg-monitoring.svc:9090; do
    if "${K[@]}" -n "$NS" exec deploy/binlog-shipper -- \
      curl -fsS -m 3 "http://$target/-/ready" >/dev/null 2>&1; then
      die "binlog-shipper reached $target"
    fi
    log "  binlog-shipper -> $target refused"
  done
}

case "${1:-}" in
  up) cmd_up ;;
  images) cmd_images ;;
  deploy) cmd_deploy ;;
  test) cmd_test ;;
  down) cmd_down ;;
  drill-images) cmd_drill_images ;;
  drill-deploy) cmd_drill_deploy ;;
  drill) cmd_drill ;;
  drill-keys) cmd_drill_keys ;;
  drill-netpol) cmd_drill_netpol ;;
  *) die "usage: $0 up|images|deploy|test|down|drill-images|drill-deploy|drill|drill-keys|drill-netpol" ;;
esac
