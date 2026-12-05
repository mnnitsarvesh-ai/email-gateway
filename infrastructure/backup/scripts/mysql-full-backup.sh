#!/bin/bash
# Nightly logical full backup of the gateway schema from the GTID REPLICA (step K3S-1 D8,
# ADR-0122; CronJob mysql-backup). docs/database/backup-restore.md "Self-hosted single machine".
#
#   1. Replica health: both replication threads running, less than BACKUP_MAX_LAG_SECONDS (60)
#      behind. Otherwise fail (a stale snapshot would silently widen the RPO).
#   2. STOP REPLICA SQL_THREAD (a trap always runs START REPLICA SQL_THREAD), record
#      @@GLOBAL.gtid_executed: the exact GTID set of the snapshot.
#   3. mysqldump --single-transaction --set-gtid-purged=ON ... | zstd | age (recipients of
#      BACKUP_AGE_RECIPIENTS) | rclone rcat to
#      <prefix>/mysql/full/<UTC ts>/email_gateway.sql.zst.age
#   4. START REPLICA SQL_THREAD.
#   5. manifest.json uploaded LAST (GTID set, sizes, SHA-256 of the ciphertext, versions): a
#      backup without a manifest is incomplete and is never restored.
#
# Environment (Secret files as <NAME>_FILE):
#   MYSQL_HOST (default mysql-replica), MYSQL_DATABASE (default email_gateway),
#   MYSQL_BACKUP_USER, MYSQL_BACKUP_PASSWORD[_FILE]
#   BACKUP_S3_BUCKET, BACKUP_S3_PREFIX, BACKUP_S3_REGION, BACKUP_S3_ENDPOINT,
#   BACKUP_S3_FORCE_PATH_STYLE, S3_BACKUP_ACCESS_KEY_ID[_FILE], S3_BACKUP_SECRET_ACCESS_KEY[_FILE]
#   BACKUP_AGE_RECIPIENTS, METRICS_TEXTFILE_DIR (optional), BACKUP_MAX_LAG_SECONDS (60),
#   BACKUP_ZSTD_THREADS (2), BACKUP_ZSTD_LEVEL (6)
# Metrics (textfile collector): eg_backup_running, eg_backup_last_run_timestamp_seconds,
# eg_backup_last_run_success and, on success only, eg_backup_last_success_timestamp_seconds,
# eg_backup_last_size_bytes, eg_backup_last_duration_seconds (all {kind="mysql_full"}).
set -euo pipefail

EG_COMPONENT=mysql-full-backup
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "$0")/lib.sh"

MYSQL_HOST="${MYSQL_HOST:-mysql-replica}"
MYSQL_DATABASE="${MYSQL_DATABASE:-email_gateway}"
MAX_LAG="${BACKUP_MAX_LAG_SECONDS:-60}"
KIND=mysql_full
[[ "$MYSQL_DATABASE" =~ ^[A-Za-z0-9_]+$ ]] || die "MYSQL_DATABASE must be a plain schema name"

init_tmp
DEFAULTS="$EG_TMP_DIR/backup.cnf"
write_mysql_defaults "$DEFAULTS" "$MYSQL_HOST" "${MYSQL_BACKUP_USER:-$(read_secret MYSQL_BACKUP_USER)}" MYSQL_BACKUP_PASSWORD
write_rclone_config S3_BACKUP_ACCESS_KEY_ID S3_BACKUP_SECRET_ACCESS_KEY
write_age_recipients
scrub_env MYSQL_BACKUP_PASSWORD S3_BACKUP_ACCESS_KEY_ID S3_BACKUP_SECRET_ACCESS_KEY

started="$(now_s)"
sql_thread_stopped=0
success=0

state_metrics() { # running
  write_metrics eg_backup_mysql_full_state.prom <<EOF
# HELP eg_backup_running 1 while a backup of this kind runs (inhibits replica-lag alerts).
# TYPE eg_backup_running gauge
eg_backup_running{kind="$KIND"} $1
# HELP eg_backup_last_run_timestamp_seconds Unix time the last backup run of this kind started.
# TYPE eg_backup_last_run_timestamp_seconds gauge
eg_backup_last_run_timestamp_seconds{kind="$KIND"} $started
# HELP eg_backup_last_run_success 1 if the last finished run succeeded, 0 if it failed.
# TYPE eg_backup_last_run_success gauge
eg_backup_last_run_success{kind="$KIND"} $success
EOF
}

finish() {
  local rc=$?
  if ((sql_thread_stopped)); then
    if mysql_q "$DEFAULTS" 'START REPLICA SQL_THREAD' >/dev/null; then
      log "replica SQL thread restarted"
    else
      log "ERROR: START REPLICA SQL_THREAD failed: start it by hand (runbook single-node.md#backupmissing)"
      rc=1
    fi
  fi
  state_metrics 0 || true
  cleanup_tmp
  if ((rc == 0 && success == 1)); then
    log "backup complete in $(($(now_s) - started))s"
  else
    log "backup FAILED (exit $rc)"
  fi
  exit "$rc"
}
trap finish EXIT
trap 'exit 143' TERM INT

state_metrics 1

# ---------------------------------------------------------------- 1. replica health
status="$(mysql --defaults-extra-file="$DEFAULTS" --batch --connect-timeout=10 -e 'SHOW REPLICA STATUS\G')" ||
  die "cannot query the replica $MYSQL_HOST"
field() { awk -v k="$1" '{ l = $0; sub(/^ +/, "", l); if (index(l, k ": ") == 1) { print substr(l, length(k) + 3); exit } }' <<<"$status"; }
io="$(field Replica_IO_Running)"
sqlt="$(field Replica_SQL_Running)"
lag="$(field Seconds_Behind_Source)"
source_uuid="$(field Source_UUID)"
[[ "$io" == Yes && "$sqlt" == Yes ]] || die "replication not healthy on $MYSQL_HOST (IO=$io SQL=$sqlt)"
[[ "$lag" =~ ^[0-9]+$ ]] || die "replica lag unknown ($lag)"
((lag < MAX_LAG)) || die "replica is ${lag}s behind (limit ${MAX_LAG}s)"
log "replica healthy (lag ${lag}s, source $source_uuid)"

# ---------------------------------------------------------------- 2. freeze the snapshot
mysql_q "$DEFAULTS" 'STOP REPLICA SQL_THREAD' >/dev/null
sql_thread_stopped=1
gtid_set="$(mysql_q "$DEFAULTS" "SELECT REPLACE(@@GLOBAL.gtid_executed, CHAR(10), '')" | tr -d '\n ')"
[[ -n "$gtid_set" ]] || die "empty gtid_executed on the replica"
server_version="$(mysql_q "$DEFAULTS" 'SELECT @@version')"
ts="$(date -u +%Y%m%dT%H%M%SZ)"
object="mysql/full/$ts/$MYSQL_DATABASE.sql.zst.age"
log "SQL thread stopped; dumping $MYSQL_DATABASE to $(s3_path "$object")"

# ---------------------------------------------------------------- 3. dump | zstd | age | S3
# Byte counts and the ciphertext SHA-256 are taken on the fly through FIFOs (no local copy).
mkfifo "$EG_TMP_DIR/fifo.plain" "$EG_TMP_DIR/fifo.cipher" "$EG_TMP_DIR/fifo.csize"
wc -c <"$EG_TMP_DIR/fifo.plain" >"$EG_TMP_DIR/plain.bytes" &
p_plain=$!
sha256sum <"$EG_TMP_DIR/fifo.cipher" | cut -d' ' -f1 >"$EG_TMP_DIR/cipher.sha256" &
p_sha=$!
wc -c <"$EG_TMP_DIR/fifo.csize" >"$EG_TMP_DIR/cipher.bytes" &
p_csize=$!

set +e
mysqldump --defaults-extra-file="$DEFAULTS" \
  --single-transaction --set-gtid-purged=ON --routines --triggers --events --hex-blob \
  --no-tablespaces --default-character-set=utf8mb4 --databases "$MYSQL_DATABASE" |
  tee "$EG_TMP_DIR/fifo.plain" |
  zstd -q -T"${BACKUP_ZSTD_THREADS:-2}" -"${BACKUP_ZSTD_LEVEL:-6}" -c |
  age -R "$AGE_RECIPIENTS_FILE" |
  tee "$EG_TMP_DIR/fifo.cipher" "$EG_TMP_DIR/fifo.csize" |
  rc rcat "$(s3_path "$object")"
statuses=("${PIPESTATUS[@]}")
set -e
wait "$p_plain" "$p_sha" "$p_csize" || true
names=(mysqldump tee zstd age tee rclone)
for i in "${!statuses[@]}"; do
  ((statuses[i] == 0)) || die "${names[i]} exited ${statuses[i]}; the object (if any) has no manifest and is ignored"
done

# ---------------------------------------------------------------- 4. resume replication
mysql_q "$DEFAULTS" 'START REPLICA SQL_THREAD' >/dev/null
sql_thread_stopped=0
log "SQL thread restarted"

# ---------------------------------------------------------------- 5. manifest (last)
plain_bytes="$(tr -d ' ' <"$EG_TMP_DIR/plain.bytes")"
cipher_bytes="$(tr -d ' ' <"$EG_TMP_DIR/cipher.bytes")"
cipher_sha="$(<"$EG_TMP_DIR/cipher.sha256")"
[[ "$cipher_sha" =~ ^[0-9a-f]{64}$ && "$cipher_bytes" -gt 0 ]] || die "no ciphertext checksum"
finished="$(now_s)"
manifest="$EG_TMP_DIR/manifest.json"
cat >"$manifest" <<EOF
{
  "format": "eg-mysql-full/1",
  "kind": "$KIND",
  "database": $(json_str "$MYSQL_DATABASE"),
  "created_at": $(json_str "$ts"),
  "started_unix": $started,
  "finished_unix": $finished,
  "source_host": $(json_str "$MYSQL_HOST"),
  "source_server_uuid": $(json_str "$source_uuid"),
  "server_version": $(json_str "$server_version"),
  "gtid_executed": $(json_str "$gtid_set"),
  "object": $(json_str "$(basename "$object")"),
  "sql_bytes": $plain_bytes,
  "ciphertext_bytes": $cipher_bytes,
  "ciphertext_sha256": "$cipher_sha",
  "compression": "zstd",
  "encryption": "age (X25519 recipients of BACKUP_AGE_RECIPIENTS)",
  "age_recipients": $(json_str "$(paste -sd, "$AGE_RECIPIENTS_FILE")"),
  "tools": $(tool_versions_json)
}
EOF
rc rcat "$(s3_path "mysql/full/$ts/manifest.json")" <"$manifest"
log "manifest uploaded: sql ${plain_bytes} B, ciphertext ${cipher_bytes} B, sha256 $cipher_sha"

success=1
write_metrics eg_backup_mysql_full.prom <<EOF
# HELP eg_backup_last_success_timestamp_seconds Unix time the last successful backup finished.
# TYPE eg_backup_last_success_timestamp_seconds gauge
eg_backup_last_success_timestamp_seconds{kind="$KIND"} $finished
# HELP eg_backup_last_size_bytes Ciphertext size of the last successful backup.
# TYPE eg_backup_last_size_bytes gauge
eg_backup_last_size_bytes{kind="$KIND"} $cipher_bytes
# HELP eg_backup_last_duration_seconds Duration of the last successful backup.
# TYPE eg_backup_last_duration_seconds gauge
eg_backup_last_duration_seconds{kind="$KIND"} $((finished - started))
EOF
