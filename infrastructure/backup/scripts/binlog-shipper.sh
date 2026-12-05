#!/bin/bash
# Continuous binlog shipping from the MySQL PRIMARY to S3 (step K3S-1 D8, ADR-0122; Deployment
# binlog-shipper, one replica, staging PVC at BINLOG_STAGING_DIR). RPO 5 minutes.
#
#   - Stream: mysqlbinlog --read-from-remote-server --raw --stop-never into
#     <staging>/<server_uuid>/, resuming from the newest local file that the server still has
#     (or, on an empty directory, the oldest file of SHOW BINARY LOGS). If mysqlbinlog exits it is
#     restarted (BINLOG_RESTART_SECONDS backoff). A new server_uuid (a rebuilt primary) gets a new
#     staging directory and a new S3 prefix, so object keys never collide.
#   - Rotate: every BINLOG_ROTATE_SECONDS (300), FLUSH BINARY LOGS on the primary when
#     gtid_executed moved since the last flush, so a closed file exists at least every 5 minutes.
#   - Ship: every BINLOG_SHIP_INTERVAL_SECONDS (30), each closed local file (older than the
#     server's current file, and complete: the local size equals the server's File_size while
#     the server still lists it) without a .shipped marker is age-encrypted and uploaded to
#     <prefix>/mysql/binlog/<server_uuid>/<file>.age, then marked.
#   - Prune: shipped files (and their markers) older than BINLOG_PRUNE_DAYS (2) days.
#   - Liveness: <staging>/.heartbeat is touched every loop (probe of the Deployment).
#
# Environment (Secret files as <NAME>_FILE): MYSQL_HOST (default mysql), MYSQL_BACKUP_USER,
# MYSQL_BACKUP_PASSWORD[_FILE], BINLOG_CONNECTION_SERVER_ID (default 4242, unique in the
# topology), BACKUP_S3_*, S3_BACKUP_ACCESS_KEY_ID[_FILE], S3_BACKUP_SECRET_ACCESS_KEY[_FILE],
# BACKUP_AGE_RECIPIENTS, METRICS_TEXTFILE_DIR (optional).
# Metrics: eg_binlog_last_shipped_timestamp_seconds (last cycle that left no closed file
# unshipped), eg_binlog_pending_files, eg_binlog_stream_up, eg_binlog_shipped_files_total.
set -euo pipefail

EG_COMPONENT=binlog-shipper
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "$0")/lib.sh"

MYSQL_HOST="${MYSQL_HOST:-mysql}"
STAGING="${BINLOG_STAGING_DIR:-/staging}"
ROTATE_S="${BINLOG_ROTATE_SECONDS:-300}"
SHIP_S="${BINLOG_SHIP_INTERVAL_SECONDS:-30}"
RESTART_S="${BINLOG_RESTART_SECONDS:-10}"
PRUNE_DAYS="${BINLOG_PRUNE_DAYS:-2}"
SERVER_ID="${BINLOG_CONNECTION_SERVER_ID:-4242}"
for n in "$ROTATE_S" "$SHIP_S" "$RESTART_S" "$PRUNE_DAYS" "$SERVER_ID"; do
  [[ "$n" =~ ^[0-9]+$ ]] || die "BINLOG_* settings must be integers"
done

init_tmp
DEFAULTS="$EG_TMP_DIR/shipper.cnf"
write_mysql_defaults "$DEFAULTS" "$MYSQL_HOST" "${MYSQL_BACKUP_USER:-$(read_secret MYSQL_BACKUP_USER)}" MYSQL_BACKUP_PASSWORD
write_rclone_config S3_BACKUP_ACCESS_KEY_ID S3_BACKUP_SECRET_ACCESS_KEY
write_age_recipients
scrub_env MYSQL_BACKUP_PASSWORD S3_BACKUP_ACCESS_KEY_ID S3_BACKUP_SECRET_ACCESS_KEY
[[ -d "$STAGING" && -w "$STAGING" ]] || die "staging directory $STAGING is not writable"

stream_pid=''
stream_uuid=''
last_flush=0
last_flushed_gtid=''
last_caught_up=0
shipped_total=0
pending=0

metrics() {
  local up=0
  if [[ -n "$stream_pid" ]] && kill -0 "$stream_pid" 2>/dev/null; then up=1; fi
  write_metrics eg_binlog.prom <<EOF
# HELP eg_binlog_last_shipped_timestamp_seconds Unix time of the last ship cycle that left no closed binlog unshipped.
# TYPE eg_binlog_last_shipped_timestamp_seconds gauge
eg_binlog_last_shipped_timestamp_seconds $last_caught_up
# HELP eg_binlog_pending_files Closed binlog files not yet uploaded.
# TYPE eg_binlog_pending_files gauge
eg_binlog_pending_files $pending
# HELP eg_binlog_stream_up 1 while mysqlbinlog streams from the primary.
# TYPE eg_binlog_stream_up gauge
eg_binlog_stream_up $up
# HELP eg_binlog_shipped_files_total Binlog files uploaded since the shipper started.
# TYPE eg_binlog_shipped_files_total counter
eg_binlog_shipped_files_total $shipped_total
EOF
}

stop_stream() {
  if [[ -n "$stream_pid" ]]; then
    kill "$stream_pid" 2>/dev/null || true
    wait "$stream_pid" 2>/dev/null || true
  fi
  stream_pid=''
}

on_exit() {
  stop_stream
  # The pod is going away: report the stream down rather than leave a stale 1.
  metrics || true
  cleanup_tmp
}
trap on_exit EXIT
trap 'exit 143' TERM INT

# Server binlogs as "name<TAB>size" lines, oldest first.
server_binlogs() {
  mysql_q "$DEFAULTS" 'SHOW BINARY LOGS' | awk -F'\t' '{ print $1 "\t" $2 }'
}

start_stream() {
  local uuid dir list newest start
  uuid="$(mysql_q "$DEFAULTS" 'SELECT @@GLOBAL.server_uuid')" || return 1
  [[ "$uuid" =~ ^[0-9a-f-]{36}$ ]] || {
    log "unexpected server_uuid"
    return 1
  }
  if [[ -n "$stream_uuid" && "$uuid" != "$stream_uuid" ]]; then
    log "primary server_uuid changed ($stream_uuid -> $uuid): new staging directory and S3 prefix"
  fi
  stream_uuid="$uuid"
  dir="$STAGING/$uuid"
  mkdir -p "$dir"
  list="$(server_binlogs)" || return 1
  [[ -n "$list" ]] || {
    log "SHOW BINARY LOGS returned nothing (binary logging off?)"
    return 1
  }
  newest="$(find "$dir" -maxdepth 1 -type f ! -name '*.shipped' ! -name '.*' -printf '%f\n' | sort | tail -n1)"
  if [[ -n "$newest" ]] && cut -f1 <<<"$list" | grep -qxF -- "$newest"; then
    start="$newest"
  else
    [[ -z "$newest" ]] || log "warning: local $newest is no longer on the server; resuming from the oldest server binlog"
    start="$(head -n1 <<<"$list" | cut -f1)"
  fi
  log "streaming from $MYSQL_HOST ($uuid) starting at $start"
  mysqlbinlog --defaults-extra-file="$DEFAULTS" --read-from-remote-server --raw --stop-never \
    --connection-server-id="$SERVER_ID" --result-file="$dir/" "$start" &
  stream_pid=$!
}

ship_file() { # path uuid
  local f="$1" name="${1##*/}" size tmp
  size="$(stat -c %s "$f")"
  # The ciphertext is staged on the PVC, not the tmpfs (a binlog can reach max_binlog_size).
  mkdir -p "$STAGING/.upload"
  tmp="$STAGING/.upload/$name.age"
  if age -R "$AGE_RECIPIENTS_FILE" -o "$tmp" "$f" &&
    rc copyto "$tmp" "$(s3_path "mysql/binlog/$2/$name.age")"; then
    : >"$f.shipped"
    shipped_total=$((shipped_total + 1))
    log "shipped $2/$name ($size B)"
    rm -f "$tmp"
    return 0
  fi
  rm -f "$tmp"
  log "warning: upload of $2/$name failed; retrying next cycle"
  return 1
}

# Uploads every closed, complete, unshipped staging file. For the current server: files older
# than its current binlog whose size matches the server's File_size (while it still lists them).
# For a previous server_uuid (rebuilt primary): every unshipped file, the last one possibly
# partial (mysqlbinlog reads a partial file up to its last complete event).
ship_closed() {
  local list current dir uuid f name size server_size
  [[ -n "$stream_uuid" ]] || return 0
  list="$(server_binlogs)" || return 1
  current="$(tail -n1 <<<"$list" | cut -f1)"
  pending=0
  for dir in "$STAGING"/*/; do
    [[ -d "$dir" ]] || continue
    uuid="$(basename "$dir")"
    [[ "$uuid" =~ ^[0-9a-f-]{36}$ ]] || continue
    while IFS= read -r f; do
      name="${f##*/}"
      [[ -e "$f.shipped" ]] && continue
      if [[ "$uuid" == "$stream_uuid" ]]; then
        # Only files the server has rotated past (sorting by name = by sequence number).
        [[ "$name" < "$current" ]] || continue
        size="$(stat -c %s "$f")"
        server_size="$(awk -F'\t' -v n="$name" '$1 == n { print $2 }' <<<"$list")"
        if [[ -n "$server_size" && "$size" != "$server_size" ]]; then
          pending=$((pending + 1)) # mysqlbinlog is still writing its tail
          continue
        fi
      fi
      ship_file "$f" "$uuid" || pending=$((pending + 1))
    done < <(find "$dir" -maxdepth 1 -type f ! -name '*.shipped' ! -name '.*' | sort)
  done
  # Closed server files that never arrived (stream down): everything after the newest shipped
  # file without a local copy. Without this, a dead stream would look "caught up".
  local newest_shipped n
  newest_shipped="$(find "$STAGING/$stream_uuid" -maxdepth 1 -type f -name '*.shipped' -printf '%f\n' 2>/dev/null | sort | tail -n1)"
  newest_shipped="${newest_shipped%.shipped}"
  while IFS= read -r n; do
    [[ -n "$n" && "$n" < "$current" && "$n" > "$newest_shipped" ]] || continue
    [[ -e "$STAGING/$stream_uuid/$n" ]] || pending=$((pending + 1))
  done < <(cut -f1 <<<"$list")
  if ((pending == 0)); then last_caught_up="$(now_s)"; fi
}

# FLUSH BINARY LOGS when transactions were written since the last flush.
maybe_rotate() {
  local now gtid
  now="$(now_s)"
  ((now - last_flush >= ROTATE_S)) || return 0
  gtid="$(mysql_q "$DEFAULTS" "SELECT REPLACE(@@GLOBAL.gtid_executed, CHAR(10), '')" | tr -d '\n ')" || return 1
  if [[ "$gtid" != "$last_flushed_gtid" ]]; then
    mysql_q "$DEFAULTS" 'FLUSH BINARY LOGS' >/dev/null || return 1
    # The GTID set as of the flush: everything up to it is now in a closed file.
    last_flushed_gtid="$gtid"
  fi
  last_flush="$now"
}

prune() {
  find "$STAGING" -mindepth 2 -maxdepth 2 -type f -name '*.shipped' -mtime +"$PRUNE_DAYS" -print |
    while IFS= read -r marker; do
      rm -f "${marker%.shipped}" "$marker"
    done
  find "$STAGING" -mindepth 1 -maxdepth 1 -type d -empty -delete 2>/dev/null || true
}

log "binlog shipper started (rotate ${ROTATE_S}s, ship every ${SHIP_S}s, prune after ${PRUNE_DAYS}d)"
next_prune=0
while true; do
  if [[ -z "$stream_pid" ]] || ! kill -0 "$stream_pid" 2>/dev/null; then
    if [[ -n "$stream_pid" ]]; then
      wait "$stream_pid" 2>/dev/null && rc_stream=0 || rc_stream=$?
      log "mysqlbinlog exited ($rc_stream); restarting in ${RESTART_S}s"
      stream_pid=''
      metrics
      sleep "$RESTART_S"
    fi
    start_stream || {
      log "warning: cannot start the stream; retrying in ${RESTART_S}s"
      metrics
      sleep "$RESTART_S"
      continue
    }
  fi
  maybe_rotate || log "warning: FLUSH BINARY LOGS failed"
  ship_closed || log "warning: ship cycle failed"
  if (($(now_s) >= next_prune)); then
    prune
    next_prune=$(($(now_s) + 3600))
  fi
  metrics
  # Liveness: the Deployment's probe checks that the loop touched this within 10 minutes.
  : >"$STAGING/.heartbeat"
  sleep "$SHIP_S" &
  wait $! || true
done
