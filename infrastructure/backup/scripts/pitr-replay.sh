#!/bin/bash
# Point-in-time recovery: replays shipped binlogs on top of a restored full backup (step K3S-1 D8,
# ADR-0122; docs/database/backup-restore.md "PITR replay"). Same one-off pod as restore-full.sh
# (restore S3 key, age private key on a tmpfs).
#
#   pitr-replay.sh --server-uuid <uuid>|--backup <UTC ts> --identity <age key file>
#                  [--from-file binlog.000123] [--target-host mysql] [--work-dir /restore]
#                  ( --decode-to <file> | --apply [--exclude-gtids <set>] [--stop-datetime <t>] )
#
#   --backup <ts>       take the source server_uuid from that backup's manifest.json
#   --decode-to <file>  download + decrypt, then write the decoded events (mysqlbinlog -vv
#                       --base64-output=DECODE-ROWS) to <file> and stop: grep it for the bad
#                       statement and its GTID (the "SET @@SESSION.GTID_NEXT= '<uuid>:<n>'" line
#                       above it). Nothing is applied.
#   --apply             replay into the target as root: mysqlbinlog [--exclude-gtids]
#                       [--stop-datetime] <files...> | mysql. Transactions already in the target's
#                       gtid_executed (the restored backup's gtid_purged) are skipped by the server
#                       (GTID auto-skip), so the overlap with the full backup needs no position.
#   --stop-datetime     'YYYY-MM-DD HH:MM:SS' in UTC (server and image run in UTC)
#
# Environment as restore-full.sh. Prints file names, counts and GTIDs, never a secret.
set -euo pipefail

EG_COMPONENT=pitr-replay
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "$0")/lib.sh"

uuid=''
backup=''
identity=''
from_file=''
target_host=mysql
work_dir=/restore
decode_to=''
apply=0
exclude_gtids=''
stop_datetime=''
usage() { sed -n '6,9p' "$0" >&2; }
while (($# > 0)); do
  case "$1" in
    --server-uuid) uuid="${2:?}"; shift 2 ;;
    --backup) backup="${2:?}"; shift 2 ;;
    --identity) identity="${2:?}"; shift 2 ;;
    --from-file) from_file="${2:?}"; shift 2 ;;
    --target-host) target_host="${2:?}"; shift 2 ;;
    --work-dir) work_dir="${2:?}"; shift 2 ;;
    --decode-to) decode_to="${2:?}"; shift 2 ;;
    --apply) apply=1; shift ;;
    --exclude-gtids) exclude_gtids="${2:?}"; shift 2 ;;
    --stop-datetime) stop_datetime="${2:?}"; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) usage; die "unknown argument $1" ;;
  esac
done
[[ -n "$identity" && -r "$identity" ]] || die "--identity <readable age key file> is required"
[[ -n "$decode_to" || "$apply" == 1 ]] || die "choose --decode-to <file> or --apply"
[[ -z "$decode_to" || "$apply" == 0 ]] || die "--decode-to and --apply are exclusive"
[[ -z "$exclude_gtids" || "$exclude_gtids" =~ ^[0-9a-f:,-]+$ ]] || die "--exclude-gtids must be a GTID set"
[[ -z "$stop_datetime" || "$stop_datetime" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}\ [0-9]{2}:[0-9]{2}:[0-9]{2}$ ]] ||
  die "--stop-datetime must be 'YYYY-MM-DD HH:MM:SS' (UTC)"
[[ -z "$from_file" || "$from_file" =~ ^[A-Za-z0-9_.-]+$ ]] || die "--from-file must be a binlog file name"

init_tmp
trap cleanup_tmp EXIT
write_rclone_config S3_RESTORE_ACCESS_KEY_ID S3_RESTORE_SECRET_ACCESS_KEY
ROOT_CNF="$EG_TMP_DIR/root.cnf"
if ((apply)); then write_mysql_defaults "$ROOT_CNF" "$target_host" root MYSQL_ROOT_PASSWORD; fi
scrub_env MYSQL_ROOT_PASSWORD S3_RESTORE_ACCESS_KEY_ID S3_RESTORE_SECRET_ACCESS_KEY
mkdir -p "$work_dir/binlog-cipher" "$work_dir/binlog-plain"
started="$(now_s)"

if [[ -z "$uuid" ]]; then
  [[ "$backup" =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || die "--server-uuid or --backup <UTC ts> is required"
  rc copyto "$(s3_path "mysql/full/$backup/manifest.json")" "$work_dir/manifest-$backup.json"
  uuid="$(sed -n -E 's/^  "source_server_uuid": "([0-9a-f-]+)",?$/\1/p' "$work_dir/manifest-$backup.json")"
fi
[[ "$uuid" =~ ^[0-9a-f-]{36}$ ]] || die "invalid server uuid"

# ---------------------------------------------------------------- download + decrypt
mapfile -t objects < <(rc lsf --files-only "$(s3_path "mysql/binlog/$uuid/")" | grep -E '\.age$' | sort)
((${#objects[@]} > 0)) || die "no shipped binlogs under $(s3_path "mysql/binlog/$uuid/")"
files=()
for obj in "${objects[@]}"; do
  name="${obj%.age}"
  [[ "$name" =~ ^[A-Za-z0-9_.-]+$ ]] || die "unexpected object name"
  if [[ -n "$from_file" && "$name" < "$from_file" ]]; then continue; fi
  rc copyto "$(s3_path "mysql/binlog/$uuid/$obj")" "$work_dir/binlog-cipher/$obj"
  age -d -i "$identity" -o "$work_dir/binlog-plain/$name" "$work_dir/binlog-cipher/$obj"
  rm -f "$work_dir/binlog-cipher/$obj"
  files+=("$work_dir/binlog-plain/$name")
done
((${#files[@]} > 0)) || die "no binlog at or after ${from_file:-the first file}"
log "decrypted ${#files[@]} binlog file(s) of $uuid (${files[0]##*/} .. ${files[-1]##*/}) in $(($(now_s) - started))s"

opts=()
[[ -z "$exclude_gtids" ]] || opts+=("--exclude-gtids=$exclude_gtids")
[[ -z "$stop_datetime" ]] || opts+=("--stop-datetime=$stop_datetime")

if [[ -n "$decode_to" ]]; then
  mysqlbinlog --no-defaults -vv --base64-output=DECODE-ROWS "${opts[@]}" "${files[@]}" >"$decode_to"
  log "decoded events written to $decode_to ($(wc -l <"$decode_to") lines). Find the statement, then the GTID_NEXT line above it."
  exit 0
fi

# ---------------------------------------------------------------- apply
before="$(mysql_q "$ROOT_CNF" "SELECT REPLACE(@@GLOBAL.gtid_executed, CHAR(10), '')" | tr -d '\n ')"
log "target gtid_executed before replay: $before"
[[ -z "$exclude_gtids" ]] || log "excluding $exclude_gtids"
[[ -z "$stop_datetime" ]] || log "stopping before $stop_datetime UTC"
replay_started="$(now_s)"
set +e
mysqlbinlog --no-defaults "${opts[@]}" "${files[@]}" |
  mysql --defaults-extra-file="$ROOT_CNF" --binary-mode
statuses=("${PIPESTATUS[@]}")
set -e
((statuses[0] == 0)) || die "mysqlbinlog exited ${statuses[0]}"
((statuses[1] == 0)) || die "mysql exited ${statuses[1]} during the replay (the target is partially replayed; GTID auto-skip makes a re-run safe after fixing the cause)"
after="$(mysql_q "$ROOT_CNF" "SELECT REPLACE(@@GLOBAL.gtid_executed, CHAR(10), '')" | tr -d '\n ')"
log "replay done in $(($(now_s) - replay_started))s (total $(($(now_s) - started))s)"
log "target gtid_executed after replay: $after"
rm -rf "$work_dir/binlog-plain" "$work_dir/binlog-cipher"
