#!/bin/bash
# Restores one full backup of mysql-full-backup.sh into a target MySQL (step K3S-1 D8, ADR-0122;
# docs/database/backup-restore.md "Full restore"). Run by the operator in a one-off pod of the
# backup image, with the RESTORE S3 key (Get/List; the in-cluster backup key cannot read) and the
# backup's age PRIVATE key, which is brought in only for the restore (a tmpfs file) and never
# stored in the cluster.
#
#   restore-full.sh --backup <UTC ts>|latest --identity <age key file> [--target-host mysql]
#                   [--work-dir /restore] [--reset-binary-logs] --yes
#
#   1. Downloads manifest.json (a backup without one is incomplete and refused) and the
#      ciphertext, and verifies the ciphertext SHA-256 against the manifest BEFORE decrypting.
#   2. Checks the target: the schema must be absent or empty, and its gtid_executed must not
#      overlap the backup's GTID set (a fresh primary data directory has a new server_uuid, so it
#      never does). An in-place restore over the SAME server needs --reset-binary-logs, which runs
#      RESET BINARY LOGS AND GTIDS (destroys that server's binlogs: ship them first).
#   3. age -d | zstd -d | mysql as root. The dump sets gtid_purged to the backup's set, so a later
#      pitr-replay.sh skips every transaction already contained in it.
#
# Environment: MYSQL_ROOT_PASSWORD[_FILE], S3_RESTORE_ACCESS_KEY_ID[_FILE],
# S3_RESTORE_SECRET_ACCESS_KEY[_FILE], BACKUP_S3_BUCKET, BACKUP_S3_PREFIX, BACKUP_S3_REGION,
# BACKUP_S3_ENDPOINT, BACKUP_S3_FORCE_PATH_STYLE. Prints the restored GTID set, never a secret.
set -euo pipefail

EG_COMPONENT=restore-full
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "$0")/lib.sh"

backup=''
identity=''
target_host=mysql
work_dir=/restore
reset_binlogs=0
yes=0
usage() { sed -n '8,10p' "$0" >&2; }
while (($# > 0)); do
  case "$1" in
    --backup) backup="${2:?}"; shift 2 ;;
    --identity) identity="${2:?}"; shift 2 ;;
    --target-host) target_host="${2:?}"; shift 2 ;;
    --work-dir) work_dir="${2:?}"; shift 2 ;;
    --reset-binary-logs) reset_binlogs=1; shift ;;
    --yes) yes=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) usage; die "unknown argument $1" ;;
  esac
done
[[ -n "$backup" && -n "$identity" ]] || { usage; die "--backup and --identity are required"; }
[[ -r "$identity" ]] || die "identity file is not readable"
((yes)) || die "this overwrites schema data on $target_host: pass --yes"
[[ "$backup" == latest || "$backup" =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || die "--backup must be a UTC timestamp (YYYYMMDDTHHMMSSZ) or latest"

init_tmp
trap cleanup_tmp EXIT
ROOT_CNF="$EG_TMP_DIR/root.cnf"
write_mysql_defaults "$ROOT_CNF" "$target_host" root MYSQL_ROOT_PASSWORD
write_rclone_config S3_RESTORE_ACCESS_KEY_ID S3_RESTORE_SECRET_ACCESS_KEY
scrub_env MYSQL_ROOT_PASSWORD S3_RESTORE_ACCESS_KEY_ID S3_RESTORE_SECRET_ACCESS_KEY
mkdir -p "$work_dir"
started="$(now_s)"

# manifest_field FILE KEY -> value of a top-level "key": "string" or "key": number.
manifest_field() {
  sed -n -E "s/^  \"$2\": \"?([^\"]*)\"?,?$/\\1/p" "$1" | head -n1
}

if [[ "$backup" == latest ]]; then
  # Newest backup directory that has a manifest (an incomplete run has none).
  backup=''
  while IFS= read -r d; do
    d="${d%/}"
    if rc lsf "$(s3_path "mysql/full/$d/")" 2>/dev/null | grep -qx manifest.json; then backup="$d"; fi
  done < <(rc lsf --dirs-only "$(s3_path mysql/full/)" | sort)
  [[ -n "$backup" ]] || die "no complete backup (with manifest.json) under $(s3_path mysql/full/)"
  log "latest complete backup: $backup"
fi

manifest="$work_dir/manifest-$backup.json"
rc copyto "$(s3_path "mysql/full/$backup/manifest.json")" "$manifest" ||
  die "backup $backup has no manifest.json: incomplete, refusing to restore"
[[ "$(manifest_field "$manifest" format)" == eg-mysql-full/1 ]] || die "unknown manifest format"
object="$(manifest_field "$manifest" object)"
want_sha="$(manifest_field "$manifest" ciphertext_sha256)"
gtid_set="$(manifest_field "$manifest" gtid_executed)"
database="$(manifest_field "$manifest" database)"
[[ "$object" =~ ^[A-Za-z0-9_.-]+$ && "$want_sha" =~ ^[0-9a-f]{64}$ && "$database" =~ ^[A-Za-z0-9_]+$ ]] ||
  die "manifest fields invalid"
[[ "$gtid_set" =~ ^[0-9a-f:,-]+$ ]] || die "manifest gtid_executed invalid"

cipher="$work_dir/$object"
log "downloading $backup/$object"
dl_started="$(now_s)"
rc copyto "$(s3_path "mysql/full/$backup/$object")" "$cipher"
got_sha="$(sha256sum "$cipher" | cut -d' ' -f1)"
[[ "$got_sha" == "$want_sha" ]] || die "ciphertext SHA-256 mismatch (manifest $want_sha, downloaded $got_sha): refusing"
log "ciphertext verified ($(stat -c %s "$cipher") B, sha256 ok) in $(($(now_s) - dl_started))s"

# ---------------------------------------------------------------- target checks
tables="$(mysql_q "$ROOT_CNF" "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = '$database'")"
[[ "$tables" == 0 ]] || die "target schema $database on $target_host has $tables tables; restore into an empty schema (fresh data directory)"
disjoint="$(mysql_q "$ROOT_CNF" "SELECT GTID_SUBSET('$gtid_set', GTID_SUBTRACT('$gtid_set', @@GLOBAL.gtid_executed))")"
if [[ "$disjoint" != 1 ]]; then
  ((reset_binlogs)) || die "target gtid_executed overlaps the backup's GTID set (same server). Restore into a fresh data directory, or pass --reset-binary-logs after shipping its binlogs"
  log "RESET BINARY LOGS AND GTIDS on $target_host (--reset-binary-logs)"
  mysql_q "$ROOT_CNF" 'RESET BINARY LOGS AND GTIDS' >/dev/null
fi

# ---------------------------------------------------------------- load
log "loading into $target_host (age -d | zstd -d | mysql)"
load_started="$(now_s)"
set +e
age -d -i "$identity" "$cipher" | zstd -d -q -c |
  mysql --defaults-extra-file="$ROOT_CNF" --default-character-set=utf8mb4 --binary-mode
statuses=("${PIPESTATUS[@]}")
set -e
names=(age zstd mysql)
for i in "${!statuses[@]}"; do
  ((statuses[i] == 0)) || die "${names[i]} exited ${statuses[i]}: the target holds a partial restore; recreate it before retrying"
done
rm -f "$cipher"

restored_tables="$(mysql_q "$ROOT_CNF" "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = '$database'")"
purged="$(mysql_q "$ROOT_CNF" "SELECT REPLACE(@@GLOBAL.gtid_purged, CHAR(10), '')" | tr -d '\n ')"
log "restored $backup: $restored_tables tables in $database; load $(($(now_s) - load_started))s, total $(($(now_s) - started))s"
log "target gtid_purged now: $purged"
log "next: pitr-replay.sh (binlogs after the backup), then mysql-grants, migrate status, replica re-seed"
