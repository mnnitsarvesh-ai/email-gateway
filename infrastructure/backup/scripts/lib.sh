# shellcheck shell=bash
# Shared helpers of the backup scripts (step K3S-1 D8, ADR-0122). Sourced, never executed.
#
# Secrets: every credential is read from <NAME>_FILE (a mounted Secret file) or, outside
# Kubernetes, from <NAME>; the plain variable is unset after reading. Passwords go into files on
# a private tmpfs directory (EG_TMP_DIR, mode 0700, files 0600):
#   - a MySQL option file passed as --defaults-extra-file (never -p on argv, never MYSQL_PWD in a
#     child's environment);
#   - an rclone config file (S3 keys never on argv or in the environment).
# Nothing here prints a secret value.

EG_TMP_DIR="${EG_TMP_DIR:-/run/eg-backup}"
EG_COMPONENT="${EG_COMPONENT:-eg-backup}"
RCLONE_CONF="$EG_TMP_DIR/rclone.conf"
AGE_RECIPIENTS_FILE="$EG_TMP_DIR/age-recipients.txt"
EG_BACKUP_VERSION=1

log() { printf '%s [%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$EG_COMPONENT" "$*" >&2; }
die() {
  log "ERROR: $*"
  exit 1
}

# Creates a private directory (mode 0700) inside EG_TMP_DIR (a tmpfs mount, possibly owned by root
# with the pod's fsGroup) and points the credential files at it. Call once per script, before
# writing any credential file; it is removed on exit.
init_tmp() {
  umask 077
  mkdir -p "$EG_TMP_DIR"
  [[ -w "$EG_TMP_DIR" ]] || die "$EG_TMP_DIR is not writable"
  EG_TMP_DIR="$(mktemp -d "$EG_TMP_DIR/run.XXXXXX")"
  chmod 0700 "$EG_TMP_DIR"
  RCLONE_CONF="$EG_TMP_DIR/rclone.conf"
  AGE_RECIPIENTS_FILE="$EG_TMP_DIR/age-recipients.txt"
}

# Removes the private directory (credential files). Called from the scripts' exit traps.
cleanup_tmp() {
  case "$EG_TMP_DIR" in
    */run.*) rm -rf "$EG_TMP_DIR" ;;
  esac
}

# read_secret NAME -> prints the value of the file named by $NAME_FILE, else of $NAME.
read_secret() {
  local name="$1" file_var="${1}_FILE"
  if [[ -n "${!file_var:-}" ]]; then
    [[ -r "${!file_var}" ]] || die "$file_var points at an unreadable file"
    # Strip one trailing newline (Secret files written by editors).
    local value
    value="$(<"${!file_var}")"
    printf '%s' "$value"
  else
    printf '%s' "${!name:-}"
  fi
}

# Unsets credentials that came in through the environment, so no child process inherits them.
scrub_env() {
  local name
  for name in "$@"; do unset "$name"; done
}

# write_mysql_defaults FILE HOST USER PASSWORD_NAME
# A [client] option file (mysql, mysqldump, mysqlbinlog all read it) on the tmpfs.
write_mysql_defaults() {
  local file="$1" host="$2" user="$3" password
  password="$(read_secret "$4")"
  [[ -n "$user" ]] || die "no MySQL user for $host"
  [[ -n "$password" ]] || die "$4 (or ${4}_FILE) is required"
  case "$password$user" in
    *[[:space:]\"\\]*) die "$4: whitespace, quotes and backslashes are not supported in option files" ;;
  esac
  (
    umask 077
    printf '[client]\nuser="%s"\npassword="%s"\nhost="%s"\nport=%s\n' \
      "$user" "$password" "$host" "${MYSQL_PORT:-3306}" >"$file"
  )
}

# mysql_q DEFAULTS_FILE SQL -> rows, tab separated, no header.
mysql_q() {
  mysql --defaults-extra-file="$1" --batch --skip-column-names --connect-timeout=10 -e "$2"
}

# write_rclone_config ACCESS_NAME SECRET_NAME
# S3 remote "s3:" from BACKUP_S3_REGION / BACKUP_S3_ENDPOINT / BACKUP_S3_FORCE_PATH_STYLE.
# no_check_bucket + no_head: the backup key may only PutObject (no ListBucket, no GetObject).
write_rclone_config() {
  local access secret provider path_style
  access="$(read_secret "$1")"
  secret="$(read_secret "$2")"
  [[ -n "$access" && -n "$secret" ]] || die "$1 and $2 (or their _FILE variants) are required"
  case "$access$secret" in
    *[[:space:]]*) die "$1/$2 must not contain whitespace" ;;
  esac
  provider=AWS
  [[ -z "${BACKUP_S3_ENDPOINT:-}" ]] || provider=Other
  path_style=false
  [[ "${BACKUP_S3_FORCE_PATH_STYLE:-false}" != true ]] || path_style=true
  (
    umask 077
    {
      echo '[s3]'
      echo 'type = s3'
      echo "provider = $provider"
      echo "access_key_id = $access"
      echo "secret_access_key = $secret"
      echo "region = ${BACKUP_S3_REGION:-us-east-1}"
      [[ -z "${BACKUP_S3_ENDPOINT:-}" ]] || echo "endpoint = $BACKUP_S3_ENDPOINT"
      echo "force_path_style = $path_style"
      echo 'no_check_bucket = true'
      echo 'no_head = true'
      [[ -z "${BACKUP_S3_SSE:-}" ]] || echo "server_side_encryption = $BACKUP_S3_SSE"
    } >"$RCLONE_CONF"
  )
}

# rclone with the private config; never verbose about credentials. --no-check-dest: copyto would
# HEAD the destination first, which the write-only key may not (403).
rc() {
  rclone --config "$RCLONE_CONF" --s3-no-check-bucket --s3-no-head --no-check-dest --stats 0 "$@"
}

# s3_path SUFFIX -> s3:<bucket>/<prefix>/<suffix>
s3_path() {
  local prefix="${BACKUP_S3_PREFIX:-email-gateway}"
  prefix="${prefix#/}"
  prefix="${prefix%/}"
  printf 's3:%s/%s/%s' "${BACKUP_S3_BUCKET:?BACKUP_S3_BUCKET is required}" "$prefix" "$1"
}

# Writes the age recipients file from BACKUP_AGE_RECIPIENTS (comma list of age1... keys).
write_age_recipients() {
  local list="${BACKUP_AGE_RECIPIENTS:-}" entry count=0
  [[ -n "$list" ]] || die "BACKUP_AGE_RECIPIENTS is required"
  : >"$AGE_RECIPIENTS_FILE"
  local IFS=','
  for entry in $list; do
    entry="${entry//[[:space:]]/}"
    [[ -n "$entry" ]] || continue
    [[ "$entry" =~ ^age1[02-9ac-hj-np-z]{58}$ ]] ||
      die "BACKUP_AGE_RECIPIENTS entry $((count + 1)) is not an age X25519 recipient (age1...)"
    printf '%s\n' "$entry" >>"$AGE_RECIPIENTS_FILE"
    count=$((count + 1))
  done
  ((count > 0)) || die "BACKUP_AGE_RECIPIENTS holds no recipient"
}

# write_metrics NAME.prom < content: atomic replace in the node-exporter textfile directory.
# The temporary name does not end in .prom, so the collector never reads a partial file.
write_metrics() {
  local dir="${METRICS_TEXTFILE_DIR:-}" tmp
  if [[ -z "$dir" ]]; then
    cat >/dev/null
    return 0
  fi
  if [[ ! -d "$dir" || ! -w "$dir" ]]; then
    log "warning: metrics directory $dir is not writable; metrics not written"
    cat >/dev/null
    return 0
  fi
  tmp="$(mktemp "$dir/.$1.XXXXXX")"
  cat >"$tmp"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$dir/$1"
}

now_s() { date -u +%s; }

# JSON string escaping for the manifest (values are tool output, never secrets).
json_str() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/}"
  printf '"%s"' "$s"
}

tool_versions_json() {
  printf '{"mysqldump":%s,"zstd":%s,"age":%s,"rclone":%s,"eg_backup":%s}' \
    "$(json_str "$(mysqldump --version 2>/dev/null | head -n1)")" \
    "$(json_str "$(zstd --version 2>/dev/null | head -n1)")" \
    "$(json_str "$(age --version 2>/dev/null | head -n1)")" \
    "$(json_str "$(rclone version 2>/dev/null | head -n1)")" \
    "$EG_BACKUP_VERSION"
}
