#!/bin/sh
# redis-dkim entrypoint (step 2.2 D12, ADR-0020): a dedicated Redis holding the DKIM signing keys
# of active, outbound-enabled domains. Renders the ACL file into a tmpfs (mode 0600, passwords
# stored as SHA-256 hashes, never in plaintext), then runs Redis without any persistence: keys
# never touch a disk outside MySQL ciphertext. After a restart the api's publisher refills it
# within one sync interval; until then the reinject-outbound policy defers (fail closed).
#
# Users (exactly the grants of D12):
#   default      off
#   dkim-writer  api DkimSigningPublisher: read/write both hashes, MULTI/EXEC
#   dkim-reader  rspamd-outbound: HGET (+SELECT; Rspamd sends AUTH, then HGET, and SELECT only
#                when a database is configured, see lua_redis.lua / lua_dkim_tools.lua)
#   dkim-probe   smtp-adapter selector probe: read-only on dkim_selectors, never dkim_keys
#   dkim-monitor optional (step K3S-1 D11): the Prometheus redis-exporter of the single-node k3s
#                target. PING, INFO, CLIENT LIST, CONFIG GET and LATENCY only; no key, channel or
#                other command access. Rendered only when REDIS_DKIM_MONITOR_PASSWORD is set
#                (same validation as the other passwords); Compose never sets it.
set -eu

die() {
  echo "redis-dkim-entrypoint: $*; refusing to start" >&2
  exit 64
}

# Each password may come from a file instead: <VAR>_FILE names a mounted Secret file (the
# single-node k3s target, step K3S-1; Compose passes the plain variables). A set variable wins; the
# value stays a shell variable (never exported to Redis).
file_env() {
  eval "_file=\${${1}_FILE:-}"
  eval "_cur=\${$1:-}"
  if [ -z "$_cur" ] && [ -n "$_file" ]; then
    [ -r "$_file" ] || die "${1}_FILE ($_file) is not readable"
    _val=$(cat "$_file")
    eval "$1=\$_val"
  fi
}
for _var in REDIS_DKIM_WRITER_PASSWORD REDIS_DKIM_READER_PASSWORD REDIS_DKIM_PROBE_PASSWORD \
  REDIS_DKIM_MONITOR_PASSWORD; do
  file_env "$_var"
done
unset _var _file _cur _val

acl_dir=/run/redis-dkim
acl_file=$acl_dir/users.acl

hash_of() {
  printf '%s' "$1" | sha256sum | cut -d' ' -f1
}

check_secret() {
  eval "_value=\${$1:-}"
  [ -n "$_value" ] || die "$1 is required"
  [ "${#_value}" -ge 32 ] || die "$1 must be at least 32 characters"
  case "$_value" in
    *[[:space:]]*) die "$1 must not contain whitespace" ;;
  esac
}

check_secret REDIS_DKIM_WRITER_PASSWORD
check_secret REDIS_DKIM_READER_PASSWORD
check_secret REDIS_DKIM_PROBE_PASSWORD

writer_hash=$(hash_of "$REDIS_DKIM_WRITER_PASSWORD")
reader_hash=$(hash_of "$REDIS_DKIM_READER_PASSWORD")
probe_hash=$(hash_of "$REDIS_DKIM_PROBE_PASSWORD")
monitor_line=''
if [ -n "${REDIS_DKIM_MONITOR_PASSWORD:-}" ]; then
  check_secret REDIS_DKIM_MONITOR_PASSWORD
  monitor_hash=$(hash_of "$REDIS_DKIM_MONITOR_PASSWORD")
  monitor_line="user dkim-monitor on #$monitor_hash resetkeys resetchannels -@all +ping +info +client|list +config|get +latency"
else
  echo "redis-dkim-entrypoint: notice: REDIS_DKIM_MONITOR_PASSWORD not set; dkim-monitor user not created" >&2
fi
unset REDIS_DKIM_WRITER_PASSWORD REDIS_DKIM_READER_PASSWORD REDIS_DKIM_PROBE_PASSWORD REDIS_DKIM_MONITOR_PASSWORD

umask 077
mkdir -p "$acl_dir"
cat > "$acl_file" <<EOF
user default off resetpass resetkeys resetchannels -@all
user dkim-writer on #$writer_hash resetchannels ~dkim_selectors ~dkim_keys -@all +ping +hget +hgetall +hkeys +hset +hdel +hexists +multi +exec +del
user dkim-reader on #$reader_hash resetchannels ~dkim_selectors ~dkim_keys -@all +ping +hget +select
user dkim-probe on #$probe_hash resetchannels %R~dkim_selectors -@all +ping +hexists +hget
EOF
if [ -n "$monitor_line" ]; then
  printf '%s\n' "$monitor_line" >> "$acl_file"
fi
chown -R redis:redis "$acl_dir"
chmod 0700 "$acl_dir"
chmod 0600 "$acl_file"

cd /data
exec setpriv --reuid redis --regid redis --clear-groups redis-server \
  --port 6379 \
  --bind 0.0.0.0 \
  --aclfile "$acl_file" \
  --save '' \
  --appendonly no \
  --maxmemory 64mb \
  --maxmemory-policy noeviction
