#!/usr/bin/env bash
# Key-custody bundle of the single-node k3s target (step K3S-1 D10, OPS-01, ADR-0122;
# docs/deployment/single-node-k3s.md "Key custody"). Run by the operator ON THE HOST (it reads the
# k3s files), never in the cluster:
#
#   scripts/export-key-bundle.sh --kubeconfig <file> \
#     --custodian-a <age1...|recipients file> --custodian-b <age1...|recipients file> \
#     --encryption-config /var/lib/rancher/k3s/server/cred/encryption-config.json \
#     --server-token /var/lib/rancher/k3s/server/token \
#     [--backup-age-identity <file>] --out <path on offline media>
#
#   1. Reads the fixed list of key-bearing Secrets (key-bundle.lib.sh), the rotation keys
#      (previous key / key id) that are present (the others are recorded as absent), the archive
#      root key id, the k3s secrets-encryption config and server token, and optionally the backup
#      age PRIVATE key (held by the custodians under the same procedure).
#   2. Writes manifest.json (SHA-256 and size per item, never a value) and a tar of both.
#   3. Encrypts TWICE in sequence: age to custodian A, then age to custodian B. Decryption needs
#      both identities (B's, then A's): dual control. A single age run with both recipients would
#      let either custodian decrypt alone.
#   4. Writes <out> (mode 0600). Never an S3 or other URL: two copies on offline media.
#   Re-run (and verify) after EVERY rotation step: a bundle taken before a previous key was added,
#   or before it was removed, no longer matches the live Secrets.
#   Restore on a replacement machine: import-key-bundle.sh (docs/runbooks/single-node.md).
# Prints item names and hashes, never a value. Work files live on /dev/shm (or $TMPDIR, mode
# 0700) and are removed on exit. Needs kubectl and age on the host.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR source=key-bundle.lib.sh
. "$here/key-bundle.lib.sh"

kubeconfig="${KUBECONFIG:-}"
custodian_a=''
custodian_b=''
enc_config=''
server_token=''
backup_identity=''
out=''
force=0
while (($# > 0)); do
  case "$1" in
    --kubeconfig) kubeconfig="${2:?}"; shift 2 ;;
    --custodian-a) custodian_a="${2:?}"; shift 2 ;;
    --custodian-b) custodian_b="${2:?}"; shift 2 ;;
    --encryption-config) enc_config="${2:?}"; shift 2 ;;
    --server-token) server_token="${2:?}"; shift 2 ;;
    --backup-age-identity) backup_identity="${2:?}"; shift 2 ;;
    --out) out="${2:?}"; shift 2 ;;
    --force) force=1; shift ;;
    -h | --help) sed -n '2,28p' "$0"; exit 0 ;;
    *) kb_die "unknown argument $1" ;;
  esac
done
[[ -n "$kubeconfig" && -r "$kubeconfig" ]] || kb_die "--kubeconfig <readable file> is required"
[[ -n "$custodian_a" && -n "$custodian_b" ]] || kb_die "--custodian-a and --custodian-b are required"
[[ "$custodian_a" != "$custodian_b" ]] || kb_die "the two custodians must be different people (keys)"
[[ -n "$enc_config" && -r "$enc_config" ]] || kb_die "--encryption-config <k3s cred/encryption-config.json> is required (run on the host, as root)"
[[ -n "$server_token" && -r "$server_token" ]] || kb_die "--server-token <k3s server/token> is required"
[[ -z "$backup_identity" || -r "$backup_identity" ]] || kb_die "--backup-age-identity is not readable"
[[ -n "$out" ]] || kb_die "--out <path on offline media> is required"
case "$out" in
  *://* | s3:*) kb_die "--out must be a local path on offline media, never a bucket or URL" ;;
esac
[[ ! -e "$out" || "$force" == 1 ]] || kb_die "$out exists (pass --force to replace it)"
command -v age >/dev/null || kb_die "age is not installed on this host"
# (no mapfile: the script also runs under the bash 3.2 of macOS workstations)
args_a=()
while IFS= read -r arg; do args_a+=("$arg"); done < <(kb_recipient_args "$custodian_a")
args_b=()
while IFS= read -r arg; do args_b+=("$arg"); done < <(kb_recipient_args "$custodian_b")

K=(kubectl --kubeconfig "$kubeconfig")
work="$(kb_workdir)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/items"

entries=()
add_item() { # relative-path
  local f="$work/$1"
  entries+=("{\"path\":\"$1\",\"sha256\":\"$(kb_sha256 "$f")\",\"bytes\":$(wc -c <"$f" | tr -d ' ')}")
  # Names only: a hash of a short value (an id such as "1") would reveal it.
  kb_log "  $1"
}

kb_log "reading ${#KEY_BUNDLE_SECRETS[@]} Secret keys from namespace $NS"
for item in "${KEY_BUNDLE_SECRETS[@]}"; do
  secret="${item%%/*}"
  key="${item#*/}"
  mkdir -p "$work/items/secret/$secret"
  kb_secret_value "$secret" "$key" "$work/items/secret/$secret/$key"
  add_item "items/secret/$secret/$key"
done
# Rotation keys (previous key / key id): exported when present, recorded as absent otherwise.
absent=()
for item in "${KEY_BUNDLE_OPTIONAL[@]}"; do
  secret="${item%%/*}"
  key="${item#*/}"
  if kb_secret_has "$secret" "$key"; then
    mkdir -p "$work/items/secret/$secret"
    kb_secret_value "$secret" "$key" "$work/items/secret/$secret/$key"
    add_item "items/secret/$secret/$key"
  else
    absent+=("\"items/secret/$item\"")
  fi
done
kb_log "${#absent[@]} optional rotation keys absent (no rotation in progress for them)"
cm="$(kb_config_map)"
mkdir -p "$work/items/config"
for key in "${KEY_BUNDLE_CONFIG[@]}"; do
  kb_config_value "$cm" "$key" "$work/items/config/$key"
  add_item "items/config/$key"
done
mkdir -p "$work/items/k3s"
cp "$enc_config" "$work/items/k3s/encryption-config.json"
add_item items/k3s/encryption-config.json
cp "$server_token" "$work/items/k3s/server-token"
add_item items/k3s/server-token
if [[ -n "$backup_identity" ]]; then
  mkdir -p "$work/items/backup"
  cp "$backup_identity" "$work/items/backup/age-identity.txt"
  add_item items/backup/age-identity.txt
fi

{
  printf '{\n"format": "%s",\n"created_at": "%s",\n' "$BUNDLE_FORMAT" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '"cluster_server": "%s",\n' "$("${K[@]}" config view --minify -o jsonpath='{.clusters[0].cluster.server}')"
  printf '"encryption": "age to custodian A, then age to custodian B (decrypt with B, then A)",\n'
  absent_list=''
  if ((${#absent[@]} > 0)); then absent_list="$(IFS=,; printf '%s' "${absent[*]}")"; fi
  printf '"absent": [%s],\n' "$absent_list"
  printf '"items": [\n'
  last=$((${#entries[@]} - 1))
  for i in "${!entries[@]}"; do
    if ((i < last)); then printf '%s,\n' "${entries[i]}"; else printf '%s\n' "${entries[i]}"; fi
  done
  printf ']\n}\n'
} >"$work/manifest.json"

umask 077
tmp_out="$out.partial.$$"
tar -C "$work" -cf - manifest.json items |
  age "${args_a[@]}" |
  age "${args_b[@]}" >"$tmp_out"
chmod 0600 "$tmp_out"
mv -f "$tmp_out" "$out"
kb_log "wrote $out (${#entries[@]} items, $(wc -c <"$out" | tr -d ' ') bytes, sha256 $(kb_sha256 "$out"))"
kb_log "copy it to the second offline medium, then run verify-key-bundle.sh with both custodians"
