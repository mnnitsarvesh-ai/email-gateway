#!/usr/bin/env bash
# Canary check of a key-custody bundle (step K3S-1 D10, OPS-01, ADR-0122). Both custodians take
# part: the bundle is decrypted with custodian B's identity, then custodian A's; every item's
# SHA-256 is checked against the manifest and compared with the LIVE value (the Secrets and the
# config through kubectl; the k3s files when their paths are given). The optional rotation keys
# (previous key / key id) must be in the bundle exactly when they are live. Run after every key
# rotation step (with a fresh export) and quarterly (docs/deployment/single-node-k3s.md "Key
# custody").
#
#   scripts/verify-key-bundle.sh --kubeconfig <file> --bundle <path> \
#     --identity-b <custodian B age identity> --identity-a <custodian A age identity> \
#     [--encryption-config <k3s cred/encryption-config.json>] [--server-token <k3s server/token>]
#
# Exit 0 when every item matches, 1 otherwise. Prints item names and OK/MISMATCH, never a value.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR source=key-bundle.lib.sh
. "$here/key-bundle.lib.sh"

kubeconfig="${KUBECONFIG:-}"
bundle=''
identity_a=''
identity_b=''
enc_config=''
server_token=''
while (($# > 0)); do
  case "$1" in
    --kubeconfig) kubeconfig="${2:?}"; shift 2 ;;
    --bundle) bundle="${2:?}"; shift 2 ;;
    --identity-a) identity_a="${2:?}"; shift 2 ;;
    --identity-b) identity_b="${2:?}"; shift 2 ;;
    --encryption-config) enc_config="${2:?}"; shift 2 ;;
    --server-token) server_token="${2:?}"; shift 2 ;;
    -h | --help) sed -n '2,14p' "$0"; exit 0 ;;
    *) kb_die "unknown argument $1" ;;
  esac
done
[[ -n "$kubeconfig" && -r "$kubeconfig" ]] || kb_die "--kubeconfig <readable file> is required"
[[ -n "$bundle" && -r "$bundle" ]] || kb_die "--bundle <readable file> is required"
[[ -n "$identity_a" && -r "$identity_a" && -n "$identity_b" && -r "$identity_b" ]] ||
  kb_die "--identity-a and --identity-b (both custodians) are required"
command -v age >/dev/null || kb_die "age is not installed on this host"

K=(kubectl --kubeconfig "$kubeconfig")
work="$(kb_workdir)"
trap 'rm -rf "$work"' EXIT

# Outer layer: custodian B; inner layer: custodian A.
if ! age -d -i "$identity_b" "$bundle" | age -d -i "$identity_a" | tar -C "$work" -xf -; then
  kb_die "cannot decrypt the bundle with these identities (outer B, inner A)"
fi
[[ -r "$work/manifest.json" ]] || kb_die "bundle has no manifest.json"
bundle_format="$(sed -n 's/^"format": "\(.*\)",$/\1/p' "$work/manifest.json")"
[[ "$bundle_format" =~ ^($BUNDLE_FORMATS_ACCEPTED)$ ]] || kb_die "unknown bundle format"

failures=0
checked=0
live="$work/.live"
report() { # status path
  if [[ "$1" == OK ]]; then kb_log "  OK        $2"; else
    kb_log "  MISMATCH  $2 ($1)"
    failures=$((failures + 1))
  fi
}

# SHA-256 of a manifest item (no associative arrays: bash 3.2 of macOS workstations too).
manifest_sha() {
  local line
  while IFS= read -r line; do
    if [[ "$line" =~ \"path\":\"([^\"]+)\",\"sha256\":\"([0-9a-f]{64})\" && "${BASH_REMATCH[1]}" == "$1" ]]; then
      printf '%s' "${BASH_REMATCH[2]}"
      return 0
    fi
  done <"$work/manifest.json"
}

expected=()
for item in "${KEY_BUNDLE_SECRETS[@]}"; do expected+=("items/secret/$item"); done
for key in "${KEY_BUNDLE_CONFIG[@]}"; do expected+=("items/config/$key"); done
expected+=(items/k3s/encryption-config.json items/k3s/server-token)

cm="$(kb_config_map)"
for path in "${expected[@]}"; do
  checked=$((checked + 1))
  want="$(manifest_sha "$path")"
  [[ -n "$want" ]] || {
    report "not in the bundle" "$path"
    continue
  }
  [[ -r "$work/$path" && "$(kb_sha256 "$work/$path")" == "$want" ]] || {
    report "bundle content does not match its manifest" "$path"
    continue
  }
  case "$path" in
    items/secret/*)
      rest="${path#items/secret/}"
      kb_secret_value "${rest%%/*}" "${rest#*/}" "$live"
      ;;
    items/config/*)
      kb_config_value "$cm" "${path#items/config/}" "$live"
      ;;
    items/k3s/encryption-config.json)
      if [[ -z "$enc_config" ]]; then
        kb_log "  SKIPPED   $path (no --encryption-config; bundle integrity checked)"
        continue
      fi
      cp "$enc_config" "$live"
      ;;
    items/k3s/server-token)
      if [[ -z "$server_token" ]]; then
        kb_log "  SKIPPED   $path (no --server-token; bundle integrity checked)"
        continue
      fi
      cp "$server_token" "$live"
      ;;
  esac
  if [[ "$(kb_sha256 "$live")" == "$want" ]]; then report OK "$path"; else report "live value differs" "$path"; fi
  rm -f "$live"
done
# Rotation keys: present in the bundle and live with the same value, or absent on both sides.
for item in "${KEY_BUNDLE_OPTIONAL[@]}"; do
  path="items/secret/$item"
  checked=$((checked + 1))
  want="$(manifest_sha "$path")"
  live_sha="$(kb_secret_sha "${item%%/*}" "${item#*/}")"
  if [[ -z "$want" ]]; then
    if [[ "$live_sha" == absent ]]; then
      kb_log "  OK        $path (absent in the bundle and live)"
    else
      report "live key not in the bundle (a rotation step after the export)" "$path"
    fi
    continue
  fi
  if [[ ! -r "$work/$path" || "$(kb_sha256 "$work/$path")" != "$want" ]]; then
    report "bundle content does not match its manifest" "$path"
  elif [[ "$live_sha" == absent ]]; then
    report "in the bundle but no longer live (a rotation step after the export)" "$path"
  elif [[ "$live_sha" == "$want" ]]; then
    report OK "$path"
  else
    report "live value differs" "$path"
  fi
done
backup_sha="$(manifest_sha items/backup/age-identity.txt)"
if [[ -n "$backup_sha" ]]; then
  if [[ "$(kb_sha256 "$work/items/backup/age-identity.txt")" == "$backup_sha" ]]; then
    kb_log "  OK        items/backup/age-identity.txt (bundle integrity; not stored in the cluster)"
  else
    report "bundle content does not match its manifest" items/backup/age-identity.txt
  fi
fi

if ((failures > 0)); then
  kb_log "bundle verification FAILED: $failures of $checked items (export a new bundle after a rotation)"
  exit 1
fi
kb_log "bundle verified: $checked items match the live values"
