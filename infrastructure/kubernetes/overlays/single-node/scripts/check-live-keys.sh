#!/usr/bin/env bash
# Guard of `deploy.sh data` (step K3S-1 D10, ADR-0122): refuses to apply a secrets.yaml whose
# key-bearing values (the key-custody bundle's list, key-bundle.lib.sh) differ from the LIVE
# Secrets of the cluster. Applying a new data encryption key, archive root key, credential key,
# pepper, ... over the live one makes the stored data unreadable; on a replacement machine the
# bundle must be imported first (import-key-bundle.sh). Compares SHA-256 digests only.
#
#   scripts/check-live-keys.sh --kubeconfig <file> --secrets <generated/secrets.yaml> \
#     [--allow-key-change]
#
#   - live key present, file value different           -> refused (exit 1), unless
#                                                         --allow-key-change (a deliberate
#                                                         rotation; then export a new bundle)
#   - live rotation key present, missing from the file  -> refused likewise (the apply would keep
#                                                         or drop it depending on history)
#   - live key absent (new cluster, first install)      -> allowed
# Prints item names and the verdict, never a value.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR source=key-bundle.lib.sh
. "$here/key-bundle.lib.sh"

kubeconfig="${KUBECONFIG:-}"
secrets=''
allow=0
while (($# > 0)); do
  case "$1" in
    --kubeconfig) kubeconfig="${2:?}"; shift 2 ;;
    --secrets) secrets="${2:?}"; shift 2 ;;
    --allow-key-change) allow=1; shift ;;
    -h | --help) sed -n '2,17p' "$0"; exit 0 ;;
    *) kb_die "unknown argument $1" ;;
  esac
done
[[ -n "$kubeconfig" && -r "$kubeconfig" ]] || kb_die "--kubeconfig <readable file> is required"
[[ -n "$secrets" && -r "$secrets" ]] || kb_die "--secrets <generated/secrets.yaml> is required"

K=(kubectl --kubeconfig "$kubeconfig")
work="$(kb_workdir)"
trap 'rm -rf "$work"' EXIT

items=("${KEY_BUNDLE_SECRETS[@]}" "${KEY_BUNDLE_OPTIONAL[@]}")
node "$here/secrets-digest.mjs" "$secrets" "${items[@]}" >"$work/file.digests" ||
  kb_die "cannot read $secrets"

changed=0
live_present=0
while read -r item file_sha; do
  live_sha="$(kb_secret_sha "${item%%/*}" "${item#*/}")"
  [[ "$live_sha" == absent ]] && continue
  live_present=$((live_present + 1))
  if [[ "$file_sha" == "$live_sha" ]]; then continue; fi
  changed=$((changed + 1))
  if [[ "$file_sha" == absent ]]; then
    kb_log "  LIVE ONLY  $item (live in the cluster, missing from $secrets)"
  else
    kb_log "  DIFFERS    $item"
  fi
done <"$work/file.digests"

if ((changed == 0)); then
  if ((live_present == 0)); then
    kb_log "no live key Secrets (new cluster): applying $secrets creates them"
    kb_log "  recovering an existing installation? import the key bundle first (import-key-bundle.sh)"
  else
    kb_log "key-bearing values of $secrets match the $live_present live ones"
  fi
  exit 0
fi
if ((allow == 1)); then
  kb_log "WARNING: --allow-key-change: $changed live key value(s) will be replaced"
  kb_log "  export and verify a new key bundle right after (export-key-bundle.sh)"
  exit 0
fi
kb_log "REFUSED: $changed key-bearing value(s) of $secrets differ from the live Secrets."
kb_log "  Applying them makes data encrypted under the live keys unreadable. Typical causes:"
kb_log "  generate-secrets.mjs ran on a host without the original generated/secrets.yaml (import"
kb_log "  the key bundle: import-key-bundle.sh), or a key was rotated in the cluster and not in"
kb_log "  the file. A deliberate change: re-run with --allow-key-change."
exit 1
