#!/usr/bin/env bash
# Restores the key-custody bundle into generated/secrets.yaml on a REPLACEMENT machine (step K3S-1
# D10, OPS-01, ADR-0122; docs/runbooks/single-node.md "Machine loss"). Both custodians take part:
# the bundle is decrypted with custodian B's identity, then custodian A's (dual control). Runs
# BEFORE `deploy.sh data` and the database restore, so the restored rows, DLP evidence and archive
# envelopes are read with the keys they were written under.
#
#   scripts/import-key-bundle.sh --bundle <path> \
#     --identity-b <custodian B age identity> --identity-a <custodian A age identity> \
#     [--out <dir with secrets.yaml and owner-inputs.env>] [--site <site.env>] \
#     [--backup-age-identity-out <path>] [--overlay <dir>] [--allow-placeholders]
#
#   1. Decrypts the bundle into a private work directory (/dev/shm or $TMPDIR, mode 0700, removed
#      on exit) and checks its format and every item against the manifest.
#   2. Refuses when the bundle's ARCHIVE_ROOT_KEY_ID differs from the one the overlay renders
#      (site.env, or the base default): set it in site.env first.
#   3. Runs generate-secrets.mjs --import with the bundle's Secret items: they replace the values of
#      <out>/secrets.yaml (default ../generated), every other value is kept (or generated on a
#      first run) and the connection URLs are re-derived. Owner inputs come from
#      <out>/owner-inputs.env as usual.
#   4. Optionally writes the backup age PRIVATE key (mode 0600) for restore-full.sh / pitr-replay.sh;
#      delete it after the restore (the bundle stays the only long-term copy).
#   5. Prints the item names, never a value.
# The bundle's k3s encryption config and server token are not imported: a replacement k3s has its
# own, and the Secrets are re-created from secrets.yaml (they matter only for restoring a k3s
# datastore snapshot of the lost server, which this procedure does not do).
# Then: deploy.sh data (check-live-keys.sh compares with the live Secrets), restore, replay,
# migrate, apps, and verify-key-bundle.sh against the new cluster.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR source=key-bundle.lib.sh
. "$here/key-bundle.lib.sh"

bundle=''
identity_a=''
identity_b=''
out="$here/../generated"
site="$here/../site.env"
overlay="$here/.."
backup_out=''
gen_args=()
while (($# > 0)); do
  case "$1" in
    --bundle) bundle="${2:?}"; shift 2 ;;
    --identity-a) identity_a="${2:?}"; shift 2 ;;
    --identity-b) identity_b="${2:?}"; shift 2 ;;
    --out) out="${2:?}"; shift 2 ;;
    --site) site="${2:?}"; shift 2 ;;
    --overlay) overlay="${2:?}"; shift 2 ;;
    --backup-age-identity-out) backup_out="${2:?}"; shift 2 ;;
    --allow-placeholders) gen_args+=(--allow-placeholders); shift ;;
    -h | --help) sed -n '2,29p' "$0"; exit 0 ;;
    *) kb_die "unknown argument $1" ;;
  esac
done
[[ -n "$bundle" && -r "$bundle" ]] || kb_die "--bundle <readable file> is required"
[[ -n "$identity_a" && -r "$identity_a" && -n "$identity_b" && -r "$identity_b" ]] ||
  kb_die "--identity-a and --identity-b (both custodians) are required"
[[ "$identity_a" != "$identity_b" ]] || kb_die "the two custodians must be different identities"
[[ -r "$site" ]] || kb_die "site.env $site is not readable"
[[ -z "$backup_out" || ! -e "$backup_out" ]] || kb_die "$backup_out exists; remove it first"
command -v age >/dev/null || kb_die "age is not installed on this host"
command -v node >/dev/null || kb_die "node (22) is not installed on this host"

work="$(kb_workdir)"
trap 'rm -rf "$work"' EXIT

kb_open_bundle "$bundle" "$identity_b" "$identity_a" "$work"
kb_log "bundle $KB_BUNDLE_FORMAT opened and checked against its manifest"
for item in "${KEY_BUNDLE_SECRETS[@]}"; do
  [[ -r "$work/items/secret/$item" ]] || kb_die "bundle misses items/secret/$item"
done

# The archive root key id travels with the key: the overlay must render the same id.
want_id="$(cat "$work/items/config/ARCHIVE_ROOT_KEY_ID")"
# (data keys of the rendered ConfigMap email-gateway-config, the only place it is set)
rendered_id="$("$here/render.sh" apps "$overlay" | awk '/^  ARCHIVE_ROOT_KEY_ID: / && !seen {print $2; seen = 1}')"
rendered_id="${rendered_id//\"/}"
rendered_id="${rendered_id//\'/}"
if [[ "$want_id" != "$rendered_id" ]]; then
  kb_die "the bundle's ARCHIVE_ROOT_KEY_ID differs from the overlay's (${rendered_id:-none}); set ARCHIVE_ROOT_KEY_ID in site.env to the bundle's value first (the id is not secret: verify-key-bundle.sh on the old host, or the archive envelopes, show it)"
fi

for item in "${KEY_BUNDLE_SECRETS[@]}" "${KEY_BUNDLE_OPTIONAL[@]}"; do
  if [[ -r "$work/items/secret/$item" ]]; then kb_log "  import    $item"; fi
done
node "$here/generate-secrets.mjs" --out "$out" --site "$site" --import "$work/items/secret" \
  ${gen_args[@]+"${gen_args[@]}"} || kb_die "generate-secrets.mjs --import failed"

if [[ -n "$backup_out" ]]; then
  [[ -r "$work/items/backup/age-identity.txt" ]] || kb_die "the bundle holds no backup age identity"
  (umask 077 && cp "$work/items/backup/age-identity.txt" "$backup_out")
  chmod 0600 "$backup_out"
  kb_log "wrote the backup age identity to $backup_out (delete it after the restore)"
fi
kb_log "imported into $out/secrets.yaml; next: deploy.sh data, restore, replay, migrate, apps,"
kb_log "then verify-key-bundle.sh against this cluster (runbook \"Machine loss\")"
