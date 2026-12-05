#!/usr/bin/env bash
# TEST-ONLY offline test of the key-custody scripts (step K3S-1 D10, ADR-0122): export, verify,
# import on a "replacement machine" and the deploy guard, against a fake kubectl that serves the
# live Secrets from a generated secrets.yaml (fake-kubectl.mjs). No cluster, no network. age runs
# from the host or, when absent, from the local email-gateway/backup image (docker, --network none).
#
#   infrastructure/kubernetes/test/key-bundle/run.sh
#
# Scratch files live in $EG_KEY_BUNDLE_TEST_DIR (default ${TMPDIR:-/tmp}/eg-key-bundle-test) and
# are removed at the end. Prints names and verdicts only; the generated values are throwaway.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPTS="$HERE/../../overlays/single-node/scripts"
T="${EG_KEY_BUNDLE_TEST_DIR:-${TMPDIR:-/tmp}/eg-key-bundle-test}"
T="${T%/}"
rm -rf "$T"
mkdir -p "$T/bin" "$T/old" "$T/new" "$T/keys"
chmod 700 "$T"
[[ -n "${EG_KEY_BUNDLE_TEST_KEEP:-}" ]] || trap 'rm -rf "$T"' EXIT

passed=0
log() { printf '[key-bundle-test] %s\n' "$*"; }
ok() {
  passed=$((passed + 1))
  log "PASS $*"
}
die() {
  log "FAIL $*"
  exit 1
}

# kubectl -> the fake (kustomize passes through to the real one); age -> host or backup image.
REAL_KUBECTL="$(command -v kubectl)"
export REAL_KUBECTL
printf '#!/bin/sh\nexec node "%s/fake-kubectl.mjs" "$@"\n' "$HERE" >"$T/bin/kubectl"
if ! command -v age >/dev/null; then
  printf '#!/bin/sh\nexec docker run -i --rm --network none -v "%s:%s:ro" email-gateway/backup:local age "$@"\n' \
    "$T" "$T" >"$T/bin/age"
  printf '#!/bin/sh\nexec docker run -i --rm --network none email-gateway/backup:local age-keygen "$@"\n' \
    >"$T/bin/age-keygen"
fi
chmod 755 "$T"/bin/*
export PATH="$T/bin:$PATH"
printf 'apiVersion: v1\nkind: Config\n' >"$T/kubeconfig"
export FAKE_KUBE_ARCHIVE_ROOT_KEY_ID=r1

gen() { node "$SCRIPTS/generate-secrets.mjs" --allow-placeholders --out "$1" >/dev/null 2>&1; }
digest() { node "$SCRIPTS/secrets-digest.mjs" "$1" "$2" | cut -d' ' -f2; }
# Adds KEY=VALUE to the stringData of Secret NAME in a generated secrets.yaml.
add_key() { # file secret key value
  awk -v s="  name: $2" -v line="  \"$3\": \"$4\"" '
    $0 == s { hit = 1 } $0 == "---" { hit = 0 }
    { print } hit && $0 == "stringData:" { print line; hit = 0 }' "$1" >"$1.tmp"
  mv "$1.tmp" "$1"
}
hex64() { node -e 'process.stdout.write(require("node:crypto").randomBytes(32).toString("hex"))'; }

# ---------------------------------------------------------------- the original installation
gen "$T/old"
add_key "$T/old/secrets.yaml" email-gateway-archive-root-key previous-key "$(hex64)"
add_key "$T/old/secrets.yaml" email-gateway-archive-root-key previous-key-id r0
gen "$T/old" # a re-run keeps the rotation keys written there
[[ "$(digest "$T/old/secrets.yaml" email-gateway-archive-root-key/previous-key)" != absent ]] ||
  die "generate-secrets dropped a rotation key on re-run"
ok "generate-secrets keeps rotation keys on re-run"
export FAKE_KUBE_SECRETS="$T/old/secrets.yaml"

age-keygen 2>/dev/null >"$T/keys/a.key"
age-keygen 2>/dev/null >"$T/keys/b.key"
chmod 600 "$T/keys/"*.key
pa="$(grep -o 'age1[0-9a-z]*' "$T/keys/a.key" | head -n1)"
pb="$(grep -o 'age1[0-9a-z]*' "$T/keys/b.key" | head -n1)"
age-keygen 2>/dev/null >"$T/keys/backup.key"
printf '{"fake":"encryption-config"}\n' >"$T/keys/encryption-config.json"
printf 'K10fake::server:token\n' >"$T/keys/server-token"
chmod 600 "$T/keys/"*

"$SCRIPTS/export-key-bundle.sh" --kubeconfig "$T/kubeconfig" --custodian-a "$pa" \
  --custodian-b "$pb" --encryption-config "$T/keys/encryption-config.json" \
  --server-token "$T/keys/server-token" --backup-age-identity "$T/keys/backup.key" \
  --out "$T/bundle.age" 2>"$T/export.log" || {
  cat "$T/export.log"
  die "export"
}
grep -q 'items/secret/email-gateway-archive-root-key/previous-key$' "$T/export.log" ||
  die "export did not include the present rotation key"
ok "export includes the present rotation keys"

verify() {
  "$SCRIPTS/verify-key-bundle.sh" --kubeconfig "$T/kubeconfig" --bundle "$T/bundle.age" \
    --identity-b "$T/keys/b.key" --identity-a "$T/keys/a.key" \
    --encryption-config "$T/keys/encryption-config.json" --server-token "$T/keys/server-token"
}
verify 2>"$T/verify.log" || {
  cat "$T/verify.log"
  die "verify of a fresh bundle"
}
grep -q 'OK        items/secret/email-gateway-archive-root-key/previous-key$' "$T/verify.log" ||
  die "verify did not check the rotation key"
grep -q 'OK        items/secret/email-gateway-webhook-secret-key/previous-key (absent' "$T/verify.log" ||
  die "verify did not confirm an absent rotation key"
ok "verify matches present and absent rotation keys"

# A rotation step after the export: a new live previous key the bundle does not hold.
cp "$T/old/secrets.yaml" "$T/old/secrets.yaml.orig"
add_key "$T/old/secrets.yaml" email-gateway-webhook-secret-key previous-key "$(hex64)"
if verify 2>"$T/verify2.log"; then die "verify passed although a live rotation key is not in the bundle"; fi
grep -q 'MISMATCH  items/secret/email-gateway-webhook-secret-key/previous-key' "$T/verify2.log" ||
  die "verify did not name the missing rotation key"
cp "$T/old/secrets.yaml.orig" "$T/old/secrets.yaml"
ok "verify fails when a live rotation key is missing from the bundle"

if age -d -i "$T/keys/a.key" "$T/bundle.age" >/dev/null 2>&1; then die "custodian A alone decrypted"; fi
ok "a single custodian cannot decrypt"

# ---------------------------------------------------------------- machine loss
# The replacement host: a fresh generated/ with NEW random keys (the documented install).
gen "$T/new"
cp "$T/new/secrets.yaml" "$T/new/secrets.fresh.yaml"
dek_old="$(digest "$T/old/secrets.yaml" email-gateway-secrets/data-encryption-key)"
[[ "$(digest "$T/new/secrets.yaml" email-gateway-secrets/data-encryption-key)" != "$dek_old" ]] ||
  die "test setup: the fresh install reused the old key"

# Guard: the old cluster is live, the fresh file would replace its keys.
if "$SCRIPTS/check-live-keys.sh" --kubeconfig "$T/kubeconfig" \
  --secrets "$T/new/secrets.fresh.yaml" 2>"$T/guard.log"; then
  die "check-live-keys accepted new keys over live ones"
fi
grep -q 'DIFFERS    email-gateway-secrets/data-encryption-key' "$T/guard.log" || die "guard output"
"$SCRIPTS/check-live-keys.sh" --kubeconfig "$T/kubeconfig" --secrets "$T/new/secrets.fresh.yaml" \
  --allow-key-change 2>/dev/null || die "check-live-keys --allow-key-change"
ok "deploy guard refuses key changes over live Secrets (and allows them explicitly)"

# Single-custodian and wrong-key-id imports are refused.
if "$SCRIPTS/import-key-bundle.sh" --bundle "$T/bundle.age" --identity-b "$T/keys/a.key" \
  --identity-a "$T/keys/a.key" --out "$T/new" --allow-placeholders 2>/dev/null; then
  die "import accepted one custodian twice"
fi
# A bundle of an installation that rotated to root key id r9; the overlay still renders r1.
if FAKE_KUBE_ARCHIVE_ROOT_KEY_ID=r9 "$SCRIPTS/export-key-bundle.sh" --kubeconfig "$T/kubeconfig" \
  --custodian-a "$pa" --custodian-b "$pb" --encryption-config "$T/keys/encryption-config.json" \
  --server-token "$T/keys/server-token" --out "$T/bundle-r9.age" 2>/dev/null &&
  "$SCRIPTS/import-key-bundle.sh" --bundle "$T/bundle-r9.age" --identity-b "$T/keys/b.key" \
    --identity-a "$T/keys/a.key" --out "$T/new" --allow-placeholders 2>"$T/import-r9.log"; then
  die "import accepted a bundle whose ARCHIVE_ROOT_KEY_ID differs from the overlay's"
fi
grep -q 'ARCHIVE_ROOT_KEY_ID differs' "$T/import-r9.log" || die "key id refusal message"
cmp -s "$T/new/secrets.yaml" "$T/new/secrets.fresh.yaml" || die "a refused import changed secrets.yaml"
ok "import refuses one custodian twice and a different archive root key id"

"$SCRIPTS/import-key-bundle.sh" --bundle "$T/bundle.age" --identity-b "$T/keys/b.key" \
  --identity-a "$T/keys/a.key" --out "$T/new" --allow-placeholders \
  --backup-age-identity-out "$T/new/backup.key" 2>"$T/import.log" || {
  cat "$T/import.log"
  die "import"
}
# shellcheck source-path=SCRIPTDIR source=../../overlays/single-node/scripts/key-bundle.lib.sh
. "$SCRIPTS/key-bundle.lib.sh"
for item in "${KEY_BUNDLE_SECRETS[@]}" "${KEY_BUNDLE_OPTIONAL[@]}"; do
  [[ "$(digest "$T/new/secrets.yaml" "$item")" == "$(digest "$T/old/secrets.yaml" "$item")" ]] ||
    die "import: $item differs from the original installation"
done
# Values outside the bundle stay the replacement's own (kept, not regenerated).
item=email-gateway-redis/password
[[ "$(digest "$T/new/secrets.yaml" "$item")" == "$(digest "$T/new/secrets.fresh.yaml" "$item")" ]] ||
  die "import changed a value outside the bundle"
# Derived connection URLs follow the imported MySQL passwords (none of the app passwords are in
# the bundle: the URLs keep the replacement's own app password).
item=email-gateway-secrets/database-url
[[ "$(digest "$T/new/secrets.yaml" "$item")" == "$(digest "$T/new/secrets.fresh.yaml" "$item")" ]] ||
  die "import changed a derived URL of a value outside the bundle"
cmp -s "$T/new/backup.key" "$T/keys/backup.key" || die "import: backup age identity"
[[ "$(stat -f %Lp "$T/new/backup.key" 2>/dev/null || stat -c %a "$T/new/backup.key")" == 600 ]] ||
  die "import: backup age identity mode"
ok "import restores every bundle key (rotation keys included) and keeps the rest"

"$SCRIPTS/check-live-keys.sh" --kubeconfig "$T/kubeconfig" --secrets "$T/new/secrets.yaml" \
  2>/dev/null || die "check-live-keys refused the imported file"
FAKE_KUBE_SECRETS="$T/absent.yaml" "$SCRIPTS/check-live-keys.sh" --kubeconfig "$T/kubeconfig" \
  --secrets "$T/new/secrets.yaml" 2>"$T/guard-new.log" || die "check-live-keys on a new cluster"
grep -q 'no live key Secrets (new cluster)' "$T/guard-new.log" || die "new-cluster guard message"
ok "deploy guard accepts the imported file and a new, empty cluster"

# Re-running generate-secrets after the import keeps the imported values.
gen "$T/new"
item=email-gateway-archive-root-key/previous-key
[[ "$(digest "$T/new/secrets.yaml" "$item")" == "$(digest "$T/old/secrets.yaml" "$item")" ]] ||
  die "a re-run after the import lost $item"
ok "generate-secrets re-run keeps imported values"

log "all $passed checks passed"
