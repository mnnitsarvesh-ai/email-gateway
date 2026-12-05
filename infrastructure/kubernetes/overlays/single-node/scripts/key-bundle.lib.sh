# shellcheck shell=bash disable=SC2034 # the variables are used by the sourcing scripts
# Shared by export-key-bundle.sh, verify-key-bundle.sh, import-key-bundle.sh and
# check-live-keys.sh (step K3S-1 D10, OPS-01, ADR-0122). Sourced, never executed. Holds the fixed
# list of key-bearing values of the bundle; nothing here prints a value.

NS=email-gateway
# /2 adds the optional rotation keys (KEY_BUNDLE_OPTIONAL) and the manifest's "absent" list; /1
# bundles are still verified and imported (their optional keys count as absent).
BUNDLE_FORMAT=eg-key-bundle/2
BUNDLE_FORMATS_ACCEPTED='eg-key-bundle/1|eg-key-bundle/2'

# <Secret>/<key> in the namespace email-gateway: every value whose loss makes stored data
# unreadable or unverifiable, plus the DB root and replication passwords.
KEY_BUNDLE_SECRETS=(
  email-gateway-secrets/data-encryption-key
  email-gateway-secrets/auth-token-pepper
  email-gateway-secrets/auth-jwt-secret
  email-gateway-secrets/gateway-trace-secret
  email-gateway-archive-root-key/key
  email-gateway-archive-export-signing/private-key
  email-gateway-archive-export-signing/public-key
  email-gateway-dlp-evidence-key/key
  email-gateway-webhook-secret-key/key
  email-gateway-provider-credential-key/key
  email-gateway-threat-intel-credential-key/key
  email-gateway-assistant-tenant-key/key
  email-gateway-url-token-keys/current
  email-gateway-url-token-keys/current-id
  email-gateway-sandbox-keys/sample-key
  email-gateway-sandbox-keys/result-key
  email-gateway-sandbox-keys/artifact-private-key
  email-gateway-sandbox-keys/artifact-public-key
  email-gateway-mysql/root-password
  email-gateway-mysql/replication-password
)
# The rotation keys the apps still read to decrypt, unwrap or verify data written under the
# previous key (generate-secrets.mjs `optionalAbsent`). Present only during and after a rotation
# step: exported when the Secret has the key, recorded as absent otherwise, and verified both ways
# (a live previous key missing from the bundle, or a bundle previous key no longer live, is a
# mismatch: export and verify again after every rotation step).
KEY_BUNDLE_OPTIONAL=(
  email-gateway-archive-root-key/previous-key
  email-gateway-archive-root-key/previous-key-id
  email-gateway-archive-export-signing/previous-public-keys
  email-gateway-dlp-evidence-key/previous-key
  email-gateway-webhook-secret-key/previous-key
  email-gateway-provider-credential-key/previous-key
  email-gateway-threat-intel-credential-key/previous-key
  email-gateway-assistant-tenant-key/previous-key
  email-gateway-url-token-keys/previous
  email-gateway-url-token-keys/previous-id
  email-gateway-sandbox-keys/sample-key-previous
)
# <ConfigMap key> of the apps' email-gateway-config (the archive root key id goes with its key).
KEY_BUNDLE_CONFIG=(ARCHIVE_ROOT_KEY_ID)

kb_log() { printf '%s [key-bundle] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
kb_die() {
  kb_log "ERROR: $*"
  exit 1
}

kb_sha256() { # file -> hex digest
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# A private work directory, on tmpfs where the host has one; removed on exit by the caller's trap.
kb_workdir() {
  local base="${TMPDIR:-/tmp}"
  if [[ -d /dev/shm && -w /dev/shm ]]; then base=/dev/shm; fi
  (umask 077 && mktemp -d "$base/eg-key-bundle.XXXXXX")
}

# kb_secret_value SECRET KEY OUTFILE (kubectl as "${K[@]}")
kb_secret_value() {
  local b64
  b64="$("${K[@]}" -n "$NS" get secret "$1" -o go-template="{{ index .data \"$2\" }}" 2>/dev/null)" ||
    kb_die "cannot read Secret $NS/$1"
  [[ -n "$b64" && "$b64" != '<no value>' ]] || kb_die "Secret $NS/$1 has no key $2"
  printf '%s' "$b64" | base64 -d >"$3" || kb_die "cannot decode $1/$2"
}

# kb_secret_has SECRET KEY: 0 when the live Secret exists and has a non-empty KEY, 1 otherwise
# (a missing Secret counts as absent: optional keys only).
kb_secret_has() {
  local b64
  b64="$("${K[@]}" -n "$NS" get secret "$1" -o go-template="{{ index .data \"$2\" }}" 2>/dev/null)" ||
    return 1
  [[ -n "$b64" && "$b64" != '<no value>' ]]
}

# kb_secret_sha SECRET KEY: SHA-256 of the live value, or `absent`.
kb_secret_sha() {
  local b64 tmp
  b64="$("${K[@]}" -n "$NS" get secret "$1" -o go-template="{{ index .data \"$2\" }}" 2>/dev/null)" ||
    b64=''
  if [[ -z "$b64" || "$b64" == '<no value>' ]]; then
    printf 'absent'
    return 0
  fi
  tmp="$(mktemp "${work:-${TMPDIR:-/tmp}}/.kb-sha.XXXXXX")"
  printf '%s' "$b64" | base64 -d >"$tmp" || {
    rm -f "$tmp"
    kb_die "cannot decode $1/$2"
  }
  kb_sha256 "$tmp"
  rm -f "$tmp"
}

# Decrypts BUNDLE (outer layer custodian B, inner layer custodian A) into DIR and checks the
# format and every manifest hash. Sets KB_BUNDLE_FORMAT.
kb_open_bundle() { # bundle identity-b identity-a dir
  if ! age -d -i "$2" "$1" | age -d -i "$3" | tar -C "$4" -xf -; then
    kb_die "cannot decrypt the bundle with these identities (outer B, inner A)"
  fi
  [[ -r "$4/manifest.json" ]] || kb_die "bundle has no manifest.json"
  KB_BUNDLE_FORMAT="$(sed -n 's/^"format": "\(.*\)",$/\1/p' "$4/manifest.json")"
  [[ "$KB_BUNDLE_FORMAT" =~ ^($BUNDLE_FORMATS_ACCEPTED)$ ]] || kb_die "unknown bundle format"
  local line path sha
  while IFS= read -r line; do
    if [[ "$line" =~ \"path\":\"([^\"]+)\",\"sha256\":\"([0-9a-f]{64})\" ]]; then
      path="${BASH_REMATCH[1]}"
      sha="${BASH_REMATCH[2]}"
      [[ "$path" != *..* && -r "$4/$path" && "$(kb_sha256 "$4/$path")" == "$sha" ]] ||
        kb_die "bundle item $path does not match its manifest"
    fi
  done <"$4/manifest.json"
}

# kb_manifest_absent DIR PATH: 0 when the manifest records PATH as absent at export time.
kb_manifest_absent() {
  grep -q "^\"absent\": \[.*\"$2\"" "$1/manifest.json"
}

# The email-gateway-config ConfigMap the api actually uses (generated names carry a hash suffix).
kb_config_map() {
  local name
  name="$("${K[@]}" -n "$NS" get deploy api \
    -o jsonpath='{.spec.template.spec.containers[0].envFrom[*].configMapRef.name}' 2>/dev/null |
    tr ' ' '\n' | grep '^email-gateway-config' | head -n1)"
  if [[ -z "$name" ]]; then
    # No api Deployment (apps phase not applied): the newest email-gateway-config ConfigMap.
    name="$("${K[@]}" -n "$NS" get configmap --sort-by=.metadata.creationTimestamp \
      -o custom-columns=NAME:.metadata.name --no-headers 2>/dev/null |
      grep '^email-gateway-config' | tail -n1)"
  fi
  [[ -n "$name" ]] || kb_die "cannot find the email-gateway-config ConfigMap (apps phase applied?)"
  printf '%s' "$name"
}

kb_config_value() { # CONFIGMAP KEY OUTFILE
  "${K[@]}" -n "$NS" get configmap "$1" -o go-template="{{ index .data \"$2\" }}" >"$3" 2>/dev/null ||
    kb_die "cannot read ConfigMap $NS/$1"
  [[ -s "$3" && "$(cat "$3")" != '<no value>' ]] || kb_die "ConfigMap $NS/$1 has no key $2"
}

# Accepts an age recipient (age1...) or a file of recipients; prints the age flag pair.
kb_recipient_args() {
  if [[ "$1" =~ ^age1[02-9ac-hj-np-z]{58}$ ]]; then
    printf '%s\n' -r "$1"
  elif [[ -r "$1" ]]; then
    printf '%s\n' -R "$1"
  else
    kb_die "custodian recipient must be an age1... public key or a readable recipients file"
  fi
}
