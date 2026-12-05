#!/usr/bin/env bash
# Renders one phase of the single-node overlay (step K3S-1 D1) to stdout:
#   scripts/render.sh cluster|data|migrate|apps|monitoring|backup [overlay-dir]
# The generators read config files under infrastructure/** (no forked copies), so kustomize needs
# --load-restrictor LoadRestrictionsNone, which `kubectl apply -k` cannot pass. The optional second
# argument renders the same phase of another overlay with this layout (the smoke overlay).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
phase="${1:-}"
overlay="${2:-$here/..}"

case "$phase" in
  # The shipped overlay keeps the apps phase at its root; a layering overlay may use apps/.
  apps) if [[ -f "$overlay/apps/kustomization.yaml" ]]; then dir="$overlay/apps"; else dir="$overlay"; fi ;;
  cluster | data | migrate | monitoring | backup) dir="$overlay/$phase" ;;
  *)
    echo "usage: $0 cluster|data|migrate|apps|monitoring|backup [overlay-dir]" >&2
    exit 64
    ;;
esac
[[ -f "$dir/kustomization.yaml" ]] || {
  echo "render: $dir has no kustomization.yaml (phase not available yet)" >&2
  exit 66
}
exec kubectl kustomize --load-restrictor LoadRestrictionsNone "$dir"
