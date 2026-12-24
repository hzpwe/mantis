#!/usr/bin/env bash
# Attach finished installers to release $TAG (a draft is fine).
# Files that are already there stay as they are, so a published download never changes its checksum.
set -euo pipefail
dir="$1"; skip="${2:-}"
if ! gh release view "$TAG" >/dev/null 2>&1; then
  gh release create "$TAG" --title "MANTIS $TAG" --notes "Automated build from GitHub Actions. Verify checksums in SHA256SUMS.txt."
fi
have="$(gh release view "$TAG" --json assets --jq '.assets[].name')"
for f in "$dir"/*; do
  name="$(basename "$f")"
  [ "$name" = "$skip" ] && continue
  [ "$name" = "SHA256SUMS.txt" ] && continue   # written once for all systems by the checksums job
  if grep -qxF "$name" <<<"$have"; then echo "keep   $name"; else gh release upload "$TAG" "$f"; echo "attach $name"; fi
done
