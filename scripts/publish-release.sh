#!/usr/bin/env bash
# Called only after exact-tag validation and all release builds succeed.
set -euo pipefail
: "${TAG:?release tag is required}"
: "${GITHUB_REPOSITORY:?repository is required}"
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]] || {
    printf "error: invalid release tag\n" >&2
    exit 1
}
if gh release view "$TAG" --repo "$GITHUB_REPOSITORY" >/dev/null 2>&1; then
    printf "error: Release %s already exists; refusing to overwrite published assets.\n" "$TAG" >&2
    exit 1
fi
release_flags=()
# Ignore build metadata: its hyphens do not imply a prerelease component.
case "${TAG%%+*}" in
    *-*) release_flags=(--prerelease --latest=false) ;;
esac
gh release create "$TAG" dist/lantao-proxy-*.tar.gz dist/lantao-proxy-*.zip dist/SHA256SUMS \
    --repo "$GITHUB_REPOSITORY" --verify-tag --title "Lantao $TAG" \
    --notes-file "docs/releases/$TAG.md" "${release_flags[@]}"
