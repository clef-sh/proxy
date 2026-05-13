#!/usr/bin/env bash
# One-shot first-publish helper for the five @clef-sh/proxy-{platform}
# npm packages. Use this once, when you first push the proxy to npm.
#
# Subsequent releases go through .github/workflows/release.yml via OIDC
# trusted publishers; you can delete this script after the first
# successful publish + trusted-publisher setup.
#
# Prerequisites
# -------------
#   - npm CLI v11+ logged in as a maintainer of @clef-sh:
#         npm login
#         npm whoami         # should print your username
#         npm org ls clef-sh # should include you with publish rights
#   - Go 1.24+ on PATH (for cross-compile).
#   - You are on the commit/tag you want to release from. For a clean
#     publish from a tag:
#         git switch --detach v0.0.1
#
# Usage
# -----
#   ./first-publish.sh <version>
#
# Example
# -------
#   ./first-publish.sh 0.0.1

set -euo pipefail

# ---- inputs ---------------------------------------------------------

VERSION="${1:-}"
if [[ -z "$VERSION" ]]; then
  echo "usage: $0 <version> (e.g. 0.0.1)" >&2
  exit 2
fi

# Loose semver: MAJOR.MINOR.PATCH with an optional pre-release suffix.
if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$ ]]; then
  echo "error: '$VERSION' doesn't look like semver (try 0.0.1 or 0.1.0-rc.1)" >&2
  exit 2
fi

# ---- environment checks --------------------------------------------

if [[ ! -f Makefile || ! -d platforms ]]; then
  echo "error: run from the proxy repo root" >&2
  exit 2
fi

if ! command -v npm >/dev/null; then
  echo "error: npm not on PATH" >&2
  exit 2
fi

if ! command -v go >/dev/null; then
  echo "error: go not on PATH" >&2
  exit 2
fi

if ! npm whoami >/dev/null 2>&1; then
  echo "error: not logged in to npm. Run 'npm login' first." >&2
  exit 2
fi
NPM_USER=$(npm whoami)

# Warn (don't refuse) on a dirty tree — operator may have local stamps
# from a prior aborted run.
if ! git diff-index --quiet HEAD --; then
  echo "warning: working tree has uncommitted changes — these will be"
  echo "         included in the published binaries via 'make build-all'."
  echo
fi

PLATFORMS=(darwin-arm64 darwin-x64 linux-arm64 linux-x64 win32-x64)

cat <<EOF
=============================================
  clef-proxy first-publish helper
=============================================
  npm user:  $NPM_USER
  version:   $VERSION
  packages:
EOF
for p in "${PLATFORMS[@]}"; do
  echo "    @clef-sh/proxy-${p}"
done
echo

read -rp "Proceed with build + publish? [y/N] " ans
case "$ans" in
  y|Y|yes|YES) ;;
  *) echo "aborted." >&2; exit 1 ;;
esac

# ---- build ----------------------------------------------------------

echo
echo "==> Cross-compiling all 5 platforms..."
make clean
make build-all

# ---- stage binaries into platform packages -------------------------

echo
echo "==> Staging binaries into platforms/proxy-*/bin/..."
for p in "${PLATFORMS[@]}"; do
  src="bin/clef-proxy-${p}"
  target="clef-proxy"
  if [[ "$p" == "win32-x64" ]]; then
    src="${src}.exe"
    target="clef-proxy.exe"
  fi
  dst="platforms/proxy-${p}/bin/${target}"

  if [[ ! -f "$src" ]]; then
    echo "error: build artifact missing: $src" >&2
    exit 1
  fi
  mkdir -p "$(dirname "$dst")"
  cp "$src" "$dst"
  chmod +x "$dst"
  echo "  + $dst"
done

# ---- stamp version into each package.json --------------------------

echo
echo "==> Stamping version $VERSION into platform package.json files..."
for p in "${PLATFORMS[@]}"; do
  (cd "platforms/proxy-${p}" \
    && npm version "$VERSION" --no-git-tag-version --allow-same-version >/dev/null)
  echo "  + platforms/proxy-${p}/package.json"
done

# ---- dry-run all five ----------------------------------------------

echo
echo "==> Dry-running publish for all 5 packages..."
# --no-provenance overrides publishConfig.provenance:true. Provenance
# attestation requires OIDC (which is what the release workflow uses).
# This local first-publish has no OIDC; the workflow re-enables
# provenance for every subsequent release.
for p in "${PLATFORMS[@]}"; do
  echo
  echo "  -- @clef-sh/proxy-${p}"
  (cd "platforms/proxy-${p}" && npm publish --access public --no-provenance --dry-run)
done

echo
read -rp "Dry-run looks good. Proceed with REAL publish? [y/N] " ans
case "$ans" in
  y|Y|yes|YES) ;;
  *)
    echo "aborted before real publish."
    echo "Tip: 'git checkout platforms/' reverts the version stamps."
    exit 1
    ;;
esac

# ---- publish -------------------------------------------------------

echo
echo "==> Publishing all 5 packages..."
for p in "${PLATFORMS[@]}"; do
  echo
  echo "  -- @clef-sh/proxy-${p}"
  (cd "platforms/proxy-${p}" && npm publish --access public --no-provenance)
done

# ---- summary + next steps ------------------------------------------

cat <<EOF

=============================================
  ✓ all 5 packages published at v$VERSION
=============================================

Verify on npmjs.com:
EOF
for p in "${PLATFORMS[@]}"; do
  echo "  https://www.npmjs.com/package/@clef-sh/proxy-${p}"
done

cat <<EOF

Next steps:

  1. For each of the 5 packages, configure OIDC trusted publisher on
     Settings → Trusted Publishers:

       Owner:       clef-sh
       Repository:  proxy
       Workflow:    release.yml
       Environment: prod

     This is what unblocks the automated release workflow for v0.0.2+.

  2. Revert the local package.json stamps so the working tree is clean
     (the release workflow re-stamps from the tag, so they don't need
     to be committed):

       git checkout platforms/

  3. Tag and push the next release through CI:

       git tag -s v$VERSION -m "v$VERSION"
       git push origin v$VERSION

     If you'd rather treat this manual publish AS the v$VERSION tag,
     just push the tag now — the workflow will run, the build job
     will succeed, and the publish-npm job will fail with
     "EPUBLISHCONFLICT" because the version already exists. That's
     expected; ignore it.

  4. Delete this script once trusted publishers are confirmed
     working — it's a one-shot.
EOF
