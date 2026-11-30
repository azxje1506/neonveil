#!/bin/bash
# Publishes NeonVeil to GitHub: creates the repo (first run), pushes the code and
# creates a release with the .dmg attached.
#
#   bash scripts/publish-github.sh              # repo name: neonveil
#   bash scripts/publish-github.sh my-repo      # custom repo name
#
# Needs the GitHub CLI:  brew install gh   (then: gh auth login)
set -euo pipefail
cd "$(dirname "$0")/.."

REPO="${1:-neonveil}"
DESCRIPTION="NeonVeil — encrypted system-wide DNS (DoH/DoT/DoQ), DPI bypass & local proxy for macOS. Native Swift/SwiftUI, menu bar, EN/VI."
TOPICS="macos,swift,swiftui,dns,doh,dns-over-https,dns-over-tls,dns-over-quic,dpi,privacy,proxy,menubar-app"

# --- prerequisites -----------------------------------------------------------
if ! command -v gh >/dev/null 2>&1; then
    echo "✗ GitHub CLI (gh) is not installed. Install it with:  brew install gh"
    exit 1
fi
if ! gh auth status >/dev/null 2>&1; then
    echo "› Logging in to GitHub…"
    gh auth login
fi
OWNER="$(gh api user --jq .login)"

VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' Resources/Info.plist)"
TAG="v$VERSION"
DMG_PATH="build/NeonVeil-$VERSION.dmg"

# --- license -----------------------------------------------------------------
if [ ! -f LICENSE ]; then
    echo "› Adding GPL-3.0 LICENSE"
    curl -fsSL https://www.gnu.org/licenses/gpl-3.0.txt -o LICENSE
fi

# --- build the dmg if needed -------------------------------------------------
if [ ! -f "$DMG_PATH" ]; then
    echo "› $DMG_PATH not found — building it"
    DMG=1 bash scripts/build-app.sh
fi

# --- CI workflow (powers the "ci passing" badge) --------------------------------
if [ ! -f .github/workflows/ci.yml ]; then
    mkdir -p .github/workflows
    cat > .github/workflows/ci.yml <<'YAML'
name: ci

on:
  push:
    branches: [main]
  pull_request:

jobs:
  build:
    runs-on: macos-15
    steps:
      - uses: actions/checkout@v4
      - name: Swift version
        run: swift --version
      - name: Build (release)
        run: swift build -c release
      - name: Test
        run: swift test
      - name: Package app + dmg
        run: DMG=1 bash scripts/build-app.sh
      - uses: actions/upload-artifact@v4
        with:
          name: NeonVeil-dmg
          path: build/*.dmg
YAML
    echo "› Added GitHub Actions workflow .github/workflows/ci.yml"
fi

# --- README badges: fill in owner/repo ----------------------------------------
if grep -q "__REPO__" README.md; then
    sed -i '' "s#__REPO__#$OWNER/$REPO#g" README.md
    echo "› README badges → $OWNER/$REPO"
fi

# --- git ---------------------------------------------------------------------
if [ ! -d .git ]; then
    git init -b main >/dev/null
fi
git add -A
if ! git diff --cached --quiet; then
    git commit -q -m "NeonVeil $VERSION" \
        -m "Encrypted DNS (DoH/DoT/DoQ), DPI bypass and local proxy for macOS." \
        -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_019nmw8VoUjkbSN6Dtd87TaV"
    echo "› Committed NeonVeil $VERSION"
fi

# --- repository ----------------------------------------------------------------
if git remote get-url origin >/dev/null 2>&1; then
    echo "› Pushing to $(git remote get-url origin)"
    git push -u origin main
else
    if gh repo view "$OWNER/$REPO" >/dev/null 2>&1; then
        echo "› Repo $OWNER/$REPO already exists — using it"
        git remote add origin "https://github.com/$OWNER/$REPO.git"
        git push -u origin main
    else
        echo
        read -r -p "Make github.com/$OWNER/$REPO public or private? [public/private] (default: private): " VIS
        VIS="${VIS:-private}"
        case "$VIS" in public|private) ;; *) echo "✗ please answer public or private"; exit 1 ;; esac
        gh repo create "$OWNER/$REPO" "--$VIS" --description "$DESCRIPTION" --source . --remote origin --push
    fi
fi
gh repo edit "$OWNER/$REPO" --description "$DESCRIPTION" --add-topic "$TOPICS" >/dev/null || true

# --- release with dmg ----------------------------------------------------------
if gh release view "$TAG" --repo "$OWNER/$REPO" >/dev/null 2>&1; then
    echo "› Release $TAG exists — replacing the dmg"
    gh release upload "$TAG" "$DMG_PATH" --repo "$OWNER/$REPO" --clobber
else
    gh release create "$TAG" "$DMG_PATH" --repo "$OWNER/$REPO" \
        --title "NeonVeil $VERSION" --notes-file RELEASE_NOTES.md --latest
fi

echo
echo "✓ https://github.com/$OWNER/$REPO"
echo "✓ https://github.com/$OWNER/$REPO/releases/tag/$TAG"
