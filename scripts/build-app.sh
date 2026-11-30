#!/bin/bash
# Builds build/NeonVeil.app (app + ghostlined service + installer), ad-hoc signed.
#
#   ./scripts/build-app.sh            # release build for this Mac's CPU
#   UNIVERSAL=1 ./scripts/build-app.sh  # arm64 + x86_64 (needs full Xcode)
#   DMG=1 ./scripts/build-app.sh        # also create build/NeonVeil.dmg
#   INSTALL=1 ./scripts/build-app.sh    # also copy to /Applications (shows up in Spotlight / Launchpad)
set -euo pipefail
cd "$(dirname "$0")/.."

CONFIG="${CONFIG:-release}"
ARCH_FLAGS=()
if [ "${UNIVERSAL:-0}" = "1" ]; then
    ARCH_FLAGS=(--arch arm64 --arch x86_64)
fi

echo "› swift build -c $CONFIG ${ARCH_FLAGS[*]:-}"
swift build -c "$CONFIG" ${ARCH_FLAGS[@]+"${ARCH_FLAGS[@]}"}
BIN="$(swift build -c "$CONFIG" ${ARCH_FLAGS[@]+"${ARCH_FLAGS[@]}"} --show-bin-path)"

APP=build/NeonVeil.app
rm -rf "$APP" build/Ghostline.app   # old name
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN/Ghostline" "$APP/Contents/MacOS/NeonVeil"
cp "$BIN/ghostlined" "$APP/Contents/MacOS/ghostlined"
cp Resources/install.sh "$APP/Contents/Resources/install.sh"
chmod 755 "$APP/Contents/Resources/install.sh"
cp Resources/Info.plist "$APP/Contents/Info.plist"

# icon
if command -v iconutil >/dev/null 2>&1 && [ -f Resources/AppIcon.png ]; then
    ICONSET="$(mktemp -d)/AppIcon.iconset"
    mkdir -p "$ICONSET"
    for s in 16 32 128 256 512; do
        sips -z $s $s Resources/AppIcon.png --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
        d=$((s * 2))
        sips -z $d $d Resources/AppIcon.png --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
    done
    iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"
fi

# ad-hoc signature (no Apple developer account needed)
codesign --force --sign - "$APP/Contents/MacOS/ghostlined"
codesign --force --sign - "$APP"

echo "✓ $APP"

if [ "${DMG:-0}" = "1" ]; then
    VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP/Contents/Info.plist")"
    DMG_PATH="build/NeonVeil-$VERSION.dmg"
    STAGE="$(mktemp -d)/NeonVeil"
    mkdir -p "$STAGE"
    cp -R "$APP" "$STAGE/"
    ln -s /Applications "$STAGE/Applications"       # drag-to-install target
    rm -f "$DMG_PATH" build/NeonVeil.dmg

    # 1) writable image so we can lay out the Finder window
    RW="$(mktemp -d)/rw.dmg"
    hdiutil create -volname NeonVeil -srcfolder "$STAGE" -fs HFS+ -format UDRW -ov "$RW" >/dev/null
    MOUNT_DIR="$(hdiutil attach -readwrite -noverify -noautoopen "$RW" | awk -F'\t' '/\/Volumes\// {print $NF; exit}')"
    if [ -n "$MOUNT_DIR" ]; then
        osascript >/dev/null 2>&1 <<OSA || true
tell application "Finder"
    tell disk "NeonVeil"
        open
        set current view of container window to icon view
        set toolbar visible of container window to false
        set statusbar visible of container window to false
        set the bounds of container window to {200, 120, 740, 460}
        set opts to the icon view options of container window
        set arrangement of opts to not arranged
        set icon size of opts to 112
        set position of item "NeonVeil.app" of container window to {140, 160}
        set position of item "Applications" of container window to {400, 160}
        update without registering applications
        delay 1
        close
    end tell
end tell
OSA
        sync
        hdiutil detach "$MOUNT_DIR" -quiet || hdiutil detach "$MOUNT_DIR" -force -quiet || true
    fi

    # 2) compressed, read-only final image
    hdiutil convert "$RW" -format UDZO -imagekey zlib-level=9 -o "$DMG_PATH" >/dev/null
    rm -f "$RW"
    codesign --force --sign - "$DMG_PATH" 2>/dev/null || true
    echo "✓ $DMG_PATH"
fi

if [ "${INSTALL:-0}" = "1" ]; then
    DEST=/Applications/NeonVeil.app
    osascript -e 'quit app "NeonVeil"' 2>/dev/null || true
    rm -rf "$DEST" /Applications/Ghostline.app
    cp -R "$APP" "$DEST"
    # register with Launch Services + Spotlight so it is searchable right away
    /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$DEST" >/dev/null 2>&1 || true
    mdimport "$DEST" >/dev/null 2>&1 || true
    echo "✓ installed to $DEST"
    APP="$DEST"
fi

echo
echo "Run:  open $APP"
