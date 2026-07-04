#!/bin/zsh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_NAME="macOS Baseline Auditor"
EXECUTABLE_NAME="MacOSBaselineAuditor"
APP_DIR="$ROOT_DIR/outputs/$APP_NAME.app"
BUILD_DIR="$ROOT_DIR/work/.build"
CACHE_DIR="$ROOT_DIR/work/swiftpm-cache"
MODULE_CACHE="$ROOT_DIR/work/clang-module-cache"
ICON_FILE="$ROOT_DIR/Assets/AppIcon/MacOSBaselineAuditor.icns"
DEVELOPER_DIR="${DEVELOPER_DIR:-$(xcode-select -p)}"
CONFIGURATION="${CONFIGURATION:-debug}"

if [[ "$CONFIGURATION" != "debug" && "$CONFIGURATION" != "release" ]]; then
  echo "CONFIGURATION must be 'debug' or 'release'" >&2
  exit 64
fi

mkdir -p "$ROOT_DIR/outputs" "$BUILD_DIR" "$CACHE_DIR" "$MODULE_CACHE"

cd "$ROOT_DIR"
CLANG_MODULE_CACHE_PATH="$MODULE_CACHE" \
DEVELOPER_DIR="$DEVELOPER_DIR" \
swift build \
  --configuration "$CONFIGURATION" \
  --disable-sandbox \
  --scratch-path "$BUILD_DIR" \
  --cache-path "$CACHE_DIR"

rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

cp "$BUILD_DIR/$CONFIGURATION/$EXECUTABLE_NAME" "$APP_DIR/Contents/MacOS/$EXECUTABLE_NAME"
cp "$ICON_FILE" "$APP_DIR/Contents/Resources/MacOSBaselineAuditor.icns"

cat > "$APP_DIR/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>$APP_NAME</string>
  <key>CFBundleExecutable</key>
  <string>$EXECUTABLE_NAME</string>
  <key>CFBundleIconFile</key>
  <string>MacOSBaselineAuditor.icns</string>
  <key>CFBundleIdentifier</key>
  <string>dev.jackford.macos-baseline-auditor</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>$APP_NAME</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>0.1.0</string>
  <key>CFBundleVersion</key>
  <string>1</string>
  <key>LSMinimumSystemVersion</key>
  <string>14.0</string>
  <key>NSHumanReadableCopyright</key>
  <string>Copyright 2026 Jack Ford. Developed by Jack Ford. Licensed under the Apache License 2.0.</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSSupportsAutomaticTermination</key>
  <true/>
  <key>NSSupportsSuddenTermination</key>
  <true/>
</dict>
</plist>
PLIST

codesign --force --sign - "$APP_DIR"
codesign --verify --deep --strict --verbose=2 "$APP_DIR"
echo "$APP_DIR"
