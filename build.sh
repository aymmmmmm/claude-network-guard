#!/bin/sh
set -eu
cd "$(dirname "$0")"
app="${GUARD_OUTPUT_APP:-$PWD/Claude 网络守护.app}"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
/usr/bin/xcrun swiftc -O -target arm64-apple-macosx13.0 -parse-as-library Menu.swift Audit.swift PrivacyPanel.swift -o "$app/Contents/MacOS/ClaudeNetworkGuard"
/bin/cp guard.py audit.py privacy_watch.py webrtc.html "$app/Contents/Resources/"
/bin/cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>Claude 网络守护</string>
  <key>CFBundleDisplayName</key><string>Claude 网络守护</string>
  <key>CFBundleIdentifier</key><string>local.claude-network-guard</string>
  <key>CFBundleExecutable</key><string>ClaudeNetworkGuard</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.2.0</string>
  <key>CFBundleVersion</key><string>7</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSUIElement</key><true/>
</dict></plist>
PLIST
/usr/bin/plutil -lint "$app/Contents/Info.plist"
/usr/bin/codesign --force --sign - "$app"
/usr/bin/codesign --verify --strict "$app"
