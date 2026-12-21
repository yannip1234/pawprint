#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
BUILD="$ROOT/build"
STAGE="$BUILD/stage"
DIST="$ROOT/dist"

ARCH="arm64"
MIN_MACOS="14.0"
VERSION="9.0.12"
BUILD_NUM="27001"
COMMON_CFLAGS="-arch $ARCH -mmacosx-version-min=$MIN_MACOS -fobjc-arc -O2 -Wall -Wextra -I$ROOT/Shared"

echo "==> Cleaning build directory..."
rm -rf "$BUILD" "$DIST"
mkdir -p "$BUILD/bin" "$STAGE" "$DIST"

echo "==> Compiling native $ARCH CUPS backend: popup..."
clang $COMMON_CFLAGS \
    "$ROOT/Shared/PUCrypto.m" \
    "$ROOT/Shared/PUIPC.m" \
    "$ROOT/PopupBackend/main.m" \
    -framework Foundation -framework Security \
    -o "$BUILD/bin/cups_popup_backend"

echo "==> Compiling native $ARCH Popup.app..."
clang $COMMON_CFLAGS \
    -I"$ROOT/PopupApp" \
    "$ROOT/Shared/PUCrypto.m" \
    "$ROOT/Shared/PUPreferences.m" \
    "$ROOT/Shared/PUIPC.m" \
    "$ROOT/PopupApp/PUArgumentParser.m" \
    "$ROOT/PopupApp/PUProtocol.m" \
    "$ROOT/PopupApp/main.m" \
    -framework Cocoa -framework Security \
    -o "$BUILD/bin/Popup"

echo "==> Compiling native $ARCH psnotifyd..."
clang $COMMON_CFLAGS \
    -I"$ROOT/NotifyDaemon" \
    "$ROOT/Shared/PUCrypto.m" \
    "$ROOT/Shared/PUPreferences.m" \
    "$ROOT/Shared/PUIPC.m" \
    "$ROOT/NotifyDaemon/PSComPacket.m" \
    "$ROOT/NotifyDaemon/main.m" \
    -framework Foundation -framework Security \
    -o "$BUILD/bin/psnotifyd"

echo "==> Compiling native $ARCH Notify.app..."
clang $COMMON_CFLAGS \
    "$ROOT/Shared/PUIPC.m" \
    "$ROOT/NotifyApp/main.m" \
    -framework Cocoa \
    -o "$BUILD/bin/Notify"

echo "==> Compiling native $ARCH PopupConfiguration.app..."
clang $COMMON_CFLAGS \
    "$ROOT/Shared/PUPreferences.m" \
    "$ROOT/PopupConfiguration/main.m" \
    -framework Cocoa \
    -o "$BUILD/bin/PopupConfiguration"

echo "==> Compiling native $ARCH Uninstaller.app..."
clang $COMMON_CFLAGS \
    "$ROOT/Uninstaller/main.m" \
    -framework Cocoa \
    -o "$BUILD/bin/Uninstaller"

echo "==> Assembling payload staging tree..."
mkdir -p \
    "$STAGE/usr/libexec/cups/backend" \
    "$STAGE/usr/libexec/cups/filter" \
    "$STAGE/etc/cups" \
    "$STAGE/Library/Printers/PPDs/Contents/Resources" \
    "$STAGE/Library/LaunchAgents" \
    "$STAGE/Library/LaunchDaemons" \
    "$STAGE/Library/Application Support/Pharos/Popup.app/Contents/MacOS" \
    "$STAGE/Library/Application Support/Pharos/Popup.app/Contents/Resources" \
    "$STAGE/Library/Application Support/Pharos/Notify.app/Contents/MacOS" \
    "$STAGE/Library/Application Support/Pharos/Notify.app/Contents/Resources" \
    "$STAGE/Library/Application Support/Pharos/PopupConfiguration.app/Contents/MacOS" \
    "$STAGE/Library/Application Support/Pharos/PopupConfiguration.app/Contents/Resources" \
    "$STAGE/Library/Application Support/Pharos/Utilities/Uninstaller.app/Contents/MacOS" \
    "$STAGE/Library/Application Support/Pharos/Utilities/Uninstaller.app/Contents/Resources"

# CUPS backend, filter, mime convs, and 1200 DPI + Duplex PPDs
cp "$BUILD/bin/cups_popup_backend" "$STAGE/usr/libexec/cups/backend/popup"
chmod 700 "$STAGE/usr/libexec/cups/backend/popup"
cp "$ROOT/CUPS/abort_popup" "$STAGE/usr/libexec/cups/filter/abort_popup"
chmod 755 "$STAGE/usr/libexec/cups/filter/abort_popup"
cp "$ROOT/CUPS/pharos.convs" "$STAGE/etc/cups/pharos.convs"
chmod 644 "$STAGE/etc/cups/pharos.convs"
cp "$ROOT/CUPS/PawPrint.ppd" "$STAGE/Library/Printers/PPDs/Contents/Resources/PawPrint.ppd"
cp "$ROOT/CUPS/PawPrint-Color.ppd" "$STAGE/Library/Printers/PPDs/Contents/Resources/PawPrint-Color.ppd"
chmod 644 "$STAGE/Library/Printers/PPDs/Contents/Resources/"*.ppd
cupstestppd -q "$STAGE/Library/Printers/PPDs/Contents/Resources/PawPrint.ppd" "$STAGE/Library/Printers/PPDs/Contents/Resources/PawPrint-Color.ppd"

# LaunchAgents and LaunchDaemon
cp "$ROOT/Launchd/com.pharos.popup.plist" "$STAGE/Library/LaunchAgents/"
cp "$ROOT/Launchd/com.pharos.notify.plist" "$STAGE/Library/LaunchAgents/"
cp "$ROOT/Launchd/com.pharos.psnotifyd.plist" "$STAGE/Library/LaunchDaemons/"
chmod 644 "$STAGE/Library/LaunchAgents/"*.plist "$STAGE/Library/LaunchDaemons/"*.plist

write_info_plist() {
    local dst="$1" exec_name="$2" bundle_id="$3" display_name="$4" icon_file="$5" bg_only="$6"
    cat > "$dst" << PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>${exec_name}</string>
    <key>CFBundleIconFile</key>
    <string>${icon_file}</string>
    <key>CFBundleIdentifier</key>
    <string>${bundle_id}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>${display_name}</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${BUILD_NUM}</string>
    <key>LSMinimumSystemVersion</key>
    <string>${MIN_MACOS}</string>
    <key>LSUIElement</key>
    <${bg_only}/>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
PLIST
}

# Popup.app
POPUP_APP="$STAGE/Library/Application Support/Pharos/Popup.app"
cp "$BUILD/bin/Popup" "$POPUP_APP/Contents/MacOS/Popup"
cp "$ROOT/Assets/Popup.icns" "$POPUP_APP/Contents/Resources/Popup.icns"
cp "$ROOT/Scripts/Remove.sh" "$POPUP_APP/Contents/Resources/Remove.sh"
cp "$ROOT/Scripts/RemovePrinters.sh" "$POPUP_APP/Contents/Resources/RemovePrinters.sh"
chmod 755 "$POPUP_APP/Contents/MacOS/Popup" "$POPUP_APP/Contents/Resources/Remove.sh" "$POPUP_APP/Contents/Resources/RemovePrinters.sh"
write_info_plist "$POPUP_APP/Contents/Info.plist" "Popup" "com.pharos.popup" "Popup" "Popup.icns" "true"

# Notify.app (also houses psnotifyd)
NOTIFY_APP="$STAGE/Library/Application Support/Pharos/Notify.app"
cp "$BUILD/bin/Notify" "$NOTIFY_APP/Contents/MacOS/Notify"
cp "$BUILD/bin/psnotifyd" "$NOTIFY_APP/Contents/MacOS/psnotifyd"
cp "$ROOT/Assets/Notify.icns" "$NOTIFY_APP/Contents/Resources/Notify.icns"
cp "$ROOT/Scripts/NotifyRemove.sh" "$NOTIFY_APP/Contents/Resources/Remove.sh"
chmod 755 "$NOTIFY_APP/Contents/MacOS/Notify" "$NOTIFY_APP/Contents/MacOS/psnotifyd" "$NOTIFY_APP/Contents/Resources/Remove.sh"
write_info_plist "$NOTIFY_APP/Contents/Info.plist" "Notify" "com.pharos.notify" "Notify" "Notify.icns" "true"

# PopupConfiguration.app
CFG_APP="$STAGE/Library/Application Support/Pharos/PopupConfiguration.app"
cp "$BUILD/bin/PopupConfiguration" "$CFG_APP/Contents/MacOS/PopupConfiguration"
cp "$ROOT/Assets/Popup.icns" "$CFG_APP/Contents/Resources/Popup.icns"
chmod 755 "$CFG_APP/Contents/MacOS/PopupConfiguration"
write_info_plist "$CFG_APP/Contents/Info.plist" "PopupConfiguration" "com.pharos.popupconfiguration" "Popup Configuration" "Popup.icns" "false"

# Uninstaller.app
UNINST_APP="$STAGE/Library/Application Support/Pharos/Utilities/Uninstaller.app"
cp "$BUILD/bin/Uninstaller" "$UNINST_APP/Contents/MacOS/Uninstaller"
cp "$ROOT/Assets/Uninstaller.icns" "$UNINST_APP/Contents/Resources/Uninstaller.icns"
cp "$ROOT/Scripts/UninstallerRemove.sh" "$UNINST_APP/Contents/Resources/Remove.sh"
chmod 755 "$UNINST_APP/Contents/MacOS/Uninstaller" "$UNINST_APP/Contents/Resources/Remove.sh"
write_info_plist "$UNINST_APP/Contents/Info.plist" "Uninstaller" "com.pharos.uninstaller" "Pharos Uninstaller" "Uninstaller.icns" "false"

echo "==> Ad-hoc code signing native $ARCH binaries and app bundles..."
codesign --force --sign - "$STAGE/usr/libexec/cups/backend/popup"
codesign --force --sign - "$NOTIFY_APP/Contents/MacOS/psnotifyd"
codesign --force --deep --sign - "$NOTIFY_APP"
codesign --force --deep --sign - "$POPUP_APP"
codesign --force --deep --sign - "$CFG_APP"
codesign --force --deep --sign - "$UNINST_APP"

echo "==> Building component package popupclient.pkg..."
PKG_SCRIPTS="$BUILD/pkg_scripts"
mkdir -p "$PKG_SCRIPTS"
cp "$ROOT/Scripts/preinstall" "$PKG_SCRIPTS/preinstall"
cp "$ROOT/Scripts/postinstall" "$PKG_SCRIPTS/postinstall"
chmod 755 "$PKG_SCRIPTS/preinstall" "$PKG_SCRIPTS/postinstall"

# Disable bundle relocation so apps always install to /Library/Application Support/Pharos/
pkgbuild --analyze --root "$STAGE" "$BUILD/components.plist"
/usr/bin/python3 - "$BUILD/components.plist" << 'PYEOF'
import plistlib, sys
p = sys.argv[1]
with open(p, "rb") as f:
    comps = plistlib.load(f)
for c in comps:
    c["BundleIsRelocatable"] = False
with open(p, "wb") as f:
    plistlib.dump(comps, f)
PYEOF

pkgbuild \
    --root "$STAGE" \
    --component-plist "$BUILD/components.plist" \
    --scripts "$PKG_SCRIPTS" \
    --identifier "com.pharos.pkg.popup" \
    --version "$VERSION" \
    --install-location "/" \
    "$BUILD/popupclient.pkg"

echo "==> Building product installer Popup.pkg..."
cat > "$BUILD/Distribution.xml" << DISTXML
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <title>Pharos Popup Client (PawPrint macOS 27 Native arm64)</title>
    <readme file="ReadMe.html" mime-type="text/html"/>
    <background file="InstallerBackground.png" mime-type="image/png" alignment="bottomleft" scaling="none"/>
    <options customize="never" require-scripts="false" hostArchitectures="arm64"/>
    <choices-outline>
        <line choice="default">
            <line choice="com.pharos.pkg.popup"/>
        </line>
    </choices-outline>
    <choice id="default"/>
    <choice id="com.pharos.pkg.popup" visible="false">
        <pkg-ref id="com.pharos.pkg.popup"/>
    </choice>
    <pkg-ref id="com.pharos.pkg.popup" version="${VERSION}" onConclusion="none">#popupclient.pkg</pkg-ref>
    <volume-check>
        <allowed-os-versions>
            <os-version min="${MIN_MACOS}"/>
        </allowed-os-versions>
    </volume-check>
</installer-gui-script>
DISTXML

productbuild \
    --distribution "$BUILD/Distribution.xml" \
    --resources "$ROOT/Assets" \
    --package-path "$BUILD" \
    "$DIST/Popup.pkg"

echo "==> Building PawPrint_MacOS_arm64.dmg..."
DMG_SRC="$BUILD/dmg_src"
mkdir -p "$DMG_SRC/Custom"
cp "$DIST/Popup.pkg" "$DMG_SRC/Popup.pkg"
cp "$ROOT/Custom/PostInstall.sh" "$DMG_SRC/Custom/PostInstall.sh"
chmod 755 "$DMG_SRC/Custom/PostInstall.sh"

hdiutil create \
    -volname "PawPrint_MacOS_arm64" \
    -srcfolder "$DMG_SRC" \
    -ov -format UDZO \
    "$DIST/PawPrint_MacOS_arm64.dmg"

echo "==> Done! Built deliverables:"
ls -lh "$DIST/Popup.pkg" "$DIST/PawPrint_MacOS_arm64.dmg"
