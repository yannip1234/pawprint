#!/bin/sh
# Pharos Popup Client uninstaller script (macOS 14-27 arm64)

POPUPPLIST=/Library/LaunchAgents/com.pharos.popup.plist
NOTIFYPLIST=/Library/LaunchAgents/com.pharos.notify.plist
NOTIFYDPLIST=/Library/LaunchDaemons/com.pharos.psnotifyd.plist
FWAPP=/usr/libexec/ApplicationFirewall/socketfilterfw

console_uids() {
    {
        /usr/bin/stat -f "%u" /dev/console 2>/dev/null
        /usr/bin/who 2>/dev/null | /usr/bin/awk '$2 == "console" { print $1 }' | /usr/bin/sort -u | while read -r u; do
            [ -n "$u" ] && /usr/bin/id -u "$u" 2>/dev/null
        done
    } | /usr/bin/sort -u | /usr/bin/awk '$1 > 0'
}

for uid in $(console_uids); do
    /bin/launchctl bootout "gui/$uid/com.pharos.popup" >/dev/null 2>&1 || true
    /bin/launchctl bootout "gui/$uid/com.pharos.notify" >/dev/null 2>&1 || true
done
/bin/launchctl bootout system/com.pharos.psnotifyd >/dev/null 2>&1 || true

/bin/rm -f "$POPUPPLIST" "$NOTIFYPLIST" "$NOTIFYDPLIST"

if [ -x "/Library/Application Support/Pharos/Popup.app/Contents/Resources/RemovePrinters.sh" ]; then
    "/Library/Application Support/Pharos/Popup.app/Contents/Resources/RemovePrinters.sh"
fi

if [ -x "/Library/Application Support/Pharos/Notify.app/Contents/Resources/Remove.sh" ]; then
    "/Library/Application Support/Pharos/Notify.app/Contents/Resources/Remove.sh"
fi

/usr/bin/killall Popup Notify psnotifyd >/dev/null 2>&1 || true

/bin/rm -rf \
    "/usr/libexec/cups/backend/popup" \
    "/Library/Application Support/Pharos/Popup.app" \
    "/Library/Application Support/Pharos/Utilities/Popup Setup Assistant.app" \
    "/Library/Application Support/Pharos/PopupConfiguration.app" \
    "/Library/Preferences/com.pharos.popup.plist" \
    "/usr/share/cups/mime/pharos.convs" \
    "/etc/cups/pharos.convs" \
    "/usr/libexec/cups/filter/abort_popup" \
    "/Library/Printers/PPDs/Contents/Resources/PawPrint.ppd" \
    "/Library/Printers/PPDs/Contents/Resources/PawPrint-Color.ppd" \
    "/var/tmp/com.pharos.psnotifyd"

/usr/sbin/pkgutil --forget com.pharos.pkg.popup >/dev/null 2>&1 || true
/usr/sbin/pkgutil --forget com.pharos.pkg.notify >/dev/null 2>&1 || true

if [ -x "$FWAPP" ]; then
    "$FWAPP" --remove "/Library/Application Support/Pharos/Notify.app" >/dev/null 2>&1 || true
    "$FWAPP" --remove "/Library/Application Support/Pharos/Popup.app" >/dev/null 2>&1 || true
fi

/usr/bin/killall -HUP cupsd >/dev/null 2>&1 || true
exit 0
