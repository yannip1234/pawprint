#!/bin/sh
AGENTPLIST=/Library/LaunchAgents/com.pharos.notify.plist
for uid in $(/usr/bin/stat -f "%u" /dev/console 2>/dev/null); do
    [ "$uid" -gt 0 ] && /bin/launchctl bootout "gui/$uid/com.pharos.notify" >/dev/null 2>&1 || true
done
/bin/rm -f "$AGENTPLIST"
/usr/bin/killall Notify psnotifyd >/dev/null 2>&1 || true
/bin/rm -rf \
    "/Library/Application Support/Pharos/Notify.app" \
    "/Library/Application Support/Pharos/Utilities/Notify Setup Assistant.app" \
    "/Library/Preferences/com.pharos.notify.plist"
/usr/sbin/pkgutil --forget com.pharos.pkg.notify >/dev/null 2>&1 || true
exit 0
