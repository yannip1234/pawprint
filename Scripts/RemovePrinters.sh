#!/bin/sh
# Removes all CUPS printer queues using the popup:// backend.
/usr/bin/lpstat -s 2>/dev/null | /usr/bin/grep 'popup://' | /usr/bin/awk '{ gsub(/:/, "", $3); print $3 }' | while IFS= read -r queue; do
    [ -n "$queue" ] && /usr/sbin/lpadmin -x "$queue"
done
exit 0
