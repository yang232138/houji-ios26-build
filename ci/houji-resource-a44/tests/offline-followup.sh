#!/bin/bash
set -e
P=/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6
M=$(mktemp -d /tmp/a44ro.XXXX)
mount -t hfsplus -o loop,ro "$P/work/a44/system-a44.hfs" "$M"
trap 'umount "$M" 2>/dev/null || true; rmdir "$M" 2>/dev/null || true' EXIT
echo '--- /usr/libexec matching'
find "$M/usr/libexec" -maxdepth 1 \( -iname '*usermanager*' -o -iname '*containermanager*' -o -iname '*ReportCrash*' \) -print || true
echo '--- filesystem matching'
find "$M" \( -iname '*usermanager*' -o -iname '*containermanager*' -o -iname '*PersonaVolumes*' \) -print 2>/dev/null | head -80 || true
echo '--- usermanagerd manifest strings'
strings -a "$M/usr/libexec/usermanagerd" | grep -iE 'persona|manifest|user management|diskLoad|failed to load' | head -120 || true
echo '--- usermanagerd abort strings'
strings -a "$M/usr/libexec/usermanagerd" | grep -iE 'abort|assert|fatal|unable to' | head -80 || true
echo '--- usermanagerd path-ish strings'
strings -a "$M/usr/libexec/usermanagerd" | grep -E '/private/var|UserManagement|manifest.*(plist|path|file)|\.plist|/Library/' | head -120 || true
echo '--- containermanagerd/plist presence in LaunchDaemons'
find "$M/System/Library/LaunchDaemons" -maxdepth 1 -iname '*container*' -o -iname '*user*' -print 2>/dev/null | head -80 || true
