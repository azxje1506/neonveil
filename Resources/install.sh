#!/bin/sh
# Ghostline service installer — run as root (the app calls it through the macOS admin prompt).
#
#   install.sh install <path-to-ghostlined> <owner-uid>
#   install.sh uninstall
#   install.sh restore        # put saved DNS/proxy settings back
set -u

LABEL=com.ghostline.daemon
RLABEL=com.ghostline.recovery
HELPER=/Library/PrivilegedHelperTools/com.ghostline.daemon
PLIST=/Library/LaunchDaemons/com.ghostline.daemon.plist
RPLIST=/Library/LaunchDaemons/com.ghostline.recovery.plist
RSCRIPT=/Library/PrivilegedHelperTools/com.ghostline.recovery.sh
SUPPORT="/Library/Application Support/Ghostline"
LOGDIR=/Library/Logs/Ghostline
SOCK=/var/run/com.ghostline.sock

if [ "$(id -u)" != "0" ]; then
    echo "must run as root" >&2
    exit 1
fi

stop_all() {
    /bin/launchctl bootout system/$RLABEL 2>/dev/null || true
    # SIGTERM makes ghostlined restore DNS / proxy before it exits
    /bin/launchctl bootout system/$LABEL 2>/dev/null || true
    sleep 1
}

restore_now() {
    if [ -x "$HELPER" ]; then
        "$HELPER" --restore || true
    elif [ -f "$SUPPORT/restore.sh" ]; then
        /bin/sh "$SUPPORT/restore.sh" || true
    fi
    /sbin/pfctl -a com.apple/250.Ghostline -F rules >/dev/null 2>&1 || true
}

write_recovery() {
    cat > "$RSCRIPT" <<'EOF'
#!/bin/sh
# Ghostline recovery job: if Ghostline changed DNS but nothing answers on 127.0.0.1:53
# (service crashed, removed, app deleted…), put the saved network settings back.
STATE="/Library/Application Support/Ghostline/state.json"
RESTORE="/Library/Application Support/Ghostline/restore.sh"
[ -f "$STATE" ] || exit 0
/usr/bin/grep -Eq '"(dnsChanged|proxyChanged)" *: *true' "$STATE" || exit 0
for i in 1 2 3; do
    if /usr/bin/dig +time=2 +tries=1 @127.0.0.1 example.com A >/dev/null 2>&1; then
        exit 0
    fi
    sleep 5
done
/usr/bin/logger -t ghostline-recovery "local DNS is not answering — restoring saved network settings"
[ -f "$RESTORE" ] && /bin/sh "$RESTORE"
/sbin/pfctl -a com.apple/250.Ghostline -F rules >/dev/null 2>&1
/usr/bin/sed -i '' -E 's/"dnsChanged" *: *true/"dnsChanged" : false/; s/"proxyChanged" *: *true/"proxyChanged" : false/' "$STATE"
exit 0
EOF
    chown root:wheel "$RSCRIPT"
    chmod 755 "$RSCRIPT"

    cat > "$RPLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>$RLABEL</string>
    <key>ProgramArguments</key>
    <array><string>/bin/sh</string><string>$RSCRIPT</string></array>
    <key>RunAtLoad</key><true/>
    <key>StartInterval</key><integer>60</integer>
    <key>StandardOutPath</key><string>$LOGDIR/recovery.log</string>
    <key>StandardErrorPath</key><string>$LOGDIR/recovery.log</string>
</dict>
</plist>
EOF
}

write_daemon_plist() {
    cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>$LABEL</string>
    <key>ProgramArguments</key>
    <array><string>$HELPER</string></array>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
    <key>ThrottleInterval</key><integer>5</integer>
    <key>ExitTimeOut</key><integer>20</integer>
    <key>ProcessType</key><string>Interactive</string>
    <key>StandardOutPath</key><string>$LOGDIR/ghostlined.log</string>
    <key>StandardErrorPath</key><string>$LOGDIR/ghostlined.log</string>
</dict>
</plist>
EOF
}

case "${1:-}" in
install)
    SRC="${2:-}"
    OWNER="${3:-}"
    if [ ! -x "$SRC" ]; then echo "helper not found: $SRC" >&2; exit 1; fi
    stop_all
    mkdir -p /Library/PrivilegedHelperTools "$SUPPORT" "$SUPPORT/lists" "$LOGDIR"
    cp -f "$SRC" "$HELPER"
    chown root:wheel "$HELPER"
    chmod 755 "$HELPER"
    /usr/bin/xattr -d com.apple.quarantine "$HELPER" 2>/dev/null || true
    if [ -n "$OWNER" ]; then
        echo "$OWNER" > "$SUPPORT/owner"
        chmod 644 "$SUPPORT/owner"
    fi
    # keep the log from growing forever
    if [ -f "$LOGDIR/ghostlined.log" ] && [ "$(stat -f %z "$LOGDIR/ghostlined.log")" -gt 5000000 ]; then
        mv -f "$LOGDIR/ghostlined.log" "$LOGDIR/ghostlined.old.log"
    fi
    write_daemon_plist
    write_recovery
    chown root:wheel "$PLIST" "$RPLIST"
    chmod 644 "$PLIST" "$RPLIST"
    /bin/launchctl enable system/$LABEL 2>/dev/null || true
    /bin/launchctl bootstrap system "$PLIST"
    /bin/launchctl bootstrap system "$RPLIST" 2>/dev/null || true
    echo "installed"
    ;;
uninstall)
    stop_all
    restore_now
    rm -f "$PLIST" "$RPLIST" "$RSCRIPT" "$HELPER" "$SOCK"
    rm -rf "$SUPPORT" "$LOGDIR"
    /usr/bin/dscacheutil -flushcache 2>/dev/null || true
    /usr/bin/killall -HUP mDNSResponder 2>/dev/null || true
    echo "uninstalled"
    ;;
restore)
    restore_now
    echo "restored"
    ;;
*)
    echo "usage: $0 install <ghostlined> <uid> | uninstall | restore" >&2
    exit 2
    ;;
esac
