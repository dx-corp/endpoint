#!/bin/sh
# Deliberately preserves the device credential plist unless --purge is given.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

[ "$(id -u)" -eq 0 ] || { printf '%s\n' 'uninstall must run as root' >&2; exit 77; }

purge=false
deferred=false
while [ "$#" -gt 0 ]; do
  case "$1" in
    --purge) purge=true ;;
    --deferred) deferred=true ;;
    *) printf 'usage: %s [--deferred] [--purge]\n' "$0" >&2; exit 64 ;;
  esac
  shift
done

if [ "$deferred" = true ]; then /bin/sleep 3; fi

launchctl bootout system/com.evalops.merlin.update >/dev/null 2>&1 || true
rm -f /Library/LaunchDaemons/com.evalops.merlin.update.plist
launchctl bootout system/com.evalops.merlin >/dev/null 2>&1 || true
launchctl bootout system/com.evalops.merlin.enrollment >/dev/null 2>&1 || true
rm -f /Library/LaunchDaemons/com.evalops.merlin.plist /Library/LaunchDaemons/com.evalops.merlin.enrollment.plist /usr/local/sbin/merlin-configure
rm -rf '/Library/Application Support/Merlin/bin' '/Library/Application Support/Merlin/rules' '/Library/Application Support/Merlin/MerlinCollector.app'
rm -rf "/Applications/Deixic Endpoint.app"
pkgutil --forget com.evalops.merlin.sensor >/dev/null 2>&1 || true
rm -f /usr/local/sbin/merlin-uninstall
if [ "$purge" = true ]; then
  rm -rf '/Library/Application Support/Merlin' '/Library/Logs/Merlin'
  printf '%s\n' 'Deixic Endpoint was removed, including credentials, spool, and logs.'
else
  printf '%s\n' 'Deixic Endpoint was removed; credentials, spool, and logs were preserved. Use --purge to remove them.'
fi
