#!/bin/sh
set -eu

[ "$#" -eq 1 ] || { printf 'usage: %s <Merlin.pkg>\n' "$0" >&2; exit 64; }
PACKAGE=$1
[ -f "$PACKAGE" ] || { printf 'package not found: %s\n' "$PACKAGE" >&2; exit 66; }

for tool in pkgutil codesign plutil; do
  command -v "$tool" >/dev/null 2>&1 || { printf 'required tool is missing: %s\n' "$tool" >&2; exit 69; }
done

if pkgutil --payload-files "$PACKAGE" | grep -E '(^|/)\._' >/dev/null; then
  if [ "${MERLIN_REJECT_APPLEDOUBLE:-0}" = "1" ]; then
    printf '%s\n' 'package contains AppleDouble metadata entries' >&2
    exit 65
  fi
  printf '%s\n' 'Package contains AppleDouble metadata entries; rebuild outside a provenance-enforcing workspace for a clean release payload.' >&2
fi

EXPAND_DIR=$(mktemp -d "${TMPDIR:-/tmp}/merlin-pkg-validate.XXXXXX")
trap 'rm -rf "$EXPAND_DIR"' EXIT HUP INT TERM
pkgutil --expand-full "$PACKAGE" "$EXPAND_DIR/expanded"

PAYLOAD_ROOT=$(find "$EXPAND_DIR/expanded" -type d -name Payload -print | head -1)
[ -n "$PAYLOAD_ROOT" ] || { printf '%s\n' 'expanded package has no payload' >&2; exit 65; }

BIN="$PAYLOAD_ROOT/Library/Application Support/Merlin/bin/merlin-macos"
COLLECTOR_APP="$PAYLOAD_ROOT/Library/Application Support/Merlin/MerlinCollector.app"
LAUNCHER="$PAYLOAD_ROOT/Library/Application Support/Merlin/bin/merlin-launcher"
RULES="$PAYLOAD_ROOT/Library/Application Support/Merlin/rules/rules.yaml"
PLIST="$PAYLOAD_ROOT/Library/LaunchDaemons/com.evalops.merlin.plist"
ENROLLMENT_PLIST="$PAYLOAD_ROOT/Library/LaunchDaemons/com.evalops.merlin.enrollment.plist"
UPDATE_PLIST="$PAYLOAD_ROOT/Library/LaunchDaemons/com.evalops.merlin.update.plist"
CONFIGURE="$PAYLOAD_ROOT/usr/local/sbin/merlin-configure"
UNINSTALLER="$PAYLOAD_ROOT/usr/local/sbin/merlin-uninstall"

for path in "$BIN" "$LAUNCHER" "$RULES" "$PLIST" "$ENROLLMENT_PLIST" "$CONFIGURE" "$UNINSTALLER"; do
  [ -e "$path" ] || { printf 'required payload path is missing: %s\n' "$path" >&2; exit 65; }
done

# A new install runs these rules until its workspace policy arrives, so they may
# record activity but never stop, freeze or block a program.
if ! grep -Eq '^[[:space:]]*action:[[:space:]]*log[[:space:]]*$' "$RULES" ||
  grep -E '^[[:space:]]*(-[[:space:]]+)?action:' "$RULES" | grep -Evq 'action:[[:space:]]*log[[:space:]]*$'; then
  printf '%s\n' 'packaged rules must all be action: log' >&2
  exit 65
fi

APP="$PAYLOAD_ROOT/Applications/Deixic Endpoint.app"
[ -x "$APP/Contents/MacOS/MerlinEndpointApp" ] || { printf '%s\n' 'GUI payload missing' >&2; exit 65; }
[ "$(plutil -extract CFBundleIdentifier raw "$APP/Contents/Info.plist")" = com.merlin.agent ]
[ "$(plutil -extract LSUIElement raw "$APP/Contents/Info.plist")" = true ]
[ -d "$APP/Contents/Frameworks/Sparkle.framework" ]
codesign --verify --deep --strict --verbose=2 "$APP"
if [ ! -L "$BIN" ] || [ "$(readlink "$BIN")" != ../MerlinCollector.app/Contents/MacOS/merlin-macos ]; then
  printf '%s\n' 'bin/merlin-macos must link to the collector bundle' >&2
  exit 65
fi
[ "$(plutil -extract CFBundleIdentifier raw "$COLLECTOR_APP/Contents/Info.plist")" = com.evalops.merlin.collector ]
codesign --verify --strict --verbose=2 "$COLLECTOR_APP"
if [ -e "$UPDATE_PLIST" ] || [ "${MERLIN_RELEASE_MODE:-development}" = candidate ] || [ "${MERLIN_RELEASE_MODE:-development}" = production ]; then
  cmp "$UPDATE_PLIST" "$(dirname "$0")/com.evalops.merlin.update.plist"
  update_key=$(plutil -extract MerlinUpdatePublicKey raw "$COLLECTOR_APP/Contents/Info.plist")
  [ -n "$update_key" ] && [ "$update_key" = "$(plutil -extract SUPublicEDKey raw "$APP/Contents/Info.plist")" ] ||
    { printf '%s\n' 'Collector and menu-bar app must use the same update key.' >&2; exit 65; }
fi
if [ "${MERLIN_REQUIRE_COLLECTOR_PROFILE:-0}" = "1" ]; then
  [ -f "$COLLECTOR_APP/Contents/embedded.provisionprofile" ] ||
    { printf '%s\n' 'collector bundle has no embedded provisioning profile' >&2; exit 65; }
  codesign -d --entitlements :- "$COLLECTOR_APP" 2>/dev/null | grep -q com.apple.developer.endpoint-security.client ||
    { printf '%s\n' 'collector is not signed with the Endpoint Security entitlement' >&2; exit 65; }
fi
plutil -lint "$PLIST" "$ENROLLMENT_PLIST" >/dev/null

scripts_dir=$(find "$EXPAND_DIR/expanded" -type d -name Scripts -print | head -1)
[ -n "$scripts_dir" ] || { printf '%s\n' 'expanded package has no installer scripts' >&2; exit 65; }
for script in "$LAUNCHER" "$CONFIGURE" "$UNINSTALLER" "$scripts_dir/preinstall" "$scripts_dir/postinstall"; do
  sh -n "$script"
done
# An unquoted assignment with a space parses as a command and passes sh -n.
# Check the actual payload without executing code from the package.
for script in "$CONFIGURE" "$scripts_dir/postinstall"; do
  grep -Fxq 'BASE_DIR="/Library/Application Support/Merlin"' "$script" || {
    printf 'Incorrect Application Support path in %s\n' "$script" >&2
    exit 65
  }
done

if pkgutil --check-signature "$PACKAGE" >/dev/null 2>&1; then
  pkgutil --check-signature "$PACKAGE"
elif [ "${MERLIN_REQUIRE_SIGNED_PKG:-0}" = "1" ]; then
  printf '%s\n' 'package does not have a valid Installer signature' >&2
  exit 65
else
  printf '%s\n' 'Package is unsigned; structure and payload signature are valid, but production MDM requires an Installer identity.' >&2
fi

printf '%s\n' 'Deixic Endpoint package validation passed.'
