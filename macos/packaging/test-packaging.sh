#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
TEMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/merlin-packaging-test.XXXXXX")
trap 'rm -rf "$TEMP_DIR"' EXIT HUP INT TERM

plutil -lint "$SCRIPT_DIR/com.evalops.merlin.plist" "$SCRIPT_DIR/com.evalops.merlin.enrollment.plist" "$SCRIPT_DIR/config.example.plist" >/dev/null
# Exercise fresh installation and upgrade without touching system paths.
# Stub the privileged tools and reject writes into the protected app.
fixture="$TEMP_DIR/Library/Application Support/Merlin"
mkdir -p "$fixture/bin"
ln -s /usr/bin/true "$fixture/bin/merlin-launcher"
sed -e 's|/Library/|$TEMP_DIR/Library/|g' \
    -e 's|/usr/bin/stat|mock_stat|g' -e 's|/usr/sbin/chown|mock_mode|g' \
    -e 's|/bin/chmod|mock_mode|g' -e 's|/bin/launchctl|mock_launchctl|g' \
    "$SCRIPT_DIR/scripts/postinstall" > "$TEMP_DIR/postinstall"
mock_stat() { echo root:wheel:755; }
mock_mode() {
  case "$*" in *MerlinCollector.app*|*bin/merlin-macos*) exit 1 ;; esac
}
mock_launchctl() {
  if [ "$1" = print ]; then
    [ "$2" = system/com.evalops.merlin.update ] && [ "$updater_loaded" = true ]
    return
  fi
  [ "$1" = bootstrap ] && [ "$2" = system ] || exit 1
  basename "$3"
}
( . "$TEMP_DIR/postinstall" ) > "$TEMP_DIR/jobs"
[ "$(cat "$TEMP_DIR/jobs")" = com.evalops.merlin.enrollment.plist ]
updater_loaded=false
mkdir -p "$TEMP_DIR/Library/LaunchDaemons"
job="$SCRIPT_DIR/com.evalops.merlin.update.plist"
cp "$job" "$TEMP_DIR/Library/LaunchDaemons/"
( . "$TEMP_DIR/postinstall" ) > "$TEMP_DIR/jobs"
[ "$(cat "$TEMP_DIR/jobs")" = "com.evalops.merlin.enrollment.plist
com.evalops.merlin.update.plist" ]
updater_loaded=true
touch "$fixture/config.plist"
( . "$TEMP_DIR/postinstall" ) > "$TEMP_DIR/jobs"
[ "$(cat "$TEMP_DIR/jobs")" = "com.evalops.merlin.enrollment.plist
com.evalops.merlin.plist" ]
[ "$(plutil -extract Label raw "$job")" = com.evalops.merlin.update ]
[ "$(plutil -extract StartInterval raw "$job")" = 3600 ]
[ "$(plutil -extract ProgramArguments.0 raw "$job")" = "/Library/Application Support/Merlin/MerlinCollector.app/Contents/MacOS/merlin-macos" ]
[ "$(plutil -extract ProgramArguments.1 raw "$job")" = background-update ]
if grep -q 'com.evalops.merlin.update' "$SCRIPT_DIR/scripts/preinstall"; then
  echo 'preinstall must leave the running updater alive' >&2; exit 1
fi
grep -Fq 'bootout system/com.evalops.merlin.update ' "$SCRIPT_DIR/uninstall.sh"
grep -Fq '/Library/LaunchDaemons/com.evalops.merlin.update.plist' "$SCRIPT_DIR/uninstall.sh"
for job in "$SCRIPT_DIR"/com.evalops.merlin*.plist; do
  [ "$(plutil -extract RunAtLoad raw "$job")" = true ]
done

cp "$SCRIPT_DIR/config.example.plist" "$TEMP_DIR/config.plist"
plutil -replace DeviceToken -string "$(printf 'b%.0s' $(jot 64 1))" "$TEMP_DIR/config.plist"
plutil -replace PolicyPublicKeys -string "$(printf 'c%.0s' $(jot 64 1)),$(printf 'd%.0s' $(jot 64 1))" "$TEMP_DIR/config.plist"
chmod 600 "$TEMP_DIR/config.plist"
MERLIN_CONFIG_PATH=$TEMP_DIR/config.plist \
MERLIN_CONFIG_OWNER_UID=$(id -u) \
  "$SCRIPT_DIR/merlin-launcher.sh" --validate-config >/dev/null

chmod 644 "$TEMP_DIR/config.plist"
if MERLIN_CONFIG_PATH=$TEMP_DIR/config.plist MERLIN_CONFIG_OWNER_UID=$(id -u) \
  "$SCRIPT_DIR/merlin-launcher.sh" --validate-config >/dev/null 2>&1; then
  printf '%s\n' 'world-readable configuration unexpectedly passed validation' >&2
  exit 1
fi

for launchd_plist in "$SCRIPT_DIR"/com.evalops.merlin*.plist; do
  if grep -Eq 'SyncKey|DeviceToken|MERLIN_SYNC_KEY|MERLIN_DEVICE_TOKEN|EnrollmentToken' "$launchd_plist"; then
    printf 'launchd plist must not contain credentials: %s\n' "$launchd_plist" >&2
    exit 1
  fi
done

plutil -lint "$SCRIPT_DIR/EndpointApp.Info.plist" "$SCRIPT_DIR/EndpointApp.component.plist" "$SCRIPT_DIR/Collector.Info.plist" >/dev/null
plutil -lint "$SCRIPT_DIR/mdm/deixic-endpoint.mobileconfig" "$SCRIPT_DIR/mdm/deixic-endpoint-network-filter.mobileconfig" >/dev/null
[ "$(plutil -extract CFBundleIdentifier raw "$SCRIPT_DIR/Collector.Info.plist")" = com.evalops.merlin.collector ]
for script in "$SCRIPT_DIR"/*.sh "$SCRIPT_DIR"/scripts/*; do
  case "$(head -1 "$script")" in *bash*) bash -n "$script" ;; *) sh -n "$script" ;; esac
done
bash -n "$SCRIPT_DIR/build-appcast.sh" "$SCRIPT_DIR/test-update-signing.sh"
bash "$SCRIPT_DIR/test-update-signing.sh"
python3 "$SCRIPT_DIR/../../packaging/test-protected-notarization.py"
python3 "$SCRIPT_DIR/../../packaging/test-universal-build.py"
# Exercise the actual bundle writer without rebuilding or launching the GUI.
# The Mach-O stand-in and framework copy are signed ad hoc inside this fixture.
SPARKLE_CACHE=${EVALOPS_TOOL_CACHE:-${RUNNER_TOOL_CACHE:+${RUNNER_TOOL_CACHE}/evalops-tools}}
SPARKLE_CACHE=${SPARKLE_CACHE:-$HOME/.cache/evalops-tools}
tar -xJf "$SPARKLE_CACHE/52bf9e88cdd972fc0c81501377a880e90d47031bd8ca5462488f843e2609e192" \
  -C "$TEMP_DIR" ./Sparkle.framework
MERLIN_RELEASE_MODE=development MERLIN_CODE_SIGN_IDENTITY=- MERLIN_NATIVE_SIGN_IN_ENABLED=0 \
MERLIN_APP_BINARY=/usr/bin/true MERLIN_APP_OUTPUT="$TEMP_DIR/fixture.app" \
MERLIN_SPARKLE_FRAMEWORK="$TEMP_DIR/Sparkle.framework" \
MERLIN_UPDATE_FEED_URL=https://github.com/dx-corp/endpoint/releases/latest/download/appcast.xml \
MERLIN_UPDATE_PUBLIC_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= \
  "$SCRIPT_DIR/build-app.sh"
[ "$(plutil -extract SURequireSignedFeed raw "$TEMP_DIR/fixture.app/Contents/Info.plist")" = true ]
[ "$(plutil -extract SUEnableAutomaticChecks raw "$TEMP_DIR/fixture.app/Contents/Info.plist")" = true ]
[ "$(plutil -extract SUScheduledCheckInterval raw "$TEMP_DIR/fixture.app/Contents/Info.plist")" = 3600 ]
[ "$(plutil -extract SUAutomaticallyUpdate raw "$TEMP_DIR/fixture.app/Contents/Info.plist")" = true ]
[ "$(plutil -extract SUVerifyUpdateBeforeExtraction raw "$TEMP_DIR/fixture.app/Contents/Info.plist")" = true ]
[ "$(plutil -extract SUEnableAutomaticChecks raw "$SCRIPT_DIR/EndpointApp.Info.plist")" = false ]

# Use a version distinct from the source default. build-pkg verifies that
# the compiled collector reports exactly the installer version.
MERLIN_RELEASE_MODE=development MERLIN_CODE_SIGN_IDENTITY=- MERLIN_NATIVE_SIGN_IN_ENABLED=0 \
MERLIN_PKG_VERSION=1.9.0 MERLIN_PKG_OUTPUT="$TEMP_DIR/Merlin-1.9.0.pkg" \
MERLIN_SPARKLE_FRAMEWORK="$TEMP_DIR/Sparkle.framework" \
  "$SCRIPT_DIR/build-pkg.sh"

[ "$(plutil -extract MachServices.com\.evalops\.merlin\.status raw "$SCRIPT_DIR/com.evalops.merlin.plist" 2>/dev/null || true)" = true ] ||
  /usr/libexec/PlistBuddy -c 'Print :MachServices:com.evalops.merlin.status' "$SCRIPT_DIR/com.evalops.merlin.plist" | grep -q true
[ "$(plutil -extract Label raw "$SCRIPT_DIR/com.evalops.merlin.enrollment.plist")" = com.evalops.merlin.enrollment ]
[ "$(/usr/libexec/PlistBuddy -c 'Print :MachServices:com.evalops.merlin.enrollment' "$SCRIPT_DIR/com.evalops.merlin.enrollment.plist")" = true ]
grep -q '<string>enrollment-service</string>' "$SCRIPT_DIR/com.evalops.merlin.enrollment.plist"
if MERLIN_RELEASE_MODE=production MERLIN_CODE_SIGN_IDENTITY=- "$SCRIPT_DIR/validate-release-config.sh" >/dev/null 2>&1; then
  printf '%s\n' 'Production accepted ad-hoc signing' >&2; exit 1
fi
if MERLIN_RELEASE_MODE=candidate MERLIN_CODE_SIGN_IDENTITY=- "$SCRIPT_DIR/validate-release-config.sh" >/dev/null 2>&1; then
  printf '%s\n' 'Candidate accepted ad-hoc signing' >&2; exit 1
fi
# Candidate construction keeps production signing/profile requirements while
# deferring only notarization to the separate protected consumer.
printf 'readable configuration fixture, not an authorized profile\n' > "$TEMP_DIR/profile-fixture"
for mode in candidate production; do
  if MERLIN_RELEASE_MODE="$mode" MERLIN_NOTARY_PROFILE='' \
    MERLIN_CODE_SIGN_IDENTITY='Developer ID Application: Test (TEAMID0000)' \
    MERLIN_INSTALLER_SIGN_IDENTITY='Developer ID Installer: Test (TEAMID0000)' \
    MERLIN_UPDATE_FEED_URL=https://updates.invalid/appcast.xml MERLIN_UPDATE_PUBLIC_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= \
    MERLIN_ENDPOINT_SECURITY_ENTITLEMENT=1 MERLIN_COLLECTOR_PROVISIONING_PROFILE="$TEMP_DIR/profile-fixture" \
      "$SCRIPT_DIR/validate-release-config.sh" >/dev/null 2>&1; then
    [ "$mode" = candidate ] || { echo 'Production accepted absent notary profile.' >&2; exit 1; }
  else
    [ "$mode" = production ] || { echo 'Candidate incorrectly required a notary credential.' >&2; exit 1; }
  fi
done
if MERLIN_RELEASE_MODE=production MERLIN_CODE_SIGN_IDENTITY='Developer ID Application: Test (TEAMID0000)' \
  MERLIN_INSTALLER_SIGN_IDENTITY='Developer ID Installer: Test (TEAMID0000)' MERLIN_NOTARY_PROFILE=test \
  MERLIN_UPDATE_FEED_URL=https://updates.invalid/appcast.xml MERLIN_UPDATE_PUBLIC_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= \
  MERLIN_ENDPOINT_SECURITY_ENTITLEMENT=1 MERLIN_COLLECTOR_PROVISIONING_PROFILE='' \
  "$SCRIPT_DIR/validate-release-config.sh" >/dev/null 2>&1; then
  printf '%s\n' 'Production accepted Endpoint Security without a provisioning profile' >&2; exit 1
fi
if MERLIN_UPDATE_FEED_URL=http://invalid.test MERLIN_UPDATE_PUBLIC_KEY=bad "$SCRIPT_DIR/validate-release-config.sh" >/dev/null 2>&1; then
  printf '%s\n' 'Updates accepted insecure feed/key' >&2; exit 1
fi
if MERLIN_UPDATE_FEED_URL=https://invalid.test MERLIN_UPDATE_PUBLIC_KEY= "$SCRIPT_DIR/validate-release-config.sh" >/dev/null 2>&1; then
  printf '%s\n' 'Updates accepted missing key' >&2; exit 1
fi
for invalid in missing-resource missing-tenant malformed-tenant; do
  resource=https://merlin.dx-corp.net
  organization=org_test
  workspace=workspace_test
  case "$invalid" in
    missing-resource) resource= ;;
    missing-tenant) workspace= ;;
    malformed-tenant) organization='org test' ;;
  esac
  if MERLIN_NATIVE_SIGN_IN_ENABLED=1 MERLIN_OAUTH_RESOURCE="$resource" MERLIN_ORGANIZATION_ID="$organization" MERLIN_WORKSPACE_ID="$workspace" "$SCRIPT_DIR/validate-release-config.sh" >/dev/null 2>&1; then
    printf 'Native sign-in accepted %s\n' "$invalid" >&2; exit 1
  fi
done
MERLIN_NATIVE_SIGN_IN_ENABLED=1 MERLIN_OAUTH_RESOURCE=https://merlin.dx-corp.net MERLIN_ORGANIZATION_ID=org_test MERLIN_WORKSPACE_ID=workspace_test "$SCRIPT_DIR/validate-release-config.sh"
printf '%s\n' 'macOS packaging tests passed.'
