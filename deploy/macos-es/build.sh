#!/usr/bin/env bash
# Builds the Aegis Sentinel Endpoint Security helper, its system extension
# bundle and the host app that installs it (macOS, Xcode command line tools).
#
#   deploy/macos-es/build.sh [OUT]                      ad-hoc signed, no entitlements
#   deploy/macos-es/build.sh OUT --identity "Developer ID Application: NAME (TEAMID)" \
#        --es-profile ES.provisionprofile --host-profile HOST.provisionprofile
#
# Ad-hoc builds carry no entitlements on purpose: a restricted entitlement
# without Apple's provisioning profile makes macOS refuse to launch the
# binary. Such a build starts and reports "not_entitled", which CI checks.
# Signing for real, notarizing and installing: docs/MACOS_ENDPOINT_SECURITY.md.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
out="${1:-$here/build}"
[ "$#" -gt 0 ] && shift
identity="-"
es_profile=""
host_profile=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --identity) identity="$2"; shift 2 ;;
    --es-profile) es_profile="$2"; shift 2 ;;
    --host-profile) host_profile="$2"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
if [ "$identity" != "-" ] && { [ -z "$es_profile" ] || [ -z "$host_profile" ]; }; then
  echo "a Developer ID build needs --es-profile and --host-profile" >&2
  exit 2
fi

mkdir -p "$out"
cflags=(-Wall -Wextra -Werror -std=c11 -O2 -mmacosx-version-min=11.0)

# The parts that need no framework, with their test program.
clang "${cflags[@]}" -o "$out/es_events_test" "$here/src/es_events.c" "$here/src/es_events_test.c"

# The helper: one binary for both modes (child of the Python service, or
# system extension started by sysextd).
clang "${cflags[@]}" -o "$out/aegis-es-helper" "$here/src/main.c" "$here/src/es_events.c" \
  -framework EndpointSecurity -lbsm

# The host app that asks macOS to activate the extension.
swiftc -O -target "$(uname -m)-apple-macos11.0" -o "$out/aegis-sentinel-es" "$here/host/main.swift"

app="$out/Aegis Sentinel ES.app"
ext="$app/Contents/Library/SystemExtensions/com.aegissentinel.es.systemextension"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$ext/Contents/MacOS"
cp "$here/bundle/Host-Info.plist" "$app/Contents/Info.plist"
cp "$here/bundle/Extension-Info.plist" "$ext/Contents/Info.plist"
cp "$out/aegis-sentinel-es" "$app/Contents/MacOS/aegis-sentinel-es"
cp "$out/aegis-es-helper" "$ext/Contents/MacOS/com.aegissentinel.es"

if [ "$identity" = "-" ]; then
  # Inner code first, then the bundles that contain it.
  codesign --force --sign - "$out/aegis-es-helper"
  codesign --force --sign - "$ext"
  codesign --force --sign - "$app"
else
  cp "$es_profile" "$ext/Contents/embedded.provisionprofile"
  cp "$host_profile" "$app/Contents/embedded.provisionprofile"
  codesign --force --timestamp --options runtime --sign "$identity" \
    --entitlements "$here/bundle/es-client.entitlements" "$ext"
  codesign --force --timestamp --options runtime --sign "$identity" \
    --entitlements "$here/bundle/host.entitlements" "$app"
fi
codesign --verify --deep --strict "$app"
echo "built: $app"
