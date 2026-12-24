#!/bin/bash
# Signs a command line program with a Developer ID, and has Apple notarize it.
#
#   APPLE_ID=... APPLE_ID_PASSWORD=... APPLE_TEAM_ID=... \
#     packaging/macos/sign.sh target/release/kmk "Developer ID Application: ..."
#
# Without an identity, the program is signed ad hoc, which only suits local use.
# Without the APPLE_ variables, it is signed but not notarized.
set -euo pipefail

binary=$1
identity=${2:--}
options=(--force --sign "$identity" --identifier ca.vagmi.kmk --options runtime)
# A secure timestamp needs Apple's server, and only counts for a Developer ID.
[ "$identity" = "-" ] || options+=(--timestamp)

codesign "${options[@]}" "$binary"
codesign --verify --strict --verbose=2 "$binary"

if [ "$identity" = "-" ] || [ -z "${APPLE_ID:-}" ] || [ -z "${APPLE_ID_PASSWORD:-}" ] || [ -z "${APPLE_TEAM_ID:-}" ]; then
  echo "not notarized"
  exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
ditto -c -k "$binary" "$work/kmk.zip"
xcrun notarytool submit "$work/kmk.zip" --wait --output-format json \
  --apple-id "$APPLE_ID" --password "$APPLE_ID_PASSWORD" --team-id "$APPLE_TEAM_ID" \
  | tee "$work/result.json"
# notarytool succeeds even when Apple rejects the program.
[ "$(plutil -extract status raw "$work/result.json")" = "Accepted" ]
# A bare program has nowhere to staple the ticket. macOS looks it up online.
