#!/usr/bin/env bash
# Builds, optionally Developer-ID signs & notarizes, and packages Codync Solo Tauri for macOS arm64.
#
# Output:
#   apps/solo-tauri/out/Codync Solo Tauri.app
#   apps/solo-tauri/out/Codync-Solo-Tauri-arm64.dmg
#
# Optional signing environment variables (defaults to ad-hoc signing when omitted):
#   APPLE_SIGN_IDENTITY or CSC_NAME   Developer ID Application identity or SHA-1 hash
#
# Optional notarization environment variables (requires Developer ID signing):
#   NOTARY_KEYCHAIN_PROFILE           Keychain profile from `xcrun notarytool store-credentials`
#     (optional NOTARY_KEYCHAIN)
#   OR APPLE_API_KEY + APPLE_API_KEY_ID (+ optional APPLE_API_ISSUER)
#   OR APPLE_ID + APPLE_APP_SPECIFIC_PASSWORD + APPLE_TEAM_ID
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: build-and-package.sh supports macOS only." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOLO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="$SOLO_ROOT/out"
APP_NAME="Codync Solo Tauri"
DMG_NAME="Codync-Solo-Tauri-arm64.dmg"
ENTITLEMENTS="$SOLO_ROOT/src-tauri/entitlements.plist"

cd "$SOLO_ROOT"

echo "==> Building Release ${APP_NAME}.app (arm64)..."
npx tauri build --bundles app --target aarch64-apple-darwin

BUILT_APP="$SOLO_ROOT/src-tauri/target/aarch64-apple-darwin/release/bundle/macos/${APP_NAME}.app"
if [[ ! -d "$BUILT_APP" ]]; then
  BUILT_APP="$SOLO_ROOT/src-tauri/target/release/bundle/macos/${APP_NAME}.app"
fi
if [[ ! -d "$BUILT_APP" ]]; then
  echo "Error: Built .app not found at $BUILT_APP" >&2
  exit 1
fi

echo "==> Verifying client-only bundle hygiene..."
if find "$BUILT_APP" \( -iname "*codync-host*" -o -iname "*CodyncScreen*" \) | grep -q .; then
  echo "Error: Forbidden host/screen binary detected inside ${APP_NAME}.app!" >&2
  exit 1
fi

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"
TARGET_APP="$OUT_DIR/${APP_NAME}.app"
cp -R "$BUILT_APP" "$TARGET_APP"

SIGN_IDENTITY="${APPLE_SIGN_IDENTITY:-${CSC_NAME:-}}"
if [[ -n "$SIGN_IDENTITY" ]]; then
  echo "==> Signing ${APP_NAME}.app with Hardened Runtime..."
  codesign --force --deep --options runtime --timestamp \
    --entitlements "$ENTITLEMENTS" \
    --sign "$SIGN_IDENTITY" \
    "$TARGET_APP"
  codesign --verify --deep --strict --verbose=2 "$TARGET_APP"
else
  echo "==> Ad-hoc signing ${APP_NAME}.app (set APPLE_SIGN_IDENTITY or CSC_NAME for Developer ID)..."
  codesign --force --deep --sign - --entitlements "$ENTITLEMENTS" "$TARGET_APP"
  codesign --verify --deep --strict "$TARGET_APP"
fi

echo "==> Creating drag-to-Applications DMG (${DMG_NAME})..."
STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/codync-solo-tauri-dmg.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT
cp -R "$TARGET_APP" "$STAGE_DIR/"
ln -s /Applications "$STAGE_DIR/Applications"

DMG_PATH="$OUT_DIR/$DMG_NAME"
rm -f "$DMG_PATH"
hdiutil create \
  -volname "$APP_NAME" \
  -srcfolder "$STAGE_DIR" \
  -ov \
  -format UDZO \
  "$DMG_PATH"

if [[ -n "$SIGN_IDENTITY" ]]; then
  codesign --force --timestamp --sign "$SIGN_IDENTITY" "$DMG_PATH"
fi

NOTARY_ARGS=()
if [[ -n "${NOTARY_KEYCHAIN_PROFILE:-}" ]]; then
  NOTARY_ARGS=(--keychain-profile "$NOTARY_KEYCHAIN_PROFILE")
  if [[ -n "${NOTARY_KEYCHAIN:-}" ]]; then
    NOTARY_ARGS+=(--keychain "$NOTARY_KEYCHAIN")
  fi
elif [[ -n "${APPLE_API_KEY:-}" && -n "${APPLE_API_KEY_ID:-}" ]]; then
  NOTARY_ARGS=(--key "$APPLE_API_KEY" --key-id "$APPLE_API_KEY_ID")
  if [[ -n "${APPLE_API_ISSUER:-}" ]]; then
    NOTARY_ARGS+=(--issuer "$APPLE_API_ISSUER")
  fi
elif [[ -n "${APPLE_ID:-}" && -n "${APPLE_APP_SPECIFIC_PASSWORD:-}" && -n "${APPLE_TEAM_ID:-}" ]]; then
  NOTARY_ARGS=(--apple-id "$APPLE_ID" --password "$APPLE_APP_SPECIFIC_PASSWORD" --team-id "$APPLE_TEAM_ID")
fi

if [[ ${#NOTARY_ARGS[@]} -gt 0 ]]; then
  if [[ -z "$SIGN_IDENTITY" ]]; then
    echo "Error: Notarization requires APPLE_SIGN_IDENTITY or CSC_NAME." >&2
    exit 1
  fi
  echo "==> Submitting ${DMG_NAME} to Apple Notary service..."
  xcrun notarytool submit "$DMG_PATH" "${NOTARY_ARGS[@]}" --wait
  echo "==> Stapling notarization ticket..."
  xcrun stapler staple "$TARGET_APP"
  xcrun stapler staple "$DMG_PATH"
  xcrun stapler validate "$DMG_PATH"
fi

echo "==> Done!"
du -sh "$TARGET_APP" "$DMG_PATH"
shasum -a 256 "$DMG_PATH"
