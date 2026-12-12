#!/usr/bin/env bash
# Builds, optionally Developer-ID signs & notarizes, and packages Codync Solo for macOS arm64.
# Credential-free: reads optional signing & notarization settings from environment variables.
#
# Output:
#   apps/solo-tauri/out/Codync Solo.app
#   apps/solo-tauri/out/Codync-Solo-arm64.dmg
#
# Optional signing environment variables (defaults to ad-hoc signing when omitted):
#   APPLE_SIGN_IDENTITY or CSC_NAME   Developer ID Application identity or SHA-1 hash
#
# Optional notarization environment variables (requires Developer ID signing):
#   NOTARY_KEYCHAIN_PROFILE / APPLE_KEYCHAIN_PROFILE
#                                     Keychain profile from `xcrun notarytool store-credentials`
#     (optional NOTARY_KEYCHAIN / APPLE_KEYCHAIN)
#   OR APPLE_API_KEY + APPLE_API_KEY_ID (+ optional APPLE_API_ISSUER)
#   OR APPLE_ID + APPLE_APP_SPECIFIC_PASSWORD + APPLE_TEAM_ID
#
# Flags:
#   --clean       Remove dist/, out/, and stale macOS app bundles before building
#   --no-dmg      Skip creating the DMG archive
#   --no-notarize Skip notarization even if credentials are present
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: build-and-package.sh supports macOS only." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOLO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="$SOLO_ROOT/out"
APP_NAME="Codync Solo"
DMG_NAME="Codync-Solo-arm64.dmg"
ENTITLEMENTS="$SOLO_ROOT/src-tauri/entitlements.plist"

CLEAN_BUILD=0
CREATE_DMG=1
RUN_NOTARIZE=1
ZIP_PATH=""
STAGE_DIR=""

cleanup() {
  if [[ -n "$ZIP_PATH" ]]; then
    rm -f "$ZIP_PATH"
  fi
  if [[ -n "$STAGE_DIR" ]]; then
    rm -rf "$STAGE_DIR"
  fi
}
trap cleanup EXIT

for arg in "$@"; do
  case "$arg" in
    --clean) CLEAN_BUILD=1 ;;
    --no-dmg) CREATE_DMG=0 ;;
    --no-notarize) RUN_NOTARIZE=0 ;;
    -h|--help)
      sed -n '2,23p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

cd "$SOLO_ROOT"

if [[ "$CLEAN_BUILD" -eq 1 ]]; then
  echo "==> Cleaning previous build outputs..."
  rm -rf \
    "$SOLO_ROOT/dist" \
    "$OUT_DIR" \
    "$SOLO_ROOT/src-tauri/target/aarch64-apple-darwin/release/bundle/macos/${APP_NAME}.app" \
    "$SOLO_ROOT/src-tauri/target/release/bundle/macos/${APP_NAME}.app" \
    "$SOLO_ROOT/src-tauri/target/aarch64-apple-darwin/release/bundle/macos/Codync Solo Tauri.app" \
    "$SOLO_ROOT/src-tauri/target/release/bundle/macos/Codync Solo Tauri.app"
fi

echo "==> Building Release ${APP_NAME}.app (arm64)..."
# Ensure Tauri doesn't invoke its own partial signing/notarization pass; this script handles signing,
# notarization, and stapling for both the .app and the wrapping .dmg.
env -u APPLE_SIGNING_IDENTITY -u APPLE_CERTIFICATE -u APPLE_CERTIFICATE_PASSWORD \
  npm run tauri -- build --bundles app --target aarch64-apple-darwin -- --locked

BUILT_APP="$SOLO_ROOT/src-tauri/target/aarch64-apple-darwin/release/bundle/macos/${APP_NAME}.app"
if [[ ! -d "$BUILT_APP" ]]; then
  BUILT_APP="$SOLO_ROOT/src-tauri/target/release/bundle/macos/${APP_NAME}.app"
fi
if [[ ! -d "$BUILT_APP" ]]; then
  echo "Error: Built .app not found at $BUILT_APP" >&2
  exit 1
fi

echo "==> Verifying client-only bundle hygiene..."
hygiene_hits="$(find "$BUILT_APP" \( -iname "*codync-host*" -o -iname "*CodyncScreen*" -o -iname "*posthog*" -o -iname "*clerk*" \))"
if [[ -n "$hygiene_hits" ]]; then
  echo "Error: Forbidden host/screen/telemetry artifact detected inside ${APP_NAME}.app!" >&2
  printf '%s\n' "$hygiene_hits" >&2
  exit 1
fi

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"
TARGET_APP="$OUT_DIR/${APP_NAME}.app"
ditto "$BUILT_APP" "$TARGET_APP"
xattr -cr "$TARGET_APP"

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

has_notary_credentials() {
  local profile="${NOTARY_KEYCHAIN_PROFILE:-${APPLE_KEYCHAIN_PROFILE:-}}"
  if [[ -n "$profile" ]]; then
    return 0
  elif [[ -n "${APPLE_API_KEY:-}" && -n "${APPLE_API_KEY_ID:-}" ]]; then
    return 0
  elif [[ -n "${APPLE_ID:-}" && -n "${APPLE_APP_SPECIFIC_PASSWORD:-}" && -n "${APPLE_TEAM_ID:-}" ]]; then
    return 0
  fi
  return 1
}

notary_auth_args() {
  local profile="${NOTARY_KEYCHAIN_PROFILE:-${APPLE_KEYCHAIN_PROFILE:-}}"
  local keychain="${NOTARY_KEYCHAIN:-${APPLE_KEYCHAIN:-}}"

  if [[ -n "$profile" ]]; then
    printf '%s\n' "--keychain-profile" "$profile"
    if [[ -n "$keychain" ]]; then
      printf '%s\n' "--keychain" "$keychain"
    fi
  elif [[ -n "${APPLE_API_KEY:-}" && -n "${APPLE_API_KEY_ID:-}" ]]; then
    printf '%s\n' "--key" "$APPLE_API_KEY" "--key-id" "$APPLE_API_KEY_ID"
    if [[ -n "${APPLE_API_ISSUER:-}" ]]; then
      printf '%s\n' "--issuer" "$APPLE_API_ISSUER"
    fi
  elif [[ -n "${APPLE_ID:-}" && -n "${APPLE_APP_SPECIFIC_PASSWORD:-}" && -n "${APPLE_TEAM_ID:-}" ]]; then
    printf '%s\n' "--apple-id" "$APPLE_ID" "--password" "$APPLE_APP_SPECIFIC_PASSWORD" "--team-id" "$APPLE_TEAM_ID"
  else
    return 1
  fi
}

notarize_artifact() {
  local target_path="$1"
  local auth_args=()
  local line
  while IFS= read -r line; do
    auth_args+=("$line")
  done < <(notary_auth_args)

  if [[ "${#auth_args[@]}" -eq 0 ]]; then
    echo "Error: notarize_artifact called without credentials." >&2
    return 1
  fi

  echo "==> Submitting $(basename "$target_path") to Apple Notary service..."
  local submit_json=""
  local submit_exit=0
  submit_json="$(xcrun notarytool submit "$target_path" "${auth_args[@]}" --wait --output-format json)" || submit_exit=$?

  local submission_id=""
  local status=""
  if [[ -n "$submit_json" ]]; then
    submission_id="$(printf '%s' "$submit_json" | plutil -extract id raw - 2>/dev/null || true)"
    status="$(printf '%s' "$submit_json" | plutil -extract status raw - 2>/dev/null || true)"
  fi

  echo "    Submission ID: ${submission_id:-unknown}"
  echo "    Status:        ${status:-unknown}"

  if [[ "$submit_exit" -ne 0 || "$status" != "Accepted" ]]; then
    if [[ -n "$submission_id" ]]; then
      echo "==> Fetching notarization log for ${submission_id}..." >&2
      xcrun notarytool log "$submission_id" "${auth_args[@]}" >&2 || true
    fi
    echo "Error: Apple notarization failed for $(basename "$target_path") (id=${submission_id:-unknown}, status=${status:-unknown})" >&2
    return 1
  fi
}

if [[ "$RUN_NOTARIZE" -eq 1 ]] && has_notary_credentials; then
  if [[ -z "$SIGN_IDENTITY" ]]; then
    echo "Error: Notarization requires APPLE_SIGN_IDENTITY or CSC_NAME." >&2
    exit 1
  fi
  # Notarize and staple the .app BEFORE wrapping it into the DMG so the .app inside the mounted DMG
  # also carries its own stapled notarization ticket.
  ZIP_PATH="$OUT_DIR/Codync-Solo-notary.zip"
  rm -f "$ZIP_PATH"
  ditto -c -k --keepParent "$TARGET_APP" "$ZIP_PATH"
  notarize_artifact "$ZIP_PATH"
  echo "==> Stapling notarization ticket to ${APP_NAME}.app..."
  xcrun stapler staple "$TARGET_APP"
  xcrun stapler validate "$TARGET_APP"
  rm -f "$ZIP_PATH"
  ZIP_PATH=""
elif [[ "$RUN_NOTARIZE" -eq 1 && -n "$SIGN_IDENTITY" ]]; then
  echo "==> No notarization credentials set; skipping notarization."
fi

DMG_PATH="$OUT_DIR/$DMG_NAME"
if [[ "$CREATE_DMG" -eq 1 ]]; then
  echo "==> Creating drag-to-Applications DMG (${DMG_NAME})..."
  STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/codync-solo-dmg.XXXXXX")"
  ditto "$TARGET_APP" "$STAGE_DIR/${APP_NAME}.app"
  ln -s /Applications "$STAGE_DIR/Applications"

  rm -f "$DMG_PATH"
  hdiutil create \
    -volname "$APP_NAME" \
    -srcfolder "$STAGE_DIR" \
    -ov \
    -format UDZO \
    "$DMG_PATH"

  if [[ -n "$SIGN_IDENTITY" ]]; then
    echo "==> Signing ${DMG_NAME}..."
    codesign --force --timestamp --sign "$SIGN_IDENTITY" "$DMG_PATH"
    codesign --verify --verbose=2 "$DMG_PATH"
    if [[ "$RUN_NOTARIZE" -eq 1 ]] && has_notary_credentials; then
      notarize_artifact "$DMG_PATH"
      echo "==> Stapling notarization ticket to ${DMG_NAME}..."
      xcrun stapler staple "$DMG_PATH"
      xcrun stapler validate "$DMG_PATH"
    fi
  fi
fi

echo "==> Done!"
echo "    App: $TARGET_APP"
du -sh "$TARGET_APP"
if [[ "$CREATE_DMG" -eq 1 && -f "$DMG_PATH" ]]; then
  echo "    DMG: $DMG_PATH"
  du -sh "$DMG_PATH"
  shasum -a 256 "$DMG_PATH"
fi
