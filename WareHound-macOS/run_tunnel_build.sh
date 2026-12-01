#!/bin/zsh
set -euo pipefail

cd "$(dirname "$0")"

if [[ "${1:-}" == "--help" ]]; then
  echo "Usage: WAREHOUND_DEVELOPMENT_TEAM=<team> ./run_tunnel_build.sh"
  echo ""
  echo "Optional environment variables:"
  echo "  WAREHOUND_CODE_SIGN_IDENTITY"
  echo "  WAREHOUND_PROVISIONING_PROFILE_SPECIFIER"
  echo ""
  echo "After launch the script activates WareHound and sends Cmd-R for a tunnel smoke test."
  exit 0
fi

: "${WAREHOUND_DEVELOPMENT_TEAM:?Set WAREHOUND_DEVELOPMENT_TEAM before running run_tunnel_build.sh}"

defaults write com.sonne120.WareHound captureBackend -int 1

build_log=$(mktemp -t warehound-tunnel-build.XXXXXX.log)
set +e
./build_app.sh tunnel-signed >"$build_log" 2>&1
build_exit=$?
set -e
cat "$build_log"

if [[ $build_exit -ne 0 ]]; then
  if grep -q 'No Account for Team' "$build_log"; then
    echo "[WareHound] signed tunnel build failed: Xcode has no active account for team $WAREHOUND_DEVELOPMENT_TEAM." >&2
    echo "[WareHound] open Xcode -> Settings -> Accounts, sign in with the Apple ID for that team, then rerun ./run_tunnel_build.sh." >&2
    rm -f "$build_log"
    exit 65
  fi
  if grep -q "No profiles for 'com.sonne120.WareHound' were found\|No profiles for 'com.sonne120.WareHound.Tunnel' were found" "$build_log"; then
    echo "[WareHound] signed tunnel build failed: provisioning profiles for com.sonne120.WareHound and/or com.sonne120.WareHound.Tunnel are unavailable." >&2
    echo "[WareHound] keep automatic signing enabled in Xcode and allow it to create Mac App Development profiles for both targets." >&2
    rm -f "$build_log"
    exit 65
  fi
  rm -f "$build_log"
  exit "$build_exit"
fi

rm -f "$build_log"

app_path=$(find "$HOME/Library/Developer/Xcode/DerivedData" -path '*/Build/Products/Debug/WareHound.app' -print | xargs ls -td | head -n 1)
if [[ -z "$app_path" || ! -d "$app_path" ]]; then
  echo "Failed to locate built WareHound.app in DerivedData" >&2
  exit 65
fi

pkill -f '/WareHound.app/Contents/MacOS/WareHound' || true
open "$app_path"

if ! osascript <<'APPLESCRIPT'
delay 1
tell application "WareHound" to activate
delay 0.5
tell application "System Events"
  keystroke "r" using command down
end tell
APPLESCRIPT
then
  echo "[WareHound] warning: failed to send Cmd-R automatically. Check Accessibility permissions for System Events and start capture manually." >&2
fi

echo "[WareHound] launched signed debug build: $app_path"
echo "[WareHound] tunnel backend has been preselected in user defaults"
echo "[WareHound] smoke test: automatic Cmd-R was sent after launch"
