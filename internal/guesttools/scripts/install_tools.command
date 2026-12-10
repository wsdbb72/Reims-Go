#!/bin/sh
set -e

SRC="/Volumes/REIMSTOOLS"
APP_DIR="$HOME/Library/Application Support/ReimsGuestTools"
PLIST="$HOME/Library/LaunchAgents/com.reimsgo.guest-tools.plist"
SHARE_SYNC="$HOME/ReimsShare"
SHARE_MOUNT="$HOME/ReimsShareMount"
DRIVE_MOUNT_ROOT="$HOME/ReimsWindowsDrives"
FOLDER_MOUNT_ROOT="$HOME/ReimsSharedFolders"
FOLDER_MODE_DIR="$APP_DIR/folder_modes"
FOLDER_DESKTOP_LINK="$HOME/Desktop/ReimsSharedFolders"
DESKTOP_LINK="$HOME/Desktop/ReimsShare"
__REIMS_INSTALL_HELPERS__

if [ ! -f "$SRC/config" ] || [ ! -f "$SRC/guest-tools.sh" ]; then
    echo "REIMSTOOLS volume not found at $SRC" >&2
    exit 1
fi

uid=$(id -u)
if [ -f "$APP_DIR/config" ] && ! same_guest_identity "$APP_DIR/config" "$SRC/config"; then
    . "$APP_DIR/config"
    launchctl bootout "gui/$uid" "$PLIST" 2>/dev/null || launchctl unload "$PLIST" 2>/dev/null || true
    if ! unmount_reims_shares; then
        echo "Reims Guest Tools shares are busy. Close Finder windows or apps using the shares and retry installing." >&2
        exit 1
    fi
    if owns_folder_link; then
        rm -f "$FOLDER_DESKTOP_LINK"
    fi
    if [ -L "$DESKTOP_LINK" ] && [ "$(readlink "$DESKTOP_LINK")" = "$SHARE_MOUNT" ]; then
        rm -f "$DESKTOP_LINK"
    fi
    rm -f "$FOLDER_MODE_DIR"/* "$FOLDER_MODE_DIR/.mount_root"
fi

mkdir -p "$APP_DIR" "$HOME/Library/LaunchAgents" "$SHARE_SYNC" "$SHARE_MOUNT"
cp "$SRC/config" "$APP_DIR/config"
cp "$SRC/guest-tools.sh" "$APP_DIR/guest-tools.sh"
if [ -f "$SRC/drop-resolve.js" ]; then
    cp "$SRC/drop-resolve.js" "$APP_DIR/drop-resolve.js"
    chmod 755 "$APP_DIR/drop-resolve.js"
fi
if [ -f "$SRC/active-window-reporter.js" ]; then
    cp "$SRC/active-window-reporter.js" "$APP_DIR/active-window-reporter.js"
fi
chmod 600 "$APP_DIR/config"
chmod 755 "$APP_DIR/guest-tools.sh"
[ -e "$HOME/Desktop/ReimsShare" ] || ln -s "$SHARE_SYNC" "$HOME/Desktop/ReimsShare" 2>/dev/null || true

cf_enc="0x$(printf '%X' "$uid"):0x08000100:0x08000100"

cat >"$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.reimsgo.guest-tools</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>LANG</key>
    <string>en_US.UTF-8</string>
    <key>LC_ALL</key>
    <string>en_US.UTF-8</string>
    <key>__CF_USER_TEXT_ENCODING</key>
    <string>$cf_enc</string>
  </dict>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>$APP_DIR/guest-tools.sh</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>$APP_DIR/agent.log</string>
  <key>StandardErrorPath</key>
  <string>$APP_DIR/agent.log</string>
</dict>
</plist>
EOF

launchctl bootout "gui/$uid" "$PLIST" 2>/dev/null || launchctl unload "$PLIST" 2>/dev/null || true
launchctl bootstrap "gui/$uid" "$PLIST" 2>/dev/null || launchctl load -w "$PLIST"

# Verify host bridge connectivity immediately.
. "$APP_DIR/config"
if curl -fsS -m 5 -H "Authorization: Bearer $REIMS_TOKEN" "$REIMS_HOST_URL/v1/ping" >/dev/null 2>&1; then
    echo "Reims Guest Tools installed and connected!"
    echo "Clipboard: UTF-8 text + PNG screenshots (two-way)"
    echo "Shared folder: ~/Desktop/ReimsShare (WebDAV live mount, auto-fallback to sync)"
    echo "Prevent-sleep: controlled live from Reims-Go host UI"
else
    echo "Reims Guest Tools installed (waiting for Windows host bridge at $REIMS_HOST_URL)..."
fi
__REIMS_TIMEZONE_SELECTION__
if [ -t 0 ]; then
    if tz=$(requested_timezone) && [ -n "$tz" ]; then
        printf 'Apply timezone %s and enable future sync with sudo? [y/N] ' "$tz"
        if read -r answer; then
            case "$answer" in
                y|Y|yes|YES)
                    if ! /bin/sh "$SRC/Apply-Timezone.command" "$tz"; then
                        echo "Timezone setup failed. You can retry with $SRC/Apply-Timezone.command." >&2
                    fi
                    ;;
            esac
        fi
    fi
fi
