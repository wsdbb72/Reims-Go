#!/bin/sh
# Reims Guest Tools agent: clipboard, WebDAV shares, read-only Windows drives, prevent-sleep, timezone sync.
set -u

# Force UTF-8 for macOS pbpaste/pbcopy under launchd (otherwise Simplified
# Chinese macOS defaults __CF_USER_TEXT_ENCODING to GB18030/GBK, causing
# mojibake when decoded as UTF-8 on Windows).
export LANG="en_US.UTF-8"
export LC_ALL="en_US.UTF-8"
export __CF_USER_TEXT_ENCODING="0x$(printf '%X' "$(id -u)"):0x08000100:0x08000100"

APP_DIR="$HOME/Library/Application Support/ReimsGuestTools"
CONF="$APP_DIR/config"
SHARE_SYNC="$HOME/ReimsShare"
SHARE_MOUNT="$HOME/ReimsShareMount"
DROP_MOUNT="$HOME/Library/Caches/ReimsDropMount"
DROP_CACHE="$HOME/Library/Caches/ReimsDropCache"
CLIP_CACHE="$APP_DIR/clipboard-files"
DRIVE_MOUNT_ROOT="$HOME/ReimsWindowsDrives"
FOLDER_MOUNT_ROOT="$HOME/ReimsSharedFolders"
FOLDER_MODE_DIR="$APP_DIR/folder_modes"
FOLDER_DESKTOP_LINK="$HOME/Desktop/ReimsSharedFolders"
DESKTOP_LINK="$HOME/Desktop/ReimsShare"
TMP_DIR="$APP_DIR/tmp"
INJECT_LOCK="$TMP_DIR/injecting"
DROP_INJECT_LOCK="$TMP_DIR/drop-injecting"
CLIP_LOCK="$TMP_DIR/clip.lock"
mkdir -p "$APP_DIR" "$SHARE_SYNC" "$SHARE_MOUNT" "$DRIVE_MOUNT_ROOT" "$TMP_DIR" "$DROP_MOUNT"
rm -f "$INJECT_LOCK" "$INJECT_LOCK.completed" "${DROP_INJECT_LOCK:-}" "$TMP_DIR/clip_file_config" 2>/dev/null || true
rm -rf "$CLIP_LOCK" "$CLIP_LOCK".reaping.* 2>/dev/null || true

CAFFEINATE_PID=""
TEXT_INPUT_PID=""
DROP_EVENTS_PID=""
CLIPBOARD_PID=""
WINDOW_REPORTER_PID=""
window_report_generation=""
FILE_SYNC_PID=""
FILE_SYNC_DONE="$TMP_DIR/file-sync.done"
__REIMS_TIMEZONE_AGENT__

stop_window_reporter() {
    if [ -n "${WINDOW_REPORTER_PID:-}" ]; then
        kill "$WINDOW_REPORTER_PID" 2>/dev/null || true
        wait "$WINDOW_REPORTER_PID" 2>/dev/null || true
    fi
    WINDOW_REPORTER_PID=""
    window_report_generation=""
}

cleanup() {
    if [ -n "${FILE_SYNC_PID:-}" ]; then
        if [ ! -f "$FILE_SYNC_DONE" ]; then
            pkill -P "$FILE_SYNC_PID" 2>/dev/null || true
            kill "$FILE_SYNC_PID" 2>/dev/null || true
        fi
        wait "$FILE_SYNC_PID" 2>/dev/null || true
    fi
    if [ -n "$CAFFEINATE_PID" ]; then
        kill "$CAFFEINATE_PID" 2>/dev/null || true
    fi
    if [ -n "${DROP_EVENTS_PID:-}" ]; then
        kill "$DROP_EVENTS_PID" 2>/dev/null || true
    fi
    if [ -n "$TEXT_INPUT_PID" ]; then
        kill "$TEXT_INPUT_PID" 2>/dev/null || true
    fi
    if [ -n "$CLIPBOARD_PID" ]; then
        kill "$CLIPBOARD_PID" 2>/dev/null || true
    fi
    stop_window_reporter
    if [ -n "${SHARE_PROBE_PID:-}" ]; then
        kill "$SHARE_PROBE_PID" 2>/dev/null || true
    fi
    rm -f "$INJECT_LOCK" "$INJECT_LOCK.completed" "${DROP_INJECT_LOCK:-}" \
        ${FILE_SYNC_DONE:+"$FILE_SYNC_DONE"} ${TMP_DIR:+"$TMP_DIR/sync-download.part"} 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 0' INT TERM

__REIMS_IDENTITY_HELPERS__

load_conf() {
    if [ -f "/Volumes/REIMSTOOLS/config" ] &&
        { [ ! -f "$CONF" ] || same_guest_identity "$CONF" "/Volumes/REIMSTOOLS/config"; }; then
        if conf_tmp=$(mktemp "$TMP_DIR/config.XXXXXX"); then
            if ! cp "/Volumes/REIMSTOOLS/config" "$conf_tmp" || ! mv -f "$conf_tmp" "$CONF"; then
                rm -f "$conf_tmp"
            fi
        fi
    fi
    if [ -f "$CONF" ]; then
        # shellcheck disable=SC1090
        . "$CONF"
    fi
}

REIMS_HOST_URL=""
REIMS_HOST_PORT=""
REIMS_TOKEN=""
REIMS_VM=""
load_conf

__REIMS_URLENCODE__

hash_file() {
    shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'
}

hash_png_file() {
    # Matches server payloadHash(ClipPNG): sha256("png:" + bytes)
    { printf 'png:'; cat "$1"; } | shasum -a 256 2>/dev/null | awk '{print $1}'
}

hash_files_file() {
    { printf 'files:'; cat "$1"; } | shasum -a 256 2>/dev/null | awk '{print $1}'
}

