#!/bin/sh
set -e
case "$#:$*" in
    0:|1:--user-only) ;;
    *) echo "Usage: Uninstall-Reims-Tools.command [--user-only]" >&2; exit 1 ;;
esac
APP_DIR="$HOME/Library/Application Support/ReimsGuestTools"
CONF="$APP_DIR/config"
PLIST="$HOME/Library/LaunchAgents/com.reimsgo.guest-tools.plist"
SHARE_MOUNT="$HOME/ReimsShareMount"
DROP_MOUNT="$HOME/Library/Caches/ReimsDropMount"
DROP_CACHE="$HOME/Library/Caches/ReimsDropCache"
DRIVE_MOUNT_ROOT="$HOME/ReimsWindowsDrives"
FOLDER_MOUNT_ROOT="$HOME/ReimsSharedFolders"
FOLDER_MODE_DIR="$APP_DIR/folder_modes"
FOLDER_DESKTOP_LINK="$HOME/Desktop/ReimsSharedFolders"
DNS_PLIST=/Library/LaunchDaemons/com.reimsgo.dns-proxy.plist
DNS_DIR=/private/etc/reims-host-dns
if [ -f "$DNS_PLIST" ] || [ -f "$DNS_DIR/dns-proxy.previous-dns" ]; then
    DNS_DISABLE="$DNS_DIR/Disable-Host-DNS.command"
    if [ ! -x "$DNS_DISABLE" ]; then
        DNS_DISABLE=/Volumes/REIMSTOOLS/Disable-Host-DNS.command
    fi
    if [ ! -x "$DNS_DISABLE" ] || ! "$DNS_DISABLE"; then
        echo "Could not disable Host DNS. If needed, attach REIMSTOOLS, then retry uninstalling and approve the administrator prompt." >&2
        exit 1
    fi
fi
[ ! -f "$CONF" ] || . "$CONF"
__REIMS_UNINSTALL_HELPERS__
uid=$(id -u)
launchctl bootout "gui/$uid" "$PLIST" 2>/dev/null || launchctl unload "$PLIST" 2>/dev/null || true
if ! unmount_reims_shares; then
    echo "Reims Guest Tools shares are busy. Close files using the shares and retry uninstalling." >&2
    exit 1
fi
if owns_folder_link; then
    rm -f "$FOLDER_DESKTOP_LINK"
fi
rm -f "$PLIST"
rm -rf "$APP_DIR"
rm -rf "$DROP_CACHE"
rmdir "$DROP_MOUNT" 2>/dev/null || true
__REIMS_TIMEZONE_UNINSTALL__
echo "Reims Guest Tools uninstalled. Your ~/ReimsShare files were kept."
