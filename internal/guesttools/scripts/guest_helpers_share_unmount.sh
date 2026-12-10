
unmount_reims_shares() (
    unmount_failed=0
    vm_route="/dav/$(urlencode "${REIMS_VM:-}")"
    if is_reims_dav_mounted "$SHARE_MOUNT" "$vm_route/"; then
        unmount_shared_folder "$SHARE_MOUNT" || unmount_failed=1
    fi
    if [ -n "${DROP_MOUNT:-}" ] && is_reims_dav_mounted "$DROP_MOUNT" "/dav-drop/$(urlencode "${REIMS_VM:-}")/"; then
        unmount_shared_folder "$DROP_MOUNT" || unmount_failed=1
    fi
    for mount_point in "$DRIVE_MOUNT_ROOT"/*; do
        [ -d "$mount_point" ] && [ ! -L "$mount_point" ] || continue
        letter=${mount_point##*/}
        if is_reims_dav_mounted "$mount_point" "$vm_route/drives/$letter/"; then
            if ! unmount_shared_folder "$mount_point"; then
                unmount_failed=1
                continue
            fi
        fi
        link="$HOME/Desktop/Windows $letter"
        if [ -L "$link" ] && [ "$(readlink "$link")" = "$mount_point" ]; then
            rm -f "$link"
        fi
        if ! is_drive_mounted "$mount_point"; then
            rmdir "$mount_point" 2>/dev/null || true
        fi
    done
    if [ ! -L "$FOLDER_MOUNT_ROOT" ]; then
        for folder_point in "$FOLDER_MOUNT_ROOT"/*; do
            [ -d "$folder_point" ] && [ ! -L "$folder_point" ] || continue
            owns_folder_mount_point "$folder_point" || continue
            unmount_folder_point "$folder_point" || unmount_failed=1
        done
        if [ -f "$FOLDER_MODE_DIR/.mount_root" ]; then
            rmdir "$FOLDER_MOUNT_ROOT" 2>/dev/null || true
        fi
    fi
    [ "$unmount_failed" = 0 ]
)
