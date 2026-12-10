
is_drive_mounted() {
    mount 2>/dev/null | grep -F "on $1 (" >/dev/null 2>&1
}

drive_mount_type() {
    [ ! -L "$1" ] || return 0
    mount 2>/dev/null | REIMS_MOUNT_TARGET=" on $1 (" awk '
        BEGIN { target = ENVIRON["REIMS_MOUNT_TARGET"] }
        pos = index($0, target) {
            split(substr($0, pos + length(target)), options, /[,)]/)
            print options[1]
            exit
        }
    '
}

unmount_unused_drives() {
    for drive_path in "$DRIVE_MOUNT_ROOT"/*; do
        [ -d "$drive_path" ] && [ ! -L "$drive_path" ] || continue
        drive_letter=${drive_path##*/}
        case "$drive_letter" in [A-Z]) ;; *) continue ;; esac
        case " $1 " in *" $drive_letter "*) continue ;; esac
        case "$(drive_mount_type "$drive_path")" in
            webdav)
                is_reims_dav_mounted "$drive_path" "/dav/$(urlencode "$REIMS_VM")/drives/$drive_letter/" || continue
                unmount_shared_folder "$drive_path" || continue
                ;;
            "") ;;
            *) continue ;;
        esac
        drive_link="$HOME/Desktop/Windows $drive_letter"
        if [ -L "$drive_link" ] && [ "$(readlink "$drive_link")" = "$drive_path" ]; then
            rm -f "$drive_link" 2>/dev/null || true
        fi
        rmdir "$drive_path" 2>/dev/null || true
    done
}

reims_dav_mount_match() {
    [ -n "${REIMS_VM:-}" ] && [ -n "${REIMS_HOST_URL:-}" ] || return 0
    mount_host=${REIMS_HOST_URL#http://}
    mount_host=${mount_host#https://}
    mount_host_clean=${mount_host%/}
    mount_host_name=${mount_host%%/*}
    mount_host_name=${mount_host_name%:*}
    mount 2>/dev/null | awk -v target=" on $1 (" -v expected="${mount_host_clean}${2%/}" -v expected_host="$mount_host_name" -v expected_route="${2%/}" '
        match($0, /^https?:\/\//) && (pos = index($0, target)) {
            split(substr($0, pos + length(target)), options, /[,)]/)
            if (options[1] != "webdav") next
            source = substr($0, RLENGTH + 1, pos - RLENGTH - 1)
            slash = index(source, "/")
            if (!slash) next
            host = substr(source, 1, slash - 1)
            sub(/^.*@/, "", host)
            route = substr(source, slash)
            sub(/\/$/, "", route)
            if (host route == expected) {
                matched = "exact"
                exit
            }
            host_name = host
            sub(/:[0-9]+$/, "", host_name)
            if (host_name == expected_host && route == expected_route) {
                matched = "stale"
            }
        }
        END { if (matched != "") print matched }
    '
}

is_reims_dav_mounted() {
    [ "$(reims_dav_mount_match "$1" "$2")" = "exact" ]
}

owns_folder_mount_point() {
    if is_drive_mounted "$1"; then
        is_reims_dav_mounted "$1" "/dav-folders/$(urlencode "${REIMS_VM:-}")/${1##*/}/"
    else
        [ -f "$FOLDER_MODE_DIR/${1##*/}" ]
    fi
}

unmount_shared_folder() {
    if is_drive_mounted "$1"; then
        umount "$1" >/dev/null 2>&1 || true
    fi
    ! is_drive_mounted "$1"
}

unmount_folder_point() {
    unmount_shared_folder "$1" || return 1
    case "$(cat "$FOLDER_MODE_DIR/${1##*/}" 2>/dev/null || true)" in
        *'|keep') ;;
        *) rmdir "$1" 2>/dev/null || true ;;
    esac
}

has_folder_mounts() {
    for mounted_folder in "$FOLDER_MOUNT_ROOT"/*; do
        [ -d "$mounted_folder" ] && [ ! -L "$mounted_folder" ] || continue
        is_reims_dav_mounted "$mounted_folder" "/dav-folders/$(urlencode "${REIMS_VM:-}")/${mounted_folder##*/}/" && return 0
    done
    return 1
}

owns_folder_link() {
    [ -L "$FOLDER_DESKTOP_LINK" ] && [ "$(readlink "$FOLDER_DESKTOP_LINK")" = "$FOLDER_MOUNT_ROOT" ]
}
