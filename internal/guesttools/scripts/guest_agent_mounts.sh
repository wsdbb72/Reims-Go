update_desktop_link() {
    target="$1"
    if [ -L "$DESKTOP_LINK" ]; then
        cur=$(readlink "$DESKTOP_LINK" 2>/dev/null || true)
        [ "$cur" = "$target" ] && return 0
        rm -f "$DESKTOP_LINK" 2>/dev/null || true
    elif [ -e "$DESKTOP_LINK" ]; then
        return 0
    fi
    ln -s "$target" "$DESKTOP_LINK" 2>/dev/null || true
}

mount_mode="sync"
share_mount_failed="0"
share_probe_failures=0
share_unresponsive_logged="0"
SHARE_PROBE_PID=""
SHARE_PROBE_RESULT="$TMP_DIR/share-probe"

# Reading a dead WebDAV mount can block in the kernel. The probe runs in the
# background so it delays the main loop by at most three seconds.
probe_share_mount() {
    if [ -z "$SHARE_PROBE_PID" ]; then
        rm -f "$SHARE_PROBE_RESULT"
        (
            trap - EXIT INT TERM
            probe_result=failed
            ls "$SHARE_MOUNT" >/dev/null 2>&1 && probe_result=ok
            printf '%s\n' "$probe_result" > "$SHARE_PROBE_RESULT"
        ) &
        SHARE_PROBE_PID=$!
    fi
    probe_polls=0
    while [ ! -s "$SHARE_PROBE_RESULT" ]; do
        [ "$probe_polls" -lt 30 ] || return 1
        probe_polls=$((probe_polls + 1))
        sleep 0.1
    done
    wait "$SHARE_PROBE_PID" 2>/dev/null || true
    SHARE_PROBE_PID=""
    probe_result=$(cat "$SHARE_PROBE_RESULT" 2>/dev/null || true)
    rm -f "$SHARE_PROBE_RESULT"
    [ "$probe_result" = ok ]
}

discard_share_probe() {
    if [ -n "$SHARE_PROBE_PID" ]; then
        kill "$SHARE_PROBE_PID" 2>/dev/null || true
        SHARE_PROBE_PID=""
    fi
    rm -f "$SHARE_PROBE_RESULT"
}

share_host_reachable() {
    curl -fsS -m 3 -o /dev/null -H "Authorization: Bearer $REIMS_TOKEN" "$REIMS_HOST_URL/v1/config" 2>/dev/null
}

ensure_webdav_mount() {
    [ -n "$REIMS_HOST_URL" ] && [ -n "$REIMS_TOKEN" ] && [ -n "$REIMS_VM" ] || return 0
    share_route="/dav/$(urlencode "$REIMS_VM")/"
    case "$(reims_dav_mount_match "$SHARE_MOUNT" "$share_route")" in
        exact)
            if probe_share_mount; then
                share_mount_failed="0"
                share_probe_failures=0
                share_unresponsive_logged="0"
            else
                share_probe_failures=$((share_probe_failures + 1))
            fi
            # Remounting cannot help while the host is down, and a forced
            # unmount would drop writes the mount may still deliver.
            if [ "$share_probe_failures" -lt 3 ] || ! share_host_reachable; then
                mount_mode="webdav"
                update_desktop_link "$SHARE_MOUNT"
                return 0
            fi
            if [ "$share_unresponsive_logged" = "0" ]; then
                printf 'ReimsShare: WebDAV mount is unresponsive\n' >&2
                share_unresponsive_logged="1"
            fi
            discard_share_probe
            umount -f "$SHARE_MOUNT" >/dev/null 2>&1 || true
            ;;
        stale)
            discard_share_probe
            share_probe_failures=0
            unmount_shared_folder "$SHARE_MOUNT" || umount -f "$SHARE_MOUNT" >/dev/null 2>&1 || true
            ;;
        *)
            share_probe_failures=0
            ;;
    esac

    if [ -L "$SHARE_MOUNT" ] || is_drive_mounted "$SHARE_MOUNT" ||
       ! command -v mount_webdav >/dev/null 2>&1 || ! mkdir -p "$SHARE_MOUNT" 2>/dev/null; then
        mount_mode="sync"
        update_desktop_link "$SHARE_SYNC"
        return 0
    fi
    dav_url="${REIMS_HOST_URL%/}$share_route"
    share_exit=0
    share_error=$(mount_authenticated_webdav -v "ReimsShare" "$dav_url" "$SHARE_MOUNT" 2>&1 >/dev/null) || share_exit=$?
    if [ "$share_exit" -eq 0 ]; then
        share_mount_failed="0"
        share_probe_failures=0
        share_unresponsive_logged="0"
        mount_mode="webdav"
        update_desktop_link "$SHARE_MOUNT"
    else
        if [ "$share_mount_failed" = "0" ]; then
            printf 'ReimsShare: mount failed (exit %s)\n' "$share_exit" >&2
            [ -z "$share_error" ] || printf '%s\n' "$share_error" >&2
            share_mount_failed="1"
        fi
        mount_mode="sync"
        update_desktop_link "$SHARE_SYNC"
    fi
}

sleep_active="false"
drive_mount_failures=""
previous_desired_drives=""

__REIMS_FOLDER_MOUNT_HELPERS__

mount_authenticated_webdav() (
    token_length=$(LC_ALL=C printf '%s' "$REIMS_TOKEN" | wc -c | tr -d '[:space:]')
    if [ "$token_length" -eq 0 ] || [ "$token_length" -gt 255 ]; then
        printf 'Invalid WebDAV credential length\n' >&2
        return 1
    fi
    # Use the credential descriptor accepted by Apple's WebDAV NetFS helper.
    # Each field has a 32-bit big-endian length: user, password, proxy
    # user, proxy password, then TLS properties. The descriptor must be seekable;
    # opening fd 3 read-only and writing via fd 4 keeps fd 3 positioned at offset 0.
    auth_file=$(mktemp "$TMP_DIR/webdav-auth.XXXXXX") || return 1
    trap 'rm -f "$auth_file"' EXIT
    {
        rm -f "$auth_file" || return 1
        printf '\000\000\000\005reims' >&4 || return 1
        printf '\000\000\000%b%s' "\\0$(printf '%03o' "$token_length")" "$REIMS_TOKEN" >&4 || return 1
        printf '\000\000\000\000\000\000\000\000\000\000\000\000' >&4 || return 1
        exec 4>&-
        exec mount_webdav -a 3 -S "$@"
    } 3<"$auth_file" 4>"$auth_file"
)

ensure_drop_webdav_mount() {
    [ -n "$REIMS_HOST_URL" ] && [ -n "$REIMS_TOKEN" ] && [ -n "$REIMS_VM" ] || return 0
    if is_reims_dav_mounted "$DROP_MOUNT" "/dav-drop/$(urlencode "$REIMS_VM")/"; then
        [ ! -f "$TMP_DIR/drop_mount_denied" ] || return 0
        mount 2>/dev/null | awk -v mp="$DROP_MOUNT" '
            index($0, " on " mp " (") && /[(,] *nobrowse *[,)]/ { found=1 }
            END { exit !found }' || return 0
        unmount_shared_folder "$DROP_MOUNT" >/dev/null 2>&1 || return 0
    fi
    if [ -L "$DROP_MOUNT" ] || is_drive_mounted "$DROP_MOUNT" || ! command -v mount_webdav >/dev/null 2>&1; then
        return 0
    fi
    mkdir -p "$DROP_MOUNT" 2>/dev/null || return 0
    drop_dav_url="${REIMS_HOST_URL%/}/dav-drop/$(urlencode "$REIMS_VM")/"
    mount_authenticated_webdav -o rdonly -v "ReimsDrop" "$drop_dav_url" "$DROP_MOUNT" >/dev/null 2>&1 || true
}

mount_drive_readonly() (
    drive="$1"
    target="$2"
    if [ -z "$REIMS_VM" ]; then
        printf 'Missing VM name for WebDAV drive mount\n' >&2
        return 1
    fi
    if [ -L "$DRIVE_MOUNT_ROOT" ]; then
        printf 'Drive mount root is a symbolic link: %s\n' "$DRIVE_MOUNT_ROOT" >&2
        return 1
    fi
    if [ -L "$target" ]; then
        printf 'Mount point is a symbolic link: %s\n' "$target" >&2
        return 1
    fi
    mkdir -p "$target" || return 1
    dav_url="${REIMS_HOST_URL%/}/dav/$(urlencode "$REIMS_VM")/drives/$drive/"
    mount_authenticated_webdav -o rdonly -v "Windows $drive" "$dav_url" "$target"
)

mount_drive() {
    letter="$1"
    mount_point="$DRIVE_MOUNT_ROOT/$letter"
    case "$(drive_mount_type "$mount_point")" in
        webdav)
            is_reims_dav_mounted "$mount_point" "/dav/$(urlencode "$REIMS_VM")/drives/$letter/" || return 0
            ;;
        "")
            if [ -d "$mount_point" ] && [ ! -L "$mount_point" ]; then
                drive_contents=$(ls -A "$mount_point") || return 0
                [ -z "$drive_contents" ] || return 0
            fi
            mount_output=$(mount_drive_readonly "$letter" "$mount_point" 2>&1) || {
                mount_status=$?
                case "$drive_mount_failures" in
                    *"$letter"*) ;;
                    *)
                        printf 'Windows drive %s: mount failed (exit %s)\n' "$letter" "$mount_status" >&2
                        [ -z "$mount_output" ] || printf '%s\n' "$mount_output" >&2
                        drive_mount_failures="$drive_mount_failures$letter"
                        ;;
                esac
                return 0
            }
            ;;
        *) return 0 ;;
    esac
    case "$drive_mount_failures" in
        *"$letter"*) drive_mount_failures=$(printf '%s' "$drive_mount_failures" | tr -d "$letter") ;;
    esac
    link="$HOME/Desktop/Windows $letter"
    if [ ! -L "$link" ] && [ ! -e "$link" ]; then
        ln -s "$mount_point" "$link" 2>/dev/null || true
    fi
}

sync_drive_mounts() {
    cfg_json="$1"
    desired=$(printf '%s\n' "$cfg_json" | \
        sed -n 's/.*"shared_drives"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/\1/p' | \
        tr ',' '\n' | sed -n 's/^[[:space:]]*"\([A-Z]\)"[[:space:]]*$/\1/p' | tr '\n' ' ')
    if [ "$desired" != "$previous_desired_drives" ]; then
        previous_desired_drives="$desired"
        drive_mount_failures=""
    fi
    unmount_unused_drives "$desired"
    for letter in $desired; do
        mount_drive "$letter"
    done
}

mount_shared_folder() {
    folder_point="$FOLDER_MOUNT_ROOT/$1"
    folder_state="$FOLDER_MODE_DIR/$1"
    [ ! -L "$FOLDER_MOUNT_ROOT" ] && [ ! -L "$folder_point" ] || return 0
    folder_mode=$(cat "$folder_state" 2>/dev/null || true)
    folder_keep=""
    case "$folder_mode" in *'|keep') folder_keep='|keep' ;; esac
    folder_route="/dav-folders/$(urlencode "$REIMS_VM")/$1/"
    if is_drive_mounted "$folder_point"; then
        is_reims_dav_mounted "$folder_point" "$folder_route" || return 0
        [ "$folder_mode" = "$2|$3$folder_keep" ] && return 0
        unmount_shared_folder "$folder_point" || return 0
    elif [ -d "$folder_point" ] && [ ! -f "$folder_state" ]; then
        folder_keep='|keep'
    fi
    if [ -d "$folder_point" ]; then
        folder_contents=$(ls -A "$folder_point") || return 0
        [ -z "$folder_contents" ] || return 0
    fi
    command -v mount_webdav >/dev/null 2>&1 || return 0
    folder_url="${REIMS_HOST_URL%/}$folder_route"
    mkdir -p "$FOLDER_MODE_DIR" || return 0
    if [ ! -d "$FOLDER_MOUNT_ROOT" ]; then
        mkdir "$FOLDER_MOUNT_ROOT" || return 0
        : > "$FOLDER_MODE_DIR/.mount_root" || return 0
    fi
    folder_created=0
    if [ ! -d "$folder_point" ]; then
        mkdir "$folder_point" || return 0
        folder_created=1
    fi
    if {
        if [ "$2" = ro ]; then
            mount_authenticated_webdav -o rdonly -v "$4" "$folder_url" "$folder_point"
        else
            mount_authenticated_webdav -v "$4" "$folder_url" "$folder_point"
        fi
    } >/dev/null 2>&1; then
        printf '%s|%s%s\n' "$2" "$3" "$folder_keep" > "$folder_state"
    elif [ "$folder_created" = 1 ]; then
        rmdir "$folder_point" 2>/dev/null || true
    fi
}

sync_folder_mounts() {
    [ ! -L "$FOLDER_MOUNT_ROOT" ] || return 0
    if [ "$1" = 0 ] && ! has_folder_mounts && ! owns_folder_link; then
        for folder_state in "$FOLDER_MODE_DIR"/*; do
            [ ! -f "$folder_state" ] || break
        done
        [ -f "$folder_state" ] || return 0
    fi
    folders_response=$(curl -sS --max-time 8 -H "Authorization: Bearer $REIMS_TOKEN" \
        -w '\n%{http_code}' "$REIMS_HOST_URL/v1/folders") || return 0
    folders_newline='
'
    [ "${folders_response##*"$folders_newline"}" = 200 ] || return 0
    folders_desired=""
    while IFS='|' read -r id mode gen name; do
        case "$id" in
            ""|[!a-z0-9]*|*[!a-z0-9_-]*) continue ;;
        esac
        case "$mode" in
            ro|rw) ;;
            *) continue ;;
        esac
        folders_desired="$folders_desired $id"
        mount_shared_folder "$id" "$mode" "$gen" "$name"
    done <<EOF
${folders_response%"$folders_newline"*}
EOF
    for folder_point in "$FOLDER_MOUNT_ROOT"/*; do
        [ -d "$folder_point" ] && [ ! -L "$folder_point" ] || continue
        folder_id=${folder_point##*/}
        case " $folders_desired " in
            *" $folder_id "*) ;;
            *)
                if owns_folder_mount_point "$folder_point" && unmount_folder_point "$folder_point"; then
                    rm -f "$FOLDER_MODE_DIR/$folder_id"
                fi
                ;;
        esac
    done
    for folder_state in "$FOLDER_MODE_DIR"/*; do
        [ -f "$folder_state" ] || continue
        folder_id=${folder_state##*/}
        case " $folders_desired " in
            *" $folder_id "*) ;;
            *)
                if ! is_drive_mounted "$FOLDER_MOUNT_ROOT/$folder_id"; then
                    rm -f "$folder_state"
                fi
                ;;
        esac
    done
    if has_folder_mounts; then
        if [ ! -e "$FOLDER_DESKTOP_LINK" ] && [ ! -L "$FOLDER_DESKTOP_LINK" ]; then
            ln -s "$FOLDER_MOUNT_ROOT" "$FOLDER_DESKTOP_LINK" 2>/dev/null || true
        fi
    elif owns_folder_link; then
        rm -f "$FOLDER_DESKTOP_LINK"
    fi
}

sync_window_reporter() {
    requested_generation=$(printf '%s\n' "$1" | sed -n 's/.*"window_report_generation"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p')
    case "$requested_generation" in
        ''|0)
            stop_window_reporter
            return
            ;;
    esac
    if [ "$requested_generation" = "${window_report_generation:-}" ] &&
        [ -n "${WINDOW_REPORTER_PID:-}" ] && kill -0 "$WINDOW_REPORTER_PID" 2>/dev/null; then
        return
    fi
    stop_window_reporter
    [ -f "$APP_DIR/active-window-reporter.js" ] || return 0
    REIMS_HOST_URL="$REIMS_HOST_URL" REIMS_TOKEN="$REIMS_TOKEN" /usr/bin/osascript -l JavaScript \
        "$APP_DIR/active-window-reporter.js" "$requested_generation" >/dev/null 2>&1 &
    WINDOW_REPORTER_PID=$!
    window_report_generation="$requested_generation"
}

apply_host_config() {
    [ -n "$REIMS_HOST_URL" ] && [ -n "$REIMS_TOKEN" ] || return 0
    cfg_json=$(curl -fsS -m 3 -H "Authorization: Bearer $REIMS_TOKEN" "$REIMS_HOST_URL/v1/config" 2>/dev/null || true)
    sync_window_reporter "$cfg_json"
    [ -n "$cfg_json" ] || return 0
    if printf '%s' "$cfg_json" | grep -q '"clipboard_enabled"[[:space:]]*:[[:space:]]*false'; then
        clip_enabled="0"
    else
        clip_enabled="1"
    fi
    printf '%s\n' "$clip_enabled" > "$TMP_DIR/clip_enabled.tmp" &&
        mv -f "$TMP_DIR/clip_enabled.tmp" "$TMP_DIR/clip_enabled"
    archive_bytes=0
    upload_files=0
    if [ "$clip_enabled" = 1 ] &&
        printf '%s' "$cfg_json" | grep -q '"clipboard_sync_files"[[:space:]]*:[[:space:]]*true'; then
        max_bytes=$(printf '%s\n' "$cfg_json" | sed -n 's/.*"clipboard_max_file_bytes"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p')
        case "$max_bytes" in
            ''|*[!0-9]*|0*) ;;
            *) if [ "${#max_bytes}" -le 9 ] && [ "$max_bytes" -le 536870912 ]; then archive_bytes=$max_bytes; fi ;;
        esac
        if printf '%s' "$cfg_json" | grep -q '"clipboard_upload_files"[[:space:]]*:[[:space:]]*true'; then
            upload_files=1
        fi
    fi
    printf '%s %s\n' "$upload_files" "$archive_bytes" > "$TMP_DIR/clip_file_config.tmp" &&
        mv -f "$TMP_DIR/clip_file_config.tmp" "$TMP_DIR/clip_file_config"
    sync_drive_mounts "$cfg_json"
    folders_count=$(printf '%s\n' "$cfg_json" | sed -n 's/.*"shared_folders_count"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p')
    sync_folder_mounts "${folders_count:-0}"
    sync_timezone "$cfg_json"
    if printf '%s' "$cfg_json" | grep -q '"prevent_sleep"[[:space:]]*:[[:space:]]*true'; then
        if [ -z "$CAFFEINATE_PID" ] || ! kill -0 "$CAFFEINATE_PID" 2>/dev/null; then
            if command -v caffeinate >/dev/null 2>&1; then
                caffeinate -dims >/dev/null 2>&1 &
                CAFFEINATE_PID=$!
            fi
        fi
        if [ -n "$CAFFEINATE_PID" ] && kill -0 "$CAFFEINATE_PID" 2>/dev/null; then
            sleep_active="true"
        else
            sleep_active="false"
        fi
    else
        if [ -n "$CAFFEINATE_PID" ]; then
            kill "$CAFFEINATE_PID" 2>/dev/null || true
            CAFFEINATE_PID=""
        fi
        sleep_active="false"
    fi
}

report_status() {
    [ -n "$REIMS_HOST_URL" ] && [ -n "$REIMS_TOKEN" ] || return 0
    drop_mount_denied=false
    if [ -n "${TMP_DIR:-}" ] && [ -f "$TMP_DIR/drop_mount_denied" ]; then
        if drop_webdav_mounted && drop_mount_readable; then
            rm -f "$TMP_DIR/drop_mount_denied" || true
        fi
        [ ! -f "$TMP_DIR/drop_mount_denied" ] || drop_mount_denied=true
    fi
    host_dns_active=false
    host_dns_config_stale=false
    dns_plist=/Library/LaunchDaemons/com.reimsgo.dns-proxy.plist
    if [ -f "$dns_plist" ]; then
        if launchctl print system/com.reimsgo.dns-proxy 2>/dev/null | grep -q 'state = running'; then
            host_dns_active=true
        fi
        dns_port=$(/usr/libexec/PlistBuddy -c 'Print :EnvironmentVariables:REIMS_HOST_PORT' "$dns_plist" 2>/dev/null || true)
        dns_token_sha=$(/usr/libexec/PlistBuddy -c 'Print :EnvironmentVariables:REIMS_TOKEN_SHA256' "$dns_plist" 2>/dev/null || true)
        cur_token_sha=$(printf '%s' "$REIMS_TOKEN" | /usr/bin/shasum -a 256 2>/dev/null | awk '{print $1}' || true)
        if [ "$host_dns_active" != true ] || [ "$dns_port" != "$REIMS_HOST_PORT" ] || [ "$dns_token_sha" != "$cur_token_sha" ]; then
            host_dns_config_stale=true
        fi
    fi
    timezone_applied=$(current_timezone)
    if curl -fsS -m "${1:-3}" -X POST \
        -H "Authorization: Bearer $REIMS_TOKEN" \
        -H "Content-Type: application/json" \
        -d "{\"mount_mode\":\"$mount_mode\",\"sleep_active\":$sleep_active,\"agent_version\":__REIMS_AGENT_VERSION__,\"timezone_applied\":\"$timezone_applied\",\"timezone_helper_ready\":$timezone_helper_ready,\"timezone_error\":\"$timezone_error\",\"host_dns_active\":$host_dns_active,\"host_dns_config_stale\":$host_dns_config_stale,\"drop_mount_denied\":$drop_mount_denied}" \
        "$REIMS_HOST_URL/v1/status" >/dev/null 2>&1; then
        reported_drop_mount_denied="$drop_mount_denied"
    fi
}

