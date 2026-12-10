read_local_clipboard() {
    out_file="$1"
    read_failed=0
    if ! cinfo=$(osascript -e 'clipboard info' 2>/dev/null); then
        echo "error"
        return 0
    fi
    case "$cinfo" in
        *furl*|*NSFilenamesPboardType*)
            if [ -z "${APP_DIR:-}" ] || [ ! -f "$APP_DIR/drop-resolve.js" ]; then
                echo "empty"
            elif osascript -l JavaScript "$APP_DIR/drop-resolve.js" read-clip-files >"$out_file" 2>/dev/null && [ -s "$out_file" ]; then
                echo "files"
            else
                echo "error"
            fi
            return 0
            ;;
        *utf8*|*"Unicode text"*|*string*)
            if ! pbpaste >"$out_file" 2>/dev/null; then
                echo "error"
                return 0
            elif [ -s "$out_file" ]; then
                echo "text"
                return 0
            fi
            ;;
        *PNGf*|*TIFF*) ;;
        *)
            # Without a recognized text flavor, pbpaste can fall back to RTF or EPS.
            if pbpaste >/dev/null 2>&1; then
                echo "empty"
            else
                echo "error"
            fi
            return 0
            ;;
    esac
    case "$cinfo" in
        *PNGf*)
            rm -f "$out_file"
            if osascript -e "set fp to open for access POSIX file \"$out_file\" with write permission" \
                         -e "set eof fp to 0" \
                         -e "write (the clipboard as «class PNGf») to fp" \
                         -e "close access fp" >/dev/null 2>&1 && [ -s "$out_file" ]; then
                echo "png"
                return 0
            fi
            read_failed=1
            ;;
    esac
    case "$cinfo" in
        *TIFF*)
            tiff_tmp="$out_file.tiff"
            rm -f "$tiff_tmp" "$out_file"
            if osascript -e "set fp to open for access POSIX file \"$tiff_tmp\" with write permission" \
                         -e "set eof fp to 0" \
                         -e "write (the clipboard as TIFF picture) to fp" \
                         -e "close access fp" >/dev/null 2>&1 && [ -s "$tiff_tmp" ]; then
                if [ "${2:-}" = "keep_tiff" ]; then
                    if mv -f "$tiff_tmp" "$out_file"; then
                        echo "tiff"
                        return 0
                    fi
                elif sips -s format png "$tiff_tmp" --out "$out_file" >/dev/null 2>&1 && [ -s "$out_file" ]; then
                    rm -f "$tiff_tmp"
                    echo "png"
                    return 0
                fi
            fi
            rm -f "$tiff_tmp"
            read_failed=1
            ;;
    esac
    if [ "$read_failed" = 1 ]; then
        echo "error"
    else
        echo "empty"
    fi
}

read_clipboard_change_count() {
    clip_cc=$(osascript -l JavaScript -e 'ObjC.import("AppKit"); $.NSPasteboard.generalPasteboard.changeCount' 2>/dev/null) || clip_cc=""
    case "$clip_cc" in ""|*[!0-9]*) clip_cc="" ;; esac
}

write_local_png() {
    osascript -e "set the clipboard to (read (POSIX file \"$1\") as «class PNGf»)" >/dev/null 2>&1
}

write_local_files() (
    [ -n "${DROP_MOUNT:-}" ] && [ -n "${APP_DIR:-}" ] && [ -f "$APP_DIR/drop-resolve.js" ] || return 2
    [ -n "${REIMS_VM:-}" ] || return 2
    route="/dav-drop/$(urlencode "$REIMS_VM")/"
    for attempt in first retry; do
        if ! is_reims_dav_mounted "$DROP_MOUNT" "$route"; then
            ensure_drop_webdav_mount && is_reims_dav_mounted "$DROP_MOUNT" "$route" || return 2
        fi
        clipboard_poll_interrupted && return 1
        res=$(osascript -l JavaScript "$APP_DIR/drop-resolve.js" write-clip-files "$1" "$DROP_MOUNT" "$2" 2>/dev/null) || return 1
        case "$res" in
            ok) return 0 ;;
            unreadable) return 2 ;;
            denied) return 3 ;;
            remount) ;;
            *) return 1 ;;
        esac
        [ "$attempt" = first ] && is_reims_dav_mounted "$DROP_MOUNT" "$route" &&
            unmount_shared_folder "$DROP_MOUNT" >/dev/null 2>&1 || return 2
    done
    return 2
)

read_clip_file_config() {
    upload_files=0
    archive_bytes=0
    if [ -f "$TMP_DIR/clip_file_config" ]; then
        read -r upload_files archive_bytes < "$TMP_DIR/clip_file_config" || archive_bytes=0
    fi
    case "$archive_bytes" in ''|*[!0-9]*|0*) archive_bytes=0 ;; esac
    if [ "${#archive_bytes}" -gt 9 ] || [ "$archive_bytes" -gt 536870912 ]; then archive_bytes=0; fi
}

prune_clip_cache() {
    [ -n "${CLIP_CACHE:-}" ] && [ -d "$CLIP_CACHE" ] && [ ! -L "$CLIP_CACHE" ] || return 0
    ls -1dt "$CLIP_CACHE"/clip-[0-9a-f]* 2>/dev/null |
        sed -n '4,$p' |
        while IFS= read -r old_batch; do
            [ "$old_batch" = "$CLIP_CACHE/$1" ] || rm -rf "$old_batch"
        done
}

stage_clip_archive() (
    [ -n "${CLIP_CACHE:-}" ] && [ -n "${APP_DIR:-}" ] && [ -f "$APP_DIR/drop-resolve.js" ] || return 1
    umask 077
    [ ! -L "$CLIP_CACHE" ] && mkdir -p "$CLIP_CACHE" || return 1
    drop_id=$(osascript -l JavaScript "$APP_DIR/drop-resolve.js" clip-manifest-id "$1" 2>/dev/null) || return 1
    case "$drop_id" in clip-*) ;; *) return 1 ;; esac
    case "${drop_id#clip-}" in ''|*[!0-9a-f]*) return 1 ;; esac
    [ "${#drop_id}" -eq 21 ] || return 1
    cache_dir="$CLIP_CACHE/$drop_id"
    [ ! -L "$cache_dir" ] || return 1
    if [ -d "$cache_dir" ]; then
        touch "$cache_dir" || return 1
        printf '%s\n' "$drop_id"
        return 0
    fi

    stage=$(mktemp -d "$CLIP_CACHE/stage.XXXXXX") || return 1
    trap 'rm -rf "$stage"' EXIT
    trap 'exit 1' INT TERM
    mkdir "$stage/files" || return 1
    max_wire=$(($2 + 4194304))
    code=$(
        ulimit -f "$((max_wire / 512))" || exit 1
        curl -sS -m 15 --max-filesize "$max_wire" -o "$stage/archive.tar" -w '%{http_code}' \
            -H "Authorization: Bearer $REIMS_TOKEN" \
            "$REIMS_HOST_URL/v1/clipboard?format=tar&drop_id=$drop_id" 2>/dev/null
    ) || return 1
    [ "$code" = 200 ] && [ -s "$stage/archive.tar" ] || return 1
    # The host writes an uncompressed ustar/pax archive. Verify the entry types
    # and manifest before extracting regular files/directories into a private directory.
    [ "$(dd if="$stage/archive.tar" bs=1 skip=257 count=5 2>/dev/null)" = ustar ] || return 1
    (ulimit -f 32768 && tar -tvf "$stage/archive.tar") >"$stage/types" 2>/dev/null || return 1
    awk -v max="$2" '
        !/^[-d]/ || NR > 2000 { exit 1 }
        /^-/ {
            size = $4 ~ /^[0-9][0-9][0-9][0-9]-/ ? $3 : $5
            if (size !~ /^[0-9]+$/) exit 1
            total += size
            if (total > max) exit 1
        }
    ' "$stage/types" || return 1
    (ulimit -f 32768 && tar -tf "$stage/archive.tar") >"$stage/entries" 2>/dev/null || return 1
    [ "$(osascript -l JavaScript "$APP_DIR/drop-resolve.js" validate-clip-archive "$1" "$stage/entries" 2>/dev/null)" = ok ] || return 1
    COPYFILE_DISABLE=1 tar -xkf "$stage/archive.tar" --no-same-owner --no-same-permissions -C "$stage/files" 2>/dev/null || return 1
    mv "$stage/files" "$cache_dir" || return 1
    prune_clip_cache "$drop_id"
    printf '%s\n' "$drop_id"
)

pack_clip_upload() (
    list=$1
    archive=$2
    max_wire=$3
    item_count=0
    set --
    while IFS= read -r path || [ -n "$path" ]; do
        case "$path" in /*) ;; *) return 1 ;; esac
        if [ -L "$path" ] || { [ ! -f "$path" ] && [ ! -d "$path" ]; }; then return 1; fi
        base=${path##*/}
        parent=${path%/*}
        # Limit the preflight traversal before invoking tar. Do not follow links.
        count=$(find "$path" -xdev \( \( -type d -o -type f \) -print -o -exec printf 'invalid\n' \; -quit \) 2>/dev/null |
            awk -v remaining="$((2000 - item_count))" '
                $0 == "invalid" || NR > remaining { invalid = 1; exit }
                END { if (invalid || NR == 0) exit 1; print NR }
            ') || return 1
        item_count=$((item_count + count))
        set -- ${1+"$@"} -C "${parent:-/}" "./$base"
    done < "$list"
    [ "$#" -gt 0 ] || return 1
    ulimit -f "$((max_wire / 512))" || return 1
    # Use an uncompressed streaming archive and suppress resource-fork sidecars.
    COPYFILE_DISABLE=1 tar -cf "$archive" --one-file-system ${1+"$@"} 2>/dev/null
)

upload_clip_files() (
    umask 077
    selection=$1
    stage=$(mktemp -d "$TMP_DIR/clip_upload.XXXXXX") || { rm -f "$selection"; return 1; }
    trap 'rm -f "$selection"; rm -rf "$stage"' EXIT
    trap 'exit 1' INT TERM
    osascript -l JavaScript "$APP_DIR/drop-resolve.js" local-clip-paths "$selection" \
        "${DROP_MOUNT:-}" "${DROP_CACHE:-}" "${CLIP_CACHE:-}" "${SHARE_MOUNT:-}" \
        "${DRIVE_MOUNT_ROOT:-}" "${FOLDER_MOUNT_ROOT:-}" >"$stage/paths" 2>/dev/null || return 1
    [ -s "$stage/paths" ] && pack_clip_upload "$stage/paths" "$stage/upload.tar" "$(($2 + 4194304))" || return 1
    for attempt in first retry; do
        read_clip_file_config
        [ "$upload_files" = 1 ] && [ "$archive_bytes" = "$2" ] || return 1
        read_clipboard_change_count
        [ "$clip_cc" = "$3" ] && ! clipboard_poll_interrupted || return 1
        # Reuse the original base on retry. If the first response was lost
        # after committing, the host comparison will reject the duplicate.
        code=$(curl -sS -m 60 -X POST -o /dev/null -w '%{http_code}' \
            -H "Authorization: Bearer $REIMS_TOKEN" -H 'Content-Type: application/x-tar' \
            -H "X-Clip-Base-Seq: $4" --upload-file "$stage/upload.tar" \
            "$REIMS_HOST_URL/v1/clipboard" 2>/dev/null) || code=000
        case "$code" in
            200|204) return 0 ;;
            000|502|503|504) [ "$attempt" = first ] || return 1; sleep 1 ;;
            *) return 1 ;;
        esac
    done
)

local_clip_hash() {
    case "$1" in
        files) hash_files_file "$2" ;;
        png) hash_png_file "$2" ;;
        text) hash_file "$2" ;;
        empty) echo "empty" ;;
    esac
}

read_clipboard_for_sync() {
    read_ok=1
    read_cc=""
    read_kind=$(read_local_clipboard "$clip_in")
    read_hash=""
    if [ "$read_kind" = error ]; then
        read_ok=0
        return 0
    fi
    read_hash=$(local_clip_hash "$read_kind" "$clip_in")
    # Only associate the snapshot with a count if it stayed stable through the read.
    if [ -n "$1" ]; then
        read_clipboard_change_count
        if [ "$1" = "$clip_cc" ]; then
            read_cc="$1"
        fi
    fi
}

clip_header() {
    while IFS=':' read -r hdr_key hdr_val; do
        case "$1:$hdr_key" in
            x-clip-hash:[Xx]-[Cc][Ll][Ii][Pp]-[Hh][Aa][Ss][Hh]|\
            x-clip-kind:[Xx]-[Cc][Ll][Ii][Pp]-[Kk][Ii][Nn][Dd]|\
            x-clip-seq:[Xx]-[Cc][Ll][Ii][Pp]-[Ss][Ee][Qq]|\
            x-reims-clipboard-ack:[Xx]-[Rr][Ee][Ii][Mm][Ss]-[Cc][Ll][Ii][Pp][Bb][Oo][Aa][Rr][Dd]-[Aa][Cc][Kk]|\
            x-reims-clipboard-generation:[Xx]-[Rr][Ee][Ii][Mm][Ss]-[Cc][Ll][Ii][Pp][Bb][Oo][Aa][Rr][Dd]-[Gg][Ee][Nn][Ee][Rr][Aa][Tt][Ii][Oo][Nn]|\
            x-reims-clipboard-request:[Xx]-[Rr][Ee][Ii][Mm][Ss]-[Cc][Ll][Ii][Pp][Bb][Oo][Aa][Rr][Dd]-[Rr][Ee][Qq][Uu][Ee][Ss][Tt]|\
            x-reims-clipboard-recheck:[Xx]-[Rr][Ee][Ii][Mm][Ss]-[Cc][Ll][Ii][Pp][Bb][Oo][Aa][Rr][Dd]-[Rr][Ee][Cc][Hh][Ee][Cc][Kk]|\
            x-reims-clipboard-file-request:[Xx]-[Rr][Ee][Ii][Mm][Ss]-[Cc][Ll][Ii][Pp][Bb][Oo][Aa][Rr][Dd]-[Ff][Ii][Ll][Ee]-[Rr][Ee][Qq][Uu][Ee][Ss][Tt])
                hdr_val=${hdr_val#"${hdr_val%%[![:space:]]*}"}
                hdr_val=${hdr_val%"${hdr_val##*[![:space:]]}"}
                printf '%s\n' "$hdr_val"
                return 0
                ;;
        esac
    done < "$hdr_out"
}

acknowledge_clipboard() {
    [ "$(clip_header x-reims-clipboard-ack)" = 1 ] &&
        [ "$read_ok" = 1 ] && [ -n "$read_cc" ] && ! clipboard_poll_interrupted || return 0
    if [ "$1" != 1 ]; then
        # macOS can re-encode PNGs, and a file offer's hash identifies the
        # Windows manifest, so only text has the same wire and read-back hash.
        [ "$read_kind" = "$new_kind" ] || return 0
        [ "$new_kind" != text ] || [ "$read_hash" = "$new_hash" ] || return 0
    fi
    case "$new_seq" in ''|*[!0-9]*) return 0 ;; esac
    case "$new_hash" in ''|*[!0-9a-f]*) return 0 ;; esac
    ack_generation=$(clip_header x-reims-clipboard-generation)
    case "$ack_generation" in ''|0*|*[!0-9]*) return 0 ;; esac
    ack_request=$(clip_header x-reims-clipboard-request)
    case "$ack_request" in ''|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZ234567]*) return 0 ;; esac
    [ "${#new_seq}" -le 10 ] && [ "${#new_hash}" -eq 64 ] &&
        [ "${#ack_generation}" -le 20 ] && [ "${#ack_request}" -eq 26 ] || return 0
    curl -fsS -m 1 -X POST -H "Authorization: Bearer $REIMS_TOKEN" \
        -H "X-Clip-Seq: $new_seq" -H "X-Clip-Hash: $new_hash" \
        -H "X-Reims-Clipboard-Generation: $ack_generation" \
        -H "X-Reims-Clipboard-Request: $ack_request" \
        "$REIMS_HOST_URL/v1/clipboard/applied" >/dev/null 2>&1 || true
}

ack_file_clipboard() (
    receipt=$(clip_header x-reims-clipboard-file-request)
    case "$receipt" in ''|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZ234567]*) return 0 ;; esac
    case "$1" in ''|*[!0-9]*) return 0 ;; esac
    case "$2" in ''|*[!0123456789abcdef]*) return 0 ;; esac
    [ "${#receipt}" -eq 26 ] && [ "${#1}" -le 10 ] && [ "${#2}" -eq 64 ] || return 0
    curl -fsS -m 2 -X POST -H "Authorization: Bearer $REIMS_TOKEN" \
        -H "X-Reims-Clipboard-File-Request: $receipt" -H "X-Clip-Seq: $1" -H "X-Clip-Hash: $2" \
        "$REIMS_HOST_URL/v1/clipboard/files/applied" >/dev/null 2>&1 || true
)

last_local_hash=""
synced_local_cc=""
synced_local_kind=""
last_server_hash=""
last_server_seq=""
unreadable_baseline=0
readback_kind=""
readback_cc=""
file_retry_hash=""
file_retry_polls=0
file_upload_pid=""
file_upload_cc=""
tick=0
TAB=$(printf '\t')

clip_lock_recent() {
    lock_at="$2"
    case "$lock_at" in
        ""|*[!0-9]*)
            lock_at=$(stat -f %m "$1" 2>/dev/null) ||
                lock_at=$(stat -c %Y "$1" 2>/dev/null) || return 1
            ;;
    esac
    [ "$lock_at" -ge "$(($(date +%s) - 15))" ]
}

clip_lock_owner_active() {
    case "$2" in
        ""|0|*[!0-9]*) clip_lock_recent "$1" "$3" ;;
        *) kill -0 "$2" 2>/dev/null ;;
    esac
}

acquire_clip_lock() {
    if ! mkdir "$CLIP_LOCK" 2>/dev/null; then
        lock_pid=""
        lock_time=""
        [ ! -f "$CLIP_LOCK/pid" ] || IFS= read -r lock_pid < "$CLIP_LOCK/pid" || lock_pid=""
        [ ! -f "$CLIP_LOCK/at" ] || IFS= read -r lock_time < "$CLIP_LOCK/at" || lock_time=""
        clip_lock_owner_active "$CLIP_LOCK" "$lock_pid" "$lock_time" && return 1

        # Serialize stale lock removal and recheck ownership before deleting.
        (
            reap_lock="$CLIP_LOCK.reaping.$(sh -c 'echo $PPID')"
            mkdir "$reap_lock" 2>/dev/null || exit 1
            trap 'rmdir "$reap_lock"' EXIT
            trap 'exit 1' INT TERM
            for claim in "$CLIP_LOCK".reaping.*; do
                [ "$claim" != "$reap_lock" ] || continue
                kill -0 "${claim##*.}" 2>/dev/null && exit 1
                rmdir "$claim" 2>/dev/null || true
            done
            lock_pid=""
            lock_time=""
            [ ! -f "$CLIP_LOCK/pid" ] || IFS= read -r lock_pid < "$CLIP_LOCK/pid" || lock_pid=""
            [ ! -f "$CLIP_LOCK/at" ] || IFS= read -r lock_time < "$CLIP_LOCK/at" || lock_time=""
            [ -d "$CLIP_LOCK" ] || exit 0
            clip_lock_owner_active "$CLIP_LOCK" "$lock_pid" "$lock_time" && exit 1
            rm -rf "$CLIP_LOCK"
        ) || return 1
        mkdir "$CLIP_LOCK" 2>/dev/null || return 1
    fi
    printf '%s\n' "$cur_pid" > "$CLIP_LOCK/pid"
    date +%s > "$CLIP_LOCK/at"
}

release_clip_lock() {
    lock_pid=""
    [ ! -f "$CLIP_LOCK/pid" ] || IFS= read -r lock_pid < "$CLIP_LOCK/pid" || lock_pid=""
    [ -z "$lock_pid" ] || [ "$lock_pid" = "${cur_pid:-}" ] || return 0
    rm -f "$CLIP_LOCK/at" "$CLIP_LOCK/pid" 2>/dev/null || true
    rmdir "$CLIP_LOCK" 2>/dev/null || true
}

inject_lock_active() {
    if [ -n "${DROP_INJECT_LOCK:-}" ] && [ -f "$DROP_INJECT_LOCK" ]; then return 0; fi
    [ -f "$INJECT_LOCK" ] || return 1
    lock_value=""
    IFS= read -r lock_value < "$INJECT_LOCK" || lock_value=""
    case "$lock_value" in
        *:*) lock_pid="${lock_value%%:*}"; lock_time="${lock_value#*:}" ;;
        *) lock_pid=""; lock_time="$lock_value" ;;
    esac
    clip_lock_owner_active "$INJECT_LOCK" "$lock_pid" "$lock_time" && return 0
    rm -f "$INJECT_LOCK" 2>/dev/null || true
    return 1
}

clipboard_poll_interrupted() {
    [ -f "$INJECT_LOCK.completed" ] || inject_lock_active
}

remember_pre_get_clipboard() {
    if [ "$local_kind" != error ] && [ -z "$last_local_hash" ]; then
        last_local_hash="$cur_hash"
    fi
}

defer_file_delivery() {
    remember_pre_get_clipboard
    file_retry_hash="$new_hash"
    file_retry_polls=3
    last_server_seq="$new_seq"
}

