sync_clipboard() {
    if [ -z "$REIMS_HOST_URL" ] || [ -z "$REIMS_TOKEN" ]; then
        sleep 2
        return 0
    fi
    if ! acquire_clip_lock; then
        sleep 1
        return 0
    fi
    if inject_lock_active; then
        release_clip_lock
        sleep 1
        return 0
    fi
    # Clear the previous injection marker while holding the clipboard lock.
    input_restored=0
    if [ -f "$INJECT_LOCK.completed" ]; then
        if ! rm -f "$INJECT_LOCK.completed"; then
            release_clip_lock
            sleep 1
            return 0
        fi
        input_restored=1
    fi
    clip_in="$TMP_DIR/clip_in"
    clip_out="$TMP_DIR/clip_out"
    hdr_out="$TMP_DIR/clip_hdr"

    read_clipboard_change_count
    cur_cc="$clip_cc"
    if [ -n "$cur_cc" ] && [ "$cur_cc" = "$synced_local_cc" ] && [ -n "$last_local_hash" ]; then
        read_cc="$cur_cc"
        local_kind="$synced_local_kind"
        cur_hash="$last_local_hash"
    else
        read_clipboard_for_sync "$cur_cc"
        local_kind="$read_kind"
        cur_hash="$read_hash"
    fi
    if clipboard_poll_interrupted; then
        release_clip_lock
        return 0
    fi
    # Recover the baseline after a successful text or PNG write whose
    # readback failed. A later copy has a different pasteboard change count.
    if [ "$local_kind" != error ] && [ -n "$readback_kind" ]; then
        if [ "$local_kind" = "$readback_kind" ]; then
            if [ -z "$read_cc" ]; then
                local_kind=error
            elif [ -z "$readback_cc" ] || [ "$read_cc" = "$readback_cc" ]; then
                last_local_hash="$cur_hash"
            fi
        fi
        if [ "$local_kind" != error ]; then readback_kind=""; fi
    fi
    if [ "$local_kind" != error ] && [ "$cur_cc" != "$synced_local_cc" ]; then
        synced_local_cc=""
    fi
    release_clip_lock
    post_conflict=0

    if [ "$local_kind" = files ]; then
        read_clip_file_config
        if [ "$upload_files" = 1 ] && [ "$archive_bytes" -gt 0 ] &&
            [ -n "$last_server_seq" ] && [ -n "$read_cc" ] &&
            [ -n "${APP_DIR:-}" ] && [ -f "$APP_DIR/drop-resolve.js" ] &&
            { [ "$cur_hash" != "$last_local_hash" ] ||
                { [ "$read_cc" != "$file_upload_cc" ] && [ "$input_restored" = 0 ]; }; } &&
            { [ -z "$file_upload_pid" ] || ! kill -0 "$file_upload_pid" 2>/dev/null; }; then
            # Freeze the URL list before returning to the polling loop.
            if clip_selection=$(mktemp "$TMP_DIR/clip_selection.XXXXXX") && cp "$clip_in" "$clip_selection"; then
                upload_clip_files "$clip_selection" "$archive_bytes" "$read_cc" "$last_server_seq" >/dev/null 2>&1 &
                file_upload_pid=$!
                file_upload_cc="$read_cc"
            elif [ -n "${clip_selection:-}" ]; then
                rm -f "$clip_selection"
            fi
        elif [ "$input_restored" = 1 ] && [ "$cur_hash" = "$last_local_hash" ]; then
            file_upload_cc="$read_cc"
        fi
        last_local_hash="$cur_hash"
        synced_local_cc="$read_cc"
        synced_local_kind="$local_kind"
    elif { [ "$local_kind" = text ] || [ "$local_kind" = png ]; } &&
         { [ -n "$last_local_hash" ] || [ "$unreadable_baseline" = 1 ]; } &&
         [ "$cur_hash" != "$last_local_hash" ]; then
        ct="text/plain; charset=utf-8"
        [ "$local_kind" = "png" ] && ct="image/png"
        set --
        if [ -n "$last_server_seq" ]; then
            set -- -H "X-Clip-Base-Seq: $last_server_seq"
        fi
        code=$(curl -sS -m 5 -X POST -D "$hdr_out" -o /dev/null -w '%{http_code}' \
            -H "Authorization: Bearer $REIMS_TOKEN" \
            -H "Content-Type: $ct" ${1+"$@"} \
            --data-binary "@$clip_in" \
            "$REIMS_HOST_URL/v1/clipboard" 2>/dev/null) || code=000
        case "$code" in
            200)
                last_local_hash="$cur_hash"
                synced_local_cc="$read_cc"
                synced_local_kind="$local_kind"
                last_server_hash=$(clip_header x-clip-hash)
                last_server_seq=$(clip_header x-clip-seq)
                file_retry_polls=0
                return 0
                ;;
            204|413)
                last_local_hash="$cur_hash"
                synced_local_cc="$read_cc"
                synced_local_kind="$local_kind"
                if [ -z "$last_server_seq" ]; then
                    last_server_hash=""
                fi
                ;;
            409)
                post_conflict=1
                ;;
        esac
    fi

    # Long-poll up to 2s: host changes return immediately (~150ms), idle stays quiet.
    poll_hash="$last_server_hash"
    cooling_file=0
    if [ "$file_retry_polls" -gt 0 ]; then
        # Poll for a new event during cooldown without acknowledging delivery.
        cooling_file=1
        poll_hash="$file_retry_hash"
        file_retry_polls=$((file_retry_polls - 1))
    fi
    clip_url="$REIMS_HOST_URL/v1/clipboard?since=$poll_hash&wait=2&accept=image,files"
    if [ -n "$last_server_seq" ]; then
        clip_url="$clip_url&since_seq=$last_server_seq"
    fi
    code=$(curl -sS -m 5 -D "$hdr_out" -o "$clip_out" -w '%{http_code}' \
        -H "Authorization: Bearer $REIMS_TOKEN" -H "Accept: image/png" \
        -H "X-Reims-Clipboard-Ack: 1" -H "X-Reims-Clipboard-File-Receipt: 1" \
        "$clip_url" 2>/dev/null) || code=000
    case "$code" in
        200)
            new_hash=$(clip_header x-clip-hash)
            [ -n "$new_hash" ] || { sleep 2; return 0; }
            new_kind=$(clip_header x-clip-kind)
            new_seq=$(clip_header x-clip-seq)
            file_applied=0
            if [ "$cooling_file" = 1 ] && [ "$new_hash" = "$poll_hash" ]; then
                # A host that ignores conditional polls can return immediately.
                last_server_seq="$new_seq"
                sleep 2
                return 0
            fi
            file_retry_polls=0
            acquire_clip_lock || {
                remember_pre_get_clipboard
                return 0
            }
            if clipboard_poll_interrupted; then
                remember_pre_get_clipboard
                release_clip_lock
                return 0
            fi
            read_clipboard_change_count
            if [ "$local_kind" != error ] && [ -n "$read_cc" ] && [ "$clip_cc" = "$read_cc" ]; then
                read_ok=1
                read_kind="$local_kind"
                read_hash="$cur_hash"
            else
                read_clipboard_for_sync "$clip_cc"
            fi
            post_get_hash="$read_hash"
            if clipboard_poll_interrupted; then
                release_clip_lock
                return 0
            fi
            if [ "$read_ok" = 0 ] ||
                { [ "$local_kind" != error ] && [ "$post_get_hash" != "$cur_hash" ]; } ||
                { [ "$local_kind" = error ] && [ -n "$cur_cc" ] && [ "$cur_cc" != "$read_cc" ]; }; then
                remember_pre_get_clipboard
                if [ "$read_ok" = 1 ]; then synced_local_cc=""; fi
                last_server_seq="$new_seq"
                if [ "$read_ok" = 0 ] && [ "$new_kind" = files ]; then defer_file_delivery; fi
                release_clip_lock
                return 0
            fi
            if [ "$(clip_header x-reims-clipboard-recheck)" = 1 ]; then
                # A paste of an unchanged host snapshot uses the current
                # ordinary macOS clipboard. A newer guest copy keeps ownership.
                release_clip_lock
                acknowledge_clipboard 1
                return 0
            fi
            if [ "$new_hash" != "$post_get_hash" ]; then
                if [ "$new_kind" = files ]; then
                    delivery=0
                    write_local_files "$clip_out" "$read_cc" || delivery=$?
                    if [ "$delivery" = 3 ]; then
                        # The permission dialog can wait for the user while IME keeps running.
                        release_clip_lock
                        drop_access=$(probe_drop_mount) || drop_access=unhealthy
                        if ! acquire_clip_lock; then
                            defer_file_delivery
                            return 0
                        fi
                        if clipboard_poll_interrupted; then
                            defer_file_delivery
                            release_clip_lock
                            return 0
                        fi
                        delivery=2
                        if [ "$drop_access" = ok ] && [ -n "$read_cc" ]; then
                            delivery=0
                            write_local_files "$clip_out" "$read_cc" || delivery=$?
                            [ "$delivery" != 3 ] || delivery=2
                        fi
                    fi
                    if [ "$delivery" = 2 ] && [ -n "$read_cc" ]; then
                        read_clip_file_config
                        if [ "$archive_bytes" -gt 0 ]; then
                            # Keep IME responsive during HTTP I/O. Require the original
                            # change count again before changing the pasteboard.
                            release_clip_lock
                            cache_id=$(stage_clip_archive "$clip_out" "$archive_bytes") || cache_id=""
                            if ! acquire_clip_lock; then
                                defer_file_delivery
                                return 0
                            fi
                            read_clip_file_config
                            if [ -n "$cache_id" ] && [ "$archive_bytes" -gt 0 ] && ! clipboard_poll_interrupted &&
                                [ "$(osascript -l JavaScript "$APP_DIR/drop-resolve.js" write-clip-files \
                                    "$clip_out" "$CLIP_CACHE" "$read_cc" cache 2>/dev/null)" = ok ]; then
                                delivery=0
                            fi
                        fi
                    fi
                    if [ "$delivery" != 0 ]; then
                        defer_file_delivery
                        release_clip_lock
                        return 0
                    fi
                elif [ "$new_kind" = "png" ]; then
                    write_local_png "$clip_out" || { release_clip_lock; sleep 2; return 0; }
                else
                    pbcopy <"$clip_out" 2>/dev/null || { release_clip_lock; sleep 2; return 0; }
                fi
                read_clipboard_change_count
                write_cc="$clip_cc"
                read_clipboard_for_sync "$write_cc"
                if clipboard_poll_interrupted; then
                    release_clip_lock
                    return 0
                fi
                if [ "$new_kind" = files ] &&
                    { [ "$read_kind" != files ] || { [ -n "$write_cc" ] && [ "$read_cc" != "$write_cc" ]; }; }; then
                    defer_file_delivery
                    release_clip_lock
                    return 0
                fi
                if [ "$new_kind" = files ] && [ -n "$write_cc" ] && [ "$read_cc" = "$write_cc" ]; then
                    file_applied=1
                fi
                post_get_hash="$read_hash"
            fi
            release_clip_lock
            if [ "$read_ok" = 1 ]; then
                last_local_hash="$post_get_hash"
                synced_local_cc="$read_cc"
                synced_local_kind="$read_kind"
                readback_kind=""
            else
                readback_kind="${new_kind:-text}"
                readback_cc="$write_cc"
            fi
            last_server_hash="$new_hash"
            last_server_seq="$new_seq"
            acknowledge_clipboard 0
            if [ "$file_applied" = 1 ] && ! clipboard_poll_interrupted; then
                ack_file_clipboard "$new_seq" "$new_hash"
            fi
            ;;
        204|304)
            if [ -z "$last_local_hash" ]; then
                if [ "$local_kind" = error ]; then
                    unreadable_baseline=1
                else
                    last_local_hash="$cur_hash"
                fi
            fi
            if [ "$code" = 204 ]; then
                last_server_seq=$(clip_header x-clip-seq)
            else
                new_seq=$(clip_header x-clip-seq)
                if [ -n "$new_seq" ]; then
                    last_server_seq="$new_seq"
                fi
                new_hash=$(clip_header x-clip-hash)
                if [ "$post_conflict" = 1 ] && [ -z "$new_hash" ]; then
                    last_local_hash="$cur_hash"
                fi
            fi
            if [ "$local_kind" != error ] && [ "$last_local_hash" = "$cur_hash" ]; then
                synced_local_cc="$read_cc"
                synced_local_kind="$local_kind"
            fi
            ;;
        503)
            # Feature disabled on host: back off instead of busy-looping osascript + curl.
            sleep 5
            ;;
        *)
            sleep 2
            ;;
    esac
}

clipboard_loop() {
    cur_pid=$(sh -c 'echo $PPID')
    trap 'jobs -p | while IFS= read -r job; do kill "$job" 2>/dev/null || true; done' EXIT
    trap 'exit 0' INT TERM
    while :; do
        load_conf
        clip_enabled=1
        if [ -f "$TMP_DIR/clip_enabled" ]; then
            read -r clip_enabled < "$TMP_DIR/clip_enabled"
        fi
        if [ "$clip_enabled" = "1" ]; then
            sync_clipboard
        else
            sleep 3
            if [ -n "$REIMS_HOST_URL" ] && [ -n "$REIMS_TOKEN" ]; then
                cfg_json=$(curl -fsS -m 3 -H "Authorization: Bearer $REIMS_TOKEN" "$REIMS_HOST_URL/v1/config" 2>/dev/null) || continue
                if [ -n "$cfg_json" ] && ! printf '%s' "$cfg_json" | grep -q '"clipboard_enabled"[[:space:]]*:[[:space:]]*false'; then
                    printf '1\n' > "$TMP_DIR/clip_enabled.worker.tmp" &&
                        mv -f "$TMP_DIR/clip_enabled.worker.tmp" "$TMP_DIR/clip_enabled"
                fi
            fi
        fi
    done
}

__REIMS_FILE_SYNC_AND_DROP__

inject_text() {
    if [ -n "${APP_DIR:-}" ] && [ -f "$APP_DIR/drop-resolve.js" ]; then
        REIMS_TOKEN="$REIMS_TOKEN" osascript -l JavaScript "$APP_DIR/drop-resolve.js" inject-text \
            "$1" "$REIMS_HOST_URL/v1/text-input/ack" "$2" >/dev/null
        return $?
    fi

    bak="$TMP_DIR/txt_clip_bak"
    cur_chk="$TMP_DIR/txt_clip_chk"
    bak_kind=$(read_local_clipboard "$bak" keep_tiff)
    [ "$bak_kind" != error ] || return 1
    pbcopy <"$1" 2>/dev/null || return 1
    inj_hash=$(hash_file "$1")
    curl -fsS -m 8 -X POST -H "Authorization: Bearer $REIMS_TOKEN" \
        "$REIMS_HOST_URL/v1/text-input/ack?id=$2" >/dev/null 2>&1 || true
    cur_kind=$(read_local_clipboard "$cur_chk" keep_tiff)
    if [ "$cur_kind" = text ] && [ "$(local_clip_hash "$cur_kind" "$cur_chk")" = "$inj_hash" ]; then
        case "$bak_kind" in
            text) [ ! -s "$bak" ] || pbcopy <"$bak" 2>/dev/null || true ;;
            png) [ ! -s "$bak" ] || write_local_png "$bak" || true ;;
            tiff) osascript -e "set the clipboard to (read (POSIX file \"$bak\") as TIFF picture)" >/dev/null 2>&1 || true ;;
            empty) pbcopy </dev/null 2>/dev/null || true ;;
        esac
    fi
}

text_input_loop() {
    trap 'exit 0' INT TERM
    cur_pid=$(sh -c 'echo $PPID')
    hdr="$TMP_DIR/txt_hdr"
    body="$TMP_DIR/txt_body"
    while :; do
        load_conf
        if [ -z "$REIMS_HOST_URL" ] || [ -z "$REIMS_TOKEN" ]; then
            sleep 2
            continue
        fi
        code=$(curl -sS -m 30 -D "$hdr" -o "$body" -w '%{http_code}' \
            -H "Authorization: Bearer $REIMS_TOKEN" \
            "$REIMS_HOST_URL/v1/text-input?wait=25" 2>/dev/null || echo "000")
        if [ "$code" = "200" ]; then
            input_id=$(awk 'tolower($1)=="x-input-id:" {gsub(/\r/,"",$2); print $2; exit}' "$hdr")
            [ -n "$input_id" ] || continue
            attempts=0
            while ! acquire_clip_lock; do
                attempts=$((attempts + 1))
                [ "$attempts" -lt 35 ] || break
                sleep 0.1
            done
            [ "$attempts" -lt 35 ] || continue
            trap 'rm -f "$INJECT_LOCK" 2>/dev/null || true; release_clip_lock' EXIT
            printf '%s:%s\n' "$cur_pid" "$(date +%s)" > "$INJECT_LOCK"
            inject_text "$body" "$input_id" || echo "Text injection failed" >&2
            # A poll that released the lock for its GET still holds an older snapshot.
            mv -f "$INJECT_LOCK" "$INJECT_LOCK.completed" || rm -f "$INJECT_LOCK"
            trap - EXIT
            release_clip_lock
        elif [ "$code" != "204" ]; then
            sleep 1
        fi
    done
}

reap_file_sync() {
    [ -n "${FILE_SYNC_PID:-}" ] || return 0
    # A completed child can still answer kill -0 until it is reaped.
    if [ ! -f "$FILE_SYNC_DONE" ] && kill -0 "$FILE_SYNC_PID" 2>/dev/null; then
        case "$(ps -o stat= -p "$FILE_SYNC_PID" 2>/dev/null || true)" in
            *Z*) ;;
            *) return 0 ;;
        esac
    fi
    wait "$FILE_SYNC_PID" 2>/dev/null || true
    FILE_SYNC_PID=""
    rm -f "$FILE_SYNC_DONE" 2>/dev/null || true
}

run_file_sync_async() {
    [ -z "$FILE_SYNC_PID" ] || return 0
    rm -f "$FILE_SYNC_DONE" || return
    (
        trap 'rm -f "$TMP_DIR/sync-download.part" 2>/dev/null || true; : > "$FILE_SYNC_DONE"' EXIT
        trap - INT TERM
        sync_files
    ) &
    FILE_SYNC_PID=$!
}

text_input_loop &
TEXT_INPUT_PID=$!
drop_events_loop &
DROP_EVENTS_PID=$!
clipboard_loop &
CLIPBOARD_PID=$!

while :; do
    reap_file_sync
    if [ $((tick % 5)) -eq 0 ]; then
        load_conf
        apply_host_config
        ensure_webdav_mount
        ensure_drop_webdav_mount
        report_status
    else
        drop_mount_denied=false
        [ ! -f "$TMP_DIR/drop_mount_denied" ] || drop_mount_denied=true
        if [ "$drop_mount_denied" != "${reported_drop_mount_denied:-false}" ]; then
            report_status
        fi
    fi
    if [ "$mount_mode" != "webdav" ] && [ $((tick % 2)) -eq 0 ]; then
        run_file_sync_async
    fi
    tick=$((tick + 1))
    sleep 2
done
