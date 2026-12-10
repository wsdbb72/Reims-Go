#!/bin/sh
# Installs macOS offline without relying on Recovery's installer or pkgutil.
# Auto-formats a single blank VM disk (>= 30 GB) as APFS ("Macintosh HD")
# when no writable target volume is mounted yet.
set -e

MIN_DISK_MB=30000
TAB=$(printf '\t')

trim_ws() {
    v=$1
    while :; do
        case "$v" in
            " "*|"$TAB"*) v=${v#?} ;;
            *) break ;;
        esac
    done
    printf '%s' "$v"
}

can_write() {
    [ -d "$1" ] || return 1
    probe="$1/.reims-write-test-$$"
    if mkdir "$probe" 2>/dev/null; then
        rmdir "$probe" 2>/dev/null || true
        return 0
    fi
    return 1
}

is_reserved_vol() {
    case "$1" in
        Installer|REIMSHELP|RECOVERY|OPENCORE|"macOS Base System"|"Image Volume"|Recovery|Preboot|VM|Update)
            return 0 ;;
        *)
            return 1 ;;
    esac
}

find_writable_target() {
    for v in "/Volumes/Macintosh HD" "/Volumes/Untitled"; do
        if can_write "$v"; then
            printf '%s\n' "$v"
            return 0
        fi
    done
    for v in /Volumes/*; do
        [ -d "$v" ] || continue
        name=${v##*/}
        if is_reserved_vol "$name"; then
            continue
        fi
        if can_write "$v"; then
            printf '%s\n' "$v"
            return 0
        fi
    done
    return 1
}

bytes_to_mb() {
    b=$1
    case "$b" in
        ''|*[!0-9]*) printf '0\n'; return ;;
    esac
    if [ "${#b}" -le 6 ]; then
        printf '0\n'
    else
        printf '%s\n' "${b%??????}"
    fi
}

disk_prop() {
    printf '%s\n' "$1" | while IFS= read -r line; do
        case "$line" in
            *"$2"*)
                val=${line#*"$2"}
                trim_ws "$val"
                printf '\n'
                break
                ;;
        esac
    done
}

disk_has_reserved() {
    printf '%s\n' "$1" | while IFS= read -r line; do
        case "$line" in
            *" Installer "*|*" REIMSHELP "*|*" OPENCORE "*|*" RECOVERY "*|*" macOS Base System "*|*" Image Volume "*)
                printf 'yes\n'
                break
                ;;
        esac
    done
}

disk_has_partitions() {
    printf '%s\n' "$1" | while IFS= read -r line; do
        t=$(trim_ws "$line")
        case "$t" in
            [1-9]*:*)
                printf 'yes\n'
                break
                ;;
        esac
    done
}

list_physical_disks() {
    diskutil list physical 2>/dev/null | while IFS= read -r line; do
        case "$line" in
            /dev/disk*synthesized*|/dev/disk*"disk image"*)
                ;;
            /dev/disk*)
                printf '%s\n' "${line%% *}"
                ;;
        esac
    done
}

inspect_candidate_disk() {
    d=$1
    cand_ok=0
    cand_blank=0
    cand_size_human=""
    cand_media=""
    cand_content=""
    cand_reason=""

    info=$(diskutil info "$d" 2>/dev/null) || { cand_reason="diskutil info failed"; return; }
    whole=$(disk_prop "$info" "Whole:")
    if [ "$whole" != "Yes" ]; then
        cand_reason="not a whole disk"
        return
    fi
    virtual=$(disk_prop "$info" "Virtual:")
    if [ "$virtual" = "Yes" ]; then
        cand_reason="virtual disk image"
        return
    fi
    proto=$(disk_prop "$info" "Protocol:")
    case "$proto" in
        *"Disk Image"*)
            cand_reason="disk image"
            return ;;
    esac
    ro=$(disk_prop "$info" "Read-Only Media:")
    if [ "$ro" = "Yes" ]; then
        cand_reason="read-only media"
        return
    fi

    size_str=$(disk_prop "$info" "Disk Size:")
    [ -n "$size_str" ] || size_str=$(disk_prop "$info" "Total Size:")
    cand_size_human=${size_str%% (*}
    bytes_part=${size_str#*(}
    bytes=${bytes_part%% *}
    mb=$(bytes_to_mb "$bytes")
    if [ "$mb" -lt "$MIN_DISK_MB" ]; then
        cand_reason="too small (${cand_size_human:-unknown} < 30 GB)"
        return
    fi

    dlist=$(diskutil list "$d" 2>/dev/null || true)
    if [ -n "$(disk_has_reserved "$dlist")" ]; then
        cand_reason="contains reserved/installer volume"
        return
    fi

    cand_media=$(disk_prop "$info" "Device / Media Name:")
    cand_content=$(disk_prop "$info" "Content (IOContent):")
    cand_ok=1
    if [ -z "$(disk_has_partitions "$dlist")" ] && { [ -z "$cand_content" ] || [ "$cand_content" = "None" ]; }; then
        cand_blank=1
    fi
}

erase_and_mount() {
    disk=$1
    echo "Formatting $disk as APFS (Macintosh HD, GPT)..."
    diskutil eraseDisk APFS "Macintosh HD" GPT "$disk"
    target=""
    for _ in 1 2 3 4 5; do
        if target=$(find_writable_target); then
            break
        fi
        sleep 1
    done
    if [ -z "$target" ]; then
        echo "Formatted $disk, but no writable target volume appeared under /Volumes." >&2
        diskutil list "$disk" >&2 || true
        ls /Volumes >&2 || true
        exit 1
    fi
}

erase_mode=0
erase_disk=""
target=""

no_provision=0
while [ $# -gt 0 ]; do
    case "$1" in
        --no-provision)
            no_provision=1
            shift
            ;;
        --erase)
            erase_mode=1
            shift
            if [ $# -gt 0 ]; then
                case "$1" in
                    -*) ;;
                    *)
                        erase_disk=$1
                        case "$erase_disk" in
                            disk*) erase_disk="/dev/$erase_disk" ;;
                        esac
                        shift
                        ;;
                esac
            fi
            ;;
        -h|--help)
            echo "Usage: sh /Volumes/REIMSHELP/install.sh [TARGET_VOLUME | --erase [/dev/diskN]] [--no-provision]"
            exit 0
            ;;
        "")
            shift
            ;;
        -*)
            echo "Unknown option: $1" >&2
            echo "Usage: sh /Volumes/REIMSHELP/install.sh [TARGET_VOLUME | --erase [/dev/diskN]] [--no-provision]" >&2
            exit 1
            ;;
        *)
            target=${1%/}
            shift
            ;;
    esac
done

if [ "$erase_mode" -eq 1 ]; then
    if ! command -v diskutil >/dev/null 2>&1; then
        echo "diskutil is not available in this environment." >&2
        exit 1
    fi
    if [ -n "$erase_disk" ]; then
        inspect_candidate_disk "$erase_disk"
        if [ "$cand_ok" -ne 1 ]; then
            echo "Refusing to erase $erase_disk: $cand_reason" >&2
            exit 1
        fi
        erase_and_mount "$erase_disk"
    else
        cand_count=0
        cand_disk=""
        cand_summary=""
        for d in $(list_physical_disks); do
            inspect_candidate_disk "$d"
            if [ "$cand_ok" -eq 1 ]; then
                cand_count=$((cand_count + 1))
                cand_disk=$d
                status="has partitions"
                [ "$cand_blank" -eq 1 ] && status="blank"
                cand_summary="${cand_summary}  $d  ${cand_size_human}  (${cand_media:-disk}, $status)
"
            fi
        done
        if [ "$cand_count" -eq 1 ]; then
            erase_and_mount "$cand_disk"
        elif [ "$cand_count" -eq 0 ]; then
            echo "No eligible physical disk (>= 30 GB) found to erase." >&2
            diskutil list physical >&2 || true
            exit 1
        else
            echo "Multiple eligible disks found; specify one explicitly:" >&2
            printf '%s' "$cand_summary" >&2
            echo "Run: sh /Volumes/REIMSHELP/install.sh --erase /dev/diskN" >&2
            exit 1
        fi
    fi
elif [ -n "$target" ]; then
    if ! can_write "$target"; then
        echo "Target volume is missing or read-only: $target" >&2
        mount | grep /Volumes >&2 || ls /Volumes >&2
        exit 1
    fi
else
    if target=$(find_writable_target); then
        :
    elif command -v diskutil >/dev/null 2>&1; then
        blank_count=0
        blank_disk=""
        blank_desc=""
        nonblank_count=0
        nonblank_disk=""
        nonblank_desc=""
        all_summary=""
        for d in $(list_physical_disks); do
            inspect_candidate_disk "$d"
            if [ "$cand_ok" -eq 1 ]; then
                if [ "$cand_blank" -eq 1 ]; then
                    blank_count=$((blank_count + 1))
                    blank_disk=$d
                    blank_desc="$d (${cand_size_human}, ${cand_media:-blank disk})"
                    all_summary="${all_summary}  $d  ${cand_size_human}  (${cand_media:-disk}, blank)
"
                else
                    nonblank_count=$((nonblank_count + 1))
                    nonblank_disk=$d
                    nonblank_desc="$d (${cand_size_human}, ${cand_media:-disk}, ${cand_content:-partitioned})"
                    all_summary="${all_summary}  $d  ${cand_size_human}  (${cand_media:-disk}, ${cand_content:-partitioned})
"
                fi
            fi
        done

        if [ "$blank_count" -eq 1 ] && [ "$nonblank_count" -eq 0 ]; then
            echo "No writable volume found; detected blank VM disk: $blank_desc"
            erase_and_mount "$blank_disk"
        elif [ "$blank_count" -eq 0 ] && [ "$nonblank_count" -eq 1 ]; then
            echo "No writable target volume found under /Volumes."
            echo "Found 1 disk >= 30 GB that already has partitions: $nonblank_desc"
            if [ -t 0 ]; then
                printf 'Erase %s as APFS ("Macintosh HD")? All data on it will be lost! [y/N]: ' "$nonblank_disk"
                IFS= read -r ans || ans=""
                case "$ans" in
                    y|Y|yes|YES)
                        erase_and_mount "$nonblank_disk"
                        ;;
                    *)
                        echo "Aborted. You can erase it in Disk Utility, or re-run with --erase $nonblank_disk" >&2
                        exit 1
                        ;;
                esac
            else
                echo "Refusing to erase a non-blank disk non-interactively." >&2
                echo "Re-run with: sh /Volumes/REIMSHELP/install.sh --erase $nonblank_disk" >&2
                exit 1
            fi
        elif [ $((blank_count + nonblank_count)) -gt 1 ]; then
            echo "No writable target volume found under /Volumes, and multiple candidate disks exist:" >&2
            printf '%s' "$all_summary" >&2
            echo "Re-run with: sh /Volumes/REIMSHELP/install.sh --erase /dev/diskN" >&2
            echo "Or erase your target disk in Disk Utility first." >&2
            exit 1
        fi
    fi
fi

if [ -z "$target" ]; then
    echo "No writable target volume found under /Volumes." >&2
    echo "Open Disk Utility -> View -> Show All Devices -> select the largest QEMU HARDDISK Media" >&2
    echo "-> Erase as APFS (GUID Partition Map, name e.g. Macintosh HD), then re-run." >&2
    mount | grep /Volumes >&2 || ls /Volumes >&2
    exit 1
fi

echo "Using target volume: $target"

pkg="/Volumes/Installer/InstallAssistant.pkg"
if [ ! -f "$pkg" ]; then
    echo "Offline installer package not found at $pkg" >&2
    ls /Volumes >&2
    exit 1
fi

echo "Extracting Install macOS app onto $target..."
tar -xf /Volumes/REIMSHELP/InstallApp.tar -C "$target"

app=""
for a in "$target"/Applications/Install\ macOS*.app; do
    if [ -d "$a" ]; then app=$a; fi
done
if [ -z "$app" ] || [ ! -f "$app/Contents/Resources/startosinstall" ]; then
    echo "Install macOS app not found in $target/Applications after extract" >&2
    exit 1
fi

shared="$app/Contents/SharedSupport"
if [ ! -f "$shared/SharedSupport.dmg" ]; then
    echo "Copying InstallAssistant.pkg as SharedSupport.dmg (this takes a few minutes)..."
    mkdir -p "$shared"
    chmod 0755 "$shared"
    cp "$pkg" "$shared/SharedSupport.dmg"
    chflags -h norestricted "$shared/SharedSupport.dmg" 2>/dev/null || true
fi

chmod -R 755 "$app"
prov_pkg="/Volumes/REIMSPROV/provision.pkg"
if [ "$no_provision" -eq 0 ] && [ -f "$prov_pkg" ]; then
    echo "Starting $app with pre-provisioned first-boot package (--installpackage); the VM will restart automatically when ready..."
    if "$app/Contents/Resources/startosinstall" --agreetolicense --volume "$target" --installpackage "$prov_pkg"; then
        exit 0
    fi
    echo "REIMS_INSTALLPKG_UNSUPPORTED: --installpackage returned non-zero; falling back to plain startosinstall..."
fi
echo "Starting $app; the VM will restart automatically when ready..."
exec "$app/Contents/Resources/startosinstall" --agreetolicense --volume "$target"
