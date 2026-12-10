#!/bin/sh
set -eu
export LC_ALL=C
SRC="/Volumes/REIMSTOOLS"
TIMEZONE_HELPER="__REIMS_TIMEZONE_PATH__"
__REIMS_TIMEZONE_FILE_AND_SELECTION__
case "$#" in
    0)
        . "$SRC/config"
        if ! tz=$(requested_timezone); then
            echo "Could not read the current timezone policy from the Reims host bridge at $REIMS_HOST_URL." >&2
            exit 1
        fi
        ;;
    1) tz=$1 ;;
    *)
        echo "Usage: Apply-Timezone.command [IANA_TIMEZONE]" >&2
        exit 1
        ;;
esac

if [ -z "$tz" ] && [ "$#" -eq 0 ]; then
    echo "Reims Guest Tools has no timezone to apply."
    exit 0
fi
if ! timezone_file "$tz" >/dev/null; then
    echo "Invalid IANA timezone: $tz" >&2
    exit 1
fi

/usr/bin/sudo /bin/sh -s -- "$(/usr/bin/id -u)" <<'ROOT'
set -eu
export LC_ALL=C
__REIMS_TIMEZONE_SYSTEM_PATHS__
secure_path /private -d 022
secure_path /private/etc -d 022
if [ ! -e "$sudoers_dir" ] && [ ! -L "$sudoers_dir" ]; then
    /usr/bin/install -d -o root -g wheel -m 0755 "$sudoers_dir"
fi
secure_path "$sudoers_dir" -d 022
lock_timezone_files
trap '/bin/rmdir "$lock"' EXIT
if [ ! -e "$helper_dir" ] && [ ! -L "$helper_dir" ]; then
    /usr/bin/install -d -o root -g wheel -m 0755 "$helper_dir"
fi
secure_path "$helper_dir" -d 022

for backup in "$helper.bak" "$sudoers.bak"; do
    if [ -e "$backup" ] || [ -L "$backup" ]; then
        echo "An earlier Reims timezone backup remains at $backup." >&2
        exit 1
    fi
done

backup_file() {
    if [ -e "$1" ] || [ -L "$1" ]; then
        secure_path "$1" -f 022 && /bin/ln "$1" "$1.bak"
    fi
}

restore_file() {
    if [ -f "$1.bak" ]; then
        if [ "$1" -ef "$1.bak" ]; then
            /bin/rm -f "$1.bak"
        else
            /bin/mv -f "$1.bak" "$1"
        fi
    elif [ "$2" = 1 ]; then
        /bin/rm -f "$1"
    fi
}

rule_tmp=""
helper_tmp=""
helper_replacing=0
rule_replacing=0
committed=0
cleanup_timezone_install() {
    result=$?
    trap '' HUP INT TERM
    set +e
    if [ "$committed" = 0 ]; then
        echo "Could not configure Reims timezone sudo access." >&2
        restore_file "$sudoers" "$rule_replacing" || echo "Could not restore $sudoers" >&2
        restore_file "$helper" "$helper_replacing" || echo "Could not restore $helper" >&2
    else
        /bin/rm -f "$helper.bak" "$sudoers.bak" || result=1
    fi
    if [ -n "$helper_tmp" ]; then
        /bin/rm -f "$helper_tmp" || result=1
    fi
    if [ -n "$rule_tmp" ]; then
        /bin/rm -f "$rule_tmp" || result=1
    fi
    /bin/rmdir "$lock" || result=1
    exit "$result"
}
trap cleanup_timezone_install EXIT

rule_tmp=$(/usr/bin/mktemp "$sudoers_dir/.reims-timezone.XXXXXX")
# A numeric sudoers user ID avoids interpreting special characters in a username.
printf '#%s ALL=(root) NOPASSWD: %s\n' "$1" "$helper" >"$rule_tmp"
/usr/sbin/chown root:wheel "$rule_tmp"
/bin/chmod 0440 "$rule_tmp"
/usr/sbin/visudo -cf "$rule_tmp"

helper_tmp=$(/usr/bin/mktemp "$helper_dir/.set-timezone.XXXXXX")
/usr/bin/install -o root -g wheel -m 0755 /Volumes/REIMSTOOLS/set-timezone.sh "$helper_tmp"
backup_file "$helper"
backup_file "$sudoers"
helper_replacing=1
/bin/mv -f "$helper_tmp" "$helper"
rule_replacing=1
/bin/mv -f "$rule_tmp" "$sudoers"
/usr/sbin/visudo -cf "$sudoers"
committed=1
ROOT

/usr/bin/sudo -n -- "$TIMEZONE_HELPER" "$tz"
/bin/date
