
same_guest_identity() (
    unset REIMS_VM REIMS_TOKEN
    . "$1"
    old_vm=${REIMS_VM:-}
    old_token=${REIMS_TOKEN:-}
    unset REIMS_VM REIMS_TOKEN
    . "$2"
    [ "$old_vm" = "${REIMS_VM:-}" ] && [ "$old_token" = "${REIMS_TOKEN:-}" ]
)
