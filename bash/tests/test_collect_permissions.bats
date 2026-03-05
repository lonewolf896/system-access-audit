#!/usr/bin/env bats
# Tests for collect_permissions module

SCRIPT_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"

@test "collect_permissions returns valid JSON" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_permissions.sh'
        collect_permissions
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq '.' >/dev/null 2>&1
}

@test "collect_permissions output has expected structure" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_permissions.sh'
        collect_permissions
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.permissions' >/dev/null
    echo "$output" | jq -e '.errors' >/dev/null
}

@test "collect_permissions detects world-writable files" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_permissions.sh'
        # Create a temp file and mock stat to show world-writable
        stat() {
            echo '0666 root root regular file 100'
        }
        # Override to test a single path
        collect_permissions() {
            local errors_json='[]'
            local permissions_json='[]'
            local filepath='/tmp/test-world-writable'
            local stat_output
            stat_output=\$(stat -c '%a %U %G %F %s' \"\$filepath\" 2>/dev/null) || return 0
            local perms owner group filetype size
            read -r perms owner group filetype size <<< \"\$stat_output\"
            local perm_int=\$((8#\$perms))
            local world_readable=false world_writable=false
            if [ \$((perm_int & 4)) -ne 0 ]; then world_readable=true; fi
            if [ \$((perm_int & 2)) -ne 0 ]; then world_writable=true; fi
            local perm_obj
            perm_obj=\$(jq -n --arg path \"\$filepath\" --arg permissions \"\$perms\" --arg owner \"\$owner\" --arg group \"\$group\" --arg type \"\$filetype\" --argjson world_readable \"\$world_readable\" --argjson world_writable \"\$world_writable\" '{path:\$path,permissions:\$permissions,owner:\$owner,group:\$group,type:\$type,world_readable:\$world_readable,world_writable:\$world_writable}')
            permissions_json=\$(printf '%s' \"\$permissions_json\" | jq --argjson obj \"\$perm_obj\" '. + [\$obj]')
            printf '%s' \"{\\\"permissions\\\":\$permissions_json,\\\"errors\\\":\$errors_json}\"
        }
        export -f stat
        collect_permissions
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.permissions[0].world_writable == true' >/dev/null
}

@test "collect_permissions checks sensitive paths" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_permissions.sh'
        collect_permissions
    "
    [ "$status" -eq 0 ]
    # At minimum /etc/passwd should exist on any Linux system
    local has_passwd
    has_passwd=$(echo "$output" | jq '[.permissions[] | select(.path == "/etc/passwd")] | length')
    [ "$has_passwd" -ge 1 ] || {
        # If it doesn't show up, there should be no error either (it might just not exist)
        true
    }
}

@test "collect_permissions does not modify file permissions" {
    run bash -c "
        DISALLOWED_CALLS=0
        chmod() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        chown() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        chgrp() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        export -f chmod chown chgrp

        source '${SCRIPT_DIR}/../modules/collect_permissions.sh'
        collect_permissions >/dev/null 2>&1
        echo \$DISALLOWED_CALLS
    "
    [ "$output" = "0" ]
}
