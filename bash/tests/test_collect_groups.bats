#!/usr/bin/env bats
# Tests for collect_groups module

SCRIPT_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"
FIXTURES_DIR="${SCRIPT_DIR}/fixtures"

@test "collect_groups returns valid JSON" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_groups.sh'
        getent() {
            if [ \"\$1\" = 'group' ]; then
                cat '${FIXTURES_DIR}/group'
            elif [ \"\$1\" = 'passwd' ]; then
                cat '${FIXTURES_DIR}/passwd'
            fi
        }
        collect_groups
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq '.' >/dev/null 2>&1
}

@test "collect_groups output has expected keys" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_groups.sh'
        getent() {
            if [ \"\$1\" = 'group' ]; then
                echo 'sudo:x:27:testuser'
            elif [ \"\$1\" = 'passwd' ]; then
                echo 'testuser:x:1000:1000:Test:/home/test:/bin/bash'
            fi
        }
        collect_groups
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.groups' >/dev/null
    echo "$output" | jq -e '.errors' >/dev/null
}

@test "collect_groups parses members correctly" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_groups.sh'
        getent() {
            if [ \"\$1\" = 'group' ]; then
                echo 'docker:x:998:testuser,appuser'
            elif [ \"\$1\" = 'passwd' ]; then
                echo ''
            fi
        }
        collect_groups
    "
    [ "$status" -eq 0 ]
    local members
    members=$(echo "$output" | jq -r '.groups[0].members | length')
    [ "$members" -eq 2 ]
}

@test "collect_groups handles missing getent gracefully" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_groups.sh'
        command() {
            if [ \"\$1\" = '-v' ] && [ \"\$2\" = 'getent' ]; then return 1; fi
            builtin command \"\$@\"
        }
        collect_groups
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.errors | length > 0' >/dev/null
}

@test "collect_groups schema validation — correct field types" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_groups.sh'
        getent() {
            if [ \"\$1\" = 'group' ]; then
                echo 'sudo:x:27:testuser'
            elif [ \"\$1\" = 'passwd' ]; then
                echo ''
            fi
        }
        collect_groups
    "
    [ "$status" -eq 0 ]
    local grp
    grp=$(echo "$output" | jq '.groups[0]')
    echo "$grp" | jq -e '.name | type == "string"' >/dev/null
    echo "$grp" | jq -e '.gid | type == "number"' >/dev/null
    echo "$grp" | jq -e '.members | type == "array"' >/dev/null
}

@test "collect_groups does not call disallowed commands" {
    run bash -c "
        DISALLOWED_CALLS=0
        groupadd() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        groupmod() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        export -f groupadd groupmod

        source '${SCRIPT_DIR}/../modules/collect_groups.sh'
        getent() {
            if [ \"\$1\" = 'group' ]; then echo 'test:x:100:'; fi
            if [ \"\$1\" = 'passwd' ]; then echo ''; fi
        }
        collect_groups >/dev/null 2>&1
        echo \$DISALLOWED_CALLS
    "
    [ "$output" = "0" ]
}
