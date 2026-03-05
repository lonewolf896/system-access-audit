#!/usr/bin/env bats
# Tests for collect_users module

SCRIPT_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"
FIXTURES_DIR="${SCRIPT_DIR}/fixtures"

setup() {
    # Source the module
    source "${SCRIPT_DIR}/../modules/collect_users.sh"

    # Track disallowed command calls
    export DISALLOWED_CALLS=0

    # Mock disallowed commands
    chmod() { DISALLOWED_CALLS=$((DISALLOWED_CALLS + 1)); }
    chown() { DISALLOWED_CALLS=$((DISALLOWED_CALLS + 1)); }
    useradd() { DISALLOWED_CALLS=$((DISALLOWED_CALLS + 1)); }
    usermod() { DISALLOWED_CALLS=$((DISALLOWED_CALLS + 1)); }
    userdel() { DISALLOWED_CALLS=$((DISALLOWED_CALLS + 1)); }
    export -f chmod chown useradd usermod userdel
}

# Mock getent to return fixture data
_mock_getent_passwd() {
    getent() {
        if [ "$1" = "passwd" ]; then
            cat "${FIXTURES_DIR}/passwd"
        elif [ "$1" = "group" ]; then
            cat "${FIXTURES_DIR}/group"
        fi
    }
    export -f getent
}

# Mock id command
_mock_id() {
    id() {
        case "$2" in
            root)       echo "root" ;;
            testuser)   echo "testuser sudo adm docker users" ;;
            appuser)    echo "appuser users docker" ;;
            svcaccount) echo "svcaccount svcgroup" ;;
            *)          echo "$2" ;;
        esac
    }
    export -f id
}

# Mock lastlog
_mock_lastlog() {
    lastlog() {
        printf 'Username         Port     From             Latest\n'
        printf 'root                                       **Never logged in**\n'
        printf 'testuser         pts/0    192.168.1.10     Mon Mar  3 10:00:00 +0000 2026\n'
        printf 'appuser                                    **Never logged in**\n'
    }
    export -f lastlog
}

@test "collect_users returns valid JSON" {
    _mock_getent_passwd
    _mock_id
    _mock_lastlog

    # Can't read shadow without root — test without it
    run bash -c "source '${SCRIPT_DIR}/../modules/collect_users.sh' && \
        getent() { cat '${FIXTURES_DIR}/passwd'; } && \
        id() { echo 'testuser'; } && \
        lastlog() { echo 'Username Port From Latest'; } && \
        collect_users"
    [ "$status" -eq 0 ]
    echo "$output" | jq '.' >/dev/null 2>&1
}

@test "collect_users output has expected keys" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_users.sh'
        getent() {
            if [ \"\$1\" = 'passwd' ]; then
                echo 'testuser:x:1000:1000:Test User:/home/testuser:/bin/bash'
            fi
        }
        id() { echo 'testuser sudo'; }
        lastlog() { echo 'Username Port From Latest'; }
        collect_users
    "
    [ "$status" -eq 0 ]
    # Validate structure
    echo "$output" | jq -e '.users' >/dev/null
    echo "$output" | jq -e '.errors' >/dev/null
}

@test "collect_users identifies service accounts by UID < 1000" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_users.sh'
        getent() {
            if [ \"\$1\" = 'passwd' ]; then
                echo 'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin'
            fi
        }
        id() { echo 'daemon'; }
        lastlog() { echo 'Username Port From Latest'; }
        collect_users
    "
    [ "$status" -eq 0 ]
    local is_svc
    is_svc=$(echo "$output" | jq -r '.users[0].is_service_account')
    [ "$is_svc" = "true" ]
}

@test "collect_users identifies service accounts by nologin shell" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_users.sh'
        getent() {
            if [ \"\$1\" = 'passwd' ]; then
                echo 'svcaccount:x:999:999:Service Account:/var/lib/svc:/usr/sbin/nologin'
            fi
        }
        id() { echo 'svcaccount'; }
        lastlog() { echo 'Username Port From Latest'; }
        collect_users
    "
    [ "$status" -eq 0 ]
    local is_svc
    is_svc=$(echo "$output" | jq -r '.users[0].is_service_account')
    [ "$is_svc" = "true" ]
}

@test "collect_users handles missing getent gracefully" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_users.sh'
        # Override command -v to say getent is not available
        command() {
            if [ \"\$1\" = '-v' ] && [ \"\$2\" = 'getent' ]; then
                return 1
            fi
            builtin command \"\$@\"
        }
        collect_users
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.errors | length > 0' >/dev/null
}

@test "collect_users schema validation — correct field types" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_users.sh'
        getent() {
            if [ \"\$1\" = 'passwd' ]; then
                echo 'testuser:x:1000:1000:Test User:/home/testuser:/bin/bash'
            fi
        }
        id() { echo 'testuser sudo'; }
        lastlog() { echo 'Username Port From Latest'; }
        collect_users
    "
    [ "$status" -eq 0 ]

    local user
    user=$(echo "$output" | jq '.users[0]')

    # Check types
    echo "$user" | jq -e '.username | type == "string"' >/dev/null
    echo "$user" | jq -e '.uid | type == "number"' >/dev/null
    echo "$user" | jq -e '.gid | type == "number"' >/dev/null
    echo "$user" | jq -e '.shell | type == "string"' >/dev/null
    echo "$user" | jq -e '.is_service_account | type == "boolean"' >/dev/null
    echo "$user" | jq -e '.groups | type == "array"' >/dev/null
}

@test "collect_users does not call disallowed commands" {
    run bash -c "
        DISALLOWED_CALLS=0
        chmod() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        chown() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        useradd() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        usermod() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        userdel() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        export -f chmod chown useradd usermod userdel

        source '${SCRIPT_DIR}/../modules/collect_users.sh'
        getent() {
            if [ \"\$1\" = 'passwd' ]; then
                echo 'testuser:x:1000:1000:Test:/home/test:/bin/bash'
            fi
        }
        id() { echo 'testuser'; }
        lastlog() { echo 'Username Port From Latest'; }
        collect_users >/dev/null 2>&1
        echo \$DISALLOWED_CALLS
    "
    [ "$output" = "0" ]
}
