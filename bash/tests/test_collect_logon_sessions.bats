#!/usr/bin/env bats
# Tests for collect_logon_sessions module

SCRIPT_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"

@test "collect_logon_sessions returns valid JSON" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_logon_sessions.sh'
        who() { echo 'testuser pts/0        2026-03-04 10:00 (192.168.1.10)'; }
        w() { echo 'testuser pts/0    192.168.1.10 10:00 0.00s 0.10s 0.01s bash'; }
        last() { echo 'testuser pts/0 192.168.1.10 Mon Mar  3 10:00 still logged in'; }
        export -f who w last
        collect_logon_sessions
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq '.' >/dev/null 2>&1
}

@test "collect_logon_sessions output has expected structure" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_logon_sessions.sh'
        who() { echo ''; }
        w() { echo ''; }
        last() { echo ''; }
        export -f who w last
        collect_logon_sessions
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.logon_sessions' >/dev/null
    echo "$output" | jq -e '.logon_sessions.active_sessions' >/dev/null
    echo "$output" | jq -e '.logon_sessions.session_details' >/dev/null
    echo "$output" | jq -e '.logon_sessions.recent_logins' >/dev/null
    echo "$output" | jq -e '.errors' >/dev/null
}

@test "collect_logon_sessions captures active sessions from who" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_logon_sessions.sh'
        who() {
            printf 'testuser pts/0        2026-03-04 10:00 (192.168.1.10)\n'
            printf 'root     tty1         2026-03-04 08:00\n'
        }
        w() { printf ''; }
        last() { printf ''; }
        export -f who w last
        collect_logon_sessions
    "
    [ "$status" -eq 0 ]
    local count
    count=$(echo "$output" | jq '.logon_sessions.active_sessions | length')
    [ "$count" -eq 2 ]
    echo "$output" | jq -e '.logon_sessions.active_sessions[0].user == "testuser"' >/dev/null
    echo "$output" | jq -e '.logon_sessions.active_sessions[0].status == "active"' >/dev/null
}

@test "collect_logon_sessions handles missing who gracefully" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_logon_sessions.sh'
        command() {
            if [ \"\$1\" = '-v' ] && [ \"\$2\" = 'who' ]; then return 1; fi
            if [ \"\$1\" = '-v' ] && [ \"\$2\" = 'w' ]; then return 1; fi
            if [ \"\$1\" = '-v' ] && [ \"\$2\" = 'last' ]; then return 1; fi
            builtin command \"\$@\"
        }
        collect_logon_sessions
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.errors | length > 0' >/dev/null
}

@test "collect_logon_sessions schema validation" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_logon_sessions.sh'
        who() { printf 'testuser pts/0 2026-03-04 10:00 (10.0.0.1)\n'; }
        w() { echo ''; }
        last() { echo ''; }
        export -f who w last
        collect_logon_sessions
    "
    [ "$status" -eq 0 ]
    local session
    session=$(echo "$output" | jq '.logon_sessions.active_sessions[0]')
    echo "$session" | jq -e '.user | type == "string"' >/dev/null
    echo "$session" | jq -e '.tty | type == "string"' >/dev/null
    echo "$session" | jq -e '.status | type == "string"' >/dev/null
}

@test "collect_logon_sessions does not call disallowed commands" {
    run bash -c "
        DISALLOWED_CALLS=0
        kill() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        pkill() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        export -f kill pkill

        source '${SCRIPT_DIR}/../modules/collect_logon_sessions.sh'
        who() { echo ''; }
        w() { echo ''; }
        last() { echo ''; }
        export -f who w last
        collect_logon_sessions >/dev/null 2>&1
        echo \$DISALLOWED_CALLS
    "
    [ "$output" = "0" ]
}
