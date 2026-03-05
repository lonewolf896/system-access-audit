#!/usr/bin/env bats
# Tests for collect_network_listeners module

SCRIPT_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"
FIXTURES_DIR="${SCRIPT_DIR}/fixtures"

@test "collect_network_listeners returns valid JSON" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_network_listeners.sh'
        ss() {
            cat '${FIXTURES_DIR}/ss_output'
        }
        getent() { echo 'root:x:0:0:root:/root:/bin/bash'; }
        export -f ss getent
        collect_network_listeners
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq '.' >/dev/null 2>&1
}

@test "collect_network_listeners captures listening ports" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_network_listeners.sh'
        ss() {
            printf 'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
            printf 'tcp   LISTEN 0     128    0.0.0.0:22          0.0.0.0:*         users:((\"sshd\",pid=890,fd=3))\n'
        }
        getent() { echo 'root:x:0:0:root:/root:/bin/bash'; }
        export -f ss getent
        collect_network_listeners
    "
    [ "$status" -eq 0 ]
    local count
    count=$(echo "$output" | jq '.network_listeners | length')
    [ "$count" -ge 1 ]
    echo "$output" | jq -e '.network_listeners[0].port == 22' >/dev/null
    echo "$output" | jq -e '.network_listeners[0].protocol == "tcp"' >/dev/null
}

@test "collect_network_listeners handles missing ss gracefully" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_network_listeners.sh'
        command() {
            if [ \"\$1\" = '-v' ] && [ \"\$2\" = 'ss' ]; then return 1; fi
            builtin command \"\$@\"
        }
        collect_network_listeners
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.errors | length > 0' >/dev/null
}

@test "collect_network_listeners schema validation" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_network_listeners.sh'
        ss() {
            printf 'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
            printf 'tcp   LISTEN 0     128    0.0.0.0:80          0.0.0.0:*         users:((\"nginx\",pid=1300,fd=6))\n'
        }
        getent() { echo 'root:x:0:0:root:/root:/bin/bash'; }
        export -f ss getent
        collect_network_listeners
    "
    [ "$status" -eq 0 ]
    local listener
    listener=$(echo "$output" | jq '.network_listeners[0]')
    echo "$listener" | jq -e '.protocol | type == "string"' >/dev/null
    echo "$listener" | jq -e '.port | type == "number"' >/dev/null
    echo "$listener" | jq -e '.process | type == "object"' >/dev/null
}

@test "collect_network_listeners does not bind to ports" {
    # This test verifies the function is read-only — it should only call ss
    run bash -c "
        DISALLOWED_CALLS=0
        nc() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        ncat() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        iptables() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        export -f nc ncat iptables

        source '${SCRIPT_DIR}/../modules/collect_network_listeners.sh'
        ss() {
            printf 'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
        }
        export -f ss
        collect_network_listeners >/dev/null 2>&1
        echo \$DISALLOWED_CALLS
    "
    [ "$output" = "0" ]
}
