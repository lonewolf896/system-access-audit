#!/usr/bin/env bats
# Tests for collect_processes module

SCRIPT_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"
FIXTURES_DIR="${SCRIPT_DIR}/fixtures"

@test "collect_processes returns valid JSON" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_processes.sh'
        ps() {
            cat '${FIXTURES_DIR}/ps_output'
        }
        export -f ps
        collect_processes
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq '.' >/dev/null 2>&1
}

@test "collect_processes captures expected fields" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_processes.sh'
        ps() {
            echo '  1234   890 root         0 ?        Ss   Mar01 sshd sshd: testuser [priv]'
        }
        export -f ps
        collect_processes
    "
    [ "$status" -eq 0 ]
    local proc
    proc=$(echo "$output" | jq '.processes[0]')
    echo "$proc" | jq -e '.pid == 1234' >/dev/null
    echo "$proc" | jq -e '.ppid == 890' >/dev/null
    echo "$proc" | jq -e '.user == "root"' >/dev/null
    echo "$proc" | jq -e '.uid == 0' >/dev/null
}

@test "collect_processes handles missing ps gracefully" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_processes.sh'
        command() {
            if [ \"\$1\" = '-v' ] && [ \"\$2\" = 'ps' ]; then return 1; fi
            builtin command \"\$@\"
        }
        collect_processes
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.errors | length > 0' >/dev/null
}

@test "collect_processes schema validation" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_processes.sh'
        ps() {
            echo '  500     1 root         0 ?        Ss   Mar01 systemd-resolve systemd-resolved'
        }
        export -f ps
        collect_processes
    "
    [ "$status" -eq 0 ]
    local proc
    proc=$(echo "$output" | jq '.processes[0]')
    echo "$proc" | jq -e '.pid | type == "number"' >/dev/null
    echo "$proc" | jq -e '.ppid | type == "number"' >/dev/null
    echo "$proc" | jq -e '.user | type == "string"' >/dev/null
    echo "$proc" | jq -e '.uid | type == "number"' >/dev/null
    echo "$proc" | jq -e '.command | type == "string"' >/dev/null
    echo "$proc" | jq -e '.command_line | type == "string"' >/dev/null
}

@test "collect_processes does not call kill or pkill" {
    run bash -c "
        DISALLOWED_CALLS=0
        kill() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        pkill() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        export -f kill pkill

        source '${SCRIPT_DIR}/../modules/collect_processes.sh'
        ps() { echo '    1     0 root 0 ? Ss Mar01 init /sbin/init'; }
        export -f ps
        collect_processes >/dev/null 2>&1
        echo \$DISALLOWED_CALLS
    "
    [ "$output" = "0" ]
}
