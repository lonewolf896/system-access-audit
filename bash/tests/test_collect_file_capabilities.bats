#!/usr/bin/env bats
# Tests for collect_file_capabilities module

SCRIPT_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"
FIXTURES_DIR="${SCRIPT_DIR}/fixtures"

@test "collect_file_capabilities returns valid JSON" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_file_capabilities.sh'
        getcap() {
            cat '${FIXTURES_DIR}/getcap_output'
        }
        stat() { echo 'root root'; }
        export -f getcap stat
        collect_file_capabilities
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq '.' >/dev/null 2>&1
}

@test "collect_file_capabilities parses capabilities" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_file_capabilities.sh'
        getcap() {
            echo '/usr/bin/ping cap_net_raw=ep'
        }
        stat() { echo 'root root'; }
        export -f getcap stat
        collect_file_capabilities
    "
    [ "$status" -eq 0 ]
    local count
    count=$(echo "$output" | jq '.file_capabilities | length')
    [ "$count" -ge 1 ]
    echo "$output" | jq -e '.file_capabilities[0].path' >/dev/null
    echo "$output" | jq -e '.file_capabilities[0].capabilities' >/dev/null
}

@test "collect_file_capabilities handles missing getcap gracefully" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_file_capabilities.sh'
        command() {
            if [ \"\$1\" = '-v' ] && [ \"\$2\" = 'getcap' ]; then return 1; fi
            builtin command \"\$@\"
        }
        collect_file_capabilities
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.errors | length > 0' >/dev/null
}

@test "collect_file_capabilities schema validation" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_file_capabilities.sh'
        getcap() { echo '/usr/bin/ping cap_net_raw=ep'; }
        stat() { echo 'root root'; }
        export -f getcap stat
        collect_file_capabilities
    "
    [ "$status" -eq 0 ]
    local cap
    cap=$(echo "$output" | jq '.file_capabilities[0]')
    echo "$cap" | jq -e '.path | type == "string"' >/dev/null
    echo "$cap" | jq -e '.capabilities | type == "string"' >/dev/null
}
