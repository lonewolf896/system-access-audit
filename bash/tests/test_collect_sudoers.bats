#!/usr/bin/env bats
# Tests for collect_sudoers module

SCRIPT_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"
FIXTURES_DIR="${SCRIPT_DIR}/fixtures"

@test "collect_sudoers returns valid JSON with fixture data" {
    # Use sed to replace /etc/sudoers with fixture path in the module source
    run bash -c "
        eval \"\$(sed 's|/etc/sudoers|${FIXTURES_DIR}/sudoers|g' '${SCRIPT_DIR}/../modules/collect_sudoers.sh')\"
        visudo() { echo 'parsed OK'; return 0; }
        export -f visudo
        collect_sudoers
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq '.' >/dev/null 2>&1
}

@test "collect_sudoers detects NOPASSWD entries" {
    run bash -c "
        eval \"\$(sed 's|/etc/sudoers|${FIXTURES_DIR}/sudoers|g' '${SCRIPT_DIR}/../modules/collect_sudoers.sh')\"
        visudo() { return 0; }
        export -f visudo
        collect_sudoers
    "
    [ "$status" -eq 0 ]
    local nopasswd_count
    nopasswd_count=$(echo "$output" | jq '[.sudoers.rules[] | select(.nopasswd == true)] | length')
    [ "$nopasswd_count" -ge 1 ]
}

@test "collect_sudoers handles unreadable sudoers gracefully" {
    run bash -c "
        # Replace /etc/sudoers with a nonexistent path
        eval \"\$(sed 's|/etc/sudoers|/nonexistent/sudoers|g' '${SCRIPT_DIR}/../modules/collect_sudoers.sh')\"
        collect_sudoers
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.errors | length > 0' >/dev/null
}

@test "collect_sudoers output has expected structure" {
    run bash -c "
        eval \"\$(sed 's|/etc/sudoers|/nonexistent/sudoers|g' '${SCRIPT_DIR}/../modules/collect_sudoers.sh')\"
        collect_sudoers
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.sudoers' >/dev/null
    echo "$output" | jq -e '.sudoers.rules' >/dev/null
    echo "$output" | jq -e '.sudoers.defaults' >/dev/null
    echo "$output" | jq -e '.sudoers.aliases' >/dev/null
    echo "$output" | jq -e '.sudoers.included_files' >/dev/null
    echo "$output" | jq -e '.errors' >/dev/null
}

@test "collect_sudoers parses Defaults directives" {
    run bash -c "
        eval \"\$(sed 's|/etc/sudoers|${FIXTURES_DIR}/sudoers|g' '${SCRIPT_DIR}/../modules/collect_sudoers.sh')\"
        visudo() { return 0; }
        export -f visudo
        collect_sudoers
    "
    [ "$status" -eq 0 ]
    local defaults_count
    defaults_count=$(echo "$output" | jq '.sudoers.defaults | length')
    [ "$defaults_count" -ge 1 ]
}

@test "collect_sudoers parses aliases" {
    run bash -c "
        eval \"\$(sed 's|/etc/sudoers|${FIXTURES_DIR}/sudoers|g' '${SCRIPT_DIR}/../modules/collect_sudoers.sh')\"
        visudo() { return 0; }
        export -f visudo
        collect_sudoers
    "
    [ "$status" -eq 0 ]
    local alias_count
    alias_count=$(echo "$output" | jq '.sudoers.aliases | length')
    [ "$alias_count" -ge 1 ]
}
