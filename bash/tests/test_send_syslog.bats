#!/usr/bin/env bats
# Tests for send-syslog.sh module

SCRIPT_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"

setup() {
    source "${SCRIPT_DIR}/../send-syslog.sh"
}

@test "format_syslog_message produces RFC 5424 compliant output" {
    run bash -c "
        source '${SCRIPT_DIR}/../send-syslog.sh'
        hostname() { echo 'testhost'; }
        export -f hostname
        format_syslog_message 'users' '{\"users\":[]}' '1.0.0' 'testhost'
    "
    [ "$status" -eq 0 ]
    # Check PRI
    [[ "$output" == "<38>1 "* ]]
    # Check APP-NAME
    [[ "$output" == *"system-access-audit"* ]]
    # Check MSGID is the section name
    [[ "$output" == *" users "* ]]
    # Check structured data
    [[ "$output" == *'[audit@0 version="1.0.0" section="users" format="json"]'* ]]
}

@test "format_syslog_message includes UTF-8 BOM before JSON payload" {
    run bash -c "
        source '${SCRIPT_DIR}/../send-syslog.sh'
        msg=\$(format_syslog_message 'users' '{\"test\":true}' '1.0.0' 'testhost')
        # BOM is EF BB BF in hex — check it exists in the output
        printf '%s' \"\$msg\" | od -An -tx1 | tr -d ' \n' | grep -q 'efbbbf' && echo 'bom_found' || echo 'no_bom'
    "
    [ "$status" -eq 0 ]
    [[ "$output" == *"bom_found"* ]]
}

@test "format_syslog_message includes timestamp in ISO-8601 format" {
    run bash -c "
        source '${SCRIPT_DIR}/../send-syslog.sh'
        msg=\$(format_syslog_message 'metadata' '{}' '1.0.0' 'testhost')
        ts=\$(echo \"\$msg\" | awk '{print \$2}')
        echo \"\$ts\" | grep -qE '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}' && echo 'valid'
    "
    [[ "$output" == *"valid"* ]]
}

@test "format_syslog_message includes PID as PROCID" {
    run bash -c "
        source '${SCRIPT_DIR}/../send-syslog.sh'
        msg=\$(format_syslog_message 'users' '{}' '1.0.0' 'testhost')
        procid=\$(echo \"\$msg\" | awk '{print \$5}')
        echo \"\$procid\" | grep -qE '^[0-9]+$' && echo 'valid'
    "
    [[ "$output" == *"valid"* ]]
}

@test "format_syslog_message includes sequence number when provided" {
    run bash -c "
        source '${SCRIPT_DIR}/../send-syslog.sh'
        format_syslog_message 'users' '{\"users\":[]}' '1.0.0' 'testhost' '3'
    "
    [ "$status" -eq 0 ]
    [[ "$output" == *'seq="3"'* ]]
}

@test "format_syslog_message JSON payload is valid" {
    run bash -c "
        source '${SCRIPT_DIR}/../send-syslog.sh'
        msg=\$(format_syslog_message 'users' '{\"users\":[{\"name\":\"root\"}]}' '1.0.0' 'testhost')
        # Extract JSON after the BOM (3 bytes)
        json_part=\$(printf '%s' \"\$msg\" | sed 's/.*\xEF\xBB\xBF//')
        printf '%s' \"\$json_part\" | jq '.' >/dev/null 2>&1 && echo 'valid_json' || echo 'invalid_json'
    "
    [[ "$output" == *"valid_json"* ]]
}

@test "send_syslog to stdout outputs all sections" {
    run bash -c "
        source '${SCRIPT_DIR}/../send-syslog.sh'
        hostname() { echo 'testhost'; }
        export -f hostname
        json='{\"metadata\":{\"hostname\":\"testhost\"},\"users\":[],\"groups\":[]}'
        send_syslog \"\$json\" '' 'udp' '1.0.0'
    "
    # send_syslog prints status to stderr, syslog messages to stdout
    local line_count
    line_count=$(echo "$output" | grep -c '<38>1')
    [ "$line_count" -ge 3 ]
}

@test "send_syslog sends metadata section first" {
    run bash -c "
        source '${SCRIPT_DIR}/../send-syslog.sh'
        hostname() { echo 'testhost'; }
        export -f hostname
        json='{\"metadata\":{\"hostname\":\"testhost\"},\"users\":[],\"groups\":[]}'
        send_syslog \"\$json\" '' 'udp' '1.0.0'
    "
    # First line of stdout should be metadata
    local first_line
    first_line=$(echo "$output" | grep '<38>1' | head -1)
    [[ "$first_line" == *" metadata "* ]]
}

@test "send_syslog handles connection failure gracefully" {
    run bash -c "
        source '${SCRIPT_DIR}/../send-syslog.sh'
        nc() { return 1; }
        ncat() { return 1; }
        command() {
            if [ \"\$1\" = '-v' ]; then
                case \"\$2\" in
                    ncat) return 1 ;;
                    nc) return 1 ;;
                    *) builtin command \"\$@\" ;;
                esac
            else
                builtin command \"\$@\"
            fi
        }
        export -f nc ncat command
        hostname() { echo 'testhost'; }
        export -f hostname
        json='{\"metadata\":{\"hostname\":\"testhost\"}}'
        send_syslog \"\$json\" 'nonexistent.host:514' 'udp' '1.0.0' 2>&1
    "
    # Should return non-zero but not crash
    [ "$status" -eq 1 ]
    echo "$output" | grep -q 'errors'
}

@test "send_syslog local mode uses logger" {
    run bash -c "
        LOGGER_CALLED=0
        source '${SCRIPT_DIR}/../send-syslog.sh'
        logger() { LOGGER_CALLED=\$((LOGGER_CALLED + 1)); }
        export -f logger
        hostname() { echo 'testhost'; }
        export -f hostname
        json='{\"metadata\":{\"hostname\":\"testhost\"}}'
        send_syslog \"\$json\" 'local' 'udp' '1.0.0' 2>/dev/null
        echo \"logger_calls=\$LOGGER_CALLED\"
    "
    [ "$status" -eq 0 ]
    [[ "$output" == *"logger_calls=1"* ]]
}

@test "send_syslog PRI value is correct (facility=4, severity=6)" {
    # PRI = facility * 8 + severity = 4 * 8 + 6 = 38
    run bash -c "
        source '${SCRIPT_DIR}/../send-syslog.sh'
        hostname() { echo 'testhost'; }
        export -f hostname
        msg=\$(format_syslog_message 'test' '{}' '1.0.0' 'testhost')
        pri=\$(echo \"\$msg\" | grep -oP '<\K[0-9]+')
        echo \"\$pri\"
    "
    [ "$output" = "38" ]
}
