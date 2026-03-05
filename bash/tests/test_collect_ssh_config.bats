#!/usr/bin/env bats
# Tests for collect_ssh_config module

SCRIPT_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"
FIXTURES_DIR="${SCRIPT_DIR}/fixtures"

@test "collect_ssh_config returns valid JSON" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_ssh_config.sh'
        collect_ssh_config
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq '.' >/dev/null 2>&1
}

@test "collect_ssh_config captures security-relevant settings" {
    # Use the fixture sshd_config by temporarily replacing the path in the function
    run bash -c "
        # Read the module source and replace /etc/ssh/sshd_config with fixture path
        eval \"\$(sed 's|/etc/ssh/sshd_config|${FIXTURES_DIR}/sshd_config|g' '${SCRIPT_DIR}/../modules/collect_ssh_config.sh')\"
        getent() { echo ''; }
        export -f getent
        collect_ssh_config
    "
    [ "$status" -eq 0 ]
    local settings
    settings=$(echo "$output" | jq '.ssh_config.sshd_settings')
    echo "$settings" | jq -e '.permit_root_login == "prohibit-password"' >/dev/null
    echo "$settings" | jq -e '.password_authentication == "no"' >/dev/null
    echo "$settings" | jq -e '.max_auth_tries == 3' >/dev/null
    echo "$settings" | jq -e '.allow_users | length == 2' >/dev/null
}

@test "collect_ssh_config does not expose private keys" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_ssh_config.sh'
        collect_ssh_config
    "
    [ "$status" -eq 0 ]
    # Output should never contain private key material
    [[ "$output" != *"PRIVATE KEY"* ]]
    [[ "$output" != *"BEGIN RSA"* ]]
}

@test "collect_ssh_config handles missing sshd_config gracefully" {
    run bash -c "
        # Replace sshd_config path with nonexistent file
        eval \"\$(sed 's|/etc/ssh/sshd_config|/nonexistent/sshd_config|g' '${SCRIPT_DIR}/../modules/collect_ssh_config.sh')\"
        getent() { echo ''; }
        export -f getent
        collect_ssh_config
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.errors | length > 0' >/dev/null
}

@test "collect_ssh_config output has expected structure" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_ssh_config.sh'
        collect_ssh_config
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.ssh_config' >/dev/null
    echo "$output" | jq -e '.ssh_config.sshd_settings' >/dev/null
    echo "$output" | jq -e '.ssh_config.authorized_keys' >/dev/null
    echo "$output" | jq -e '.errors' >/dev/null
}

@test "collect_ssh_config does not call disallowed commands" {
    run bash -c "
        DISALLOWED_CALLS=0
        chmod() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        chown() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        export -f chmod chown

        source '${SCRIPT_DIR}/../modules/collect_ssh_config.sh'
        collect_ssh_config >/dev/null 2>&1
        echo \$DISALLOWED_CALLS
    "
    [ "$output" = "0" ]
}
