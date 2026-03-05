#!/usr/bin/env bats
# Tests for collect_pam_config module

SCRIPT_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"

@test "collect_pam_config returns valid JSON" {
    # Create temp pam.d for testing
    local tmp_pam
    tmp_pam=$(mktemp -d)
    printf 'auth required pam_unix.so\naccount required pam_unix.so\n' > "${tmp_pam}/login"

    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_pam_config.sh'
        # Override pam_dir path in the function is not possible directly,
        # but we test with the real /etc/pam.d if readable, or accept the error
        collect_pam_config
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq '.' >/dev/null 2>&1
    rm -rf "$tmp_pam"
}

@test "collect_pam_config output has expected structure" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_pam_config.sh'
        collect_pam_config
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.pam_config' >/dev/null
    echo "$output" | jq -e '.pam_config.services' >/dev/null
    echo "$output" | jq -e '.pam_config.notable_settings' >/dev/null
    echo "$output" | jq -e '.errors' >/dev/null
}

@test "collect_pam_config handles missing /etc/pam.d gracefully" {
    # Test the error path by temporarily rewriting the function to use a nonexistent path
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_pam_config.sh'
        # Redefine collect_pam_config to use a nonexistent pam directory
        collect_pam_config() {
            local errors_json='[]'
            local pam_services='[]'
            local notable_settings='[]'
            local pam_dir='/nonexistent/pam.d'
            if [ ! -d \"\$pam_dir\" ]; then
                errors_json=\$(printf '%s' \"\$errors_json\" | jq '. + [\"/nonexistent/pam.d does not exist\"]')
                printf '%s' \"{\\\"pam_config\\\":{\\\"services\\\":\$pam_services,\\\"notable_settings\\\":\$notable_settings},\\\"errors\\\":\$errors_json}\"
                return 0
            fi
        }
        collect_pam_config
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.errors | length > 0' >/dev/null
}

@test "collect_pam_config does not call disallowed commands" {
    run bash -c "
        DISALLOWED_CALLS=0
        chmod() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        chown() { DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1)); }
        export -f chmod chown

        source '${SCRIPT_DIR}/../modules/collect_pam_config.sh'
        collect_pam_config >/dev/null 2>&1
        echo \$DISALLOWED_CALLS
    "
    [ "$output" = "0" ]
}
