#!/usr/bin/env bats
# Tests for push-to-elastic.sh module

SCRIPT_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"

setup() {
    source "${SCRIPT_DIR}/../push-to-elastic.sh"
    export AUDIT_ES_URL=""
    export AUDIT_ES_INDEX=""
    export AUDIT_ES_API_KEY=""
}

@test "_generate_doc_id produces consistent SHA-256 hash" {
    run bash -c "
        source '${SCRIPT_DIR}/../push-to-elastic.sh'
        hostname() { echo 'testhost'; }
        export -f hostname
        _generate_doc_id
    "
    [ "$status" -eq 0 ]
    # SHA-256 hash is 64 hex characters
    [ "${#output}" -eq 64 ]

    # Should be deterministic — same hostname produces same hash
    local first_hash="$output"
    run bash -c "
        source '${SCRIPT_DIR}/../push-to-elastic.sh'
        hostname() { echo 'testhost'; }
        export -f hostname
        _generate_doc_id
    "
    [ "$output" = "$first_hash" ]
}

@test "_generate_doc_id is case-insensitive for hostname" {
    local hash1 hash2
    hash1=$(bash -c "
        source '${SCRIPT_DIR}/../push-to-elastic.sh'
        hostname() { echo 'TestHost'; }
        export -f hostname
        _generate_doc_id
    ")
    hash2=$(bash -c "
        source '${SCRIPT_DIR}/../push-to-elastic.sh'
        hostname() { echo 'testhost'; }
        export -f hostname
        _generate_doc_id
    ")
    [ "$hash1" = "$hash2" ]
}

@test "_load_es_config rejects HTTP without --insecure" {
    run bash -c "
        source '${SCRIPT_DIR}/../push-to-elastic.sh'
        export AUDIT_ES_URL='http://localhost:9200'
        _load_es_config false
    "
    [ "$status" -eq 1 ]
    [[ "$output" == *"plain HTTP"* ]]
}

@test "_load_es_config accepts HTTPS" {
    run bash -c "
        source '${SCRIPT_DIR}/../push-to-elastic.sh'
        export AUDIT_ES_URL='https://localhost:9200'
        _load_es_config false
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.es_url == "https://localhost:9200"' >/dev/null
}

@test "_load_es_config accepts HTTP with insecure flag" {
    run bash -c "
        source '${SCRIPT_DIR}/../push-to-elastic.sh'
        export AUDIT_ES_URL='http://localhost:9200'
        _load_es_config true
    "
    [ "$status" -eq 0 ]
}

@test "_load_es_config rejects config file with open permissions" {
    local tmp_dir
    tmp_dir=$(mktemp -d)
    mkdir -p "${tmp_dir}/.audit-tool"
    printf '{"elasticsearch":{"url":"https://localhost:9200"}}' > "${tmp_dir}/.audit-tool/config.json"
    chmod 644 "${tmp_dir}/.audit-tool/config.json"

    run bash -c "
        source '${SCRIPT_DIR}/../push-to-elastic.sh'
        export HOME='${tmp_dir}'
        export AUDIT_ES_URL=''
        _load_es_config false
    "
    [ "$status" -eq 1 ]
    [[ "$output" == *"permissions"* ]]
    rm -rf "$tmp_dir"
}

@test "push_to_elastic handles missing URL gracefully" {
    run bash -c "
        source '${SCRIPT_DIR}/../push-to-elastic.sh'
        export AUDIT_ES_URL=''
        export AUDIT_ES_INDEX=''
        export AUDIT_ES_API_KEY=''
        push_to_elastic '{\"test\":true}' false ''
    "
    [ "$status" -eq 1 ]
    echo "$output" | jq -e '.status == "error"' >/dev/null
    echo "$output" | jq -e '.errors | length > 0' >/dev/null
}

@test "push_to_elastic handles connection failure gracefully" {
    run bash -c "
        source '${SCRIPT_DIR}/../push-to-elastic.sh'
        export AUDIT_ES_URL='https://nonexistent.invalid:9200'
        export AUDIT_ES_INDEX='test-index'
        export AUDIT_ES_API_KEY=''
        # Mock curl to simulate connection failure
        curl() {
            for arg in \"\$@\"; do
                case \"\$arg\" in
                    *HEAD*|-I|--head)
                        printf '000'
                        return 1
                        ;;
                esac
            done
            # Check if it's a HEAD request by looking at -X HEAD
            local i=0
            while [ \$i -lt \$# ]; do
                eval \"arg=\\\$\$((i+1))\"
                if [ \"\$arg\" = '-X' ]; then
                    eval \"next=\\\$\$((i+2))\"
                    if [ \"\$next\" = 'HEAD' ]; then
                        printf '000'
                        return 1
                    fi
                fi
                i=\$((i+1))
            done
            printf '{\"error\":\"connection refused\"}\n000'
            return 1
        }
        export -f curl
        hostname() { echo 'testhost'; }
        export -f hostname
        push_to_elastic '{\"test\":true}' true ''
    "
    # Should not crash
    [ "$status" -eq 1 ]
    echo "$output" | grep -q 'error'
}

@test "push_to_elastic handles auth failure gracefully" {
    run bash -c "
        source '${SCRIPT_DIR}/../push-to-elastic.sh'
        export AUDIT_ES_URL='https://es.example.com:9200'
        export AUDIT_ES_INDEX='test-index'
        export AUDIT_ES_API_KEY='bad-key'
        # Mock curl
        curl() {
            if printf '%s' \"\$*\" | grep -q 'HEAD'; then
                printf '200'
                return 0
            fi
            printf '{\"error\":\"security_exception\"}\n403'
            return 0
        }
        export -f curl
        hostname() { echo 'testhost'; }
        export -f hostname
        push_to_elastic '{\"test\":true}' true ''
    "
    [ "$status" -eq 1 ]
    echo "$output" | jq -e '.errors | length > 0' >/dev/null
    # Must not leak credentials in error output
    [[ "$output" != *"bad-key"* ]]
}

@test "push_to_elastic successful push returns success status" {
    run bash -c "
        source '${SCRIPT_DIR}/../push-to-elastic.sh'
        export AUDIT_ES_URL='https://es.example.com:9200'
        export AUDIT_ES_INDEX='test-index'
        export AUDIT_ES_API_KEY='good-key'
        curl() {
            if printf '%s' \"\$*\" | grep -q 'HEAD'; then
                printf '200'
                return 0
            fi
            printf '{\"_index\":\"test-index\",\"_id\":\"abc123\",\"result\":\"created\"}\n201'
            return 0
        }
        export -f curl
        hostname() { echo 'testhost'; }
        export -f hostname
        push_to_elastic '{\"test\":true}' true ''
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.status == "success"' >/dev/null
    echo "$output" | jq -e '.result == "created"' >/dev/null
}

@test "push_to_elastic writes fallback file on failure" {
    # Use /tmp/system-audit-* naming to pass path validation
    local tmp_dir
    tmp_dir=$(mktemp -d /tmp/system-audit-test-XXXXXX)

    run bash -c "
        source '${SCRIPT_DIR}/../push-to-elastic.sh'
        export AUDIT_ES_URL='https://es.example.com:9200'
        export AUDIT_ES_INDEX='test-index'
        curl() {
            if printf '%s' \"\$*\" | grep -q 'HEAD'; then
                printf '200'
                return 0
            fi
            printf '{\"error\":\"server_error\"}\n500'
            return 0
        }
        export -f curl
        hostname() { echo 'testhost'; }
        export -f hostname
        push_to_elastic '{\"test\":true}' true '${tmp_dir}'
    "

    # Check that a fallback file was created
    local fallback_files
    fallback_files=$(ls "${tmp_dir}"/audit-fallback-*.json 2>/dev/null | wc -l)
    [ "$fallback_files" -ge 1 ]

    # Verify fallback file contains valid JSON
    local fb_file
    fb_file=$(ls "${tmp_dir}"/audit-fallback-*.json 2>/dev/null | head -1)
    jq '.' "$fb_file" >/dev/null 2>&1

    # Verify file has restrictive permissions (owner-only)
    local fb_perms
    fb_perms=$(stat -c '%a' "$fb_file" 2>/dev/null)
    [ "$fb_perms" = "600" ]

    rm -rf "$tmp_dir"
}
