# push-to-elastic.sh — Elasticsearch upsert logic
# Sourced by system-audit.sh; do not execute directly.
# Exposes: push_to_elastic

# Load config from file or environment variables.
# Returns JSON with es_url, es_index, es_api_key fields.
_load_es_config() {
    local insecure="${1:-false}"
    local es_url="${AUDIT_ES_URL:-}"
    local es_index="${AUDIT_ES_INDEX:-system-access-audit}"
    local es_api_key="${AUDIT_ES_API_KEY:-}"

    # Try config files if env vars not set
    if [ -z "$es_url" ]; then
        local config_file=""
        if [ -f "${HOME}/.audit-tool/config.json" ]; then
            config_file="${HOME}/.audit-tool/config.json"
        elif [ -f "/etc/audit-tool/config.json" ]; then
            config_file="/etc/audit-tool/config.json"
        fi

        if [ -n "$config_file" ]; then
            # Validate file permissions (must be 600 or stricter)
            local file_perms
            file_perms=$(stat -c '%a' "$config_file" 2>/dev/null) || true
            if [ -n "$file_perms" ]; then
                local perm_int=$((8#$file_perms))
                # Check group and other bits are zero
                if [ $((perm_int & 077)) -ne 0 ]; then
                    printf '{"error":"Config file %s has permissions %s — must be 600 or stricter. Refusing to read."}' "$config_file" "$file_perms"
                    return 1
                fi
            fi

            if command -v jq >/dev/null 2>&1; then
                es_url=$(jq -r '.elasticsearch.url // empty' "$config_file" 2>/dev/null) || true
                [ -z "$es_index" ] || [ "$es_index" = "system-access-audit" ] && \
                    es_index=$(jq -r '.elasticsearch.index // "system-access-audit"' "$config_file" 2>/dev/null) || true
                es_api_key=$(jq -r '.elasticsearch.api_key // empty' "$config_file" 2>/dev/null) || true
            fi
        fi
    fi

    # Validate HTTPS requirement
    if [ -n "$es_url" ]; then
        case "$es_url" in
            https://*)
                ;; # OK
            http://*)
                if [ "$insecure" != "true" ]; then
                    printf '{"error":"Elasticsearch URL uses plain HTTP. Use --insecure to allow, or switch to HTTPS."}'
                    return 1
                fi
                ;;
        esac
    fi

    jq -n \
        --arg url "$es_url" \
        --arg index "$es_index" \
        --argjson api_key_set "$([ -n "$es_api_key" ] && echo true || echo false)" \
        '{es_url: $url, es_index: $index, es_api_key_set: $api_key_set}'
    return 0
}

# Generate deterministic document ID: SHA-256(lowercase(hostname):linux)
_generate_doc_id() {
    local host
    host=$(hostname 2>/dev/null | tr '[:upper:]' '[:lower:]')
    local id_input="${host}:linux"

    if command -v sha256sum >/dev/null 2>&1; then
        printf '%s' "$id_input" | sha256sum | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then
        printf '%s' "$id_input" | shasum -a 256 | cut -d' ' -f1
    else
        # Fallback: use the raw string (not ideal but functional)
        printf '%s' "$id_input"
    fi
}

# Ensure the index exists with proper mapping.
_ensure_index() {
    local es_url="$1"
    local es_index="$2"
    local es_api_key="$3"
    local insecure="$4"

    local curl_opts=(-s -o /dev/null -w '%{http_code}')
    [ "$insecure" = "true" ] && curl_opts+=(-k)
    if [ -n "$es_api_key" ]; then
        curl_opts+=(-H "Authorization: ApiKey ${es_api_key}")
    fi

    # HEAD check for index existence
    local status_code
    status_code=$(curl "${curl_opts[@]}" -X HEAD "${es_url}/${es_index}" 2>/dev/null) || true

    if [ "$status_code" = "200" ]; then
        return 0
    fi

    if [ "$status_code" = "404" ]; then
        # Create index with mapping
        local mapping_file=""
        local script_dir
        script_dir=$(dirname "${BASH_SOURCE[0]}")
        if [ -f "${script_dir}/../config/index-mapping.json" ]; then
            mapping_file="${script_dir}/../config/index-mapping.json"
        fi

        local create_opts=(-s -w '\n%{http_code}' -X PUT "${es_url}/${es_index}" -H "Content-Type: application/json")
        [ "$insecure" = "true" ] && create_opts+=(-k)
        if [ -n "$es_api_key" ]; then
            create_opts+=(-H "Authorization: ApiKey ${es_api_key}")
        fi

        local create_body
        if [ -n "$mapping_file" ] && [ -r "$mapping_file" ]; then
            create_body=$(cat "$mapping_file")
        else
            # Minimal inline mapping
            create_body='{"mappings":{"properties":{"metadata":{"properties":{"collected_at":{"type":"date"},"hostname":{"type":"keyword"}}}}}}'
        fi

        local response
        response=$(curl "${create_opts[@]}" -d "$create_body" 2>/dev/null) || true
        local create_status
        create_status=$(printf '%s' "$response" | tail -1)

        case "$create_status" in
            200|201)
                return 0
                ;;
            400)
                # Might be resource_already_exists_exception (race condition) — that's OK
                if printf '%s' "$response" | grep -q "resource_already_exists_exception"; then
                    return 0
                fi
                printf 'Index creation failed (HTTP %s): %s' "$create_status" "$response" >&2
                return 1
                ;;
            *)
                printf 'Index creation failed (HTTP %s): %s' "$create_status" "$response" >&2
                return 1
                ;;
        esac
    fi

    printf 'Unexpected status checking index (HTTP %s)' "$status_code" >&2
    return 1
}

# Push audit JSON to Elasticsearch.
# Args: $1=json_payload, $2=insecure (true/false), $3=output_file (fallback path)
push_to_elastic() {
    local json_payload="$1"
    local insecure="${2:-false}"
    local fallback_dir="${3:-}"
    local errors_json="[]"

    # Load configuration
    local config_json
    config_json=$(_load_es_config "$insecure") || {
        local err_msg
        err_msg=$(printf '%s' "$config_json" | jq -r '.error // "Configuration error"' 2>/dev/null) || err_msg="Configuration error"
        errors_json=$(printf '%s' "$errors_json" | jq --arg e "$err_msg" '. + [$e]')
        printf '{"status":"error","errors":%s}' "$errors_json"
        return 1
    }

    local es_url
    es_url=$(printf '%s' "$config_json" | jq -r '.es_url') || true
    local es_index
    es_index=$(printf '%s' "$config_json" | jq -r '.es_index') || true

    if [ -z "$es_url" ]; then
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["No Elasticsearch URL configured"]')
        printf '{"status":"error","errors":%s}' "$errors_json"
        return 1
    fi

    # Read API key from env only — config file was already permission-validated in _load_es_config
    # Re-read from the same validated source to avoid bypassing permission checks
    local es_api_key="${AUDIT_ES_API_KEY:-}"
    if [ -z "$es_api_key" ]; then
        local config_file=""
        if [ -f "${HOME}/.audit-tool/config.json" ]; then
            config_file="${HOME}/.audit-tool/config.json"
        elif [ -f "/etc/audit-tool/config.json" ]; then
            config_file="/etc/audit-tool/config.json"
        fi
        if [ -n "$config_file" ]; then
            # Validate permissions before reading (same check as _load_es_config)
            local file_perms
            file_perms=$(stat -c '%a' "$config_file" 2>/dev/null) || true
            if [ -n "$file_perms" ]; then
                local perm_int=$((8#$file_perms))
                if [ $((perm_int & 077)) -ne 0 ]; then
                    errors_json=$(printf '%s' "$errors_json" | jq '. + ["Config file permissions too open — skipping API key read"]')
                else
                    es_api_key=$(jq -r '.elasticsearch.api_key // empty' "$config_file" 2>/dev/null) || true
                fi
            fi
        fi
    fi

    # Generate deterministic document ID
    local doc_id
    doc_id=$(_generate_doc_id)

    # Ensure index exists
    _ensure_index "$es_url" "$es_index" "$es_api_key" "$insecure" || {
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["Failed to create/verify Elasticsearch index"]')
    }

    # PUT the document (upsert)
    local curl_opts=(-s -w '\n%{http_code}' -X PUT "${es_url}/${es_index}/_doc/${doc_id}" -H "Content-Type: application/json")
    [ "$insecure" = "true" ] && curl_opts+=(-k)
    if [ -n "$es_api_key" ]; then
        curl_opts+=(-H "Authorization: ApiKey ${es_api_key}")
    fi

    # Use --fail-with-body if curl supports it, otherwise -f
    if curl --help all 2>/dev/null | grep -q "fail-with-body"; then
        curl_opts+=(--fail-with-body)
    fi

    local response
    response=$(curl "${curl_opts[@]}" -d "$json_payload" 2>/dev/null) || true
    local http_status
    http_status=$(printf '%s' "$response" | tail -1)
    local response_body
    response_body=$(printf '%s' "$response" | sed '$d')

    case "$http_status" in
        200|201)
            local result_status
            result_status=$(printf '%s' "$response_body" | jq -r '.result // "unknown"' 2>/dev/null) || result_status="unknown"
            printf '{"status":"success","result":"%s","doc_id":"%s","http_status":%s,"errors":%s}' \
                "$result_status" "$doc_id" "$http_status" "$errors_json"
            return 0
            ;;
        401|403)
            errors_json=$(printf '%s' "$errors_json" | jq --arg s "$http_status" '. + ["Authentication failed (HTTP " + $s + ")"]')
            ;;
        *)
            errors_json=$(printf '%s' "$errors_json" | jq --arg s "$http_status" --arg b "$response_body" \
                '. + ["Elasticsearch push failed (HTTP " + $s + "): " + $b]')
            ;;
    esac

    # Fallback: write to local file with restrictive permissions
    if [ -n "$fallback_dir" ]; then
        # Validate fallback dir is under temp path
        case "$fallback_dir" in
            /tmp/system-audit-*)
                local fallback_file="${fallback_dir}/audit-fallback-$(date +%Y%m%dT%H%M%S).json"
                ( umask 077; printf '%s' "$json_payload" > "$fallback_file" )
                errors_json=$(printf '%s' "$errors_json" | jq --arg f "$fallback_file" '. + ["Payload written to fallback file: " + $f]')
                ;;
            *)
                errors_json=$(printf '%s' "$errors_json" | jq '. + ["Refusing to write fallback to non-temp path"]')
                ;;
        esac
    fi

    printf '{"status":"error","doc_id":"%s","http_status":%s,"errors":%s}' \
        "$doc_id" "${http_status:-0}" "$errors_json"
    return 1
}
