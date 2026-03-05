# collect_file_capabilities.sh — File capabilities collection
# Sourced by system-audit.sh; do not execute directly.
# Exposes: collect_file_capabilities

collect_file_capabilities() {
    local errors_json="[]"
    local caps_json="[]"

    if ! command -v getcap >/dev/null 2>&1; then
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["getcap not available — cannot enumerate file capabilities"]')
        printf '%s' "{\"file_capabilities\":$caps_json,\"errors\":$errors_json}"
        return 0
    fi

    # Recursively scan for files with capabilities
    local cap_output
    cap_output=$(getcap -r / 2>/dev/null) || true

    if [ -z "$cap_output" ]; then
        printf '%s' "{\"file_capabilities\":$caps_json,\"errors\":$errors_json}"
        return 0
    fi

    while IFS= read -r line; do
        [ -z "$line" ] && continue
        # getcap output format: "/path/to/file cap_net_bind_service=ep"
        # or: "/path/to/file = cap_net_bind_service+ep"
        local filepath capabilities
        # Split on last " = " or " " before capabilities
        filepath=$(printf '%s' "$line" | sed 's/ [=[:space:]]*cap_.*//; s/ $//')
        capabilities=$(printf '%s' "$line" | sed 's|^.* ||')

        [ -z "$filepath" ] && continue

        local owner="" group=""
        if command -v stat >/dev/null 2>&1; then
            local stat_out
            stat_out=$(stat -c '%U %G' "$filepath" 2>/dev/null) || true
            if [ -n "$stat_out" ]; then
                read -r owner group <<< "$stat_out"
            fi
        fi

        local cap_obj
        cap_obj=$(jq -n \
            --arg path "$filepath" \
            --arg capabilities "$capabilities" \
            --arg owner "$owner" \
            --arg group "$group" \
            '{
                path: $path,
                capabilities: $capabilities,
                owner: (if $owner == "" then null else $owner end),
                group: (if $group == "" then null else $group end)
            }')

        caps_json=$(printf '%s' "$caps_json" | jq --argjson obj "$cap_obj" '. + [$obj]')

    done <<< "$cap_output"

    printf '%s' "{\"file_capabilities\":$caps_json,\"errors\":$errors_json}"
}
