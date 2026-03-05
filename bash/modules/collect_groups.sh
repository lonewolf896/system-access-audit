# collect_groups.sh — Local group collection
# Sourced by system-audit.sh; do not execute directly.
# Exposes: collect_groups

collect_groups() {
    local errors_json="[]"
    local groups_json="[]"

    if ! command -v getent >/dev/null 2>&1; then
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["getent not available — cannot enumerate groups"]')
        printf '%s' "{\"groups\":$groups_json,\"errors\":$errors_json}"
        return 0
    fi

    local group_data
    group_data=$(getent group 2>/dev/null) || {
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["Failed to read group database"]')
        printf '%s' "{\"groups\":$groups_json,\"errors\":$errors_json}"
        return 0
    }

    while IFS=: read -r groupname _password gid members; do
        # Parse comma-separated member list
        local member_list="[]"
        if [ -n "$members" ]; then
            member_list=$(printf '%s' "$members" | tr ',' '\n' | jq -R . | jq -s .)
        fi

        # Also find users whose primary GID matches this group
        local primary_members
        primary_members=$(getent passwd 2>/dev/null | awk -F: -v g="$gid" '$4 == g {print $1}' | jq -R . | jq -s .) || true
        if [ -z "$primary_members" ]; then
            primary_members="[]"
        fi

        local group_obj
        group_obj=$(jq -n \
            --arg name "$groupname" \
            --argjson gid "$gid" \
            --argjson members "$member_list" \
            --argjson primary_members "$primary_members" \
            '{
                name: $name,
                gid: $gid,
                members: $members,
                primary_members: $primary_members
            }')

        groups_json=$(printf '%s' "$groups_json" | jq --argjson obj "$group_obj" '. + [$obj]')

    done <<< "$group_data"

    printf '%s' "{\"groups\":$groups_json,\"errors\":$errors_json}"
}
