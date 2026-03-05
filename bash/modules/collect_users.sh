# collect_users.sh — Local user account collection
# Sourced by system-audit.sh; do not execute directly.
# Exposes: collect_users

collect_users() {
    local errors_json="[]"
    local users_json="[]"

    # Collect from /etc/passwd via getent (works with LDAP/NIS too)
    if ! command -v getent >/dev/null 2>&1; then
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["getent not available — cannot enumerate users"]')
        printf '%s' "{\"users\":$users_json,\"errors\":$errors_json}"
        return 0
    fi

    local passwd_data
    passwd_data=$(getent passwd 2>/dev/null) || {
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["Failed to read passwd database"]')
        printf '%s' "{\"users\":$users_json,\"errors\":$errors_json}"
        return 0
    }

    # Collect shadow info for password status (needs root)
    local shadow_data=""
    if [ -r /etc/shadow ]; then
        shadow_data=$(cat /etc/shadow 2>/dev/null) || true
    else
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["Cannot read /etc/shadow — password status unavailable (requires root)"]')
    fi

    # Collect last login info
    local lastlog_data=""
    if command -v lastlog >/dev/null 2>&1; then
        lastlog_data=$(lastlog 2>/dev/null) || true
    fi

    local user_entries="[]"

    while IFS=: read -r username _password uid gid gecos homedir shell; do
        # Password status from shadow
        local pw_status="unknown"
        local pw_last_changed=""
        local pw_expires=""
        if [ -n "$shadow_data" ]; then
            local shadow_line
            shadow_line=$(printf '%s\n' "$shadow_data" | grep "^${username}:" 2>/dev/null) || true
            if [ -n "$shadow_line" ]; then
                local shadow_pw
                shadow_pw=$(printf '%s' "$shadow_line" | cut -d: -f2)
                case "$shadow_pw" in
                    '!'*|'!') pw_status="locked" ;;
                    '*')      pw_status="no_password" ;;
                    '')       pw_status="empty" ;;
                    *)        pw_status="set" ;;
                esac

                local days_changed
                days_changed=$(printf '%s' "$shadow_line" | cut -d: -f3)
                if [ -n "$days_changed" ] && [ "$days_changed" != "" ]; then
                    # Convert days since epoch to ISO-8601
                    pw_last_changed=$(date -d "1970-01-01 + ${days_changed} days" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null) || \
                    pw_last_changed=$(date -r "$((days_changed * 86400))" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null) || \
                    pw_last_changed="epoch+${days_changed}d"
                fi

                local days_max
                days_max=$(printf '%s' "$shadow_line" | cut -d: -f5)
                if [ -n "$days_max" ] && [ "$days_max" != "" ] && [ "$days_max" != "99999" ] && [ -n "$days_changed" ]; then
                    local expire_days=$((days_changed + days_max))
                    pw_expires=$(date -d "1970-01-01 + ${expire_days} days" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null) || \
                    pw_expires=$(date -r "$((expire_days * 86400))" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null) || \
                    pw_expires="epoch+${expire_days}d"
                fi
            fi
        fi

        # Last login from lastlog
        local last_login="never"
        if [ -n "$lastlog_data" ]; then
            local login_line
            login_line=$(printf '%s\n' "$lastlog_data" | grep "^${username} " 2>/dev/null) || true
            if [ -n "$login_line" ] && ! printf '%s' "$login_line" | grep -q "Never logged in"; then
                last_login=$(printf '%s' "$login_line" | awk '{$1=""; sub(/^ +/, ""); print}')
            fi
        fi

        # Determine if this is a system/service account
        local is_service_account=false
        if [ "$uid" -lt 1000 ] 2>/dev/null || \
           printf '%s' "$shell" | grep -qE '(nologin|/false|/sync|/halt|/shutdown)$'; then
            is_service_account=true
        fi

        # Get group memberships
        local group_list="[]"
        if command -v id >/dev/null 2>&1; then
            local groups_str
            groups_str=$(id -Gn "$username" 2>/dev/null) || true
            if [ -n "$groups_str" ]; then
                group_list=$(printf '%s' "$groups_str" | tr ' ' '\n' | jq -R . | jq -s .)
            fi
        fi

        # Build user JSON object
        local user_obj
        user_obj=$(jq -n \
            --arg username "$username" \
            --argjson uid "$uid" \
            --argjson gid "$gid" \
            --arg gecos "$gecos" \
            --arg home_dir "$homedir" \
            --arg shell "$shell" \
            --arg password_status "$pw_status" \
            --arg password_last_changed "$pw_last_changed" \
            --arg password_expires "$pw_expires" \
            --arg last_login "$last_login" \
            --argjson is_service_account "$is_service_account" \
            --argjson groups "$group_list" \
            '{
                username: $username,
                uid: $uid,
                gid: $gid,
                gecos: $gecos,
                home_dir: $home_dir,
                shell: $shell,
                password_status: $password_status,
                password_last_changed: (if $password_last_changed == "" then null else $password_last_changed end),
                password_expires: (if $password_expires == "" then null else $password_expires end),
                last_login: $last_login,
                is_service_account: $is_service_account,
                groups: $groups
            }')

        user_entries=$(printf '%s' "$user_entries" | jq --argjson obj "$user_obj" '. + [$obj]')

    done <<< "$passwd_data"

    printf '%s' "{\"users\":$user_entries,\"errors\":$errors_json}"
}
