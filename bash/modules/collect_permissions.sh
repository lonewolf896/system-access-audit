# collect_permissions.sh — Sensitive file/directory permissions collection
# Sourced by system-audit.sh; do not execute directly.
# Exposes: collect_permissions

collect_permissions() {
    local errors_json="[]"
    local permissions_json="[]"

    # List of sensitive paths to check
    local sensitive_paths=(
        "/etc/shadow"
        "/etc/gshadow"
        "/etc/passwd"
        "/etc/group"
        "/etc/sudoers"
        "/etc/sudoers.d"
        "/etc/ssh/sshd_config"
        "/etc/ssh"
        "/etc/pam.d"
        "/etc/security"
        "/etc/crontab"
        "/etc/cron.d"
        "/var/spool/cron"
        "/root"
        "/root/.ssh"
        "/etc/ssl/private"
        "/etc/polkit-1"
        "/boot/grub"
        "/boot/grub2"
        "/usr/bin/sudo"
        "/usr/bin/su"
        "/usr/bin/passwd"
        "/usr/bin/crontab"
        "/usr/bin/at"
    )

    for filepath in "${sensitive_paths[@]}"; do
        if [ ! -e "$filepath" ]; then
            continue
        fi

        local stat_output
        stat_output=$(stat -c '%a %U %G %F' "$filepath" 2>/dev/null) || {
            errors_json=$(printf '%s' "$errors_json" | jq --arg f "$filepath" '. + ["Cannot stat: " + $f]')
            continue
        }

        local perms owner group filetype
        read -r perms owner group filetype <<< "$stat_output"

        # Check for world-readable/writable on sensitive files
        local perm_int=$((8#$perms))
        local world_readable=false
        local world_writable=false
        if [ $((perm_int & 4)) -ne 0 ]; then world_readable=true; fi
        if [ $((perm_int & 2)) -ne 0 ]; then world_writable=true; fi

        local perm_obj
        perm_obj=$(jq -n \
            --arg path "$filepath" \
            --arg permissions "$perms" \
            --arg owner "$owner" \
            --arg group "$group" \
            --arg type "$filetype" \
            --argjson world_readable "$world_readable" \
            --argjson world_writable "$world_writable" \
            '{
                path: $path,
                permissions: $permissions,
                owner: $owner,
                group: $group,
                type: $type,
                world_readable: $world_readable,
                world_writable: $world_writable
            }')

        permissions_json=$(printf '%s' "$permissions_json" | jq --argjson obj "$perm_obj" '. + [$obj]')
    done

    printf '%s' "{\"permissions\":$permissions_json,\"errors\":$errors_json}"
}
