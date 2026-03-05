# collect_ssh_config.sh — SSH configuration collection
# Sourced by system-audit.sh; do not execute directly.
# Exposes: collect_ssh_config

collect_ssh_config() {
    local errors_json="[]"
    local sshd_settings="{}"
    local authorized_keys_json="[]"

    # --- sshd_config ---
    local sshd_config="/etc/ssh/sshd_config"
    if [ -r "$sshd_config" ]; then
        # Extract security-relevant settings
        local permit_root password_auth pubkey_auth allow_users allow_groups
        local deny_users deny_groups max_auth_tries permit_empty x11_forwarding
        local protocol max_sessions login_grace

        permit_root=$(grep -i "^PermitRootLogin" "$sshd_config" 2>/dev/null | tail -1 | awk '{print $2}') || true
        password_auth=$(grep -i "^PasswordAuthentication" "$sshd_config" 2>/dev/null | tail -1 | awk '{print $2}') || true
        pubkey_auth=$(grep -i "^PubkeyAuthentication" "$sshd_config" 2>/dev/null | tail -1 | awk '{print $2}') || true
        allow_users=$(grep -i "^AllowUsers" "$sshd_config" 2>/dev/null | tail -1 | cut -d' ' -f2-) || true
        allow_groups=$(grep -i "^AllowGroups" "$sshd_config" 2>/dev/null | tail -1 | cut -d' ' -f2-) || true
        deny_users=$(grep -i "^DenyUsers" "$sshd_config" 2>/dev/null | tail -1 | cut -d' ' -f2-) || true
        deny_groups=$(grep -i "^DenyGroups" "$sshd_config" 2>/dev/null | tail -1 | cut -d' ' -f2-) || true
        max_auth_tries=$(grep -i "^MaxAuthTries" "$sshd_config" 2>/dev/null | tail -1 | awk '{print $2}') || true
        permit_empty=$(grep -i "^PermitEmptyPasswords" "$sshd_config" 2>/dev/null | tail -1 | awk '{print $2}') || true
        x11_forwarding=$(grep -i "^X11Forwarding" "$sshd_config" 2>/dev/null | tail -1 | awk '{print $2}') || true
        max_sessions=$(grep -i "^MaxSessions" "$sshd_config" 2>/dev/null | tail -1 | awk '{print $2}') || true
        login_grace=$(grep -i "^LoginGraceTime" "$sshd_config" 2>/dev/null | tail -1 | awk '{print $2}') || true

        sshd_settings=$(jq -n \
            --arg permit_root_login "$permit_root" \
            --arg password_authentication "$password_auth" \
            --arg pubkey_authentication "$pubkey_auth" \
            --arg allow_users "$allow_users" \
            --arg allow_groups "$allow_groups" \
            --arg deny_users "$deny_users" \
            --arg deny_groups "$deny_groups" \
            --arg max_auth_tries "$max_auth_tries" \
            --arg permit_empty_passwords "$permit_empty" \
            --arg x11_forwarding "$x11_forwarding" \
            --arg max_sessions "$max_sessions" \
            --arg login_grace_time "$login_grace" \
            '{
                permit_root_login: (if $permit_root_login == "" then null else $permit_root_login end),
                password_authentication: (if $password_authentication == "" then null else $password_authentication end),
                pubkey_authentication: (if $pubkey_authentication == "" then null else $pubkey_authentication end),
                allow_users: (if $allow_users == "" then null else ($allow_users | split(" ")) end),
                allow_groups: (if $allow_groups == "" then null else ($allow_groups | split(" ")) end),
                deny_users: (if $deny_users == "" then null else ($deny_users | split(" ")) end),
                deny_groups: (if $deny_groups == "" then null else ($deny_groups | split(" ")) end),
                max_auth_tries: (if $max_auth_tries == "" then null else ($max_auth_tries | tonumber) end),
                permit_empty_passwords: (if $permit_empty_passwords == "" then null else $permit_empty_passwords end),
                x11_forwarding: (if $x11_forwarding == "" then null else $x11_forwarding end),
                max_sessions: (if $max_sessions == "" then null else ($max_sessions | tonumber) end),
                login_grace_time: (if $login_grace_time == "" then null else $login_grace_time end)
            }')
    else
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["Cannot read /etc/ssh/sshd_config"]')
    fi

    # --- Authorized keys per user ---
    local passwd_data
    passwd_data=$(getent passwd 2>/dev/null) || true

    if [ -n "$passwd_data" ]; then
        while IFS=: read -r username _pw _uid _gid _gecos homedir _shell; do
            [ -z "$homedir" ] && continue
            local auth_keys_file="${homedir}/.ssh/authorized_keys"
            if [ -r "$auth_keys_file" ]; then
                # Count keys and extract key types (never output the actual keys — credential safety)
                local key_count=0
                local key_types="[]"
                while IFS= read -r keyline; do
                    case "$keyline" in
                        ''|'#'*) continue ;;
                    esac
                    key_count=$((key_count + 1))
                    local ktype
                    ktype=$(printf '%s' "$keyline" | awk '{print $1}') || true
                    # Handle options prefix: if first field contains '=' or starts with known options
                    case "$ktype" in
                        ssh-*|ecdsa-*|sk-*)  ;; # valid key type
                        *) ktype=$(printf '%s' "$keyline" | awk '{print $2}') || true ;;
                    esac
                    key_types=$(printf '%s' "$key_types" | jq --arg t "$ktype" '. + [$t]')
                done < "$auth_keys_file"

                if [ "$key_count" -gt 0 ]; then
                    local ak_obj
                    ak_obj=$(jq -n \
                        --arg user "$username" \
                        --argjson key_count "$key_count" \
                        --argjson key_types "$key_types" \
                        '{user: $user, key_count: $key_count, key_types: $key_types}')
                    authorized_keys_json=$(printf '%s' "$authorized_keys_json" | jq --argjson obj "$ak_obj" '. + [$obj]')
                fi
            fi
        done <<< "$passwd_data"
    fi

    printf '%s' "{\"ssh_config\":{\"sshd_settings\":$sshd_settings,\"authorized_keys\":$authorized_keys_json},\"errors\":$errors_json}"
}
