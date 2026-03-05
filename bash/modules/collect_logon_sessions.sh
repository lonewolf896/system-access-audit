# collect_logon_sessions.sh — Active and recent logon session collection
# Sourced by system-audit.sh; do not execute directly.
# Exposes: collect_logon_sessions

collect_logon_sessions() {
    local errors_json="[]"
    local sessions_json="[]"

    # --- Active sessions from 'who' ---
    if command -v who >/dev/null 2>&1; then
        local who_output
        who_output=$(who 2>/dev/null) || true

        if [ -n "$who_output" ]; then
            while IFS= read -r line; do
                [ -z "$line" ] && continue
                local user tty login_date login_time from_host
                user=$(printf '%s' "$line" | awk '{print $1}')
                tty=$(printf '%s' "$line" | awk '{print $2}')
                login_date=$(printf '%s' "$line" | awk '{print $3}')
                login_time=$(printf '%s' "$line" | awk '{print $4}')
                from_host=$(printf '%s' "$line" | awk '{print $5}' | tr -d '()')

                local session_obj
                session_obj=$(jq -n \
                    --arg user "$user" \
                    --arg tty "$tty" \
                    --arg login_time "${login_date} ${login_time}" \
                    --arg remote_host "$from_host" \
                    --arg status "active" \
                    '{
                        user: $user,
                        tty: $tty,
                        login_time: $login_time,
                        remote_host: (if $remote_host == "" then null else $remote_host end),
                        status: $status
                    }')
                sessions_json=$(printf '%s' "$sessions_json" | jq --argjson obj "$session_obj" '. + [$obj]')
            done <<< "$who_output"
        fi
    else
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["who not available — cannot list active sessions"]')
    fi

    # --- Idle time and details from 'w' ---
    local w_data="[]"
    if command -v w >/dev/null 2>&1; then
        local w_output
        w_output=$(w -h 2>/dev/null) || true

        if [ -n "$w_output" ]; then
            while IFS= read -r line; do
                [ -z "$line" ] && continue
                local w_user w_tty w_from w_idle w_what
                w_user=$(printf '%s' "$line" | awk '{print $1}')
                w_tty=$(printf '%s' "$line" | awk '{print $2}')
                w_from=$(printf '%s' "$line" | awk '{print $3}')
                w_idle=$(printf '%s' "$line" | awk '{print $5}')
                w_what=$(printf '%s' "$line" | awk '{for(i=8;i<=NF;i++) printf "%s ", $i; print ""}' | sed 's/ *$//')

                local w_obj
                w_obj=$(jq -n \
                    --arg user "$w_user" \
                    --arg tty "$w_tty" \
                    --arg remote_host "$w_from" \
                    --arg idle "$w_idle" \
                    --arg current_process "$w_what" \
                    '{user: $user, tty: $tty, remote_host: $remote_host, idle: $idle, current_process: $current_process}')
                w_data=$(printf '%s' "$w_data" | jq --argjson obj "$w_obj" '. + [$obj]')
            done <<< "$w_output"
        fi
    fi

    # --- Recent logins from 'last' ---
    local recent_logins="[]"
    if command -v last >/dev/null 2>&1; then
        local last_output
        # Get last 50 entries to avoid excessive output
        last_output=$(last -n 50 2>/dev/null) || true

        if [ -n "$last_output" ]; then
            while IFS= read -r line; do
                [ -z "$line" ] && continue
                # Skip empty lines and the summary line ("wtmp begins...")
                case "$line" in
                    ''|wtmp*|'') continue ;;
                esac
                local l_user l_tty l_host l_rest
                l_user=$(printf '%s' "$line" | awk '{print $1}')
                l_tty=$(printf '%s' "$line" | awk '{print $2}')
                l_host=$(printf '%s' "$line" | awk '{print $3}')
                l_rest=$(printf '%s' "$line" | awk '{$1=$2=$3=""; sub(/^[[:space:]]+/, ""); print}')

                local l_obj
                l_obj=$(jq -n \
                    --arg user "$l_user" \
                    --arg tty "$l_tty" \
                    --arg host "$l_host" \
                    --arg details "$l_rest" \
                    '{user: $user, tty: $tty, host: $host, details: $details}')
                recent_logins=$(printf '%s' "$recent_logins" | jq --argjson obj "$l_obj" '. + [$obj]')
            done <<< "$last_output"
        fi
    else
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["last not available — cannot list recent logins"]')
    fi

    local result
    result=$(jq -n \
        --argjson active_sessions "$sessions_json" \
        --argjson session_details "$w_data" \
        --argjson recent_logins "$recent_logins" \
        '{
            logon_sessions: {
                active_sessions: $active_sessions,
                session_details: $session_details,
                recent_logins: $recent_logins
            }
        }')

    printf '%s' "$result" | jq --argjson errors "$errors_json" '. + {errors: $errors}'
}
