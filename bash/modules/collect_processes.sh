# collect_processes.sh — Running process collection
# Sourced by system-audit.sh; do not execute directly.
# Exposes: collect_processes

collect_processes() {
    local errors_json="[]"
    local processes_json="[]"

    if ! command -v ps >/dev/null 2>&1; then
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["ps not available — cannot enumerate processes"]')
        printf '%s' "{\"processes\":$processes_json,\"errors\":$errors_json}"
        return 0
    fi

    # Get processes with key fields — use null-delimited where possible
    local ps_data
    ps_data=$(ps -eo pid,ppid,user,uid,tty,stat,start,comm,args --no-headers 2>/dev/null) || {
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["Failed to enumerate processes"]')
        printf '%s' "{\"processes\":$processes_json,\"errors\":$errors_json}"
        return 0
    }

    while read -r pid ppid user uid tty stat start comm args; do
        [ -z "$pid" ] && continue

        # Read cgroup info from /proc if available
        local cgroup=""
        if [ -r "/proc/${pid}/cgroup" ]; then
            cgroup=$(cat "/proc/${pid}/cgroup" 2>/dev/null | head -5 | tr '\n' '; ') || true
        fi

        # Read namespace info from /proc
        local ns_info="{}"
        if [ -d "/proc/${pid}/ns" ]; then
            ns_info=$(jq -n '{}')
            local ns_type
            for ns_type in mnt pid net ipc uts user; do
                if [ -L "/proc/${pid}/ns/${ns_type}" ]; then
                    local ns_id
                    ns_id=$(readlink "/proc/${pid}/ns/${ns_type}" 2>/dev/null) || true
                    if [ -n "$ns_id" ]; then
                        ns_info=$(printf '%s' "$ns_info" | jq --arg k "$ns_type" --arg v "$ns_id" '. + {($k): $v}')
                    fi
                fi
            done
        fi

        local proc_obj
        proc_obj=$(jq -n \
            --argjson pid "$pid" \
            --argjson ppid "$ppid" \
            --arg user "$user" \
            --argjson uid "$uid" \
            --arg tty "$tty" \
            --arg stat "$stat" \
            --arg start_time "$start" \
            --arg command "$comm" \
            --arg command_line "$args" \
            --arg cgroup "$cgroup" \
            --argjson namespaces "$ns_info" \
            '{
                pid: $pid,
                ppid: $ppid,
                user: $user,
                uid: $uid,
                tty: (if $tty == "?" then null else $tty end),
                stat: $stat,
                start_time: $start_time,
                command: $command,
                command_line: $command_line,
                cgroup: (if $cgroup == "" then null else $cgroup end),
                namespaces: $namespaces
            }')

        processes_json=$(printf '%s' "$processes_json" | jq --argjson obj "$proc_obj" '. + [$obj]')

    done <<< "$ps_data"

    printf '%s' "{\"processes\":$processes_json,\"errors\":$errors_json}"
}
