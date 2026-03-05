# collect_network_listeners.sh — Network listener collection
# Sourced by system-audit.sh; do not execute directly.
# Exposes: collect_network_listeners

collect_network_listeners() {
    local errors_json="[]"
    local listeners_json="[]"

    if ! command -v ss >/dev/null 2>&1; then
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["ss not available — cannot enumerate network listeners"]')
        printf '%s' "{\"network_listeners\":$listeners_json,\"errors\":$errors_json}"
        return 0
    fi

    # List listening sockets with process info (-l = listening, -t = tcp, -u = udp, -n = numeric, -p = process)
    local ss_output
    ss_output=$(ss -tulnp 2>/dev/null) || {
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["Failed to enumerate network listeners (may need root for process info)"]')
        printf '%s' "{\"network_listeners\":$listeners_json,\"errors\":$errors_json}"
        return 0
    }

    # Skip header line
    local body
    body=$(printf '%s\n' "$ss_output" | tail -n +2) || true

    while IFS= read -r line; do
        [ -z "$line" ] && continue

        local proto state recv_q send_q local_addr peer_addr process_info
        proto=$(printf '%s' "$line" | awk '{print $1}')
        state=$(printf '%s' "$line" | awk '{print $2}')
        recv_q=$(printf '%s' "$line" | awk '{print $3}')
        send_q=$(printf '%s' "$line" | awk '{print $4}')
        local_addr=$(printf '%s' "$line" | awk '{print $5}')
        peer_addr=$(printf '%s' "$line" | awk '{print $6}')
        process_info=$(printf '%s' "$line" | awk '{print $7}')

        # Parse local address into host:port
        local addr port
        if printf '%s' "$local_addr" | grep -q '^\['; then
            # IPv6: [::]:port or [::1]:port
            addr=$(printf '%s' "$local_addr" | sed 's/\]:.*/]/' | tr -d '[]')
            port=$(printf '%s' "$local_addr" | sed 's/.*]://')
        else
            # IPv4 or *: addr:port
            addr=$(printf '%s' "$local_addr" | sed 's/:[^:]*$//')
            port=$(printf '%s' "$local_addr" | sed 's/.*://')
        fi

        # Parse process info: users:(("sshd",pid=1234,fd=3))
        local proc_name="" proc_pid="" proc_user=""
        if [ -n "$process_info" ] && [ "$process_info" != "-" ]; then
            # POSIX-portable extraction (no grep -P)
            proc_name=$(printf '%s' "$process_info" | awk -F'"' '{print $2}') || true
            proc_pid=$(printf '%s' "$process_info" | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2) || true
            # Get user from pid
            if [ -n "$proc_pid" ] && [ -r "/proc/${proc_pid}/status" ]; then
                local uid_line
                uid_line=$(grep '^Uid:' "/proc/${proc_pid}/status" 2>/dev/null) || true
                if [ -n "$uid_line" ]; then
                    local effective_uid
                    effective_uid=$(printf '%s' "$uid_line" | awk '{print $3}')
                    proc_user=$(getent passwd "$effective_uid" 2>/dev/null | cut -d: -f1) || true
                fi
            fi
        fi

        local listener_obj
        listener_obj=$(jq -n \
            --arg protocol "$proto" \
            --arg state "$state" \
            --arg address "$addr" \
            --arg port "$port" \
            --arg process_name "$proc_name" \
            --arg process_pid "$proc_pid" \
            --arg user "$proc_user" \
            '{
                protocol: $protocol,
                state: $state,
                address: $address,
                port: ($port | tonumber),
                process: {
                    name: (if $process_name == "" then null else $process_name end),
                    pid: (if $process_pid == "" then null else ($process_pid | tonumber) end),
                    user: (if $user == "" then null else $user end)
                }
            }')

        listeners_json=$(printf '%s' "$listeners_json" | jq --argjson obj "$listener_obj" '. + [$obj]')

    done <<< "$body"

    printf '%s' "{\"network_listeners\":$listeners_json,\"errors\":$errors_json}"
}
