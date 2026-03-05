# send-syslog.sh — RFC 5424 syslog output
# Sourced by system-audit.sh; do not execute directly.
# Exposes: send_syslog, format_syslog_message

# PEN 0 for development/testing — replace with real IANA PEN in production
_SYSLOG_PEN="0"
_SYSLOG_APP_NAME="system-access-audit"
_SYSLOG_PRI="<38>"  # facility=4 (security-authorization), severity=6 (informational)

# Format a single RFC 5424 syslog message for an audit section.
# Args: $1=section_name, $2=json_payload, $3=module_version, $4=hostname, $5=seq (optional, for UDP splits)
format_syslog_message() {
    local section_name="$1"
    local json_payload="$2"
    local module_version="${3:-1.0.0}"
    local audit_hostname="${4:-$(hostname 2>/dev/null)}"
    local seq="${5:-}"

    local timestamp
    timestamp=$(date -u +%Y-%m-%dT%H:%M:%S.000Z 2>/dev/null) || timestamp=$(date +%Y-%m-%dT%H:%M:%SZ)

    local procid="$$"

    # Build structured data element
    local sd_element
    if [ -n "$seq" ]; then
        sd_element=$(printf '[audit@%s version="%s" section="%s" format="json" seq="%s"]' \
            "$_SYSLOG_PEN" "$module_version" "$section_name" "$seq")
    else
        sd_element=$(printf '[audit@%s version="%s" section="%s" format="json"]' \
            "$_SYSLOG_PEN" "$module_version" "$section_name")
    fi

    # UTF-8 BOM prefix for MSG per RFC 5424 §6.4
    local bom=$'\xEF\xBB\xBF'

    # Assemble: <PRI>VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP SD SP MSG
    printf '%s1 %s %s %s %s %s %s %s%s' \
        "$_SYSLOG_PRI" \
        "$timestamp" \
        "$audit_hostname" \
        "$_SYSLOG_APP_NAME" \
        "$procid" \
        "$section_name" \
        "$sd_element" \
        "$bom" \
        "$json_payload"
}

# Split a large JSON payload into chunks for UDP transport (max ~48KB to stay under 64KB with headers).
_split_for_udp() {
    local section_name="$1"
    local json_payload="$2"
    local module_version="$3"
    local audit_hostname="$4"
    local max_size=48000  # Conservative limit under 64KB

    local payload_size=${#json_payload}

    if [ "$payload_size" -le "$max_size" ]; then
        format_syslog_message "$section_name" "$json_payload" "$module_version" "$audit_hostname"
        printf '\n'
        return 0
    fi

    # Split: for arrays, split into sub-arrays; for objects, send as-is with sequence numbers
    local chunk_count=$(( (payload_size + max_size - 1) / max_size ))
    local seq=1
    local offset=0

    while [ "$offset" -lt "$payload_size" ]; do
        local chunk="${json_payload:$offset:$max_size}"
        format_syslog_message "$section_name" "$chunk" "$module_version" "$audit_hostname" "$seq"
        printf '\n'
        offset=$((offset + max_size))
        seq=$((seq + 1))
    done
}

# Send syslog messages for all audit sections.
# Args: $1=full_json, $2=syslog_target, $3=syslog_proto, $4=module_version
send_syslog() {
    local full_json="$1"
    local syslog_target="${2:-}"    # "host:port", "local", or empty (stdout)
    local syslog_proto="${3:-udp}"  # "udp" or "tcp"
    local module_version="${4:-1.0.0}"
    local errors_json="[]"

    local audit_hostname
    audit_hostname=$(printf '%s' "$full_json" | jq -r '.metadata.hostname // empty' 2>/dev/null) || \
    audit_hostname=$(hostname 2>/dev/null)

    # Get all top-level section names, metadata first
    local sections
    sections=$(printf '%s' "$full_json" | jq -r 'keys[]' 2>/dev/null) || {
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["Failed to parse JSON for syslog output"]')
        printf '{"status":"error","errors":%s}' "$errors_json"
        return 1
    }

    # Reorder: metadata first, then everything else
    local ordered_sections="metadata"
    local sec
    for sec in $sections; do
        [ "$sec" = "metadata" ] && continue
        ordered_sections="$ordered_sections $sec"
    done

    for section_name in $ordered_sections; do
        local section_json
        section_json=$(printf '%s' "$full_json" | jq -c ".${section_name}" 2>/dev/null) || continue
        [ "$section_json" = "null" ] && continue

        if [ -z "$syslog_target" ]; then
            # Stdout mode: one message per line
            format_syslog_message "$section_name" "$section_json" "$module_version" "$audit_hostname"
            printf '\n'

        elif [ "$syslog_target" = "local" ]; then
            # Local syslog via logger
            if command -v logger >/dev/null 2>&1; then
                local msg
                msg=$(format_syslog_message "$section_name" "$section_json" "$module_version" "$audit_hostname")
                logger -p auth.info -t "$_SYSLOG_APP_NAME" "$msg" 2>/dev/null || {
                    errors_json=$(printf '%s' "$errors_json" | jq --arg s "$section_name" '. + ["Failed to send section " + $s + " to local syslog"]')
                }
            else
                errors_json=$(printf '%s' "$errors_json" | jq '. + ["logger command not available for local syslog"]')
                # Fallback to stdout
                format_syslog_message "$section_name" "$section_json" "$module_version" "$audit_hostname"
                printf '\n'
            fi

        else
            # Remote target: host:port
            local target_host target_port
            target_host=$(printf '%s' "$syslog_target" | cut -d: -f1)
            target_port=$(printf '%s' "$syslog_target" | cut -d: -f2)

            if [ "$syslog_proto" = "tcp" ]; then
                _send_tcp "$section_name" "$section_json" "$module_version" "$audit_hostname" "$target_host" "$target_port"
            else
                _send_udp "$section_name" "$section_json" "$module_version" "$audit_hostname" "$target_host" "$target_port"
            fi

            local send_status=$?
            if [ "$send_status" -ne 0 ]; then
                errors_json=$(printf '%s' "$errors_json" | jq --arg s "$section_name" --arg t "$syslog_target" \
                    '. + ["Failed to send section " + $s + " to " + $t]')
            fi
        fi
    done

    if [ "$(printf '%s' "$errors_json" | jq 'length')" -gt 0 ]; then
        printf '{"status":"partial","errors":%s}' "$errors_json" >&2
        return 1
    fi

    printf '{"status":"success","errors":[]}' >&2
    return 0
}

# Send via TCP (RFC 6587 octet-counting framing).
_send_tcp() {
    local section_name="$1"
    local section_json="$2"
    local module_version="$3"
    local audit_hostname="$4"
    local host="$5"
    local port="$6"

    local msg
    msg=$(format_syslog_message "$section_name" "$section_json" "$module_version" "$audit_hostname")
    local msg_len=${#msg}

    # RFC 6587 octet-counting: MSG_LEN SP MSG
    local framed_msg="${msg_len} ${msg}"

    if command -v ncat >/dev/null 2>&1; then
        printf '%s' "$framed_msg" | ncat "$host" "$port" 2>/dev/null
        return $?
    elif command -v nc >/dev/null 2>&1; then
        printf '%s' "$framed_msg" | nc -w 5 "$host" "$port" 2>/dev/null
        return $?
    fi

    return 1
}

# Send via UDP with size-aware splitting.
_send_udp() {
    local section_name="$1"
    local section_json="$2"
    local module_version="$3"
    local audit_hostname="$4"
    local host="$5"
    local port="$6"

    local full_msg
    full_msg=$(format_syslog_message "$section_name" "$section_json" "$module_version" "$audit_hostname")

    if [ "${#full_msg}" -gt 48000 ]; then
        # Need to split
        local messages
        messages=$(_split_for_udp "$section_name" "$section_json" "$module_version" "$audit_hostname")
        while IFS= read -r msg_line; do
            [ -z "$msg_line" ] && continue
            _send_udp_datagram "$host" "$port" "$msg_line" || return 1
        done <<< "$messages"
    else
        _send_udp_datagram "$host" "$port" "$full_msg" || return 1
    fi

    return 0
}

_send_udp_datagram() {
    local host="$1"
    local port="$2"
    local msg="$3"

    if command -v ncat >/dev/null 2>&1; then
        printf '%s' "$msg" | ncat -u -w 1 "$host" "$port" 2>/dev/null
        return $?
    elif command -v nc >/dev/null 2>&1; then
        printf '%s' "$msg" | nc -u -w 1 "$host" "$port" 2>/dev/null
        return $?
    fi

    # Last-resort fallback: bash /dev/udp built-in
    if [ -n "${BASH_VERSION:-}" ]; then
        printf '%s' "$msg" > "/dev/udp/${host}/${port}" 2>/dev/null
        return $?
    fi

    return 1
}
