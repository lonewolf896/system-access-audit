# collect_suid_sgid.sh — SUID/SGID binary collection
# Sourced by system-audit.sh; do not execute directly.
# Exposes: collect_suid_sgid

collect_suid_sgid() {
    local errors_json="[]"
    local suid_sgid_json="[]"

    if ! command -v find >/dev/null 2>&1; then
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["find not available — cannot scan for SUID/SGID binaries"]')
        printf '%s' "{\"suid_sgid\":$suid_sgid_json,\"errors\":$errors_json}"
        return 0
    fi

    # Find all SUID and SGID files — read-only find with no -delete or -exec rm
    # Exclude /proc and /sys to avoid noise
    local find_output
    find_output=$(find / -path /proc -prune -o -path /sys -prune -o \
        \( -perm -4000 -o -perm -2000 \) -type f -print 2>/dev/null) || true

    if [ -z "$find_output" ]; then
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["No SUID/SGID binaries found or insufficient permissions to scan"]')
        printf '%s' "{\"suid_sgid\":$suid_sgid_json,\"errors\":$errors_json}"
        return 0
    fi

    while IFS= read -r filepath; do
        [ -z "$filepath" ] && continue

        # Get file details with stat
        local stat_output
        stat_output=$(stat -c '%a %U %G %s %Y' "$filepath" 2>/dev/null) || {
            errors_json=$(printf '%s' "$errors_json" | jq --arg f "$filepath" '. + ["Cannot stat: " + $f]')
            continue
        }

        local perms owner group size mtime
        read -r perms owner group size mtime <<< "$stat_output"

        # Determine if SUID, SGID, or both
        # Octal 4000 (SUID) = decimal 2048, Octal 2000 (SGID) = decimal 1024
        local suid=false sgid=false
        local perm_int=$((8#$perms))
        if [ $((perm_int & 2048)) -ne 0 ]; then suid=true; fi
        if [ $((perm_int & 1024)) -ne 0 ]; then sgid=true; fi

        local mtime_iso
        mtime_iso=$(date -d "@${mtime}" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null) || \
        mtime_iso=$(date -r "$mtime" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null) || \
        mtime_iso="$mtime"

        local entry_obj
        entry_obj=$(jq -n \
            --arg path "$filepath" \
            --arg permissions "$perms" \
            --arg owner "$owner" \
            --arg group "$group" \
            --argjson size "$size" \
            --arg modified "$mtime_iso" \
            --argjson suid "$suid" \
            --argjson sgid "$sgid" \
            '{
                path: $path,
                permissions: $permissions,
                owner: $owner,
                group: $group,
                size: $size,
                modified: $modified,
                suid: $suid,
                sgid: $sgid
            }')

        suid_sgid_json=$(printf '%s' "$suid_sgid_json" | jq --argjson obj "$entry_obj" '. + [$obj]')

    done <<< "$find_output"

    printf '%s' "{\"suid_sgid\":$suid_sgid_json,\"errors\":$errors_json}"
}
