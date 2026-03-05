# collect_scheduled_tasks.sh — Cron jobs and systemd timers collection
# Sourced by system-audit.sh; do not execute directly.
# Exposes: collect_scheduled_tasks

collect_scheduled_tasks() {
    local errors_json="[]"
    local tasks_json="[]"

    # --- Per-user crontabs ---
    local users_list
    users_list=$(getent passwd 2>/dev/null | cut -d: -f1) || true

    if [ -n "$users_list" ]; then
        while read -r username; do
            [ -z "$username" ] && continue
            local user_crontab
            user_crontab=$(crontab -l -u "$username" 2>/dev/null) || continue
            # Skip if empty or only comments
            local real_entries
            real_entries=$(printf '%s\n' "$user_crontab" | grep -v '^[[:space:]]*#' | grep -v '^[[:space:]]*$') || true
            [ -z "$real_entries" ] && continue

            while IFS= read -r entry; do
                [ -z "$entry" ] && continue
                local task_obj
                task_obj=$(jq -n \
                    --arg type "crontab" \
                    --arg user "$username" \
                    --arg schedule_or_entry "$entry" \
                    --arg source "user_crontab" \
                    '{
                        type: $type,
                        user: $user,
                        entry: $schedule_or_entry,
                        source: $source
                    }')
                tasks_json=$(printf '%s' "$tasks_json" | jq --argjson obj "$task_obj" '. + [$obj]')
            done <<< "$real_entries"
        done <<< "$users_list"
    fi

    # --- System cron directories ---
    local cron_dir
    for cron_dir in /etc/crontab /etc/cron.d/*; do
        [ -f "$cron_dir" ] || continue
        [ -r "$cron_dir" ] || {
            errors_json=$(printf '%s' "$errors_json" | jq --arg f "$cron_dir" '. + ["Cannot read " + $f]')
            continue
        }
        local entries
        entries=$(grep -v '^[[:space:]]*#' "$cron_dir" 2>/dev/null | grep -v '^[[:space:]]*$' | grep -v '^[A-Z_]*=') || true
        [ -z "$entries" ] && continue

        while IFS= read -r entry; do
            [ -z "$entry" ] && continue
            local task_obj
            task_obj=$(jq -n \
                --arg type "system_cron" \
                --arg entry "$entry" \
                --arg source "$cron_dir" \
                '{
                    type: $type,
                    entry: $entry,
                    source: $source
                }')
            tasks_json=$(printf '%s' "$tasks_json" | jq --argjson obj "$task_obj" '. + [$obj]')
        done <<< "$entries"
    done

    # --- /etc/cron.{hourly,daily,weekly,monthly} scripts ---
    local period
    for period in hourly daily weekly monthly; do
        local period_dir="/etc/cron.${period}"
        if [ -d "$period_dir" ]; then
            local script
            for script in "$period_dir"/*; do
                [ -f "$script" ] || continue
                local task_obj
                task_obj=$(jq -n \
                    --arg type "cron_${period}" \
                    --arg entry "$(basename "$script")" \
                    --arg source "$period_dir" \
                    '{
                        type: $type,
                        entry: $entry,
                        source: $source
                    }')
                tasks_json=$(printf '%s' "$tasks_json" | jq --argjson obj "$task_obj" '. + [$obj]')
            done
        fi
    done

    # --- Anacron ---
    if [ -r /etc/anacrontab ]; then
        local anacron_entries
        anacron_entries=$(grep -v '^[[:space:]]*#' /etc/anacrontab 2>/dev/null | grep -v '^[[:space:]]*$' | grep -v '^[A-Z_]*=') || true
        if [ -n "$anacron_entries" ]; then
            while IFS= read -r entry; do
                [ -z "$entry" ] && continue
                local task_obj
                task_obj=$(jq -n \
                    --arg type "anacron" \
                    --arg entry "$entry" \
                    --arg source "/etc/anacrontab" \
                    '{type: $type, entry: $entry, source: $source}')
                tasks_json=$(printf '%s' "$tasks_json" | jq --argjson obj "$task_obj" '. + [$obj]')
            done <<< "$anacron_entries"
        fi
    fi

    # --- Systemd timers ---
    if command -v systemctl >/dev/null 2>&1; then
        local timer_list
        timer_list=$(systemctl list-timers --all --no-pager --no-legend 2>/dev/null) || true

        if [ -n "$timer_list" ]; then
            while read -r _next _left _last _passed unit activates _remaining; do
                [ -z "$unit" ] && continue
                local timer_user=""
                local timer_enabled=""
                timer_user=$(systemctl show "$unit" --property=User --no-pager 2>/dev/null | cut -d= -f2-) || true
                timer_enabled=$(systemctl show "$unit" --property=UnitFileState --no-pager 2>/dev/null | cut -d= -f2-) || true

                local task_obj
                task_obj=$(jq -n \
                    --arg type "systemd_timer" \
                    --arg unit "$unit" \
                    --arg activates "$activates" \
                    --arg user "$timer_user" \
                    --arg enabled "$timer_enabled" \
                    '{
                        type: $type,
                        unit: $unit,
                        activates: (if $activates == "" then null else $activates end),
                        user: (if $user == "" then "root" else $user end),
                        enabled: $enabled
                    }')
                tasks_json=$(printf '%s' "$tasks_json" | jq --argjson obj "$task_obj" '. + [$obj]')
            done <<< "$timer_list"
        fi
    fi

    printf '%s' "{\"scheduled_tasks\":$tasks_json,\"errors\":$errors_json}"
}
