# collect_services.sh — Systemd service collection
# Sourced by system-audit.sh; do not execute directly.
# Exposes: collect_services

collect_services() {
    local errors_json="[]"
    local services_json="[]"

    if ! command -v systemctl >/dev/null 2>&1; then
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["systemctl not available — cannot enumerate services"]')
        printf '%s' "{\"services\":$services_json,\"errors\":$errors_json}"
        return 0
    fi

    # List all service units (active and inactive)
    local unit_list
    unit_list=$(systemctl list-units --type=service --all --no-pager --no-legend 2>/dev/null) || {
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["Failed to list systemd service units"]')
        printf '%s' "{\"services\":$services_json,\"errors\":$errors_json}"
        return 0
    }

    while read -r unit _load active sub _description; do
        [ -z "$unit" ] && continue
        # Strip .service suffix for cleaner names
        local unit_name="$unit"

        # Get detailed properties
        local props
        props=$(systemctl show "$unit_name" --no-pager 2>/dev/null \
            --property=User,Group,ExecStart,MainPID,ActiveState,SubState,UnitFileState,Type,Restart,CapabilityBoundingSet,AmbientCapabilities,ProtectSystem,ProtectHome,NoNewPrivileges,PrivateTmp,ReadOnlyPaths,MemoryDenyWriteExecute,RestrictNamespaces,RestrictSUIDSGID) || true

        _get_prop() {
            printf '%s\n' "$props" | grep "^${1}=" | head -1 | cut -d= -f2-
        }

        local svc_user
        svc_user=$(_get_prop "User")
        [ -z "$svc_user" ] && svc_user="root"
        local svc_group
        svc_group=$(_get_prop "Group")
        local main_pid
        main_pid=$(_get_prop "MainPID")
        local active_state
        active_state=$(_get_prop "ActiveState")
        local sub_state
        sub_state=$(_get_prop "SubState")
        local unit_file_state
        unit_file_state=$(_get_prop "UnitFileState")
        local exec_start
        exec_start=$(_get_prop "ExecStart")
        local protect_system
        protect_system=$(_get_prop "ProtectSystem")
        local protect_home
        protect_home=$(_get_prop "ProtectHome")
        local no_new_privs
        no_new_privs=$(_get_prop "NoNewPrivileges")
        local private_tmp
        private_tmp=$(_get_prop "PrivateTmp")
        local cap_bounding
        cap_bounding=$(_get_prop "CapabilityBoundingSet")
        local mem_deny_write
        mem_deny_write=$(_get_prop "MemoryDenyWriteExecute")
        local restrict_ns
        restrict_ns=$(_get_prop "RestrictNamespaces")
        local restrict_suid
        restrict_suid=$(_get_prop "RestrictSUIDSGID")

        local svc_obj
        svc_obj=$(jq -n \
            --arg unit "$unit_name" \
            --arg user "$svc_user" \
            --arg group "$svc_group" \
            --arg active_state "$active_state" \
            --arg sub_state "$sub_state" \
            --arg unit_file_state "$unit_file_state" \
            --arg main_pid "$main_pid" \
            --arg exec_start "$exec_start" \
            --arg protect_system "$protect_system" \
            --arg protect_home "$protect_home" \
            --arg no_new_privileges "$no_new_privs" \
            --arg private_tmp "$private_tmp" \
            --arg capability_bounding_set "$cap_bounding" \
            --arg memory_deny_write_execute "$mem_deny_write" \
            --arg restrict_namespaces "$restrict_ns" \
            --arg restrict_suid_sgid "$restrict_suid" \
            '{
                unit: $unit,
                user: $user,
                group: (if $group == "" then null else $group end),
                active_state: $active_state,
                sub_state: $sub_state,
                unit_file_state: $unit_file_state,
                main_pid: (if $main_pid == "0" or $main_pid == "" then null else ($main_pid | tonumber) end),
                exec_start: (if $exec_start == "" then null else $exec_start end),
                security_settings: {
                    protect_system: (if $protect_system == "" then null else $protect_system end),
                    protect_home: (if $protect_home == "" then null else $protect_home end),
                    no_new_privileges: (if $no_new_privileges == "yes" then true elif $no_new_privileges == "no" then false else null end),
                    private_tmp: (if $private_tmp == "yes" then true elif $private_tmp == "no" then false else null end),
                    capability_bounding_set: (if $capability_bounding_set == "" then null else $capability_bounding_set end),
                    memory_deny_write_execute: (if $memory_deny_write_execute == "yes" then true elif $memory_deny_write_execute == "no" then false else null end),
                    restrict_namespaces: (if $restrict_namespaces == "yes" then true elif $restrict_namespaces == "no" then false else null end),
                    restrict_suid_sgid: (if $restrict_suid_sgid == "yes" then true elif $restrict_suid_sgid == "no" then false else null end)
                }
            }')

        services_json=$(printf '%s' "$services_json" | jq --argjson obj "$svc_obj" '. + [$obj]')

    done <<< "$unit_list"

    printf '%s' "{\"services\":$services_json,\"errors\":$errors_json}"
}
