# collect_pam_config.sh — PAM configuration collection
# Sourced by system-audit.sh; do not execute directly.
# Exposes: collect_pam_config

collect_pam_config() {
    local errors_json="[]"
    local pam_services="[]"
    local notable_settings="[]"

    local pam_dir="/etc/pam.d"
    if [ ! -d "$pam_dir" ]; then
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["/etc/pam.d does not exist"]')
        printf '%s' "{\"pam_config\":{\"services\":$pam_services,\"notable_settings\":$notable_settings},\"errors\":$errors_json}"
        return 0
    fi

    if [ ! -r "$pam_dir" ]; then
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["Cannot read /etc/pam.d (requires root)"]')
        printf '%s' "{\"pam_config\":{\"services\":$pam_services,\"notable_settings\":$notable_settings},\"errors\":$errors_json}"
        return 0
    fi

    # Enumerate PAM service files
    local pam_file
    for pam_file in "$pam_dir"/*; do
        [ -f "$pam_file" ] || continue
        [ -r "$pam_file" ] || {
            errors_json=$(printf '%s' "$errors_json" | jq --arg f "$pam_file" '. + ["Cannot read " + $f]')
            continue
        }

        local service_name
        service_name=$(basename "$pam_file")
        local modules="[]"

        while IFS= read -r line; do
            # Skip comments and empty lines
            case "$line" in
                ''|'#'*) continue ;;
            esac

            # Parse: type control module-path [module-arguments]
            local pam_type control module args
            pam_type=$(printf '%s' "$line" | awk '{print $1}')
            control=$(printf '%s' "$line" | awk '{print $2}')
            module=$(printf '%s' "$line" | awk '{print $3}')
            args=$(printf '%s' "$line" | awk '{$1=$2=$3=""; sub(/^[[:space:]]+/, ""); print}')

            # Strip path prefix from module name
            local module_name
            module_name=$(basename "$module" 2>/dev/null) || module_name="$module"

            local mod_obj
            mod_obj=$(jq -n \
                --arg type "$pam_type" \
                --arg control "$control" \
                --arg module "$module_name" \
                --arg arguments "$args" \
                '{type: $type, control: $control, module: $module, arguments: (if $arguments == "" then null else $arguments end)}')

            modules=$(printf '%s' "$modules" | jq --argjson obj "$mod_obj" '. + [$obj]')

            # Flag notable/security-relevant modules
            case "$module_name" in
                pam_wheel.so)
                    notable_settings=$(printf '%s' "$notable_settings" | jq --arg s "$service_name" --arg l "$line" \
                        '. + [{service: $s, setting: "pam_wheel", detail: $l}]')
                    ;;
                pam_limits.so)
                    notable_settings=$(printf '%s' "$notable_settings" | jq --arg s "$service_name" --arg l "$line" \
                        '. + [{service: $s, setting: "pam_limits", detail: $l}]')
                    ;;
                pam_succeed_if.so|pam_access.so)
                    notable_settings=$(printf '%s' "$notable_settings" | jq --arg s "$service_name" --arg m "$module_name" --arg l "$line" \
                        '. + [{service: $s, setting: $m, detail: $l}]')
                    ;;
                pam_tally2.so|pam_faillock.so)
                    notable_settings=$(printf '%s' "$notable_settings" | jq --arg s "$service_name" --arg m "$module_name" --arg l "$line" \
                        '. + [{service: $s, setting: $m, detail: $l}]')
                    ;;
            esac

        done < "$pam_file"

        local svc_obj
        svc_obj=$(jq -n --arg name "$service_name" --argjson modules "$modules" '{name: $name, modules: $modules}')
        pam_services=$(printf '%s' "$pam_services" | jq --argjson obj "$svc_obj" '. + [$obj]')

    done

    printf '%s' "{\"pam_config\":{\"services\":$pam_services,\"notable_settings\":$notable_settings},\"errors\":$errors_json}"
}
