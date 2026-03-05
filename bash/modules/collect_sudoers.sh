# collect_sudoers.sh — Sudoers configuration collection
# Sourced by system-audit.sh; do not execute directly.
# Exposes: collect_sudoers

collect_sudoers() {
    local errors_json="[]"
    local rules_json="[]"
    local defaults_json="[]"
    local aliases_json="[]"
    local included_files="[]"

    # Check if we can read sudoers
    if [ ! -r /etc/sudoers ]; then
        errors_json=$(printf '%s' "$errors_json" | jq '. + ["Cannot read /etc/sudoers (requires root)"]')
        printf '%s' "{\"sudoers\":{\"rules\":$rules_json,\"defaults\":$defaults_json,\"aliases\":$aliases_json,\"included_files\":$included_files},\"errors\":$errors_json}"
        return 0
    fi

    # Validate sudoers syntax first
    if command -v visudo >/dev/null 2>&1; then
        local visudo_result
        visudo_result=$(visudo -c 2>&1) || {
            errors_json=$(printf '%s' "$errors_json" | jq --arg msg "sudoers syntax check failed: $visudo_result" '. + [$msg]')
        }
    fi

    # Parse main sudoers and all included files
    _parse_sudoers_file() {
        local filepath="$1"
        if [ ! -r "$filepath" ]; then
            errors_json=$(printf '%s' "$errors_json" | jq --arg msg "Cannot read included sudoers file: $filepath" '. + [$msg]')
            return 0
        fi

        included_files=$(printf '%s' "$included_files" | jq --arg f "$filepath" '. + [$f]')

        while IFS= read -r line; do
            # Skip empty lines and comments
            case "$line" in
                ''|'#'*) continue ;;
            esac

            # Handle @includedir / #includedir directives
            local inc_dir=""
            case "$line" in
                '@includedir '*)  inc_dir="${line#@includedir }" ;;
                '#includedir '*)  inc_dir="${line#\#includedir }" ;;
                '@include '*)     _parse_sudoers_file "${line#@include }" ;;
                '#include '*)     _parse_sudoers_file "${line#\#include }" ;;
            esac

            if [ -n "$inc_dir" ]; then
                # Trim whitespace
                inc_dir=$(printf '%s' "$inc_dir" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
                if [ -d "$inc_dir" ]; then
                    local f
                    for f in "$inc_dir"/*; do
                        [ -f "$f" ] || continue
                        # sudoers ignores files with . or ~ in the name
                        case "$(basename "$f")" in
                            *.*|*~) continue ;;
                        esac
                        _parse_sudoers_file "$f"
                    done
                fi
                continue
            fi

            # Parse Defaults
            case "$line" in
                Defaults*)
                    defaults_json=$(printf '%s' "$defaults_json" | jq --arg d "$line" --arg f "$filepath" '. + [{directive: $d, file: $f}]')
                    continue
                    ;;
            esac

            # Parse aliases (User_Alias, Runas_Alias, Host_Alias, Cmnd_Alias)
            case "$line" in
                User_Alias*|Runas_Alias*|Host_Alias*|Cmnd_Alias*)
                    aliases_json=$(printf '%s' "$aliases_json" | jq --arg a "$line" --arg f "$filepath" '. + [{alias: $a, file: $f}]')
                    continue
                    ;;
            esac

            # Everything else is a user/group rule
            # Format: user/group HOST = (RUNAS) COMMANDS
            local has_nopasswd=false
            if printf '%s' "$line" | grep -q "NOPASSWD"; then
                has_nopasswd=true
            fi

            rules_json=$(printf '%s' "$rules_json" | jq \
                --arg rule "$line" \
                --arg f "$filepath" \
                --argjson nopasswd "$has_nopasswd" \
                '. + [{rule: $rule, file: $f, nopasswd: $nopasswd}]')

        done < "$filepath"
    }

    _parse_sudoers_file "/etc/sudoers"

    printf '%s' "{\"sudoers\":{\"rules\":$rules_json,\"defaults\":$defaults_json,\"aliases\":$aliases_json,\"included_files\":$included_files},\"errors\":$errors_json}"
}
