#!/usr/bin/env bash
# system-audit.sh — Main entry point for Linux system access audit
# Produces a read-only, comprehensive audit of user accounts, service accounts,
# and process-level access. Results are emitted as JSON, text, or RFC 5424 syslog.

set -euo pipefail

readonly SCRIPT_VERSION="1.0.0"
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# --- Temp directory setup with validated cleanup ---
AUDIT_TEMP_DIR=""

_setup_temp() {
    AUDIT_TEMP_DIR=$(mktemp -d /tmp/system-audit-XXXXXX)
}

_cleanup_temp() {
    if [ -n "${AUDIT_TEMP_DIR:-}" ]; then
        # Validate path before deletion to prevent directory traversal
        case "$AUDIT_TEMP_DIR" in
            /tmp/system-audit-*)
                rm -rf "$AUDIT_TEMP_DIR"
                ;;
            *)
                printf 'WARNING: Refusing to delete suspicious temp path: %s\n' "$AUDIT_TEMP_DIR" >&2
                ;;
        esac
    fi
}

trap _cleanup_temp EXIT

# --- Source all modules ---
_source_modules() {
    local mod
    for mod in "${SCRIPT_DIR}/modules"/*.sh; do
        [ -f "$mod" ] || continue
        # shellcheck source=/dev/null
        . "$mod"
    done
    # Source transport modules
    if [ -f "${SCRIPT_DIR}/push-to-elastic.sh" ]; then
        . "${SCRIPT_DIR}/push-to-elastic.sh"
    fi
    if [ -f "${SCRIPT_DIR}/send-syslog.sh" ]; then
        . "${SCRIPT_DIR}/send-syslog.sh"
    fi
}

# --- Compute script_version_hash ---
# Composite SHA-256 of main entry point + all module files (sorted by filename, concatenated)
_compute_version_hash() {
    local hash_input=""
    local files=()

    # Main entry point first
    files+=("${SCRIPT_DIR}/system-audit.sh")

    # All module files sorted by filename
    local mod
    while IFS= read -r mod; do
        files+=("$mod")
    done < <(find "${SCRIPT_DIR}/modules" -name '*.sh' -type f 2>/dev/null | sort)

    # Transport modules
    [ -f "${SCRIPT_DIR}/push-to-elastic.sh" ] && files+=("${SCRIPT_DIR}/push-to-elastic.sh")
    [ -f "${SCRIPT_DIR}/send-syslog.sh" ] && files+=("${SCRIPT_DIR}/send-syslog.sh")

    # Concatenate and hash
    local f
    for f in "${files[@]}"; do
        [ -f "$f" ] && cat "$f"
    done | {
        if command -v sha256sum >/dev/null 2>&1; then
            sha256sum | cut -d' ' -f1
        elif command -v shasum >/dev/null 2>&1; then
            shasum -a 256 | cut -d' ' -f1
        else
            printf 'unavailable'
        fi
    }
}

# --- Integrity verification ---
_verify_integrity() {
    local checksums_file="${SCRIPT_DIR}/../checksums.sha256"
    if [ ! -f "$checksums_file" ]; then
        printf 'ERROR: checksums.sha256 not found at %s\n' "$checksums_file" >&2
        return 1
    fi

    # Verify GPG signature if .sig exists
    local sig_file="${checksums_file}.sig"
    if [ -f "$sig_file" ] && command -v gpg >/dev/null 2>&1; then
        if ! gpg --verify "$sig_file" "$checksums_file" 2>/dev/null; then
            printf 'ERROR: GPG signature verification failed for checksums.sha256\n' >&2
            return 1
        fi
        printf 'GPG signature verified.\n' >&2
    fi

    # Verify individual file checksums
    local base_dir="${SCRIPT_DIR}"
    local failures=0
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        case "$line" in '#'*) continue ;; esac

        local expected_hash filepath
        expected_hash=$(printf '%s' "$line" | awk '{print $1}')
        filepath=$(printf '%s' "$line" | awk '{print $2}')

        # Resolve relative to project root
        local full_path="${SCRIPT_DIR}/../${filepath}"
        if [ ! -f "$full_path" ]; then
            printf 'MISSING: %s\n' "$filepath" >&2
            failures=$((failures + 1))
            continue
        fi

        local actual_hash
        if command -v sha256sum >/dev/null 2>&1; then
            actual_hash=$(sha256sum "$full_path" | cut -d' ' -f1)
        elif command -v shasum >/dev/null 2>&1; then
            actual_hash=$(shasum -a 256 "$full_path" | cut -d' ' -f1)
        else
            printf 'ERROR: No SHA-256 tool available\n' >&2
            return 1
        fi

        if [ "$actual_hash" != "$expected_hash" ]; then
            printf 'MISMATCH: %s (expected %s, got %s)\n' "$filepath" "$expected_hash" "$actual_hash" >&2
            failures=$((failures + 1))
        else
            printf 'OK: %s\n' "$filepath" >&2
        fi
    done < "$checksums_file"

    if [ "$failures" -gt 0 ]; then
        printf 'Integrity verification FAILED: %d file(s) did not match.\n' "$failures" >&2
        return 1
    fi

    printf 'Integrity verification passed.\n' >&2
    return 0
}

# --- Build metadata ---
_build_metadata() {
    local warnings_json="$1"
    local version_hash="$2"

    local os_info
    os_info=$(uname -r 2>/dev/null) || os_info="unknown"
    local os_pretty=""
    if [ -f /etc/os-release ]; then
        os_pretty=$(grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d'"' -f2) || true
    fi
    [ -z "$os_pretty" ] && os_pretty=$(uname -s 2>/dev/null) || true

    local is_elevated=false
    if [ "$(id -u 2>/dev/null)" = "0" ]; then
        is_elevated=true
    fi

    jq -n \
        --arg hostname "$(hostname 2>/dev/null)" \
        --arg os "${os_pretty} ${os_info}" \
        --arg os_family "linux" \
        --arg collected_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --arg module_version "$SCRIPT_VERSION" \
        --arg collector "bash" \
        --argjson elevated "$is_elevated" \
        --argjson warnings "$warnings_json" \
        --arg script_version_hash "$version_hash" \
        '{
            hostname: $hostname,
            os: $os,
            os_family: $os_family,
            collected_at: $collected_at,
            module_version: $module_version,
            collector: $collector,
            elevated: $elevated,
            warnings: $warnings,
            script_version_hash: $script_version_hash
        }'
}

# --- Text output formatter ---
_format_text() {
    local json="$1"

    printf '=%.0s' {1..72}; printf '\n'
    printf '  SYSTEM ACCESS AUDIT REPORT\n'
    printf '=%.0s' {1..72}; printf '\n\n'

    # Metadata
    printf -- '--- Metadata ---\n'
    printf '%s' "$json" | jq -r '.metadata | to_entries[] | "  \(.key): \(.value)"' 2>/dev/null
    printf '\n'

    # Each section
    local section
    for section in users groups services scheduled_tasks processes logon_sessions \
                   sudoers ssh_config pam_config suid_sgid file_capabilities \
                   permissions container_context network_listeners; do
        local section_data
        section_data=$(printf '%s' "$json" | jq -c ".${section} // empty" 2>/dev/null) || continue
        [ -z "$section_data" ] && continue
        [ "$section_data" = "null" ] && continue

        local title
        title=$(printf '%s' "$section" | tr '_' ' ' | awk '{for(i=1;i<=NF;i++) $i=toupper(substr($i,1,1)) tolower(substr($i,2))}1')
        printf -- '--- %s ---\n' "$title"
        printf '%s' "$section_data" | jq '.' 2>/dev/null
        printf '\n'
    done
}

# --- Run a single collection function safely ---
_run_collector() {
    local func_name="$1"
    local section_name="$2"

    if ! type "$func_name" >/dev/null 2>&1; then
        jq -n --arg f "$func_name" '{errors: ["Collection function " + $f + " not available"]}'
        return 0
    fi

    # Run collector, capturing output; never let one failure kill the audit
    local result
    result=$("$func_name" 2>/dev/null) || \
        result=$(jq -n --arg f "$func_name" '{errors: [$f + " exited with non-zero status"]}')

    # Validate it's valid JSON
    if ! printf '%s' "$result" | jq '.' >/dev/null 2>&1; then
        jq -n --arg f "$func_name" '{errors: [$f + " produced invalid JSON"]}'
        return 0
    fi

    printf '%s' "$result"
}

# --- Main ---
main() {
    local format="json"
    local section_filter=""
    local verify_only=false
    local insecure=false
    local push_elastic=false
    local syslog_target=""
    local syslog_proto="udp"
    local output_file=""

    # Parse arguments
    while [ $# -gt 0 ]; do
        case "$1" in
            --format)
                format="${2:-json}"
                shift 2
                ;;
            --section)
                section_filter="${2:-}"
                shift 2
                ;;
            --verify)
                verify_only=true
                shift
                ;;
            --insecure)
                insecure=true
                shift
                ;;
            --push)
                push_elastic=true
                shift
                ;;
            --syslog-target)
                syslog_target="${2:-}"
                shift 2
                ;;
            --syslog-proto)
                syslog_proto="${2:-udp}"
                shift 2
                ;;
            --output|-o)
                output_file="${2:-}"
                shift 2
                ;;
            --help|-h)
                printf 'Usage: %s [OPTIONS]\n\n' "$(basename "$0")"
                printf 'Options:\n'
                printf '  --format <json|text|syslog>   Output format (default: json)\n'
                printf '  --section <name>              Run only a specific audit section\n'
                printf '  --verify                      Verify script integrity and exit\n'
                printf '  --insecure                    Allow self-signed TLS certificates\n'
                printf '  --push                        Push results to Elasticsearch\n'
                printf '  --syslog-target <host:port|local>  Syslog destination\n'
                printf '  --syslog-proto <udp|tcp>      Syslog transport protocol (default: udp)\n'
                printf '  --output|-o <file>            Write output to file\n'
                printf '  --help|-h                     Show this help\n'
                return 0
                ;;
            *)
                printf 'Unknown option: %s\n' "$1" >&2
                return 1
                ;;
        esac
    done

    # Check for jq (required)
    if ! command -v jq >/dev/null 2>&1; then
        printf 'ERROR: jq is required but not installed.\n' >&2
        return 1
    fi

    # Source all modules
    _source_modules

    # Integrity verification mode
    if [ "$verify_only" = "true" ]; then
        _verify_integrity
        return $?
    fi

    # Setup temp directory
    _setup_temp

    # Build warnings
    local warnings_json="[]"
    if [ "$(id -u 2>/dev/null)" != "0" ]; then
        warnings_json=$(printf '%s' "$warnings_json" | jq '. + ["Running without elevation — results may be incomplete"]')
    fi
    if [ "$insecure" = "true" ]; then
        warnings_json=$(printf '%s' "$warnings_json" | jq '. + ["TLS certificate validation disabled (--insecure)"]')
    fi

    # Compute version hash
    local version_hash
    version_hash=$(_compute_version_hash)

    # Build metadata
    local metadata_json
    metadata_json=$(_build_metadata "$warnings_json" "$version_hash")

    # Define all sections and their collector functions
    # Format: "section_key:function_name"
    local all_sections=(
        "users:collect_users"
        "groups:collect_groups"
        "sudoers:collect_sudoers"
        "services:collect_services"
        "processes:collect_processes"
        "logon_sessions:collect_logon_sessions"
        "scheduled_tasks:collect_scheduled_tasks"
        "suid_sgid:collect_suid_sgid"
        "file_capabilities:collect_file_capabilities"
        "ssh_config:collect_ssh_config"
        "pam_config:collect_pam_config"
        "container_context:collect_container_context"
        "network_listeners:collect_network_listeners"
        "permissions:collect_permissions"
    )

    # Start building composite JSON
    local composite_json
    composite_json=$(jq -n --argjson metadata "$metadata_json" '{metadata: $metadata}')

    for entry in "${all_sections[@]}"; do
        local sec_key="${entry%%:*}"
        local sec_func="${entry##*:}"

        # If section filter is set, skip non-matching sections
        if [ -n "$section_filter" ] && [ "$sec_key" != "$section_filter" ]; then
            continue
        fi

        local result
        result=$(_run_collector "$sec_func" "$sec_key")

        # Extract the section data (the function returns {section_key: data, errors: []})
        # Some modules wrap their output in the section key, others don't
        local section_data
        section_data=$(printf '%s' "$result" | jq -c ".${sec_key} // empty" 2>/dev/null) || true

        # Use temp files to avoid ARG_MAX limits on large sections
        local tmp_section="${AUDIT_TEMP_DIR}/section_data.json"
        local tmp_composite="${AUDIT_TEMP_DIR}/composite.json"

        if [ -n "$section_data" ] && [ "$section_data" != "null" ]; then
            printf '%s' "$section_data" > "$tmp_section"
            composite_json=$(printf '%s' "$composite_json" | jq --slurpfile data "$tmp_section" ".${sec_key} = \$data[0]")
        else
            # The result itself might be the section data (for modules that return {section_key: ...})
            # Try to use the whole result minus errors
            local raw_data
            raw_data=$(printf '%s' "$result" | jq -c 'del(.errors)' 2>/dev/null) || true
            if [ -n "$raw_data" ] && [ "$raw_data" != "{}" ] && [ "$raw_data" != "null" ]; then
                printf '%s' "$raw_data" > "$tmp_section"
                composite_json=$(printf '%s' "$composite_json" | jq --slurpfile data "$tmp_section" '. * $data[0]')
            fi
        fi

        # Collect errors into metadata warnings
        local section_errors
        section_errors=$(printf '%s' "$result" | jq -c '.errors // []' 2>/dev/null) || section_errors="[]"
        if [ "$(printf '%s' "$section_errors" | jq 'length')" -gt 0 ]; then
            printf '%s' "$section_errors" > "$tmp_section"
            composite_json=$(printf '%s' "$composite_json" | jq --slurpfile errs "$tmp_section" --arg sec "$sec_key" \
                '.metadata.warnings += [$sec + ": " + ($errs[0] | join("; "))]')
        fi
    done

    # Output based on format
    local final_output=""

    case "$format" in
        json)
            final_output=$(printf '%s' "$composite_json" | jq '.')
            ;;
        text)
            final_output=$(_format_text "$composite_json")
            ;;
        syslog)
            if [ -z "$syslog_target" ]; then
                # stdout mode — let syslog messages flow directly to stdout
                send_syslog "$composite_json" "" "$syslog_proto" "$SCRIPT_VERSION"
                final_output=""
            else
                local syslog_result
                syslog_result=$(send_syslog "$composite_json" "$syslog_target" "$syslog_proto" "$SCRIPT_VERSION")
                final_output="$syslog_result"
            fi
            ;;
        *)
            printf 'Unknown format: %s\n' "$format" >&2
            return 1
            ;;
    esac

    # Push to Elasticsearch if requested
    if [ "$push_elastic" = "true" ]; then
        local compact_json
        compact_json=$(printf '%s' "$composite_json" | jq -c '.')
        local push_result
        push_result=$(push_to_elastic "$compact_json" "$insecure" "${AUDIT_TEMP_DIR:-}")
        printf 'Elasticsearch: %s\n' "$push_result" >&2
    fi

    # Write output
    if [ -n "$output_file" ]; then
        # Validate output path is not a system path
        case "$output_file" in
            /etc/*|/var/*|/usr/*|/bin/*|/sbin/*|/boot/*|/dev/*|/proc/*|/sys/*|/lib/*)
                printf 'ERROR: Refusing to write to system path: %s\n' "$output_file" >&2
                return 1
                ;;
        esac
        ( umask 077; printf '%s\n' "$final_output" > "$output_file" )
        printf 'Output written to %s\n' "$output_file" >&2
    else
        printf '%s\n' "$final_output"
    fi
}

# Only run main if not being sourced (allows testing)
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main "$@"
fi
