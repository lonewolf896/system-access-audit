# collect_container_context.sh — Container and namespace context collection
# Sourced by system-audit.sh; do not execute directly.
# Exposes: collect_container_context

collect_container_context() {
    local errors_json="[]"
    local in_container=false
    local container_type="none"
    local cgroup_info=""
    local namespaces="[]"

    # --- Detect if running inside a container ---

    # Check for /.dockerenv
    if [ -f "/.dockerenv" ]; then
        in_container=true
        container_type="docker"
    fi

    # Check for Kubernetes service account
    if [ -d "/var/run/secrets/kubernetes.io" ]; then
        in_container=true
        container_type="kubernetes"
    fi

    # Check /proc/1/cgroup for container indicators
    if [ -r "/proc/1/cgroup" ]; then
        cgroup_info=$(cat /proc/1/cgroup 2>/dev/null) || true
        if printf '%s' "$cgroup_info" | grep -qE '(docker|containerd|lxc|kubepods|podman)'; then
            in_container=true
            if printf '%s' "$cgroup_info" | grep -q "docker"; then
                container_type="docker"
            elif printf '%s' "$cgroup_info" | grep -q "lxc"; then
                container_type="lxc"
            elif printf '%s' "$cgroup_info" | grep -q "kubepods"; then
                container_type="kubernetes"
            elif printf '%s' "$cgroup_info" | grep -q "podman"; then
                container_type="podman"
            fi
        fi
    fi

    # Check /proc/1/environ for container hints (needs root)
    if [ -r "/proc/1/environ" ]; then
        local environ
        environ=$(tr '\0' '\n' < /proc/1/environ 2>/dev/null) || true
        if printf '%s' "$environ" | grep -q "container="; then
            in_container=true
            local ctype
            ctype=$(printf '%s\n' "$environ" | grep "^container=" | cut -d= -f2) || true
            [ -n "$ctype" ] && container_type="$ctype"
        fi
    fi

    # Check systemd-detect-virt if available
    local virt_type=""
    if command -v systemctl >/dev/null 2>&1; then
        # Use systemctl show to query the virtualization property
        virt_type=$(systemctl show --property=Virtualization 2>/dev/null | cut -d= -f2-) || true
        if [ -n "$virt_type" ] && [ "$virt_type" != "none" ] && [ "$virt_type" != "" ]; then
            case "$virt_type" in
                docker|podman|lxc*|openvz|systemd-nspawn)
                    in_container=true
                    container_type="$virt_type"
                    ;;
            esac
        fi
    fi

    # --- Enumerate namespaces of PID 1 ---
    if [ -d "/proc/1/ns" ]; then
        local ns_type
        for ns_type in mnt pid net ipc uts user cgroup; do
            if [ -L "/proc/1/ns/${ns_type}" ]; then
                local ns_id
                ns_id=$(readlink "/proc/1/ns/${ns_type}" 2>/dev/null) || true
                if [ -n "$ns_id" ]; then
                    namespaces=$(printf '%s' "$namespaces" | jq --arg type "$ns_type" --arg id "$ns_id" \
                        '. + [{type: $type, id: $id}]')
                fi
            fi
        done
    fi

    local result
    result=$(jq -n \
        --argjson in_container "$in_container" \
        --arg container_type "$container_type" \
        --arg cgroup_info "$cgroup_info" \
        --argjson namespaces "$namespaces" \
        --arg virtualization "$virt_type" \
        '{
            container_context: {
                in_container: $in_container,
                container_type: (if $container_type == "none" then null else $container_type end),
                cgroup_info: (if $cgroup_info == "" then null else $cgroup_info end),
                namespaces: $namespaces,
                virtualization: (if $virtualization == "" then null else $virtualization end)
            }
        }')

    printf '%s' "$result" | jq --argjson errors "$errors_json" '. + {errors: $errors}'
}
