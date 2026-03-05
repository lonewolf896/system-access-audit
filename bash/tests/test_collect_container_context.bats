#!/usr/bin/env bats
# Tests for collect_container_context module

SCRIPT_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"
FIXTURES_DIR="${SCRIPT_DIR}/fixtures"

@test "collect_container_context returns valid JSON" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_container_context.sh'
        collect_container_context
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq '.' >/dev/null 2>&1
}

@test "collect_container_context output has expected structure" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_container_context.sh'
        collect_container_context
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.container_context' >/dev/null
    echo "$output" | jq -e '.container_context.in_container | type == "boolean"' >/dev/null
    echo "$output" | jq -e '.container_context.namespaces | type == "array"' >/dev/null
    echo "$output" | jq -e '.errors' >/dev/null
}

@test "collect_container_context detects docker via cgroup" {
    # Mock /proc/1/cgroup by overriding cat to return docker cgroup data
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_container_context.sh'
        cat() {
            case \"\$1\" in
                /proc/1/cgroup) printf '0::/docker/abc123def456\n'; return 0 ;;
                /proc/1/environ) return 1 ;;
                *) command cat \"\$@\" ;;
            esac
        }
        export -f cat
        collect_container_context
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.container_context.in_container == true' >/dev/null
}

@test "collect_container_context reports non-container on bare metal" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_container_context.sh'
        # Override everything to report no container
        test() {
            if [ \"\$1\" = '-f' ] && [ \"\$2\" = '/.dockerenv' ]; then return 1; fi
            if [ \"\$1\" = '-d' ] && [ \"\$2\" = '/var/run/secrets/kubernetes.io' ]; then return 1; fi
            if [ \"\$1\" = '-r' ]; then return 1; fi
            if [ \"\$1\" = '-d' ] && [ \"\$2\" = '/proc/1/ns' ]; then return 1; fi
            if [ \"\$1\" = '-L' ]; then return 1; fi
            builtin test \"\$@\"
        }
        systemctl() { echo 'Virtualization=none'; }
        export -f test systemctl
        collect_container_context
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.container_context.in_container == false' >/dev/null
}
