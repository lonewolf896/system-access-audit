#!/usr/bin/env bats
# Tests for collect_services module

SCRIPT_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"
FIXTURES_DIR="${SCRIPT_DIR}/fixtures"

@test "collect_services returns valid JSON" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_services.sh'
        systemctl() {
            case \"\$1\" in
                list-units)
                    echo 'sshd.service loaded active running OpenBSD Secure Shell server'
                    ;;
                show)
                    printf 'User=root\nGroup=\nExecStart=/usr/sbin/sshd -D\nMainPID=890\nActiveState=active\nSubState=running\nUnitFileState=enabled\nType=notify\nRestart=on-failure\nCapabilityBoundingSet=\nAmbientCapabilities=\nProtectSystem=full\nProtectHome=yes\nNoNewPrivileges=yes\nPrivateTmp=yes\nReadOnlyPaths=\nMemoryDenyWriteExecute=yes\nRestrictNamespaces=yes\nRestrictSUIDSGID=yes\n'
                    ;;
            esac
        }
        export -f systemctl
        collect_services
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq '.' >/dev/null 2>&1
}

@test "collect_services captures security settings" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_services.sh'
        systemctl() {
            case \"\$1\" in
                list-units)
                    echo 'test.service loaded active running Test Service'
                    ;;
                show)
                    printf 'User=testuser\nGroup=testgroup\nExecStart=/usr/bin/test\nMainPID=1234\nActiveState=active\nSubState=running\nUnitFileState=enabled\nProtectSystem=strict\nProtectHome=yes\nNoNewPrivileges=yes\nPrivateTmp=yes\nCapabilityBoundingSet=\nMemoryDenyWriteExecute=no\nRestrictNamespaces=no\nRestrictSUIDSGID=yes\n'
                    ;;
            esac
        }
        export -f systemctl
        collect_services
    "
    [ "$status" -eq 0 ]
    local svc
    svc=$(echo "$output" | jq '.services[0]')
    echo "$svc" | jq -e '.user == "testuser"' >/dev/null
    echo "$svc" | jq -e '.security_settings.protect_system == "strict"' >/dev/null
    echo "$svc" | jq -e '.security_settings.no_new_privileges == true' >/dev/null
}

@test "collect_services handles missing systemctl gracefully" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_services.sh'
        command() {
            if [ \"\$1\" = '-v' ] && [ \"\$2\" = 'systemctl' ]; then return 1; fi
            builtin command \"\$@\"
        }
        collect_services
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.errors | length > 0' >/dev/null
}

@test "collect_services schema validation" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_services.sh'
        systemctl() {
            case \"\$1\" in
                list-units) echo 'sshd.service loaded active running SSHD' ;;
                show) printf 'User=root\nGroup=\nExecStart=/usr/sbin/sshd\nMainPID=890\nActiveState=active\nSubState=running\nUnitFileState=enabled\nProtectSystem=\nProtectHome=\nNoNewPrivileges=no\nPrivateTmp=no\nCapabilityBoundingSet=\nMemoryDenyWriteExecute=no\nRestrictNamespaces=no\nRestrictSUIDSGID=no\n' ;;
            esac
        }
        export -f systemctl
        collect_services
    "
    [ "$status" -eq 0 ]
    local svc
    svc=$(echo "$output" | jq '.services[0]')
    echo "$svc" | jq -e '.unit | type == "string"' >/dev/null
    echo "$svc" | jq -e '.user | type == "string"' >/dev/null
    echo "$svc" | jq -e '.active_state | type == "string"' >/dev/null
    echo "$svc" | jq -e '.security_settings | type == "object"' >/dev/null
}

@test "collect_services does not call disallowed systemctl subcommands" {
    run bash -c "
        DISALLOWED_CALLS=0
        source '${SCRIPT_DIR}/../modules/collect_services.sh'
        systemctl() {
            case \"\$1\" in
                start|stop|enable|disable|restart)
                    DISALLOWED_CALLS=\$((DISALLOWED_CALLS + 1))
                    ;;
                list-units) echo 'sshd.service loaded active running SSHD' ;;
                show) printf 'User=root\nGroup=\nExecStart=\nMainPID=0\nActiveState=inactive\nSubState=dead\nUnitFileState=\nProtectSystem=\nProtectHome=\nNoNewPrivileges=no\nPrivateTmp=no\nCapabilityBoundingSet=\nMemoryDenyWriteExecute=no\nRestrictNamespaces=no\nRestrictSUIDSGID=no\n' ;;
            esac
        }
        export -f systemctl
        collect_services >/dev/null 2>&1
        echo \$DISALLOWED_CALLS
    "
    [ "$output" = "0" ]
}
