#!/usr/bin/env bats
# Tests for collect_scheduled_tasks module

SCRIPT_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"

@test "collect_scheduled_tasks returns valid JSON" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_scheduled_tasks.sh'
        getent() {
            if [ \"\$1\" = 'passwd' ]; then
                echo 'testuser:x:1000:1000:Test:/home/test:/bin/bash'
            fi
        }
        crontab() { echo '*/5 * * * * /usr/bin/check_health'; }
        systemctl() {
            case \"\$1\" in
                list-timers) echo 'Mon 2026-03-04 apt-daily.timer apt-daily.service 1d left' ;;
                show) echo 'User=root'; echo 'UnitFileState=enabled' ;;
            esac
        }
        export -f getent crontab systemctl
        collect_scheduled_tasks
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq '.' >/dev/null 2>&1
}

@test "collect_scheduled_tasks captures user crontabs" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_scheduled_tasks.sh'
        getent() {
            if [ \"\$1\" = 'passwd' ]; then
                echo 'testuser:x:1000:1000:Test:/home/test:/bin/bash'
            fi
        }
        crontab() { echo '0 2 * * * /usr/local/bin/backup.sh'; }
        systemctl() { return 1; }
        export -f getent crontab systemctl
        collect_scheduled_tasks
    "
    [ "$status" -eq 0 ]
    local task_count
    task_count=$(echo "$output" | jq '.scheduled_tasks | length')
    [ "$task_count" -ge 1 ]
    echo "$output" | jq -e '.scheduled_tasks[0].type == "crontab"' >/dev/null
}

@test "collect_scheduled_tasks output has expected structure" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_scheduled_tasks.sh'
        getent() { echo ''; }
        crontab() { return 1; }
        systemctl() { return 1; }
        export -f getent crontab systemctl
        collect_scheduled_tasks
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.scheduled_tasks' >/dev/null
    echo "$output" | jq -e '.errors' >/dev/null
}

@test "collect_scheduled_tasks schema validation" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_scheduled_tasks.sh'
        getent() {
            if [ \"\$1\" = 'passwd' ]; then echo 'user1:x:1000:1000::/home/u:/bin/bash'; fi
        }
        crontab() { echo '*/10 * * * * /bin/true'; }
        systemctl() { return 1; }
        export -f getent crontab systemctl
        collect_scheduled_tasks
    "
    [ "$status" -eq 0 ]
    local task
    task=$(echo "$output" | jq '.scheduled_tasks[0]')
    echo "$task" | jq -e '.type | type == "string"' >/dev/null
    echo "$task" | jq -e '.entry | type == "string"' >/dev/null
}
