#!/usr/bin/env bats
# Tests for collect_suid_sgid module

SCRIPT_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"

@test "collect_suid_sgid returns valid JSON" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_suid_sgid.sh'
        find() {
            echo '/usr/bin/sudo'
            echo '/usr/bin/passwd'
        }
        stat() {
            echo '4755 root root 123456 1709500000'
        }
        date() {
            if printf '%s' \"\$*\" | grep -q '@'; then
                echo '2026-03-03T10:00:00Z'
            else
                builtin command date \"\$@\"
            fi
        }
        export -f find stat date
        collect_suid_sgid
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq '.' >/dev/null 2>&1
}

@test "collect_suid_sgid identifies SUID binaries" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_suid_sgid.sh'
        find() { echo '/usr/bin/sudo'; }
        stat() { echo '4755 root root 123456 1709500000'; }
        date() { echo '2026-03-03T10:00:00Z'; }
        export -f find stat date
        collect_suid_sgid
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.suid_sgid[0].suid == true' >/dev/null
}

@test "collect_suid_sgid identifies SGID binaries" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_suid_sgid.sh'
        find() { echo '/usr/bin/wall'; }
        stat() { echo '2755 root tty 20000 1709500000'; }
        date() { echo '2026-03-03T10:00:00Z'; }
        export -f find stat date
        collect_suid_sgid
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.suid_sgid[0].sgid == true' >/dev/null
}

@test "collect_suid_sgid handles missing find gracefully" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_suid_sgid.sh'
        command() {
            if [ \"\$1\" = '-v' ] && [ \"\$2\" = 'find' ]; then return 1; fi
            builtin command \"\$@\"
        }
        collect_suid_sgid
    "
    [ "$status" -eq 0 ]
    echo "$output" | jq -e '.errors | length > 0' >/dev/null
}

@test "collect_suid_sgid schema validation" {
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_suid_sgid.sh'
        find() { echo '/usr/bin/sudo'; }
        stat() { echo '4755 root root 123456 1709500000'; }
        date() { echo '2026-03-03T10:00:00Z'; }
        export -f find stat date
        collect_suid_sgid
    "
    [ "$status" -eq 0 ]
    local entry
    entry=$(echo "$output" | jq '.suid_sgid[0]')
    echo "$entry" | jq -e '.path | type == "string"' >/dev/null
    echo "$entry" | jq -e '.permissions | type == "string"' >/dev/null
    echo "$entry" | jq -e '.owner | type == "string"' >/dev/null
    echo "$entry" | jq -e '.suid | type == "boolean"' >/dev/null
    echo "$entry" | jq -e '.sgid | type == "boolean"' >/dev/null
}

@test "collect_suid_sgid does not use -delete or -exec rm" {
    # Verify find is called without dangerous flags — the function hardcodes its find call
    run bash -c "
        source '${SCRIPT_DIR}/../modules/collect_suid_sgid.sh'
        # Wrap find to check args
        real_find=\$(which find)
        find() {
            for arg in \"\$@\"; do
                case \"\$arg\" in
                    -delete|-exec) echo 'DISALLOWED_FLAG'; return 1 ;;
                esac
            done
            echo '/usr/bin/sudo'
        }
        stat() { echo '4755 root root 123456 1709500000'; }
        date() { echo '2026-03-03T10:00:00Z'; }
        export -f find stat date
        collect_suid_sgid
    "
    [ "$status" -eq 0 ]
    [[ "$output" != *"DISALLOWED_FLAG"* ]]
}
