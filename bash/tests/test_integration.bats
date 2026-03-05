#!/usr/bin/env bats
# Integration tests for system-audit.sh
# These tests run the real entry point against the live system,
# mocking only network transport layers.

SCRIPT_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")" && pwd)"
AUDIT_SCRIPT="${SCRIPT_DIR}/../system-audit.sh"

# Cache full audit output to avoid re-running for every test
setup_file() {
    export INTEG_TMP_DIR
    INTEG_TMP_DIR=$(mktemp -d /tmp/system-audit-integ-XXXXXX)
    # Full audit run (cached for all "full audit" tests)
    bash "$AUDIT_SCRIPT" > "${INTEG_TMP_DIR}/full_audit.json" 2>/dev/null
    # Section-filtered run
    bash "$AUDIT_SCRIPT" --section users > "${INTEG_TMP_DIR}/section_users.json" 2>/dev/null
    bash "$AUDIT_SCRIPT" --section processes > "${INTEG_TMP_DIR}/section_processes.json" 2>/dev/null
    bash "$AUDIT_SCRIPT" --section nonexistent_section > "${INTEG_TMP_DIR}/section_invalid.json" 2>/dev/null
    # Syslog output
    bash "$AUDIT_SCRIPT" --format syslog --section users > "${INTEG_TMP_DIR}/syslog_users.txt" 2>/dev/null
}

teardown_file() {
    case "${INTEG_TMP_DIR:-}" in
        /tmp/system-audit-integ-*)
            rm -rf "$INTEG_TMP_DIR"
            ;;
    esac
}

# ============================================================
# 1. --section <name> flag
# ============================================================

@test "section flag: --section users produces only metadata + users" {
    local result
    result=$(cat "${INTEG_TMP_DIR}/section_users.json")
    printf '%s' "$result" | jq '.' >/dev/null 2>&1
    printf '%s' "$result" | jq -e '.metadata' >/dev/null
    printf '%s' "$result" | jq -e '.users' >/dev/null
    local key_count
    key_count=$(printf '%s' "$result" | jq 'keys | length')
    [ "$key_count" -eq 2 ]
}

@test "section flag: --section processes produces only metadata + processes" {
    local result
    result=$(cat "${INTEG_TMP_DIR}/section_processes.json")
    printf '%s' "$result" | jq '.' >/dev/null 2>&1
    printf '%s' "$result" | jq -e '.metadata' >/dev/null
    printf '%s' "$result" | jq -e '.processes' >/dev/null
    local key_count
    key_count=$(printf '%s' "$result" | jq 'keys | length')
    [ "$key_count" -eq 2 ]
}

@test "section flag: invalid section name produces metadata only (no crash)" {
    local result
    result=$(cat "${INTEG_TMP_DIR}/section_invalid.json")
    printf '%s' "$result" | jq '.' >/dev/null 2>&1
    printf '%s' "$result" | jq -e '.metadata' >/dev/null
    local key_count
    key_count=$(printf '%s' "$result" | jq 'keys | length')
    [ "$key_count" -eq 1 ]
}

# ============================================================
# 2. Full audit run — valid composite JSON
# ============================================================

@test "full audit: output is valid JSON" {
    jq '.' "${INTEG_TMP_DIR}/full_audit.json" >/dev/null 2>&1
}

@test "full audit: metadata has all required subkeys" {
    local result
    result=$(cat "${INTEG_TMP_DIR}/full_audit.json")
    printf '%s' "$result" | jq -e '.metadata.hostname' >/dev/null
    printf '%s' "$result" | jq -e '.metadata.os' >/dev/null
    printf '%s' "$result" | jq -e '.metadata.os_family' >/dev/null
    printf '%s' "$result" | jq -e '.metadata.collected_at' >/dev/null
    printf '%s' "$result" | jq -e '.metadata.module_version' >/dev/null
    printf '%s' "$result" | jq -e '.metadata.collector' >/dev/null
    printf '%s' "$result" | jq -e '.metadata.elevated != null' >/dev/null
    printf '%s' "$result" | jq -e '.metadata.warnings' >/dev/null
    printf '%s' "$result" | jq -e '.metadata.script_version_hash' >/dev/null
}

@test "full audit: os_family is linux and collector is bash" {
    local os_family collector
    os_family=$(jq -r '.metadata.os_family' "${INTEG_TMP_DIR}/full_audit.json")
    collector=$(jq -r '.metadata.collector' "${INTEG_TMP_DIR}/full_audit.json")
    [ "$os_family" = "linux" ]
    [ "$collector" = "bash" ]
}

@test "full audit: core Linux sections exist" {
    jq -e '.users' "${INTEG_TMP_DIR}/full_audit.json" >/dev/null
    jq -e '.groups' "${INTEG_TMP_DIR}/full_audit.json" >/dev/null
    jq -e '.services' "${INTEG_TMP_DIR}/full_audit.json" >/dev/null
    jq -e '.processes' "${INTEG_TMP_DIR}/full_audit.json" >/dev/null
}

@test "full audit: collected_at is ISO-8601 format" {
    local ts
    ts=$(jq -r '.metadata.collected_at' "${INTEG_TMP_DIR}/full_audit.json")
    [[ "$ts" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]]
}

@test "full audit: script_version_hash is a 64-char hex string" {
    local hash
    hash=$(jq -r '.metadata.script_version_hash' "${INTEG_TMP_DIR}/full_audit.json")
    [ "${#hash}" -eq 64 ]
    [[ "$hash" =~ ^[0-9a-f]{64}$ ]]
}

# ============================================================
# 3. Elasticsearch push — mock endpoint
# ============================================================

@test "elasticsearch: TLS enforcement rejects plain HTTP" {
    export AUDIT_ES_URL="http://localhost:19876"
    export AUDIT_ES_INDEX="test-audit"
    export AUDIT_ES_API_KEY=""
    run bash "$AUDIT_SCRIPT" --section users --push
    unset AUDIT_ES_URL AUDIT_ES_INDEX AUDIT_ES_API_KEY
    # Script should indicate rejection of plain HTTP
    [[ "$output" == *"plain HTTP"* ]] || [[ "$output" == *"HTTPS"* ]] || [ "$status" -ne 0 ]
}

@test "elasticsearch: fallback file created on push failure" {
    # Use /tmp/system-audit-* naming to pass path validation in push_to_elastic
    local tmp_dir
    tmp_dir=$(mktemp -d /tmp/system-audit-integ-XXXXXX)

    # Generate a sample audit JSON via --section users, then attempt push with mocked curl
    local audit_json
    audit_json=$(bash "$AUDIT_SCRIPT" --section users 2>/dev/null)

    run bash -c "
        source '${SCRIPT_DIR}/../push-to-elastic.sh'
        export AUDIT_ES_URL='https://mock.invalid:9200'
        export AUDIT_ES_INDEX='test-audit'
        export AUDIT_ES_API_KEY='test-key'
        curl() {
            if printf '%s' \"\$*\" | grep -q 'HEAD'; then
                printf '200'
                return 0
            fi
            printf '{\"error\":\"server_error\"}\n500'
            return 0
        }
        export -f curl
        hostname() { echo 'testhost'; }
        export -f hostname
        push_to_elastic '$(printf '%s' "$audit_json" | jq -c '.')' true '${tmp_dir}'
    "

    local fallback_count
    fallback_count=$(find "$tmp_dir" -name 'audit-fallback-*.json' 2>/dev/null | wc -l)
    [ "$fallback_count" -ge 1 ]

    # Verify fallback is valid JSON
    local fb_file
    fb_file=$(find "$tmp_dir" -name 'audit-fallback-*.json' 2>/dev/null | head -1)
    [ -n "$fb_file" ]
    jq '.' "$fb_file" >/dev/null 2>&1

    # Verify restrictive permissions
    local perms
    perms=$(stat -c '%a' "$fb_file" 2>/dev/null)
    [ "$perms" = "600" ]

    rm -rf "$tmp_dir"
}

@test "elasticsearch: mock server receives PUT with correct content-type" {
    if ! command -v python3 >/dev/null 2>&1; then
        skip "python3 not available"
    fi

    local tmp_dir
    tmp_dir=$(mktemp -d /tmp/system-audit-integ-XXXXXX)
    local mock_log="${tmp_dir}/mock_server.log"
    local mock_port=19876

    # Find an available port
    while ss -tlnp 2>/dev/null | grep -q ":${mock_port} "; do
        mock_port=$((mock_port + 1))
    done

    # Start minimal HTTP mock server
    python3 -c "
import http.server, json, sys, threading

class Handler(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()
    def do_PUT(self):
        length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(length)
        with open('${mock_log}', 'w') as f:
            f.write('method=PUT\n')
            f.write('content-type=' + str(self.headers.get('Content-Type', '')) + '\n')
            f.write('path=' + self.path + '\n')
            f.write('body=' + body.decode('utf-8', errors='replace') + '\n')
        self.send_response(201)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps({'_index':'test','_id':'abc','result':'created'}).encode())
    def log_message(self, *args):
        pass

srv = http.server.HTTPServer(('127.0.0.1', ${mock_port}), Handler)
# Handle enough requests for HEAD check + PUT
for _ in range(5):
    srv.handle_request()
srv.server_close()
" &
    local mock_pid=$!

    # Wait for server to start
    local tries=0
    while ! ss -tlnp 2>/dev/null | grep -q ":${mock_port} " && [ "$tries" -lt 30 ]; do
        sleep 0.1
        tries=$((tries + 1))
    done

    export AUDIT_ES_URL="http://127.0.0.1:${mock_port}"
    export AUDIT_ES_INDEX="test-audit"
    export AUDIT_ES_API_KEY=""

    run bash "$AUDIT_SCRIPT" --section users --push --insecure

    # Give mock server time to write log
    sleep 0.5

    kill "$mock_pid" 2>/dev/null || true
    wait "$mock_pid" 2>/dev/null || true

    unset AUDIT_ES_URL AUDIT_ES_INDEX AUDIT_ES_API_KEY

    # Verify the mock received a PUT with application/json
    [ -f "$mock_log" ]
    grep -q 'method=PUT' "$mock_log"
    grep -q 'content-type=application/json' "$mock_log"

    # Verify body is valid JSON
    local body
    body=$(grep '^body=' "$mock_log" | sed 's/^body=//')
    printf '%s' "$body" | jq '.' >/dev/null 2>&1

    rm -rf "$tmp_dir"
}

# ============================================================
# 4. Syslog output — format and content
# ============================================================

@test "syslog: --format syslog produces RFC 5424 lines on stdout" {
    local syslog_output
    syslog_output=$(cat "${INTEG_TMP_DIR}/syslog_users.txt")
    [ -n "$syslog_output" ]
    # Every syslog line must start with <38>1
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        [[ "$line" == "<38>1 "* ]]
    done <<< "$syslog_output"
}

@test "syslog: output contains system-access-audit APP-NAME" {
    local syslog_output
    syslog_output=$(cat "${INTEG_TMP_DIR}/syslog_users.txt")
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        [[ "$line" == *"system-access-audit"* ]]
    done <<< "$syslog_output"
}

@test "syslog: output contains structured data element [audit@0 ...]" {
    local syslog_output
    syslog_output=$(cat "${INTEG_TMP_DIR}/syslog_users.txt")
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        [[ "$line" == *'[audit@0 '* ]]
        [[ "$line" == *'format="json"'* ]]
    done <<< "$syslog_output"
}

@test "syslog: metadata section appears first" {
    local first_line
    first_line=$(head -1 "${INTEG_TMP_DIR}/syslog_users.txt")
    [[ "$first_line" == *" metadata "* ]] || [[ "$first_line" == *'section="metadata"'* ]]
}

@test "syslog: MSG payload after BOM is valid JSON" {
    local syslog_output
    syslog_output=$(cat "${INTEG_TMP_DIR}/syslog_users.txt")
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        # Extract JSON after the structured data closing bracket and BOM
        # The BOM bytes (EF BB BF) precede the JSON
        local json_part
        json_part=$(printf '%s' "$line" | sed 's/.*\] //' | sed 's/^\xEF\xBB\xBF//')
        [ -n "$json_part" ]
        printf '%s' "$json_part" | jq '.' >/dev/null 2>&1
    done <<< "$syslog_output"
}

@test "syslog: one message per collected section plus metadata" {
    local line_count
    line_count=$(grep -c '<38>1' "${INTEG_TMP_DIR}/syslog_users.txt")
    # --section users should produce metadata + users = 2 messages
    [ "$line_count" -eq 2 ]
}

# ============================================================
# 5. Elevated vs. non-elevated warnings
# ============================================================

@test "non-elevated: metadata.warnings contains elevation warning" {
    if [ "$(id -u)" = "0" ]; then
        skip "running as root — cannot test non-elevated warning"
    fi
    local result
    result=$(cat "${INTEG_TMP_DIR}/section_users.json")
    local warnings
    warnings=$(printf '%s' "$result" | jq -r '.metadata.warnings[]')
    [[ "$warnings" == *"Running without elevation"* ]]
}

@test "non-elevated: metadata.elevated is false" {
    if [ "$(id -u)" = "0" ]; then
        skip "running as root"
    fi
    local result
    result=$(cat "${INTEG_TMP_DIR}/section_users.json")
    local elevated
    elevated=$(printf '%s' "$result" | jq -r '.metadata.elevated')
    [ "$elevated" = "false" ]
}

# ============================================================
# 6. Read-only compliance via strace
# ============================================================

@test "read-only compliance: no writes to system paths (strace)" {
    if ! command -v strace >/dev/null 2>&1; then
        skip "strace not available"
    fi

    local tmp_dir
    tmp_dir=$(mktemp -d /tmp/system-audit-integ-XXXXXX)
    local strace_log="${tmp_dir}/strace.log"

    # Run audit under strace, tracing file-related syscalls
    strace -f -e trace=open,openat,unlink,unlinkat,rename,renameat,renameat2,mkdir,mkdirat,chmod,fchmod,fchmodat,chown,fchown,fchownat \
        -o "$strace_log" \
        bash "$AUDIT_SCRIPT" --section users >/dev/null 2>&1 || true

    # Filter for write-mode opens to system paths
    local violations=""
    violations=$(grep -E 'open(at)?\(' "$strace_log" \
        | grep -E 'O_WRONLY|O_RDWR|O_CREAT' \
        | grep -v '/tmp/' \
        | grep -v '/dev/null' \
        | grep -v '/dev/fd/' \
        | grep -v 'pipe:' \
        | grep -v 'ENOENT' \
        | grep -v 'EACCES' \
        | grep -v '/proc/' \
        | grep -E '"(/etc/|/var/|/usr/|/bin/|/sbin/|/home/|/boot/|/lib/)' \
        || true)

    # Check for unlink/rename/mkdir/chmod/chown on system paths
    local mutation_violations=""
    mutation_violations=$(grep -E '(unlink|rename|mkdir|chmod|chown)' "$strace_log" \
        | grep -v '/tmp/' \
        | grep -v 'ENOENT' \
        | grep -v 'EACCES' \
        | grep -E '"(/etc/|/var/|/usr/|/bin/|/sbin/|/home/|/boot/|/lib/)' \
        || true)

    if [ -n "$violations" ]; then
        printf 'Write-mode open violations:\n%s\n' "$violations" >&2
    fi
    if [ -n "$mutation_violations" ]; then
        printf 'Mutation syscall violations:\n%s\n' "$mutation_violations" >&2
    fi

    [ -z "$violations" ]
    [ -z "$mutation_violations" ]

    rm -rf "$tmp_dir"
}

@test "read-only compliance: temp directory is cleaned up on exit" {
    if ! command -v strace >/dev/null 2>&1; then
        skip "strace not available"
    fi

    local tmp_dir
    tmp_dir=$(mktemp -d /tmp/system-audit-integ-XXXXXX)
    local strace_log="${tmp_dir}/strace.log"

    strace -f -e trace=unlinkat \
        -o "$strace_log" \
        bash "$AUDIT_SCRIPT" --section users >/dev/null 2>&1 || true

    # Verify cleanup occurred — unlinkat calls for system-audit temp dir
    grep -q 'system-audit-' "$strace_log"

    rm -rf "$tmp_dir"
}
