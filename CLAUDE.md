# System Access Audit Tool

## Project Goal

Query any Windows or Linux system to produce a comprehensive, **read-only** audit of user accounts, service accounts, and process-level access. Results are pushed into Elasticsearch with upsert semantics and/or emitted as RFC 5424 syslog with JSON payloads. The output should give a security analyst a full understanding of who and what has access to the system, how that access is configured, and what is actively running under each identity.

---

## Priority 1: Security Posture — NIST SSDF Compliance

This project follows the [NIST Secure Software Development Framework (SSDF) SP 800-218](https://csrc.nist.gov/publications/detail/sp/800-218/final). Every design and code decision must satisfy these practices:

### PO (Prepare the Organization)

- **Threat model**: These scripts run with elevated privileges on production systems. The primary threat is a malicious actor modifying the scripts to write, change, or exfiltrate data under the cover of a "legitimate audit tool."
- **Trust boundary**: The scripts are the trust boundary. They must be verifiably read-only and incapable of mutation.

### PS (Protect the Software)

- **Code signing**: All released scripts must be signed. PowerShell scripts use Authenticode signing. Bash scripts ship with SHA-256 checksums in a manifest file (`checksums.sha256`), which is itself GPG-signed (`checksums.sha256.sig`).
- **Integrity verification**: Each module must include a `--verify` flag that checks its own integrity against the signed manifest before execution.
- **Repository controls**: Main branch requires signed commits. No force-push. PRs require review.

### PW (Produce Well-Secured Software)

#### Read-Only Enforcement — MANDATORY

Every code change must be validated against these rules. **Violations are blocking.**

1. **No write operations to the target system.** Scripts must never:
   - Create, modify, or delete files, directories, or registry keys on the target
   - Create, modify, or delete users, groups, services, tasks, or firewall rules
   - Start, stop, or restart services or processes
   - Modify permissions, ACLs, or ownership on any object
   - Send network traffic to anywhere except the configured Elasticsearch endpoint and syslog target
   - Load kernel modules or drivers
   - Call any Win32 API or syscall that mutates system state

2. **Allowlisted commands only.** Each module maintains an explicit allowlist of commands/cmdlets it may call. Any command not on the list is a security finding.
   - PowerShell allowlist: `Get-*` (including `Get-Content` for config file reads), `ConvertTo-Json`, `ConvertFrom-Json`, `Resolve-DnsName`, `Test-Connection`, `[CimSession]::Create`, CIM `Get` operations only, `Invoke-RestMethod` (Elasticsearch only — GET/HEAD/PUT, no DELETE, no non-ES endpoints), `[System.Net.Sockets.UdpClient]`/`[System.Net.Sockets.TcpClient]` (syslog transport only), `[System.IO.Path]::GetTempPath`, `[System.IO.Path]::Combine`, `[System.IO.Path]::GetTempFileName`, `[System.IO.Directory]::CreateDirectory` (temp directory creation only), `[System.IO.File]::WriteAllText` (local fallback output only — never to system paths), `[System.IO.Directory]::Delete` (temp directory cleanup only — path must be validated under `GetTempPath()`), `[System.IO.File]::Delete` (temp file cleanup only), `[System.Security.Cryptography.SHA256]`, `[System.Guid]::NewGuid`. Standard PowerShell string operations and formatting (`-f`, `[string]::Format`, string interpolation) are permitted implicitly. **No** `Set-*`, `New-*`, `Remove-*`, `Start-*`, `Stop-*`, `Restart-*`, `Enable-*`, `Disable-*`, `Invoke-Expression`, `Invoke-Command` (remote), `Add-*`.
   - Bash allowlist: `cat`, `awk`, `sed` (read-only, no `-i`), `grep`, `find` (no `-delete`, `-exec rm`), `id`, `who`, `w`, `last`, `lastlog`, `getent`, `ps`, `ss`, `ip`, `stat`, `getcap`, `ls`, `readlink`, `systemctl show/status/list-*`, `journalctl` (read), `crontab -l`, `visudo -c` (check only), `uname`, `hostname`, `date`, `cut`, `sort`, `uniq`, `tr`, `head`, `tail`, `wc`, `dirname`, `basename`, `printf`, `mktemp` (for temp directory and pipe staging — see temp file rules), `sha256sum`/`shasum` (integrity verification and document ID generation), `jq` (JSON processing), `curl`/`wget` (Elasticsearch push only), `logger` (local syslog), `nc`/`ncat` (remote syslog transport only). Shell built-in redirects (`>`, `>>`) are permitted for writing local output and fallback files — never to system paths. `rm -rf` is permitted **only** for temp directory cleanup in the `EXIT` trap, and **only** when the path has been validated as `/tmp/system-audit-*` (see temp file rules). **No** `rm` (outside temp cleanup), `mv`, `cp`, `chmod`, `chown`, `chgrp`, `mkdir`, `mkfs`, `dd`, `mount`, `umount`, `kill`, `pkill`, `useradd`, `usermod`, `userdel`, `groupadd`, `iptables`, `systemctl start/stop/enable/disable`, `sed -i`, `tee` (to system paths).

3. **No shell expansion of untrusted input.** Never pass user-supplied or system-derived strings through `eval`, `Invoke-Expression`, backtick expansion in unsafe contexts, or unquoted variables in bash.

4. **No network listeners.** Scripts must not bind to any port or socket.

5. **No target system credential handling.** Scripts must never read, store, or transmit passwords, password hashes, tokens, or private keys from the audited system. The only credentials the tool handles are its own outbound authentication (Elasticsearch API key, syslog TLS certs), which are:
   - Read from environment variables or a config file with 600/owner-only permissions — never from command-line arguments (visible in process listings).
   - Never logged, echoed, or included in audit output.
   - Held in memory only for the duration of the network call.

#### Temp File Rules

- Linux: Create a temp directory with `mktemp -d /tmp/system-audit-XXXXXX` (mode `700` by default). Create temp files within it using `mktemp`. Trap `EXIT` to clean up with `rm -rf` scoped exclusively to the script's own temp directory (the variable must be validated as a `/tmp/system-audit-*` path before deletion to prevent directory traversal).
- Windows: Create a temp subdirectory with `[System.IO.Directory]::CreateDirectory(...)`. Create temp files within it using `[System.IO.Path]::GetTempFileName()`. Register cleanup in a `finally` block using `[System.IO.Directory]::Delete($tempDir, $true)` — the path must be validated as residing under `[System.IO.Path]::GetTempPath()` before deletion.
- Temp files must only hold intermediate JSON assembly. Never write raw audit data to disk — pipe through memory where possible.

### RV (Respond to Vulnerabilities)

- Every collection function includes an `errors` array in its output section. Access-denied, missing tools, and unexpected exceptions are logged there — never silently swallowed.
- The `metadata` block includes a `warnings` array for degraded-mode notices (e.g., "running without elevation — results incomplete").

---

## Priority 2: Elasticsearch Integration

### Connection

- Endpoint URL, index name, API key / credentials are read from a config file (`~/.audit-tool/config.json` or `/etc/audit-tool/config.json`) or environment variables (`AUDIT_ES_URL`, `AUDIT_ES_INDEX`, `AUDIT_ES_API_KEY`).
- Config file must be validated as `600`/owner-only on Linux or owner-only ACL on Windows before the script will read it. Refuse to run if permissions are too open.
- Support HTTPS only. Reject plain HTTP endpoints. Validate TLS certificates by default (`--insecure` flag for self-signed certs in lab environments, with a visible warning).

### Document Identity and Upsert Strategy

Each audit run produces a single document per host. The document ID is deterministic:

```
_id = SHA-256(lowercase(hostname) + ":" + os_family)
```

This means:
- First run for a host → creates the document.
- Subsequent runs → updates the existing document in place.
- Both modules use the Elasticsearch `_doc` API with the deterministic ID, which creates or fully replaces the document (full upsert).

### Index and Mapping

- Index name default: `system-access-audit`
- The push module must create the index with an explicit mapping on first use if it doesn't exist. Check with `HEAD /<index>` (expect 200 or 404), then create with `PUT /<index>` if 404. Handle `resource_already_exists_exception` gracefully in case of a race condition.
- Mapping must define `metadata.collected_at` as `date`, `metadata.hostname` as `keyword`, all user/group names as `keyword`, PIDs as `integer`, and command lines as `text` with a `.raw` `keyword` sub-field.

### Push Implementation

- **PowerShell**: Use `Invoke-RestMethod` with the `PUT` method to `/<index>/_doc/<id>`. Set `Content-Type: application/json`. A full-document PUT is an unconditional upsert — no 409 conflicts occur unless optimistic concurrency is added later.
- **Bash**: Use `curl` with `--fail-with-body` (or `-f` on older curl) to `PUT /<index>/_doc/<id>`. Parse response with lightweight JSON tools (`jq` if available, fallback to `grep`/`awk` for result status).
- Both: Log the Elasticsearch response status in the output. If push fails, write the JSON payload to a local file (with restrictive permissions) so it can be retried manually.

### Retention and History

- Each push fully replaces the previous document for that host. This is intentional — the tool captures current state, not history.
- For historical tracking, the user should configure an Elasticsearch ingest pipeline or use a separate time-series index. This is out of scope for the tool itself, but document it in `docs/`.

---

## Architecture

```
├── powershell/
│   ├── Invoke-SystemAudit.ps1      # Main entry point
│   ├── modules/                     # One .ps1 per audit section
│   ├── tests/                       # Pester unit tests (one per module)
│   │   └── fixtures/                # Mock data for CIM/WMI responses
│   ├── Push-ToElastic.ps1           # Elasticsearch upsert logic
│   ├── Send-Syslog.ps1             # RFC 5424 syslog output
│   └── allowlist.psd1               # Cmdlet allowlist manifest
├── bash/
│   ├── system-audit.sh              # Main entry point
│   ├── modules/                     # One .sh per audit section (sourced)
│   ├── tests/                       # bats/shunit2 unit tests (one per module)
│   │   └── fixtures/                # Sample /etc/passwd, ps output, etc.
│   ├── push-to-elastic.sh           # Elasticsearch upsert logic
│   ├── send-syslog.sh              # RFC 5424 syslog output
│   └── allowlist.txt                # Command allowlist
├── config/
│   ├── config.example.json          # Example config with comments
│   └── index-mapping.json           # Elasticsearch index mapping
├── docs/
│   ├── security-model.md            # SSDF compliance documentation
│   ├── elasticsearch-setup.md       # ES configuration and ingest pipelines
│   ├── syslog-integration.md        # RFC 5424 syslog setup guide
│   └── output-schema.md             # Full JSON schema reference
├── checksums.sha256                 # Integrity manifest
├── checksums.sha256.sig             # GPG signature of integrity manifest
└── CLAUDE.md
```

### PowerShell Module (`powershell/`)

Targets Windows systems. Must work on Windows 10/11 and Server 2016+. No external module dependencies — use only built-in cmdlets and CIM.

**Data to collect:**

- **Local users**: Name, SID, enabled/disabled, last logon, password last set, password expiry, group memberships
- **Local groups**: Name, SID, members (including nested group expansion)
- **Domain context** (if domain-joined): Current domain, domain users/groups visible locally, trust relationships
- **Service accounts**: All services with their logon-as accounts (Local System, Network Service, custom accounts), service state, start type
- **Scheduled tasks**: Task name, author, run-as account, trigger schedule, last run result
- **Running processes**: PID, name, owning user/SID, parent PID, command line, session ID
- **Logon sessions**: Active and cached logon sessions, logon type, authenticating user
- **Privileges and rights**: User rights assignments (SeDebugPrivilege, SeImpersonatePrivilege, etc.), token privileges on running processes
- **Registry/ACL hotspots**: Permissions on sensitive paths (SAM, SECURITY hives, SYSTEM32, Program Files)
- **COM/DCOM objects**: Launch and activation permissions for DCOM objects with non-default ACLs
- **Network shares**: Share name, path, permissions

### Bash Module (`bash/`)

Targets Linux systems. Must work on common distros (Debian/Ubuntu, RHEL/CentOS/Fedora, Arch). POSIX-friendly where possible, with graceful fallbacks when tools are missing.

**Data to collect:**

- **Local users**: Username, UID, GID, shell, home dir, password status (locked, expired, no password), last login
- **Groups**: Name, GID, members
- **Sudoers**: Full parsed sudoers config including includedir files, who can run what, NOPASSWD entries
- **Service accounts**: Users with nologin/false shells, UID ranges indicating system accounts
- **Running processes**: PID, user, command, full command line (from /proc), cgroup, namespace info
- **Systemd services**: Unit name, running user/group, capabilities, protection settings (ProtectSystem, NoNewPrivileges, etc.)
- **Cron jobs**: Per-user crontabs, system cron directories (/etc/cron.*), anacron, systemd timers
- **SUID/SGID binaries**: Full filesystem scan for setuid/setgid executables with ownership info
- **File capabilities**: Files with extended capabilities (getcap)
- **SSH config**: Authorized keys per user, sshd_config settings (PermitRootLogin, PasswordAuthentication, AllowUsers/Groups)
- **PAM configuration**: Active PAM modules, notable settings (pam_wheel, pam_limits)
- **Namespace/container context**: Whether running inside a container, cgroup memberships, active namespaces
- **Network listeners**: Open ports with owning process and user

## Output Format

Both modules produce structured JSON with these top-level keys:

```json
{
  "metadata": {
    "hostname": "",
    "os": "",
    "os_family": "windows|linux",
    "collected_at": "ISO-8601",
    "module_version": "",
    "collector": "powershell|bash",
    "elevated": true,
    "warnings": [],
    "script_version_hash": ""
  },
  "users": [],
  "groups": [],
  "services": [],
  "scheduled_tasks": [],
  "processes": [],
  "logon_sessions": [],
  "privileges": [],
  "permissions": [],
  "network_shares": [],
  "com_dcom": [],
  "domain_context": {},
  "ssh_config": {},
  "sudoers": {},
  "suid_sgid": [],
  "file_capabilities": [],
  "pam_config": {},
  "container_context": {},
  "network_listeners": []
}
```

`script_version_hash` is a composite SHA-256 hash of the main entry point and all module files (sorted by filename, concatenated, then hashed), allowing consumers to verify which version of the tool produced the output. `scheduled_tasks` covers both Windows Task Scheduler tasks and Linux cron jobs / systemd timers. Keys that don't apply to the platform are omitted entirely (not null, not empty array).

Both modules support these output formats via `--format <format>`:

- `json` (default) — structured JSON to stdout or file.
- `text` — human-readable report grouped by section.
- `syslog` — RFC 5424 structured syslog with a JSON payload (see Syslog Output below).

All formats support `--section <name>` to run and output only a specific audit section.

### Syslog Output (RFC 5424)

When `--format syslog` is specified, each audit section is emitted as an individual RFC 5424 syslog message with the full section JSON as the MSG payload.

**Message format:**

```
<PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD-ID SD-PARAMs] JSON_PAYLOAD
```

**Field mapping:**

| RFC 5424 Field | Value |
|---|---|
| PRI | `<38>` (facility=4/security-authorization, severity=6/informational) |
| VERSION | `1` |
| TIMESTAMP | ISO-8601 with timezone (e.g., `2026-03-04T12:00:00.000Z`) |
| HOSTNAME | Audited system hostname |
| APP-NAME | `system-access-audit` |
| PROCID | PID of the audit script |
| MSGID | Section name (e.g., `users`, `services`, `processes`) |
| SD-ELEMENT | `[audit@<PEN> version="<module_version>" section="<section_name>" format="json"]` (replace `<PEN>` with your IANA Private Enterprise Number, or use `audit@0` for development/testing) |
| MSG | The section's JSON object, UTF-8 BOM prefixed per RFC 5424 §6.4 |

**Transport:**

- `--syslog-target <host:port>` — send via UDP (default) or TCP (`--syslog-proto tcp`) to a remote syslog collector.
- `--syslog-target local` — write to the local syslog socket (`/dev/log` on Linux, Windows Event Log application channel on Windows).
- If no `--syslog-target` is specified with `--format syslog`, messages are written to stdout in RFC 5424 wire format (one message per line) for piping to a collector.
- Syslog transport is **outbound-only** (no listeners) and subject to the same network restrictions as Elasticsearch — SSDF read-only rules apply.

**Implementation:**

- PowerShell: Build the RFC 5424 header string manually, append `ConvertTo-Json` output. Use `[System.Net.Sockets.UdpClient]` or `[System.Net.Sockets.TcpClient]` for remote targets.
- Bash: Build the header with `printf`, append `jq`/manual JSON output. Use `logger` for local syslog, `nc`/`ncat` for remote targets (check availability, fall back gracefully). Bash built-in `/dev/udp` redirection may be used as a last-resort fallback for UDP transport when `nc` is unavailable — this is a shell built-in, not an external command, and does not require an allowlist entry.
- Each audit section becomes one syslog message. The `metadata` section is always sent first. For UDP transport, messages exceeding 64KB must be split per-subsection with a sequence SD-PARAM (`seq="1"`, `seq="2"`, etc.) since UDP datagrams have a practical size limit. TCP transport (RFC 6587) has no such limit and should send the full section as a single framed message.

## Coding Conventions

### General

- **Modularity**: Every audit section lives in its own file (one `.ps1` or `.sh` per section in `modules/`). Each file exports exactly one function that accepts configuration parameters and returns a structured object/JSON blob.
- **No credentials in code or output.** Password hashes, tokens, and secrets must never appear in output.
- **Comments**: Explain *why*, not *what*. Document which OS versions a workaround targets.
- **Error handling**: Every collection function handles access-denied gracefully and logs it in the section's `errors` array. Never stop the entire audit because one section fails.

### PowerShell

- Use `[CmdletBinding()]` with proper parameter sets.
- Wrap CIM calls in try/catch.
- Use `#Requires -RunAsAdministrator` where elevation is needed.
- Prefer CIM over WMI.
- Output objects, not formatted strings.
- Each module function must be independently importable via `Import-Module` or dot-sourcing.

### Bash

- The main entry point (`system-audit.sh`) sets `set -euo pipefail`. Module files must NOT set shell options — they inherit from the caller.
- Check for tool existence before calling (`command -v`).
- Use functions for each audit section.
- Quote all variables.
- Main entry point uses `#!/usr/bin/env bash`. Module files have no shebang (they are sourced, not executed directly).
- Each module file must be sourceable independently and expose a single collection function (e.g., `collect_users`, `collect_services`).

## Testing

**Every function must have a corresponding unit test.** No function — collection, output, or transport — is considered complete without a passing test. This includes `Push-ToElastic`, `Send-Syslog`, and all collection modules. Tests live alongside their modules:

```
├── powershell/
│   ├── modules/
│   │   ├── Get-LocalUsers.ps1
│   │   └── ...
│   └── tests/
│       ├── Get-LocalUsers.Tests.ps1    # Pester test
│       ├── Push-ToElastic.Tests.ps1    # ES transport tests
│       ├── Send-Syslog.Tests.ps1       # RFC 5424 output tests
│       └── ...
├── bash/
│   ├── modules/
│   │   ├── collect_users.sh
│   │   └── ...
│   └── tests/
│       ├── test_collect_users.sh        # bats or shunit2 test
│       ├── test_push_to_elastic.sh      # ES transport tests
│       ├── test_send_syslog.sh          # RFC 5424 output tests
│       └── ...
```

### Unit Test Requirements

1. **One test file per module function.** Named `<FunctionName>.Tests.ps1` (Pester) or `test_<function_name>.sh` (bats/shunit2).
2. **Minimum test cases for collection functions:**
   - **Happy path**: Function returns valid structured output with expected keys and types.
   - **Graceful degradation**: Function returns an `errors` array entry (not an exception/exit) when access is denied or a required tool is missing.
   - **Output schema validation**: Returned JSON conforms to the expected schema — correct key names, correct types, no extraneous keys.
   - **Read-only verification**: Test confirms the function does not call any command outside the allowlist. PowerShell: mock disallowed cmdlets and assert they are never invoked. Bash: wrap disallowed commands and assert zero calls.
3. **Minimum test cases for transport functions** (`Push-ToElastic`, `Send-Syslog`):
   - **Successful delivery**: Function sends correct payload to a mock endpoint and reports success.
   - **Connection failure**: Function handles unreachable endpoint gracefully — returns an error status, does not throw/exit.
   - **Authentication failure**: Function handles 401/403 from Elasticsearch or TLS cert rejection without crashing or leaking credentials in error output.
   - **Fallback behavior**: When ES push fails, the fallback local file is created with restrictive permissions and valid JSON content.
   - **Syslog format compliance**: Validate RFC 5424 header structure (PRI, VERSION, TIMESTAMP format, SD-ELEMENT syntax) and that the MSG portion is valid JSON.
   - **TLS enforcement**: Function rejects plain HTTP endpoints unless `--insecure` is explicitly set.
4. **Mock external state.** Tests must not depend on the live system's users, processes, or services. Use fixture data or mocks:
   - PowerShell: Use Pester `Mock` for CIM/WMI calls, `Invoke-RestMethod`, and filesystem access.
   - Bash: Override commands with shell functions or use test fixtures in a `tests/fixtures/` directory (e.g., sample `/etc/passwd`, sample `ps` output, mock `curl` responses).
5. **Tests must be runnable without elevation.** All system calls are mocked, so no root/admin required.

### Integration Tests

- `--section <name>` flag works and produces output for only that section.
- Full audit run produces valid composite JSON with all expected top-level keys.
- Elasticsearch push with a mock endpoint verifies upsert behavior, TLS validation, and error handling.
- Syslog output with a mock receiver verifies RFC 5424 compliance and JSON payload integrity.
- Elevated vs. non-elevated execution produces correct `warnings` in metadata.
- Read-only compliance: run under `strace` (Linux) / `ProcMon` (Windows) and confirm no write syscalls to system paths.

### Running Tests

- PowerShell: `Invoke-Pester -Path ./powershell/tests/ -Output Detailed`
- Bash: `bats ./bash/tests/` or `shunit2` runner
- CI must run the full test suite on every PR. Tests are a merge gate — failures block merge.
