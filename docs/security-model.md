# Security Model — NIST SSDF SP 800-218 Compliance

This document describes how the System Access Audit Tool implements the NIST Secure Software Development Framework (SSDF) SP 800-218.

## Threat Model

These scripts run with elevated privileges on production systems. The primary threat is a malicious actor modifying the scripts to write, change, or exfiltrate data under the cover of a "legitimate audit tool."

**Trust boundary:** The scripts themselves. They must be verifiably read-only and incapable of mutation.

**Attack surfaces:**
- Tampered script files (supply chain)
- Command injection via system-derived values (hostnames, usernames, paths)
- Credential leakage through audit output or error messages
- Network exfiltration disguised as legitimate Elasticsearch/syslog push

## PO — Prepare the Organization

### Threat Awareness

All contributors must understand:
- Scripts execute with root/Administrator privileges
- Output may traverse untrusted networks (Elasticsearch, syslog)
- System-derived strings are untrusted input (hostnames, user descriptions, command lines)

### Development Environment

- Main branch requires signed commits
- No force-push to main
- Pull requests require review
- CI runs the full test suite — failures block merge

## PS — Protect the Software

### Code Signing

**PowerShell:**
- All released `.ps1` files are Authenticode-signed
- Execution policy should be set to `AllSigned` or `RemoteSigned` on target systems
- Verify with: `Get-AuthenticodeSignature .\Invoke-SystemAudit.ps1`

**Bash:**
- All source files have SHA-256 checksums recorded in `checksums.sha256`
- The checksum manifest is GPG-signed: `checksums.sha256.sig`
- Verify with: `gpg --verify checksums.sha256.sig checksums.sha256 && sha256sum -c checksums.sha256`

### Integrity Verification

Both entry points support a `--verify` flag:

```bash
# Linux
bash system-audit.sh --verify

# Windows
.\Invoke-SystemAudit.ps1 -Verify
```

This checks:
1. GPG signature on the checksum manifest (if `.sig` file exists)
2. SHA-256 hash of every source file against the manifest
3. Exits with non-zero status on any mismatch

### Script Version Hash

Every audit output includes `metadata.script_version_hash` — a composite SHA-256 of all source files (sorted by filename, concatenated, then hashed). This allows consumers to verify which exact version of the tool produced a given audit document.

## PW — Produce Well-Secured Software

### Read-Only Enforcement

**Rule: No write operations to the target system.**

Scripts must never:
- Create, modify, or delete files, directories, or registry keys on the target
- Create, modify, or delete users, groups, services, tasks, or firewall rules
- Start, stop, or restart services or processes
- Modify permissions, ACLs, or ownership
- Send network traffic except to configured Elasticsearch/syslog endpoints
- Load kernel modules or drivers
- Call any API or syscall that mutates system state

**Exceptions:**
- Temp files for intermediate JSON assembly (see Temp File Rules below)
- Fallback output files when Elasticsearch push fails (written to temp directory)
- `secedit.exe /export` writes to a temp file (Windows user rights enumeration)

### Command Allowlists

Each platform maintains an explicit allowlist. Any command not on the list is a security finding.

**PowerShell allowlist** (`powershell/allowlist.psd1`):
- `Get-*` cmdlets (read-only)
- `ConvertTo-Json`, `ConvertFrom-Json`, `ConvertFrom-Csv`
- `Invoke-CimMethod` (read-only methods only: `GetOwner`, `GetOwnerSid`, `GetSecurityDescriptor`)
- `Invoke-RestMethod` (Elasticsearch only — GET/HEAD/PUT, no DELETE)
- `[System.Net.Sockets.UdpClient]`, `[System.Net.Sockets.TcpClient]` (syslog)
- `[System.Diagnostics.EventLog]` (local syslog on Windows)
- Temp file management: `[System.IO.Path]::*`, `[System.IO.File]::WriteAllText/Delete`, `[System.IO.Directory]::CreateDirectory/Delete`
- External commands: `gpg --verify`, `secedit.exe /export`, `schtasks.exe /Query`

**Forbidden PowerShell prefixes:** `Set-*`, `New-*`, `Remove-*`, `Start-*`, `Stop-*`, `Restart-*`, `Enable-*`, `Disable-*`, `Add-*`, `Invoke-Expression`, `Invoke-Command`

**Bash allowlist** (`bash/allowlist.txt`):
- Read-only system commands: `cat`, `awk`, `sed` (no `-i`), `grep`, `find` (no `-delete`), `id`, `who`, `w`, `last`, `lastlog`, `getent`, `ps`, `ss`, `ip`, `stat`, `getcap`, `ls`, `readlink`, `systemctl show/status/list-*`, `journalctl`, `crontab -l`, `visudo -c`, `uname`, `hostname`, `date`
- Data processing: `cut`, `sort`, `uniq`, `tr`, `head`, `tail`, `wc`, `dirname`, `basename`, `printf`, `jq`
- Temp files: `mktemp`
- Integrity: `sha256sum`/`shasum`, `gpg`
- Network output: `curl`/`wget` (Elasticsearch only), `logger` (local syslog), `nc`/`ncat` (remote syslog)
- Cleanup: `rm -rf` (temp directory only, validated path)

**Forbidden bash commands:** `rm` (outside temp cleanup), `mv`, `cp`, `chmod`, `chown`, `chgrp`, `mkdir`, `mkfs`, `dd`, `mount`, `umount`, `kill`, `pkill`, `useradd`, `usermod`, `userdel`, `groupadd`, `iptables`, `systemctl start/stop/enable/disable`, `sed -i`, `tee` (to system paths)

### Input Sanitization

- No `eval` or `Invoke-Expression` anywhere in the codebase
- No backtick expansion of untrusted input in bash
- No unquoted variables in bash (enforced by `set -u`)
- CIM queries use parameterized filters where possible
- JSON construction uses `jq --arg` (bash) or `ConvertTo-Json` (PowerShell), never string interpolation into JSON

### No Network Listeners

Scripts must not bind to any port or socket. All network operations are outbound-only (Elasticsearch PUT, syslog UDP/TCP send).

### Credential Handling

**Target system credentials:** Scripts never read, store, or transmit passwords, password hashes, tokens, or private keys from the audited system. The `password_status` field reports locked/expired/unknown — never the actual hash.

**Tool credentials** (Elasticsearch API key, syslog TLS certs):
- Read from environment variables or a config file with 600/owner-only permissions
- Never from command-line arguments (visible in process listings)
- Never logged, echoed, or included in audit output
- Held in memory only for the duration of the network call

**Config file permission validation:**
- Linux: `stat -c '%a'` must return `600`; refuse to read if permissions are more open
- Windows: `Get-Acl` verifies only owner and SYSTEM/Administrators have access

### Temp File Rules

**Linux:**
- Create temp directory: `mktemp -d /tmp/system-audit-XXXXXX` (mode 700)
- Create temp files within it using `mktemp`
- `EXIT` trap cleans up with `rm -rf` — path validated as `/tmp/system-audit-*` before deletion
- Temp files hold only intermediate JSON assembly

**Windows:**
- Create temp subdirectory: `[System.IO.Directory]::CreateDirectory(...)` under `[System.IO.Path]::GetTempPath()`
- Create temp files within the subdirectory
- `finally` block cleans up with `[System.IO.Directory]::Delete($path, $true)` — path validated as under `GetTempPath()`
- `secedit.exe /export` temp output is cleaned up in its own `finally` block

## RV — Respond to Vulnerabilities

### Error Reporting

- Every collection function returns an `errors` array — access denied, missing tools, and unexpected exceptions are logged there
- Errors are never silently swallowed (empty `catch {}` blocks include comments explaining why)
- The `metadata.warnings` array accumulates all section errors for top-level visibility
- Non-elevated execution produces a warning: "Running without elevation — results may be incomplete"

### Degraded Mode

When a section fails, the audit continues with remaining sections. The failed section's errors appear in `metadata.warnings`. This ensures partial data is always available rather than an all-or-nothing failure.

### Dependency Checks

- Bash: `command -v` checks before calling optional tools (`getcap`, `ss`, `systemctl`)
- PowerShell: CIM namespace availability checked before scheduled task enumeration, with `schtasks.exe` fallback

## Verification Checklist

For code reviewers and security auditors:

- [ ] No `Set-*`, `New-*`, `Remove-*`, `Start-*`, `Stop-*` cmdlets in PowerShell source
- [ ] No `rm`, `mv`, `cp`, `chmod`, `chown`, `sed -i` in bash source (outside temp cleanup)
- [ ] No `eval`, `Invoke-Expression`, or `Invoke-Command` anywhere
- [ ] No password hashes, tokens, or private keys in output
- [ ] All CIM methods are read-only (`GetOwner`, `GetOwnerSid`, `GetSecurityDescriptor`)
- [ ] All `Invoke-RestMethod` calls target Elasticsearch endpoints only (PUT/GET/HEAD)
- [ ] All network calls are outbound-only — no `bind()`, no listeners
- [ ] Temp files are created under validated temp paths and cleaned up on exit
- [ ] Config file permissions are validated before reading
- [ ] `--verify` flag correctly validates checksums and GPG signature
- [ ] Unit tests include read-only verification (mock forbidden commands, assert zero calls)
