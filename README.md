# System Access Audit Tool

Read-only security audit tool for Windows and Linux. Collects user accounts, service accounts, running processes, privileges, and more — then outputs structured JSON, a human-readable text report, or RFC 5424 syslog. Results can be pushed to Elasticsearch.

> **Requires elevation for complete results.** Running without admin/root will still succeed but will skip privileged paths (registry hives, SAM, shadow file) and note them in `metadata.warnings`.

---

## Windows (PowerShell)

**Requirements:** PowerShell 5.1+, Windows 10/11 or Server 2016+

### Quick start

```powershell
# Full audit — JSON to stdout (run from an elevated prompt for complete results)
powershell -ExecutionPolicy Bypass -File .\powershell\Invoke-SystemAudit.ps1

# Save output to a file
powershell -ExecutionPolicy Bypass -File .\powershell\Invoke-SystemAudit.ps1 -Output audit.json

# Human-readable text report
powershell -ExecutionPolicy Bypass -File .\powershell\Invoke-SystemAudit.ps1 -Format text
```

### Run a single section

Valid section names: `users`, `groups`, `domain_context`, `services`, `scheduled_tasks`, `processes`, `logon_sessions`, `privileges`, `permissions`, `com_dcom`, `network_shares`

```powershell
powershell -ExecutionPolicy Bypass -File .\powershell\Invoke-SystemAudit.ps1 -Section users
powershell -ExecutionPolicy Bypass -File .\powershell\Invoke-SystemAudit.ps1 -Section processes
powershell -ExecutionPolicy Bypass -File .\powershell\Invoke-SystemAudit.ps1 -Section privileges
```

### Push to Elasticsearch

```powershell
# Using environment variables
$env:AUDIT_ES_URL   = "https://elasticsearch.example.com:9200"
$env:AUDIT_ES_INDEX = "system-access-audit"
$env:AUDIT_ES_API_KEY = "your_api_key"
powershell -ExecutionPolicy Bypass -File .\powershell\Invoke-SystemAudit.ps1 -Push

# Using a config file (must be owner-only permissions)
powershell -ExecutionPolicy Bypass -File .\powershell\Invoke-SystemAudit.ps1 -Push -ConfigPath "$env:USERPROFILE\.audit-tool\config.json"

# Self-signed cert in a lab environment
powershell -ExecutionPolicy Bypass -File .\powershell\Invoke-SystemAudit.ps1 -Push -Insecure
```

### Syslog output (RFC 5424)

```powershell
# Send to a remote syslog collector over UDP
powershell -ExecutionPolicy Bypass -File .\powershell\Invoke-SystemAudit.ps1 -Format syslog -SyslogTarget "syslog.example.com:514"

# Send over TCP
powershell -ExecutionPolicy Bypass -File .\powershell\Invoke-SystemAudit.ps1 -Format syslog -SyslogTarget "syslog.example.com:514" -SyslogProto tcp

# Print RFC 5424 wire format to stdout (pipe to your own collector)
powershell -ExecutionPolicy Bypass -File .\powershell\Invoke-SystemAudit.ps1 -Format syslog
```

### Integrity verification

```powershell
powershell -ExecutionPolicy Bypass -File .\powershell\Invoke-SystemAudit.ps1 -Verify
```

### Run unit tests (Pester)

```powershell
powershell -ExecutionPolicy Bypass -Command "Import-Module Pester -Force; Invoke-Pester -Path .\powershell\tests\ -Output Detailed"
```

### Signing scripts for production

Before deploying to production systems, all `.ps1` files must be Authenticode-signed. See **[docs/powershell-signing.md](docs/powershell-signing.md)** for the full workflow — certificate options (enterprise PKI, commercial CA, or self-signed for testing), signing all scripts in one pass with a timestamp authority, verifying signatures, and configuring execution policy.

Quick reference once you have a code-signing cert:

```powershell
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Select-Object -First 1

Get-ChildItem -Path .\powershell -Recurse -Filter *.ps1 | ForEach-Object {
    Set-AuthenticodeSignature -FilePath $_.FullName -Certificate $cert `
        -TimestampServer "http://timestamp.digicert.com" -HashAlgorithm SHA256
}
```

---

## Linux (Bash)

**Requirements:** bash, `jq`, and common POSIX tools (`ps`, `ss`, `id`, `stat`, etc.). Install `bats-core` to run tests.

```bash
# Make executable (first time only)
chmod +x bash/system-audit.sh

# Full audit — JSON to stdout (run as root for complete results)
sudo bash/system-audit.sh

# Save output to a file
sudo bash/system-audit.sh --output audit.json

# Human-readable text report
sudo bash/system-audit.sh --format text
```

### Run a single section

Valid section names: `users`, `groups`, `sudoers`, `services`, `scheduled_tasks`, `processes`, `logon_sessions`, `ssh_config`, `pam_config`, `suid_sgid`, `file_capabilities`, `permissions`, `container_context`, `network_listeners`

```bash
sudo bash/system-audit.sh --section users
sudo bash/system-audit.sh --section network_listeners
sudo bash/system-audit.sh --section suid_sgid
```

### Push to Elasticsearch

```bash
# Using environment variables
export AUDIT_ES_URL="https://elasticsearch.example.com:9200"
export AUDIT_ES_INDEX="system-access-audit"
export AUDIT_ES_API_KEY="your_api_key"
sudo bash/system-audit.sh --push

# Using a config file (must be chmod 600)
sudo bash/system-audit.sh --push --config /etc/audit-tool/config.json

# Self-signed cert in a lab environment
sudo bash/system-audit.sh --push --insecure
```

### Syslog output (RFC 5424)

```bash
# Send to a remote syslog collector over UDP
sudo bash/system-audit.sh --format syslog --syslog-target syslog.example.com:514

# Send over TCP
sudo bash/system-audit.sh --format syslog --syslog-target syslog.example.com:514 --syslog-proto tcp

# Print RFC 5424 wire format to stdout
sudo bash/system-audit.sh --format syslog
```

### Integrity verification

```bash
bash/system-audit.sh --verify
```

### Run unit tests (bats)

```bash
bats bash/tests/
```

---

## Elasticsearch config file

Copy `config/config.example.json` to `~/.audit-tool/config.json` (Linux) or `%USERPROFILE%\.audit-tool\config.json` (Windows) and fill in your values.

```json
{
  "elasticsearch": {
    "url": "https://elasticsearch.example.com:9200",
    "index": "system-access-audit",
    "api_key": "YOUR_API_KEY_HERE"
  },
  "syslog": {
    "target": "syslog.example.com:514",
    "protocol": "udp"
  }
}
```

**Linux:** `chmod 600 ~/.audit-tool/config.json` — the tool will refuse to read the file if permissions are too open.

**Windows:** The tool checks that only the owner has access. Set this with:
```powershell
icacls "$env:USERPROFILE\.audit-tool\config.json" /inheritance:r /grant:r "${env:USERNAME}:(R)"
```

---

## Environment variables

All three can be used instead of a config file. Never pass credentials as command-line arguments — they appear in process listings.

| Variable | Description |
|---|---|
| `AUDIT_ES_URL` | Elasticsearch base URL (HTTPS only) |
| `AUDIT_ES_INDEX` | Index name (default: `system-access-audit`) |
| `AUDIT_ES_API_KEY` | API key for authentication |

---

## Output format

Both scripts produce the same JSON schema:

```json
{
  "metadata": {
    "hostname": "DESKTOP-ILHU80U",
    "os": "Microsoft Windows 11 Pro",
    "os_family": "windows",
    "collected_at": "2026-03-05T20:05:47Z",
    "module_version": "1.0.0",
    "collector": "powershell",
    "elevated": true,
    "warnings": [],
    "script_version_hash": "805606a6..."
  },
  "users": [...],
  "groups": [...],
  "services": [...],
  "processes": [...],
  "...": "..."
}
```

Each section includes an `errors` array for any access-denied or missing-tool conditions encountered during collection. A partial result with errors is always preferable to a hard stop.

Document IDs in Elasticsearch are deterministic (`SHA-256(hostname:os_family)`), so repeated runs upsert the same document rather than creating duplicates.

---

## Project structure

```
├── powershell/
│   ├── Invoke-SystemAudit.ps1      # Main entry point
│   ├── Push-ToElastic.ps1          # Elasticsearch transport
│   ├── Send-Syslog.ps1             # RFC 5424 syslog transport
│   ├── modules/                    # One .ps1 per audit section
│   ├── tests/                      # Pester unit tests
│   └── allowlist.psd1              # Cmdlet allowlist manifest
├── bash/
│   ├── system-audit.sh             # Main entry point
│   ├── push-to-elastic.sh          # Elasticsearch transport
│   ├── send-syslog.sh              # RFC 5424 syslog transport
│   ├── modules/                    # One .sh per audit section
│   ├── tests/                      # bats unit tests
│   └── allowlist.txt               # Command allowlist
├── config/
│   ├── config.example.json         # Example config file
│   └── index-mapping.json          # Elasticsearch index mapping
└── docs/
    ├── powershell-signing.md       # Authenticode signing guide
    ├── security-model.md           # SSDF compliance documentation
    ├── elasticsearch-setup.md      # ES configuration and ingest pipelines
    ├── syslog-integration.md       # RFC 5424 syslog setup guide
    └── output-schema.md            # Full JSON schema reference
```

---

## Further reading

| Document | Description |
|---|---|
| [docs/powershell-signing.md](docs/powershell-signing.md) | Authenticode signing — certificates, signing workflow, execution policy |
| [docs/security-model.md](docs/security-model.md) | SSDF compliance, read-only enforcement, allowlisted commands |
| [docs/elasticsearch-setup.md](docs/elasticsearch-setup.md) | Index mapping, ingest pipelines, retention |
| [docs/syslog-integration.md](docs/syslog-integration.md) | RFC 5424 collector configuration |
| [docs/output-schema.md](docs/output-schema.md) | Full JSON schema for all sections |
