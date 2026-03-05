# Elasticsearch Setup Guide

This document covers configuring Elasticsearch to receive audit data from the System Access Audit Tool.

## Prerequisites

- Elasticsearch 7.x or 8.x
- HTTPS enabled (required — the tool rejects plain HTTP by default)
- An API key or credentials for authentication

## Quick Start

### 1. Create an API Key

```bash
curl -X POST "https://es.example.com:9200/_security/api_key" \
  -H "Content-Type: application/json" \
  -u admin:password \
  -d '{
    "name": "system-audit-tool",
    "role_descriptors": {
      "audit_writer": {
        "cluster": ["monitor"],
        "index": [
          {
            "names": ["system-access-audit"],
            "privileges": ["create_index", "index", "read"]
          }
        ]
      }
    }
  }'
```

Save the returned `encoded` value — this is your API key.

### 2. Configure the Tool

**Option A: Environment variables**

```bash
export AUDIT_ES_URL="https://es.example.com:9200"
export AUDIT_ES_INDEX="system-access-audit"
export AUDIT_ES_API_KEY="<encoded-api-key>"
```

**Option B: Config file**

Linux: `~/.audit-tool/config.json` or `/etc/audit-tool/config.json`
Windows: `%USERPROFILE%\.audit-tool\config.json` or `C:\ProgramData\audit-tool\config.json`

```json
{
  "elasticsearch": {
    "url": "https://es.example.com:9200",
    "index": "system-access-audit",
    "api_key": "<encoded-api-key>"
  }
}
```

**Important:** The config file must have restrictive permissions:
- Linux: `chmod 600 ~/.audit-tool/config.json`
- Windows: Owner-only ACL (remove inherited permissions for other users)

The tool will refuse to read the config if permissions are too open.

### 3. Run the Audit with Push

```bash
# Linux
bash system-audit.sh --push

# Windows
.\Invoke-SystemAudit.ps1 -Push
```

## Index and Mapping

### Default Index Name

`system-access-audit` — override with `AUDIT_ES_INDEX` or config file.

### Automatic Index Creation

On first push, the tool checks if the index exists (`HEAD /<index>`). If it returns 404, the tool creates it with the explicit mapping from `config/index-mapping.json`. Race conditions (another process creates the index simultaneously) are handled gracefully via `resource_already_exists_exception`.

### Manual Index Creation

If you prefer to create the index manually:

```bash
curl -X PUT "https://es.example.com:9200/system-access-audit" \
  -H "Content-Type: application/json" \
  -d @config/index-mapping.json
```

### Mapping Highlights

The mapping in `config/index-mapping.json` defines types for both Linux and Windows fields:

| Field | Type | Notes |
|-------|------|-------|
| `metadata.collected_at` | `date` | ISO-8601 timestamp |
| `metadata.hostname` | `keyword` | Exact match for filtering |
| `users[].name` / `users[].username` | `keyword` | User identity |
| `users[].sid` | `keyword` | Windows SID |
| `users[].uid` | `integer` | Linux UID |
| `processes[].pid` | `integer` | Process ID |
| `processes[].command_line` | `text` + `keyword` sub-field | Full-text search + exact match |
| `services[].logon_account` | `keyword` | Service run-as account |
| `services[].unit` | `keyword` | Linux systemd unit name |

## Document Identity and Upsert

### Deterministic Document ID

Each audit run produces a single document per host. The document ID is:

```
_id = SHA-256(lowercase(hostname) + ":" + os_family)
```

Where `os_family` is `linux` or `windows`.

This means:
- First run for a host creates the document
- Subsequent runs fully replace the existing document
- The tool captures current state, not history

### Upsert Behavior

The tool uses `PUT /<index>/_doc/<id>` which is an unconditional full-document replace. No partial updates, no merge conflicts.

## TLS Configuration

### Default Behavior

The tool requires HTTPS and validates TLS certificates. Self-signed certificates will cause the push to fail.

### Lab / Self-Signed Certificates

For lab environments with self-signed certs:

```bash
# Linux
bash system-audit.sh --push --insecure

# Windows
.\Invoke-SystemAudit.ps1 -Push -Insecure
```

A visible warning is emitted: `TLS certificate validation disabled — use only in lab environments`

**Never use `--insecure` in production.**

## Fallback Behavior

When the Elasticsearch push fails (connection error, auth failure, server error), the tool:

1. Writes the full JSON payload to a local fallback file:
   - Linux: `/tmp/system-audit-XXXXXX/audit-fallback-<hostname>-<timestamp>.json` (mode 600)
   - Windows: `%TEMP%\audit-fallback-<hostname>-<timestamp>.json`
2. Reports the fallback file path in stderr/warning output
3. The audit itself still completes and outputs normally

To retry the push manually:

```bash
# Linux
curl -X PUT "https://es.example.com:9200/system-access-audit/_doc/<doc-id>" \
  -H "Content-Type: application/json" \
  -H "Authorization: ApiKey <key>" \
  -d @/tmp/system-audit-XXXXXX/audit-fallback-hostname-20260304120000.json
```

## Historical Tracking

The tool captures current state — each push replaces the previous document for that host. For historical tracking, configure an Elasticsearch ingest pipeline to copy documents to a time-series index:

```json
PUT _ingest/pipeline/audit-history
{
  "description": "Copy audit documents to time-series index",
  "processors": [
    {
      "set": {
        "field": "_index",
        "value": "system-access-audit-history-{{{metadata.collected_at}}}"
      }
    }
  ]
}
```

Then set the pipeline on the main index:

```json
PUT system-access-audit/_settings
{
  "index.default_pipeline": "audit-history"
}
```

This keeps the main index as a "latest state" view while preserving history in dated indices. Configure an ILM policy on the history indices for retention management.

## Kibana Dashboards

Useful visualizations:

- **User account summary**: Count of enabled/disabled/locked accounts per host
- **Service account audit**: Services running as non-default accounts (not LocalSystem/root)
- **SUID/SGID inventory**: Setuid binaries across all Linux hosts
- **Privilege assignments**: Hosts where users hold SeDebugPrivilege, SeImpersonatePrivilege
- **Network listener map**: Open ports with owning processes across the fleet
- **Elevation warnings**: Hosts where the audit ran without elevation

## Troubleshooting

### "No Elasticsearch URL configured"
Set `AUDIT_ES_URL` environment variable or pass `--config-path` / `-ConfigPath` pointing to a valid config file.

### "Config file permissions too open"
Run `chmod 600 <config-file>` (Linux) or restrict the file ACL to owner-only (Windows).

### "Plain HTTP not allowed"
The tool enforces HTTPS. Use `--insecure` only for lab environments with self-signed certs. Never use plain HTTP for production audit data.

### "Authentication failed (HTTP 401/403)"
Verify your API key has the required privileges: `create_index`, `index`, and `read` on the target index.

### Fallback file appears after every run
Check connectivity to Elasticsearch, verify the URL is correct, and confirm the API key is valid. The fallback file contains the full audit payload for manual retry.
