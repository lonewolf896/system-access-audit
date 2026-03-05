# Syslog Integration Guide — RFC 5424

This document covers configuring the System Access Audit Tool to send audit data as RFC 5424 structured syslog messages.

## Overview

When `--format syslog` is specified, each audit section is emitted as an individual RFC 5424 syslog message with the full section JSON as the MSG payload.

## Message Format

```
<PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD-ID SD-PARAMs] BOM JSON_PAYLOAD
```

### Field Mapping

| RFC 5424 Field | Value | Example |
|----------------|-------|---------|
| PRI | `<38>` | facility=4 (security-authorization), severity=6 (informational) |
| VERSION | `1` | RFC 5424 version |
| TIMESTAMP | ISO-8601 with timezone | `2026-03-04T12:00:00.000Z` |
| HOSTNAME | Audited system hostname | `webserver01` |
| APP-NAME | `system-access-audit` | Fixed |
| PROCID | PID of the audit script | `12345` |
| MSGID | Section name | `users`, `services`, `processes` |
| SD-ELEMENT | Structured data (see below) | `[audit@0 version="1.0.0" section="users" format="json"]` |
| MSG | UTF-8 BOM + section JSON | `\xEF\xBB\xBF{"username":"root",...}` |

### Structured Data Element

```
[audit@<PEN> version="<module_version>" section="<section_name>" format="json"]
```

- `PEN`: IANA Private Enterprise Number. Default `0` for development/testing. Replace with your organization's PEN in production.
- `version`: Tool version (e.g., `1.0.0`)
- `section`: Audit section name (e.g., `users`, `services`, `processes`)
- `format`: Always `json`
- `seq`: Added for UDP split messages (e.g., `seq="1"`, `seq="2"`)

### UTF-8 BOM

Per RFC 5424 section 6.4, the MSG portion is prefixed with a UTF-8 BOM (`\xEF\xBB\xBF`) to indicate UTF-8 encoding.

## Usage

### Stdout Mode (Default)

Messages are written to stdout in RFC 5424 wire format, one per line. Useful for piping to a collector.

```bash
# Linux
bash system-audit.sh --format syslog

# Windows
.\Invoke-SystemAudit.ps1 -Format syslog

# Pipe to a file for later forwarding
bash system-audit.sh --format syslog > /var/log/audit-syslog.log
```

### Remote Target — UDP

```bash
# Linux
bash system-audit.sh --format syslog --syslog-target syslog.example.com:514

# Windows
.\Invoke-SystemAudit.ps1 -Format syslog -SyslogTarget "syslog.example.com:514"
```

UDP is the default protocol. Messages exceeding 48KB are split into multiple datagrams with sequence numbers in the structured data (`seq="1"`, `seq="2"`, etc.).

### Remote Target — TCP

```bash
# Linux
bash system-audit.sh --format syslog --syslog-target syslog.example.com:6514 --syslog-proto tcp

# Windows
.\Invoke-SystemAudit.ps1 -Format syslog -SyslogTarget "syslog.example.com:6514" -SyslogProto tcp
```

TCP transport uses RFC 6587 octet-counting framing:
```
<message-length> <space> <message>
```

No message splitting is needed for TCP — the full section is sent as a single framed message.

### Local Syslog

```bash
# Linux — uses logger command
bash system-audit.sh --format syslog --syslog-target local

# Windows — writes to Windows Event Log (Application channel)
.\Invoke-SystemAudit.ps1 -Format syslog -SyslogTarget local
```

**Linux:** Uses the `logger` command to write to `/dev/log`. Falls back to stdout if `logger` is not available.

**Windows:** Writes to the Windows Event Log Application channel using the source `SystemAccessAudit`. The Event Log source must be pre-created by an administrator:
```powershell
New-EventLog -LogName Application -Source SystemAccessAudit
```

### Single Section

```bash
# Send only the users section
bash system-audit.sh --format syslog --section users --syslog-target syslog.example.com:514
```

## Message Ordering

1. The `metadata` section is always sent first
2. Remaining sections follow in alphabetical order

This allows receivers to process metadata (hostname, OS, timestamp, warnings) before section data arrives.

## Section Names (MSGID Values)

| MSGID | Description | Platform |
|-------|-------------|----------|
| `metadata` | Audit metadata, hostname, OS, warnings | Both |
| `users` | Local user accounts | Both |
| `groups` | Local groups and members | Both |
| `services` | Services/systemd units with logon accounts | Both |
| `scheduled_tasks` | Scheduled tasks / cron jobs / systemd timers | Both |
| `processes` | Running processes with owners | Both |
| `logon_sessions` | Active logon sessions | Both |
| `privileges` | User rights assignments | Windows |
| `permissions` | ACLs on sensitive paths | Both |
| `network_shares` | SMB shares with permissions | Windows |
| `com_dcom` | COM/DCOM launch/activation permissions | Windows |
| `domain_context` | Domain membership and trusts | Windows |
| `sudoers` | Parsed sudoers configuration | Linux |
| `ssh_config` | SSHD settings and authorized keys | Linux |
| `pam_config` | PAM module configuration | Linux |
| `suid_sgid` | Setuid/setgid binaries | Linux |
| `file_capabilities` | Files with extended capabilities | Linux |
| `container_context` | Container/namespace detection | Linux |
| `network_listeners` | Open ports with owning processes | Linux |

## Receiver Configuration Examples

### rsyslog

```
# /etc/rsyslog.d/50-audit.conf
# Receive on TCP port 6514
module(load="imtcp")
input(type="imtcp" port="6514")

# Filter by APP-NAME and write to dedicated file
if $app-name == 'system-access-audit' then {
    action(type="omfile" file="/var/log/system-audit.log")
    stop
}
```

### syslog-ng

```
# Receive on UDP port 514
source s_audit {
    udp(port(514));
};

# Filter by program name
filter f_audit {
    program("system-access-audit");
};

# Write to file
destination d_audit {
    file("/var/log/system-audit.log");
};

log {
    source(s_audit);
    filter(f_audit);
    destination(d_audit);
};
```

### Splunk (HEC via syslog)

Configure a syslog input on Splunk listening for RFC 5424 messages. Set the sourcetype to `syslog` and create field extractions for the structured data element:

```
[audit_extraction]
REGEX = \[audit@\d+ version="(?<audit_version>[^"]+)" section="(?<audit_section>[^"]+)" format="(?<audit_format>[^"]+)"\]
```

### Elastic Agent / Filebeat

Use the `syslog` input to receive RFC 5424 messages, then parse the JSON MSG payload:

```yaml
filebeat.inputs:
- type: syslog
  protocol.udp:
    host: "0.0.0.0:514"
  processors:
  - decode_json_fields:
      fields: ["message"]
      target: "audit"
```

## UDP Message Splitting

When sending via UDP, the practical datagram size limit is 48KB (to stay well under the 64KB UDP maximum with protocol overhead). If a section's JSON payload exceeds this limit:

1. The payload is split into chunks at byte boundaries
2. Each chunk gets its own RFC 5424 message with a `seq` parameter in the structured data
3. Receivers must reassemble chunks by matching `section` + `seq` values

Example split messages:
```
<38>1 2026-03-04T12:00:00.000Z host1 system-access-audit 1234 processes [audit@0 version="1.0.0" section="processes" format="json" seq="1"] <BOM><chunk1>
<38>1 2026-03-04T12:00:00.000Z host1 system-access-audit 1234 processes [audit@0 version="1.0.0" section="processes" format="json" seq="2"] <BOM><chunk2>
```

**Recommendation:** Use TCP transport for large environments to avoid splitting complexity.

## Security Notes

- Syslog transport is outbound-only — the tool never binds to a port
- No credentials are included in syslog messages
- The tool does not support syslog TLS natively; use a local syslog relay (stunnel, rsyslog with TLS) for encrypted transport
- All syslog operations are subject to the same read-only enforcement as the rest of the tool
