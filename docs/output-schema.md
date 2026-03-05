# Output Schema Reference

This document describes the complete JSON output schema for the System Access Audit Tool. Both the Linux (bash) and Windows (PowerShell) collectors produce this structure. Keys that don't apply to the platform are omitted entirely (not null, not empty array).

## Top-Level Structure

```json
{
  "metadata": { ... },
  "users": [ ... ],
  "groups": [ ... ],
  "services": [ ... ],
  "scheduled_tasks": [ ... ],
  "processes": [ ... ],
  "logon_sessions": { ... },
  "privileges": { ... },
  "permissions": [ ... ],
  "network_shares": [ ... ],
  "com_dcom": [ ... ],
  "domain_context": { ... },
  "sudoers": { ... },
  "ssh_config": { ... },
  "suid_sgid": [ ... ],
  "file_capabilities": [ ... ],
  "pam_config": { ... },
  "container_context": { ... },
  "network_listeners": [ ... ]
}
```

## metadata

Present on both platforms. Always the first key.

```json
{
  "hostname": "string",
  "os": "string",
  "os_family": "windows | linux",
  "collected_at": "ISO-8601 datetime",
  "module_version": "string (semver)",
  "collector": "powershell | bash",
  "elevated": true | false,
  "warnings": ["string"],
  "script_version_hash": "string (SHA-256 hex)"
}
```

| Field | Type | Description |
|-------|------|-------------|
| `hostname` | keyword | System hostname |
| `os` | text | Full OS name and version |
| `os_family` | keyword | `windows` or `linux` |
| `collected_at` | date | UTC ISO-8601 collection timestamp |
| `module_version` | keyword | Tool version |
| `collector` | keyword | Which collector produced the output |
| `elevated` | boolean | Whether the tool ran with admin/root privileges |
| `warnings` | text[] | Non-fatal issues encountered during collection |
| `script_version_hash` | keyword | Composite SHA-256 of all source files |

## users

**Linux fields:**

```json
{
  "username": "string",
  "uid": 0,
  "gid": 0,
  "gecos": "string",
  "home_dir": "string",
  "shell": "string",
  "password_status": "string",
  "password_last_changed": "date | null",
  "password_expires": "date | null",
  "last_login": "string",
  "is_service_account": true | false,
  "groups": ["string"]
}
```

| Field | Description |
|-------|-------------|
| `password_status` | `locked`, `no_password`, `password_set`, `unknown` |
| `is_service_account` | `true` if UID < 1000 or shell is `nologin`/`false` |

**Windows fields:**

```json
{
  "name": "string",
  "sid": "string",
  "enabled": true | false,
  "locked": true | false,
  "last_logon": "ISO-8601 | null",
  "password_changeable": true | false,
  "password_expires": true | false,
  "password_required": true | false,
  "group_memberships": ["string"],
  "full_name": "string",
  "description": "string",
  "account_type": 0
}
```

## groups

**Linux fields:**

```json
{
  "name": "string",
  "gid": 0,
  "members": ["string"],
  "primary_members": ["string"]
}
```

**Windows fields:**

```json
{
  "name": "string",
  "sid": "string",
  "description": "string",
  "members": [
    {
      "name": "string",
      "domain": "string",
      "type": "User | Group"
    }
  ]
}
```

## services

**Linux fields (systemd):**

```json
{
  "unit": "string",
  "user": "string | null",
  "group": "string | null",
  "active_state": "string",
  "sub_state": "string",
  "unit_file_state": "string",
  "main_pid": 0,
  "exec_start": "string",
  "security_settings": {
    "protect_system": "string",
    "protect_home": "string",
    "no_new_privileges": true | false,
    "private_tmp": true | false,
    "capability_bounding_set": "string",
    "memory_deny_write_execute": true | false,
    "restrict_namespaces": true | false,
    "restrict_suid_sgid": true | false
  }
}
```

**Windows fields:**

```json
{
  "name": "string",
  "display_name": "string",
  "logon_account": "string",
  "state": "Running | Stopped | ...",
  "start_mode": "Auto | Manual | Disabled",
  "path_name": "string",
  "description": "string",
  "process_id": 0,
  "service_type": "string"
}
```

## scheduled_tasks

**Linux fields:**

```json
{
  "type": "user_crontab | system_cron | cron_hourly | ... | anacron | systemd_timer",
  "user": "string",
  "entry": "string",
  "source": "string",
  "unit": "string (timers only)",
  "activates": "string (timers only)",
  "enabled": "string (timers only)"
}
```

**Windows fields:**

```json
{
  "name": "string",
  "path": "string",
  "state": "Ready | Running | Disabled | ...",
  "author": "string",
  "run_as": "string",
  "triggers": ["string"],
  "last_run_result": 0,
  "last_run_time": "ISO-8601 | null",
  "next_run_time": "ISO-8601 | null",
  "description": "string"
}
```

## processes

**Linux fields:**

```json
{
  "pid": 0,
  "ppid": 0,
  "user": "string",
  "uid": 0,
  "tty": "string",
  "stat": "string",
  "start_time": "string",
  "command": "string",
  "command_line": "string",
  "cgroup": "string | null",
  "namespaces": { "mnt": "string", "pid": "string", ... }
}
```

**Windows fields:**

```json
{
  "pid": 0,
  "parent_pid": 0,
  "name": "string",
  "user": "string | null",
  "sid": "string | null",
  "command_line": "string | null",
  "session_id": 0,
  "creation_date": "ISO-8601 | null",
  "working_set": 0
}
```

## logon_sessions

**Linux fields:**

```json
{
  "active_sessions": [
    { "user": "string", "tty": "string", "login_time": "string", "remote_host": "string" }
  ],
  "session_details": [
    { "user": "string", "tty": "string", "remote_host": "string", "idle": "string", "current_process": "string" }
  ],
  "recent_logins": [
    { "user": "string", "tty": "string", "host": "string", "details": "string" }
  ]
}
```

**Windows fields:**

Array of:
```json
{
  "logon_id": "string",
  "logon_type": 0,
  "logon_type_name": "Interactive | Network | Service | ...",
  "user": "DOMAIN\\User | null",
  "start_time": "ISO-8601 | null",
  "authentication_package": "NTLM | Kerberos | Negotiate | ..."
}
```

Logon type mapping:

| Type | Name |
|------|------|
| 0 | System |
| 2 | Interactive |
| 3 | Network |
| 4 | Batch |
| 5 | Service |
| 7 | Unlock |
| 8 | NetworkCleartext |
| 9 | NewCredentials |
| 10 | RemoteInteractive |
| 11 | CachedInteractive |

## privileges (Windows only)

```json
{
  "user_rights_assignments": [
    {
      "privilege": "SeDebugPrivilege",
      "assignees": ["BUILTIN\\Administrators", "NT AUTHORITY\\SYSTEM"]
    }
  ],
  "process_privileges": [
    {
      "pid": 0,
      "name": "lsass.exe",
      "user": "NT AUTHORITY\\SYSTEM"
    }
  ]
}
```

## permissions

**Linux fields:**

```json
{
  "path": "/etc/shadow",
  "permissions": "0640",
  "owner": "root",
  "group": "shadow",
  "type": "file | directory",
  "world_readable": false,
  "world_writable": false
}
```

**Windows fields:**

```json
{
  "path": "C:\\Windows\\System32\\config\\SAM",
  "type": "filesystem | registry",
  "owner": "BUILTIN\\Administrators",
  "access_rules": [
    {
      "identity": "BUILTIN\\Administrators",
      "rights": "FullControl",
      "access_type": "Allow",
      "inherited": false
    }
  ]
}
```

## network_shares (Windows only)

```json
{
  "name": "ADMIN$",
  "path": "C:\\Windows",
  "description": "Remote Admin",
  "type": "Disk (Admin)",
  "share_permissions": [
    {
      "identity": "Everyone",
      "domain": null,
      "access": "Full Control",
      "access_type": "Allow"
    }
  ],
  "ntfs_permissions": [
    {
      "identity": "BUILTIN\\Administrators",
      "rights": "FullControl",
      "access_type": "Allow",
      "inherited": false
    }
  ]
}
```

Share type mapping:

| Type Value | Name |
|-----------|------|
| 0 | Disk |
| 1 | Printer |
| 2 | Device |
| 3 | IPC |
| 2147483648 | Disk (Admin) |
| 2147483649 | Printer (Admin) |
| 2147483650 | Device (Admin) |
| 2147483651 | IPC (Admin) |

## com_dcom (Windows only)

Only entries with non-default (custom) permissions are reported.

```json
{
  "app_id": "{GUID}",
  "name": "string | null",
  "launch_permission": "custom | null",
  "access_permission": "custom | null",
  "authentication_level": 0,
  "run_as": "string | null"
}
```

## domain_context (Windows only)

```json
{
  "domain_joined": true | false,
  "domain": "contoso.local | WORKGROUP",
  "domain_role": "Member Workstation | Member Server | Primary Domain Controller | ...",
  "domain_users": [
    { "name": "string", "domain": "string", "sid": "string", "enabled": true }
  ],
  "domain_groups": [
    { "name": "string", "domain": "string", "sid": "string" }
  ],
  "trusts": [
    { "trusted_domain": "string", "trust_type": 0, "trust_direction": 0, "trust_status": "string" }
  ]
}
```

Domain role mapping:

| Role | Name |
|------|------|
| 0 | Standalone Workstation |
| 1 | Member Workstation |
| 2 | Standalone Server |
| 3 | Member Server |
| 4 | Backup Domain Controller |
| 5 | Primary Domain Controller |

## sudoers (Linux only)

```json
{
  "rules": [
    { "rule": "string", "file": "/etc/sudoers", "nopasswd": true | false }
  ],
  "defaults": [
    { "directive": "string", "file": "/etc/sudoers" }
  ],
  "aliases": [
    { "alias": "string", "file": "/etc/sudoers" }
  ],
  "included_files": ["/etc/sudoers.d/file1"]
}
```

## ssh_config (Linux only)

```json
{
  "sshd_settings": {
    "permit_root_login": "yes | no | prohibit-password",
    "password_authentication": "yes | no",
    "pubkey_authentication": "yes | no",
    "allow_users": "string | null",
    "allow_groups": "string | null",
    "deny_users": "string | null",
    "deny_groups": "string | null",
    "max_auth_tries": 0,
    "permit_empty_passwords": "yes | no",
    "x11_forwarding": "yes | no",
    "max_sessions": 0,
    "login_grace_time": "string"
  },
  "authorized_keys": [
    { "user": "string", "key_count": 0, "key_types": ["ssh-ed25519", "ssh-rsa"] }
  ]
}
```

**Note:** Private keys and actual public key contents are never included in the output. Only key counts and types are reported.

## suid_sgid (Linux only)

```json
{
  "path": "/usr/bin/sudo",
  "permissions": "4755",
  "owner": "root",
  "group": "root",
  "size": 0,
  "modified": "ISO-8601",
  "suid": true,
  "sgid": false
}
```

## file_capabilities (Linux only)

```json
{
  "path": "/usr/bin/ping",
  "capabilities": "cap_net_raw=ep",
  "owner": "root",
  "group": "root"
}
```

## pam_config (Linux only)

```json
{
  "services": [
    {
      "name": "sshd",
      "modules": [
        { "type": "auth", "control": "required", "module": "pam_unix.so", "arguments": "" }
      ]
    }
  ],
  "notable_settings": [
    { "service": "su", "setting": "pam_wheel", "detail": "auth required pam_wheel.so use_uid" }
  ]
}
```

## container_context (Linux only)

```json
{
  "in_container": false,
  "container_type": "docker | kubernetes | lxc | null",
  "cgroup_info": "string",
  "namespaces": [
    { "type": "mnt", "id": "string" }
  ],
  "virtualization": "string | null"
}
```

## network_listeners (Linux only)

```json
{
  "protocol": "tcp | udp",
  "state": "LISTEN | UNCONN",
  "address": "0.0.0.0",
  "port": 22,
  "process": {
    "name": "sshd",
    "pid": 1234,
    "user": "root"
  }
}
```
