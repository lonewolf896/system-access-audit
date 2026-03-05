#Requires -Version 5.1

<#
.SYNOPSIS
    Windows System Access Audit Tool - read-only security audit.
.DESCRIPTION
    Collects comprehensive access information from a Windows system including
    users, groups, services, scheduled tasks, processes, privileges, and more.
    Results are output as JSON, pushed to Elasticsearch, or sent via syslog.
.EXAMPLE
    .\Invoke-SystemAudit.ps1
    Runs full audit, outputs JSON to stdout.
.EXAMPLE
    .\Invoke-SystemAudit.ps1 -Format json -Output audit.json
    Runs full audit, writes JSON to file.
.EXAMPLE
    .\Invoke-SystemAudit.ps1 -Section users -Push -ConfigPath config.json
    Audits only users section and pushes to Elasticsearch.
.EXAMPLE
    .\Invoke-SystemAudit.ps1 -Format syslog -SyslogTarget "syslog.example.com:514"
    Sends all sections as RFC 5424 syslog messages.
.EXAMPLE
    .\Invoke-SystemAudit.ps1 -Verify
    Verifies script integrity against signed checksums.
#>
[CmdletBinding()]
param(
    [ValidateSet("json", "text", "syslog")]
    [string]$Format = "json",

    [ValidateSet(
        "users", "groups", "domain_context", "services", "scheduled_tasks",
        "processes", "logon_sessions", "privileges", "permissions",
        "com_dcom", "network_shares"
    )]
    [string]$Section,

    [string]$Output,

    [switch]$Push,

    [string]$ConfigPath,

    [switch]$Insecure,

    [string]$SyslogTarget,

    [ValidateSet("udp", "tcp")]
    [string]$SyslogProto = "udp",

    [switch]$Verify
)

# --- Helper: Text formatter (must be defined before use) ---
function Format-AuditText {
    param([hashtable]$AuditData)

    $sb = [System.Text.StringBuilder]::new()

    $null = $sb.AppendLine("=" * 60)
    $null = $sb.AppendLine("  SYSTEM ACCESS AUDIT REPORT")
    $null = $sb.AppendLine("=" * 60)
    $null = $sb.AppendLine("")
    $null = $sb.AppendLine("Hostname:     $($AuditData.metadata.hostname)")
    $null = $sb.AppendLine("OS:           $($AuditData.metadata.os)")
    $null = $sb.AppendLine("Collected:    $($AuditData.metadata.collected_at)")
    $null = $sb.AppendLine("Elevated:     $($AuditData.metadata.elevated)")
    $null = $sb.AppendLine("")

    if ($AuditData.metadata.warnings.Count -gt 0) {
        $null = $sb.AppendLine("WARNINGS:")
        foreach ($w in $AuditData.metadata.warnings) {
            $null = $sb.AppendLine("  - $w")
        }
        $null = $sb.AppendLine("")
    }

    # Users
    if ($AuditData.Contains("users")) {
        $null = $sb.AppendLine("-" * 40)
        $null = $sb.AppendLine("LOCAL USERS ($($AuditData.users.Count))")
        $null = $sb.AppendLine("-" * 40)
        foreach ($u in $AuditData.users) {
            $status = if ($u.enabled) { "Enabled" } else { "Disabled" }
            $null = $sb.AppendLine("  $($u.name) [$($u.sid)] - $status")
            if ($u.group_memberships) {
                $null = $sb.AppendLine("    Groups: $($u.group_memberships -join ', ')")
            }
        }
        $null = $sb.AppendLine("")
    }

    # Groups
    if ($AuditData.Contains("groups")) {
        $null = $sb.AppendLine("-" * 40)
        $null = $sb.AppendLine("LOCAL GROUPS ($($AuditData.groups.Count))")
        $null = $sb.AppendLine("-" * 40)
        foreach ($g in $AuditData.groups) {
            $memberCount = if ($g.members) { $g.members.Count } else { 0 }
            $null = $sb.AppendLine("  $($g.name) [$($g.sid)] - $memberCount members")
        }
        $null = $sb.AppendLine("")
    }

    # Services
    if ($AuditData.Contains("services")) {
        $null = $sb.AppendLine("-" * 40)
        $null = $sb.AppendLine("SERVICES ($($AuditData.services.Count))")
        $null = $sb.AppendLine("-" * 40)
        foreach ($s in $AuditData.services) {
            $null = $sb.AppendLine("  $($s.name) [$($s.state)] - RunAs: $($s.logon_account)")
        }
        $null = $sb.AppendLine("")
    }

    # Processes
    if ($AuditData.Contains("processes")) {
        $null = $sb.AppendLine("-" * 40)
        $null = $sb.AppendLine("RUNNING PROCESSES ($($AuditData.processes.Count))")
        $null = $sb.AppendLine("-" * 40)
        foreach ($p in $AuditData.processes) {
            $null = $sb.AppendLine("  PID $($p.pid): $($p.name) - User: $($p.user)")
        }
        $null = $sb.AppendLine("")
    }

    # Network Shares
    if ($AuditData.Contains("network_shares")) {
        $null = $sb.AppendLine("-" * 40)
        $null = $sb.AppendLine("NETWORK SHARES ($($AuditData.network_shares.Count))")
        $null = $sb.AppendLine("-" * 40)
        foreach ($ns in $AuditData.network_shares) {
            $null = $sb.AppendLine("  $($ns.name) -> $($ns.path) [$($ns.type)]")
        }
        $null = $sb.AppendLine("")
    }

    # Scheduled Tasks
    if ($AuditData.Contains("scheduled_tasks")) {
        $null = $sb.AppendLine("-" * 40)
        $null = $sb.AppendLine("SCHEDULED TASKS ($($AuditData.scheduled_tasks.Count))")
        $null = $sb.AppendLine("-" * 40)
        foreach ($t in $AuditData.scheduled_tasks) {
            $null = $sb.AppendLine("  $($t.name) - RunAs: $($t.run_as) [$($t.state)]")
        }
        $null = $sb.AppendLine("")
    }

    # Privileges
    if ($AuditData.Contains("privileges")) {
        $null = $sb.AppendLine("-" * 40)
        $null = $sb.AppendLine("USER RIGHTS ASSIGNMENTS")
        $null = $sb.AppendLine("-" * 40)
        if ($AuditData.privileges.user_rights_assignments) {
            foreach ($p in $AuditData.privileges.user_rights_assignments) {
                $null = $sb.AppendLine("  $($p.privilege): $($p.assignees -join ', ')")
            }
        }
        $null = $sb.AppendLine("")
    }

    # Domain Context
    if ($AuditData.Contains("domain_context")) {
        $null = $sb.AppendLine("-" * 40)
        $null = $sb.AppendLine("DOMAIN CONTEXT")
        $null = $sb.AppendLine("-" * 40)
        $dc = $AuditData.domain_context
        $null = $sb.AppendLine("  Domain Joined: $($dc.domain_joined)")
        $null = $sb.AppendLine("  Domain:        $($dc.domain)")
        $null = $sb.AppendLine("  Role:          $($dc.domain_role)")
        $null = $sb.AppendLine("")
    }

    # Logon Sessions
    if ($AuditData.Contains("logon_sessions")) {
        $null = $sb.AppendLine("-" * 40)
        $null = $sb.AppendLine("LOGON SESSIONS ($($AuditData.logon_sessions.Count))")
        $null = $sb.AppendLine("-" * 40)
        foreach ($ls in $AuditData.logon_sessions) {
            $null = $sb.AppendLine("  ID $($ls.logon_id): $($ls.logon_type_name) - User: $($ls.user)")
        }
        $null = $sb.AppendLine("")
    }

    # Permissions
    if ($AuditData.Contains("permissions")) {
        $null = $sb.AppendLine("-" * 40)
        $null = $sb.AppendLine("PERMISSIONS ($($AuditData.permissions.Count) paths)")
        $null = $sb.AppendLine("-" * 40)
        foreach ($perm in $AuditData.permissions) {
            $null = $sb.AppendLine("  $($perm.path) [$($perm.type)] - Owner: $($perm.owner)")
        }
        $null = $sb.AppendLine("")
    }

    # COM/DCOM
    if ($AuditData.Contains("com_dcom")) {
        $null = $sb.AppendLine("-" * 40)
        $null = $sb.AppendLine("COM/DCOM OBJECTS ($($AuditData.com_dcom.Count))")
        $null = $sb.AppendLine("-" * 40)
        foreach ($com in $AuditData.com_dcom) {
            $null = $sb.AppendLine("  $($com.app_id): $($com.name)")
        }
        $null = $sb.AppendLine("")
    }

    return $sb.ToString()
}

# --- Script root and module loading ---
$scriptDir = $PSScriptRoot
$modulesDir = Join-Path $scriptDir "modules"

# Dot-source all module files
$moduleFiles = @(
    "Get-LocalUsers.ps1"
    "Get-LocalGroups.ps1"
    "Get-DomainContext.ps1"
    "Get-ServiceAccounts.ps1"
    "Get-ScheduledTasks.ps1"
    "Get-RunningProcesses.ps1"
    "Get-LogonSessions.ps1"
    "Get-Privileges.ps1"
    "Get-Permissions.ps1"
    "Get-ComDcom.ps1"
    "Get-NetworkShares.ps1"
)

foreach ($moduleFile in $moduleFiles) {
    $modulePath = Join-Path $modulesDir $moduleFile
    if (Test-Path $modulePath) {
        . $modulePath
    }
    else {
        Write-Warning "Module not found: $modulePath"
    }
}

# Source transport modules
$pushModule = Join-Path $scriptDir "Push-ToElastic.ps1"
$syslogModule = Join-Path $scriptDir "Send-Syslog.ps1"
if (Test-Path $pushModule) { . $pushModule }
if (Test-Path $syslogModule) { . $syslogModule }

# --- Integrity verification ---
if ($Verify) {
    $checksumsFile = Join-Path (Split-Path $scriptDir -Parent) "checksums.sha256"
    if (-not (Test-Path $checksumsFile)) {
        Write-Error "Checksums file not found: $checksumsFile"
        exit 1
    }

    # Verify GPG signature if .sig exists
    $sigFile = "${checksumsFile}.sig"
    if (Test-Path $sigFile) {
        $gpgResult = & gpg --verify $sigFile $checksumsFile 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Error "GPG signature verification failed"
            Write-Error ($gpgResult -join "`n")
            exit 1
        }
        Write-Host "GPG signature verified." -ForegroundColor Green
    }

    # Verify SHA-256 checksums
    $checksumContent = Get-Content -Path $checksumsFile -ErrorAction Stop
    $failures = @()

    foreach ($line in $checksumContent) {
        if ($line -match '^\s*$' -or $line -match '^#') { continue }
        $parts = $line -split '\s+', 2
        if ($parts.Count -ne 2) { continue }

        $expectedHash = $parts[0]
        $filePath = $parts[1].TrimStart('*')
        $fullPath = Join-Path (Split-Path $scriptDir -Parent) $filePath

        if (-not (Test-Path $fullPath)) {
            $failures += "MISSING: $filePath"
            continue
        }

        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        # Use Get-Content with byte encoding for integrity hashing
        $fileBytes = Get-Content -Path $fullPath -Encoding Byte -Raw -ErrorAction Stop
        $hashBytes = $sha256.ComputeHash($fileBytes)
        $actualHash = -join ($hashBytes | ForEach-Object { $_.ToString("x2") })
        $sha256.Dispose()

        if ($actualHash -ne $expectedHash.ToLower()) {
            $failures += "MISMATCH: $filePath (expected $expectedHash, got $actualHash)"
        }
    }

    if ($failures.Count -gt 0) {
        Write-Error "Integrity verification FAILED:"
        $failures | ForEach-Object { Write-Error "  $_" }
        exit 1
    }

    Write-Host "All checksums verified." -ForegroundColor Green
    exit 0
}

# --- Output path validation ---
if ($Output) {
    $blockedPrefixes = @(
        "$env:SystemRoot"
        "$env:ProgramFiles"
        "${env:ProgramFiles(x86)}"
        "$env:SystemDrive\Windows"
        "$env:SystemDrive\Program Files"
    )
    foreach ($prefix in $blockedPrefixes) {
        if ($prefix -and $Output.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Error "Output path must not be a system path: $Output"
            exit 1
        }
    }
}

# --- Metadata ---
$warnings = @()

# Check elevation
$elevated = $false
$currentPrincipal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if ($currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $elevated = $true
}
else {
    $warnings += "Running without elevation - results may be incomplete"
}

# Compute script version hash
$scriptVersionHash = ""
try {
    $allScriptPaths = @(Join-Path $scriptDir "Invoke-SystemAudit.ps1")
    $allScriptPaths += $moduleFiles | ForEach-Object { Join-Path $modulesDir $_ }
    $allScriptPaths += @($pushModule, $syslogModule)
    $allScriptPaths = $allScriptPaths | Where-Object { Test-Path $_ } | Sort-Object

    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    $concatenated = ""
    foreach ($sp in $allScriptPaths) {
        $concatenated += Get-Content -Path $sp -Raw -ErrorAction Stop
    }
    $hashBytes = $sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($concatenated))
    $scriptVersionHash = -join ($hashBytes | ForEach-Object { $_.ToString("x2") })
    $sha256.Dispose()
}
catch { <# best effort #> }

$metadata = @{
    hostname           = $env:COMPUTERNAME
    os                 = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption
    os_family          = "windows"
    collected_at       = [datetime]::UtcNow.ToString("o")
    module_version     = "1.0.0"
    collector          = "powershell"
    elevated           = $elevated
    warnings           = $warnings
    script_version_hash = $scriptVersionHash
}

# --- Section mapping ---
$sectionMap = [ordered]@{
    users           = { Get-AuditLocalUsers }
    groups          = { Get-AuditLocalGroups }
    domain_context  = { Get-AuditDomainContext }
    services        = { Get-AuditServiceAccounts }
    scheduled_tasks = { Get-AuditScheduledTasks }
    processes       = { Get-AuditRunningProcesses }
    logon_sessions  = { Get-AuditLogonSessions }
    privileges      = { Get-AuditPrivileges }
    permissions     = { Get-AuditPermissions }
    com_dcom        = { Get-AuditComDcom }
    network_shares  = { Get-AuditNetworkShares }
}

# --- Collection ---
$auditData = [ordered]@{
    metadata = $metadata
}

$sectionsToRun = if ($Section) { @($Section) } else { $sectionMap.Keys }

foreach ($sectionName in $sectionsToRun) {
    if (-not $sectionMap.Contains($sectionName)) {
        $warnings += "Unknown section: $sectionName"
        continue
    }

    try {
        $sectionResult = & $sectionMap[$sectionName]

        # Merge section results into audit data
        foreach ($key in $sectionResult.Keys) {
            if ($key -eq "errors") {
                # Accumulate errors in metadata warnings
                foreach ($err in $sectionResult.errors) {
                    if ($err) { $warnings += $err }
                }
            }
            else {
                $auditData[$key] = $sectionResult[$key]
            }
        }
    }
    catch {
        $warnings += "Section '$sectionName' failed: $($_.Exception.Message)"
    }
}

# Update warnings in metadata
$auditData.metadata.warnings = $warnings

# --- Output ---
switch ($Format) {
    "json" {
        $jsonOutput = ConvertTo-Json -InputObject $auditData -Depth 20

        if ($Output) {
            [System.IO.File]::WriteAllText($Output, $jsonOutput)
            Write-Host "Audit data written to: $Output" -ForegroundColor Green
        }
        else {
            Write-Output $jsonOutput
        }
    }

    "text" {
        $textOutput = Format-AuditText -AuditData $auditData

        if ($Output) {
            [System.IO.File]::WriteAllText($Output, $textOutput)
            Write-Host "Audit report written to: $Output" -ForegroundColor Green
        }
        else {
            Write-Output $textOutput
        }
    }

    "syslog" {
        $syslogParams = @{
            AuditData = $auditData
            Protocol  = $SyslogProto
        }
        if ($SyslogTarget) {
            $syslogParams["Target"] = $SyslogTarget
        }

        $syslogResult = Send-Syslog @syslogParams

        if ($syslogResult.success) {
            Write-Host "Sent $($syslogResult.messages_sent) syslog messages." -ForegroundColor Green
        }
        else {
            Write-Warning "Syslog delivery issues:"
            $syslogResult.errors | ForEach-Object { Write-Warning "  $_" }
        }
    }
}

# --- Elasticsearch push ---
if ($Push) {
    $pushParams = @{
        AuditData = $auditData
    }
    if ($ConfigPath) { $pushParams["ConfigPath"] = $ConfigPath }
    if ($Insecure)   { $pushParams["Insecure"] = $true }

    $pushResult = Push-ToElastic @pushParams

    if ($pushResult.success) {
        Write-Host "Elasticsearch push successful: $($pushResult.message)" -ForegroundColor Green
    }
    else {
        Write-Warning "Elasticsearch push failed: $($pushResult.message)"
        if ($pushResult.fallback_file) {
            Write-Warning "Fallback file written to: $($pushResult.fallback_file)"
        }
    }
}
