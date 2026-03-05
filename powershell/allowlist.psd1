@{
    # Cmdlet Allowlist for System Access Audit Tool
    # Any cmdlet not on this list is a security finding if used in any module.

    AllowedCmdlets = @(
        # Read-only Get cmdlets
        'Get-*'
        'ConvertTo-Json'
        'ConvertFrom-Json'
        'ConvertFrom-Csv'          # Parsing schtasks.exe CSV fallback output
        'Resolve-DnsName'
        'Test-Connection'

        # CIM (Get operations and read-only methods only)
        'Get-CimInstance'
        'Get-CimClass'
        'Invoke-CimMethod'         # Read-only methods only: GetOwner, GetOwnerSid, GetSecurityDescriptor

        # Elasticsearch transport (GET/HEAD/PUT only — no DELETE, no non-ES endpoints)
        'Invoke-RestMethod'

        # Standard output/flow
        'Write-Verbose'
        'Write-Warning'
        'Write-Error'
        'Write-Output'
        'Write-Debug'
        'Write-Host'               # Status messages to console
        'ForEach-Object'
        'Where-Object'
        'Select-Object'
        'Sort-Object'
        'Group-Object'
        'Measure-Object'
        'Compare-Object'
        'Format-List'
        'Format-Table'
        'Out-String'
        'Out-Null'
        'Test-Path'
        'Join-Path'
        'Split-Path'
        'Import-PowerShellDataFile'
    )

    AllowedExternalCommands = @(
        # Integrity verification — read-only
        'gpg --verify'

        # User rights export — read-only, writes to temp file only
        'secedit.exe /export'

        # Scheduled task query — read-only fallback when CIM unavailable
        'schtasks.exe /Query'
    )

    AllowedDotNet = @(
        # CIM session (read-only)
        '[CimSession]::Create'

        # Syslog transport
        '[System.Net.Sockets.UdpClient]'
        '[System.Net.Sockets.TcpClient]'

        # Syslog local target (per CLAUDE.md: "Windows Event Log application channel")
        '[System.Diagnostics.EventLog]::SourceExists'   # Read-only check
        '[System.Diagnostics.EventLog]::WriteEntry'      # Syslog local output only

        # Temp file management
        '[System.IO.Path]::GetTempPath'
        '[System.IO.Path]::Combine'
        '[System.IO.Path]::GetTempFileName'
        '[System.IO.Directory]::CreateDirectory'    # Temp directory creation only

        # Fallback output and temp cleanup
        '[System.IO.File]::WriteAllText'             # Local fallback only — never system paths
        '[System.IO.File]::Delete'                   # Temp file cleanup only
        '[System.IO.Directory]::Delete'              # Temp directory cleanup only — path must be under GetTempPath()

        # Integrity verification
        '[System.Security.Cryptography.SHA256]'

        # Document ID generation
        '[System.Guid]::NewGuid'

        # Text formatting
        '[System.Text.StringBuilder]'
    )

    # Explicitly forbidden cmdlet prefixes
    ForbiddenPrefixes = @(
        'Set-'
        'New-'
        'Remove-'
        'Start-'
        'Stop-'
        'Restart-'
        'Enable-'
        'Disable-'
        'Add-'
        'Invoke-Expression'
        'Invoke-Command'    # Remote execution
    )
}
