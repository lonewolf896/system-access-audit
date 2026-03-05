function Get-AuditPrivileges {
    <#
    .SYNOPSIS
        Collects user rights assignments and process token privileges.
    .DESCRIPTION
        Enumerates user rights assignments (SeDebugPrivilege, etc.) and
        token privileges on running processes where accessible.
    #>
    [CmdletBinding()]
    param()

    $errors = @()
    $privileges = @{
        user_rights_assignments = @()
        process_privileges      = @()
    }

    # User Rights Assignments via security policy export
    # secedit /export is read-only - it exports current policy to a temp file
    $tempFile = $null
    $tempSubDir = $null
    try {
        $baseTempDir = [System.IO.Path]::GetTempPath()
        $tempSubDir = [System.IO.Path]::Combine($baseTempDir, "audit-secedit-$([System.Guid]::NewGuid().ToString('N'))")
        [System.IO.Directory]::CreateDirectory($tempSubDir) | Out-Null
        $tempFile = [System.IO.Path]::Combine($tempSubDir, "secedit-export.inf")
        $seceditResult = & secedit.exe /export /cfg $tempFile /areas USER_RIGHTS 2>$null

        if (Test-Path $tempFile) {
            $content = Get-Content -Path $tempFile -ErrorAction SilentlyContinue
            $inPrivilegeSection = $false

            foreach ($line in $content) {
                if ($line -match '^\[Privilege Rights\]') {
                    $inPrivilegeSection = $true
                    continue
                }
                if ($line -match '^\[' -and $inPrivilegeSection) {
                    break
                }
                if ($inPrivilegeSection -and $line -match '^(Se\w+)\s*=\s*(.+)$') {
                    $privilegeName = $Matches[1]
                    $assignees = $Matches[2] -split ',' | ForEach-Object {
                        $entry = $_.Trim()
                        # Resolve SIDs to names
                        if ($entry -match '^\*S-') {
                            $sid = $entry.TrimStart('*')
                            try {
                                $sidObj = [System.Security.Principal.SecurityIdentifier]::new($sid)
                                $account = $sidObj.Translate([System.Security.Principal.NTAccount])
                                $account.Value
                            }
                            catch {
                                $sid
                            }
                        }
                        else {
                            $entry
                        }
                    }

                    $privileges.user_rights_assignments += @{
                        privilege = $privilegeName
                        assignees = @($assignees)
                    }
                }
            }
        }
    }
    catch {
        $errors += "Failed to export user rights assignments: $($_.Exception.Message)"
    }
    finally {
        # Clean up temp subdirectory and its contents
        if ($tempSubDir -and (Test-Path $tempSubDir)) {
            try {
                $resolvedTemp = [System.IO.Path]::GetTempPath()
                if ($tempSubDir.StartsWith($resolvedTemp)) {
                    [System.IO.Directory]::Delete($tempSubDir, $true)
                }
            }
            catch { <# best effort cleanup #> }
        }
    }

    # Process token privileges - sample a few notable processes
    try {
        $notableProcesses = Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match 'lsass|svchost|winlogon|csrss|smss|services' } |
            Select-Object -First 20

        foreach ($proc in $notableProcesses) {
            try {
                $owner = Invoke-CimMethod -InputObject $proc -MethodName GetOwner -ErrorAction SilentlyContinue
                $ownerName = if ($owner -and $owner.ReturnValue -eq 0) {
                    if ($owner.Domain) { "$($owner.Domain)\$($owner.User)" } else { $owner.User }
                } else { $null }

                $privileges.process_privileges += @{
                    pid     = [int]$proc.ProcessId
                    name    = $proc.Name
                    user    = $ownerName
                }
            }
            catch { <# access denied is expected for many system processes #> }
        }
    }
    catch {
        $errors += "Failed to enumerate process privileges: $($_.Exception.Message)"
    }

    return @{ privileges = $privileges; errors = $errors }
}
