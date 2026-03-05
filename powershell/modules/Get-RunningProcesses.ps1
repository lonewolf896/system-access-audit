function Get-AuditRunningProcesses {
    <#
    .SYNOPSIS
        Collects running process information.
    .DESCRIPTION
        Enumerates running processes with PID, name, owning user/SID,
        parent PID, command line, and session ID.
    #>
    [CmdletBinding()]
    param()

    $errors = @()
    $processes = @()

    try {
        $allProcs = Get-CimInstance -ClassName Win32_Process -ErrorAction Stop
    }
    catch {
        $errors += "Failed to enumerate processes: $($_.Exception.Message)"
        return @{ processes = $processes; errors = $errors }
    }

    foreach ($proc in $allProcs) {
        # Get process owner
        $owner = $null
        $ownerSid = $null
        try {
            $ownerResult = Invoke-CimMethod -InputObject $proc -MethodName GetOwner -ErrorAction SilentlyContinue
            if ($ownerResult -and $ownerResult.ReturnValue -eq 0) {
                $owner = if ($ownerResult.Domain) { "$($ownerResult.Domain)\$($ownerResult.User)" } else { $ownerResult.User }
            }
        }
        catch { <# access denied for some system processes #> }

        try {
            $ownerSidResult = Invoke-CimMethod -InputObject $proc -MethodName GetOwnerSid -ErrorAction SilentlyContinue
            if ($ownerSidResult -and $ownerSidResult.ReturnValue -eq 0) {
                $ownerSid = $ownerSidResult.Sid
            }
        }
        catch { <# not critical #> }

        $processes += @{
            pid          = [int]$proc.ProcessId
            name         = $proc.Name
            user         = $owner
            sid          = $ownerSid
            parent_pid   = [int]$proc.ParentProcessId
            command_line = $proc.CommandLine
            session_id   = [int]$proc.SessionId
            creation_date = if ($proc.CreationDate) { $proc.CreationDate.ToString("o") } else { $null }
            working_set  = $proc.WorkingSetSize
        }
    }

    return @{ processes = $processes; errors = $errors }
}
