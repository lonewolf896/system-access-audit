function Get-AuditLogonSessions {
    <#
    .SYNOPSIS
        Collects active and cached logon sessions.
    .DESCRIPTION
        Enumerates logon sessions via CIM including logon type and
        authenticating user.
    #>
    [CmdletBinding()]
    param()

    $errors = @()
    $sessions = @()

    try {
        $logonSessions = Get-CimInstance -ClassName Win32_LogonSession -ErrorAction Stop
    }
    catch {
        $errors += "Failed to enumerate logon sessions: $($_.Exception.Message)"
        return @{ logon_sessions = $sessions; errors = $errors }
    }

    foreach ($session in $logonSessions) {
        # Map logon type
        $logonTypeName = switch ($session.LogonType) {
            0  { "System" }
            2  { "Interactive" }
            3  { "Network" }
            4  { "Batch" }
            5  { "Service" }
            7  { "Unlock" }
            8  { "NetworkCleartext" }
            9  { "NewCredentials" }
            10 { "RemoteInteractive" }
            11 { "CachedInteractive" }
            12 { "CachedRemoteInteractive" }
            13 { "CachedUnlock" }
            default { "Unknown ($($session.LogonType))" }
        }

        # Get associated user
        $userName = $null
        $userDomain = $null
        try {
            $assocUsers = Get-CimInstance -Query "ASSOCIATORS OF {Win32_LogonSession.LogonId='$($session.LogonId)'} WHERE AssocClass=Win32_LoggedOnUser ResultClass=Win32_Account" -ErrorAction SilentlyContinue
            if ($assocUsers) {
                $firstUser = $assocUsers | Select-Object -First 1
                $userName = $firstUser.Name
                $userDomain = $firstUser.Domain
            }
        }
        catch { <# not critical - some sessions may not resolve #> }

        $sessions += @{
            logon_id     = $session.LogonId
            logon_type   = $session.LogonType
            logon_type_name = $logonTypeName
            user         = if ($userDomain -and $userName) { "$userDomain\$userName" } elseif ($userName) { $userName } else { $null }
            start_time   = if ($session.StartTime) { $session.StartTime.ToString("o") } else { $null }
            authentication_package = $session.AuthenticationPackage
        }
    }

    return @{ logon_sessions = $sessions; errors = $errors }
}
