function Get-AuditLocalUsers {
    <#
    .SYNOPSIS
        Collects local user account information.
    .DESCRIPTION
        Enumerates local users via CIM, including SID, enabled state,
        last logon, password status, and group memberships.
    #>
    [CmdletBinding()]
    param()

    $errors = @()
    $users = @()

    try {
        $localUsers = Get-CimInstance -ClassName Win32_UserAccount -Filter "LocalAccount=True" -ErrorAction Stop
    }
    catch {
        $errors += "Failed to enumerate local users: $($_.Exception.Message)"
        return @{ users = $users; errors = $errors }
    }

    # Get user profiles for last-use time (proxy for last logon)
    $userProfiles = @{}
    try {
        $profiles = Get-CimInstance -ClassName Win32_UserProfile -ErrorAction SilentlyContinue
        if ($profiles) {
            foreach ($profile in $profiles) {
                if ($profile.SID) {
                    $userProfiles[$profile.SID] = $profile
                }
            }
        }
    }
    catch { <# not critical #> }

    foreach ($user in $localUsers) {
        # Get group memberships via CIM association
        $groupMemberships = @()
        try {
            $groups = Get-CimInstance -Query "ASSOCIATORS OF {Win32_UserAccount.Domain='$($user.Domain)',Name='$($user.Name)'} WHERE AssocClass=Win32_GroupUser ResultClass=Win32_Group" -ErrorAction SilentlyContinue
            if ($groups) {
                $groupMemberships = @($groups | ForEach-Object { $_.Name })
            }
        }
        catch {
            $errors += "Failed to get groups for $($user.Name): $($_.Exception.Message)"
        }

        # Get last logon from user profile
        $lastLogon = $null
        $profile = $userProfiles[$user.SID]
        if ($profile -and $profile.LastUseTime) {
            $lastLogon = $profile.LastUseTime.ToString("o")
        }

        $users += @{
            name              = $user.Name
            sid               = $user.SID
            enabled           = (-not $user.Disabled)
            locked            = [bool]$user.Lockout
            last_logon        = $lastLogon
            password_changeable = [bool]$user.PasswordChangeable
            password_expires  = [bool]$user.PasswordExpires
            password_required = [bool]$user.PasswordRequired
            group_memberships = $groupMemberships
            full_name         = $user.FullName
            description       = $user.Description
            account_type      = $user.AccountType
        }
    }

    return @{ users = $users; errors = $errors }
}
