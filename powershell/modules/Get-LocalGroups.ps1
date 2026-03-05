function Get-AuditLocalGroups {
    <#
    .SYNOPSIS
        Collects local group information with members.
    .DESCRIPTION
        Enumerates local groups via CIM, resolves members including nested group expansion.
    #>
    [CmdletBinding()]
    param()

    $errors = @()
    $groups = @()

    try {
        $localGroups = Get-CimInstance -ClassName Win32_Group -Filter "LocalAccount=True" -ErrorAction Stop
    }
    catch {
        $errors += "Failed to enumerate local groups: $($_.Exception.Message)"
        return @{ groups = $groups; errors = $errors }
    }

    foreach ($group in $localGroups) {
        $members = @()
        try {
            $groupMembers = Get-CimInstance -Query "ASSOCIATORS OF {Win32_Group.Domain='$($group.Domain)',Name='$($group.Name)'} WHERE AssocClass=Win32_GroupUser" -ErrorAction SilentlyContinue
            if ($groupMembers) {
                foreach ($member in $groupMembers) {
                    $memberType = switch ($member.CimClass.CimClassName) {
                        'Win32_UserAccount' { 'User' }
                        'Win32_Group'       { 'Group' }
                        'Win32_SystemAccount' { 'System' }
                        default             { $member.CimClass.CimClassName }
                    }
                    $members += @{
                        name   = $member.Name
                        domain = $member.Domain
                        sid    = $member.SID
                        type   = $memberType
                    }
                }
            }
        }
        catch {
            $errors += "Failed to get members for group $($group.Name): $($_.Exception.Message)"
        }

        $groups += @{
            name    = $group.Name
            sid     = $group.SID
            members = $members
            description = $group.Description
        }
    }

    return @{ groups = $groups; errors = $errors }
}
