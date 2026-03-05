function Get-AuditNetworkShares {
    <#
    .SYNOPSIS
        Collects network share information.
    .DESCRIPTION
        Enumerates Windows shares with name, path, and permissions.
    #>
    [CmdletBinding()]
    param()

    $errors = @()
    $shares = @()

    try {
        $allShares = Get-CimInstance -ClassName Win32_Share -ErrorAction Stop
    }
    catch {
        $errors += "Failed to enumerate network shares: $($_.Exception.Message)"
        return @{ network_shares = $shares; errors = $errors }
    }

    foreach ($share in $allShares) {
        # Map share type
        $shareType = switch ($share.Type) {
            0          { "Disk" }
            1          { "Printer" }
            2          { "Device" }
            3          { "IPC" }
            2147483648 { "Disk (Admin)" }
            2147483649 { "Printer (Admin)" }
            2147483650 { "Device (Admin)" }
            2147483651 { "IPC (Admin)" }
            default    { "Unknown ($($share.Type))" }
        }

        # Get share permissions
        $sharePerms = @()
        try {
            $secDescriptor = Get-CimInstance -ClassName Win32_LogicalShareSecuritySetting -Filter "Name='$($share.Name)'" -ErrorAction SilentlyContinue
            if ($secDescriptor) {
                $sd = Invoke-CimMethod -InputObject $secDescriptor -MethodName GetSecurityDescriptor -ErrorAction SilentlyContinue
                if ($sd -and $sd.ReturnValue -eq 0 -and $sd.Descriptor.DACL) {
                    foreach ($ace in $sd.Descriptor.DACL) {
                        $trusteeName = $ace.Trustee.Name
                        if (-not $trusteeName) { $trusteeName = $ace.Trustee.SIDString }
                        $accessMask = switch ($ace.AccessMask) {
                            1179817 { "Read" }
                            1245631 { "Change" }
                            2032127 { "Full Control" }
                            default { "Custom ($($ace.AccessMask))" }
                        }

                        $sharePerms += @{
                            identity    = $trusteeName
                            domain      = $ace.Trustee.Domain
                            access      = $accessMask
                            access_type = if ($ace.AceType -eq 0) { "Allow" } else { "Deny" }
                        }
                    }
                }
            }
        }
        catch {
            $errors += "Failed to get permissions for share $($share.Name): $($_.Exception.Message)"
        }

        # Get NTFS permissions on the share path
        $ntfsPerms = @()
        if ($share.Path -and (Test-Path $share.Path)) {
            try {
                $acl = Get-Acl -Path $share.Path -ErrorAction SilentlyContinue
                if ($acl) {
                    $ntfsPerms = @($acl.Access | ForEach-Object {
                        @{
                            identity    = $_.IdentityReference.Value
                            rights      = $_.FileSystemRights.ToString()
                            access_type = $_.AccessControlType.ToString()
                            inherited   = $_.IsInherited
                        }
                    })
                }
            }
            catch { <# not critical #> }
        }

        $shares += @{
            name             = $share.Name
            path             = $share.Path
            description      = $share.Description
            type             = $shareType
            share_permissions = $sharePerms
            ntfs_permissions  = $ntfsPerms
        }
    }

    return @{ network_shares = $shares; errors = $errors }
}
