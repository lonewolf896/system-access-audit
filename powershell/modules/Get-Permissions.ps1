function Get-AuditPermissions {
    <#
    .SYNOPSIS
        Collects permissions on sensitive registry keys and file system paths.
    .DESCRIPTION
        Audits ACLs on sensitive hotspot paths including SAM, SECURITY hives,
        SYSTEM32, and Program Files.
    #>
    [CmdletBinding()]
    param()

    $errors = @()
    $permissions = @()

    # Sensitive file system paths
    $fsPaths = @(
        "$env:SystemRoot\System32"
        "$env:SystemRoot\System32\config"
        "$env:SystemRoot\System32\config\SAM"
        "$env:SystemRoot\System32\config\SECURITY"
        "$env:SystemRoot\System32\config\SYSTEM"
        "$env:ProgramFiles"
        "${env:ProgramFiles(x86)}"
        "$env:SystemRoot\System32\drivers"
        "$env:SystemRoot\System32\WindowsPowerShell"
    )

    # Sensitive registry paths
    $regPaths = @(
        "HKLM:\SAM"
        "HKLM:\SECURITY"
        "HKLM:\SYSTEM\CurrentControlSet\Services"
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    )

    # Collect file system ACLs
    foreach ($path in $fsPaths) {
        if (-not (Test-Path $path)) { continue }

        try {
            $acl = Get-Acl -Path $path -ErrorAction Stop
            $accessRules = @($acl.Access | ForEach-Object {
                @{
                    identity    = $_.IdentityReference.Value
                    rights      = $_.FileSystemRights.ToString()
                    access_type = $_.AccessControlType.ToString()
                    inherited   = $_.IsInherited
                }
            })

            $permissions += @{
                path         = $path
                type         = "filesystem"
                owner        = $acl.Owner
                access_rules = $accessRules
            }
        }
        catch {
            $errors += "Cannot read ACL for ${path}: $($_.Exception.Message)"
        }
    }

    # Collect registry ACLs
    foreach ($path in $regPaths) {
        if (-not (Test-Path $path)) { continue }

        try {
            $acl = Get-Acl -Path $path -ErrorAction Stop
            $accessRules = @($acl.Access | ForEach-Object {
                @{
                    identity    = $_.IdentityReference.Value
                    rights      = $_.RegistryRights.ToString()
                    access_type = $_.AccessControlType.ToString()
                    inherited   = $_.IsInherited
                }
            })

            $permissions += @{
                path         = $path
                type         = "registry"
                owner        = $acl.Owner
                access_rules = $accessRules
            }
        }
        catch {
            $errors += "Cannot read ACL for ${path}: $($_.Exception.Message)"
        }
    }

    return @{ permissions = $permissions; errors = $errors }
}
