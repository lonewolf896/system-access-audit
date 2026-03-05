function Get-AuditComDcom {
    <#
    .SYNOPSIS
        Collects COM/DCOM object launch and activation permissions.
    .DESCRIPTION
        Enumerates DCOM applications and identifies those with non-default
        launch and activation permissions.
    #>
    [CmdletBinding()]
    param()

    $errors = @()
    $comObjects = @()

    try {
        $dcomApps = Get-CimInstance -ClassName Win32_DCOMApplicationSetting -ErrorAction Stop
    }
    catch {
        $errors += "Failed to enumerate DCOM applications: $($_.Exception.Message)"
        return @{ com_dcom = $comObjects; errors = $errors }
    }

    foreach ($app in $dcomApps) {
        # Only report entries with non-default (custom) permissions
        $hasCustomPerms = $false
        $launchPermission = $null
        $accessPermission = $null

        try {
            $appDetail = Get-CimInstance -ClassName Win32_DCOMApplicationSetting -Filter "AppID='$($app.AppID)'" -ErrorAction SilentlyContinue

            if ($appDetail) {
                # CustomLaunchPermission or CustomAccessPermission indicate non-default ACLs
                if ($appDetail.LaunchPermission) {
                    $hasCustomPerms = $true
                    $launchPermission = "custom"
                }
                if ($appDetail.AccessPermission) {
                    $hasCustomPerms = $true
                    $accessPermission = "custom"
                }
            }
        }
        catch { <# access denied is common for many DCOM entries #> }

        if ($hasCustomPerms) {
            # Resolve AppID to a friendly name
            $appName = $app.Caption
            if (-not $appName) {
                try {
                    $clsid = Get-CimInstance -ClassName Win32_ClassicCOMClassSetting -Filter "AppID='$($app.AppID)'" -ErrorAction SilentlyContinue | Select-Object -First 1
                    $appName = $clsid.ProgId
                }
                catch { <# best effort #> }
            }

            $comObjects += @{
                app_id             = $app.AppID
                name               = $appName
                launch_permission  = $launchPermission
                access_permission  = $accessPermission
                authentication_level = $app.AuthenticationLevel
                run_as             = $app.RunAs
            }
        }
    }

    return @{ com_dcom = $comObjects; errors = $errors }
}
