function Get-AuditServiceAccounts {
    <#
    .SYNOPSIS
        Collects Windows service account information.
    .DESCRIPTION
        Enumerates all services with their logon-as accounts,
        service state, and start type.
    #>
    [CmdletBinding()]
    param()

    $errors = @()
    $services = @()

    try {
        $allServices = Get-CimInstance -ClassName Win32_Service -ErrorAction Stop
    }
    catch {
        $errors += "Failed to enumerate services: $($_.Exception.Message)"
        return @{ services = $services; errors = $errors }
    }

    foreach ($svc in $allServices) {
        $services += @{
            name          = $svc.Name
            display_name  = $svc.DisplayName
            logon_account = $svc.StartName    # Logon-as account
            state         = $svc.State
            start_mode    = $svc.StartMode
            path_name     = $svc.PathName
            description   = $svc.Description
            process_id    = $svc.ProcessId
            service_type  = $svc.ServiceType
        }
    }

    return @{ services = $services; errors = $errors }
}
