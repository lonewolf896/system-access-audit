function Get-AuditDomainContext {
    <#
    .SYNOPSIS
        Collects domain membership context.
    .DESCRIPTION
        Determines if the system is domain-joined and collects domain name,
        visible domain users/groups, and trust relationships.
    #>
    [CmdletBinding()]
    param()

    $errors = @()
    $context = @{
        domain_joined = $false
        domain        = $null
        domain_role   = $null
        domain_users  = @()
        domain_groups = @()
        trusts        = @()
    }

    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $context.domain = $cs.Domain
        $context.domain_joined = $cs.PartOfDomain

        # Map domain role
        $context.domain_role = switch ($cs.DomainRole) {
            0 { "Standalone Workstation" }
            1 { "Member Workstation" }
            2 { "Standalone Server" }
            3 { "Member Server" }
            4 { "Backup Domain Controller" }
            5 { "Primary Domain Controller" }
            default { "Unknown ($($cs.DomainRole))" }
        }
    }
    catch {
        $errors += "Failed to get computer system info: $($_.Exception.Message)"
    }

    if ($context.domain_joined) {
        # Enumerate domain users visible locally
        try {
            $domainUsers = Get-CimInstance -ClassName Win32_UserAccount -Filter "LocalAccount=False" -ErrorAction SilentlyContinue
            if ($domainUsers) {
                $context.domain_users = @($domainUsers | ForEach-Object {
                    @{
                        name    = $_.Name
                        domain  = $_.Domain
                        sid     = $_.SID
                        enabled = (-not $_.Disabled)
                    }
                })
            }
        }
        catch {
            $errors += "Failed to enumerate domain users: $($_.Exception.Message)"
        }

        # Enumerate domain groups visible locally
        try {
            $domainGroups = Get-CimInstance -ClassName Win32_Group -Filter "LocalAccount=False" -ErrorAction SilentlyContinue
            if ($domainGroups) {
                $context.domain_groups = @($domainGroups | ForEach-Object {
                    @{
                        name   = $_.Name
                        domain = $_.Domain
                        sid    = $_.SID
                    }
                })
            }
        }
        catch {
            $errors += "Failed to enumerate domain groups: $($_.Exception.Message)"
        }

        # Trust relationships via WMI
        try {
            $trusts = Get-CimInstance -Namespace "root\MicrosoftActiveDirectory" -ClassName Microsoft_DomainTrustStatus -ErrorAction SilentlyContinue
            if ($trusts) {
                $context.trusts = @($trusts | ForEach-Object {
                    @{
                        trusted_domain = $_.TrustedDomain
                        trust_type     = $_.TrustType
                        trust_direction = $_.TrustDirection
                        trust_status   = $_.TrustStatusString
                    }
                })
            }
        }
        catch {
            $errors += "Failed to enumerate trust relationships: $($_.Exception.Message)"
        }
    }

    return @{ domain_context = $context; errors = $errors }
}
