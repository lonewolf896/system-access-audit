BeforeAll {
    . "$PSScriptRoot/fixtures/WindowsStubs.ps1"
    . "$PSScriptRoot/../modules/Get-NetworkShares.ps1"
    . "$PSScriptRoot/fixtures/MockData.ps1"
}

Describe "Get-AuditNetworkShares" {
    BeforeEach {
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_Share' } -MockWith {
            Get-MockShares
        }
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_LogicalShareSecuritySetting' } -MockWith { $null }
        Mock Test-Path -MockWith { $false }
        Mock Get-Acl -MockWith { $null }
    }

    Context "Happy path" {
        It "Returns hashtable with network_shares key" {
            $result = Get-AuditNetworkShares
            $result | Should -BeOfType [hashtable]
            $result.ContainsKey("network_shares") | Should -BeTrue
        }

        It "Returns expected number of shares" {
            $result = Get-AuditNetworkShares
            $result.network_shares.Count | Should -Be 3
        }

        It "Maps share types correctly" {
            $result = Get-AuditNetworkShares
            $admin = $result.network_shares | Where-Object { $_.name -eq "ADMIN$" }
            $admin.type | Should -Be "Disk (Admin)"

            $shared = $result.network_shares | Where-Object { $_.name -eq "SharedDocs" }
            $shared.type | Should -Be "Disk"
        }

        It "Captures share path and description" {
            $result = Get-AuditNetworkShares
            $admin = $result.network_shares | Where-Object { $_.name -eq "ADMIN$" }
            $admin.path | Should -Be "C:\Windows"
            $admin.description | Should -Be "Remote Admin"
        }
    }

    Context "Graceful degradation" {
        It "Returns errors when share enumeration fails" {
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_Share' } -MockWith {
                throw "Access denied"
            }

            $result = Get-AuditNetworkShares
            $result.errors.Count | Should -BeGreaterThan 0
        }

        It "Handles share permission lookup failure gracefully" {
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_LogicalShareSecuritySetting' } -MockWith {
                throw "Permission error"
            }

            $result = Get-AuditNetworkShares
            # Should still return shares, just with errors
            $result.network_shares.Count | Should -Be 3
        }
    }

    Context "Output schema" {
        It "Shares have required keys" {
            $result = Get-AuditNetworkShares
            $share = $result.network_shares[0]
            $share.ContainsKey("name") | Should -BeTrue
            $share.ContainsKey("path") | Should -BeTrue
            $share.ContainsKey("type") | Should -BeTrue
            $share.ContainsKey("share_permissions") | Should -BeTrue
            $share.ContainsKey("ntfs_permissions") | Should -BeTrue
        }
    }

    Context "Read-only verification" {
        It "Does not call share modification cmdlets" {
            Mock New-SmbShare { throw "FORBIDDEN" }
            Mock Remove-SmbShare { throw "FORBIDDEN" }

            { Get-AuditNetworkShares } | Should -Not -Throw
        }
    }
}
