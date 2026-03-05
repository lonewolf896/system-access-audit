BeforeAll {
    . "$PSScriptRoot/fixtures/WindowsStubs.ps1"
    . "$PSScriptRoot/../modules/Get-DomainContext.ps1"
    . "$PSScriptRoot/fixtures/MockData.ps1"
}

Describe "Get-AuditDomainContext" {
    Context "Workgroup (non-domain) system" {
        BeforeEach {
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_ComputerSystem' } -MockWith {
                Get-MockComputerSystem
            }
        }

        It "Returns hashtable with domain_context key" {
            $result = Get-AuditDomainContext
            $result | Should -BeOfType [hashtable]
            $result.ContainsKey("domain_context") | Should -BeTrue
        }

        It "Reports not domain-joined" {
            $result = Get-AuditDomainContext
            $result.domain_context.domain_joined | Should -BeFalse
        }

        It "Reports WORKGROUP" {
            $result = Get-AuditDomainContext
            $result.domain_context.domain | Should -Be "WORKGROUP"
        }
    }

    Context "Domain-joined system" {
        BeforeEach {
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_ComputerSystem' } -MockWith {
                Get-MockComputerSystemDomain
            }
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_NTDomain' } -MockWith { @() }
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Microsoft_DomainTrustStatus' } -MockWith { @() }
        }

        It "Reports domain-joined" {
            $result = Get-AuditDomainContext
            $result.domain_context.domain_joined | Should -BeTrue
        }

        It "Reports correct domain" {
            $result = Get-AuditDomainContext
            $result.domain_context.domain | Should -Be "contoso.local"
        }

        It "Maps domain role correctly" {
            $result = Get-AuditDomainContext
            $result.domain_context.domain_role | Should -Be "Member Server"
        }
    }

    Context "Graceful degradation" {
        It "Returns errors when CIM fails" {
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_ComputerSystem' } -MockWith {
                throw "Access denied"
            }

            $result = Get-AuditDomainContext
            $result.errors.Count | Should -BeGreaterThan 0
        }
    }

    Context "Read-only verification" {
        BeforeEach {
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_ComputerSystem' } -MockWith {
                Get-MockComputerSystem
            }
        }

        It "Does not call domain modification cmdlets" {
            Mock Add-Computer { throw "FORBIDDEN" }
            Mock Remove-Computer { throw "FORBIDDEN" }

            { Get-AuditDomainContext } | Should -Not -Throw
        }
    }
}
