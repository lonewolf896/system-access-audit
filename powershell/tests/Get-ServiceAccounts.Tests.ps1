BeforeAll {
    . "$PSScriptRoot/fixtures/WindowsStubs.ps1"
    . "$PSScriptRoot/../modules/Get-ServiceAccounts.ps1"
    . "$PSScriptRoot/fixtures/MockData.ps1"
}

Describe "Get-AuditServiceAccounts" {
    BeforeEach {
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_Service' } -MockWith {
            Get-MockServices
        }
    }

    Context "Happy path" {
        It "Returns hashtable with services key" {
            $result = Get-AuditServiceAccounts
            $result | Should -BeOfType [hashtable]
            $result.ContainsKey("services") | Should -BeTrue
        }

        It "Returns expected number of services" {
            $result = Get-AuditServiceAccounts
            $result.services.Count | Should -Be 3
        }

        It "Captures service logon account" {
            $result = Get-AuditServiceAccounts
            $custom = $result.services | Where-Object { $_.name -eq "CustomSvc" }
            $custom.logon_account | Should -Be "TESTPC\svcaccount"
        }

        It "Captures service state" {
            $result = Get-AuditServiceAccounts
            $wuau = $result.services | Where-Object { $_.name -eq "wuauserv" }
            $wuau.state | Should -Be "Running"
        }

        It "Captures start mode" {
            $result = Get-AuditServiceAccounts
            $custom = $result.services | Where-Object { $_.name -eq "CustomSvc" }
            $custom.start_mode | Should -Be "Manual"
        }
    }

    Context "Graceful degradation" {
        It "Returns errors when CIM fails" {
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_Service' } -MockWith {
                throw "Access denied"
            }

            $result = Get-AuditServiceAccounts
            $result.errors.Count | Should -BeGreaterThan 0
        }
    }

    Context "Output schema" {
        It "Services have required keys" {
            $result = Get-AuditServiceAccounts
            $svc = $result.services[0]
            $svc.ContainsKey("name") | Should -BeTrue
            $svc.ContainsKey("display_name") | Should -BeTrue
            $svc.ContainsKey("state") | Should -BeTrue
            $svc.ContainsKey("start_mode") | Should -BeTrue
            $svc.ContainsKey("logon_account") | Should -BeTrue
        }
    }

    Context "Read-only verification" {
        It "Does not call service modification cmdlets" {
            Mock Start-Service { throw "FORBIDDEN" }
            Mock Stop-Service { throw "FORBIDDEN" }
            Mock Restart-Service { throw "FORBIDDEN" }
            Mock Set-Service { throw "FORBIDDEN" }

            { Get-AuditServiceAccounts } | Should -Not -Throw
        }
    }
}
