BeforeAll {
    . "$PSScriptRoot/fixtures/WindowsStubs.ps1"
    . "$PSScriptRoot/../modules/Get-LogonSessions.ps1"
    . "$PSScriptRoot/fixtures/MockData.ps1"
}

Describe "Get-AuditLogonSessions" {
    BeforeEach {
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_LogonSession' } -MockWith {
            Get-MockLogonSessions
        }
        Mock Get-CimInstance -ParameterFilter { $Query -match 'ASSOCIATORS OF' } -MockWith {
            @([PSCustomObject]@{
                Name   = "TestUser"
                Domain = "TESTPC"
            })
        }
    }

    Context "Happy path" {
        It "Returns hashtable with logon_sessions key" {
            $result = Get-AuditLogonSessions
            $result | Should -BeOfType [hashtable]
            $result.ContainsKey("logon_sessions") | Should -BeTrue
        }

        It "Returns expected number of sessions" {
            $result = Get-AuditLogonSessions
            $result.logon_sessions.Count | Should -Be 3
        }

        It "Maps logon type names correctly" {
            $result = Get-AuditLogonSessions
            $interactive = $result.logon_sessions | Where-Object { $_.logon_type -eq 2 }
            $interactive.logon_type_name | Should -Be "Interactive"

            $service = $result.logon_sessions | Where-Object { $_.logon_type -eq 5 }
            $service.logon_type_name | Should -Be "Service"

            $network = $result.logon_sessions | Where-Object { $_.logon_type -eq 3 }
            $network.logon_type_name | Should -Be "Network"
        }

        It "Formats start_time as ISO-8601" {
            $result = Get-AuditLogonSessions
            $session = $result.logon_sessions | Where-Object { $_.logon_id -eq "12345" }
            $session.start_time | Should -Match "^\d{4}-\d{2}-\d{2}T"
        }

        It "Handles null start_time" {
            $result = Get-AuditLogonSessions
            $session = $result.logon_sessions | Where-Object { $_.logon_id -eq "99999" }
            $session.start_time | Should -BeNullOrEmpty
        }
    }

    Context "Graceful degradation" {
        It "Returns errors when CIM fails" {
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_LogonSession' } -MockWith {
                throw "Access denied"
            }

            $result = Get-AuditLogonSessions
            $result.errors.Count | Should -BeGreaterThan 0
        }

        It "Handles missing user association gracefully" {
            Mock Get-CimInstance -ParameterFilter { $Query -match 'ASSOCIATORS OF' } -MockWith { $null }

            $result = Get-AuditLogonSessions
            $result.logon_sessions.Count | Should -Be 3
        }
    }

    Context "Output schema" {
        It "Sessions have required keys" {
            $result = Get-AuditLogonSessions
            $session = $result.logon_sessions[0]
            $session.ContainsKey("logon_id") | Should -BeTrue
            $session.ContainsKey("logon_type") | Should -BeTrue
            $session.ContainsKey("logon_type_name") | Should -BeTrue
            $session.ContainsKey("authentication_package") | Should -BeTrue
        }
    }

    Context "Read-only verification" {
        It "Does not call session modification methods" {
            Mock Invoke-CimMethod -ParameterFilter { $MethodName -ne 'GetOwner' } -MockWith {
                throw "FORBIDDEN: unexpected CIM method"
            }

            { Get-AuditLogonSessions } | Should -Not -Throw
        }
    }
}
