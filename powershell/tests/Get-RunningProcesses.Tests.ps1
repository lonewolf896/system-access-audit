BeforeAll {
    . "$PSScriptRoot/fixtures/WindowsStubs.ps1"
    . "$PSScriptRoot/../modules/Get-RunningProcesses.ps1"
    . "$PSScriptRoot/fixtures/MockData.ps1"
}

Describe "Get-AuditRunningProcesses" {
    BeforeEach {
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_Process' } -MockWith {
            Get-MockProcesses
        }
        Mock Invoke-CimMethod -MockWith {
            [PSCustomObject]@{
                ReturnValue = 0
                User        = "SYSTEM"
                Domain      = "NT AUTHORITY"
            }
        }
    }

    Context "Happy path" {
        It "Returns hashtable with processes key" {
            $result = Get-AuditRunningProcesses
            $result | Should -BeOfType [hashtable]
            $result.ContainsKey("processes") | Should -BeTrue
        }

        It "Returns expected number of processes" {
            $result = Get-AuditRunningProcesses
            $result.processes.Count | Should -Be 3
        }

        It "Captures process ID as integer" {
            $result = Get-AuditRunningProcesses
            $proc = $result.processes | Where-Object { $_.pid -eq 1234 }
            $proc | Should -Not -BeNullOrEmpty
            $proc.pid | Should -BeOfType [int]
        }

        It "Captures parent PID" {
            $result = Get-AuditRunningProcesses
            $proc = $result.processes | Where-Object { $_.pid -eq 1234 }
            $proc.parent_pid | Should -Be 600
        }

        It "Captures command line" {
            $result = Get-AuditRunningProcesses
            $proc = $result.processes | Where-Object { $_.pid -eq 1234 }
            $proc.command_line | Should -Match "svchost"
        }
    }

    Context "Graceful degradation" {
        It "Handles access denied on GetOwner" {
            Mock Invoke-CimMethod -MockWith { throw "Access denied" }

            $result = Get-AuditRunningProcesses
            $result.processes.Count | Should -Be 3
            # User should be null for failed lookups
        }

        It "Returns errors when CIM fails entirely" {
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_Process' } -MockWith {
                throw "Access denied"
            }

            $result = Get-AuditRunningProcesses
            $result.errors.Count | Should -BeGreaterThan 0
        }
    }

    Context "Output schema" {
        It "Processes have required keys" {
            $result = Get-AuditRunningProcesses
            $proc = $result.processes[0]
            $proc.ContainsKey("pid") | Should -BeTrue
            $proc.ContainsKey("name") | Should -BeTrue
            $proc.ContainsKey("parent_pid") | Should -BeTrue
            $proc.ContainsKey("session_id") | Should -BeTrue
        }

        It "Does not contain credential data" {
            $result = Get-AuditRunningProcesses
            $json = $result | ConvertTo-Json -Depth 10
            $json | Should -Not -Match "password"
            $json | Should -Not -Match "token"
        }
    }

    Context "Read-only verification" {
        It "Does not call process modification cmdlets" {
            Mock Stop-Process { throw "FORBIDDEN" }
            Mock Start-Process { throw "FORBIDDEN" }

            { Get-AuditRunningProcesses } | Should -Not -Throw
        }
    }
}
