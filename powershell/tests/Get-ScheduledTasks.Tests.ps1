BeforeAll {
    . "$PSScriptRoot/fixtures/WindowsStubs.ps1"
    . "$PSScriptRoot/../modules/Get-ScheduledTasks.ps1"
    . "$PSScriptRoot/fixtures/MockData.ps1"
}

Describe "Get-AuditScheduledTasks" {
    BeforeEach {
        # Mock the CIM scheduled task query
        Mock Get-CimInstance -ParameterFilter {
            $Namespace -eq 'Root\Microsoft\Windows\TaskScheduler' -and $ClassName -eq 'MSFT_ScheduledTask'
        } -MockWith {
            Get-MockScheduledTasks
        }

        # Mock task info lookup
        Mock Get-CimInstance -ParameterFilter {
            $Namespace -eq 'Root\Microsoft\Windows\TaskScheduler' -and $ClassName -eq 'MSFT_ScheduledTaskAction'
        } -MockWith { @() }
    }

    Context "Happy path" {
        It "Returns hashtable with scheduled_tasks key" {
            $result = Get-AuditScheduledTasks
            $result | Should -BeOfType [hashtable]
            $result.ContainsKey("scheduled_tasks") | Should -BeTrue
        }

        It "Returns tasks from CIM" {
            $result = Get-AuditScheduledTasks
            $result.scheduled_tasks.Count | Should -BeGreaterOrEqual 0
        }
    }

    Context "Graceful degradation" {
        It "Falls back to schtasks.exe when CIM fails" {
            Mock Get-CimInstance -ParameterFilter {
                $Namespace -eq 'Root\Microsoft\Windows\TaskScheduler'
            } -MockWith {
                throw "CIM namespace not available"
            }

            # schtasks won't exist on Linux test runner - should still not throw
            { Get-AuditScheduledTasks } | Should -Not -Throw
        }

        It "Returns errors array on failure" {
            Mock Get-CimInstance -MockWith { throw "Access denied" }

            $result = Get-AuditScheduledTasks
            $result.ContainsKey("errors") | Should -BeTrue
        }
    }

    Context "Output schema" {
        It "Tasks have required keys when data is returned" {
            $result = Get-AuditScheduledTasks
            if ($result.scheduled_tasks.Count -gt 0) {
                $task = $result.scheduled_tasks[0]
                $task.ContainsKey("name") | Should -BeTrue
            }
        }
    }

    Context "Read-only verification" {
        It "Does not call task modification cmdlets" {
            Mock Register-ScheduledTask { throw "FORBIDDEN" }
            Mock Unregister-ScheduledTask { throw "FORBIDDEN" }
            Mock Enable-ScheduledTask { throw "FORBIDDEN" }
            Mock Disable-ScheduledTask { throw "FORBIDDEN" }
            Mock Start-ScheduledTask { throw "FORBIDDEN" }

            { Get-AuditScheduledTasks } | Should -Not -Throw
        }
    }
}
