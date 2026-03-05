BeforeAll {
    . "$PSScriptRoot/fixtures/WindowsStubs.ps1"
    . "$PSScriptRoot/../modules/Get-LocalGroups.ps1"
    . "$PSScriptRoot/fixtures/MockData.ps1"
}

Describe "Get-AuditLocalGroups" {
    BeforeEach {
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_Group' } -MockWith {
            Get-MockGroups
        }
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_GroupUser' } -MockWith { @() }
    }

    Context "Happy path" {
        It "Returns a hashtable with groups key" {
            $result = Get-AuditLocalGroups
            $result | Should -BeOfType [hashtable]
            $result.ContainsKey("groups") | Should -BeTrue
        }

        It "Returns expected number of groups" {
            $result = Get-AuditLocalGroups
            $result.groups.Count | Should -Be 3
        }

        It "Contains correct group properties" {
            $result = Get-AuditLocalGroups
            $admins = $result.groups | Where-Object { $_.name -eq "Administrators" }
            $admins | Should -Not -BeNullOrEmpty
            $admins.sid | Should -Be "S-1-5-32-544"
        }
    }

    Context "Graceful degradation" {
        It "Returns errors when CIM fails" {
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_Group' } -MockWith {
                throw "Access denied"
            }

            $result = Get-AuditLocalGroups
            $result.errors.Count | Should -BeGreaterThan 0
        }

        It "Does not throw on CIM failure" {
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_Group' } -MockWith {
                throw "Access denied"
            }

            { Get-AuditLocalGroups } | Should -Not -Throw
        }
    }

    Context "Output schema" {
        It "Groups have required keys" {
            $result = Get-AuditLocalGroups
            $group = $result.groups[0]
            $group.ContainsKey("name") | Should -BeTrue
            $group.ContainsKey("sid") | Should -BeTrue
            $group.ContainsKey("members") | Should -BeTrue
        }
    }

    Context "Read-only verification" {
        It "Does not call forbidden cmdlets" {
            Mock New-LocalGroup { throw "FORBIDDEN" }
            Mock Remove-LocalGroup { throw "FORBIDDEN" }
            Mock Add-LocalGroupMember { throw "FORBIDDEN" }

            { Get-AuditLocalGroups } | Should -Not -Throw
        }
    }
}
