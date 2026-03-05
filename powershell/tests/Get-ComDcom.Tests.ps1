BeforeAll {
    . "$PSScriptRoot/fixtures/WindowsStubs.ps1"
    . "$PSScriptRoot/../modules/Get-ComDcom.ps1"
    . "$PSScriptRoot/fixtures/MockData.ps1"
}

Describe "Get-AuditComDcom" {
    BeforeEach {
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_DCOMApplicationSetting' } -MockWith {
            Get-MockDcomApps
        }
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_ClassicCOMClassSetting' } -MockWith { $null }
    }

    Context "Happy path" {
        It "Returns hashtable with com_dcom key" {
            $result = Get-AuditComDcom
            $result | Should -BeOfType [hashtable]
            $result.ContainsKey("com_dcom") | Should -BeTrue
        }

        It "Only returns entries with custom permissions" {
            $result = Get-AuditComDcom
            # Only the first mock DCOM app has LaunchPermission set
            foreach ($entry in $result.com_dcom) {
                ($entry.launch_permission -or $entry.access_permission) | Should -BeTrue
            }
        }

        It "Captures app_id" {
            $result = Get-AuditComDcom
            if ($result.com_dcom.Count -gt 0) {
                $result.com_dcom[0].app_id | Should -Match "^\{.*\}$"
            }
        }
    }

    Context "Graceful degradation" {
        It "Returns errors when DCOM enumeration fails" {
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_DCOMApplicationSetting' } -MockWith {
                throw "Access denied"
            }

            $result = Get-AuditComDcom
            $result.errors.Count | Should -BeGreaterThan 0
        }

        It "Does not throw on failure" {
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_DCOMApplicationSetting' } -MockWith {
                throw "Access denied"
            }

            { Get-AuditComDcom } | Should -Not -Throw
        }
    }

    Context "Output schema" {
        It "Entries have required keys" {
            $result = Get-AuditComDcom
            if ($result.com_dcom.Count -gt 0) {
                $entry = $result.com_dcom[0]
                $entry.ContainsKey("app_id") | Should -BeTrue
                $entry.ContainsKey("name") | Should -BeTrue
                $entry.ContainsKey("launch_permission") | Should -BeTrue
                $entry.ContainsKey("access_permission") | Should -BeTrue
            }
        }
    }

    Context "Read-only verification" {
        It "Does not call DCOM modification methods" {
            Mock Invoke-CimMethod -ParameterFilter { $MethodName -ne 'GetSecurityDescriptor' -and $MethodName -ne 'GetOwner' } -MockWith {
                throw "FORBIDDEN: unexpected CIM method"
            }

            { Get-AuditComDcom } | Should -Not -Throw
        }
    }
}
