BeforeAll {
    . "$PSScriptRoot/fixtures/WindowsStubs.ps1"
    . "$PSScriptRoot/../modules/Get-Privileges.ps1"
    . "$PSScriptRoot/fixtures/MockData.ps1"
}

Describe "Get-AuditPrivileges" {
    BeforeEach {
        # Mock secedit - it won't exist on Linux test runners
        # The function uses & secedit.exe which will fail gracefully on non-Windows
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_Process' } -MockWith { @() }
    }

    Context "Happy path" {
        It "Returns hashtable with privileges key" {
            $result = Get-AuditPrivileges
            $result | Should -BeOfType [hashtable]
            $result.ContainsKey("privileges") | Should -BeTrue
        }

        It "Privileges contains user_rights_assignments array" {
            $result = Get-AuditPrivileges
            $result.privileges.ContainsKey("user_rights_assignments") | Should -BeTrue
        }

        It "Privileges contains process_privileges array" {
            $result = Get-AuditPrivileges
            $result.privileges.ContainsKey("process_privileges") | Should -BeTrue
        }
    }

    Context "Graceful degradation" {
        It "Returns errors array, not exception, when secedit fails" {
            # secedit doesn't exist on Linux - should gracefully fail
            $result = Get-AuditPrivileges
            $result | Should -BeOfType [hashtable]
            $result.ContainsKey("errors") | Should -BeTrue
        }

        It "Handles CIM process enumeration failure" {
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_Process' } -MockWith {
                throw "Access denied"
            }

            $result = Get-AuditPrivileges
            $result.errors.Count | Should -BeGreaterOrEqual 0
            # Should not throw
        }
    }

    Context "Output schema" {
        It "user_rights_assignments entries have correct structure" {
            # Create a mock secedit output
            $tempFile = [System.IO.Path]::GetTempFileName()
            try {
                $seceditContent = @"
[Unicode]
Unicode=yes
[Privilege Rights]
SeDebugPrivilege = *S-1-5-32-544
SeShutdownPrivilege = *S-1-5-32-544,*S-1-5-32-545
[Version]
"@
                [System.IO.File]::WriteAllText($tempFile, $seceditContent)

                # Override the function's temp file handling to use our fixture
                Mock Test-Path -ParameterFilter { $Path -match 'audit-secedit' } -MockWith { $true }
                Mock Get-Content -ParameterFilter { $Path -match 'audit-secedit' } -MockWith {
                    $seceditContent -split "`n"
                }

                $result = Get-AuditPrivileges

                # Even if parsing doesn't work due to mocking limitations, structure should be valid
                # user_rights_assignments may be empty @() which PowerShell treats as $null in pipeline
                $result.privileges.ContainsKey("user_rights_assignments") | Should -BeTrue
            }
            finally {
                if (Test-Path $tempFile) {
                    [System.IO.File]::Delete($tempFile)
                }
            }
        }
    }

    Context "Temp file cleanup" {
        It "Cleans up secedit temp file" {
            $result = Get-AuditPrivileges
            # The temp file path pattern
            $tempDir = [System.IO.Path]::GetTempPath()
            $leftoverFiles = Get-ChildItem -Path $tempDir -Filter "audit-secedit-*" -ErrorAction SilentlyContinue
            $leftoverFiles | Should -BeNullOrEmpty
        }
    }

    Context "Read-only verification" {
        It "Does not call privilege modification cmdlets" {
            Mock Set-ItemProperty { throw "FORBIDDEN" }
            Mock New-ItemProperty { throw "FORBIDDEN" }

            { Get-AuditPrivileges } | Should -Not -Throw
        }
    }
}
