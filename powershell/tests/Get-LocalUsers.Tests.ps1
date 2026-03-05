BeforeAll {
    . "$PSScriptRoot/fixtures/WindowsStubs.ps1"
    . "$PSScriptRoot/../modules/Get-LocalUsers.ps1"
    . "$PSScriptRoot/fixtures/MockData.ps1"
}

Describe "Get-AuditLocalUsers" {
    BeforeEach {
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_UserAccount' } -MockWith {
            Get-MockUserAccounts
        }
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_UserProfile' } -MockWith {
            Get-MockUserProfiles
        }
        Mock Get-CimInstance -ParameterFilter { $Query -match 'ASSOCIATORS OF' } -MockWith { @() }
    }

    Context "Happy path" {
        It "Returns a hashtable with users key" {
            $result = Get-AuditLocalUsers
            $result | Should -BeOfType [hashtable]
            $result.ContainsKey("users") | Should -BeTrue
        }

        It "Returns expected number of users" {
            $result = Get-AuditLocalUsers
            $result.users.Count | Should -Be 3
        }

        It "Contains correct user properties" {
            $result = Get-AuditLocalUsers
            $admin = $result.users | Where-Object { $_.name -eq "Administrator" }
            $admin | Should -Not -BeNullOrEmpty
            $admin.sid | Should -Match "^S-1-5-"
            $admin.enabled | Should -BeTrue
        }

        It "Identifies disabled users" {
            $result = Get-AuditLocalUsers
            $guest = $result.users | Where-Object { $_.name -eq "Guest" }
            $guest.enabled | Should -BeFalse
        }

        It "Gets last logon from user profile" {
            $result = Get-AuditLocalUsers
            $admin = $result.users | Where-Object { $_.name -eq "Administrator" }
            $admin.last_logon | Should -Match "^\d{4}-\d{2}-\d{2}T"
        }

        It "Returns empty errors array on success" {
            $result = Get-AuditLocalUsers
            # PowerShell may return $null for empty arrays; both $null and @() are acceptable
            $result.errors.Count | Should -Be 0
        }
    }

    Context "Graceful degradation" {
        It "Returns errors array when CIM fails" {
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_UserAccount' } -MockWith {
                throw "Access denied"
            }

            $result = Get-AuditLocalUsers
            $result.ContainsKey("users") | Should -BeTrue
            $result.errors.Count | Should -BeGreaterThan 0
        }

        It "Does not throw when CIM fails" {
            Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_UserAccount' } -MockWith {
                throw "Access denied"
            }

            { Get-AuditLocalUsers } | Should -Not -Throw
        }
    }

    Context "Output schema" {
        It "Users have required keys" {
            $result = Get-AuditLocalUsers
            $user = $result.users[0]
            $user.ContainsKey("name") | Should -BeTrue
            $user.ContainsKey("sid") | Should -BeTrue
            $user.ContainsKey("enabled") | Should -BeTrue
            $user.ContainsKey("group_memberships") | Should -BeTrue
            $user.ContainsKey("password_expires") | Should -BeTrue
        }

        It "Does not contain credential data" {
            $result = Get-AuditLocalUsers
            $json = $result | ConvertTo-Json -Depth 10
            $json | Should -Not -Match "password_hash"
            $json | Should -Not -Match "ntlm_hash"
            $json | Should -Not -Match "lm_hash"
        }
    }

    Context "Read-only verification" {
        It "Does not call any forbidden cmdlets" {
            Mock Set-ItemProperty { throw "FORBIDDEN: Set-ItemProperty called" }
            Mock New-Item { throw "FORBIDDEN: New-Item called" }
            Mock Remove-Item { throw "FORBIDDEN: Remove-Item called" }

            { Get-AuditLocalUsers } | Should -Not -Throw
        }
    }
}
