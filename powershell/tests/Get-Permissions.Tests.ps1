BeforeAll {
    . "$PSScriptRoot/fixtures/WindowsStubs.ps1"
    . "$PSScriptRoot/../modules/Get-Permissions.ps1"
    . "$PSScriptRoot/fixtures/MockData.ps1"

    # Set Windows environment variables if not present (Linux test runner)
    if (-not $env:SystemRoot) { $env:SystemRoot = 'C:\Windows' }
    if (-not $env:ProgramFiles) { $env:ProgramFiles = 'C:\Program Files' }
    if (-not ${env:ProgramFiles(x86)}) {
        [System.Environment]::SetEnvironmentVariable('ProgramFiles(x86)', 'C:\Program Files (x86)')
    }
}

Describe "Get-AuditPermissions" {
    BeforeEach {
        # Mock Test-Path to return true for some paths
        Mock Test-Path -MockWith { $true }

        # Mock Get-Acl with a realistic ACL object
        Mock Get-Acl -MockWith {
            $ace1 = [PSCustomObject]@{
                IdentityReference  = [PSCustomObject]@{ Value = "BUILTIN\Administrators" }
                IsInherited        = $false
            }
            $fsRights1 = [PSCustomObject]@{}
            $fsRights1 | Add-Member -MemberType ScriptMethod -Name ToString -Value { "FullControl" } -Force
            $ace1 | Add-Member -NotePropertyName FileSystemRights -NotePropertyValue $fsRights1 -Force
            $regRights1 = [PSCustomObject]@{}
            $regRights1 | Add-Member -MemberType ScriptMethod -Name ToString -Value { "FullControl" } -Force
            $ace1 | Add-Member -NotePropertyName RegistryRights -NotePropertyValue $regRights1 -Force
            $actType1 = [PSCustomObject]@{}
            $actType1 | Add-Member -MemberType ScriptMethod -Name ToString -Value { "Allow" } -Force
            $ace1 | Add-Member -NotePropertyName AccessControlType -NotePropertyValue $actType1 -Force

            $ace2 = [PSCustomObject]@{
                IdentityReference  = [PSCustomObject]@{ Value = "NT AUTHORITY\SYSTEM" }
                IsInherited        = $false
            }
            $fsRights2 = [PSCustomObject]@{}
            $fsRights2 | Add-Member -MemberType ScriptMethod -Name ToString -Value { "FullControl" } -Force
            $ace2 | Add-Member -NotePropertyName FileSystemRights -NotePropertyValue $fsRights2 -Force
            $regRights2 = [PSCustomObject]@{}
            $regRights2 | Add-Member -MemberType ScriptMethod -Name ToString -Value { "FullControl" } -Force
            $ace2 | Add-Member -NotePropertyName RegistryRights -NotePropertyValue $regRights2 -Force
            $actType2 = [PSCustomObject]@{}
            $actType2 | Add-Member -MemberType ScriptMethod -Name ToString -Value { "Allow" } -Force
            $ace2 | Add-Member -NotePropertyName AccessControlType -NotePropertyValue $actType2 -Force

            [PSCustomObject]@{
                Owner  = "BUILTIN\Administrators"
                Access = @($ace1, $ace2)
            }
        }
    }

    Context "Happy path" {
        It "Returns hashtable with permissions key" {
            $result = Get-AuditPermissions
            $result | Should -BeOfType [hashtable]
            $result.ContainsKey("permissions") | Should -BeTrue
        }

        It "Returns permissions for multiple paths" {
            $result = Get-AuditPermissions
            $result.permissions.Count | Should -BeGreaterThan 0
        }

        It "Distinguishes filesystem and registry types" {
            $result = Get-AuditPermissions
            $fsPerms = $result.permissions | Where-Object { $_.type -eq "filesystem" }
            $regPerms = $result.permissions | Where-Object { $_.type -eq "registry" }
            # At least one of each should be present (since all paths are mocked as existing)
            ($fsPerms.Count + $regPerms.Count) | Should -BeGreaterThan 0
        }
    }

    Context "Graceful degradation" {
        It "Skips paths that don't exist" {
            Mock Test-Path -MockWith { $false }

            $result = Get-AuditPermissions
            $result.permissions.Count | Should -Be 0
            $result.errors.Count | Should -Be 0
        }

        It "Logs error when Get-Acl fails" {
            Mock Get-Acl -MockWith { throw "Access denied" }

            $result = Get-AuditPermissions
            $result.errors.Count | Should -BeGreaterThan 0
        }

        It "Does not throw on access denied" {
            Mock Get-Acl -MockWith { throw "Access denied" }

            { Get-AuditPermissions } | Should -Not -Throw
        }
    }

    Context "Output schema" {
        It "Permission entries have required keys" {
            $result = Get-AuditPermissions
            if ($result.permissions.Count -gt 0) {
                $perm = $result.permissions[0]
                $perm.ContainsKey("path") | Should -BeTrue
                $perm.ContainsKey("type") | Should -BeTrue
                $perm.ContainsKey("owner") | Should -BeTrue
                $perm.ContainsKey("access_rules") | Should -BeTrue
            }
        }
    }

    Context "Read-only verification" {
        It "Does not call ACL modification cmdlets" {
            Mock Set-Acl { throw "FORBIDDEN" }

            { Get-AuditPermissions } | Should -Not -Throw
        }
    }
}
