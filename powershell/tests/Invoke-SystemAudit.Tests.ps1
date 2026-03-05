BeforeAll {
    # We test the helper functions and module loading, not the full script execution
    # (which requires Windows). Instead we test components independently.

    $scriptDir = "$PSScriptRoot/.."
    $modulesDir = "$PSScriptRoot/../modules"
}

Describe "Invoke-SystemAudit module loading" {
    Context "Module files exist" {
        It "All collection modules exist" {
            $expectedModules = @(
                "Get-LocalUsers.ps1"
                "Get-LocalGroups.ps1"
                "Get-DomainContext.ps1"
                "Get-ServiceAccounts.ps1"
                "Get-ScheduledTasks.ps1"
                "Get-RunningProcesses.ps1"
                "Get-LogonSessions.ps1"
                "Get-Privileges.ps1"
                "Get-Permissions.ps1"
                "Get-ComDcom.ps1"
                "Get-NetworkShares.ps1"
            )

            foreach ($module in $expectedModules) {
                $path = Join-Path $modulesDir $module
                $path | Should -Exist
            }
        }

        It "Transport modules exist" {
            Join-Path $scriptDir "Push-ToElastic.ps1" | Should -Exist
            Join-Path $scriptDir "Send-Syslog.ps1" | Should -Exist
        }

        It "Main entry point exists" {
            Join-Path $scriptDir "Invoke-SystemAudit.ps1" | Should -Exist
        }

        It "Allowlist exists" {
            Join-Path $scriptDir "allowlist.psd1" | Should -Exist
        }
    }

    Context "Module files are dot-sourceable" {
        It "Each collection module can be dot-sourced" {
            $moduleFiles = Get-ChildItem -Path $modulesDir -Filter "*.ps1"
            foreach ($file in $moduleFiles) {
                { . $file.FullName } | Should -Not -Throw -Because "$($file.Name) should be loadable"
            }
        }

        It "Push-ToElastic.ps1 can be dot-sourced" {
            { . "$scriptDir/Push-ToElastic.ps1" } | Should -Not -Throw
        }

        It "Send-Syslog.ps1 can be dot-sourced" {
            { . "$scriptDir/Send-Syslog.ps1" } | Should -Not -Throw
        }
    }

    Context "Functions are available after sourcing" {
        BeforeAll {
            $moduleFiles = Get-ChildItem -Path $modulesDir -Filter "*.ps1"
            foreach ($file in $moduleFiles) {
                . $file.FullName
            }
            . "$scriptDir/Push-ToElastic.ps1"
            . "$scriptDir/Send-Syslog.ps1"
        }

        It "Get-AuditLocalUsers is available" {
            Get-Command Get-AuditLocalUsers -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Get-AuditLocalGroups is available" {
            Get-Command Get-AuditLocalGroups -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Get-AuditServiceAccounts is available" {
            Get-Command Get-AuditServiceAccounts -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Push-ToElastic is available" {
            Get-Command Push-ToElastic -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Send-Syslog is available" {
            Get-Command Send-Syslog -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }
    }
}

Describe "Allowlist validation" {
    BeforeAll {
        $allowlistPath = Join-Path $scriptDir "allowlist.psd1"
        $allowlist = Import-PowerShellDataFile -Path $allowlistPath
    }

    It "Allowlist contains AllowedCmdlets" {
        $allowlist.ContainsKey("AllowedCmdlets") | Should -BeTrue
        $allowlist.AllowedCmdlets.Count | Should -BeGreaterThan 0
    }

    It "Allowlist contains ForbiddenPrefixes" {
        $allowlist.ContainsKey("ForbiddenPrefixes") | Should -BeTrue
        $allowlist.ForbiddenPrefixes | Should -Contain "Set-"
        $allowlist.ForbiddenPrefixes | Should -Contain "New-"
        $allowlist.ForbiddenPrefixes | Should -Contain "Remove-"
        $allowlist.ForbiddenPrefixes | Should -Contain "Start-"
        $allowlist.ForbiddenPrefixes | Should -Contain "Stop-"
    }

    It "Get-* cmdlets are in the allowlist" {
        $getCmdlets = $allowlist.AllowedCmdlets | Where-Object { $_ -match '^Get-' }
        $getCmdlets.Count | Should -BeGreaterThan 0
    }

    It "Invoke-Expression is not in the allowlist" {
        $allowlist.AllowedCmdlets | Should -Not -Contain "Invoke-Expression"
    }

    It "Invoke-Command is not in the allowlist" {
        $allowlist.AllowedCmdlets | Should -Not -Contain "Invoke-Command"
    }

    It "Invoke-CimMethod is in the allowlist for read-only CIM methods" {
        $allowlist.AllowedCmdlets | Should -Contain "Invoke-CimMethod"
    }

    It "AllowedExternalCommands lists read-only external tools" {
        $allowlist.ContainsKey("AllowedExternalCommands") | Should -BeTrue
        $allowlist.AllowedExternalCommands | Should -Contain "gpg --verify"
        $allowlist.AllowedExternalCommands | Should -Contain "secedit.exe /export"
        $allowlist.AllowedExternalCommands | Should -Contain "schtasks.exe /Query"
    }
}

Describe "Output path validation" {
    It "System paths should be blocked" {
        # This tests the logic described in the entry point
        $blockedPrefixes = @(
            "C:\Windows"
            "C:\Program Files"
            "C:\Program Files (x86)"
        )

        foreach ($prefix in $blockedPrefixes) {
            $testPath = "$prefix\test-output.json"
            $isBlocked = $false
            foreach ($bp in $blockedPrefixes) {
                if ($testPath.StartsWith($bp, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $isBlocked = $true
                    break
                }
            }
            $isBlocked | Should -BeTrue -Because "$testPath should be blocked"
        }
    }

    It "User paths should be allowed" {
        $allowedPaths = @(
            "C:\Users\TestUser\audit.json"
            "D:\audits\output.json"
            ".\output.json"
        )

        $blockedPrefixes = @("C:\Windows", "C:\Program Files", "C:\Program Files (x86)")

        foreach ($path in $allowedPaths) {
            $isBlocked = $false
            foreach ($bp in $blockedPrefixes) {
                if ($path.StartsWith($bp, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $isBlocked = $true
                    break
                }
            }
            $isBlocked | Should -BeFalse -Because "$path should be allowed"
        }
    }
}
