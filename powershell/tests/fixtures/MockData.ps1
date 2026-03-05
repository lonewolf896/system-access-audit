# Shared mock data for Pester tests

function Get-MockUserAccounts {
    @(
        [PSCustomObject]@{
            Name              = "Administrator"
            SID               = "S-1-5-21-1234567890-1234567890-1234567890-500"
            Disabled          = $false
            Lockout           = $false
            Description       = "Built-in account for administering the computer/domain"
            Domain            = "TESTPC"
            LocalAccount      = $true
            FullName          = "Administrator"
            AccountType       = 512
            PasswordChangeable = $true
            PasswordExpires   = $true
            PasswordRequired  = $true
        },
        [PSCustomObject]@{
            Name              = "Guest"
            SID               = "S-1-5-21-1234567890-1234567890-1234567890-501"
            Disabled          = $true
            Lockout           = $false
            Description       = "Built-in account for guest access"
            Domain            = "TESTPC"
            LocalAccount      = $true
            FullName          = ""
            AccountType       = 512
            PasswordChangeable = $false
            PasswordExpires   = $false
            PasswordRequired  = $false
        },
        [PSCustomObject]@{
            Name              = "TestUser"
            SID               = "S-1-5-21-1234567890-1234567890-1234567890-1001"
            Disabled          = $false
            Lockout           = $false
            Description       = "Test user account"
            Domain            = "TESTPC"
            LocalAccount      = $true
            FullName          = "Test User"
            AccountType       = 512
            PasswordChangeable = $true
            PasswordExpires   = $true
            PasswordRequired  = $true
        }
    )
}

function Get-MockUserProfiles {
    @(
        [PSCustomObject]@{
            SID          = "S-1-5-21-1234567890-1234567890-1234567890-500"
            LastUseTime  = [datetime]::new(2026, 3, 4, 10, 0, 0)
            LocalPath    = "C:\Users\Administrator"
        },
        [PSCustomObject]@{
            SID          = "S-1-5-21-1234567890-1234567890-1234567890-1001"
            LastUseTime  = [datetime]::new(2026, 3, 3, 15, 30, 0)
            LocalPath    = "C:\Users\TestUser"
        }
    )
}

function Get-MockGroups {
    @(
        [PSCustomObject]@{
            Name        = "Administrators"
            SID         = "S-1-5-32-544"
            Description = "Administrators have complete and unrestricted access"
            Domain      = "TESTPC"
            LocalAccount = $true
        },
        [PSCustomObject]@{
            Name        = "Users"
            SID         = "S-1-5-32-545"
            Description = "Users are prevented from making accidental or intentional system-wide changes"
            Domain      = "TESTPC"
            LocalAccount = $true
        },
        [PSCustomObject]@{
            Name        = "Remote Desktop Users"
            SID         = "S-1-5-32-555"
            Description = "Members are granted the right to logon remotely"
            Domain      = "TESTPC"
            LocalAccount = $true
        }
    )
}

function Get-MockGroupMembers {
    param([string]$GroupSID)
    switch ($GroupSID) {
        "S-1-5-32-544" {
            @(
                [PSCustomObject]@{
                    PartComponent = [PSCustomObject]@{
                        Name   = "Administrator"
                        Domain = "TESTPC"
                        SID    = "S-1-5-21-1234567890-1234567890-1234567890-500"
                    }
                    GroupComponent = [PSCustomObject]@{ Name = "Administrators" }
                }
            )
        }
        default { @() }
    }
}

function Get-MockServices {
    @(
        [PSCustomObject]@{
            Name        = "wuauserv"
            DisplayName = "Windows Update"
            State       = "Running"
            StartMode   = "Auto"
            StartName   = "LocalSystem"
            PathName    = "C:\Windows\system32\svchost.exe -k netsvcs"
            Description = "Enables the detection, download, and installation of updates"
            ProcessId   = 1234
            ServiceType = "Share Process"
        },
        [PSCustomObject]@{
            Name        = "Spooler"
            DisplayName = "Print Spooler"
            State       = "Running"
            StartMode   = "Auto"
            StartName   = "LocalSystem"
            PathName    = "C:\Windows\System32\spoolsv.exe"
            Description = "Manages all local and network print queues"
            ProcessId   = 2345
            ServiceType = "Own Process"
        },
        [PSCustomObject]@{
            Name        = "CustomSvc"
            DisplayName = "Custom Service"
            State       = "Stopped"
            StartMode   = "Manual"
            StartName   = "TESTPC\svcaccount"
            PathName    = "C:\Services\custom.exe"
            Description = "A custom service"
            ProcessId   = 0
            ServiceType = "Own Process"
        }
    )
}

function Get-MockProcesses {
    @(
        [PSCustomObject]@{
            ProcessId       = 4
            Name            = "System"
            ParentProcessId = 0
            CommandLine     = $null
            SessionId       = 0
            CreationDate    = [datetime]::new(2026, 3, 4, 8, 0, 0)
            WorkingSetSize  = 143360
        },
        [PSCustomObject]@{
            ProcessId       = 1234
            Name            = "svchost.exe"
            ParentProcessId = 600
            CommandLine     = "C:\Windows\system32\svchost.exe -k netsvcs"
            SessionId       = 0
            CreationDate    = [datetime]::new(2026, 3, 4, 8, 1, 0)
            WorkingSetSize  = 20971520
        },
        [PSCustomObject]@{
            ProcessId       = 5678
            Name            = "explorer.exe"
            ParentProcessId = 4500
            CommandLine     = "C:\Windows\Explorer.EXE"
            SessionId       = 1
            CreationDate    = [datetime]::new(2026, 3, 4, 10, 0, 0)
            WorkingSetSize  = 52428800
        }
    )
}

function Get-MockLogonSessions {
    @(
        [PSCustomObject]@{
            LogonId               = "12345"
            LogonType             = 2
            StartTime             = [datetime]::new(2026, 3, 4, 10, 0, 0)
            AuthenticationPackage = "NTLM"
        },
        [PSCustomObject]@{
            LogonId               = "67890"
            LogonType             = 5
            StartTime             = [datetime]::new(2026, 3, 4, 8, 0, 0)
            AuthenticationPackage = "Negotiate"
        },
        [PSCustomObject]@{
            LogonId               = "99999"
            LogonType             = 3
            StartTime             = $null
            AuthenticationPackage = "Kerberos"
        }
    )
}

function Get-MockShares {
    @(
        [PSCustomObject]@{
            Name        = "ADMIN$"
            Path        = "C:\Windows"
            Description = "Remote Admin"
            Type        = 2147483648
        },
        [PSCustomObject]@{
            Name        = "C$"
            Path        = "C:\"
            Description = "Default share"
            Type        = 2147483648
        },
        [PSCustomObject]@{
            Name        = "SharedDocs"
            Path        = "C:\SharedDocs"
            Description = "Shared documents"
            Type        = 0
        }
    )
}

function Get-MockDcomApps {
    @(
        [PSCustomObject]@{
            AppID                = "{00000001-0000-0000-0000-000000000001}"
            Caption              = "TestDCOM"
            LaunchPermission     = "custom-binary"
            AccessPermission     = $null
            AuthenticationLevel  = 4
            RunAs                = "Interactive User"
        },
        [PSCustomObject]@{
            AppID                = "{00000002-0000-0000-0000-000000000002}"
            Caption              = $null
            LaunchPermission     = $null
            AccessPermission     = $null
            AuthenticationLevel  = 2
            RunAs                = $null
        }
    )
}

function Get-MockComputerSystem {
    [PSCustomObject]@{
        Name         = "TESTPC"
        Domain       = "WORKGROUP"
        DomainRole   = 0
        PartOfDomain = $false
    }
}

function Get-MockComputerSystemDomain {
    [PSCustomObject]@{
        Name         = "TESTPC"
        Domain       = "contoso.local"
        DomainRole   = 3
        PartOfDomain = $true
    }
}

function Get-MockScheduledTasks {
    @(
        [PSCustomObject]@{
            TaskName = "GoogleUpdateTaskMachineUA"
            TaskPath = "\"
            State    = 3  # Ready
            Author   = "Google"
            Description = "Google Update"
            Triggers = @()
            Principal = [PSCustomObject]@{
                UserId    = "SYSTEM"
                GroupId   = $null
                LogonType = 5
            }
            PSComputerName = $null
        },
        [PSCustomObject]@{
            TaskName = "MicrosoftEdgeUpdateTaskMachineCore"
            TaskPath = "\"
            State    = 3
            Author   = "Microsoft"
            Description = "Edge Update"
            Triggers = @()
            Principal = [PSCustomObject]@{
                UserId    = "SYSTEM"
                GroupId   = $null
                LogonType = 5
            }
            PSComputerName = $null
        }
    )
}

function Get-MockScheduledTaskInfo {
    [PSCustomObject]@{
        LastRunTime   = [datetime]::new(2026, 3, 4, 12, 0, 0)
        LastTaskResult = 0
        NextRunTime   = [datetime]::new(2026, 3, 5, 12, 0, 0)
    }
}
