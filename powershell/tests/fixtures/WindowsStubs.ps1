# WindowsStubs.ps1 - Stub functions for Windows-only cmdlets
# When running Pester tests on Linux, these cmdlets don't exist and can't be mocked.
# This file defines stubs with matching parameter signatures so Pester's Mock
# and ParameterFilter work correctly on non-Windows platforms.

if (-not (Get-Command 'Get-CimInstance' -ErrorAction SilentlyContinue)) {
    function global:Get-CimInstance {
        [CmdletBinding()]
        param(
            [string]$ClassName,
            [string]$Namespace,
            [string]$Query,
            [string]$Filter,
            [string]$ComputerName,
            [string[]]$Property
        )
    }
}

if (-not (Get-Command 'Invoke-CimMethod' -ErrorAction SilentlyContinue)) {
    function global:Invoke-CimMethod {
        [CmdletBinding()]
        param(
            [Parameter(ValueFromPipeline)]$InputObject,
            [string]$MethodName,
            [string]$ClassName,
            [string]$Namespace,
            [hashtable]$Arguments
        )
    }
}

if (-not (Get-Command 'Get-Acl' -ErrorAction SilentlyContinue)) {
    function global:Get-Acl {
        [CmdletBinding()]
        param(
            [Parameter(ValueFromPipeline, ValueFromPipelineByPropertyName)]
            [string[]]$Path,
            [switch]$Audit
        )
    }
}

if (-not (Get-Command 'Set-Acl' -ErrorAction SilentlyContinue)) {
    function global:Set-Acl {
        [CmdletBinding()]
        param([string]$Path, $AclObject)
    }
}

# Forbidden cmdlets - stubs exist only so Pester can mock them to verify they are never called
$forbiddenStubs = @(
    @{ Name = 'Set-ItemProperty';  Params = 'param([string]$Path, [string]$Name, $Value)' },
    @{ Name = 'New-ItemProperty';  Params = 'param([string]$Path, [string]$Name, $Value)' },
    @{ Name = 'New-Item';          Params = 'param([string]$Path, [string]$ItemType, $Value, [switch]$Force)' },
    @{ Name = 'Remove-Item';       Params = 'param([string]$Path, [switch]$Recurse, [switch]$Force)' },
    @{ Name = 'Start-Service';     Params = 'param([string]$Name)' },
    @{ Name = 'Stop-Service';      Params = 'param([string]$Name, [switch]$Force)' },
    @{ Name = 'Restart-Service';   Params = 'param([string]$Name)' },
    @{ Name = 'Set-Service';       Params = 'param([string]$Name)' },
    @{ Name = 'Start-Process';     Params = 'param([string]$FilePath)' },
    @{ Name = 'Stop-Process';      Params = 'param([int]$Id, [string]$Name, [switch]$Force)' },
    @{ Name = 'New-LocalGroup';    Params = 'param([string]$Name)' },
    @{ Name = 'Remove-LocalGroup'; Params = 'param([string]$Name)' },
    @{ Name = 'Add-LocalGroupMember'; Params = 'param([string]$Group, $Member)' },
    @{ Name = 'New-SmbShare';      Params = 'param([string]$Name, [string]$Path)' },
    @{ Name = 'Remove-SmbShare';   Params = 'param([string]$Name, [switch]$Force)' },
    @{ Name = 'Add-Computer';      Params = 'param([string]$DomainName)' },
    @{ Name = 'Remove-Computer';   Params = 'param([switch]$Force)' },
    @{ Name = 'Register-ScheduledTask';   Params = 'param([string]$TaskName)' },
    @{ Name = 'Unregister-ScheduledTask'; Params = 'param([string]$TaskName, [switch]$Confirm)' },
    @{ Name = 'Enable-ScheduledTask';     Params = 'param([string]$TaskName)' },
    @{ Name = 'Disable-ScheduledTask';    Params = 'param([string]$TaskName)' },
    @{ Name = 'Start-ScheduledTask';      Params = 'param([string]$TaskName)' }
)

foreach ($stub in $forbiddenStubs) {
    if (-not (Get-Command $stub.Name -ErrorAction SilentlyContinue)) {
        $body = [scriptblock]::Create($stub.Params)
        Set-Item -Path "function:global:$($stub.Name)" -Value $body -Force
    }
}
