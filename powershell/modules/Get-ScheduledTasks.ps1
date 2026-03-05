function Get-AuditScheduledTasks {
    <#
    .SYNOPSIS
        Collects Windows Task Scheduler tasks.
    .DESCRIPTION
        Enumerates scheduled tasks including name, author, run-as account,
        trigger schedule, and last run result.
    #>
    [CmdletBinding()]
    param()

    $errors = @()
    $tasks = @()

    # Try CIM first (Windows 8+ / Server 2012+)
    try {
        $cimTasks = Get-CimInstance -Namespace "Root\Microsoft\Windows\TaskScheduler" -ClassName MSFT_ScheduledTask -ErrorAction Stop

        foreach ($task in $cimTasks) {
            $taskInfo = $null
            try {
                $taskInfo = Get-CimInstance -Namespace "Root\Microsoft\Windows\TaskScheduler" -ClassName MSFT_ScheduledTask -Filter "TaskName='$($task.TaskName)' AND TaskPath='$($task.TaskPath)'" -ErrorAction SilentlyContinue
            }
            catch { <# silently continue #> }

            # Get task info via Get-ScheduledTaskInfo if available
            $lastRunResult = $null
            $lastRunTime = $null
            $nextRunTime = $null
            try {
                $info = Get-ScheduledTaskInfo -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction SilentlyContinue
                if ($info) {
                    $lastRunResult = $info.LastTaskResult
                    $lastRunTime = if ($info.LastRunTime -and $info.LastRunTime -ne [DateTime]::MinValue) { $info.LastRunTime.ToString("o") } else { $null }
                    $nextRunTime = if ($info.NextRunTime -and $info.NextRunTime -ne [DateTime]::MinValue) { $info.NextRunTime.ToString("o") } else { $null }
                }
            }
            catch { <# not critical #> }

            # Parse triggers
            $triggerDescriptions = @()
            if ($task.Triggers) {
                foreach ($trigger in $task.Triggers) {
                    $triggerDescriptions += $trigger.CimClass.CimClassName
                }
            }

            # Principal (run-as)
            $runAs = $null
            if ($task.Principal) {
                $runAs = $task.Principal.UserId
                if (-not $runAs) { $runAs = $task.Principal.GroupId }
                if (-not $runAs -and $task.Principal.LogonType -eq 5) { $runAs = "SYSTEM" }
            }

            $tasks += @{
                name            = $task.TaskName
                path            = $task.TaskPath
                state           = switch ($task.State) { 0 { "Unknown" }; 1 { "Disabled" }; 2 { "Queued" }; 3 { "Ready" }; 4 { "Running" }; default { "Unknown" } }
                author          = $task.Author
                run_as          = $runAs
                triggers        = $triggerDescriptions
                last_run_result = $lastRunResult
                last_run_time   = $lastRunTime
                next_run_time   = $nextRunTime
                description     = $task.Description
            }
        }
    }
    catch {
        $errors += "Failed to enumerate scheduled tasks via CIM: $($_.Exception.Message)"

        # Fallback to schtasks parsing
        try {
            $schtasksOutput = & schtasks.exe /Query /FO CSV /V 2>$null
            if ($schtasksOutput) {
                $csvTasks = $schtasksOutput | ConvertFrom-Csv -ErrorAction SilentlyContinue
                foreach ($t in $csvTasks) {
                    $tasks += @{
                        name            = $t.TaskName
                        path            = $null
                        state           = $t.Status
                        author          = $t.Author
                        run_as          = $t.'Run As User'
                        triggers        = @($t.'Schedule Type')
                        last_run_result = $t.'Last Result'
                        last_run_time   = $t.'Last Run Time'
                        next_run_time   = $t.'Next Run Time'
                        description     = $t.Comment
                    }
                }
            }
        }
        catch {
            $errors += "Fallback schtasks enumeration also failed: $($_.Exception.Message)"
        }
    }

    return @{ scheduled_tasks = $tasks; errors = $errors }
}
