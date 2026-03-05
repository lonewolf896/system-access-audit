function Send-Syslog {
    <#
    .SYNOPSIS
        Sends audit data as RFC 5424 syslog messages.
    .DESCRIPTION
        Formats each audit section as an individual RFC 5424 syslog message
        with JSON payload. Supports UDP, TCP, and local transport.
    .PARAMETER AuditData
        The audit data hashtable to send.
    .PARAMETER Target
        Syslog target: "local", "stdout", or "host:port".
    .PARAMETER Protocol
        Transport protocol: "udp" (default) or "tcp".
    .PARAMETER PEN
        IANA Private Enterprise Number for structured data. Default "0" (dev/test).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$AuditData,

        [string]$Target = "stdout",

        [ValidateSet("udp", "tcp")]
        [string]$Protocol = "udp",

        [string]$PEN = "0"
    )

    $result = @{
        success      = $false
        messages_sent = 0
        errors       = @()
    }

    $hostname = if ($AuditData.metadata.hostname) { $AuditData.metadata.hostname } else { $env:COMPUTERNAME }
    $appName = "system-access-audit"
    $procId = $PID
    $version = if ($AuditData.metadata.module_version) { $AuditData.metadata.module_version } else { "unknown" }
    $timestamp = [datetime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    # PRI = facility(4=auth) * 8 + severity(6=informational) = 38
    $pri = 38
    # UTF-8 BOM per RFC 5424 §6.4
    $bom = [char]0xFEFF

    # Determine sections to send (metadata first, then alphabetical)
    $sections = @("metadata")
    foreach ($key in ($AuditData.Keys | Sort-Object)) {
        if ($key -ne "metadata") {
            $sections += $key
        }
    }

    # Parse target
    $targetHost = $null
    $targetPort = $null
    if ($Target -ne "stdout" -and $Target -ne "local") {
        $parts = $Target -split ':'
        if ($parts.Count -eq 2) {
            $targetHost = $parts[0]
            $targetPort = [int]$parts[1]
        }
        else {
            $result.errors += "Invalid syslog target format: $Target (expected host:port)"
            return $result
        }
    }

    # Open transport
    $client = $null
    $stream = $null
    try {
        if ($targetHost) {
            if ($Protocol -eq "tcp") {
                $client = [System.Net.Sockets.TcpClient]::new()
                $client.Connect($targetHost, $targetPort)
                $stream = $client.GetStream()
            }
            else {
                $client = [System.Net.Sockets.UdpClient]::new()
            }
        }

        foreach ($section in $sections) {
            if (-not $AuditData.ContainsKey($section)) { continue }

            $sectionData = $AuditData[$section]
            $jsonPayload = ConvertTo-Json -InputObject $sectionData -Depth 20 -Compress

            # Build structured data element
            $sd = "[audit@$PEN version=`"$version`" section=`"$section`" format=`"json`"]"

            # Build RFC 5424 message
            $header = "<$pri>1 $timestamp $hostname $appName $procId $section $sd"
            $message = "$header $bom$jsonPayload"

            try {
                if ($Target -eq "stdout") {
                    Write-Output $message
                }
                elseif ($Target -eq "local") {
                    # Write to Windows Event Log application channel
                    try {
                        $source = "SystemAccessAudit"
                        if (-not [System.Diagnostics.EventLog]::SourceExists($source)) {
                            # Cannot create source without admin - log error
                            $result.errors += "Event log source '$source' does not exist. Create it with: New-EventLog -LogName Application -Source $source"
                            continue
                        }
                        [System.Diagnostics.EventLog]::WriteEntry($source, $jsonPayload, [System.Diagnostics.EventLogEntryType]::Information)
                    }
                    catch {
                        $result.errors += "Failed to write to Event Log: $($_.Exception.Message)"
                        continue
                    }
                }
                elseif ($Protocol -eq "udp") {
                    $messageBytes = [System.Text.Encoding]::UTF8.GetBytes($message)
                    $maxUdpSize = 48 * 1024  # 48KB practical limit

                    if ($messageBytes.Length -gt $maxUdpSize) {
                        # Split into sub-messages
                        $chunks = Split-SyslogPayload -JsonPayload $jsonPayload -MaxChunkSize ($maxUdpSize - 512)  # Reserve for header
                        $seq = 1
                        foreach ($chunk in $chunks) {
                            $chunkSd = "[audit@$PEN version=`"$version`" section=`"$section`" format=`"json`" seq=`"$seq`"]"
                            $chunkMessage = "<$pri>1 $timestamp $hostname $appName $procId $section $chunkSd $bom$chunk"
                            $chunkBytes = [System.Text.Encoding]::UTF8.GetBytes($chunkMessage)
                            $null = $client.Send($chunkBytes, $chunkBytes.Length, $targetHost, $targetPort)
                            $seq++
                        }
                    }
                    else {
                        $null = $client.Send($messageBytes, $messageBytes.Length, $targetHost, $targetPort)
                    }
                }
                elseif ($Protocol -eq "tcp") {
                    # RFC 6587 octet-counting framing
                    $messageBytes = [System.Text.Encoding]::UTF8.GetBytes($message)
                    $frameHeader = [System.Text.Encoding]::UTF8.GetBytes("$($messageBytes.Length) ")
                    $stream.Write($frameHeader, 0, $frameHeader.Length)
                    $stream.Write($messageBytes, 0, $messageBytes.Length)
                }

                $result.messages_sent++
            }
            catch {
                $result.errors += "Failed to send section '$section': $($_.Exception.Message)"
            }
        }

        $result.success = ($result.messages_sent -gt 0)
    }
    catch {
        $result.errors += "Syslog transport error: $($_.Exception.Message)"
    }
    finally {
        if ($stream) { $stream.Dispose() }
        if ($client) { $client.Dispose() }
    }

    return $result
}

function Split-SyslogPayload {
    <#
    .SYNOPSIS
        Splits a JSON payload into chunks for UDP transport.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$JsonPayload,

        [int]$MaxChunkSize = 48000
    )

    $chunks = @()
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($JsonPayload)

    for ($i = 0; $i -lt $bytes.Length; $i += $MaxChunkSize) {
        $chunkLength = [Math]::Min($MaxChunkSize, $bytes.Length - $i)
        $chunk = [System.Text.Encoding]::UTF8.GetString($bytes, $i, $chunkLength)
        $chunks += $chunk
    }

    return $chunks
}
