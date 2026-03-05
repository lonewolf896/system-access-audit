function Push-ToElastic {
    <#
    .SYNOPSIS
        Pushes audit data to Elasticsearch with upsert semantics.
    .DESCRIPTION
        Sends the audit JSON document to an Elasticsearch index using PUT with
        a deterministic document ID (SHA-256 of hostname:os_family). Creates the
        index with explicit mapping if it doesn't exist. Falls back to local file
        on failure.
    .PARAMETER AuditData
        The audit data hashtable to push.
    .PARAMETER ConfigPath
        Path to the config file. Defaults to ~/.audit-tool/config.json or
        reads from environment variables.
    .PARAMETER Insecure
        Allow self-signed TLS certificates (lab use only).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$AuditData,

        [string]$ConfigPath,

        [switch]$Insecure
    )

    $result = @{
        success = $false
        message = ""
        fallback_file = $null
    }

    # Load configuration
    $esUrl = $env:AUDIT_ES_URL
    $esIndex = $env:AUDIT_ES_INDEX
    $esApiKey = $env:AUDIT_ES_API_KEY

    # Default config paths when no explicit path or env vars provided
    if (-not $esUrl -and -not $ConfigPath) {
        $defaultPaths = @(
            [System.IO.Path]::Combine($env:USERPROFILE, ".audit-tool", "config.json")
            "C:\ProgramData\audit-tool\config.json"
        )
        foreach ($dp in $defaultPaths) {
            if (Test-Path $dp) {
                $ConfigPath = $dp
                break
            }
        }
    }

    if (-not $esUrl -and $ConfigPath) {
        # Validate config file permissions (owner-only)
        if (-not (Test-Path $ConfigPath)) {
            $result.message = "Config file not found: $ConfigPath"
            return $result
        }

        try {
            $configAcl = Get-Acl -Path $ConfigPath -ErrorAction Stop
            $accessRules = $configAcl.Access | Where-Object {
                $_.IdentityReference.Value -notmatch '^(BUILTIN\\Administrators|NT AUTHORITY\\SYSTEM)$' -and
                $_.IdentityReference.Value -ne $configAcl.Owner
            }
            if ($accessRules) {
                $result.message = "Config file permissions too open: $ConfigPath - must be owner-only"
                return $result
            }
        }
        catch {
            $result.message = "Cannot check config file permissions: $($_.Exception.Message)"
            return $result
        }

        try {
            $config = Get-Content -Path $ConfigPath -Raw -ErrorAction Stop | ConvertFrom-Json
            if ($config.elasticsearch) {
                if (-not $esUrl) { $esUrl = $config.elasticsearch.url }
                if (-not $esIndex) { $esIndex = $config.elasticsearch.index }
                if (-not $esApiKey) { $esApiKey = $config.elasticsearch.api_key }
            }
        }
        catch {
            $result.message = "Failed to read config file: $($_.Exception.Message)"
            return $result
        }
    }

    if (-not $esUrl) {
        $result.message = "No Elasticsearch URL configured"
        return $result
    }

    # Enforce HTTPS
    if ($esUrl -match '^http://' -and -not $Insecure) {
        $result.message = "Plain HTTP not allowed. Use HTTPS or specify -Insecure for lab environments."
        return $result
    }

    if (-not $esIndex) {
        $esIndex = "system-access-audit"
    }

    # Build headers
    $headers = @{
        "Content-Type" = "application/json"
    }
    if ($esApiKey) {
        $headers["Authorization"] = "ApiKey $esApiKey"
    }

    # TLS handling for self-signed certs
    $restParams = @{}
    if ($Insecure) {
        Write-Warning "TLS certificate validation disabled - use only in lab environments"
        $restParams["SkipCertificateCheck"] = $true
    }

    # Generate deterministic document ID
    $hostname = $AuditData.metadata.hostname
    if (-not $hostname) { $hostname = $env:COMPUTERNAME }
    $idInput = "$($hostname.ToLower()):windows"
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    $hashBytes = $sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($idInput))
    $docId = -join ($hashBytes | ForEach-Object { $_.ToString("x2") })
    $sha256.Dispose()

    # Check if index exists, create if not
    $indexUrl = "$($esUrl.TrimEnd('/'))/$esIndex"
    try {
        $null = Invoke-RestMethod -Uri $indexUrl -Method Head -Headers $headers -ErrorAction Stop @restParams
    }
    catch {
        $statusCode = $null
        if ($_.Exception.Response) {
            $statusCode = [int]$_.Exception.Response.StatusCode
        }

        if ($statusCode -eq 404) {
            # Create index with mapping
            $mappingPath = Join-Path (Split-Path $PSScriptRoot -Parent) "config" "index-mapping.json"
            $mappingBody = $null
            if (Test-Path $mappingPath) {
                try {
                    $mappingBody = Get-Content -Path $mappingPath -Raw -ErrorAction Stop
                }
                catch { <# will create without mapping #> }
            }

            try {
                if ($mappingBody) {
                    $null = Invoke-RestMethod -Uri $indexUrl -Method Put -Headers $headers -Body $mappingBody -ErrorAction Stop @restParams
                }
                else {
                    $null = Invoke-RestMethod -Uri $indexUrl -Method Put -Headers $headers -Body '{}' -ErrorAction Stop @restParams
                }
            }
            catch {
                # Handle race condition - index may have been created by another process
                $createError = $_.Exception.Message
                if ($createError -notmatch 'resource_already_exists_exception') {
                    $result.message = "Failed to create index: $createError"
                    Write-FallbackFile -AuditData $AuditData -Result $result
                    return $result
                }
            }
        }
        elseif ($statusCode -eq 401 -or $statusCode -eq 403) {
            $result.message = "Authentication failed (HTTP $statusCode)"
            Write-FallbackFile -AuditData $AuditData -Result $result
            return $result
        }
        elseif ($null -eq $statusCode) {
            $result.message = "Cannot connect to Elasticsearch: $($_.Exception.Message)"
            Write-FallbackFile -AuditData $AuditData -Result $result
            return $result
        }
    }

    # Push document with PUT (full upsert)
    $docUrl = "$indexUrl/_doc/$docId"
    $jsonBody = $AuditData | ConvertTo-Json -Depth 20 -Compress

    try {
        $response = Invoke-RestMethod -Uri $docUrl -Method Put -Headers $headers -Body $jsonBody -ErrorAction Stop @restParams
        $result.success = $true
        $result.message = "Document upserted: _id=$docId, result=$($response.result)"
    }
    catch {
        $statusCode = $null
        if ($_.Exception.Response) {
            $statusCode = [int]$_.Exception.Response.StatusCode
        }
        $result.message = "Elasticsearch push failed (HTTP $statusCode): $($_.Exception.Message)"
        Write-FallbackFile -AuditData $AuditData -Result $result
    }

    return $result
}

function Write-FallbackFile {
    <#
    .SYNOPSIS
        Writes audit data to a local fallback file when ES push fails.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$AuditData,

        [Parameter(Mandatory)]
        [hashtable]$Result
    )

    try {
        $tempPath = [System.IO.Path]::GetTempPath()
        $timestamp = [datetime]::UtcNow.ToString("yyyyMMddHHmmss")
        $hostname = if ($AuditData.metadata.hostname) { $AuditData.metadata.hostname } else { $env:COMPUTERNAME }
        $fallbackName = "audit-fallback-${hostname}-${timestamp}.json"
        $fallbackPath = [System.IO.Path]::Combine($tempPath, $fallbackName)

        # Validate path is under temp
        $resolvedTemp = [System.IO.Path]::GetTempPath()
        if (-not $fallbackPath.StartsWith($resolvedTemp)) {
            return
        }

        $jsonContent = $AuditData | ConvertTo-Json -Depth 20
        # Write with restrictive permissions via .NET FileStream
        # FileShare.None prevents other processes from reading during write
        $fs = [System.IO.FileStream]::new(
            $fallbackPath,
            [System.IO.FileMode]::Create,
            [System.IO.FileAccess]::Write,
            [System.IO.FileShare]::None
        )
        try {
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($jsonContent)
            $fs.Write($bytes, 0, $bytes.Length)
        }
        finally {
            $fs.Dispose()
        }
        # Fallback file inherits temp directory permissions (user-only on Windows)

        $Result.fallback_file = $fallbackPath
    }
    catch {
        # Cannot write fallback - log but don't fail
        $Result.message += " (fallback file also failed: $($_.Exception.Message))"
    }
}
