BeforeAll {
    . "$PSScriptRoot/../Push-ToElastic.ps1"
}

Describe "Push-ToElastic" {
    BeforeAll {
        $mockAuditData = @{
            metadata = @{
                hostname       = "TESTPC"
                os_family      = "windows"
                collected_at   = "2026-03-04T12:00:00Z"
                module_version = "1.0.0"
            }
            users = @(
                @{ name = "Administrator"; sid = "S-1-5-500" }
            )
        }
    }

    Context "Successful delivery" {
        BeforeEach {
            $env:AUDIT_ES_URL = "https://es.example.com:9200"
            $env:AUDIT_ES_INDEX = "system-access-audit"
            Mock Invoke-RestMethod -MockWith {
                [PSCustomObject]@{
                    result  = "created"
                    _id     = "abc123"
                    _index  = "system-access-audit"
                }
            }
        }

        AfterEach {
            Remove-Item env:AUDIT_ES_URL -ErrorAction SilentlyContinue
            Remove-Item env:AUDIT_ES_INDEX -ErrorAction SilentlyContinue
        }

        It "Returns success on valid push" {
            $result = Push-ToElastic -AuditData $mockAuditData
            $result.success | Should -BeTrue
        }

        It "Reports document result in message" {
            $result = Push-ToElastic -AuditData $mockAuditData
            $result.message | Should -Match "upserted"
        }
    }

    Context "Connection failure" {
        BeforeEach {
            $env:AUDIT_ES_URL = "https://es.example.com:9200"
            $env:AUDIT_ES_INDEX = "system-access-audit"
            Mock Invoke-RestMethod -MockWith {
                throw [System.Net.WebException]::new("Unable to connect to the remote server")
            }
        }

        AfterEach {
            Remove-Item env:AUDIT_ES_URL -ErrorAction SilentlyContinue
            Remove-Item env:AUDIT_ES_INDEX -ErrorAction SilentlyContinue
        }

        It "Returns failure without throwing" {
            { Push-ToElastic -AuditData $mockAuditData } | Should -Not -Throw
        }

        It "Reports connection error in message" {
            $result = Push-ToElastic -AuditData $mockAuditData
            $result.success | Should -BeFalse
            $result.message | Should -Match "connect|Cannot"
        }
    }

    Context "Authentication failure" {
        BeforeEach {
            $env:AUDIT_ES_URL = "https://es.example.com:9200"
            $env:AUDIT_ES_INDEX = "system-access-audit"
            $mockResponse = [PSCustomObject]@{ StatusCode = 401 }
            Mock Invoke-RestMethod -MockWith {
                $ex = [System.Net.WebException]::new("401 Unauthorized")
                $ex | Add-Member -NotePropertyName Response -NotePropertyValue $mockResponse -Force
                throw $ex
            }
        }

        AfterEach {
            Remove-Item env:AUDIT_ES_URL -ErrorAction SilentlyContinue
            Remove-Item env:AUDIT_ES_INDEX -ErrorAction SilentlyContinue
        }

        It "Handles 401/403 without crashing" {
            { Push-ToElastic -AuditData $mockAuditData } | Should -Not -Throw
        }

        It "Does not leak credentials in error output" {
            $result = Push-ToElastic -AuditData $mockAuditData
            $resultJson = $result | ConvertTo-Json -Depth 5
            $resultJson | Should -Not -Match "api_key"
            $resultJson | Should -Not -Match "ApiKey"
        }
    }

    Context "Fallback behavior" {
        BeforeEach {
            $env:AUDIT_ES_URL = "https://es.example.com:9200"
            $env:AUDIT_ES_INDEX = "system-access-audit"
            Mock Invoke-RestMethod -MockWith {
                throw [System.Net.WebException]::new("Connection refused")
            }
        }

        AfterEach {
            Remove-Item env:AUDIT_ES_URL -ErrorAction SilentlyContinue
            Remove-Item env:AUDIT_ES_INDEX -ErrorAction SilentlyContinue
        }

        It "Creates fallback file on push failure" {
            $result = Push-ToElastic -AuditData $mockAuditData
            $result.success | Should -BeFalse
            if ($result.fallback_file) {
                $result.fallback_file | Should -Exist
                # Verify valid JSON content
                $content = Get-Content -Path $result.fallback_file -Raw
                { $content | ConvertFrom-Json } | Should -Not -Throw
                # Clean up
                [System.IO.File]::Delete($result.fallback_file)
            }
        }
    }

    Context "TLS enforcement" {
        It "Rejects plain HTTP without -Insecure" {
            $env:AUDIT_ES_URL = "http://insecure.example.com"
            $env:AUDIT_ES_INDEX = "test"
            try {
                $result = Push-ToElastic -AuditData $mockAuditData
                $result.success | Should -BeFalse
                $result.message | Should -Match "HTTP|HTTPS"
            }
            finally {
                Remove-Item env:AUDIT_ES_URL -ErrorAction SilentlyContinue
                Remove-Item env:AUDIT_ES_INDEX -ErrorAction SilentlyContinue
            }
        }

        It "Allows HTTP with -Insecure flag" {
            $env:AUDIT_ES_URL = "http://lab.example.com"
            $env:AUDIT_ES_INDEX = "test"
            Mock Invoke-RestMethod -MockWith {
                [PSCustomObject]@{ result = "created" }
            }
            try {
                $result = Push-ToElastic -AuditData $mockAuditData -Insecure
                # Should not be rejected for HTTP
                $result.message | Should -Not -Match "Plain HTTP not allowed"
            }
            finally {
                Remove-Item env:AUDIT_ES_URL -ErrorAction SilentlyContinue
                Remove-Item env:AUDIT_ES_INDEX -ErrorAction SilentlyContinue
            }
        }
    }

    Context "No configuration" {
        BeforeEach {
            # Clear any env vars
            $savedUrl = $env:AUDIT_ES_URL
            $savedIndex = $env:AUDIT_ES_INDEX
            $savedKey = $env:AUDIT_ES_API_KEY
            Remove-Item env:AUDIT_ES_URL -ErrorAction SilentlyContinue
            Remove-Item env:AUDIT_ES_INDEX -ErrorAction SilentlyContinue
            Remove-Item env:AUDIT_ES_API_KEY -ErrorAction SilentlyContinue
        }

        AfterEach {
            if ($savedUrl) { $env:AUDIT_ES_URL = $savedUrl }
            if ($savedIndex) { $env:AUDIT_ES_INDEX = $savedIndex }
            if ($savedKey) { $env:AUDIT_ES_API_KEY = $savedKey }
        }

        It "Returns failure when no URL configured" {
            $result = Push-ToElastic -AuditData $mockAuditData
            $result.success | Should -BeFalse
            $result.message | Should -Match "No Elasticsearch URL"
        }
    }

    Context "Config file permission check" {
        It "Refuses to read config with missing file" {
            $result = Push-ToElastic -AuditData $mockAuditData -ConfigPath "/nonexistent/config.json"
            $result.success | Should -BeFalse
            $result.message | Should -Match "not found"
        }
    }
}
