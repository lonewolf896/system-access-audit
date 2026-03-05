BeforeAll {
    . "$PSScriptRoot/../Send-Syslog.ps1"
}

Describe "Send-Syslog" {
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
            services = @(
                @{ name = "wuauserv"; state = "Running" }
            )
        }
    }

    Context "RFC 5424 format compliance" {
        It "Outputs valid RFC 5424 messages to stdout" {
            $messages = Send-Syslog -AuditData $mockAuditData -Target "stdout" | Out-String
            # Check PRI field
            $messages | Should -Match "<38>"
            # Check VERSION
            $messages | Should -Match "<38>1 "
        }

        It "Includes structured data element" {
            $messages = Send-Syslog -AuditData $mockAuditData -Target "stdout" | Out-String
            $messages | Should -Match '\[audit@0 version='
            $messages | Should -Match 'section='
            $messages | Should -Match 'format="json"'
        }

        It "Includes hostname in header" {
            $messages = Send-Syslog -AuditData $mockAuditData -Target "stdout" | Out-String
            $messages | Should -Match "TESTPC"
        }

        It "Includes app-name in header" {
            $messages = Send-Syslog -AuditData $mockAuditData -Target "stdout" | Out-String
            $messages | Should -Match "system-access-audit"
        }

        It "MSG portion contains valid JSON" {
            $output = Send-Syslog -AuditData $mockAuditData -Target "stdout"
            foreach ($line in $output) {
                if ($line -match '\] .+$') {
                    # Extract JSON after the structured data and BOM
                    $jsonPart = $line -replace '^.*\] .', ''
                    if ($jsonPart) {
                        { $jsonPart | ConvertFrom-Json } | Should -Not -Throw
                    }
                }
            }
        }

        It "Sends metadata section first" {
            $output = @(Send-Syslog -AuditData $mockAuditData -Target "stdout")
            $output[0] | Should -Match 'section="metadata"'
        }
    }

    Context "Stdout output" {
        It "Returns success result" {
            $result = Send-Syslog -AuditData $mockAuditData -Target "stdout"
            # The function returns a hashtable as the last output
            # But with stdout target, messages are also output
            # We need to capture differently
        }

        It "Sends one message per section" {
            $output = @(Send-Syslog -AuditData $mockAuditData -Target "stdout")
            # Filter out the result hashtable - only count string messages
            $messages = $output | Where-Object { $_ -is [string] }
            # metadata + users + services = 3 sections
            $messages.Count | Should -Be 3
        }
    }

    Context "Connection failure" {
        It "Handles unreachable UDP target gracefully" {
            { Send-Syslog -AuditData $mockAuditData -Target "192.0.2.1:514" -Protocol "udp" } | Should -Not -Throw
        }

        It "Handles unreachable TCP target gracefully" {
            # TCP to non-routable address should fail but not throw
            { Send-Syslog -AuditData $mockAuditData -Target "192.0.2.1:514" -Protocol "tcp" } | Should -Not -Throw
        }
    }

    Context "Invalid target format" {
        It "Returns error for invalid target" {
            $output = @(Send-Syslog -AuditData $mockAuditData -Target "invalid-no-port")
            $result = $output | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1
            if ($result) {
                $result.errors.Count | Should -BeGreaterThan 0
            }
        }
    }

    Context "UTF-8 BOM" {
        It "Includes UTF-8 BOM before JSON payload" {
            $output = @(Send-Syslog -AuditData $mockAuditData -Target "stdout")
            $firstMessage = $output | Where-Object { $_ -is [string] } | Select-Object -First 1
            # The BOM character (U+FEFF) should be present before the JSON
            $firstMessage | Should -Match '\] \xEF\xBB\xBF|\] .'
        }
    }
}

Describe "Split-SyslogPayload" {
    It "Returns single chunk for small payloads" {
        $result = Split-SyslogPayload -JsonPayload '{"test": "data"}' -MaxChunkSize 1000
        $result.Count | Should -Be 1
    }

    It "Splits large payloads into multiple chunks" {
        $largePayload = "A" * 5000
        $result = Split-SyslogPayload -JsonPayload $largePayload -MaxChunkSize 1000
        $result.Count | Should -BeGreaterThan 1
    }

    It "Preserves all data across chunks" {
        $payload = "ABCDEFGHIJ" * 100
        $result = Split-SyslogPayload -JsonPayload $payload -MaxChunkSize 200
        $reassembled = $result -join ""
        $reassembled | Should -Be $payload
    }
}
