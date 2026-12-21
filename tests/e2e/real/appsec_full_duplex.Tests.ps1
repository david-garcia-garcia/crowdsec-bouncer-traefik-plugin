#!/usr/bin/env pwsh

# AppSec alone with a 1 MiB appsecBodyLimit in front of an origin that answers while it still reads
# the request body (dynamic/appsec-full-duplex.yml, origin stream-echo-test). AppSec inspects only the
# first 1 MiB; the origin must still get, and echo back, every byte over HTTP/1.1, with Content-Length
# and chunked.

BeforeAll {
    . "$PSScriptRoot/TestUtils.ps1"

    $script:TraefikUrl = "http://localhost:8000"
    $script:ClientIP = "172.19.0.61"
    $script:AppsecBodyLimit = 1048576

    $result = Wait-ForCondition -Description "AppSec full-duplex route" -TimeoutSeconds 120 -RetryIntervalSeconds 3 -Condition {
        $ready = Test-HttpRequest -Endpoint "/appsec-full-duplex/ready" -IP $script:ClientIP -TraefikUrl $script:TraefikUrl
        return $ready.StatusCode -eq 200
    }
    if (-not $result.Success) {
        throw "AppSec full-duplex route (listener 7424 + stream-echo) failed to become ready"
    }

    # POSTs Body to the route over HTTP/1.1, with Content-Length or chunked, and returns the status
    # code and the echoed bytes.
    function script:Invoke-StreamEcho {
        param([byte[]]$Body, [switch]$Chunked)
        $handler = [System.Net.Http.SocketsHttpHandler]::new()
        $client = [System.Net.Http.HttpClient]::new($handler)
        $client.Timeout = [TimeSpan]::FromSeconds(60)
        try {
            $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Post, "$($script:TraefikUrl)/appsec-full-duplex/upload")
            $request.Version = [System.Net.HttpVersion]::Version11
            $request.Headers.Add("X-Forwarded-For", $script:ClientIP)
            $request.Content = [System.Net.Http.ByteArrayContent]::new($Body)
            $request.Content.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::new("application/octet-stream")
            if ($Chunked) {
                # The client then sends Transfer-Encoding: chunked and no Content-Length.
                $request.Headers.TransferEncodingChunked = $true
            }
            $response = $client.SendAsync($request).GetAwaiter().GetResult()
            $echoed = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
            return [pscustomobject]@{ StatusCode = [int]$response.StatusCode; Echoed = $echoed }
        }
        finally {
            $client.Dispose()
        }
    }

    # Body of Size bytes whose content changes every run, so an echo cannot match by accident.
    function script:New-RandomBody {
        param([int]$Size)
        $body = [byte[]]::new($Size)
        [System.Random]::new().NextBytes($body)
        return $body
    }

    function script:Get-Sha256Hex {
        param([byte[]]$Bytes)
        return [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($Bytes))
    }
}

Describe "AppSec body over appsecBodyLimit to an origin that answers while it reads" {
    Context "Whole body at origin" -Tag "modsec" {
        It "Should echo a body of limit + 100 KiB sent with Content-Length byte for byte" {
            $body = New-RandomBody -Size ($script:AppsecBodyLimit + 100KB)
            $result = Invoke-StreamEcho -Body $body
            $result.StatusCode | Should -Be 200
            $result.Echoed.Length | Should -Be $body.Length
            Get-Sha256Hex $result.Echoed | Should -Be (Get-Sha256Hex $body)
        }

        It "Should echo a chunked body of limit + 100 KiB byte for byte" {
            $body = New-RandomBody -Size ($script:AppsecBodyLimit + 100KB)
            $result = Invoke-StreamEcho -Body $body -Chunked
            $result.StatusCode | Should -Be 200
            $result.Echoed.Length | Should -Be $body.Length
            Get-Sha256Hex $result.Echoed | Should -Be (Get-Sha256Hex $body)
        }
    }
}
