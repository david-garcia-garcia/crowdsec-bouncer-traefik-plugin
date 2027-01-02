#!/usr/bin/env pwsh

# captchaGateMode ip: a solved captcha is remembered by client IP in the Dragonfly of the stack
# (config/dynamic/captcha-ip.yml). The routes run no LAPI, so CrowdSec is not needed.

BeforeAll {
    . "$PSScriptRoot/TestUtils.ps1"

    $script:TraefikUrl = "http://localhost:8000"

    # A new address per run: a solve outlives the test in Dragonfly.
    function New-TestIP {
        return "198.18.$(Get-Random -Minimum 0 -Maximum 256).$(Get-Random -Minimum 1 -Maximum 255)"
    }

    function Send-Solve {
        param([string]$Endpoint, [string]$IP)
        return Test-HttpRequest -Endpoint $Endpoint -IP $IP -TraefikUrl $script:TraefikUrl `
            -Method POST -Body "dummy-captcha-response=ok" -MaximumRedirection 0 `
            -ExtraHeaders @{ "Content-Type" = "application/x-www-form-urlencoded" }
    }

    $ready = Wait-ForCondition -Description "captcha-ip routes" -TimeoutSeconds 60 -RetryIntervalSeconds 1 -Condition {
        $page = Test-HttpRequest -Endpoint "/captcha-ip" -IP (New-TestIP) -TraefikUrl $script:TraefikUrl
        return $page.Content -match "E2E captcha challenge"
    }
    if (-not $ready.Success) {
        throw "captcha-ip routes are not ready"
    }
}

Describe "Captcha remembered by IP in Redis" -Tag "captcha" {
    It "Should pass the IP that solved it, without a cookie, on every captcha of that site key, until it expires" {
        $ip = New-TestIP
        $otherIP = New-TestIP

        (Test-HttpRequest -Endpoint "/captcha-ip" -IP $ip -TraefikUrl $script:TraefikUrl).Content | Should -Match "E2E captcha challenge"

        $solve = Send-Solve -Endpoint "/captcha-ip" -IP $ip
        $solve.StatusCode | Should -Be 302
        $solve.Headers["Set-Cookie"] | Should -BeNullOrEmpty -Because "gate mode ip sets no cookie"

        (Test-HttpRequest -Endpoint "/captcha-ip" -IP $ip -TraefikUrl $script:TraefikUrl).Content | Should -Match "Hostname:"
        (Test-HttpRequest -Endpoint "/captcha-ip-second" -IP $ip -TraefikUrl $script:TraefikUrl).Content | Should -Match "Hostname:" -Because "both captchas use the same Redis and site key"
        (Test-HttpRequest -Endpoint "/captcha-ip" -IP $otherIP -TraefikUrl $script:TraefikUrl).Content | Should -Match "E2E captcha challenge"

        $expired = Wait-ForCondition -Description "the solve to expire" -TimeoutSeconds 20 -RetryIntervalSeconds 1 -Condition {
            return (Test-HttpRequest -Endpoint "/captcha-ip" -IP $ip -TraefikUrl $script:TraefikUrl).Content -match "E2E captcha challenge"
        }
        $expired.Success | Should -Be $true -Because "the solve lasts captchaGracePeriodSeconds"
    }

    # More requests than the 5 failures that start the backoff: the answer is the same before and after.
    It "Should answer <Action> while Redis is down" -ForEach @(
        @{ Action = "captcha"; Status = 200; Body = "E2E captcha challenge"; Header = "a=captcha,r=rules" }
        @{ Action = "passthrough"; Status = 200; Body = "Hostname:"; Header = "a=pass" }
        @{ Action = "ban"; Status = 403; Body = ""; Header = "a=ban,r=captcha-(failure|backoff)" }
    ) {
        $ip = New-TestIP
        foreach ($attempt in 1..8) {
            $response = Test-HttpRequest -Endpoint "/captcha-ip-down-$Action" -IP $ip -TraefikUrl $script:TraefikUrl
            $response.StatusCode | Should -Be $Status
            $response.Content | Should -Match $Body
            Get-Verdict ([string]$response.Headers["X-Crowdsec-Remediation"]) | Should -Match "^$Header$"
        }
    }
}
