#!/usr/bin/env pwsh

# Observe mode (dynamic/observe-only.yml).
# /observe-all/ sets bouncerObserveOnly: nothing is answered, and the verdict header says what would have been.
# /observe-lapi/ sets bouncerLapiObserveOnly on the same LAPI connection: a banned client passes, and ModSec blocks.
# The origin echo-ws echoes the request, body included.

BeforeAll {
    . "$PSScriptRoot/TestUtils.ps1"

    $script:TraefikUrl = "http://localhost:8000"
    $script:Header = "X-Crowdsec-Remediation"
    $script:BannedIP = "10.84.0.10"
    $script:CleanIP = "10.84.0.11"

    foreach ($path in @("/observe-all/ready", "/observe-lapi/ready")) {
        $ready = Wait-ForCondition -Description "$path with LAPI and ModSec healthy" -TimeoutSeconds 120 -RetryIntervalSeconds 3 -Condition {
            $response = Test-HttpRequest -Endpoint $path -IP $script:CleanIP -TraefikUrl $script:TraefikUrl
            return ((Get-ResponseHeader $response $script:Header) -eq "a=pass,l=ok,rl=off,as=off,ms=ok")
        }
        if (-not $ready.Success) {
            throw "$path did not become ready"
        }
    }
    Add-TestDecision -IP $script:BannedIP -Type "ban" -Duration "10m"
}

AfterAll {
    Remove-TestDecision -IP $script:BannedIP
}

Describe "Observe mode" {
    Context "bouncerObserveOnly" -Tag "modsec" {
        It "Should let a banned client through and report the ban" {
            $response = Test-HttpRequest -Endpoint "/observe-all/page" -IP $script:BannedIP -TraefikUrl $script:TraefikUrl
            $response.StatusCode | Should -Be 200
            $response.Content | Should -Match "GET /observe-all/page"
            Get-ResponseHeader $response $script:Header | Should -Be "a=ban,r=lapi,o=cscli,l=block,rl=off,as=off,ms=ok,m=observe"
        }

        It "Should give the origin the whole body of a request ModSec would block" {
            $marker = "observe-body-$(Get-Random)"
            $response = Test-HttpRequest -Endpoint "/observe-all/body" -IP $script:CleanIP -TraefikUrl $script:TraefikUrl `
                -Method POST -Body "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E&end=$marker" `
                -ExtraHeaders @{ "Content-Type" = "application/x-www-form-urlencoded" }
            $response.StatusCode | Should -Be 200
            $response.Content | Should -Match "q=%3Cscript%3Ealert\(1\)%3C%2Fscript%3E&end=$marker"
            Get-ResponseHeader $response $script:Header | Should -Be "a=ban,r=modsec,l=ok,rl=off,as=off,ms=block,m=observe"
        }

        It "Should report a ban action rule and still run every leg" {
            $response = Test-HttpRequest -Endpoint "/observe-all/deny" -IP $script:CleanIP -TraefikUrl $script:TraefikUrl
            $response.StatusCode | Should -Be 200
            Get-ResponseHeader $response $script:Header | Should -Be "a=ban,r=rules,rules=e2e-deny,l=ok,rl=off,as=off,ms=ok,m=observe"
        }

        It "Should warn at startup that the router observes" {
            $logged = @(Get-ContainerLogLines -Container "traefik-test" -Since "1970-01-01T00:00:00Z" -Contains @("crowdsec bouncer observe only", "bouncer-observe-all"))
            $logged.Count | Should -BeGreaterThan 0
            ($logged[0] | ConvertFrom-Json).observed -join "," | Should -Be "rules,lapi,modsec"
        }
    }

    Context "bouncerLapiObserveOnly next to an enforcing ModSec" -Tag "modsec" {
        It "Should let a banned client through" {
            $response = Test-HttpRequest -Endpoint "/observe-lapi/page" -IP $script:BannedIP -TraefikUrl $script:TraefikUrl
            $response.StatusCode | Should -Be 200
            Get-ResponseHeader $response $script:Header | Should -Be "a=ban,r=lapi,o=cscli,l=block,rl=off,as=off,ms=ok,m=observe"
        }

        It "Should block a CRS payload of that client" {
            $response = Test-HttpRequest -Endpoint "/observe-lapi/page?test=../etc" -IP $script:BannedIP -TraefikUrl $script:TraefikUrl
            $response.StatusCode | Should -Be 403
            Get-ResponseHeader $response $script:Header | Should -Be "a=ban,r=modsec,l=block,rl=off,as=off,ms=block"
        }
    }
}
