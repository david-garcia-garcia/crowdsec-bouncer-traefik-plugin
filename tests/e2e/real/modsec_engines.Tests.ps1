#!/usr/bin/env pwsh

# The two CRS sidecars the documentation offers, held to one contract: Apache with ModSecurity v2
# (waf-modsec-test) and nginx with ModSecurity v3 (waf-nginx-test). The plugin must get the same
# answers from both. Their error logs differ, so each engine names its own line format, and
# CrowdSec's crowdsecurity/modsecurity parser and scenario must accept both.

BeforeAll {
    . "$PSScriptRoot/TestUtils.ps1"

    # A numeric Host trips CRS rule 920350, which scores 3 of the 5 points a block needs.
    $script:TraefikUrl = "http://127.0.0.1:8000"
    # A public address: CrowdSec whitelists private ones before any scenario runs.
    $script:ClientIP = "203.0.113.7"
    $script:Header = "X-Crowdsec-Remediation"

    foreach ($route in @("/modsec-allow", "/modsec-nginx")) {
        $result = Wait-ForCondition -Description "ModSec route $route" -TimeoutSeconds 90 -RetryIntervalSeconds 3 -Condition {
            $response = Test-HttpRequest -Endpoint $route -IP $script:ClientIP -TraefikUrl $script:TraefikUrl
            return ($response.StatusCode -eq 200)
        }
        if (-not $result.Success) {
            throw "$route failed to become ready"
        }
    }

    # What cscli explain needs to read a sidecar line. The stack does not read the sidecar logs, and it
    # disables the linux collection, which takes the parser for raw lines (syslog-logs) with it.
    $result = Wait-ForCondition -Description "CrowdSec ModSecurity collection" -TimeoutSeconds 60 -RetryIntervalSeconds 3 -Condition {
        docker exec crowdsec-test cscli collections install crowdsecurity/modsecurity 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { return $false }
        docker exec crowdsec-test cscli parsers install crowdsecurity/syslog-logs crowdsecurity/dateparse-enrich 2>&1 | Out-Null
        return ($LASTEXITCODE -eq 0)
    }
    if (-not $result.Success) {
        throw "CrowdSec could not install the ModSecurity collection"
    }

    # One request through the plugin, with the client IP where Traefik puts it for the sidecar.
    function script:Invoke-Engine {
        param([string]$Endpoint, [string]$Method = "GET", [string]$Body = $null, [hashtable]$Headers = @{})
        $all = @{ "X-Real-IP" = $script:ClientIP } + $Headers
        return Test-HttpRequest -Endpoint $Endpoint -IP $script:ClientIP -TraefikUrl $script:TraefikUrl -Method $Method -Body $Body -ExtraHeaders $all
    }

    # ModSecurity lines the sidecar logged for one URI, once $Rule is among them.
    function script:Get-EngineLog {
        param([string]$Sidecar, [string]$Since, [string]$Uri, [string]$Rule)
        $null = Wait-ForCondition -Description "CRS rule $Rule in the $Sidecar log" -TimeoutSeconds 10 -Silent -Condition {
            return (Get-ContainerLogLines -Container $Sidecar -Since $Since -Contains @("ModSecurity: ", "[uri `"$Uri`"]", "[id `"$Rule`"]")).Count -gt 0
        }
        return @(Get-ContainerLogLines -Container $Sidecar -Since $Since -Contains @("ModSecurity: ", "[uri `"$Uri`"]"))
    }
}

Describe "CRS sidecar <Name>" -Tag "modsec" -ForEach @(
    @{
        Name     = "Apache, ModSecurity v2"
        Sidecar  = "waf-modsec-test"
        Route    = "/modsec-allow"
        # [client 203.0.113.7:0] [client 203.0.113.7] ModSecurity: Warning. Pattern match ... [severity "CRITICAL"]
        RuleLine = '^\[[^\]]+\] \[security2:error\] .*\[client 203\.0\.113\.7\] ModSecurity: Warning\. .*\[severity "CRITICAL"\]'
        DenyLine = '^\[[^\]]+\] \[security2:error\] .*\[client 203\.0\.113\.7\] ModSecurity: Access denied with code 403 \(phase 2\)\. '
    }
    @{
        Name     = "nginx, ModSecurity v3"
        Sidecar  = "waf-nginx-test"
        Route    = "/modsec-nginx"
        # [info] ... ModSecurity: Warning. Matched ... [severity "2"] ... , client: 203.0.113.7, server: _, request: ...
        RuleLine = '^\S+ \S+ \[info\] .*ModSecurity: Warning\. .*\[severity "2"\].*, client: 203\.0\.113\.7, '
        DenyLine = '^\S+ \S+ \[error\] .*\[client 203\.0\.113\.7\] ModSecurity: Access denied with code 403 \(phase 2\)\. .*, client: 203\.0\.113\.7, '
    }
) {
    It "Should inspect an allowed request exactly once" {
        $since = Get-LogSince
        $uri = "$Route/once-$(Get-Random)"
        $response = Invoke-Engine -Endpoint $uri
        $response.StatusCode | Should -Be 200
        Get-ResponseHeader $response $script:Header | Should -BeNullOrEmpty
        $lines = Get-EngineLog -Sidecar $Sidecar -Since $since -Uri $uri -Rule "920350"
        @($lines | Where-Object { $_.Contains('[id "920350"]') }).Count | Should -Be 1 -Because "a second pass through CRS would log the rule again:`n$($lines -join "`n")"
    }

    It "Should allow <Header>, which the loopback answer must not evaluate" -ForEach @(
        @{ Header = "If-Match"; Value = '"v1"' }
        @{ Header = "If-None-Match"; Value = "*" }
        @{ Header = "If-Modified-Since"; Value = "Mon, 01 Jan 2024 00:00:00 GMT" }
        @{ Header = "If-Unmodified-Since"; Value = "Mon, 01 Jan 2024 00:00:00 GMT" }
        @{ Header = "Range"; Value = "bytes=900-" }
    ) {
        $response = Invoke-Engine -Endpoint "$Route/conditional" -Headers @{ $Header = $Value }
        $response.StatusCode | Should -Be 200
        $response.Content | Should -Match "Hostname:" -Because "the request must reach the origin"
    }

    It "Should block an attack in the URI and in the body" {
        $uri = Invoke-Engine -Endpoint "$Route/lfi?file=../../etc/passwd"
        $uri.StatusCode | Should -Be 403
        Get-ResponseHeader $uri $script:Header | Should -Be "a=ban,r=modsec"
        $body = Invoke-Engine -Endpoint "$Route/xss" -Method POST -Body "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E" `
            -Headers @{ "Content-Type" = "application/x-www-form-urlencoded" }
        $body.StatusCode | Should -Be 403
        Get-ResponseHeader $body $script:Header | Should -Be "a=ban,r=modsec"
    }

    It "Should log the rules and the client in its own format, and CrowdSec should count them" {
        $since = Get-LogSince
        $uri = "$Route/log-$(Get-Random)"
        (Invoke-Engine -Endpoint "$($uri)?file=../../etc/passwd").StatusCode | Should -Be 403
        $lines = Get-EngineLog -Sidecar $Sidecar -Since $since -Uri $uri -Rule "949110"
        $rule = @($lines | Where-Object { $_.Contains('[id "930120"]') })
        $rule.Count | Should -BeGreaterThan 0 -Because "the rule that matched must be in the log:`n$($lines -join "`n")"
        $rule[0] | Should -Match $RuleLine
        $deny = @($lines | Where-Object { $_.Contains('[id "949110"]') })
        $deny[0] | Should -Match $DenyLine

        # In cscli explain a bare "crowdsecurity/modsecurity" is the scenario; the parser line ends in "(+n ~n)".
        $explain = {
            param($Line)
            $Line | docker exec -i crowdsec-test sh -c 'cat > /tmp/modsec-line.log'
            docker exec crowdsec-test cscli explain --file /tmp/modsec-line.log --type modsecurity 2>&1 | Out-String
        }
        $counted = & $explain $rule[0]
        $counted | Should -Match 'crowdsecurity/modsecurity \(\+' -Because "the parser must read the line"
        $counted | Should -Match '(?m)crowdsecurity/modsecurity\s*$' -Because "a critical rule must feed the scenario"
        $final = & $explain $deny[0]
        $final | Should -Match 'crowdsecurity/modsecurity \(\+' -Because "the parser must read the line"
        $final | Should -Not -Match '(?m)crowdsecurity/modsecurity\s*$' -Because "the final line alone never bans: nginx needs LOGLEVEL=info"
    }
}

Describe "CRS sidecar nginx server" -Tag "modsec" {
    It "Should inspect /healthz, which the image's own server answers without CRS" {
        docker exec waf-nginx-test curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:8080/healthz?file=../../etc/passwd" | Should -Be "403"
    }

    It "Should inspect again after the container is killed and started" {
        # A kill, not a stop: a clean stop removes what a killed nginx leaves behind.
        docker kill waf-nginx-test | Out-Null
        docker start waf-nginx-test | Out-Null
        # A sidecar that does not come back lets everything through (passthrough), so wait for a block.
        $result = Wait-ForCondition -Description "CRS block after the kill" -TimeoutSeconds 60 -RetryIntervalSeconds 2 -Condition {
            return ((Invoke-Engine -Endpoint "/modsec-nginx/restart?file=../../etc/passwd").StatusCode -eq 403)
        }
        $result.Success | Should -Be $true
    }
}
