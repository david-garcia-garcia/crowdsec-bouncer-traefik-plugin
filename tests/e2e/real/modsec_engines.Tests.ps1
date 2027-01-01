#!/usr/bin/env pwsh

# The CRS sidecars the documentation offers, held to one contract: Apache with ModSecurity v2
# (waf-modsec-test), nginx with ModSecurity v3 (waf-nginx-test) and Caddy with Coraza
# (waf-coraza-test). The plugin must get the same answers from all of them. Their error logs differ, so
# each engine names its own line format, and the CrowdSec parser and scenario the documentation names
# for it: crowdsecurity/modsecurity for both ModSecurity engines, barnoux/caddy-coraza for Coraza.

BeforeAll {
    . "$PSScriptRoot/TestUtils.ps1"

    # A numeric Host trips CRS rule 920350, which scores 3 of the 5 points a block needs.
    $script:TraefikUrl = "http://127.0.0.1:8000"
    # A public address: CrowdSec whitelists private ones before any scenario runs.
    $script:ClientIP = "203.0.113.7"
    $script:Header = "X-Crowdsec-Remediation"

    foreach ($route in @("/modsec-allow", "/modsec-nginx", "/modsec-coraza")) {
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
    $result = Wait-ForCondition -Description "CrowdSec ModSecurity and Coraza collections" -TimeoutSeconds 60 -RetryIntervalSeconds 3 -Condition {
        docker exec crowdsec-test cscli collections install crowdsecurity/modsecurity barnoux/caddy-coraza 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { return $false }
        docker exec crowdsec-test cscli parsers install crowdsecurity/syslog-logs crowdsecurity/dateparse-enrich 2>&1 | Out-Null
        return ($LASTEXITCODE -eq 0)
    }
    if (-not $result.Success) {
        throw "CrowdSec could not install the ModSecurity and Coraza collections"
    }

    # One request through the plugin, with the client IP where Traefik puts it for the sidecar.
    function script:Invoke-Engine {
        param([string]$Endpoint, [string]$Method = "GET", [string]$Body = $null, [hashtable]$Headers = @{})
        $all = @{ "X-Real-IP" = $script:ClientIP } + $Headers
        return Test-HttpRequest -Endpoint $Endpoint -IP $script:ClientIP -TraefikUrl $script:TraefikUrl -Method $Method -Body $Body -ExtraHeaders $all
    }

    # Rule lines the sidecar logged for one URI, once $Rule is among them. $Marker opens the message of a
    # rule line, $Quote is how the log writes a double quote. Coraza logs the query string after the path,
    # so only the start of the uri field is compared.
    function script:Get-EngineLog {
        param([string]$Sidecar, [string]$Marker, [string]$Quote, [string]$Since, [string]$Uri, [string]$Rule)
        $ofUri = @($Marker, "[uri $Quote$Uri")
        $null = Wait-ForCondition -Description "CRS rule $Rule in the $Sidecar log" -TimeoutSeconds 10 -Silent -Condition {
            return (Get-ContainerLogLines -Container $Sidecar -Since $Since -Contains ($ofUri + "[id $Quote$Rule$Quote]")).Count -gt 0
        }
        return @(Get-ContainerLogLines -Container $Sidecar -Since $Since -Contains $ofUri)
    }
}

Describe "CRS sidecar <Name>" -Tag "modsec" -ForEach @(
    @{
        Name     = "Apache, ModSecurity v2"
        Sidecar  = "waf-modsec-test"
        Route    = "/modsec-allow"
        Marker   = "ModSecurity: "
        Quote    = '"'
        CrowdSec = @{ Type = "modsecurity"; Parser = "crowdsecurity/modsecurity"; Scenario = "crowdsecurity/modsecurity"; Counts = "rule" }
        # [client 203.0.113.7:0]  ModSecurity: Warning. Pattern match ... [severity "CRITICAL"]
        RuleLine = '^\[[^\]]+\] \[security2:error\] .*\[client 203\.0\.113\.7:0\]  ModSecurity: Warning\. .*\[severity "CRITICAL"\]'
        DenyLine = '^\[[^\]]+\] \[security2:error\] .*\[client 203\.0\.113\.7:0\]  ModSecurity: Access denied with code 403 \(phase 2\)\. '
    }
    @{
        Name     = "nginx, ModSecurity v3"
        Sidecar  = "waf-nginx-test"
        Route    = "/modsec-nginx"
        Marker   = "ModSecurity: "
        Quote    = '"'
        # The final line alone never bans: nginx needs LOGLEVEL=info.
        CrowdSec = @{ Type = "modsecurity"; Parser = "crowdsecurity/modsecurity"; Scenario = "crowdsecurity/modsecurity"; Counts = "rule" }
        # [info] ... ModSecurity: Warning. Matched ... [severity "2"] ... , client: 203.0.113.7, server: _, request: ...
        RuleLine = '^\S+ \S+ \[info\] .*ModSecurity: Warning\. .*\[severity "2"\].*, client: 203\.0\.113\.7, '
        DenyLine = '^\S+ \S+ \[error\] .*\[client 203\.0\.113\.7\] ModSecurity: Access denied with code 403 \(phase 2\)\. .*, client: 203\.0\.113\.7, '
    }
    @{
        Name     = "Caddy, Coraza"
        Sidecar  = "waf-coraza-test"
        Route    = "/modsec-coraza"
        Marker   = "Coraza: "
        Quote    = '\"'
        # The scenario counts the anomaly score line, not the rules that add to it.
        CrowdSec = @{ Type = "caddy"; Parser = "barnoux/caddy-coraza"; Scenario = "barnoux/crs-anomaly-score"; Counts = "deny" }
        # {"level":"error",...,"msg":"[client \"203.0.113.7\"] Coraza: Warning. ... [severity \"critical\"]
        RuleLine = '^\{"level":"error",.*"msg":"\[client \\"203\.0\.113\.7\\"\] Coraza: Warning\. .*\[severity \\"critical\\"\]'
        DenyLine = '^\{"level":"warn",.*"msg":"\[client \\"203\.0\.113\.7\\"\] Coraza: Access denied \(phase 2\)\. '
    }
) {
    It "Should inspect an allowed request exactly once" {
        $since = Get-LogSince
        $uri = "$Route/once-$(Get-Random)"
        $response = Invoke-Engine -Endpoint $uri
        $response.StatusCode | Should -Be 200
        Get-Verdict (Get-ResponseHeader $response $script:Header) | Should -Be "a=pass"
        $lines = Get-EngineLog -Sidecar $Sidecar -Marker $Marker -Quote $Quote -Since $since -Uri $uri -Rule "920350"
        @($lines | Where-Object { $_.Contains("[id ${Quote}920350$Quote]") }).Count | Should -Be 1 -Because "a second pass through CRS would log the rule again:`n$($lines -join "`n")"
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
        Get-Verdict (Get-ResponseHeader $uri $script:Header) | Should -Be "a=ban,r=modsec"
        $uri.Content | Should -Match "Forbidden" -Because "the visitor must not get a blank page"
        $body = Invoke-Engine -Endpoint "$Route/xss" -Method POST -Body "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E" `
            -Headers @{ "Content-Type" = "application/x-www-form-urlencoded" }
        $body.StatusCode | Should -Be 403
        Get-Verdict (Get-ResponseHeader $body $script:Header) | Should -Be "a=ban,r=modsec"
    }

    It "Should log the rules and the client in its own format, and CrowdSec should count them" {
        $since = Get-LogSince
        $uri = "$Route/log-$(Get-Random)"
        (Invoke-Engine -Endpoint "$($uri)?file=../../etc/passwd").StatusCode | Should -Be 403
        $lines = Get-EngineLog -Sidecar $Sidecar -Marker $Marker -Quote $Quote -Since $since -Uri $uri -Rule "949110"
        $rule = @($lines | Where-Object { $_.Contains("[id ${Quote}930120$Quote]") })
        $rule.Count | Should -BeGreaterThan 0 -Because "the rule that matched must be in the log:`n$($lines -join "`n")"
        $rule[0] | Should -Match $RuleLine
        $deny = @($lines | Where-Object { $_.Contains("[id ${Quote}949110$Quote]") })
        $deny[0] | Should -Match $DenyLine

        # In cscli explain the scenario is a bare name; the parser line ends in "(+n ~n)".
        $parser = [regex]::Escape($CrowdSec.Parser) + ' \(\+'
        $scenario = '(?m)' + [regex]::Escape($CrowdSec.Scenario) + '\s*$'
        $explain = {
            param($Line)
            $Line | docker exec -i crowdsec-test sh -c 'cat > /tmp/modsec-line.log'
            docker exec crowdsec-test cscli explain --file /tmp/modsec-line.log --type $CrowdSec.Type 2>&1 | Out-String
        }
        $counted, $ignored = if ($CrowdSec.Counts -eq "rule") { $rule[0], $deny[0] } else { $deny[0], $rule[0] }
        $output = & $explain $counted
        $output | Should -Match $parser -Because "the parser must read the line"
        $output | Should -Match $scenario -Because "the $($CrowdSec.Counts) line must feed the scenario"
        $output = & $explain $ignored
        $output | Should -Match $parser -Because "the parser must read the line"
        $output | Should -Not -Match $scenario -Because "the documentation says only the $($CrowdSec.Counts) line counts"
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
