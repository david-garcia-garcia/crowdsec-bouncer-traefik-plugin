#!/usr/bin/env pwsh

# Named LAPI/AppSec slots, late bind, file-provider reload, collision, leftover config.
# Drive routes through the writable file provider under tests/e2e/real/config/dynamic/.

BeforeAll {
    . "$PSScriptRoot/TestUtils.ps1"

    $script:TraefikUrl = "http://localhost:8000"
    $script:SevFile = Join-Path $PSScriptRoot "config/dynamic/instance-severance.yml"
    $script:OwnerKey = "c51a1c70000000000000000000000012"
    $script:KeyB = "c51a1c70000000000000000000000013"
    $script:appsecKey = "c51a1c70000000000000000000000005"
    $script:GraceSeconds = 3
    $script:SevRun = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $script:SevSlot = 0
    $script:Whoami = "http://whoami-test:80"
    $script:Utf8 = New-Object System.Text.UTF8Encoding $false

    $ready = Wait-ForCondition -Description "Traefik whoami" -TimeoutSeconds 60 -RetryIntervalSeconds 2 -Condition {
        try {
            $response = Invoke-WebRequest -Uri "http://localhost:8000/disabled" -TimeoutSec 3 -UseBasicParsing
            return ($response.StatusCode -eq 200)
        }
        catch {
            return $false
        }
    }
    if (-not $ready.Success) {
        throw "Traefik failed to become ready for instance severance tests"
    }

    # Pester 5 It blocks cannot see file-scope functions. Define helpers here.
    function Get-SevRouterNames {
        param([string]$Yaml)
        $block = [regex]::Match($Yaml, '(?ms)^  routers:\r?\n(.*?)(?=^  [a-z]|\z)').Groups[1].Value
        return @([regex]::Matches($block, '(?m)^    (sev-[a-z0-9-]+):\s*$') | ForEach-Object { $_.Groups[1].Value })
    }

    function Get-SevFileRouters {
        try {
            $routers = Invoke-RestMethod -Uri "http://localhost:8080/api/http/routers" -TimeoutSec 3
        }
        catch {
            return @()
        }
        return @($routers | Where-Object { $_.name -like 'sev-*@file' })
    }

    function Format-SevFileRouters {
        $rows = @(Get-SevFileRouters)
        if ($rows.Count -eq 0) {
            return "(none)"
        }
        return (
            $rows |
                ForEach-Object {
                    $short = $_.name -replace '@file$', ''
                    $err = [string]$_.error
                    if ($err) {
                        '{0}:{1}:{2}' -f $short, $_.status, $err
                    }
                    else {
                        '{0}:{1}' -f $short, $_.status
                    }
                }
        ) -join ','
    }

    function Wait-SevFileRouters {
        param([string[]]$Names)
        $want = @($Names | Where-Object { $_ } | Sort-Object)
        $desc = "sev file routers $($want -join ',')"
        return Wait-ForCondition -Description $desc -TimeoutSeconds 15 -RetryIntervalSeconds 0.2 -Condition {
            $got = @(Get-SevFileRouters)
            foreach ($name in $want) {
                $row = @($got | Where-Object { ($_.name -replace '@file$', '') -eq $name }) | Select-Object -First 1
                if (-not $row) {
                    return $false
                }
            }
            return $true
        }
    }

    # Bind-mount overwrites often skip inotify. Delete + docker cp so the
    # container sees a create, then wait for the routers.
    function Write-SevYaml {
        param([string]$Yaml)
        $text = $Yaml.TrimStart()
        if (-not $text.EndsWith("`n")) {
            $text += "`n"
        }
        $containerPath = "/etc/traefik/dynamic/instance-severance.yml"
        docker exec traefik-test rm -f $containerPath | Out-Null
        [System.IO.File]::WriteAllText($script:SevFile, $text, $script:Utf8)
        docker cp $script:SevFile "traefik-test:$containerPath"
        if ($LASTEXITCODE -ne 0) {
            throw "docker cp instance-severance.yml failed"
        }
        docker exec traefik-test touch $containerPath | Out-Null
        $names = Get-SevRouterNames -Yaml $text
        $applied = Wait-SevFileRouters -Names $names
        if (-not $applied.Success) {
            throw "Traefik file provider did not apply instance-severance.yml (want=$($names -join ',') got=$(Format-SevFileRouters))"
        }
    }

    function Clear-SevYaml {
        $svc = Get-SevService
        Write-SevYaml @"
http:
  routers:
    sev-idle:
      rule: $(Get-SevRule '/sev-idle')
      entryPoints: [web]
      service: sev-whoami
$svc
"@
    }

    function Reset-SevLogCursor {
        $script:SevLogSince = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }

    # File-provider New ctx is not cancelled on YAML replace, so a published
    # name stays held for the Traefik process. One name per It isolates that.
    function Get-SevSlot {
        return ('sev-{0}-{1}' -f $script:SevRun, $script:SevSlot)
    }

    function Get-SevLogs {
        return (
            (docker logs --since $script:SevLogSince traefik-test 2>&1 | Out-String) -split "`r?`n" |
                Where-Object { $_ -match 'CrowdsecBouncer' }
        ) -join "`n"
    }

    function Get-SevSlotLogs {
        $slot = [regex]::Escape((Get-SevSlot))
        return (
            (Get-SevLogs) -split "`r?`n" |
                Where-Object { $_ -match $slot }
        ) -join "`n"
    }

    function Get-SevSlotDelta {
        param([string]$Before)
        $after = Get-SevSlotLogs
        $seen = @{}
        foreach ($line in @($Before -split "`r?`n")) {
            if ($line) {
                $seen[$line] = $true
            }
        }
        $fresh = @(
            foreach ($line in @($after -split "`r?`n")) {
                if ($line -and -not $seen.ContainsKey($line)) {
                    $line
                }
            }
        )
        return ($fresh -join "`n")
    }

    function Get-SevKnobs {
        param([string]$LogLevel = "DEBUG")
        return @"
          logLevel: $LogLevel
          logFormat: json
          reclaimGraceSeconds: "2"
          lapiUpdateIntervalSeconds: "5"
          appsecUnhealthyBackOffPeriodSecs: "0"
          bouncerForwardedHeadersTrustedIps:
            - "127.0.0.1/32"
            - "172.28.0.1/32"
          bouncerForwardedHeadersCustomName: X-Forwarded-For
"@
    }

    function Get-SevService {
        return @"
  services:
    sev-whoami:
      loadBalancer:
        servers:
          - url: "$script:Whoami"
"@
    }

    # Traefik rule strings need backticks. An expandable here-string would eat them.
    function Get-SevRule {
        param([string]$Path)
        return ('PathPrefix(`{0}`)' -f $Path)
    }

    function Wait-SevCodes {
        param(
            [string]$Path,
            [string]$IP,
            [int[]]$Codes,
            [int]$TimeoutSeconds = 15
        )
        $waited = Wait-ForHttpStatus -Url "$script:TraefikUrl$Path" -Headers @{ "X-Forwarded-For" = $IP } -ExpectedStatusCodes $Codes -TimeoutSeconds $TimeoutSeconds -RetryIntervalSeconds 0.2
        $outcome = [pscustomobject]@{
            Success    = [bool]$waited.Success
            StatusCode = $waited.StatusCode
            Error      = $waited.Error
        }
        if (-not $outcome.Success) {
            Write-Host "Wait-SevCodes $Path last=$($outcome.StatusCode) err=$($outcome.Error)" -ForegroundColor Yellow
        }
        return $outcome
    }

    Clear-SevYaml
    Reset-SevLogCursor
}

AfterAll {
    Clear-SevYaml
}

Describe "Instance severance topology" {
    BeforeEach {
        $script:SevSlot++
        Reset-SevLogCursor
        Remove-AllTestDecisions
    }

    AfterEach {
        Clear-SevYaml
        Remove-AllTestDecisions
    }

    It "T1 one middleware omitted names still bans" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        Write-SevYaml @"
http:
  routers:
    sev-t1:
      rule: $(Get-SevRule '/sev-t1')
      entryPoints: [web]
      middlewares: [sev-t1]
      service: sev-whoami
$svc
  middlewares:
    sev-t1:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiMode: stream
          lapiEnabled: "true"
          appsecEnabled: "true"
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
          appsecHost: crowdsec:7422
$knobs
"@
        $ip = "10.90.0.51"
        $up = Wait-SevCodes -Path "/sev-t1" -IP $ip -Codes @(200) -TimeoutSeconds 15
        $up.Success | Should -BeTrue -Because "T1 route must come up"
        Add-TestDecision -IP $ip -Type "ban" -Reason "T1"
        $blocked = Wait-SevCodes -Path "/sev-t1" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $blocked.Success | Should -BeTrue -Because "T1 banned IP is 403"
    }

    It "T2 named share owner is a real route" {
        $knobs = Get-SevKnobs -LogLevel TRACE
        $svc = Get-SevService
        Write-SevYaml @"
http:
  routers:
    sev-t2-api:
      rule: $(Get-SevRule '/sev-t2-api')
      entryPoints: [web]
      middlewares: [sev-t2-cs]
      service: sev-whoami
    sev-t2-admin:
      rule: $(Get-SevRule '/sev-t2-admin')
      entryPoints: [web]
      middlewares: [sev-t2-admin]
      service: sev-whoami
$svc
  middlewares:
    sev-t2-cs:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiMode: stream
          lapiEnabled: "true"
          appsecEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          appsecInstanceName: $(Get-SevSlot)
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
          appsecHost: crowdsec:7422
$knobs
    sev-t2-admin:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          appsecInstanceName: $(Get-SevSlot)
          bouncerRemediationHeadersCustomName: x-crowdsec
$knobs
"@
        $ip = "10.90.0.52"
        $apiUp = Wait-SevCodes -Path "/sev-t2-api" -IP $ip -Codes @(200) -TimeoutSeconds 15
        $apiUp.Success | Should -BeTrue
        Add-TestDecision -IP $ip -Type "ban" -Reason "T2"
        $apiBan = Wait-SevCodes -Path "/sev-t2-api" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $adminBan = Wait-SevCodes -Path "/sev-t2-admin" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $apiBan.Success | Should -BeTrue
        $adminBan.Success | Should -BeTrue
        $logs = Get-SevLogs
        $logs | Should -Not -Match "crowdsec instance name taken"
        $logs | Should -Match "crowdsec bouncer bound"
    }

    It "T3 optional placeholder enabled false still opens" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        Write-SevYaml @"
http:
  routers:
    sev-t3-hold:
      rule: $(Get-SevRule '/sev-t3-hold')
      entryPoints: [web]
      middlewares: [sev-t3-hold]
      service: sev-whoami
    sev-t3-app:
      rule: $(Get-SevRule '/sev-t3-app')
      entryPoints: [web]
      middlewares: [sev-t3-app]
      service: sev-whoami
$svc
  middlewares:
    sev-t3-hold:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          lapiMode: stream
          lapiEnabled: "true"
          appsecEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          appsecInstanceName: $(Get-SevSlot)
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
          appsecHost: crowdsec:7422
$knobs
    sev-t3-app:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          appsecInstanceName: $(Get-SevSlot)
$knobs
"@
        $ip = "10.90.0.53"
        $hold = Wait-SevCodes -Path "/sev-t3-hold" -IP $ip -Codes @(200) -TimeoutSeconds 15
        $hold.Success | Should -BeTrue -Because "placeholder calls next"
        Add-TestDecision -IP $ip -Type "ban" -Reason "T3"
        $app = Wait-SevCodes -Path "/sev-t3-app" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $app.Success | Should -BeTrue
    }

    It "T4 AppSec only ignores LAPI bans" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        Write-SevYaml @"
http:
  routers:
    sev-t4:
      rule: $(Get-SevRule '/sev-t4')
      entryPoints: [web]
      middlewares: [sev-t4]
      service: sev-whoami
$svc
  middlewares:
    sev-t4:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiEnabled: "false"
          appsecEnabled: "true"
          appsecHost: crowdsec:7422
          appsecKey: "$script:appsecKey"
$knobs
"@
        $ip = "10.90.0.54"
        $clean = Wait-SevCodes -Path "/sev-t4" -IP $ip -Codes @(200) -TimeoutSeconds 15
        $clean.Success | Should -BeTrue
        $sqli = Test-HttpRequest -Endpoint "/sev-t4?id=1%27%20OR%20%271%27%3D%271" -IP $ip -TraefikUrl $script:TraefikUrl
        $sqli.StatusCode | Should -Be 403
        Add-TestDecision -IP $ip -Type "ban" -Reason "T4"
        $afterBan = Test-HttpRequest -Endpoint "/sev-t4" -IP $ip -TraefikUrl $script:TraefikUrl
        $afterBan.StatusCode | Should -Be 200 -Because "AppSec-only does not remediate LAPI bans"
    }

    It "T5 per-route bounce knobs" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        Write-SevYaml @"
http:
  routers:
    sev-t5-a:
      rule: $(Get-SevRule '/sev-t5-a')
      entryPoints: [web]
      middlewares: [sev-t5-owner]
      service: sev-whoami
    sev-t5-b:
      rule: $(Get-SevRule '/sev-t5-b')
      entryPoints: [web]
      middlewares: [sev-t5-sub]
      service: sev-whoami
$svc
  middlewares:
    sev-t5-owner:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiMode: stream
          lapiEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
          bouncerRemediationStatusCode: 403
$knobs
    sev-t5-sub:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          bouncerRemediationStatusCode: 429
$knobs
"@
        $ip = "10.90.0.55"
        $up = Wait-SevCodes -Path "/sev-t5-a" -IP $ip -Codes @(200) -TimeoutSeconds 15
        $up.Success | Should -BeTrue
        Add-TestDecision -IP $ip -Type "ban" -Reason "T5"
        $a = Wait-SevCodes -Path "/sev-t5-a" -IP $ip -Codes @(403) -TimeoutSeconds 15
        $b = Wait-SevCodes -Path "/sev-t5-b" -IP $ip -Codes @(429) -TimeoutSeconds 15
        $a.Success | Should -BeTrue
        $b.Success | Should -BeTrue
    }

    # README "Connections on a router with no backend": the holder sits on noop@internal
    # with a Host no visitor sends, and the app router shares its legs from the same file.
    It "T6 holder on a noop@internal router with no backend publishes both legs" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $holdRule = 'Host(`sev-holders.invalid`)'
        Write-SevYaml @"
http:
  routers:
    sev-t6-hold:
      rule: $holdRule
      entryPoints: [web]
      middlewares: [sev-t6-hold]
      service: noop@internal
    sev-t6-app:
      rule: $(Get-SevRule '/sev-t6-app')
      entryPoints: [web]
      middlewares: [sev-t6-app]
      service: sev-whoami
$svc
  middlewares:
    sev-t6-hold:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          lapiMode: stream
          lapiEnabled: "true"
          appsecEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          appsecInstanceName: $(Get-SevSlot)
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
          appsecHost: crowdsec:7422
$knobs
    sev-t6-app:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          appsecInstanceName: $(Get-SevSlot)
$knobs
"@
        $holdRow = @(Get-SevFileRouters | Where-Object { $_.name -eq 'sev-t6-hold@file' }) | Select-Object -First 1
        $holdRow.status | Should -Be "enabled" -Because "noop@internal always builds, so the holder router loads"

        # An unbound LAPI leg answers with its default failure action (ban, 403). The first
        # answer that is not the pre-switch 404 must already be the bound 200.
        $ip = "10.90.0.56"
        $first = Wait-SevCodes -Path "/sev-t6-app" -IP $ip -Codes @(200, 403, 429) -TimeoutSeconds 15
        $first.Success | Should -BeTrue -Because "T6 app route must come up"
        $first.StatusCode | Should -Be 200 -Because "the holder from the same configuration is bound before the app router takes a request"

        $holder = Wait-ForHttpStatus -Url "$script:TraefikUrl/" -Headers @{ "Host" = "sev-holders.invalid"; "X-Forwarded-For" = $ip } -ExpectedStatusCodes @(418) -TimeoutSeconds 5
        $holder.Success | Should -BeTrue -Because "bouncerEnabled false calls next, and noop@internal answers 418"

        $sqli = Test-HttpRequest -Endpoint "/sev-t6-app?id=1%27%20OR%20%271%27%3D%271" -IP $ip -TraefikUrl $script:TraefikUrl
        $sqli.StatusCode | Should -Be 403 -Because "the app router uses the holder's AppSec leg"

        Add-TestDecision -IP $ip -Type "ban" -Reason "T6"
        $banned = Wait-SevCodes -Path "/sev-t6-app" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $banned.Success | Should -BeTrue -Because "the app router uses the holder's LAPI leg"
    }
}

Describe "Instance severance late bind" {
    BeforeEach {
        $script:SevSlot++
        Reset-SevLogCursor
        Remove-AllTestDecisions
    }

    AfterEach {
        Clear-SevYaml
        Remove-AllTestDecisions
    }

    It "L1 subscriber-only first publish uses the failure action then the decision" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.61"
        Write-SevYaml @"
http:
  routers:
    sev-l1:
      rule: $(Get-SevRule '/sev-l1')
      entryPoints: [web]
      middlewares: [sev-l1]
      service: sev-whoami
$svc
  middlewares:
    sev-l1:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          bouncerLapiFailureAction: passthrough
          lapiInstanceName: $(Get-SevSlot)
$knobs
"@
        $miss = Wait-SevCodes -Path "/sev-l1" -IP $ip -Codes @(200) -TimeoutSeconds 15
        $miss.Success | Should -BeTrue -Because "L1 before owner uses the passthrough failure action"
        Add-TestDecision -IP $ip -Type "ban" -Reason "L1"
        Write-SevYaml @"
http:
  routers:
    sev-l1:
      rule: $(Get-SevRule '/sev-l1')
      entryPoints: [web]
      middlewares: [sev-l1]
      service: sev-whoami
    sev-l1-owner:
      rule: $(Get-SevRule '/sev-l1-owner')
      entryPoints: [web]
      middlewares: [sev-l1-owner]
      service: sev-whoami
$svc
  middlewares:
    sev-l1:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
$knobs
    sev-l1-owner:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          lapiMode: stream
          lapiEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
$knobs
"@
        $hit = Wait-SevCodes -Path "/sev-l1" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $hit.Success | Should -BeTrue -Because "L1 after owner uses the decision"
    }

    It "L1b missing client uses each router's failure action" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.62"
        Write-SevYaml @"
http:
  routers:
    sev-l1b-a:
      rule: $(Get-SevRule '/sev-l1b-a')
      entryPoints: [web]
      middlewares: [sev-l1b-a]
      service: sev-whoami
    sev-l1b-b:
      rule: $(Get-SevRule '/sev-l1b-b')
      entryPoints: [web]
      middlewares: [sev-l1b-b]
      service: sev-whoami
$svc
  middlewares:
    sev-l1b-a:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          bouncerLapiFailureAction: passthrough
          lapiInstanceName: $(Get-SevSlot)
$knobs
    sev-l1b-b:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          bouncerLapiFailureAction: ban
          lapiInstanceName: $(Get-SevSlot)
$knobs
"@
        $pass = Wait-SevCodes -Path "/sev-l1b-a" -IP $ip -Codes @(200) -TimeoutSeconds 15
        $ban = Wait-SevCodes -Path "/sev-l1b-b" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $pass.Success | Should -BeTrue
        $ban.Success | Should -BeTrue
    }

    It "L2 missing name uses the failure action" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.63"
        Write-SevYaml @"
http:
  routers:
    sev-l2-block:
      rule: $(Get-SevRule '/sev-l2-block')
      entryPoints: [web]
      middlewares: [sev-l2-block]
      service: sev-whoami
    sev-l2-fail:
      rule: $(Get-SevRule '/sev-l2-fail')
      entryPoints: [web]
      middlewares: [sev-l2-fail]
      service: sev-whoami
$svc
  middlewares:
    sev-l2-block:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          bouncerLapiFailureAction: passthrough
          lapiInstanceName: missing
$knobs
    sev-l2-fail:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          bouncerLapiFailureAction: ban
          lapiInstanceName: missing
$knobs
"@
        $block = Wait-SevCodes -Path "/sev-l2-block" -IP $ip -Codes @(200) -TimeoutSeconds 15
        $fail = Wait-SevCodes -Path "/sev-l2-fail" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $block.Success | Should -BeTrue
        $fail.Success | Should -BeTrue
    }

    It "L3 a LAPI ban applies while AppSec is unpublished" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.64"
        Write-SevYaml @"
http:
  routers:
    sev-l3-owner:
      rule: $(Get-SevRule '/sev-l3-owner')
      entryPoints: [web]
      middlewares: [sev-l3-owner]
      service: sev-whoami
    sev-l3:
      rule: $(Get-SevRule '/sev-l3')
      entryPoints: [web]
      middlewares: [sev-l3]
      service: sev-whoami
$svc
  middlewares:
    sev-l3-owner:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          lapiMode: stream
          lapiEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
$knobs
    sev-l3:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          appsecInstanceName: missing-appsec
$knobs
"@
        Add-TestDecision -IP $ip -Type "ban" -Reason "L3"
        $block = Wait-SevCodes -Path "/sev-l3" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $block.Success | Should -BeTrue
    }

    It "L4 AppSec opener added later" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.65"
        Write-SevYaml @"
http:
  routers:
    sev-l4:
      rule: $(Get-SevRule '/sev-l4')
      entryPoints: [web]
      middlewares: [sev-l4]
      service: sev-whoami
    sev-l4-lapi:
      rule: $(Get-SevRule '/sev-l4-lapi')
      entryPoints: [web]
      middlewares: [sev-l4-lapi]
      service: sev-whoami
$svc
  middlewares:
    sev-l4-lapi:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          lapiMode: stream
          lapiEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
$knobs
    sev-l4:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          bouncerAppsecFailureAction: passthrough
          lapiInstanceName: $(Get-SevSlot)
          appsecInstanceName: $(Get-SevSlot)-waf
$knobs
"@
        Add-TestDecision -IP $ip -Type "ban" -Reason "L4"
        $ban = Wait-SevCodes -Path "/sev-l4" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $ban.Success | Should -BeTrue
        $sqli = Test-HttpRequest -Endpoint "/sev-l4?id=1%27%20OR%20%271%27%3D%271" -IP $ip -TraefikUrl $script:TraefikUrl
        $sqli.StatusCode | Should -BeIn @(403, 429) -Because "LAPI ban still applies while AppSec is missing"
    }
}

Describe "Instance severance reclaim and names" {
    BeforeEach {
        $script:SevSlot++
        Reset-SevLogCursor
        Remove-AllTestDecisions
    }

    AfterEach {
        Clear-SevYaml
        Remove-AllTestDecisions
    }

    It "R1 same YAML rewrite stays banned" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.71"
        $yaml = @"
http:
  routers:
    sev-r1:
      rule: $(Get-SevRule '/sev-r1')
      entryPoints: [web]
      middlewares: [sev-r1]
      service: sev-whoami
$svc
  middlewares:
    sev-r1:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiMode: stream
          lapiEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
$knobs
"@
        Write-SevYaml $yaml
        $up = Wait-SevCodes -Path "/sev-r1" -IP $ip -Codes @(200) -TimeoutSeconds 15
        $up.Success | Should -BeTrue
        Add-TestDecision -IP $ip -Type "ban" -Reason "R1"
        $first = Wait-SevCodes -Path "/sev-r1" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $first.Success | Should -BeTrue
        Write-SevYaml $yaml
        $again = Wait-SevCodes -Path "/sev-r1" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $again.Success | Should -BeTrue
    }

    It "R2 host change publishes a new empty client" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.72"
        Write-SevYaml @"
http:
  routers:
    sev-r2:
      rule: $(Get-SevRule '/sev-r2')
      entryPoints: [web]
      middlewares: [sev-r2]
      service: sev-whoami
    sev-r2-sub:
      rule: $(Get-SevRule '/sev-r2-sub')
      entryPoints: [web]
      middlewares: [sev-r2-sub]
      service: sev-whoami
$svc
  middlewares:
    sev-r2:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          lapiMode: stream
          lapiEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
$knobs
    sev-r2-sub:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          bouncerLapiFailureAction: passthrough
          lapiInstanceName: $(Get-SevSlot)
$knobs
"@
        Add-TestDecision -IP $ip -Type "ban" -Reason "R2"
        $banned = Wait-SevCodes -Path "/sev-r2-sub" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $banned.Success | Should -BeTrue
        Write-SevYaml @"
http:
  routers:
    sev-r2:
      rule: $(Get-SevRule '/sev-r2')
      entryPoints: [web]
      middlewares: [sev-r2]
      service: sev-whoami
    sev-r2-sub:
      rule: $(Get-SevRule '/sev-r2-sub')
      entryPoints: [web]
      middlewares: [sev-r2-sub]
      service: sev-whoami
$svc
  middlewares:
    sev-r2:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          lapiMode: stream
          lapiEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:9
          lapiHttpTimeout: "2s"
          appsecHttpTimeout: "2s"
          logLevel: DEBUG
          logFormat: json
          reclaimGraceSeconds: "2"
          lapiUpdateIntervalSeconds: "5"
          bouncerForwardedHeadersTrustedIps:
            - "127.0.0.1/32"
            - "172.28.0.1/32"
          bouncerForwardedHeadersCustomName: X-Forwarded-For
    sev-r2-sub:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          bouncerLapiFailureAction: passthrough
          lapiInstanceName: $(Get-SevSlot)
          logLevel: DEBUG
          logFormat: json
          bouncerForwardedHeadersTrustedIps:
            - "127.0.0.1/32"
            - "172.28.0.1/32"
          bouncerForwardedHeadersCustomName: X-Forwarded-For
"@
        $pass = Wait-SevCodes -Path "/sev-r2-sub" -IP $ip -Codes @(200) -TimeoutSeconds 15
        $pass.Success | Should -BeTrue -Because "new empty store plus passthrough is 200"
        Start-Sleep -Seconds $script:GraceSeconds
        $still = Test-HttpRequest -Endpoint "/sev-r2-sub" -IP $ip -TraefikUrl $script:TraefikUrl
        $still.StatusCode | Should -Be 200
    }

    It "R3 timeout change keeps the ban and starts a new incarnation" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.73"
        Write-SevYaml @"
http:
  routers:
    sev-r3:
      rule: $(Get-SevRule '/sev-r3')
      entryPoints: [web]
      middlewares: [sev-r3]
      service: sev-whoami
$svc
  middlewares:
    sev-r3:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiMode: stream
          lapiEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
          lapiHttpTimeout: 10s
$knobs
"@
        $up = Wait-SevCodes -Path "/sev-r3" -IP $ip -Codes @(200) -TimeoutSeconds 15
        $up.Success | Should -BeTrue
        Add-TestDecision -IP $ip -Type "ban" -Reason "R3"
        $banned = Wait-SevCodes -Path "/sev-r3" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $banned.Success | Should -BeTrue
        $before = Get-SevSlotLogs
        Write-SevYaml @"
http:
  routers:
    sev-r3:
      rule: $(Get-SevRule '/sev-r3')
      entryPoints: [web]
      middlewares: [sev-r3]
      service: sev-whoami
$svc
  middlewares:
    sev-r3:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiMode: stream
          lapiEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
          lapiHttpTimeout: 20s
$knobs
"@
        $still = Wait-SevCodes -Path "/sev-r3" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $still.Success | Should -BeTrue
        Start-Sleep -Seconds 5
        $delta = Get-SevSlotDelta $before
        $delta | Should -Match "crowdsec lapi instance started"
        $delta | Should -Match "crowdsec lapi instance sleeping"
    }

    It "R4 N1 slot rename unbinds the old subscriber" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.74"
        Write-SevYaml @"
http:
  routers:
    sev-r4-owner:
      rule: $(Get-SevRule '/sev-r4-owner')
      entryPoints: [web]
      middlewares: [sev-r4-owner]
      service: sev-whoami
    sev-r4-admin:
      rule: $(Get-SevRule '/sev-r4-admin')
      entryPoints: [web]
      middlewares: [sev-r4-admin]
      service: sev-whoami
$svc
  middlewares:
    sev-r4-owner:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          lapiMode: stream
          lapiEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
$knobs
    sev-r4-admin:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
$knobs
"@
        Add-TestDecision -IP $ip -Type "ban" -Reason "R4"
        $banned = Wait-SevCodes -Path "/sev-r4-admin" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $banned.Success | Should -BeTrue
        Write-SevYaml @"
http:
  routers:
    sev-r4-owner:
      rule: $(Get-SevRule '/sev-r4-owner')
      entryPoints: [web]
      middlewares: [sev-r4-owner]
      service: sev-whoami
    sev-r4-admin:
      rule: $(Get-SevRule '/sev-r4-admin')
      entryPoints: [web]
      middlewares: [sev-r4-admin]
      service: sev-whoami
    sev-r4-other:
      rule: $(Get-SevRule '/sev-r4-other')
      entryPoints: [web]
      middlewares: [sev-r4-other]
      service: sev-whoami
$svc
  middlewares:
    sev-r4-owner:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          lapiMode: stream
          lapiEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)-other
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
$knobs
    sev-r4-admin:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          bouncerLapiFailureAction: passthrough
          lapiInstanceName: $(Get-SevSlot)
$knobs
    sev-r4-other:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)-other
$knobs
"@
        $admin503 = Wait-SevCodes -Path "/sev-r4-admin" -IP $ip -Codes @(200) -TimeoutSeconds 15
        $other403 = Wait-SevCodes -Path "/sev-r4-other" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $admin503.Success | Should -BeTrue -Because "the old slot is unpublished, so passthrough calls next"
        $other403.Success | Should -BeTrue
    }

    It "R5 N2 deleting the opener unbinds after grace" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.75"
        Write-SevYaml @"
http:
  routers:
    sev-r5-owner:
      rule: $(Get-SevRule '/sev-r5-owner')
      entryPoints: [web]
      middlewares: [sev-r5-owner]
      service: sev-whoami
    sev-r5-admin:
      rule: $(Get-SevRule '/sev-r5-admin')
      entryPoints: [web]
      middlewares: [sev-r5-admin]
      service: sev-whoami
$svc
  middlewares:
    sev-r5-owner:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          lapiMode: stream
          lapiEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
$knobs
    sev-r5-admin:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
$knobs
"@
        Add-TestDecision -IP $ip -Type "ban" -Reason "R5"
        $banned = Wait-SevCodes -Path "/sev-r5-admin" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $banned.Success | Should -BeTrue
        Write-SevYaml @"
http:
  routers:
    sev-r5-owner:
      rule: $(Get-SevRule '/sev-r5-owner')
      entryPoints: [web]
      middlewares: [sev-r5-owner]
      service: sev-whoami
    sev-r5-admin:
      rule: $(Get-SevRule '/sev-r5-admin')
      entryPoints: [web]
      middlewares: [sev-r5-admin]
      service: sev-whoami
$svc
  middlewares:
    sev-r5-owner:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiEnabled: "false"
$knobs
    sev-r5-admin:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          bouncerLapiFailureAction: passthrough
          lapiInstanceName: $(Get-SevSlot)
$knobs
"@
        # Both files name the same routers, so Write-SevYaml can return before Traefik
        # applies this one. Wait for the close itself: reload, then the reclaim grace.
        $closed = Wait-ForCondition -Description "crowdsec lapi instance closed" -TimeoutSeconds 20 -Condition {
            (Get-SevSlotLogs) -match "crowdsec lapi instance closed"
        }
        $closed.Success | Should -BeTrue -Because "the opener is gone, so its client closes after the grace"
        $gone = Wait-SevCodes -Path "/sev-r5-admin" -IP $ip -Codes @(200) -TimeoutSeconds 15
        $gone.Success | Should -BeTrue
    }

    It "N2 new host and new slot name starts a second incarnation" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.76"
        Write-SevYaml @"
http:
  routers:
    sev-n2-owner:
      rule: $(Get-SevRule '/sev-n2-owner')
      entryPoints: [web]
      middlewares: [sev-n2-owner]
      service: sev-whoami
    sev-n2-admin:
      rule: $(Get-SevRule '/sev-n2-admin')
      entryPoints: [web]
      middlewares: [sev-n2-admin]
      service: sev-whoami
$svc
  middlewares:
    sev-n2-owner:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          lapiMode: stream
          lapiEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
$knobs
    sev-n2-admin:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
$knobs
"@
        Add-TestDecision -IP $ip -Type "ban" -Reason "N2"
        $banned = Wait-SevCodes -Path "/sev-n2-admin" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $banned.Success | Should -BeTrue
        $before = Get-SevLogs
        Write-SevYaml @"
http:
  routers:
    sev-n2-owner:
      rule: $(Get-SevRule '/sev-n2-owner')
      entryPoints: [web]
      middlewares: [sev-n2-owner]
      service: sev-whoami
    sev-n2-admin:
      rule: $(Get-SevRule '/sev-n2-admin')
      entryPoints: [web]
      middlewares: [sev-n2-admin]
      service: sev-whoami
    sev-n2-other:
      rule: $(Get-SevRule '/sev-n2-other')
      entryPoints: [web]
      middlewares: [sev-n2-other]
      service: sev-whoami
$svc
  middlewares:
    sev-n2-owner:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          lapiMode: stream
          lapiEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)-other
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:9
          lapiHttpTimeout: "2s"
          appsecHttpTimeout: "2s"
          logLevel: DEBUG
          logFormat: json
          reclaimGraceSeconds: "2"
          lapiUpdateIntervalSeconds: "5"
          bouncerForwardedHeadersTrustedIps:
            - "127.0.0.1/32"
            - "172.28.0.1/32"
          bouncerForwardedHeadersCustomName: X-Forwarded-For
    sev-n2-admin:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
$knobs
    sev-n2-other:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          bouncerLapiFailureAction: passthrough
          lapiInstanceName: $(Get-SevSlot)-other
$knobs
"@
        Start-Sleep -Seconds 8
        $after = Get-SevSlotLogs
        $beforeSlot = (
            $before -split "`r?`n" |
                Where-Object { $_ -match [regex]::Escape((Get-SevSlot)) }
        ) -join "`n"
        $delta = $after
        if ($beforeSlot.Length -gt 0 -and $after.StartsWith($beforeSlot)) {
            $delta = $after.Substring($beforeSlot.Length)
        }
        $delta | Should -Match "crowdsec lapi instance sleeping"
        $delta | Should -Match "crowdsec lapi instance started"
        $delta | Should -Not -Match "crowdsec lapi instance waking"
        $admin = Test-HttpRequest -Endpoint "/sev-n2-admin" -IP $ip -TraefikUrl $script:TraefikUrl
        $admin.StatusCode | Should -BeIn @(403, 429)
    }
}

Describe "Instance severance collision and config errors" {
    BeforeEach {
        $script:SevSlot++
        Reset-SevLogCursor
        Remove-AllTestDecisions
    }

    AfterEach {
        Clear-SevYaml
        Remove-AllTestDecisions
    }

    It "F1 second publisher is rejected" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.81"
        Write-SevYaml @"
http:
  routers:
    sev-f1-a:
      rule: $(Get-SevRule '/sev-f1-a')
      entryPoints: [web]
      middlewares: [sev-f1-a]
      service: sev-whoami
    sev-f1-b:
      rule: $(Get-SevRule '/sev-f1-b')
      entryPoints: [web]
      middlewares: [sev-f1-b]
      service: sev-whoami
    sev-f1-sub:
      rule: $(Get-SevRule '/sev-f1-sub')
      entryPoints: [web]
      middlewares: [sev-f1-sub]
      service: sev-whoami
$svc
  middlewares:
    sev-f1-a:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          lapiMode: stream
          lapiEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
$knobs
    sev-f1-b:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          lapiMode: stream
          lapiEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          lapiKey: "$script:KeyB"
          lapiHost: crowdsec:8080
$knobs
    sev-f1-sub:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
$knobs
"@
        Add-TestDecision -IP $ip -Type "ban" -Reason "F1"
        $sub = Wait-SevCodes -Path "/sev-f1-sub" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $sub.Success | Should -BeTrue
        $logs = Get-SevLogs
        $logs | Should -Match "crowdsec instance name taken"
        $logs | Should -Not -Match $script:OwnerKey
        $logs | Should -Not -Match $script:KeyB
        $b = Test-HttpRequest -Endpoint "/sev-f1-b" -IP $ip -TraefikUrl $script:TraefikUrl
        $b.StatusCode | Should -Not -Be 403
    }

    It "F2 AppSec name taken rolls back the free LAPI name" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.82"
        Write-SevYaml @"
http:
  routers:
    sev-f2-waf:
      rule: $(Get-SevRule '/sev-f2-waf')
      entryPoints: [web]
      middlewares: [sev-f2-waf]
      service: sev-whoami
$svc
  middlewares:
    sev-f2-waf:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          appsecEnabled: "true"
          appsecInstanceName: $(Get-SevSlot)-waf
          appsecHost: crowdsec:7422
          appsecKey: "$script:appsecKey"
$knobs
"@
        Write-SevYaml @"
http:
  routers:
    sev-f2-waf:
      rule: $(Get-SevRule '/sev-f2-waf')
      entryPoints: [web]
      middlewares: [sev-f2-waf]
      service: sev-whoami
    sev-f2-cs:
      rule: $(Get-SevRule '/sev-f2-cs')
      entryPoints: [web]
      middlewares: [sev-f2-cs]
      service: sev-whoami
    sev-f2-sub:
      rule: $(Get-SevRule '/sev-f2-sub')
      entryPoints: [web]
      middlewares: [sev-f2-sub]
      service: sev-whoami
$svc
  middlewares:
    sev-f2-waf:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          appsecEnabled: "true"
          appsecInstanceName: $(Get-SevSlot)-waf
          appsecHost: crowdsec:7422
          appsecKey: "$script:appsecKey"
$knobs
    sev-f2-cs:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          lapiMode: stream
          lapiEnabled: "true"
          appsecEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)-api
          appsecInstanceName: $(Get-SevSlot)-waf
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
          appsecHost: crowdsec:7422
          appsecKey: "$script:KeyB"
$knobs
    sev-f2-sub:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)-api
$knobs
"@
        $logs = Get-SevLogs
        $logs | Should -Match "crowdsec instance name taken"
        $logs | Should -Match '"leg":"appsec"'
        $cs = Test-HttpRequest -Endpoint "/sev-f2-cs" -IP $ip -TraefikUrl $script:TraefikUrl
        $cs.StatusCode | Should -Be 404
        $sub = Wait-SevCodes -Path "/sev-f2-sub" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $sub.Success | Should -BeTrue
    }

    It "F3 subscribe-only with names and no keys binds" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.83"
        Write-SevYaml @"
http:
  routers:
    sev-f3-owner:
      rule: $(Get-SevRule '/sev-f3-owner')
      entryPoints: [web]
      middlewares: [sev-f3-owner]
      service: sev-whoami
    sev-f3-admin:
      rule: $(Get-SevRule '/sev-f3-admin')
      entryPoints: [web]
      middlewares: [sev-f3-admin]
      service: sev-whoami
$svc
  middlewares:
    sev-f3-owner:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiMode: stream
          lapiEnabled: "true"
          appsecEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          appsecInstanceName: $(Get-SevSlot)
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
          appsecHost: crowdsec:7422
$knobs
    sev-f3-admin:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiInstanceName: $(Get-SevSlot)
          appsecInstanceName: $(Get-SevSlot)
$knobs
"@
        Add-TestDecision -IP $ip -Type "ban" -Reason "F3"
        $admin = Wait-SevCodes -Path "/sev-f3-admin" -IP $ip -Codes @(403, 429) -TimeoutSeconds 15
        $admin.Success | Should -BeTrue
        (Get-SevLogs) | Should -Not -Match "crowdsec instance name taken"
    }

    It "C1 colliding stream owners both answer" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.84"
        Write-SevYaml @"
http:
  routers:
    sev-c1-a:
      rule: $(Get-SevRule '/sev-c1-a')
      entryPoints: [web]
      middlewares: [sev-c1-a]
      service: sev-whoami
    sev-c1-b:
      rule: $(Get-SevRule '/sev-c1-b')
      entryPoints: [web]
      middlewares: [sev-c1-b]
      service: sev-whoami
$svc
  middlewares:
    sev-c1-a:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiMode: stream
          lapiEnabled: "true"
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
$knobs
    sev-c1-b:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiMode: stream
          lapiEnabled: "true"
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
$knobs
"@
        $a = Wait-SevCodes -Path "/sev-c1-a" -IP $ip -Codes @(200) -TimeoutSeconds 15
        $b = Wait-SevCodes -Path "/sev-c1-b" -IP $ip -Codes @(200) -TimeoutSeconds 15
        $a.Success | Should -BeTrue
        $b.Success | Should -BeTrue
        $logs = Get-SevLogs
        $logs | Should -Match "crowdsec lapi stream collision"
        $logs | Should -Not -Match $script:OwnerKey
    }

    It "E2 leftover instance name with bounce off fails New" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.85"
        Write-SevYaml @"
http:
  routers:
    sev-e2-good:
      rule: $(Get-SevRule '/sev-e2-good')
      entryPoints: [web]
      middlewares: [sev-e2-good]
      service: sev-whoami
    sev-e2-bad:
      rule: $(Get-SevRule '/sev-e2-bad')
      entryPoints: [web]
      middlewares: [sev-e2-bad]
      service: sev-whoami
$svc
  middlewares:
    sev-e2-good:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiMode: none
          lapiEnabled: "true"
          lapiKey: "$script:OwnerKey"
          lapiHost: crowdsec:8080
$knobs
    sev-e2-bad:
      plugin:
        bouncer:
          bouncerEnabled: "false"
          lapiInstanceName: $(Get-SevSlot)
$knobs
"@
        $good = Wait-SevCodes -Path "/sev-e2-good" -IP $ip -Codes @(200) -TimeoutSeconds 15
        $good.Success | Should -BeTrue
        Start-Sleep -Seconds 3
        $bad = Test-HttpRequest -Endpoint "/sev-e2-bad" -IP $ip -TraefikUrl $script:TraefikUrl
        $bad.StatusCode | Should -Be 404
    }

    It "E3 bounce with omitted LAPI name does not subscribe" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.86"
        Write-SevYaml @"
http:
  routers:
    sev-e3:
      rule: $(Get-SevRule '/sev-e3')
      entryPoints: [web]
      middlewares: [sev-e3]
      service: sev-whoami
$svc
  middlewares:
    sev-e3:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiEnabled: "false"
$knobs
"@
        $ok = Wait-SevCodes -Path "/sev-e3" -IP $ip -Codes @(200) -TimeoutSeconds 15
        $ok.Success | Should -BeTrue
        Add-TestDecision -IP $ip -Type "ban" -Reason "E3"
        $still = Test-HttpRequest -Endpoint "/sev-e3" -IP $ip -TraefikUrl $script:TraefikUrl
        $still.StatusCode | Should -Be 200
        (Get-SevLogs) | Should -Not -Match "crowdsec bouncer backend missing"
    }

    It "E4 lapiMode appsec fails New" {
        $knobs = Get-SevKnobs
        $svc = Get-SevService
        $ip = "10.90.0.87"
        Write-SevYaml @"
http:
  routers:
    sev-e4:
      rule: $(Get-SevRule '/sev-e4')
      entryPoints: [web]
      middlewares: [sev-e4]
      service: sev-whoami
$svc
  middlewares:
    sev-e4:
      plugin:
        bouncer:
          bouncerEnabled: "true"
          lapiMode: appsec
          appsecEnabled: "true"
          appsecHost: crowdsec:7422
          appsecKey: "$script:appsecKey"
$knobs
"@
        Start-Sleep -Seconds 4
        $resp = Test-HttpRequest -Endpoint "/sev-e4" -IP $ip -TraefikUrl $script:TraefikUrl
        $resp.StatusCode | Should -Be 404
    }
}
