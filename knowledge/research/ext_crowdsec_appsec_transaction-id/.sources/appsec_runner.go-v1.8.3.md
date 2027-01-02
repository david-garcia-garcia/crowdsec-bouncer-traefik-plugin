---
url: https://github.com/crowdsecurity/crowdsec/blob/8a7a177463d6e2a4505eed6e83a624c68319edd7/pkg/acquisition/modules/appsec/appsec_runner.go
title: appsec_runner.go, config.go, tx.go, event.go at v1.8.3 (where request.UUID is used)
fetched: 2026-12-21
authority: source
ref: github.com/crowdsecurity/crowdsec@8a7a177463d6e2a4505eed6e83a624c68319edd7:pkg/acquisition/modules/appsec/appsec_runner.go
---

appsec_runner.go:
- 302: tx := appsec.NewExtendedTransaction(r.AppsecInbandEngine, request.UUID)
- 338: tx := appsec.NewExtendedTransaction(r.AppsecOutbandEngine, request.UUID)
- 349, 432: appsec.EventFromRequest(request, r.Labels, state.Tx.ID())
- 493-495: loggers WithField("request_uuid", request.UUID); logger.Debug("Request received in runner")
- 579: logger WithField("request_uuid", request.UUID) for out-of-band.

pkg/appsec/tx.go 18-23: NewExtendedTransaction(engine, uuid) calls engine.NewTransactionWithID(uuid).

pkg/acquisition/modules/appsec/config.go 451: listener logger WithFields request_uuid, client_ip; later logger.Debugf("Response: %+v", appsecResponse).

pkg/appsec/event.go 42-53: baseEventFromRequest sets Parsed["req_uuid"] = txUuid.
pkg/appsec/challenge_alert.go 45 and pkg/appsec/ratelimit.go 304: alert meta "request_uuid": request.UUID.
pkg/acquisition/modules/appsec/utils.go 63-141: AppsecEventGeneration alert meta keys rule_name, message, uri, matched_zones, data, target_fqdn (no uuid).
