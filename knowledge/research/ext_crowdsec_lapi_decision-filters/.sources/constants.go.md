---
url: https://github.com/crowdsecurity/crowdsec/blob/8a7a177463d6e2a4505eed6e83a624c68319edd7/pkg/types/constants.go
title: Decision origins
fetched: 2026-12-23
authority: source
ref: github.com/crowdsecurity/crowdsec@8a7a177463d6e2a4505eed6e83a624c68319edd7:pkg/types/constants.go
---

- `GetOrigins()`: cscli, crowdsec, console, cscli-import, lists, CAPI, remediation_sync. Same list in v1.7.8.
- `pkg/csprofiles/csprofiles.go`: a profile decision is `crowdsec`, or `crowdsec/<origin>` when the profile's decision sets an origin.
- `pkg/apiclient/decisions_service.go`: a blocklist decision has `Origin: lists` and `Scenario: <blocklist name>`.
