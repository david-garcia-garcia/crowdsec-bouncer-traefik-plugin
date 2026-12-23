---
url: https://hub.docker.com/r/crowdsecurity/crowdsec
title: Runtime probe of the decision filters
fetched: 2026-12-23
authority: source
ref: crowdsecurity/crowdsec:v1.8.3 (v1.8.3-8a7a1774) and crowdsecurity/crowdsec:v1.7.8 (v1.7.8-63227459), SQLite, no CAPI
---

Decisions were posted to `/v1/alerts` as a machine, deleted with `DELETE /v1/decisions/<id>`, and read with one bouncer key per stream (`b1`…`b8`). The same probe on v1.7.8 gave the same output in A to E, and in F apart from remaining durations. `STREAM` is `/v1/decisions/stream`, `LIVE` is `/v1/decisions`. A row is `origin|scenario|scope:value|type|remaining`.

```
A. longer CAPI hides shorter cscli
  ADD origin=cscli scenario=manual-short Ip:203.0.113.1 ban 1h -> 201
  ADD origin=CAPI scenario=crowdsecurity/ssh-bf Ip:203.0.113.1 ban 24h -> 201
  ADD origin=cscli scenario=control Ip:203.0.113.2 ban 1h -> 201
  STREAM b1 ?startup=true&scopes=ip,range (no filter)
     new=['CAPI|crowdsecurity/ssh-bf|Ip:203.0.113.1|ban|24h0m0s', 'cscli|control|Ip:203.0.113.2|ban|1h0m0s']
     deleted=[]
  STREAM b2 ?startup=true&scopes=ip,range&origins=cscli
     new=['cscli|control|Ip:203.0.113.2|ban|59m59s']
     deleted=[]
  STREAM b3 ?startup=true&scopes=ip,range&origins=cscli&dedup=false
     new=['cscli|control|Ip:203.0.113.2|ban|59m59s', 'cscli|manual-short|Ip:203.0.113.1|ban|59m59s']
     deleted=[]
  LIVE ?ip=203.0.113.1&origins=cscli -> 200 ['cscli|manual-short|Ip:203.0.113.1|ban|59m59s']
  LIVE ?ip=203.0.113.1 -> 200 ['CAPI|crowdsecurity/ssh-bf|Ip:203.0.113.1|ban|23h59m59s', 'cscli|manual-short|Ip:203.0.113.1|ban|59m59s']
A2. longer decision deleted: is the shorter delivered by a later delta?
  DELETE id 2 CAPI 203.0.113.1 (200, {'nbDeleted': '1'})
  STREAM b1 ?startup=false&scopes=ip,range (no filter)
     new=[]
     deleted=[]
  STREAM b2 ?startup=false&scopes=ip,range&origins=cscli
     new=[]
     deleted=[]
  STREAM b2 ?startup=false&scopes=ip,range&origins=cscli
     new=[]
     deleted=[]
  LIVE ?ip=203.0.113.1&origins=cscli -> 200 ['cscli|manual-short|Ip:203.0.113.1|ban|59m57s']
  STREAM b2 ?startup=true&scopes=ip,range&origins=cscli
     new=['cscli|control|Ip:203.0.113.2|ban|59m57s', 'cscli|manual-short|Ip:203.0.113.1|ban|59m57s']
     deleted=[]
B. selected short one delivered first, then hidden, then deleted by the operator
  ADD origin=cscli scenario=manual Ip:203.0.113.3 ban 1h -> 201
  STREAM b4 ?startup=true&scopes=ip,range&origins=cscli
     new=['cscli|control|Ip:203.0.113.2|ban|59m56s', 'cscli|manual-short|Ip:203.0.113.1|ban|59m56s', 'cscli|manual|Ip:203.0.113.3|ban|59m58s']
     deleted=[]
  ADD origin=CAPI scenario=crowdsecurity/ssh-bf Ip:203.0.113.3 ban 24h -> 201
  STREAM b4 ?startup=false&scopes=ip,range&origins=cscli
     new=[]
     deleted=[]
  DELETE id 4 cscli 203.0.113.3 (200, {'nbDeleted': '1'})
  STREAM b4 ?startup=false&scopes=ip,range&origins=cscli
     new=[]
     deleted=[]
  STREAM b4 ?startup=false&scopes=ip,range&origins=cscli
     new=[]
     deleted=[]
  LIVE ?ip=203.0.113.3&origins=cscli -> 200 []
B2. control: same delete with no longer decision; and delete of a filtered-out origin
  ADD origin=cscli scenario=manual Ip:203.0.113.4 ban 1h -> 201
  ADD origin=CAPI scenario=crowdsecurity/ssh-bf Ip:203.0.113.5 ban 1h -> 201
  STREAM b4 ?startup=false&scopes=ip,range&origins=cscli
     new=['cscli|manual|Ip:203.0.113.4|ban|59m58s']
     deleted=[]
  DELETE id 6 cscli 203.0.113.4 (200, {'nbDeleted': '1'})
  DELETE id 7 CAPI 203.0.113.5 (200, {'nbDeleted': '1'})
  STREAM b4 ?startup=false&scopes=ip,range&origins=cscli
     new=[]
     deleted=['cscli|manual|Ip:203.0.113.4|ban|-1s']
C. different type is not hidden
  ADD origin=cscli scenario=manual Ip:203.0.113.6 captcha 1h -> 201
  ADD origin=CAPI scenario=crowdsecurity/ssh-bf Ip:203.0.113.6 ban 24h -> 201
  STREAM b5 ?startup=true&scopes=ip,range&origins=cscli
     new=['cscli|control|Ip:203.0.113.2|ban|59m52s', 'cscli|manual-short|Ip:203.0.113.1|ban|59m52s', 'cscli|manual|Ip:203.0.113.6|captcha|59m59s']
     deleted=['cscli|manual|Ip:203.0.113.4|ban|-1s']
D. parameter semantics (live, one IP, plus range and AS scope)
  ADD origin=cscli scenario=manual a Ip:198.51.100.7 ban 1h -> 201
  ADD origin=crowdsec scenario=crowdsecurity/HTTP-probing Ip:198.51.100.7 ban 1h -> 201
  ADD origin=CAPI scenario=crowdsecurity/ssh-bf Ip:198.51.100.7 ban 1h -> 201
  ADD origin=lists scenario=firehol_a+b Ip:198.51.100.7 ban 1h -> 201
  ADD origin=crowdsec scenario=crowdsecurity/http-range Range:198.51.100.0/24 ban 1h -> 201
  ADD origin=cscli scenario=manual a AS:13335 ban 1h -> 201
  ADD origin=CAPI scenario=crowdsecurity/ssh-bf AS:13335 ban 1h -> 201
  LIVE ?ip=198.51.100.7 -> 200 ['CAPI|crowdsecurity/ssh-bf|Ip:198.51.100.7|ban|59m59s', 'crowdsec|crowdsecurity/HTTP-probing|Ip:198.51.100.7|ban|59m59s', 'crowdsec|crowdsecurity/http-range|Range:198.51.100.0/24|ban|59m59s', 'cscli|manual a|Ip:198.51.100.7|ban|59m59s', 'lists|firehol_a+b|Ip:198.51.100.7|ban|59m59s']
  LIVE ?ip=198.51.100.7&origins=capi -> 200 []
  LIVE ?ip=198.51.100.7&origins=CAPI -> 200 ['CAPI|crowdsecurity/ssh-bf|Ip:198.51.100.7|ban|59m59s']
  LIVE ?ip=198.51.100.7&origins= -> 200 []
  LIVE ?ip=198.51.100.7&origins=CAPI,cscli -> 200 ['CAPI|crowdsecurity/ssh-bf|Ip:198.51.100.7|ban|59m59s', 'cscli|manual a|Ip:198.51.100.7|ban|59m59s']
  LIVE ?ip=198.51.100.7&origins=CAPI%2Ccscli -> 200 ['CAPI|crowdsecurity/ssh-bf|Ip:198.51.100.7|ban|59m59s', 'cscli|manual a|Ip:198.51.100.7|ban|59m59s']
  LIVE ?ip=198.51.100.7&origins=CAPI%2C%20cscli -> 200 ['CAPI|crowdsecurity/ssh-bf|Ip:198.51.100.7|ban|59m59s']
  LIVE ?ip=198.51.100.7&origins=CAPI&origins=cscli -> 200 ['CAPI|crowdsecurity/ssh-bf|Ip:198.51.100.7|ban|59m59s']
  LIVE ?ip=198.51.100.7&origins=lists:firehol_a%2Bb -> 200 []
  LIVE ?ip=198.51.100.7&origins=lists&scenarios_containing=firehol_a%2Bb -> 200 ['lists|firehol_a+b|Ip:198.51.100.7|ban|59m59s']
  LIVE ?ip=198.51.100.7&origins=lists&scenarios_containing=firehol_a+b -> 200 []
  LIVE ?ip=198.51.100.7&scenarios_containing=http -> 200 ['crowdsec|crowdsecurity/HTTP-probing|Ip:198.51.100.7|ban|59m59s', 'crowdsec|crowdsecurity/http-range|Range:198.51.100.0/24|ban|59m59s']
  LIVE ?ip=198.51.100.7&scenarios_containing=SSH%2Cprobing -> 200 ['CAPI|crowdsecurity/ssh-bf|Ip:198.51.100.7|ban|59m59s', 'crowdsec|crowdsecurity/HTTP-probing|Ip:198.51.100.7|ban|59m59s']
  LIVE ?ip=198.51.100.7&scenarios_containing=ssh%2C -> 200 ['CAPI|crowdsecurity/ssh-bf|Ip:198.51.100.7|ban|59m59s', 'crowdsec|crowdsecurity/HTTP-probing|Ip:198.51.100.7|ban|59m59s', 'crowdsec|crowdsecurity/http-range|Range:198.51.100.0/24|ban|59m59s', 'cscli|manual a|Ip:198.51.100.7|ban|59m59s', 'lists|firehol_a+b|Ip:198.51.100.7|ban|59m59s']
  LIVE ?ip=198.51.100.7&scenarios_containing= -> 200 ['CAPI|crowdsecurity/ssh-bf|Ip:198.51.100.7|ban|59m59s', 'crowdsec|crowdsecurity/HTTP-probing|Ip:198.51.100.7|ban|59m59s', 'crowdsec|crowdsecurity/http-range|Range:198.51.100.0/24|ban|59m59s', 'cscli|manual a|Ip:198.51.100.7|ban|59m59s', 'lists|firehol_a+b|Ip:198.51.100.7|ban|59m59s']
  LIVE ?ip=198.51.100.7&scenarios_containing=%25 -> 200 []
  LIVE ?ip=198.51.100.7&scenarios_containing=s_h -> 200 []
  LIVE ?ip=198.51.100.7&scenarios_not_containing=http -> 200 ['CAPI|crowdsecurity/ssh-bf|Ip:198.51.100.7|ban|59m59s', 'cscli|manual a|Ip:198.51.100.7|ban|59m59s', 'lists|firehol_a+b|Ip:198.51.100.7|ban|59m59s']
  LIVE ?ip=198.51.100.7&scenarios_not_containing=http%2CSSH -> 200 ['cscli|manual a|Ip:198.51.100.7|ban|59m59s', 'lists|firehol_a+b|Ip:198.51.100.7|ban|59m59s']
  LIVE ?ip=198.51.100.7&scenarios_not_containing=http%2C -> 200 []
  LIVE ?ip=198.51.100.7&scenarios_not_containing= -> 200 []
  LIVE ?ip=198.51.100.7&scenarios_not_containing=http%2C%20ssh -> 200 ['CAPI|crowdsecurity/ssh-bf|Ip:198.51.100.7|ban|59m59s', 'cscli|manual a|Ip:198.51.100.7|ban|59m59s', 'lists|firehol_a+b|Ip:198.51.100.7|ban|59m59s']
  LIVE ?ip=198.51.100.7&origins=crowdsec&scenarios_containing=crowdsecurity&scenarios_not_containing=range -> 200 ['crowdsec|crowdsecurity/HTTP-probing|Ip:198.51.100.7|ban|59m59s']
  LIVE ?ip=198.51.100.7&scenarios_containing=ssh&scenarios_not_containing=ssh -> 200 []
  LIVE ?scope=AS&value=13335 -> 200 ['CAPI|crowdsecurity/ssh-bf|AS:13335|ban|59m59s', 'cscli|manual a|AS:13335|ban|59m59s']
  LIVE ?scope=AS&value=13335&origins=cscli -> 200 ['cscli|manual a|AS:13335|ban|59m59s']
  LIVE ?scope=AS&value=13335&scenarios_not_containing=manual -> 200 ['CAPI|crowdsecurity/ssh-bf|AS:13335|ban|59m59s']
E. stream: encoded comma, scopes+origins+scenario
  STREAM b6 ?startup=true&scopes=ip%2Crange%2Cas&origins=cscli%2Ccrowdsec&scenarios_not_containing=control
     new=['crowdsec|crowdsecurity/HTTP-probing|Ip:198.51.100.7|ban|59m59s', 'crowdsec|crowdsecurity/http-range|Range:198.51.100.0/24|ban|59m59s', 'cscli|manual a|AS:13335|ban|59m59s', 'cscli|manual a|Ip:198.51.100.7|ban|59m59s', 'cscli|manual-short|Ip:203.0.113.1|ban|59m52s', 'cscli|manual|Ip:203.0.113.6|captcha|59m59s']
     deleted=['cscli|manual|Ip:203.0.113.4|ban|-1s']
  STREAM b7 ?startup=true&scopes=ip,range,as&origins=cscli,crowdsec&scenarios_not_containing=control
     new=['crowdsec|crowdsecurity/HTTP-probing|Ip:198.51.100.7|ban|59m59s', 'crowdsec|crowdsecurity/http-range|Range:198.51.100.0/24|ban|59m59s', 'cscli|manual a|AS:13335|ban|59m59s', 'cscli|manual a|Ip:198.51.100.7|ban|59m59s', 'cscli|manual-short|Ip:203.0.113.1|ban|59m52s', 'cscli|manual|Ip:203.0.113.6|captcha|59m59s']
     deleted=['cscli|manual|Ip:203.0.113.4|ban|-1s']
  STREAM b8 ?startup=true&scopes=ip,range&scenarios_not_containing=
     new=[]
     deleted=[]
F. new selected decision arrives while a longer filtered-out one is active
  ADD origin=CAPI scenario=crowdsecurity/ssh-bf Ip:203.0.113.8 ban 24h -> 201
  STREAM b4 ?startup=false&scopes=ip,range&origins=cscli
     new=['cscli|manual a|Ip:198.51.100.7|ban|59m27s', 'cscli|manual|Ip:203.0.113.6|captcha|59m27s']
     deleted=['cscli|manual|Ip:203.0.113.4|ban|-33s']
  ADD origin=cscli scenario=manual Ip:203.0.113.8 ban 1h -> 201
  STREAM b4 ?startup=false&scopes=ip,range&origins=cscli
     new=[]
     deleted=[]
  LIVE ?ip=203.0.113.8&origins=cscli -> 200 ['cscli|manual|Ip:203.0.113.8|ban|59m58s']
```
