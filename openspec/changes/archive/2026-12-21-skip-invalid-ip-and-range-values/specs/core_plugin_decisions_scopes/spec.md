## MODIFIED Requirements

### Requirement: Range decisions match by CIDR containment
When a decision scope is `Range` (any case), the bouncer SHALL treat `value` as a CIDR and remediate a request whose client IP is inside that network. A parseable bare IP SHALL be stored as that host `/32` (IPv4) or `/128` (IPv6) on range-index upsert and remove so write and delete pair. A Range upsert whose value, after that host mapping, does not parse as a CIDR SHALL NOT be written to `range-index`; stream ingest SHALL log it at TRACE and MUST NOT count it as applied. Membership rebuild SHALL use `ParseCIDR` only; a leftover bare-IP index line SHALL be skipped. Range membership SHALL be stored on one shared Store key `range-index` as `cidr=kind` lines, with origin on the following newline line when present, so Redis replicas that only read can still match. When several containing CIDRs hit, `ban` SHALL win over `captcha`. In stream and alone modes, the request path SHALL match Range from Store membership rebuilt from that blob and MUST NOT read `range-index` on the request. live and none SHALL keep skipping `range-index` and expand Range via LAPI `?ip=`.

#### Scenario: Stream Range contains the client
- **WHEN** stream or alone mode has a Range ban `10.0.0.0/8` and the client IP is `10.1.2.3`
- **THEN** the request is forbidden

#### Scenario: Redis replica that did not poll still matches Range
- **WHEN** Redis holds a Range ban `10.0.0.0/8` on `range-index` and this instance did not apply that stream payload
- **THEN** a request from `10.1.2.3` is forbidden after this instance hydrates from the blob

#### Scenario: Leftover bare Range line does not remediate
- **WHEN** `range-index` holds `192.0.2.1=t` and the client IP is `192.0.2.1`
- **THEN** the request is allowed

#### Scenario: Range value that is not a CIDR is skipped
- **WHEN** a stream poll carries a Range ban whose value is `not-a-cidr`
- **THEN** `range-index` does not gain a line for it and the poll does not count it as a new decision

### Requirement: Ip decisions key on the canonical address
An `Ip` decision SHALL be cached and looked up under one canonical spelling of the address. The store path SHALL key a decision value that is a `/32` or `/128` CIDR on the host address; a value that parses as a bare address SHALL key on `net.IP.String()` of that address, which collapses expanded, upper-case, and IPv4-mapped spellings. A value that is neither a bare address nor a `/32` or `/128` host CIDR SHALL NOT be stored and SHALL NOT delete any slot or the `range-index` blob, on every ingest path (stream New and Deleted, alone-mode CAPI and blocklists, live/none memo); stream ingest SHALL log the skip at TRACE and MUST NOT count it as applied. After `GetRemoteIP` yields a parsed address, `clientRequest.remoteIP` SHALL be that address's `net.IP.String()` and the request path SHALL look up the Ip slot under that string. It MUST NOT re-parse the client address and MUST NOT use a second request-path key helper. Until that parse succeeds, `remoteIP` SHALL stay the raw extracted text so extract-fail and unparseable-address remediations can log it. Live-mode memo SHALL write under that same canonical `remoteIP` and MUST NOT re-derive a key from the raw header. Captcha gate bind SHALL compare that same canonical `remoteIP`. The store side and the request side MUST NOT be changed independently: a canonical read against a verbatim write is a permanent cache miss. Non-IP scopes MUST NOT be pushed through address parsing.

#### Scenario: Bare IP ban still works
- **WHEN** an Ip ban exists for the client IP
- **THEN** the request is forbidden

#### Scenario: Expanded IPv6 decision matches a compressed request
- **WHEN** the stream stored an Ip ban whose value is `2001:0db8:0000:0000:0000:0000:0000:0001` and the request address is `2001:db8::1`
- **THEN** the request is forbidden

#### Scenario: Upper-case IPv6 decision matches a lower-case request
- **WHEN** the stream stored an Ip ban whose value is `2001:DB8::1` and the request address is `2001:db8::1`
- **THEN** the request is forbidden

#### Scenario: IPv4-mapped and dotted forms share one slot
- **WHEN** the stream stored an Ip ban whose value is `::ffff:192.0.2.4` and the request address is `192.0.2.4`, or the reverse
- **THEN** the request is forbidden

#### Scenario: Live-mode memo still hits on a repeated request
- **WHEN** live mode answers a request from an address spelled `2001:DB8::1` and four more requests arrive from that same address inside the live-cache TTL
- **THEN** LAPI is queried once, not once per request

#### Scenario: Country value is not an address
- **WHEN** a Country decision carries the value `fr`
- **THEN** it is keyed as the normalized header scope `country:FR` and is not parsed as an address

#### Scenario: Ip value range-index leaves the Range index alone
- **WHEN** `range-index` holds a Range ban `10.0.0.0/8` and an Ip decision whose value is `range-index` is stored and then deleted, on memory or on Redis
- **THEN** `range-index` still holds `10.0.0.0/8` and a request from `10.1.2.3` is still forbidden

#### Scenario: Ip value that names a header-scope slot does not overwrite it
- **WHEN** a Country ban `FR` is stored and then an Ip captcha whose value is `country:FR` arrives
- **THEN** a request with Country `FR` is still banned

#### Scenario: Ip value that is not an address is skipped at stream ingest
- **WHEN** a stream poll carries an Ip decision whose value is `not-an-address` or `10.0.0.0/8`
- **THEN** nothing is stored, the poll does not count it, and a TRACE record names the scope and value

#### Scenario: Real CrowdSec Ip ban matches a different request spelling in none mode
- **WHEN** a live LAPI holds an Ip ban whose value is an expanded IPv6, an upper-case IPv6, or an IPv4-mapped address, and Traefik is hit in none mode with a different spelling of that same address on the forwarded header
- **THEN** the request is forbidden

#### Scenario: Real CrowdSec Ip ban matches a different request spelling in stream mode
- **WHEN** a live LAPI holds an Ip ban whose value is an expanded IPv6, an upper-case IPv6, or an IPv4-mapped address, and Traefik is hit in stream mode with a different spelling of that same address on the forwarded header
- **THEN** the request is forbidden after the stream poll applies the decision

#### Scenario: Captcha gate bind uses the canonical remoteIP
- **WHEN** captcha grace is bound to the client address and a later request arrives with a different spelling of the same address
- **THEN** the gate cookie still matches

#### Scenario: Unparseable address keeps the raw remoteIP
- **WHEN** `GetRemoteIP` returns raw header text and a nil parsed address
- **THEN** the request is remediating as an unparseable-address failure and the raw text is what the failure log shows
