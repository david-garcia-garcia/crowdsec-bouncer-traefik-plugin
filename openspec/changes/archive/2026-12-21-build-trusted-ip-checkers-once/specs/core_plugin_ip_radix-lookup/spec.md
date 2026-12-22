## ADDED Requirements

### Requirement: Each trusted list is built once per middleware instance
The plugin constructor SHALL build the trusted-IP pool of `ForwardedHeadersTrustedIPs` and of `ClientTrustedIPs` exactly once per middleware instance. Config validate SHALL return the pools it built, and the per-router bouncer SHALL use those pools; the bouncer MUST NOT build a trusted-IP pool of its own. An empty list SHALL give an empty pool that matches nothing.

#### Scenario: Validate builds each list once
- **WHEN** config validate runs with a non-empty `ForwardedHeadersTrustedIPs` and a non-empty `ClientTrustedIPs`
- **THEN** each list is built into a pool exactly once
- **AND** validate returns those two pools

#### Scenario: Bouncer reuses the validated pools
- **WHEN** the per-router bouncer is constructed with the pools validate returned
- **THEN** it checks trusted hops and trusted clients against those same pools

## MODIFIED Requirements

### Requirement: Invalid trusted CIDR fails construction
Building the trusted-IP pool SHALL fail when an entry is neither a parseable IP nor a parseable CIDR. The validation error SHALL name the config key and SHALL name the bad entry exactly once. Public config key names SHALL stay `forwardedHeadersTrustedIps` and `clientTrustedIps`.

#### Scenario: Bad CIDR at validate
- **WHEN** config validate runs with `ClientTrustedIPs` containing `192.168.1.0/33`
- **THEN** validation returns an error

#### Scenario: Error names the bad entry once
- **WHEN** config validate runs with `ForwardedHeadersTrustedIPs` containing `not-a-cidr`
- **THEN** the error names `BouncerForwardedHeadersTrustedIPs`
- **AND** the text `not-a-cidr` appears exactly once in the error
