# Design

## Context

See `proposal.md` (Why). `plugin.go` `New` copies the config, runs `ValidateParams`, then every leg's `Prepare`, then `Open` and `OwnershipKey`. `lapi.Prepare` already rewrites the LAPI address in `alone`.

## Goals / Non-Goals

**Goals:** a clear startup error for the missing provider; one LAPI address for both `lapiPath` spellings.

**Non-Goals:** normalising a missing leading slash (Go's URL type already adds it to the request); changing `appsecPath`.

## Decisions

- **D1. The empty provider fails in `validateCaptcha`**, before the allowlist, and `""` leaves the allowlist. `validateEnabledCaptchaSettings` runs later and drops its empty-provider branch. Rejected: adding the error in `validateEnabledCaptchaSettings`, which would leave the allowlist accepting a value the next function refuses.
- **D2. `captcha.Client.New` stores the logger first.** The early return for an empty provider stays: a caller that skips `ValidateParams` gets a client with `Valid` false.
- **D3. `lapi.Prepare` appends the slash** in the branch of the modes that call LAPI. Every reader of the path runs after it. Rejected: joining the path at the three URL builders, which leaves two identities for one address. Rejected: rewriting the config in `ValidateParams`, which only validates.

## Risks / Trade-offs

- [Risk] A config with `lapiPath: /lapi` gets a new DecisionStore identity. → That config never reached LAPI, so there is no cache to lose.
- [Trade-off] A config that sets `lapiPath: ""` explicitly reached LAPI (Go adds the leading slash) and gets the identity of `/`. With Redis, its next start writes under a new key prefix and fills it from LAPI. The default is `/`, so a config that omits the key is not affected.
