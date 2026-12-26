# Design

## Where the wait is

`lapi.Open` waits after `reclaim.OpenWithHooks` returned the Client and before `plugin.New` publishes the instance name. No reclaim slot is busy during the wait, and on a reload the previous connection stays published for the routes that still run.

## What ends it

One object per Client holds a `sync.WaitGroup`, a deadline timer and a mutex. Three things end it: the first successful poll, the deadline, and `Close`. Only the first counts. The health flag is written under that mutex by both the success and the deadline, so a deadline that fires as the sync succeeds cannot leave a synced stream unhealthy until the next poll.

`pkg/lapi` has no `select` (Yaegi v1 shares its cases across goroutines), so the wait is a `WaitGroup`, not a channel race.

## Limit per connection

Traefik calls the constructor once per router. The deadline starts when the Client is created, and later calls for the same Client wait for what is left of it. The setting is not on the ownership key: it only acts while a connection opens.

## Reloads

Traefik cancels the constructor context of the previous configuration before it builds the next one (`RouterFactory.CreateRouters`, v3.8.3). The previous Clients sleep at once and close after `reclaimGraceSeconds`. A wait that outlasts the grace closes connections the previous routes still use, which with Redis turns into `bouncerLapiRedisFailureAction`. The Client logs a WARN and the how-to tells the operator to keep the wait below the grace. Skipping the wait on reloads was rejected: a changed `lapiHost` would again serve routes without decisions.

## Retries

The poll timer asks for the delay after each failure instead of holding a fixed one: 1 second while the wait is open, the normal delay after it.

## alone

With a wait, the constructor does not log in to CAPI itself; the first poll does, so the login counts against the limit.
