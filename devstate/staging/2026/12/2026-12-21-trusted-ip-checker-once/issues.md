# Issues

- [ ] note large  `knowledge/debt/2026-12-21-iplookup-trie-build-under-yaegi.md`
  Why: building the `iplookup` trie under yaegi is about 10.7x upstream's slice; the fix belongs in `traefik-middleware-utilities`, which this ticket does not change.
- [ ] note medium  `knowledge/debt/2026-12-21-cross-router-trusted-ip-checker-cache.md`
  Why: routers with the same trusted list still build it once each; upstream #441 caches by list content (16 lists), out of scope by owner decision.
