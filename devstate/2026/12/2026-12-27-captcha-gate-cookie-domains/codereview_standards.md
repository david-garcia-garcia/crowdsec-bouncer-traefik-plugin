# Standards

1. [hard] Leave a trail — `docs/captcha.md:61` — the page says a solve on one host counts on its siblings when the secret is the same, but `validateGateValue` rejects a cookie issued with `captchaGateBindIp: false` on a host with `true`, and an IPv4 and an IPv6 address of one visitor do not match
   Fix: State that every host needs the same `captchaGateBindIp`, and that the visitor must reach the hosts from the same IP
   Status: done
   Argument: added to `docs/captcha.md` and `docs/configuration.md` in eb03d54b; the mismatch was confirmed with a throwaway test.
2. [hard] Leave a trail — `pkg/configuration/captcha_gate_cookie_domains.go:34` — the comment says no browser would return the cookie as expected for any of the four rejected forms; a leading dot does work, net/http strips it
   Fix: Say that Valid lets these forms through, and that a leading dot is rejected so that a domain has one spelling
   Status: done
   Argument: comment corrected in eb03d54b.
3. [judgement] Duplicated Code — `pkg/captcha/zzz_gate_cookie_domain_test.go:149` — the test copies every field of `ownership`, so the next captcha setting added there fails this test until the copy is updated
   Fix: Assert that the encoded payload has no `gateCookieDomains` key
   Status: skipped
   Argument: judgement; the copy proves the key of an existing configuration does not change, and tasks.md 2.1 asks for that comparison.
