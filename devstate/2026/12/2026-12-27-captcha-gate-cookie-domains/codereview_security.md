# Security

1. [judgement] Client-controlled trust — `docs/captcha.md:64` — with `captchaGateBindIp: false` a subdomain that is not behind the plugin receives a cookie it can reuse from any IP; the page names only the client IP disclosure
   Fix: State it next to the advice to list a domain only when all its subdomains are trusted
   Status: done
   Argument: one clause added in eb03d54b; the setting is opt-in and the default binds the IP.
