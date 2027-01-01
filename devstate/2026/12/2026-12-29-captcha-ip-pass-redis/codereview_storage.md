# Storage

## Stored data model
- **New store**, Redis (`captchaRedisHost`, only with `captchaGateMode: ip`): key `captcha:pass:<captchaProvider>:<hash of the site key>:<client IP>`. Its value is the Unix time of the solve; it expires after `captchaGracePeriodSeconds`. One entry per address that solved the captcha, written on each solve. No migration is needed: the entries are created on write, and the previous version does not read them.
