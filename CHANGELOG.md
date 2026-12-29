# Changelog

What each release changed for you, newest first. Each line is a commit's summary, linked to its full description and diff.

## 1.0.11 - 2026-12-29

### Fixes

- Require vpndetection 6.5.1: an address written with its port is checked, an async skip is obeyed, a base URL with an @ past its host is refused, and allowBots knows three more crawlers ([`6363f84`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/6363f8470a4e2dec9621a695e4528e7e984a992b))

## 1.0.10 - 2026-12-28

### Features

- Require vpndetection 6.5.0: a proxy says how it matched, a rejecting onWarn or onError no longer ends the process, and allowBots knows five more crawlers ([`45aeb1b`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/45aeb1b3582912d536426d225b12a1de1451b273))

### Fixes

- An onWarn whose promise rejects no longer ends the process ([`ff8e670`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/ff8e670d59fa4e749b9bb3037bde443d34d24ad7))
- Check a forwarded address that carries its port instead of passing it ([`635cfa0`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/635cfa0ca66589a2ebb91585564ffb76e1d54eaf))
- Check a forwarded address with a port wherever it stands in the chain ([`2b89691`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/2b89691c3fd46d109ee807194312a765380cc3a7))

## 1.0.9 - 2026-12-27

### Fixes

- Require vpndetection 6.4.2: recognize 4 more crawlers, expire cached answers on Workers, log a wrong base URL, and refuse a base URL with a login ([`88120d7`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/88120d75f1708cefd90e8beef25dcfae276ef215))

## 1.0.8 - 2026-12-26

### Fixes

- Require vpndetection 6.4.1: recognize 8 more crawlers, and refuse an unreadable userAgents key or null database metadata ([`f1932f9`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/f1932f9ee725f7ff3927231575ff7a441e214996))

## 1.0.7 - 2026-12-25

### Features

- Require vpndetection 6.4.0: an empty condition entry is refused, text that is no address is never looked up, and a withheld crawler agent is said ([`14df35c`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/14df35cbe46bafc999e9b6539ec3432ad0d9cd56))

## 1.0.6 - 2026-12-24

### Features

- Require vpndetection 6.3.0: long User-Agents are cut, and Node resolution finds the types ([`2eda275`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/2eda275d58f7d1fce8e3043ca2ce845c3f696867))

### Fixes

- Say when the plugin is built with no API key ([`79ff1e3`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/79ff1e3841b9bcf4f4342a7a380573b5e396d15a))
- Leave a visitor's text out of the log of a failed lookup ([`096944c`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/096944c2f546762ab0848264cfb385be08efc1bd))
- Keep an onWarn that throws from stopping the app or a sign-up ([`c81dabf`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/c81dabf369431233b391c4d4367b5fc6af73442f))

## 1.0.5 - 2026-12-23

### Fixes

- Require vpndetection 6.2.3: its requests work under Deno ([`02f01e5`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/02f01e51e017466ea884793178bc98f606ce02f0))

## 1.0.4 - 2026-12-22

### Fixes

- Require vpndetection 6.2.2: non-public client addresses warn once ([`72e9371`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/72e93715af6e57b5d6f468eafb6a3f9163f9efdd))

## 1.0.3 - 2026-12-19

### Fixes

- Require vpndetection 6.2.1: a bound with no number is refused at build ([`5e665b1`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/5e665b1e47f759dbdbac23f105a77cdbce1e5ce1))

## 1.0.2 - 2026-12-10

### Features

- Warn at build of an option it does not read, on vpndetection 6.2.0 ([`4dd8bcc`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/4dd8bcc1c61becad79a083027d0b91cadfcc1051))

## 1.0.1 - 2026-12-06

### Fixes

- Check a sign-up behind a forwarded chain and from IPv6 at the visitor's own address: an `X-Forwarded-For` the visitor sent no longer skips the check behind an appending proxy, and an IPv6 visitor is no longer looked up as their /64 ([`15d4f72`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/15d4f7212ff9856ca78c92966989ad70905cf169))

## 1.0.0 - 2026-12-06

### Features

- Check each email sign-up against VPNDetection before Better Auth writes the user, and refuse what `blockCondition` matches with a 403 and the code `VPNDETECTION_BLOCKED` ([`8cae81a`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/8cae81ad34d1da87f9927dd69fde59c5b25e0e16))
- Choose the Better Auth paths it checks with `paths`, `/sign-up/email` by default, a trailing `*` matching every path that starts with it ([`8cae81a`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/8cae81ad34d1da87f9927dd69fde59c5b25e0e16))
- Read the client address Better Auth itself resolves, as its rate limiter does, or your own with `ipSelector`, `headerIpSelector` and `xffIpSelector` ([`8cae81a`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/8cae81ad34d1da87f9927dd69fde59c5b25e0e16))
- Fail open on any failed lookup, logged through Better Auth's logger, unless `failClosed` is set, with a 2.5-second bound and each answer cached per address ([`8cae81a`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/8cae81ad34d1da87f9927dd69fde59c5b25e0e16))
- Require vpndetection 6.1.0: ISP proxies, and a spent quota logged once a minute ([`d5cf240`](https://github.com/vpndetection-io/sdk-nodejs-better-auth/commit/d5cf240e20f006d2328c2684890eaad2f895c5da))
