# [<img src="https://s3.vpndetection.io/vpndetection-public/brand/mark.svg" alt="VPNDetection" height="28"/>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-nodejs-better-auth) VPNDetection Better Auth Plugin

[![npm](https://img.shields.io/npm/v/vpndetection-better-auth.svg)](https://www.npmjs.com/package/vpndetection-better-auth)
[![license](https://img.shields.io/npm/l/vpndetection-better-auth.svg)](LICENSE)

Judge a sign-up by the address it comes from, inside [Better Auth](https://www.better-auth.com): refuse Tor or a VPN, or let it through and only write down what you saw. The official plugin for the [VPNDetection](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-nodejs-better-auth) API runs before Better Auth creates the user, so a refused sign-up leaves nothing in your database.

## Getting Started

```bash
npm install vpndetection-better-auth
```

It runs on Better Auth 1.7 and Node.js 22, or newer. The [console](https://app.vpndetection.io/auth/signup?utm_source=readme&utm_medium=referral&utm_campaign=sdk-nodejs-better-auth) gives you a free API key, no card needed, and that key is enough to recognize VPNs, Tor and privacy relays.

Say you run a marketplace for used bikes, and most of its fake sellers register over Tor. One condition stops those:

```ts
// auth.ts
import { betterAuth } from 'better-auth';
import { vpndetection } from 'vpndetection-better-auth';

export const auth = betterAuth({
    emailAndPassword: { enabled: true },
    plugins: [
        vpndetection({
            apiKey: process.env.VPNDETECTION_API_KEY,
            blockCondition: { isTor: true },
        }),
    ],
});
```

To see it work, sign up on your development server as somebody on a Tor node:

```bash
curl http://localhost:3000/api/auth/sign-up/email \
    -H 'Content-Type: application/json' -H 'X-Forwarded-For: 23.129.64.131' \
    -d '{"name":"Test","email":"test@example.com","password":"correct-horse-battery"}'
```

```json
{"message":"Access from this network is not allowed.","code":"VPNDETECTION_BLOCKED"}
```

The status is `403`. Match the code in your form, and tell the person what they can do about it:

```ts
const { error } = await authClient.signUp.email({ name, email, password });
if (error?.code === 'VPNDETECTION_BLOCKED') {
    showError('Sign-ups over Tor are closed. Try another connection, or write to us.');
}
```

## Tell Better Auth what stands in front of it

Better Auth only ever sees headers. The address behind a sign-up is whatever `X-Forwarded-For` says, and without that header nobody is checked at all. So have nginx or your host's load balancer write it, and tell Better Auth which addresses are yours:

```ts
betterAuth({
    advanced: {
        ipAddress: {
            trustedProxies: ['10.0.0.0/8'], // your load balancers
            // or, where Cloudflare is the only way in:
            // ipAddressHeaders: ['cf-connecting-ip'],
        },
    },
    // ...
});
```

These are Better Auth's own settings, so its rate limiter follows them as well. Name only headers your proxy writes in `ipAddressHeaders`: Better Auth can believe a later one over the chain in an earlier one, so a visitor who fills it in picks the address that is checked. If you leave them out, a header that holds a single entry is believed, and in a longer one the plugin takes the last entry, which your nearest proxy added, and mentions it once in the log. A seller on IPv6 is looked up by the full address, although Better Auth itself only stores the network it belongs to.

Two log lines mean that this is wrong in production: `could not resolve a client address`, and an address `which is not a public address`. On your own machine, where nothing writes the header, one or the other is normal. The first also comes when `disableIpTracking` is on, since Better Auth then gives the plugin no address, and every sign-up goes through unchecked. Other setups are in [the visitor's address](https://docs.vpndetection.io/get-started/visitor-address?utm_source=readme&utm_medium=referral&utm_campaign=sdk-nodejs-better-auth).

## Let a VPN in, and remember it

Plenty of honest sellers have a VPN on all day. Let them register, keep what you saw on the account, and ask for more when it matters. `onLookup` receives every answer, and Better Auth's own hook puts it on the user:

```ts
import { betterAuth } from 'better-auth';
import { vpndetection, type Lookup } from 'vpndetection-better-auth';

const seen = new WeakMap<Headers, string>();

function origin({ result }: Lookup) {
    if (!result || result.isBogon) {
        return 'unchecked'; // no answer, or a private address: judge this one later
    }
    return !result.isRelay && result.isVpn ? 'vpn' : 'open';
}

export const auth = betterAuth({
    emailAndPassword: { enabled: true },
    user: {
        additionalFields: { signedUpFrom: { type: 'string', required: false, input: false } },
    },
    databaseHooks: {
        user: {
            create: {
                before: async (user, context) => ({
                    data: { ...user, signedUpFrom: (context?.headers && seen.get(context.headers)) ?? 'unchecked' },
                }),
            },
        },
    },
    plugins: [
        vpndetection({
            apiKey: process.env.VPNDETECTION_API_KEY,
            blockCondition: { isTor: true },
            onLookup: (lookup, { headers }) => {
                if (headers) {
                    seen.set(headers, origin(lookup));
                }
            },
        }),
    ],
});
```

`input: false` keeps people from filling the field in themselves, and the new column needs a migration. Your listing form can then decide:

```ts
function firstListing(user: { signedUpFrom?: string | null, emailVerified: boolean }) {
    return user.signedUpFrom === 'vpn' && !user.emailVerified ? 'ask' : 'allow'; // ask: confirm the email first
}
```

Without a `blockCondition` nobody is refused at all, which is a good way to spend the first week.

## The other doors into your user table

Only `/sign-up/email` is checked at first. A magic link, an emailed code, an anonymous session and a social provider create users too, and each of the four passes through an endpoint under `/sign-in/`:

```ts
paths: ['/sign-up/email', '/sign-in/*'],
```

At that point nobody can tell yet whether the person is new, so this judges every sign-in as well, and a member of three years meets the condition you wrote for strangers. Keep it to `isTor` there, or decide in `onLookup`, where `request.path` says which door it was. A plugin with endpoints of its own needs them named, such as `/phone-number/verify`.

A user your own server creates with `auth.api.signUpEmail` is judged by the headers you pass along. Pass none, and no address is checked.

## Refuse more, and say who is spared

You write a condition the way an answer looks. All that it names has to hold, while a list is satisfied by any one of its entries. This refuses Tor, and VPNs on two networks that keep sending you fake sellers:

```ts
blockCondition: [{ isTor: true }, { isVpn: true, asn: { asn: [9009, 212238] } }],
```

What it can't say is "unless", because a member set to `false` is skipped. So `{ isHosting: true }` turns away more than bots, since most of the addresses that phones and offices borrow from [a privacy relay or a company gateway](https://docs.vpndetection.io/guides/relays?utm_source=readme&utm_medium=referral&utm_campaign=sdk-nodejs-better-auth) belong to hosting networks too. Put a rule like that in `onLookup`, which can refuse on its own:

```ts
import { APIError } from 'better-auth/api';

onLookup: ({ result }) => {
    if (result?.isHosting && !result.isRelay) {
        throw new APIError('FORBIDDEN', { code: 'SIGN_UP_FROM_SERVER', message: 'Turn off your VPN or proxy to register.' });
    }
},
```

`isHosting` and the proxy flags come with [a paid plan that answers them](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-nodejs-better-auth). A condition on a field your key lacks never matches, which the log mentions once.

## When no answer comes

A timeout, a refused key or a [used-up quota](https://docs.vpndetection.io/api/rate-limits?utm_source=readme&utm_medium=referral&utm_campaign=sdk-nodejs-better-auth#past-your-quota) lets the sign-up through, and Better Auth's logger gets a line naming which, at most once a minute: an error for a refused key or a used-up quota, a warning for a timeout, a server error or a rate limit. A `bad_request` isn't logged, since a visitor can cause one, except a 404: your `baseUrl` is wrong then, and it's logged as an error. The line holds no address. With no `apiKey` and no `client`, the plugin warns when it is built. `failClosed: true` turns that round and answers the same `403`. It then refuses the accounts your own server creates without headers too, since those have no address.

## Everything you can set

| Option | If you leave it out | Set it to |
| --- | --- | --- |
| `blockCondition` | everybody may register | the condition, or conditions, that refuse |
| `paths` | `['/sign-up/email']` | the endpoints to check, where a final `*` stands for the rest of a path |
| `message` | `Access from this network is not allowed.` | your own words for a refusal |
| `onLookup` | nothing is recorded | a function that gets each answer and its request, before the refusal |
| `ipSelector` | the address Better Auth finds | `headerIpSelector('CF-Connecting-IP')` or `xffIpSelector({ depth: 1 })` from this package, for the plugin alone. The first trusts its header whoever sent it, so only use it where Cloudflare is the one way in. Without a `depth`, `xffIpSelector` reads the left-most entry, which the visitor can write |
| `skip` | every request on `paths` is checked | a function that answers `true` for the ones to pass over, such as your staff's |
| `failClosed` | no answer lets people in | `true` |
| `timeoutMs` | 2.5 seconds | the longest a sign-up may be held up |
| `retries` | none | how many more attempts to make |
| `cache` | an address is remembered for an hour | `{ max, ttlMs }`, or `false` |
| `client` | the plugin builds its own | the `VPNDetection` client the rest of your app uses, to share what it remembers |
| `onMissingField` | `'warn'` | `'throw'`, to answer `500` when a condition names a field your key lacks, or `'ignore'` |
| `onWarn`, `onError` | Better Auth's logger | functions that take a log line |

A misspelled option does nothing, so look for its name in the console when your app starts.

## A field that isn't there

If your plan leaves a field out, it reads `undefined`: nobody looked, which is another thing than a `false`. The docs list [the fields of each plan](https://docs.vpndetection.io/get-started/plans-and-fields?utm_source=readme&utm_medium=referral&utm_campaign=sdk-nodejs-better-auth#a-missing-field-is-not-false).

## Other Libraries

There are official VPNDetection client libraries available for many languages including PHP, Python, Go, Java, Ruby, and many popular frameworks such as Express, Next.js, Django, Rails, and Laravel. See our GitHub at https://github.com/vpndetection-io for more.

## About VPNDetection

VPN Detection API: Accurate anonymity detection identifying VPNs, residential proxies, hosting servers, Tor nodes, CDNs, relays and more.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.vpndetection.io/vpndetection-public/brand/logo-dark.svg"><img src="https://s3.vpndetection.io/vpndetection-public/brand/logo.svg" alt="VPNDetection" height="40"/></picture>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-nodejs-better-auth)

## License

This project is licensed under the [MIT License](LICENSE).
