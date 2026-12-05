// The published package, in a real Better Auth instance, against staging.
//
// The unit suite stubs the transport, so it proves the wiring and nothing about the artifact a stranger
// installs: a `files` list shipping no `dist`, an export map a consumer cannot resolve, or a release that never
// landed all pass it. It also cannot prove that the API key reaches the wire, because a stub answers the same
// either way.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { betterAuth } from 'better-auth';
import { memoryAdapter } from 'better-auth/adapters/memory';
import { vpndetection } from 'vpndetection-better-auth';

import { MAX_RUNG, RUNGS, keyFor, skipFor } from '../lib/tiers.mjs';

const BASE_URL = 'https://api-staging.vpndetection.io';
const APP_URL = 'http://localhost:3000';

// A known VPN address on staging, which serves real data. Sent as the client address through a selector
// rather than through Better Auth's own header handling, so the test is about the lookup.
const VPN_IP = '45.83.91.1';

// A sign-up function for one Better Auth instance with the plugin built from `options`, answering the status
// and what `onLookup` saw.
function signUps(options) {
    const lookups = [];
    const auth = betterAuth({
        baseURL: APP_URL,
        secret: 'a-test-secret-that-is-at-least-32-characters-long',
        database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
        emailAndPassword: { enabled: true },
        logger: { disabled: true },
        plugins: [vpndetection({
            baseUrl: BASE_URL,
            ipSelector: () => VPN_IP,
            ...options,
            onLookup: (lookup) => {
                lookups.push(lookup);
            },
        })],
    });
    let n = 0;
    return async () => {
        n += 1;
        const res = await auth.handler(new Request(`${APP_URL}/api/auth/sign-up/email`, {
            method: 'POST',
            headers: { 'content-type': 'application/json', origin: APP_URL },
            body: JSON.stringify({ email: `i${n}@example.com`, password: 'correct-horse-battery', name: 'I' }),
        }));
        const lookup = lookups.at(-1);
        return {
            status: res.status,
            ip: lookup?.ip ?? null,
            error: lookup?.error?.kind ?? null,
            members: Object.keys(lookup?.result?.raw ?? {}).sort(),
        };
    };
}

for (const rung of RUNGS) {
    test(`${rung.tier}: the plugin looks up a sign-up`, { skip: skipFor(rung) }, async () => {
        const res = await signUps({ apiKey: keyFor(rung) || undefined })();
        assert.equal(res.status, 200, 'with no condition the plugin must never refuse a sign-up');
        // A free key past its organization's quota is a failed lookup: the client raised quota_exceeded, so the
        // sign-up passed with no answer.
        if (rung.tier === 'free' && res.error === 'quota_exceeded') {
            assert.deepEqual(res.members, [], 'a spent quota attaches no answer');
            return;
        }
        assert.equal(res.error, null, `lookup failed: ${res.error}`);
        assert.equal(res.ip, VPN_IP);
        assert.ok(res.members.includes('is_tor'), 'every answer carries is_tor');
    });
}

test('the key reaches the wire', { skip: skipFor(MAX_RUNG) }, async () => {
    const paid = (await signUps({ apiKey: keyFor(MAX_RUNG) })()).members;
    const anonymous = (await signUps({ apiKey: undefined })()).members;

    // Not a field COUNT, which a pricing change would turn red: the max tier serving no more than an anonymous
    // caller is what a dropped key looks like.
    assert.ok(
        paid.length > anonymous.length,
        `max served ${paid.join(',')} and unauthenticated served ${anonymous.join(',')},`
        + ' so the key did not reach the request',
    );
    for (const member of anonymous) {
        assert.ok(paid.includes(member), `max is missing ${member}, which unauthenticated served`);
    }
});

test('a condition refuses a real answer', { skip: skipFor(MAX_RUNG) }, async () => {
    const res = await signUps({ apiKey: keyFor(MAX_RUNG), blockCondition: { isVpn: true } })();
    assert.equal(res.status, 403);
});

test('a clean address is not refused', { skip: skipFor(MAX_RUNG) }, async () => {
    const res = await signUps({
        apiKey: keyFor(MAX_RUNG),
        ipSelector: () => '1.1.1.1',
        blockCondition: { isVpn: true },
    })();
    assert.equal(res.status, 200);
});

test('an unreachable API fails open', async () => {
    // A reserved-for-documentation host that resolves to nothing routable, so this exercises a transport
    // failure rather than an error response.
    const res = await signUps({
        baseUrl: 'https://api.invalid.vpndetection.example',
        blockCondition: { isVpn: true },
        timeoutMs: 2000,
    })();
    assert.equal(res.status, 200, 'an outage of ours must not take the customer down');
    assert.ok(res.error !== null, 'and the reason must be on the lookup');
});
