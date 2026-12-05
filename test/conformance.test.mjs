// The shared conformance corpus, asserted through a real Better Auth sign-up rather than against the core
// directly. The core has its own suite in the client SDK; what this adds is proof that the plugin wires it up:
// that a matching condition refuses the sign-up and a plan gap surfaces.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { betterAuth } from 'better-auth';
import { memoryAdapter } from 'better-auth/adapters/memory';
import { VPNDetection } from 'vpndetection';

import { vpndetection } from '../dist/index.js';

const data = JSON.parse(readFileSync(new URL('../testdata/testdata.json', import.meta.url), 'utf8'));
const BASE_URL = 'http://localhost:3000';

// The corpus speaks the wire's names so every language can read it. Only the top-level members are renamed,
// exactly as a response is: the detail objects keep their wire keys in this SDK too.
const MEMBER = {
    is_vpn: 'isVpn', is_hosting: 'isHosting', is_relay: 'isRelay', is_tor: 'isTor',
    is_cdn: 'isCdn', is_resproxy: 'isResproxy', is_dcproxy: 'isDcproxy', is_mobproxy: 'isMobproxy',
    is_pubproxy: 'isPubproxy', is_ispproxy: 'isIspproxy',
};

function toIdiom(condition) {
    if (Array.isArray(condition)) {
        return condition.map(toIdiom);
    }
    return Object.fromEntries(Object.entries(condition).map(([k, v]) => [MEMBER[k] ?? k, v]));
}

function clientAnswering(body, status = 200, headers = {}) {
    return new VPNDetection({
        cache: false,
        retries: 0,
        apiKey: 'key',
        fetch: async () => new Response(JSON.stringify(body ?? {}), {
            status: status, headers: { 'content-type': 'application/json', ...headers },
        }),
    });
}

// A sign-up function for one Better Auth instance with the plugin built from `options`, and what its
// `onLookup` saw.
function signUps(options) {
    const lookups = [];
    const auth = betterAuth({
        baseURL: BASE_URL,
        secret: 'a-test-secret-that-is-at-least-32-characters-long',
        database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
        emailAndPassword: { enabled: true },
        logger: { disabled: true },
        plugins: [vpndetection({
            ...options,
            onLookup: (lookup) => {
                lookups.push(lookup);
            },
        })],
    });
    let n = 0;
    const signUp = async () => {
        n += 1;
        const res = await auth.handler(new Request(`${BASE_URL}/api/auth/sign-up/email`, {
            method: 'POST',
            headers: { 'content-type': 'application/json', origin: BASE_URL },
            body: JSON.stringify({ email: `c${n}@example.com`, password: 'correct-horse-battery', name: 'C' }),
        }));
        return res.status;
    };
    return { signUp: signUp, lookups: lookups };
}

for (const c of data.middleware.conditions) {
    test(`corpus: ${c.name}`, async () => {
        const ip = c.bogon ?? c.body.ip;
        const warnings = [];
        const { signUp, lookups } = signUps({
            client: clientAnswering(c.body),
            ipSelector: () => ip,
            blockCondition: toIdiom(c.condition),
            onWarn: (m) => warnings.push(m),
        });
        const status = await signUp();

        assert.equal(status, c.expect.blocked ? 403 : 200, c.why);
        // A status alone passes with the plugin removed: the answer it looked up is the proof.
        assert.equal(lookups.length, 1, c.why);
        const lookup = lookups[0];
        assert.equal(lookup.ip, ip, c.why);
        assert.equal(lookup.blocked, c.expect.blocked, c.why);
        if (!c.expect.blocked) {
            assert.equal(lookup.result?.ip, ip, c.why);
            // A bogon is answered locally with every flag false; a served answer reads is_vpn as sent, absent when not.
            assert.equal(lookup.result.isVpn, c.bogon === undefined ? c.body.is_vpn : false, c.why);
        }
        const missing = c.expect.missing.map((m) => MEMBER[m] ?? m);
        const reported = warnings.filter((w) => w.includes('does not include'));
        assert.equal(reported.length, missing.length === 0 ? 0 : 1, c.why);
        for (const member of missing) {
            assert.match(reported[0], new RegExp(member), c.why);
        }
    });
}

for (const c of data.middleware.invalidConditions) {
    test(`corpus: refuses ${c.name}`, () => {
        assert.throws(
            () => vpndetection({ blockCondition: toIdiom(c.condition) }),
            /constrains nothing/,
            c.why,
        );
    });
}

// A capped lookup is a failed one: nothing is attached but the error and no condition is evaluated, so it
// passes (failClosed refuses it), and it is logged at error level, naming quota_exceeded, once a minute.
test('corpus: a capped lookup is a failed lookup', async () => {
    const c = data.middleware.capped;
    const logs = [];
    const warnings = [];
    const open = signUps({
        client: clientAnswering(c.body), ipSelector: () => c.body.ip, blockCondition: toIdiom(c.condition),
        onError: (m) => logs.push(m), onWarn: (m) => warnings.push(m),
    });
    for (let i = 0; i < 4; i++) {
        assert.equal(await open.signUp() === 200, c.expect.failOpen.passes, c.why);
    }
    assert.equal(open.lookups.length, 4);
    for (const lookup of open.lookups) {
        assert.equal(lookup.result !== undefined, c.expect.failOpen.attached, c.why);
        assert.equal(lookup.error?.kind, 'quota_exceeded', c.why);
        assert.equal(lookup.blocked, false, c.why);
    }
    assert.equal(logs.length, 1, `one log a minute, not one per request: ${logs.join('; ')}`);
    assert.match(logs[0], new RegExp(c.expect.log.names), c.why);
    assert.deepEqual(warnings, [], 'no condition was evaluated, so no plan gap is reported');

    const closed = signUps({
        client: clientAnswering(c.body), ipSelector: () => c.body.ip, blockCondition: toIdiom(c.condition),
        failClosed: true, onError: () => {},
    });
    assert.equal(await closed.signUp() === 200, c.expect.failClosed.passes, c.why);
});

// A key past its quota is refused with a 429 quota_exceeded, with no Retry-After and no answer (the corpus's
// `quotaSpent`). It is a failed lookup like the capped one, so the sign-up passes (failClosed refuses it), and it
// is logged at error level, naming quota_exceeded, once a minute however many sign-ups it fails: the core logs
// it, and the plugin adds no line of its own per sign-up.
test('corpus: a spent quota is a failed lookup, logged once a minute', async () => {
    const c = data.middleware.quotaSpent;
    const ip = '45.83.91.1';
    const logs = [];
    const warnings = [];
    const open = signUps({
        client: clientAnswering(c.body, c.status, c.headers), ipSelector: () => ip,
        blockCondition: toIdiom(c.condition), onError: (m) => logs.push(m), onWarn: (m) => warnings.push(m),
    });
    for (let i = 0; i < 4; i++) {
        assert.equal(await open.signUp() === 200, c.expect.failOpen.passes, c.why);
    }
    for (const lookup of open.lookups) {
        assert.equal(lookup.result !== undefined, c.expect.failOpen.attached, c.why);
        assert.equal(lookup.error?.kind, 'quota_exceeded', c.why);
        assert.equal(lookup.error?.status, 429, c.why);
        assert.equal(lookup.blocked, false, c.why);
    }
    assert.equal(logs.length, 1, `one log a minute, not one per sign-up: ${logs.join('; ')}`);
    assert.match(logs[0], new RegExp(c.expect.log.names), c.why);
    assert.deepEqual(warnings, [], 'no condition was evaluated, so no plan gap is reported');

    const closed = signUps({
        client: clientAnswering(c.body, c.status, c.headers), ipSelector: () => ip,
        blockCondition: toIdiom(c.condition), failClosed: true, onError: () => {},
    });
    assert.equal(await closed.signUp() === 200, c.expect.failClosed.passes, c.why);
});

test('the corpus is the one emitted for this repo', () => {
    assert.ok(data.middleware.conditions.length > 0, 'no middleware corpus - run emit.mjs');
    assert.ok(data.isBogon.length > 0, 'no bogon corpus - run emit.mjs');
});
