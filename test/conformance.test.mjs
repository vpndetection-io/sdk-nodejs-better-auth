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
    const signUp = async (headers = {}) => {
        n += 1;
        const res = await auth.handler(new Request(`${BASE_URL}/api/auth/sign-up/email`, {
            method: 'POST',
            headers: { 'content-type': 'application/json', origin: BASE_URL, ...headers },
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

// A lookup that fails lets the sign-up through, so a refused key or an outage is said, once a minute, and never
// with a word of the answer or of the request.
const FAILED = data.middleware.failedLookups;
const VISITOR = '146.70.116.130';

for (const c of FAILED.cases) {
    test(`corpus: a failed lookup, ${c.name}`, async () => {
        for (const failClosed of [false, true]) {
            const said = { warn: [], error: [] };
            const { signUp, lookups } = signUps({
                client: clientAnswering(c.body, c.status, c.headers),
                ipSelector: () => VISITOR,
                blockCondition: toIdiom(FAILED.condition),
                failClosed: failClosed,
                onWarn: (m) => said.warn.push(m),
                onError: (m) => said.error.push(m),
            });
            const passes = failClosed ? FAILED.expect.failClosed.passes : FAILED.expect.failOpen.passes;
            for (let i = 0; i < 3; i++) {
                assert.equal(await signUp({ 'user-agent': 'visitor-marker' }), passes ? 200 : 403, FAILED.why);
            }
            for (const lookup of lookups) {
                assert.equal(lookup.result !== undefined, FAILED.expect.failOpen.attached, FAILED.why);
                assert.equal(lookup.error.kind, c.log?.names ?? 'bad_request', FAILED.why);
            }
            const found = [...said.warn, ...said.error];
            if (c.log === null) {
                assert.deepEqual(found, [], FAILED.why);
                continue;
            }
            assert.equal(said[c.log.level].length, 1, `${FAILED.why} ${found.join(' | ')}`);
            assert.equal(found.length, 1, found.join(' | '));
            assert.ok(found[0].includes(c.log.names), found[0]);
            assert.ok(found[0].includes(failClosed ? 'refused' : 'let through'), found[0]);
            for (const text of [c.body.error, c.body.rc, VISITOR, 'visitor-marker']) {
                assert.ok(text === undefined || !found[0].includes(text), `${found[0]} holds ${text}`);
            }
        }
    });
}

test('corpus: no API key is warned of once, when the plugin is created', () => {
    const { keys, warnings, names, why } = data.middleware.noKey;
    for (const key of keys) {
        const warned = [];
        vpndetection({ apiKey: key, onWarn: (m) => warned.push(m) });
        assert.equal(warned.length, warnings, `${why} (${JSON.stringify(key)})`);
        assert.ok(warned[0].includes(names), warned[0]);
    }
    const warned = [];
    vpndetection({ client: new VPNDetection(), onWarn: (m) => warned.push(m) });
    assert.deepEqual(warned, [], why);
});

const LONG = data.middleware.longAgent;

for (const agent of LONG.agents) {
    test(`corpus: a long agent repeating ${JSON.stringify(agent.repeat)} is cut`, async () => {
        const full = agent.prefix + agent.repeat.repeat(agent.times);
        // A request carries bytes, and a header reads one character a byte, as a Node server hands it over.
        const header = Buffer.from(full, 'utf8').toString('latin1');
        const body = data.lookup.find((c) => c.name === 'free-key-full-answer').body;
        const sent = [];
        const client = new VPNDetection({
            cache: false,
            retries: 0,
            fetch: async (input) => {
                sent.push(new URL(typeof input === 'string' ? input : input.url).searchParams.get('user_agent'));
                return new Response(JSON.stringify({ ...body, ip: LONG.ip, is_vpn: true }), {
                    status: 200, headers: { 'content-type': 'application/json' },
                });
            },
        });
        const { signUp } = signUps({
            client: client, ipSelector: () => LONG.ip, blockCondition: toIdiom(LONG.condition), allowBots: true,
            onWarn: () => {},
        });

        assert.equal(await signUp({ 'user-agent': header }), LONG.expect.blocked ? 403 : 200, LONG.why);
        assert.equal(sent.length, LONG.expect.requests, LONG.why);
        const bytes = Buffer.byteLength(sent[0]);
        // Where the header is the corpus's own text, the corpus's count; where it carries its bytes, no more
        // than the same bound.
        if (header === full) {
            assert.equal(bytes, agent.sentBytes, LONG.why);
        } else {
            assert.ok(bytes <= 1024 && bytes > 1020, `${bytes} bytes sent`);
        }
        assert.ok(header.startsWith(sent[0]), LONG.why);
    });
}
