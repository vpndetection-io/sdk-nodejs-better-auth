// The plugin inside a real Better Auth instance on the memory adapter, driven through `auth.handler` as an
// HTTP request and through `auth.api` as a server-side call.

import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { afterEach, test } from 'node:test';

import { betterAuth } from 'better-auth';
import { APIError } from 'better-auth/api';
import { memoryAdapter } from 'better-auth/adapters/memory';
import { VPNDetection } from 'vpndetection';

import { BLOCKED_CODE, headerIpSelector, vpndetection } from '../dist/index.js';

const PUBLIC_IP = '45.83.91.1';
const PROXY_IP = '203.0.113.7';
const BASE_URL = 'http://localhost:3000';
const require = createRequire(import.meta.url);
const VERSION = require('../package.json').version;
const BASE_VERSION = require('vpndetection/package.json').version;
const realFetch = globalThis.fetch;

afterEach(() => {
    globalThis.fetch = realFetch;
});

// A client whose every answer is `body`, or whatever `answer` returns, recording the addresses it was asked.
function stubClient(body = { is_vpn: true, vpn: { provider: 'nordvpn' } }, answer = undefined) {
    const asked = [];
    const client = new VPNDetection({
        cache: false,
        retries: 0,
        fetch: async (input) => {
            const url = new URL(typeof input === 'string' ? input : input.url);
            const ip = decodeURIComponent(url.pathname.slice(1));
            asked.push(ip);
            if (answer !== undefined) {
                return answer(ip);
            }
            return new Response(JSON.stringify({ ip: ip, ...body }), {
                status: 200, headers: { 'content-type': 'application/json' },
            });
        },
    });
    return { client: client, asked: asked };
}

function makeAuth(plugin, advanced = {}) {
    const db = { user: [], session: [], account: [], verification: [] };
    const logs = [];
    const auth = betterAuth({
        baseURL: BASE_URL,
        secret: 'a-test-secret-that-is-at-least-32-characters-long',
        database: memoryAdapter(db),
        emailAndPassword: { enabled: true },
        advanced: advanced,
        logger: {
            log: (level, message) => {
                logs.push({ level: level, message: message });
            },
        },
        plugins: [plugin],
    });
    return { auth: auth, db: db, logs: logs };
}

let n = 0;
async function signUp(auth, headers = { 'x-forwarded-for': PUBLIC_IP }) {
    n += 1;
    const res = await auth.handler(new Request(`${BASE_URL}/api/auth/sign-up/email`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: BASE_URL, ...headers },
        body: JSON.stringify({ email: `user${n}@example.com`, password: 'correct-horse-battery', name: 'User' }),
    }));
    return { status: res.status, body: await res.json().catch(() => null) };
}

async function signIn(auth, headers = { 'x-forwarded-for': PUBLIC_IP }) {
    const res = await auth.handler(new Request(`${BASE_URL}/api/auth/sign-in/email`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: BASE_URL, ...headers },
        body: JSON.stringify({ email: 'nobody@example.com', password: 'correct-horse-battery' }),
    }));
    return { status: res.status };
}

test('a VPN sign-up is refused with 403 and its code, and no user is made', async () => {
    const { client, asked } = stubClient();
    const { auth, db } = makeAuth(vpndetection({ client: client, blockCondition: { isVpn: true } }));
    const res = await signUp(auth);
    assert.equal(res.status, 403);
    assert.equal(res.body.code, BLOCKED_CODE);
    assert.equal(res.body.message, 'Access from this network is not allowed.');
    assert.deepEqual(asked, [PUBLIC_IP]);
    assert.equal(db.user.length, 0);
});

test('a clean sign-up goes through and makes the user', async () => {
    const { client, asked } = stubClient({ is_vpn: false });
    const { auth, db } = makeAuth(vpndetection({ client: client, blockCondition: { isVpn: true } }));
    const res = await signUp(auth);
    assert.equal(res.status, 200);
    assert.deepEqual(asked, [PUBLIC_IP]);
    assert.equal(db.user.length, 1);
});

test('the message is yours to set', async () => {
    const { client } = stubClient();
    const { auth } = makeAuth(vpndetection({
        client: client, blockCondition: { isVpn: true }, message: 'Turn off your VPN to sign up.',
    }));
    const res = await signUp(auth);
    assert.equal(res.status, 403);
    assert.equal(res.body.message, 'Turn off your VPN to sign up.');
});

test('without a blockCondition nobody is refused, and onLookup sees each answer', async () => {
    const { client } = stubClient();
    const seen = [];
    const { auth, db } = makeAuth(vpndetection({
        client: client,
        onLookup: (lookup, request) => {
            seen.push({ ip: lookup.ip, isVpn: lookup.result?.isVpn, path: request.path });
        },
    }));
    const res = await signUp(auth);
    assert.equal(res.status, 200);
    assert.equal(db.user.length, 1);
    assert.deepEqual(seen, [{ ip: PUBLIC_IP, isVpn: true, path: '/sign-up/email' }]);
});

test('sign-in is not checked by default, and is with paths', async () => {
    const first = stubClient();
    const plain = makeAuth(vpndetection({ client: first.client, blockCondition: { isVpn: true } }));
    assert.equal((await signIn(plain.auth)).status, 401);
    assert.deepEqual(first.asked, []);

    const second = stubClient();
    const wide = makeAuth(vpndetection({
        client: second.client, blockCondition: { isVpn: true }, paths: ['/sign-up/email', '/sign-in/*'],
    }));
    assert.equal((await signIn(wide.auth)).status, 403);
    assert.deepEqual(second.asked, [PUBLIC_IP]);
});

test('a path not starting with a slash is refused when the plugin is built', () => {
    assert.throws(() => vpndetection({ paths: ['sign-up/email'] }), /must start with "\/"/);
});

test('a blockCondition that constrains nothing is refused when the plugin is built', () => {
    assert.throws(() => vpndetection({ blockCondition: { isVpn: false } }), /constrains nothing/);
});

// Such an entry passed any answer, so a rule put together from optional settings refused every sign-up.
test('a condition list with an entry that names nothing is refused when the plugin is built', () => {
    for (const blockCondition of [[{ isVpn: true }, { isTor: false }], [{ isVpn: true }, {}]]) {
        assert.throws(() => vpndetection({ apiKey: 'k', blockCondition: blockCondition }),
            /blockCondition\[1\] constrains nothing/);
    }
});

test('an onWarn that throws does not stop the app on a misspelled option', (t) => {
    t.mock.method(console, 'error', () => {});
    const onWarn = () => {
        throw new TypeError('this is undefined');
    };
    vpndetection({ apiKey: 'key', blockConditon: { isVpn: true }, onWarn: onWarn });
});

// A key it does not read did nothing: a misspelled `blockCondition` blocked nobody without a word.
// Better Auth's logger is not up when the plugin is built: `onWarn` takes the warning, else `console.warn`.
test('a key the plugin does not read warns once when it is built, naming the options', () => {
    const warned = [];
    vpndetection({ apiKey: 'key', blockConditon: { isVpn: true }, onWarn: (message) => warned.push(message) });
    assert.deepEqual(warned, [
        'vpndetection: unknown option "blockConditon", which does nothing. The options are allowBots, '
        + 'apiKey, baseUrl, blockCondition, cache, client, failClosed, ipSelector, message, onError, '
        + 'onLookup, onMissingField, onWarn, paths, retries, skip, timeoutMs.',
    ]);
});

test('without an onWarn the warning goes to console.warn', (t) => {
    const warn = t.mock.method(console, 'warn', () => {});
    vpndetection({ apiKey: 'key', blockConditon: { isVpn: true } });
    assert.equal(warn.mock.callCount(), 1);
    assert.match(warn.mock.calls[0].arguments[0], /^vpndetection: unknown option "blockConditon"/);
});

test('every option it reads, paths, message and onLookup included, warns nothing when it is built', () => {
    const warned = [];
    vpndetection({
        client: stubClient().client,
        apiKey: 'key',
        baseUrl: 'https://example.test',
        cache: false,
        timeoutMs: 1000,
        retries: 0,
        ipSelector: () => PUBLIC_IP,
        blockCondition: { isVpn: true },
        failClosed: false,
        allowBots: false,
        onMissingField: 'warn',
        skip: () => false,
        onWarn: (message) => warned.push(message),
        onError: () => {},
        paths: ['/sign-up/email'],
        message: 'No.',
        onLookup: () => {},
    });
    assert.deepEqual(warned, []);
});

test('a failed lookup lets the sign-up through and is logged as a warning, once however many fail', async () => {
    const { client } = stubClient(undefined, () => {
        throw new TypeError('fetch failed');
    });
    const { auth, db, logs } = makeAuth(vpndetection({ client: client, blockCondition: { isVpn: true } }));
    for (let i = 0; i < 3; i++) {
        assert.equal((await signUp(auth)).status, 200);
    }
    assert.equal(db.user.length, 3);
    const lines = logs.filter((l) => l.message.includes('raised network'));
    assert.equal(lines.length, 1, JSON.stringify(logs));
    assert.equal(lines[0].level, 'warn');
    assert.match(lines[0].message, /let through/);
});

// A visitor writes the header an address can come from, so no line repeats it, nor an error's message, which
// quotes it.
test('a failed lookup\'s log holds no text a visitor wrote: no zone, no odd text, no error message', async () => {
    const { client } = stubClient(undefined, () => new Response(JSON.stringify({ error: 'forged-answer' }), {
        status: 503, headers: { 'content-type': 'application/json' },
    }));
    const { auth, logs } = makeAuth(vpndetection({
        client: client, blockCondition: { isVpn: true }, ipSelector: headerIpSelector('x-client-ip'),
    }));
    for (const ip of ['2606:4700:4700::1111%forged-zone', 'forged-text', PUBLIC_IP]) {
        assert.equal((await signUp(auth, { 'x-client-ip': ip })).status, 200);
    }
    const text = logs.map((l) => l.message).join('\n');
    assert.ok(!/forged|2606:4700|45\.83/.test(text), text);
    assert.match(text, /server_error/);
});

// Built with no key and no client, every lookup is on the server's own small quota, so it is said.
test('no API key is warned of once when the plugin is built, and never for a client of yours', () => {
    for (const apiKey of [undefined, '', '  ']) {
        const warned = [];
        vpndetection({ apiKey: apiKey, onWarn: (message) => warned.push(message) });
        assert.equal(warned.length, 1, `${JSON.stringify(apiKey)}: ${warned.join('; ')}`);
        assert.match(warned[0], /no API key is set/);
    }
    for (const options of [{ apiKey: 'key' }, { client: stubClient().client }]) {
        const warned = [];
        vpndetection({ ...options, onWarn: (message) => warned.push(message) });
        assert.deepEqual(warned, []);
    }
});

// The README teaches this for a rule a condition can't say, such as sparing relays.
test('an APIError thrown from onLookup refuses the sign-up with its own code and leaves no user row', async () => {
    const refuseServers = ({ result }) => {
        if (result?.isHosting && !result.isRelay) {
            throw new APIError('FORBIDDEN', { code: 'SIGN_UP_FROM_SERVER', message: 'Not from a server.' });
        }
    };
    for (const [body, status, users] of [
        [{ is_vpn: false, is_hosting: true, is_relay: true }, 200, 1],
        [{ is_vpn: false, is_hosting: true, is_relay: false }, 403, 0],
    ]) {
        const { client } = stubClient(body);
        const { auth, db } = makeAuth(vpndetection({ client: client, onLookup: refuseServers }));
        const res = await signUp(auth);
        assert.equal(res.status, status, JSON.stringify(res.body));
        assert.equal(db.user.length, users);
        if (status === 403) {
            assert.equal(res.body.code, 'SIGN_UP_FROM_SERVER');
        }
    }
});

test('an onWarn whose promise rejects ends nothing, at the build or at a sign-up', async (t) => {
    const printed = t.mock.method(console, 'error', () => {});
    const broken = async () => {
        throw new TypeError('the log store is down');
    };
    vpndetection({ apiKey: 'key', blockConditon: { isVpn: true }, onWarn: broken });
    const { auth, db } = makeAuth(vpndetection({ onWarn: broken, blockCondition: { isVpn: true } }));
    assert.equal((await signUp(auth, { 'x-forwarded-for': '10.0.0.1' })).status, 200);
    await new Promise((r) => setImmediate(r));
    assert.equal(db.user.length, 1);
    // The unread key, the missing API key and the private address.
    assert.equal(printed.mock.callCount(), 3);
});

test('an onWarn that throws stops neither the build without a key nor a sign-up', async (t) => {
    const printed = t.mock.method(console, 'error', () => {});
    const broken = () => {
        throw new TypeError('no logger');
    };
    const { auth, db } = makeAuth(vpndetection({ onWarn: broken, blockCondition: { isVpn: true } }));
    assert.equal(printed.mock.callCount(), 1);
    assert.equal((await signUp(auth, { 'x-forwarded-for': '10.0.0.1' })).status, 200);
    assert.equal(db.user.length, 1);
});

test('failClosed refuses the sign-up when the lookup fails', async () => {
    const { client } = stubClient(undefined, () => {
        throw new TypeError('fetch failed');
    });
    const { auth, db } = makeAuth(vpndetection({ client: client, blockCondition: { isVpn: true }, failClosed: true }));
    const res = await signUp(auth);
    assert.equal(res.status, 403);
    assert.equal(db.user.length, 0);
});

test('a spent quota lets the sign-up through, logged at error level, and is not retried', async () => {
    const { client, asked } = stubClient(undefined, () => new Response(
        JSON.stringify({ error: 'quota_exceeded', message: 'quota exceeded' }),
        { status: 429, headers: { 'content-type': 'application/json' } },
    ));
    const { auth, db, logs } = makeAuth(vpndetection({ client: client, blockCondition: { isVpn: true } }));
    const res = await signUp(auth);
    assert.equal(res.status, 200);
    assert.equal(db.user.length, 1);
    assert.deepEqual(asked, [PUBLIC_IP]);
    // The core writes the line, once a minute, through the logger the plugin hands it: Better Auth's.
    const lines = logs.filter((l) => /quota_exceeded/.test(l.message));
    assert.equal(lines.length, 1, JSON.stringify(logs));
    assert.equal(lines[0].level, 'error');
});

test('a free key\'s answer without is_vpn matches no isVpn condition', async () => {
    const { client, asked } = stubClient({ is_tor: false, is_relay: false });
    const seen = [];
    const { auth, db } = makeAuth(vpndetection({
        client: client,
        blockCondition: { isVpn: true },
        onMissingField: 'ignore',
        onLookup: (lookup) => {
            seen.push(lookup);
        },
    }));
    const res = await signUp(auth);
    assert.equal(res.status, 200);
    assert.equal(db.user.length, 1);
    assert.deepEqual(asked, [PUBLIC_IP]);
    assert.equal(seen.length, 1);
    assert.equal(seen[0].result.isVpn, undefined);
    assert.equal(seen[0].blocked, false);
});

test('the address is Better Auth\'s own: one X-Forwarded-For entry, or past trustedProxies', async () => {
    const one = stubClient({ is_vpn: false });
    const plain = makeAuth(vpndetection({ client: one.client }));
    await signUp(plain.auth, { 'x-forwarded-for': PUBLIC_IP });
    assert.deepEqual(one.asked, [PUBLIC_IP]);

    const chain = stubClient({ is_vpn: false });
    const trusted = makeAuth(vpndetection({ client: chain.client }), {
        ipAddress: { trustedProxies: [`${PROXY_IP}/32`] },
    });
    await signUp(trusted.auth, { 'x-forwarded-for': `1.1.1.1, ${PUBLIC_IP}, ${PROXY_IP}` });
    assert.deepEqual(chain.asked, [PUBLIC_IP]);

    const header = stubClient({ is_vpn: false });
    const edge = makeAuth(vpndetection({ client: header.client }), {
        ipAddress: { ipAddressHeaders: ['cf-connecting-ip'] },
    });
    await signUp(edge.auth, { 'cf-connecting-ip': PUBLIC_IP, 'x-forwarded-for': '1.1.1.1' });
    assert.deepEqual(header.asked, [PUBLIC_IP]);
});

test('an X-Forwarded-For the visitor sent is no way past the check: a chain is checked at its right-most entry', async () => {
    const { client, asked } = stubClient();
    const { auth, db, logs } = makeAuth(vpndetection({ client: client, blockCondition: { isVpn: true } }));
    // What one appending proxy forwards for a visitor who sent no X-Forwarded-For, then for one who sent 1.1.1.1.
    assert.equal((await signUp(auth, { 'x-forwarded-for': PUBLIC_IP })).status, 403);
    assert.equal((await signUp(auth, { 'x-forwarded-for': `1.1.1.1, ${PUBLIC_IP}` })).status, 403);
    assert.equal((await signUp(auth, { 'x-forwarded-for': `1.1.1.1, ${PUBLIC_IP}` })).status, 403);
    assert.equal(db.user.length, 0);
    assert.deepEqual(asked, [PUBLIC_IP, PUBLIC_IP, PUBLIC_IP]);
    const chainWarnings = logs.filter((l) => l.level === 'warn' && l.message.includes('right-most'));
    assert.equal(chainWarnings.length, 1, JSON.stringify(logs));
});

// Through 1.0.9 such an entry was looked up as it stood, which is no address, so the sign-up passed unchecked.
test('a right-most entry carrying its port is checked at its address, and one holding none is warned of', async () => {
    const { client, asked } = stubClient();
    const { auth, logs } = makeAuth(vpndetection({ client: client, blockCondition: { isVpn: true } }));
    for (const hop of [`${PUBLIC_IP}:51234`, '[2606:4700:4700::1111]:443', '[2606:4700:4700::1001]']) {
        assert.equal((await signUp(auth, { 'x-forwarded-for': `1.1.1.1, ${hop}` })).status, 403, hop);
    }
    assert.deepEqual(asked, [PUBLIC_IP, '2606:4700:4700::1111', '2606:4700:4700::1001']);

    assert.equal((await signUp(auth, { 'x-forwarded-for': '1.1.1.1, unknown' })).status, 200);
    assert.equal(asked.length, 3);
    assert.ok(logs.some((l) => l.message.includes('could not resolve a client address')), JSON.stringify(logs));
});

test('a port is left off a lone entry and behind trusted proxies too', async () => {
    const { client, asked } = stubClient();
    const lone = makeAuth(vpndetection({ client: client, blockCondition: { isVpn: true } }));
    const trusted = makeAuth(vpndetection({ client: client, blockCondition: { isVpn: true } }), {
        ipAddress: { trustedProxies: [`${PROXY_IP}/32`] },
    });
    assert.equal((await signUp(lone.auth, { 'x-forwarded-for': `${PUBLIC_IP}:51234` })).status, 403);
    for (const chain of [`${PUBLIC_IP}:51234, ${PROXY_IP}`, `1.1.1.1, ${PUBLIC_IP}, ${PROXY_IP}:443`]) {
        assert.equal((await signUp(trusted.auth, { 'x-forwarded-for': chain })).status, 403, chain);
    }
    assert.deepEqual(asked, [PUBLIC_IP, PUBLIC_IP, PUBLIC_IP]);
    assert.equal(lone.logs.some((l) => l.message.includes('more than one address')), false, JSON.stringify(lone.logs));
});

// A second header is one the visitor may have written themselves.
test('a chain whose right-most entry holds no address is not passed over for another header', async () => {
    const { client, asked } = stubClient();
    const { auth } = makeAuth(vpndetection({ client: client, failClosed: true, blockCondition: { isVpn: true } }), {
        ipAddress: { ipAddressHeaders: ['x-forwarded-for', 'x-client-ip'] },
    });
    const res = await signUp(auth, { 'x-forwarded-for': '1.1.1.1, unknown', 'x-client-ip': '1.1.1.1, 8.8.8.8' });
    assert.equal(res.status, 403);
    assert.deepEqual(asked, []);
});

test('an IPv6 visitor is looked up at their own address, not the /64 Better Auth keys its rate limiter on', async () => {
    const { client, asked } = stubClient();
    const { auth } = makeAuth(vpndetection({ client: client, blockCondition: { isVpn: true } }));
    const res = await signUp(auth, { 'x-forwarded-for': '2001:1600:18:20a::192' });
    assert.equal(res.status, 403);
    // Better Auth writes an IPv6 address out in full, and a base that sends every spelling as its RFC 5952
    // text sends it shortened: the address is the visitor's own either way, never the /64's zero address.
    assert.deepEqual(asked.map(textOf), [textOf('2001:1600:18:20a::192')]);
});

const textOf = (ip) => new URL(`http://[${ip}]/`).hostname.slice(1, -1);

test('a selector of yours replaces Better Auth\'s address', async () => {
    const { client, asked } = stubClient();
    const { auth } = makeAuth(vpndetection({
        client: client, blockCondition: { isVpn: true }, ipSelector: headerIpSelector('CF-Connecting-IP'),
    }));
    const res = await signUp(auth, { 'cf-connecting-ip': PUBLIC_IP });
    assert.equal(res.status, 403);
    assert.deepEqual(asked, [PUBLIC_IP]);
});

test('a server-side auth.api call is checked from the headers it is given', async () => {
    const { client, asked } = stubClient();
    const { auth, db } = makeAuth(vpndetection({ client: client, blockCondition: { isVpn: true } }));
    await assert.rejects(
        auth.api.signUpEmail({
            body: { email: 'server@example.com', password: 'correct-horse-battery', name: 'Server' },
            headers: new Headers({ 'x-forwarded-for': PUBLIC_IP }),
        }),
        (err) => err.status === 'FORBIDDEN' && err.body?.code === BLOCKED_CODE,
    );
    assert.deepEqual(asked, [PUBLIC_IP]);
    assert.equal(db.user.length, 0);
});

test('every lookup names this plugin first in its User-Agent, then the SDK', async () => {
    const agents = [];
    globalThis.fetch = async (input, init) => {
        const request = new Request(input, init);
        agents.push(request.headers.get('user-agent'));
        return new Response(JSON.stringify({ ip: PUBLIC_IP, is_vpn: true }), {
            status: 200, headers: { 'content-type': 'application/json' },
        });
    };
    const { auth } = makeAuth(vpndetection({ apiKey: 'test-key', cache: false, blockCondition: { isVpn: true } }));
    const res = await signUp(auth);
    assert.equal(res.status, 403);
    assert.deepEqual(agents, [`vpndetection-better-auth/${VERSION} vpndetection-nodejs/${BASE_VERSION}`]);
});

// Built exactly as the README builds it: the key from the environment and a list of conditions, and
// served a public visitor. Every other test passes a client or a stub, so none could see the plugin
// send no key: with the key dropped from the client it builds, refuses and passes this file whole.
test('builds as the README does, and the key reaches the API, set and unset', async () => {
    const savedKey = process.env.VPNDETECTION_API_KEY;
    const sent = [];
    globalThis.fetch = async (input, init) => {
        const request = new Request(input, init);
        sent.push({
            host: new URL(request.url).hostname, path: new URL(request.url).pathname,
            auth: request.headers.get('authorization'), query: new URL(request.url).search,
        });
        return new Response(JSON.stringify({ ip: PUBLIC_IP, is_tor: true }), {
            status: 200, headers: { 'content-type': 'application/json' },
        });
    };
    try {
        for (const key of ['readme-key', undefined]) {
            if (key === undefined) {
                delete process.env.VPNDETECTION_API_KEY;
            } else {
                process.env.VPNDETECTION_API_KEY = key;
            }
            sent.length = 0;
            const { auth, db } = makeAuth(vpndetection({
                apiKey: process.env.VPNDETECTION_API_KEY,
                blockCondition: { isTor: true },
            }));
            const res = await signUp(auth);
            assert.equal(res.status, 403, `key ${key}`);
            assert.equal(db.user.length, 0, `key ${key}`);
            assert.deepEqual(sent, [{
                host: 'api.vpndetection.io', path: `/${PUBLIC_IP}`,
                auth: key === undefined ? null : `Bearer ${key}`, query: '',
            }], `key ${key}`);
        }
    } finally {
        if (savedKey === undefined) {
            delete process.env.VPNDETECTION_API_KEY;
        } else {
            process.env.VPNDETECTION_API_KEY = savedKey;
        }
    }
});

// Better Auth's own address has its port read off before the core sees it, and a header of yours does not.
test('an address written with its port on a header of yours is checked, and refused', async () => {
    const { client, asked } = stubClient();
    const { auth } = makeAuth(vpndetection({
        client: client, blockCondition: { isVpn: true }, ipSelector: headerIpSelector('cf-connecting-ip'),
    }));
    assert.equal((await signUp(auth, { 'cf-connecting-ip': `${PUBLIC_IP}:51234` })).status, 403);
    assert.deepEqual(asked, [PUBLIC_IP]);
});
