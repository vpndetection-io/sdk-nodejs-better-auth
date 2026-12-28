import { createRequire } from 'node:module';
import { isIP } from 'node:net';

import type { BetterAuthPlugin } from 'better-auth';
import { APIError, createAuthMiddleware, getIP } from 'better-auth/api';
import { VPNDetection } from 'vpndetection';
import { bindSelectors, createCore, warnUnknownOptions } from 'vpndetection/middleware';
import type { IpSelector, Lookup, MiddlewareOptions } from 'vpndetection/middleware';

export type { BlockCondition, IpSelector, Lookup, NumericBound } from 'vpndetection/middleware';

const VERSION = (createRequire(import.meta.url)('../package.json') as { version: string }).version;
const USER_AGENT = `vpndetection-better-auth/${VERSION}`;

/** The paths checked when `paths` is not given: an email and password sign-up. */
export const DEFAULT_PATHS: readonly string[] = ['/sign-up/email'];

/** The error code a refused request answers with, beside its message. */
export const BLOCKED_CODE = 'VPNDETECTION_BLOCKED';

/**
 * What a hook sees of the request it runs for: its headers, the request itself when it came over HTTP,
 * and Better Auth's options, which say how Better Auth reads a client address.
 */
export interface AuthRequest {
    path: string;
    headers?: Headers;
    request?: Request;
    options: Parameters<typeof getIP>[1];
}

export interface Options extends MiddlewareOptions<AuthRequest> {
    /**
     * The endpoints to check, as Better Auth names them. Defaults to `['/sign-up/email']`. A path ending in
     * `*` matches every path that starts with what comes before it: `'/sign-in/*'` checks every sign-in.
     */
    paths?: readonly string[];
    /** The message a refused request answers with. Defaults to `Access from this network is not allowed.` */
    message?: string;
    /** Called with the answer of every lookup the plugin makes, refused or not, before it refuses one. */
    onLookup?: (lookup: Lookup, request: AuthRequest) => void | Promise<void>;
}

/**
 * Check the visitor behind a sign-up against VPNDetection, and refuse one whose answer matches
 * `blockCondition` with a `403`.
 *
 * Without a `blockCondition` it refuses nobody, and only hands each answer to `onLookup`.
 *
 * A lookup that fails (network, a timeout, a refused key, a spent quota, an outage of ours) lets the request
 * through unless you set `failClosed`. It is logged through Better Auth's logger, naming the kind of failure and
 * never the address, at most once a minute however many sign-ups it fails: a refused key and a spent quota at
 * error level, the others as warnings. A request the API can't read as a lookup (`bad_request`) is not logged,
 * since a visitor can cause one, unless it was answered with a 404, which a wrong
 * `baseUrl` gets and which is logged as an error.
 */
export function vpndetection(options: Options = {}): BetterAuthPlugin {
    let logger: { warn: (message: string) => void; error: (message: string) => void } | undefined;
    const sink = options.onWarn ?? ((message: string) => (logger?.warn ?? console.warn)(message));
    // A sink that throws, such as a logger's method handed over without its logger, must stop neither the build nor
    // a sign-up. An `async` one fails by rejecting, and a rejection nobody handles ends a Node.js process.
    const warn = (message: string) => {
        const failed = (err: unknown) => console.error(message, err);
        try {
            Promise.resolve(sink(message)).catch(failed);
        } catch (err) {
            failed(err);
        }
    };
    warnUnknownOptions({ ...options, onWarn: warn }, Object.keys(ADAPTER_OPTIONS));
    const error = options.onError ?? ((message: string) => (logger?.error ?? console.error)(message));
    const client = options.client ?? new VPNDetection({
        apiKey: options.apiKey,
        baseUrl: options.baseUrl,
        cache: options.cache,
        fetch: named((input, init) => globalThis.fetch(input, init)),
    });
    const core = createCore<AuthRequest>(
        { ...options, client: client, onWarn: warn, onError: error },
        defaultIpSelector,
        selectors.userAgentSelector,
    );
    // The core is handed a client either way, so it can't tell that no key came with it.
    if (!options.client && (options.apiKey ?? '').trim() === '') {
        warn('[vpndetection] no API key is set, so a block condition may never match. Set apiKey to your key from '
            + 'https://app.vpndetection.io, or pass a client of your own.');
    }
    const matches = pathMatcher(options.paths ?? DEFAULT_PATHS);
    const message = options.message ?? 'Access from this network is not allowed.';
    let warnedChain = false;

    return {
        id: 'vpndetection',
        init: (ctx) => {
            logger = {
                warn: (text: string) => ctx.logger.warn(text),
                error: (text: string) => ctx.logger.error(text),
            };
        },
        hooks: {
            before: [{
                matcher: (ctx) => ctx.path !== undefined && matches(ctx.path),
                handler: createAuthMiddleware(async (ctx) => {
                    const request: AuthRequest = {
                        path: ctx.path ?? '',
                        headers: ctx.headers,
                        request: ctx.request,
                        options: ctx.context.options,
                    };
                    const lookup = await core.evaluate(request);
                    if (lookup === undefined) {
                        return;
                    }
                    if (!warnedChain && options.ipSelector === undefined && lookup.ip !== undefined
                        && lookup.ip === nearestHop(request)) {
                        warnedChain = true;
                        warn('vpndetection: X-Forwarded-For holds more than one address and Better Auth trusts no '
                            + 'proxy, so each sign-up is checked at its right-most entry, the address your nearest '
                            + 'proxy saw. Behind more than one proxy, list them in advanced.ipAddress.trustedProxies.');
                    }
                    await options.onLookup?.(lookup, request);
                    if (lookup.blocked) {
                        throw APIError.from('FORBIDDEN', { message: message, code: BLOCKED_CODE });
                    }
                }),
            }],
        },
    } satisfies BetterAuthPlugin;
}

// Typed over the interface, so `tsc` fails once Options gains a key this list lacks.
const ADAPTER_OPTIONS: Record<Exclude<keyof Options, keyof MiddlewareOptions<AuthRequest>>, true> = {
    paths: true,
    message: true,
    onLookup: true,
};

const view = (request: AuthRequest) => ({
    header: (name: string) => header(request, name),
    frameworkIp: () => getIP(withoutPorts(request), fullLength(request.options)) ?? nearestHop(request),
});

function header(request: AuthRequest, name: string): string | undefined {
    return (request.headers ?? request.request?.headers)?.get(name) ?? undefined;
}

// Better Auth's options with `ipv6Subnet` at 128 for this call alone: its own default shortens an IPv6 address to
// its /64 for the rate limiter, and the zero address of a visitor's network misses every exit held per address.
function fullLength(options: AuthRequest['options']): AuthRequest['options'] {
    const advanced = options.advanced ?? {};
    return { ...options, advanced: { ...advanced, ipAddress: { ...advanced.ipAddress, ipv6Subnet: 128 } } };
}

/**
 * The right-most entry of a forwarded chain Better Auth resolves nothing from: with no `trustedProxies` it takes a
 * header only when it holds one entry, so a visitor who sends an `X-Forwarded-For` of their own, which a proxy
 * then appends to, would otherwise go unchecked. The right-most entry is the address the nearest proxy saw, read
 * without the port some proxies add to it. One that holds no address resolves nothing, whatever another header says.
 */
function nearestHop(request: AuthRequest): string | undefined {
    const settings = request.options.advanced?.ipAddress;
    if (settings?.disableIpTracking === true || (settings?.trustedProxies?.length ?? 0) > 0) {
        return undefined;
    }
    for (const name of settings?.ipAddressHeaders ?? ['x-forwarded-for']) {
        const chain = (header(request, name) ?? '').split(',').map((e) => e.trim()).filter((e) => e !== '');
        if (chain.length > 1) {
            const hop = withoutPort(chain[chain.length - 1]!);
            return isIP(hop) !== 0 ? hop : undefined;
        }
    }
    return undefined;
}

// The request's headers with no port or brackets on a forwarded address: Better Auth reads no entry that has one,
// so a lone one, or one behind trusted proxies, resolved nothing.
function withoutPorts(request: AuthRequest): Headers {
    const headers = new Headers(request.request?.headers ?? request.headers);
    for (const name of request.options.advanced?.ipAddress?.ipAddressHeaders ?? ['x-forwarded-for']) {
        const chain = headers.get(name);
        if (chain !== null) {
            headers.set(name, chain.split(',').map((entry) => withoutPort(entry.trim())).join(', '));
        }
    }
    return headers;
}

function withoutPort(entry: string): string {
    return WITH_PORT.exec(entry)?.slice(1).find((address) => address !== undefined) ?? entry;
}

// `192.0.2.1:443`, `[2001:db8::1]:443` or `[2001:db8::1]`: a bare IPv6 address has colons of its own.
const WITH_PORT = /^(?:\[([^\]]+)\](?::\d+)?|([\d.]+):\d+)$/;

const selectors = bindSelectors<AuthRequest>(view);

/**
 * The address Better Auth itself resolves, as its rate limiter does: the headers named in
 * `advanced.ipAddress.ipAddressHeaders` (`X-Forwarded-For` by default), walked past
 * `advanced.ipAddress.trustedProxies`, at full length for an IPv6 address. With no trusted proxy set, Better
 * Auth takes `X-Forwarded-For` only when it holds one address; a longer chain is checked at its right-most
 * entry, the address your nearest proxy saw, with a warning. With `disableIpTracking` it resolves none, which
 * leaves every request unchecked with a warning. Set those options for your edge, or pick another selector.
 */
export const defaultIpSelector: IpSelector<AuthRequest> = selectors.defaultIpSelector;

/**
 * An address from `X-Forwarded-For`.
 *
 * **The left-most entry is whatever the caller sent**, since proxies append, so this is only trustworthy
 * when an edge you control overwrites the header. When you know how many proxies sit in front, count from
 * the right instead: `xffIpSelector({ depth: 1 })` is the address your nearest proxy saw.
 */
export const xffIpSelector: (options?: { depth?: number }) => IpSelector<AuthRequest> = selectors.xffIpSelector;

/**
 * An address from a single-value header your edge writes: `headerIpSelector('CF-Connecting-IP')` behind
 * Cloudflare, `headerIpSelector('True-Client-IP')` behind Akamai. Falls back to Better Auth's own address
 * when the header is absent.
 */
export const headerIpSelector: (name: string) => IpSelector<AuthRequest> = selectors.headerIpSelector;

function pathMatcher(paths: readonly string[]): (path: string) => boolean {
    for (const p of paths) {
        if (typeof p !== 'string' || !p.startsWith('/')) {
            throw new Error(`vpndetection: each of paths must start with "/", got ${JSON.stringify(p)}`);
        }
    }
    const exact = new Set(paths.filter((p) => !p.endsWith('*')));
    const prefixes = paths.filter((p) => p.endsWith('*')).map((p) => p.slice(0, -1));
    return (path) => exact.has(path) || prefixes.some((prefix) => path.startsWith(prefix));
}

// Names this plugin before the SDK in every lookup's User-Agent, as the SDK leaves room for.
function named(inner: typeof globalThis.fetch): typeof globalThis.fetch {
    return (input, init) => {
        const request = new Request(input, init);
        const sdk = request.headers.get('User-Agent');
        request.headers.set('User-Agent', sdk === null ? USER_AGENT : `${USER_AGENT} ${sdk}`);
        return inner(request);
    };
}
