import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { getAccessToken, resetTokenCache } from '../auth.js';
import { jamfRequest } from '../client.js';
import { outboundFetch, outboundSignal, pinnedLookup, readBoundedText, resolveAllowed, setResolver, setTransport } from '../egress.js';
import { isBlockedAddress } from '../ip-policy.js';
import { parseToolTiers } from '../config.js';
import { buildToolset } from '../tools/index.js';
import { JamfApiError, UnsafeBaseUrlError } from '../types.js';
import { CREDS, jsonResponse, mockJamf, route, textOf } from './helpers.js';

const PUBLIC = '93.184.216.34';

describe('isBlockedAddress', () => {
  it.each([
    '127.0.0.1',
    '10.1.2.3',
    '172.20.0.1',
    '192.168.1.1',
    '169.254.169.254',
    '100.100.100.200',
    '0.0.0.0',
    '224.0.0.1',
    '::1',
    '::',
    'fe80::1',
    'fd00:ec2::254',
    'fc00::1',
    'ff02::1',
    '::ffff:127.0.0.1',
    '::ffff:7f00:1',
    '::ffff:169.254.169.254',
    '::127.0.0.1',
    '64:ff9b::a9fe:a9fe',
    '64:ff9b::10.0.0.1',
    '2002:0a00:0001::1',
    '2002:a9fe:a9fe::',
  ])('blocks %s', (ip) => {
    expect(isBlockedAddress(ip)).toBe(true);
  });

  it.each([PUBLIC, '8.8.8.8', '2606:4700:4700::1111', '::ffff:8.8.8.8', '64:ff9b::808:808'])('allows %s', (ip) => {
    expect(isBlockedAddress(ip)).toBe(false);
  });
});

describe('resolveAllowed / pinnedLookup', () => {
  afterEach(() => setResolver(undefined));

  it('rejects the whole answer if any address is private (mixed A records)', async () => {
    setResolver(async () => [
      { address: PUBLIC, family: 4 },
      { address: '169.254.169.254', family: 4 },
    ]);
    await expect(resolveAllowed('contoso-test.jamfcloud.com', false)).rejects.toBeInstanceOf(UnsafeBaseUrlError);
  });

  it('re-resolves and re-validates on every connection, so a rebind to a private address is refused', async () => {
    const answers = [PUBLIC, '127.0.0.1'];
    setResolver(async () => [{ address: answers.shift()!, family: 4 }]);
    const lookup = pinnedLookup(false);
    const once = () =>
      new Promise<{ err: Error | null; address: string }>((resolve) =>
        lookup('contoso-test.jamfcloud.com', {}, (err, address) => resolve({ err, address: String(address) }))
      );
    expect(await once()).toEqual({ err: null, address: PUBLIC });
    const second = await once();
    expect(second.err).toBeInstanceOf(UnsafeBaseUrlError);
  });

  it('honours all:true (autoSelectFamily) and family filters', async () => {
    setResolver(async () => [
      { address: PUBLIC, family: 4 },
      { address: '2606:4700:4700::1111', family: 6 },
    ]);
    const lookup = pinnedLookup(false);
    const all = await new Promise<unknown>((resolve) => lookup('h', { all: true }, (_e, addrs) => resolve(addrs)));
    expect(all).toHaveLength(2);
    const v6 = await new Promise<unknown>((resolve) => lookup('h', { family: 6 }, (_e, a) => resolve(a)));
    expect(v6).toBe('2606:4700:4700::1111');
  });
});

describe('real pinned transport', () => {
  let server: Server;
  let port: number;
  let hits = 0;

  beforeAll(async () => {
    server = createServer((req, res) => {
      hits++;
      if (req.url === '/redirect') {
        res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
        res.end();
        return;
      }
      if (req.url === '/big') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ pad: 'x'.repeat(4096) }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, path: req.url }));
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    port = (server.address() as AddressInfo).port;
  });
  afterAll(async () => {
    await new Promise((r) => server.close(r));
  });
  beforeEach(() => {
    hits = 0;
    setTransport(undefined);
  });
  afterEach(() => {
    setResolver(undefined);
    delete process.env.JAMF_ALLOW_PRIVATE_BASE_URL;
    delete process.env.AUTH_MODE;
    delete process.env.JAMF_MAX_UPSTREAM_BYTES;
    resetTokenCache();
  });
  afterAll(() => {
    setTransport((url, init) => globalThis.fetch(url, { method: init.method, headers: init.headers, body: init.body, signal: init.signal, redirect: 'manual' }));
  });

  it('connects to the address our resolver validated, not to whatever the OS resolves', async () => {
    process.env.JAMF_ALLOW_PRIVATE_BASE_URL = '1';
    const resolved: string[] = [];
    setResolver(async (host) => {
      resolved.push(host);
      return [{ address: '127.0.0.1', family: 4 }];
    });
    const res = await outboundFetch(`http://jamf.unresolvable-in-dns.invalid:${port}/ping`, { method: 'GET', headers: {}, signal: outboundSignal() });
    expect(await res.json()).toEqual({ ok: true, path: '/ping' });
    expect(resolved).toEqual(['jamf.unresolvable-in-dns.invalid']);
  });

  it('refuses to connect when the tenant host resolves to loopback (no socket is opened)', async () => {
    setResolver(async () => [{ address: '127.0.0.1', family: 4 }]);
    await expect(
      outboundFetch(`https://contoso-test.jamfcloud.com:${port}/x`, { method: 'GET', headers: {}, signal: outboundSignal() })
    ).rejects.toBeInstanceOf(UnsafeBaseUrlError);
    expect(hits).toBe(0);
  });

  it('applies to the OAuth token call and surfaces a safe tool error', async () => {
    process.env.JAMF_BASE_URL = 'https://contoso-test.jamfcloud.com';
    process.env.JAMF_CLIENT_ID = CREDS.clientId;
    process.env.JAMF_CLIENT_SECRET = CREDS.clientSecret;
    setResolver(async () => [{ address: '169.254.169.254', family: 4 }]);
    await expect(getAccessToken({ ...CREDS, baseUrl: 'https://contoso-test.jamfcloud.com' })).rejects.toBeInstanceOf(UnsafeBaseUrlError);
    const res = await buildToolset(parseToolTiers('read')).dispatch('jamf_list_sites', {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/resolves to a private, loopback, link-local, or reserved address/);
    for (const k of ['JAMF_BASE_URL', 'JAMF_CLIENT_ID', 'JAMF_CLIENT_SECRET']) delete process.env[k];
  });

  it('refuses IP-literal private targets before any transport runs, even in env mode', async () => {
    const spy = vi.fn();
    setTransport(spy);
    for (const url of ['https://127.0.0.1/x', 'https://[::ffff:a9fe:a9fe]/x', 'https://169.254.169.254/x', 'http://contoso-test.jamfcloud.com/x']) {
      await expect(outboundFetch(url, { method: 'GET', headers: {}, signal: outboundSignal() }), url).rejects.toBeInstanceOf(UnsafeBaseUrlError);
    }
    expect(spy).not.toHaveBeenCalled();
  });

  it('gateway mode ignores JAMF_ALLOW_PRIVATE_BASE_URL at the socket layer too', async () => {
    process.env.JAMF_ALLOW_PRIVATE_BASE_URL = '1';
    process.env.AUTH_MODE = ' Gateway ';
    setResolver(async () => [{ address: '127.0.0.1', family: 4 }]);
    await expect(outboundFetch(`http://contoso-test.jamfcloud.com:${port}/x`, { method: 'GET', headers: {}, signal: outboundSignal() })).rejects.toBeInstanceOf(
      UnsafeBaseUrlError
    );
    expect(hits).toBe(0);
  });

  it('never follows redirects', async () => {
    process.env.JAMF_ALLOW_PRIVATE_BASE_URL = '1';
    setResolver(async () => [{ address: '127.0.0.1', family: 4 }]);
    const res = await outboundFetch(`http://tenant.local-test:${port}/redirect`, { method: 'GET', headers: {}, signal: outboundSignal() });
    expect(res.status).toBe(302);
    expect(hits).toBe(1);
  });

  it('bounds a streamed upstream body before parsing', async () => {
    process.env.JAMF_ALLOW_PRIVATE_BASE_URL = '1';
    setResolver(async () => [{ address: '127.0.0.1', family: 4 }]);
    const res = await outboundFetch(`http://tenant.local-test:${port}/big`, { method: 'GET', headers: {}, signal: outboundSignal() });
    await expect(readBoundedText(res, 1024, 'GET /big')).rejects.toThrow(/exceeded 1024 bytes/);
  });
});

describe('upstream body bounds (jamfRequest)', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    resetTokenCache();
    delete process.env.JAMF_MAX_UPSTREAM_BYTES;
  });

  it('rejects a body over JAMF_MAX_UPSTREAM_BYTES by declared length', async () => {
    process.env.JAMF_MAX_UPSTREAM_BYTES = '1000';
    mockJamf([route('GET', '/api/v1/sites', () => jsonResponse({ pad: 'x'.repeat(5000) }))]);
    const err = await jamfRequest(CREDS, { path: '/api/v1/sites' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(JamfApiError);
    expect((err as Error).message).toMatch(/exceeded 1000 bytes/);
  });

  it('rejects a chunked body that grows past the limit without a Content-Length', async () => {
    process.env.JAMF_MAX_UPSTREAM_BYTES = '1000';
    let pulled = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled++;
        if (pulled > 1000) controller.close();
        else controller.enqueue(new Uint8Array(512).fill(120));
      },
    });
    mockJamf([route('GET', '/api/v1/sites', () => new Response(stream, { headers: { 'content-type': 'application/json' } }))]);
    await expect(jamfRequest(CREDS, { path: '/api/v1/sites' })).rejects.toThrow(/exceeded 1000 bytes/);
    expect(pulled).toBeLessThan(10);
  });
});

describe('cancellation', () => {
  beforeEach(() => {
    process.env.JAMF_BASE_URL = CREDS.baseUrl;
    process.env.JAMF_CLIENT_ID = CREDS.clientId;
    process.env.JAMF_CLIENT_SECRET = CREDS.clientSecret;
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    resetTokenCache();
    for (const k of ['JAMF_BASE_URL', 'JAMF_CLIENT_ID', 'JAMF_CLIENT_SECRET']) delete process.env[k];
  });

  it('aborting the MCP request aborts the in-flight Jamf call', async () => {
    let apiSignal: AbortSignal | undefined;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: string | URL, init?: RequestInit) => {
        if (new URL(String(input)).pathname === '/api/oauth/token') return jsonResponse({ access_token: 't', expires_in: 600 });
        apiSignal = init?.signal ?? undefined;
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(init.signal!.reason), { once: true });
        });
      })
    );
    const controller = new AbortController();
    const pending = buildToolset(parseToolTiers('read')).dispatch('jamf_list_sites', {}, controller.signal);
    await vi.waitFor(() => expect(apiSignal).toBeDefined());
    controller.abort();
    const res = await pending;
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/cancelled by the client/);
    expect(apiSignal!.aborted).toBe(true);
  });
});
