import { createHmac } from 'node:crypto';
import type { Server } from 'node:http';
import { connect, type AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resetTokenCache } from '../auth.js';
import { resolveCredentials } from '../client.js';
import { isGatewayMode, resetGatewayLock } from '../config.js';
import { resolveHttpConfig, s2sSecretProblem, startHttpServer, StartupError, type HttpConfig } from '../http.js';
import { resetToolsets } from '../tools/index.js';
import { CREDS, FAKE_CLIENT_SECRET, FAKE_S2S_SECRET, jsonResponse, route } from './helpers.js';

const ENV_KEYS = [
  'AUTH_MODE',
  'CONDUIT_S2S_SECRET',
  'MCP_ALLOW_INSECURE_DEV',
  'MCP_HTTP_HOST',
  'MCP_HTTP_PORT',
  'MCP_ALLOWED_HOSTS',
  'JAMF_BASE_URL',
  'JAMF_CLIENT_ID',
  'JAMF_CLIENT_SECRET',
  'JAMF_ALLOW_PRIVATE_BASE_URL',
];
const saved = new Map(ENV_KEYS.map((k) => [k, process.env[k]]));
const servers: Server[] = [];
const realFetch = globalThis.fetch;

beforeEach(() => {
  for (const k of ENV_KEYS) delete process.env[k];
});
afterEach(async () => {
  vi.unstubAllGlobals();
  resetTokenCache();
  resetGatewayLock();
  await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(r))));
});
afterAll(() => {
  for (const [k, v] of saved) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

function mint(secret: string, t = Math.floor(Date.now() / 1000)): string {
  return `t=${t},v1=${createHmac('sha256', secret).update(`t=${t}`).digest('hex')}`;
}

async function listen(overrides: Partial<HttpConfig> = {}): Promise<number> {
  const config: HttpConfig = {
    s2sSecret: FAKE_S2S_SECRET,
    host: '127.0.0.1',
    port: 0,
    authMode: 'gateway',
    allowedHosts: null,
    ...overrides,
  };
  const server = await startHttpServer(config);
  servers.push(server);
  return (server.address() as AddressInfo).port;
}

const listTools = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
const callSites = JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'jamf_list_sites', arguments: {} } });

const gatewayHeaders = {
  'x-jamf-base-url': CREDS.baseUrl,
  'x-jamf-client-id': CREDS.clientId,
  'x-jamf-client-secret': CREDS.clientSecret,
};

function post(port: number, body: string, headers: Record<string, string> = {}, path = '/mcp') {
  return realFetch(`http://127.0.0.1:${port}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...headers },
    body,
  });
}

/** Routes loopback traffic to the real fetch (the test server) and Jamf traffic to the mock. */
function stubJamfOnly(routes: Array<ReturnType<typeof route>>) {
  const jamfCalls: string[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(String(input));
      if (url.hostname === '127.0.0.1') return realFetch(input, init);
      jamfCalls.push(`${init?.method ?? 'GET'} ${url.pathname}`);
      if (url.pathname === '/api/oauth/token') return jsonResponse({ access_token: 'tok', expires_in: 600 });
      for (const r of routes) {
        const res = await r({ method: init?.method ?? 'GET', url, headers: {}, body: undefined });
        if (res) return res;
      }
      return new Response('unmatched', { status: 599 });
    })
  );
  return jamfCalls;
}

describe('resolveHttpConfig (startup fails closed)', () => {
  it('refuses an empty S2S secret', () => {
    expect(() => resolveHttpConfig({})).toThrow(StartupError);
  });

  it.each([
    ['changeme', /placeholder/],
    ['replace-with-a-real-secret-0123456789abcdef', /placeholder/],
    ['short-but-random-Xy7', /shorter than 32/],
    ['a'.repeat(64), /repeated/],
    ['abcd'.repeat(10), /repeated/],
    ['0101010101010101010101010101010101', /repeated|distinct/],
  ])('refuses weak secret %j', (secret, why) => {
    expect(s2sSecretProblem(secret)).toMatch(why);
    expect(() => resolveHttpConfig({ CONDUIT_S2S_SECRET: secret, AUTH_MODE: 'gateway' })).toThrow(StartupError);
  });

  it('accepts a strong secret and defaults to 127.0.0.1', () => {
    const c = resolveHttpConfig({ CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: 'gateway' });
    expect(c).toMatchObject({ host: '127.0.0.1', port: 8080, authMode: 'gateway', allowedHosts: null });
  });

  it('insecure dev mode always binds loopback', () => {
    const c = resolveHttpConfig({ MCP_ALLOW_INSECURE_DEV: '1', MCP_HTTP_HOST: '0.0.0.0', AUTH_MODE: 'gateway' });
    expect(c).toMatchObject({ host: '127.0.0.1', s2sSecret: '' });
  });

  it('insecure dev mode still refuses a placeholder secret', () => {
    expect(() => resolveHttpConfig({ MCP_ALLOW_INSECURE_DEV: '1', CONDUIT_S2S_SECRET: 'changeme' })).toThrow(StartupError);
  });

  it('env mode exits on missing or placeholder Jamf config', () => {
    const base = { CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: 'env' };
    expect(() => resolveHttpConfig(base)).toThrow(/requires JAMF_BASE_URL/);
    expect(() =>
      resolveHttpConfig({ ...base, JAMF_BASE_URL: 'https://yourServer.jamfcloud.com', JAMF_CLIENT_ID: 'x', JAMF_CLIENT_SECRET: 'y' })
    ).toThrow(/placeholder/);
    expect(() => resolveHttpConfig({ ...base, JAMF_BASE_URL: CREDS.baseUrl, JAMF_CLIENT_ID: 'x', JAMF_CLIENT_SECRET: 'y' })).not.toThrow();
  });

  it('rejects unknown AUTH_MODE', () => {
    expect(() => resolveHttpConfig({ CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: 'gatway' })).toThrow(/AUTH_MODE/);
  });

  it.each([' gateway', 'gateway ', '\tgateway\n', 'GATEWAY', ' Gateway '])(
    'padded/cased AUTH_MODE %j is gateway at startup AND per request (no env fallback)',
    (raw) => {
      expect(resolveHttpConfig({ CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: raw }).authMode).toBe('gateway');
      process.env.AUTH_MODE = raw;
      process.env.JAMF_BASE_URL = 'https://env-tenant.jamfcloud.com';
      process.env.JAMF_CLIENT_ID = 'env-id';
      process.env.JAMF_CLIENT_SECRET = 'env-secret-should-not-be-used';
      expect(isGatewayMode()).toBe(true);
      expect(() => resolveCredentials()).toThrow(/Gateway mode requires/);
    }
  );

  it('an unparseable AUTH_MODE at request time fails closed (treated as gateway)', () => {
    process.env.AUTH_MODE = 'gatway';
    process.env.JAMF_BASE_URL = 'https://env-tenant.jamfcloud.com';
    process.env.JAMF_CLIENT_ID = 'env-id';
    process.env.JAMF_CLIENT_SECRET = 'env-secret-should-not-be-used';
    expect(() => resolveCredentials()).toThrow(/Gateway mode requires/);
  });

  it('parses MCP_ALLOWED_HOSTS', () => {
    const c = resolveHttpConfig({ CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: 'gateway', MCP_ALLOWED_HOSTS: 'Jamf-MCP.internal, localhost:8080' });
    expect([...(c.allowedHosts ?? [])]).toEqual(['jamf-mcp.internal', 'localhost:8080']);
  });
});

describe('HTTP transport', () => {
  it('/health is open and reveals no credentials', async () => {
    const port = await listen();
    const res = await realFetch(`http://127.0.0.1:${port}/health`);
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ status: 'ok', mode: 'gateway' });
  });

  it('answers a malformed request target with 400 instead of an unhandled rejection', async () => {
    const port = await listen();
    // fetch() normalizes the target, so write the request line on a raw socket.
    const response = await new Promise<string>((resolve) => {
      const socket = connect(port, '127.0.0.1', () => {
        socket.write('GET //h:99999/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n');
      });
      let data = '';
      socket.setEncoding('utf8');
      socket.setTimeout(2_000, () => socket.destroy());
      socket.on('data', (chunk) => (data += chunk));
      socket.on('close', () => resolve(data));
    });
    expect(response).toMatch(/^HTTP\/1\.1 400 /);
  });

  it('rejects /mcp without a valid S2S header', async () => {
    const port = await listen();
    expect((await post(port, listTools, gatewayHeaders)).status).toBe(401);
    expect((await post(port, listTools, { ...gatewayHeaders, 'x-gateway-s2s': mint('wrong-secret-wrong-secret-wrong-secret') })).status).toBe(401);
    expect((await post(port, listTools, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET, Math.floor(Date.now() / 1000) - 3600) })).status).toBe(401);
  });

  it('enforces MCP_ALLOWED_HOSTS before anything else', async () => {
    const port = await listen({ allowedHosts: new Set(['jamf-mcp.internal']) });
    const res = await post(port, listTools, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) });
    expect(res.status).toBe(403);
  });

  it('allows a matching Host (with or without port)', async () => {
    const port = await listen({ allowedHosts: new Set(['127.0.0.1']) });
    const res = await post(port, listTools, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) });
    expect(res.status).toBe(200);
  });

  it('rejects bodies over 1 MiB with 413', async () => {
    const port = await listen();
    const big = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { pad: 'x'.repeat(1024 * 1024) } });
    const res = await post(port, big, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) });
    expect(res.status).toBe(413);
  });

  it('gateway mode requires all three X-Jamf-* headers', async () => {
    const port = await listen();
    const { 'x-jamf-client-secret': _omit, ...partial } = gatewayHeaders;
    const res = await post(port, listTools, { ...partial, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) });
    expect(res.status).toBe(401);
    expect(await res.text()).toMatch(/X-Jamf-Client-Secret/);
  });

  it('gateway mode rejects unsafe or placeholder base URLs with 400', async () => {
    const port = await listen();
    for (const bad of ['http://contoso.jamfcloud.com', 'https://169.254.169.254', 'https://org.jamfcloud.com']) {
      const res = await post(port, listTools, { ...gatewayHeaders, 'x-jamf-base-url': bad, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) });
      expect(res.status, bad).toBe(400);
    }
  });

  it('gateway mode ignores JAMF_ALLOW_PRIVATE_BASE_URL', async () => {
    process.env.JAMF_ALLOW_PRIVATE_BASE_URL = '1';
    const port = await listen();
    const res = await post(port, listTools, { ...gatewayHeaders, 'x-jamf-base-url': 'https://10.0.0.5', 'x-gateway-s2s': mint(FAKE_S2S_SECRET) });
    expect(res.status).toBe(400);
    delete process.env.JAMF_ALLOW_PRIVATE_BASE_URL;
  });

  it('lists tools and runs a call with per-request header credentials, not env', async () => {
    process.env.AUTH_MODE = 'gateway';
    process.env.JAMF_BASE_URL = 'https://env-tenant.jamfcloud.com';
    process.env.JAMF_CLIENT_ID = 'env-id';
    process.env.JAMF_CLIENT_SECRET = 'env-secret-should-not-be-used';
    const jamfCalls = stubJamfOnly([route('GET', '/api/v1/sites', () => jsonResponse([{ id: '1', name: 'HQ' }]))]);
    const port = await listen();
    const headers = { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) };

    const list = await post(port, listTools, headers);
    expect(list.status).toBe(200);
    const tools = ((await list.json()) as { result: { tools: Array<{ name: string }> } }).result.tools;
    expect(tools.length).toBe(33);

    const fetchMock = globalThis.fetch as unknown as ReturnType<typeof vi.fn>;
    const res = await post(port, callSites, headers);
    const body = (await res.json()) as { result: { content: Array<{ text: string }>; isError?: boolean } };
    expect(body.result.isError).toBeFalsy();
    expect(body.result.content[0].text).toContain('HQ');
    expect(body.result.content[0].text).not.toContain(FAKE_CLIENT_SECRET);
    expect(jamfCalls).toEqual(['POST /api/oauth/token', 'GET /api/v1/sites']);
    const jamfUrls = fetchMock.mock.calls.map((c) => String(c[0])).filter((u) => !u.startsWith('http://127.0.0.1'));
    expect(jamfUrls.every((u) => u.startsWith(CREDS.baseUrl))).toBe(true);
  });

  it('starting in gateway mode locks the process out of env credentials even if AUTH_MODE later changes', async () => {
    await listen();
    process.env.JAMF_BASE_URL = 'https://env-tenant.jamfcloud.com';
    process.env.JAMF_CLIENT_ID = 'env-id';
    process.env.JAMF_CLIENT_SECRET = 'env-secret-should-not-be-used';
    expect(() => resolveCredentials()).toThrow(/Gateway mode requires/);
  });

  describe('X-Conduit-Tool-Tiers (reduce-only)', () => {
    afterEach(() => {
      delete process.env.JAMF_TOOL_TIERS;
      resetToolsets();
    });

    async function listWith(port: number, extra: Record<string, string>): Promise<string[]> {
      const res = await post(port, listTools, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET), ...extra });
      expect(res.status).toBe(200);
      return ((await res.json()) as { result: { tools: Array<{ name: string }> } }).result.tools.map((t) => t.name);
    }

    async function callWith(port: number, name: string, extra: Record<string, string>) {
      const body = JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name, arguments: { id: '1', confirm: true } } });
      const res = await post(port, body, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET), ...extra });
      return ((await res.json()) as { result: { content: Array<{ text: string }>; isError?: boolean } }).result;
    }

    it('narrows tools/list and dispatch to the intersection', async () => {
      process.env.JAMF_TOOL_TIERS = 'read,write';
      resetToolsets();
      const jamfCalls = stubJamfOnly([]);
      const port = await listen();
      expect(await listWith(port, {})).toHaveLength(33);
      const readOnly = await listWith(port, { 'x-conduit-tool-tiers': 'read' });
      expect(readOnly).toHaveLength(22);
      expect(readOnly).not.toContain('jamf_assign_computer');
      const denied = await callWith(port, 'jamf_redeploy_management_framework', { 'x-conduit-tool-tiers': 'read' });
      expect(denied.isError).toBe(true);
      expect(denied.content[0].text).toBe('Error: Unknown tool: jamf_redeploy_management_framework');
      expect(jamfCalls).toEqual([]);
    });

    it('cannot raise tiers above JAMF_TOOL_TIERS', async () => {
      process.env.JAMF_TOOL_TIERS = 'read';
      resetToolsets();
      const jamfCalls = stubJamfOnly([]);
      const port = await listen();
      for (const header of ['read,write,admin', 'admin', 'write', 'READ, ADMIN', 'read,admin,root']) {
        const names = await listWith(port, { 'x-conduit-tool-tiers': header });
        expect(names.length, header).toBeLessThanOrEqual(22);
        expect(names.some((n) => /wipe|delete|assign/.test(n)), header).toBe(false);
      }
      const denied = await callWith(port, 'jamf_wipe_computer', { 'x-conduit-tool-tiers': 'read,write,admin' });
      expect(denied.isError).toBe(true);
      expect(denied.content[0].text).toMatch(/Unknown tool/);
      expect(jamfCalls).toEqual([]);
    });

    it('admin configured but header omits it: admin tools are hidden and uncallable', async () => {
      process.env.JAMF_TOOL_TIERS = 'read,write,admin';
      resetToolsets();
      const jamfCalls = stubJamfOnly([]);
      const port = await listen();
      expect(await listWith(port, {})).toHaveLength(46);
      expect(await listWith(port, { 'x-conduit-tool-tiers': 'read,write' })).toHaveLength(33);
      const denied = await callWith(port, 'jamf_delete_computer', { 'x-conduit-tool-tiers': 'read,write' });
      expect(denied.isError).toBe(true);
      expect(jamfCalls).toEqual([]);
    });

    it('a present header naming nothing valid (or empty) exposes no tools', async () => {
      process.env.JAMF_TOOL_TIERS = 'read,write';
      resetToolsets();
      const port = await listen();
      expect(await listWith(port, { 'x-conduit-tool-tiers': '' })).toEqual([]);
      expect(await listWith(port, { 'x-conduit-tool-tiers': 'superuser' })).toEqual([]);
    });
  });

  it('rejects non-POST methods on the stateless endpoint', async () => {
    const port = await listen();
    const res = await realFetch(`http://127.0.0.1:${port}/mcp`, { method: 'GET', headers: { 'x-gateway-s2s': mint(FAKE_S2S_SECRET) } });
    expect(res.status).toBe(405);
  });
});
