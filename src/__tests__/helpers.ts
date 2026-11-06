import { vi } from 'vitest';
import type { CallToolResult } from '../tools/types.js';
import type { JamfCredentials } from '../types.js';

/**
 * Every fake credential used by the test suite lives here. .gitleaks.toml
 * allowlists these exact strings and nothing broader.
 */
export const FAKE_BASE_URL = 'https://contoso-test.jamfcloud.com';
export const FAKE_CLIENT_ID = 'test-client-id-0000';
export const FAKE_CLIENT_SECRET = 'test-client-secret-not-real-9f8e7d';
export const FAKE_TOKEN = 'test-access-token-1';
export const FAKE_TOKEN_2 = 'test-access-token-2';
export const FAKE_S2S_SECRET = 'test-s2s-7Hq2Lw9Zr4Kx8Mv3Nb6Pc1Td5Fg0Yj';
export const FAKE_JWT = 'eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.SflKxwRJSMeKKF2Q';

export const CREDS: JamfCredentials = { baseUrl: FAKE_BASE_URL, clientId: FAKE_CLIENT_ID, clientSecret: FAKE_CLIENT_SECRET };

export function textOf(result: CallToolResult): string {
  const block = result.content?.[0];
  if (!block || block.type !== 'text') throw new Error(`Expected text content, got ${JSON.stringify(block)}`);
  return block.text;
}

export function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });
}

export function tokenResponse(token = FAKE_TOKEN, expiresIn = 1200): Response {
  return jsonResponse({ access_token: token, token_type: 'Bearer', expires_in: expiresIn, scope: 'api-role:1' });
}

export interface RecordedCall {
  method: string;
  url: URL;
  headers: Record<string, string>;
  body: string | undefined;
}

type Route = (call: RecordedCall) => Response | undefined | Promise<Response | undefined>;

/**
 * Installs a fetch stub that answers the OAuth token endpoint automatically
 * and routes everything else through `routes` in order. Unmatched requests
 * fail the test loudly with a 599.
 */
export function mockJamf(routes: Route[] = [], opts: { tokens?: string[] } = {}) {
  const calls: RecordedCall[] = [];
  const tokens = [...(opts.tokens ?? [FAKE_TOKEN])];
  const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((v, k) => (headers[k] = v));
    const body = init?.body === undefined || init.body === null ? undefined : String(init.body);
    const call: RecordedCall = { method: init?.method ?? 'GET', url, headers, body };
    calls.push(call);
    if (url.pathname === '/api/oauth/token') return tokenResponse(tokens.length > 1 ? tokens.shift() : tokens[0]);
    for (const route of routes) {
      const res = await route(call);
      if (res) return res;
    }
    return new Response(`unmatched ${call.method} ${url.pathname}`, { status: 599 });
  });
  vi.stubGlobal('fetch', fetchMock);
  return {
    calls,
    fetchMock,
    apiCalls: () => calls.filter((c) => c.url.pathname !== '/api/oauth/token'),
    tokenCalls: () => calls.filter((c) => c.url.pathname === '/api/oauth/token'),
  };
}

export function route(method: string, pathname: string | RegExp, respond: (call: RecordedCall) => Response): Route {
  return (call) => {
    if (call.method !== method) return undefined;
    const match = typeof pathname === 'string' ? call.url.pathname === pathname : pathname.test(call.url.pathname);
    return match ? respond(call) : undefined;
  };
}
