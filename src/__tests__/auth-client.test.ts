import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cacheKey, getAccessToken, resetTokenCache, tokenCacheSize } from '../auth.js';
import { jamfRequest } from '../client.js';
import { JamfApiError, JamfAuthError, JamfPermissionError, JamfRateLimitError } from '../types.js';
import { CREDS, FAKE_CLIENT_SECRET, FAKE_TOKEN, FAKE_TOKEN_2, jsonResponse, mockJamf, route } from './helpers.js';

beforeEach(() => resetTokenCache());
afterEach(() => {
  vi.unstubAllGlobals();
  delete process.env.JAMF_TOKEN_CACHE_MAX;
});

describe('OAuth client_credentials exchange', () => {
  it('posts form-encoded credentials to /api/oauth/token without following redirects', async () => {
    const jamf = mockJamf();
    await expect(getAccessToken(CREDS)).resolves.toBe(FAKE_TOKEN);
    const [call] = jamf.tokenCalls();
    expect(call.method).toBe('POST');
    expect(call.url.toString()).toBe(`${CREDS.baseUrl}/api/oauth/token`);
    expect(call.headers['content-type']).toBe('application/x-www-form-urlencoded');
    const form = new URLSearchParams(call.body);
    expect(form.get('grant_type')).toBe('client_credentials');
    expect(form.get('client_id')).toBe(CREDS.clientId);
    expect(form.get('client_secret')).toBe(FAKE_CLIENT_SECRET);
    const init = jamf.fetchMock.mock.calls[0][1] as RequestInit;
    expect(init.redirect).toBe('manual');
  });

  it('caches the token and shares one in-flight exchange between concurrent callers', async () => {
    const jamf = mockJamf();
    const results = await Promise.all([getAccessToken(CREDS), getAccessToken(CREDS), getAccessToken(CREDS)]);
    expect(results).toEqual([FAKE_TOKEN, FAKE_TOKEN, FAKE_TOKEN]);
    await getAccessToken(CREDS);
    expect(jamf.tokenCalls()).toHaveLength(1);
  });

  it('keys the cache on the secret too, so a wrong secret never reuses a good token', async () => {
    const jamf = mockJamf([], { tokens: [FAKE_TOKEN, FAKE_TOKEN_2] });
    await getAccessToken(CREDS);
    await getAccessToken({ ...CREDS, clientSecret: 'a-different-wrong-secret' });
    expect(jamf.tokenCalls()).toHaveLength(2);
    expect(cacheKey(CREDS)).not.toBe(cacheKey({ ...CREDS, clientSecret: 'a-different-wrong-secret' }));
    expect(cacheKey(CREDS)).toMatch(/^[0-9a-f]{64}$/);
    expect(cacheKey(CREDS)).not.toContain(CREDS.clientId);
  });

  it('caps the cache with LRU eviction', async () => {
    process.env.JAMF_TOKEN_CACHE_MAX = '2';
    mockJamf();
    for (const id of ['a', 'b', 'c', 'd']) await getAccessToken({ ...CREDS, clientId: id });
    expect(tokenCacheSize()).toBe(2);
  });

  it('maps a 401 from the token endpoint to JamfAuthError without echoing the secret', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => jsonResponse({ error: 'invalid_client' }, 401)));
    const err = await getAccessToken(CREDS).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(JamfAuthError);
    expect(String((err as Error).message)).not.toContain(FAKE_CLIENT_SECRET);
  });

  it('refuses a redirecting token endpoint', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(null, { status: 302, headers: { Location: 'https://evil.example.net/' } })));
    await expect(getAccessToken(CREDS)).rejects.toThrow(/redirected/);
  });
});

describe('jamfRequest', () => {
  it('sends the bearer token and repeats query arrays', async () => {
    const jamf = mockJamf([route('GET', '/api/v4/computers-inventory', () => jsonResponse({ totalCount: 0, results: [] }))]);
    await jamfRequest(CREDS, { path: '/api/v4/computers-inventory', query: { section: ['GENERAL', 'HARDWARE'], page: 0 } });
    const [call] = jamf.apiCalls();
    expect(call.headers.authorization).toBe(`Bearer ${FAKE_TOKEN}`);
    expect(call.url.searchParams.getAll('section')).toEqual(['GENERAL', 'HARDWARE']);
  });

  it('retries exactly once with a fresh token on 401', async () => {
    let n = 0;
    const jamf = mockJamf([route('GET', '/api/v1/sites', () => (++n === 1 ? new Response('', { status: 401 }) : jsonResponse([])))], {
      tokens: [FAKE_TOKEN, FAKE_TOKEN_2],
    });
    await expect(jamfRequest(CREDS, { path: '/api/v1/sites' })).resolves.toEqual([]);
    const api = jamf.apiCalls();
    expect(api).toHaveLength(2);
    expect(api[0].headers.authorization).toBe(`Bearer ${FAKE_TOKEN}`);
    expect(api[1].headers.authorization).toBe(`Bearer ${FAKE_TOKEN_2}`);
  });

  it('gives up after the single retry', async () => {
    const jamf = mockJamf([route('GET', '/api/v1/sites', () => new Response('', { status: 401 }))]);
    await expect(jamfRequest(CREDS, { path: '/api/v1/sites' })).rejects.toBeInstanceOf(JamfAuthError);
    expect(jamf.apiCalls()).toHaveLength(2);
  });

  it('maps 403 and 429 to distinct errors', async () => {
    mockJamf([
      route('GET', '/api/v1/a', () => new Response('', { status: 403 })),
      route('GET', '/api/v1/b', () => new Response('', { status: 429, headers: { 'Retry-After': '7' } })),
    ]);
    await expect(jamfRequest(CREDS, { path: '/api/v1/a' })).rejects.toBeInstanceOf(JamfPermissionError);
    const err = await jamfRequest(CREDS, { path: '/api/v1/b' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(JamfRateLimitError);
    expect((err as JamfRateLimitError).retryAfterSeconds).toBe(7);
  });

  it('redacts secrets echoed back in vendor error bodies', async () => {
    mockJamf([route('GET', '/api/v1/x', () => new Response(`bad ${FAKE_CLIENT_SECRET} Bearer ${FAKE_TOKEN}`, { status: 500 }))]);
    const err = (await jamfRequest(CREDS, { path: '/api/v1/x' }).catch((e: unknown) => e)) as JamfApiError;
    expect(err).toBeInstanceOf(JamfApiError);
    expect(err.message).not.toContain(FAKE_CLIENT_SECRET);
    expect(err.message).not.toContain(FAKE_TOKEN);
  });

  it('refuses to follow API redirects', async () => {
    mockJamf([route('GET', '/api/v1/x', () => new Response(null, { status: 307, headers: { Location: 'https://evil.example.net' } }))]);
    await expect(jamfRequest(CREDS, { path: '/api/v1/x' })).rejects.toThrow(/refusing to follow/);
  });
});
