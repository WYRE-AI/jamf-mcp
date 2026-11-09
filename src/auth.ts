/**
 * OAuth 2.0 client_credentials exchange against `<baseUrl>/api/oauth/token`
 * (Jamf Pro API Clients). Tokens are short-lived (the API client's
 * "Access Token Lifetime", often minutes), so they are cached per
 * credential set and refreshed shortly before expiry.
 */
import { createHmac, randomBytes } from 'node:crypto';
import { tokenCacheMax } from './config.js';
import { outboundFetch, outboundSignal, readBoundedText } from './egress.js';
import { JamfApiError, JamfAuthError, JamfRateLimitError, UnsafeBaseUrlError } from './types.js';
import type { JamfCredentials } from './types.js';
import { logger } from './utils/logger.js';

interface CachedToken {
  accessToken: string;
  expiresAt: number;
}

/**
 * Cache keys are HMAC-SHA256 over baseUrl, clientId and clientSecret with a
 * per-process random key. Including the secret means a caller presenting a
 * known clientId with a wrong secret can never be handed another caller's
 * cached token; hashing means no raw credential sits in the Map's keys.
 */
const CACHE_KEY_SECRET = randomBytes(32);

const TOKEN_RESPONSE_MAX_BYTES = 64 * 1024;

const tokenCache = new Map<string, CachedToken>();
const inflight = new Map<string, Promise<CachedToken>>();

export function cacheKey(creds: JamfCredentials): string {
  return createHmac('sha256', CACHE_KEY_SECRET)
    .update(creds.baseUrl)
    .update('\u0000')
    .update(creds.clientId)
    .update('\u0000')
    .update(creds.clientSecret)
    .digest('hex');
}

function lruGet(key: string): CachedToken | undefined {
  const hit = tokenCache.get(key);
  if (!hit) return undefined;
  if (hit.expiresAt <= Date.now()) {
    tokenCache.delete(key);
    return undefined;
  }
  tokenCache.delete(key);
  tokenCache.set(key, hit);
  return hit;
}

function lruSet(key: string, token: CachedToken): void {
  tokenCache.delete(key);
  tokenCache.set(key, token);
  const max = tokenCacheMax();
  while (tokenCache.size > max) {
    const oldest = tokenCache.keys().next().value;
    if (oldest === undefined) break;
    tokenCache.delete(oldest);
  }
}

function retryAfter(res: Response): number | undefined {
  const n = Number.parseInt(res.headers.get('retry-after') ?? '', 10);
  return Number.isFinite(n) && n >= 0 ? n : undefined;
}

async function fetchToken(creds: JamfCredentials): Promise<CachedToken> {
  const body = new URLSearchParams({
    grant_type: 'client_credentials',
    client_id: creds.clientId,
    client_secret: creds.clientSecret,
  });

  let res: Response;
  try {
    // The exchange is shared by concurrent callers, so one caller cancelling must not abort it for the rest.
    res = await outboundFetch(`${creds.baseUrl}/api/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: body.toString(),
      signal: outboundSignal({ ignoreCaller: true }),
    });
  } catch (err) {
    if (err instanceof UnsafeBaseUrlError || err instanceof JamfApiError) throw err;
    throw new JamfApiError(`Could not reach Jamf Pro for token exchange: ${(err as Error).name}.`);
  }

  if (!res.ok) await res.body?.cancel().catch(() => undefined);
  if (res.status >= 300 && res.status < 400) {
    throw new JamfApiError(`Jamf Pro token endpoint redirected (HTTP ${res.status}); refusing to follow. Check the base URL.`, res.status);
  }
  if (res.status === 400 || res.status === 401 || res.status === 403) {
    throw new JamfAuthError(
      `Jamf Pro rejected the API client credentials (HTTP ${res.status}). Check the client ID/secret and that the API client is enabled.`
    );
  }
  if (res.status === 429) {
    throw new JamfRateLimitError('Jamf Pro rate-limited the token request (HTTP 429).', retryAfter(res));
  }
  if (!res.ok) {
    throw new JamfApiError(`Jamf Pro token request failed (HTTP ${res.status}).`, res.status);
  }

  let data: { access_token?: unknown; expires_in?: unknown };
  const text = await readBoundedText(res, TOKEN_RESPONSE_MAX_BYTES, 'the token request');
  try {
    data = JSON.parse(text) as typeof data;
  } catch {
    throw new JamfApiError('Jamf Pro token response was not JSON. Check the base URL points at Jamf Pro.');
  }
  if (typeof data.access_token !== 'string' || data.access_token.length === 0) {
    throw new JamfAuthError('Jamf Pro token response did not include an access_token.');
  }
  const lifetime = typeof data.expires_in === 'number' && data.expires_in > 0 ? data.expires_in : 60;
  const skew = Math.min(30, Math.floor(lifetime * 0.2));
  return { accessToken: data.access_token, expiresAt: Date.now() + (lifetime - skew) * 1000 };
}

/** Returns a valid bearer token, fetching one if none is cached. Concurrent callers with the same credentials share one exchange. */
export async function getAccessToken(creds: JamfCredentials): Promise<string> {
  const key = cacheKey(creds);
  const cached = lruGet(key);
  if (cached) return cached.accessToken;

  let pending = inflight.get(key);
  if (!pending) {
    pending = fetchToken(creds).finally(() => inflight.delete(key));
    inflight.set(key, pending);
  }
  const token = await pending;
  lruSet(key, token);
  logger.debug('Fetched Jamf Pro access token', { host: new URL(creds.baseUrl).host });
  return token.accessToken;
}

/** Drops the cached token so the next call re-authenticates (used after a 401 on a token our clock still trusts). */
export function invalidateToken(creds: JamfCredentials): void {
  tokenCache.delete(cacheKey(creds));
}

/** Test-only. */
export function resetTokenCache(): void {
  tokenCache.clear();
  inflight.clear();
}

/** Test-only. */
export function tokenCacheSize(): number {
  return tokenCache.size;
}
