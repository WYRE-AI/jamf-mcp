import { AsyncLocalStorage } from 'node:async_hooks';
import { getAccessToken, invalidateToken } from './auth.js';
import { normalizeBaseUrl } from './base-url.js';
import { allowPrivateBaseUrl, isGatewayMode, maxUpstreamBytes } from './config.js';
import { outboundFetch, outboundSignal, readBoundedText } from './egress.js';
import { redactText, truncate } from './redact.js';
import {
  ArgumentError,
  JamfApiError,
  JamfAuthError,
  JamfNotFoundError,
  JamfPermissionError,
  JamfRateLimitError,
  UnsafeBaseUrlError,
} from './types.js';
import type { JamfCredentials } from './types.js';
import { assertSafePathSegment } from './validate.js';

/**
 * Request-scoped credentials. In gateway mode the HTTP layer opens a context
 * per request with runWithCredentials(); there is no fallback to the process
 * environment. In stdio/env mode, JAMF_* is read from the environment on each
 * call and never written back.
 */
const credStore = new AsyncLocalStorage<JamfCredentials>();

export function runWithCredentials<T>(creds: JamfCredentials, fn: () => T): T {
  return credStore.run(creds, fn);
}

export class MissingCredentialsError extends Error {}

export function resolveCredentials(): JamfCredentials {
  const scoped = credStore.getStore();
  if (scoped) return scoped;
  if (isGatewayMode()) {
    throw new MissingCredentialsError(
      'No Jamf Pro credentials on this request. Gateway mode requires X-Jamf-Base-Url, X-Jamf-Client-Id, and X-Jamf-Client-Secret.'
    );
  }
  const baseUrl = process.env.JAMF_BASE_URL?.trim();
  const clientId = process.env.JAMF_CLIENT_ID?.trim();
  const clientSecret = process.env.JAMF_CLIENT_SECRET?.trim();
  if (!baseUrl || !clientId || !clientSecret) {
    throw new MissingCredentialsError(
      'No Jamf Pro credentials configured. Set JAMF_BASE_URL, JAMF_CLIENT_ID, and JAMF_CLIENT_SECRET (an API Client from Settings > System > API Roles and Clients).'
    );
  }
  return { baseUrl: normalizeBaseUrl(baseUrl, { allowPrivate: allowPrivateBaseUrl() }), clientId, clientSecret };
}

/** A pre-validated path fragment inserted verbatim by `path`. */
export class RawSegment {
  constructor(readonly value: string) {}
}

/** Comma-joined numeric id list for Classic `/id/1,2,3` endpoints. */
export function idListSegment(ids: readonly string[]): RawSegment {
  for (const id of ids) {
    if (!/^[0-9]{1,12}$/.test(id)) throw new ArgumentError('Device ids must be numeric.');
  }
  return new RawSegment(ids.join(','));
}

/**
 * Tagged template for endpoint paths. Every interpolated value must be a
 * single safe path segment and is percent-encoded; only RawSegment values
 * built by this module bypass encoding.
 */
export function path(strings: TemplateStringsArray, ...values: Array<string | RawSegment>): string {
  let out = strings[0];
  values.forEach((value, i) => {
    out += value instanceof RawSegment ? value.value : encodeURIComponent(assertSafePathSegment(String(value)));
    out += strings[i + 1];
  });
  return out;
}

export type QueryValue = string | number | boolean | undefined | readonly string[];

export interface JamfRequest {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  path: string;
  query?: Record<string, QueryValue>;
  json?: unknown;
  xml?: string;
}

function buildUrl(creds: JamfCredentials, req: JamfRequest): string {
  const qs = new URLSearchParams();
  for (const [key, value] of Object.entries(req.query ?? {})) {
    if (value === undefined) continue;
    if (Array.isArray(value)) {
      for (const item of value) qs.append(key, item);
    } else {
      qs.append(key, String(value));
    }
  }
  const q = qs.toString();
  return `${creds.baseUrl}${req.path}${q ? `?${q}` : ''}`;
}

async function send(creds: JamfCredentials, req: JamfRequest, token: string): Promise<Response> {
  const headers: Record<string, string> = { Authorization: `Bearer ${token}`, Accept: 'application/json' };
  let body: string | undefined;
  if (req.json !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(req.json);
  } else if (req.xml !== undefined) {
    headers['Content-Type'] = 'application/xml';
    body = req.xml;
  }
  try {
    return await outboundFetch(buildUrl(creds, req), { method: req.method ?? 'GET', headers, body, signal: outboundSignal() });
  } catch (err) {
    if (err instanceof UnsafeBaseUrlError || err instanceof JamfApiError) throw err;
    const name = (err as Error).name;
    const where = `${req.method ?? 'GET'} ${req.path}`;
    if (name === 'TimeoutError') throw new JamfApiError(`Jamf Pro did not respond in time (${where}).`);
    if (name === 'AbortError') throw new JamfApiError(`Request cancelled by the client (${where}).`);
    throw new JamfApiError(`Could not reach Jamf Pro (${name}).`);
  }
}

const ERROR_BODY_MAX_BYTES = 64 * 1024;

async function errorDetail(res: Response, creds: JamfCredentials, token: string): Promise<string> {
  const text = await readBoundedText(res, ERROR_BODY_MAX_BYTES, 'an error response').catch(() => '');
  if (!text) return '';
  return ` ${truncate(redactText(text, [creds.clientSecret, token]), 1500)}`;
}

async function discard(res: Response): Promise<void> {
  await res.body?.cancel().catch(() => undefined);
}

/** Sends one request. Retries exactly once with a fresh token on 401. Returns parsed JSON, raw text for non-JSON bodies, or null for empty bodies. */
export async function jamfRequest(creds: JamfCredentials, req: JamfRequest): Promise<unknown> {
  let token = await getAccessToken(creds);
  let res = await send(creds, req, token);

  if (res.status === 401) {
    await res.body?.cancel().catch(() => undefined);
    invalidateToken(creds);
    token = await getAccessToken(creds);
    res = await send(creds, req, token);
  }

  const where = `${req.method ?? 'GET'} ${req.path}`;
  if (res.status >= 300 && res.status < 400) {
    await discard(res);
    throw new JamfApiError(`Jamf Pro redirected ${where} (HTTP ${res.status}); refusing to follow.`, res.status);
  }
  if (res.status === 401) {
    await discard(res);
    invalidateToken(creds);
    throw new JamfAuthError(`Jamf Pro rejected the access token for ${where} (HTTP 401) after one retry.`);
  }
  if (res.status === 403) {
    throw new JamfPermissionError(
      `Jamf Pro denied ${where} (HTTP 403). The API client's role is missing the privilege for this action.${await errorDetail(res, creds, token)}`
    );
  }
  if (res.status === 404) {
    await discard(res);
    throw new JamfNotFoundError(`Jamf Pro returned 404 for ${where}: object not found.`);
  }
  if (res.status === 429) {
    await discard(res);
    const n = Number.parseInt(res.headers.get('retry-after') ?? '', 10);
    throw new JamfRateLimitError(`Jamf Pro rate-limited ${where} (HTTP 429).`, Number.isFinite(n) ? n : undefined);
  }
  if (!res.ok) {
    throw new JamfApiError(`Jamf Pro ${where} failed (HTTP ${res.status}).${await errorDetail(res, creds, token)}`, res.status);
  }

  const text = await readBoundedText(res, maxUpstreamBytes(), where);
  if (!text) return null;
  const type = res.headers.get('content-type') ?? '';
  if (type.includes('json')) {
    try {
      return JSON.parse(text);
    } catch {
      throw new JamfApiError(`Jamf Pro returned malformed JSON for ${where}.`);
    }
  }
  return text;
}
