import { isIP } from 'node:net';
import { UnsafeBaseUrlError } from './types.js';

/**
 * Hostnames that appear in Jamf's own docs, our README/.env.example, or
 * common copy-paste templates. A sidecar pointed at one of these is
 * misconfigured, and in gateway mode it would also mean Conduit forwarded
 * an unvalidated value.
 */
const PLACEHOLDER_HOSTS = new Set([
  'yourserver.jamfcloud.com',
  'your-server.jamfcloud.com',
  'yourinstance.jamfcloud.com',
  'your-instance.jamfcloud.com',
  'yourorg.jamfcloud.com',
  'your-org.jamfcloud.com',
  'yourcompany.jamfcloud.com',
  'your-company.jamfcloud.com',
  'org.jamfcloud.com',
  'example.jamfcloud.com',
  'instance.jamfcloud.com',
  'tenant.jamfcloud.com',
  'jamfcloud.com',
  'yourjamfproserver.jamf',
  'yourjamfprourl.jamf',
]);

const RESERVED_SUFFIXES = ['.example', '.invalid', '.test', '.localhost', '.local', '.internal', '.home.arpa'];

const EXAMPLE_DOMAINS = ['example.com', 'example.net', 'example.org'];

function isPlaceholderHost(host: string): boolean {
  if (PLACEHOLDER_HOSTS.has(host)) return true;
  if (/[<>{}]|changeme|change-me|replace-me|placeholder/.test(host)) return true;
  return EXAMPLE_DOMAINS.some((d) => host === d || host.endsWith(`.${d}`));
}

function ipv4ToInt(ip: string): number {
  return ip.split('.').reduce((acc, octet) => (acc << 8) + Number(octet), 0) >>> 0;
}

const PRIVATE_V4: Array<[string, number]> = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];

function isPrivateIpv4(ip: string): boolean {
  const value = ipv4ToInt(ip);
  return PRIVATE_V4.some(([base, bits]) => {
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return (value & mask) === (ipv4ToInt(base) & mask);
  });
}

function isPrivateIpv6(ip: string): boolean {
  const v = ip.toLowerCase();
  if (v === '::' || v === '::1') return true;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(v);
  if (mapped) return isPrivateIpv4(mapped[1]);
  if (/^::ffff:/.test(v)) return true;
  return /^(fc|fd|fe8|fe9|fea|feb|ff)/.test(v);
}

function isPrivateHost(host: string): boolean {
  if (host === 'localhost' || RESERVED_SUFFIXES.some((s) => host.endsWith(s))) return true;
  const kind = isIP(host);
  if (kind === 4) return isPrivateIpv4(host);
  if (kind === 6) return isPrivateIpv6(host);
  return false;
}

const SAFE_PATH = /^(\/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*\/?$/;

export interface BaseUrlOptions {
  /** Permit http:, loopback, and private ranges. Local/on-prem development only. */
  allowPrivate?: boolean;
}

/**
 * Validates a tenant's Jamf Pro base URL and returns it normalized
 * (origin + optional context path, no trailing slash). Throws
 * UnsafeBaseUrlError with a message that is safe to show the caller.
 *
 * Literal private/loopback/link-local addresses are refused, but DNS names
 * are not resolved here, so a public name that resolves to a private
 * address is not caught. Conduit's `rejectIfUnsafeBaseUrl` is the
 * primary SSRF control; this is defense in depth.
 */
export function normalizeBaseUrl(raw: string | undefined, options: BaseUrlOptions = {}): string {
  const value = (raw ?? '').trim();
  if (!value) throw new UnsafeBaseUrlError('Jamf Pro base URL is empty.');
  if (value.length > 2048) throw new UnsafeBaseUrlError('Jamf Pro base URL is too long.');

  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new UnsafeBaseUrlError('Jamf Pro base URL is not a valid absolute URL.');
  }

  const allowPrivate = options.allowPrivate === true;
  if (url.protocol !== 'https:' && !(allowPrivate && url.protocol === 'http:')) {
    throw new UnsafeBaseUrlError('Jamf Pro base URL must use https://.');
  }
  if (url.username || url.password) {
    throw new UnsafeBaseUrlError('Jamf Pro base URL must not contain embedded credentials.');
  }
  if (url.search || url.hash || value.includes('?') || value.includes('#')) {
    throw new UnsafeBaseUrlError('Jamf Pro base URL must not contain a query string or fragment.');
  }
  if (!SAFE_PATH.test(url.pathname) || /(\/|\\|%2f|%5c)(\.|%2e){1,2}(\/|\\|%2f|%5c|$)/i.test(value)) {
    throw new UnsafeBaseUrlError('Jamf Pro base URL has an unsupported path.');
  }

  const host = url.hostname.toLowerCase().replace(/^\[(.*)\]$/, '$1').replace(/\.$/, '');
  if (!host) throw new UnsafeBaseUrlError('Jamf Pro base URL has no host.');
  if (isPlaceholderHost(host)) {
    throw new UnsafeBaseUrlError(
      'Jamf Pro base URL is a placeholder. Set it to your Jamf Pro server, e.g. https://<your-org>.jamfcloud.com.'
    );
  }
  if (!allowPrivate && isPrivateHost(host)) {
    throw new UnsafeBaseUrlError('Jamf Pro base URL points at a private, loopback, or reserved address.');
  }

  const path = url.pathname.replace(/\/+$/, '');
  return `${url.protocol}//${url.host.toLowerCase()}${path}`;
}
