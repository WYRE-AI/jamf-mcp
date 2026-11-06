export type ToolTier = 'read' | 'write' | 'admin';

export const ALL_TIERS: readonly ToolTier[] = ['read', 'write', 'admin'];

/** Admin is never on unless named explicitly. */
export const DEFAULT_TIERS: readonly ToolTier[] = ['read', 'write'];

/**
 * Parses JAMF_TOOL_TIERS (comma-separated subset of read,write,admin).
 * Unset or blank means DEFAULT_TIERS. An unknown value throws so a typo such
 * as `admn` fails loudly at startup instead of silently changing the surface.
 */
export function parseToolTiers(raw: string | undefined): ReadonlySet<ToolTier> {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return new Set(DEFAULT_TIERS);
  const tiers = new Set<ToolTier>();
  for (const part of trimmed.split(',')) {
    const value = part.trim().toLowerCase();
    if (!value) continue;
    if (!(ALL_TIERS as readonly string[]).includes(value)) {
      throw new Error(`Invalid JAMF_TOOL_TIERS entry "${value}". Allowed: ${ALL_TIERS.join(', ')}.`);
    }
    tiers.add(value as ToolTier);
  }
  if (tiers.size === 0) return new Set(DEFAULT_TIERS);
  return tiers;
}

function positiveInt(raw: string | undefined, fallback: number, max: number): number {
  const n = Number.parseInt((raw ?? '').trim(), 10);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.min(n, max);
}

export const MAX_BODY_BYTES = 1024 * 1024;

export function requestTimeoutMs(): number {
  return positiveInt(process.env.JAMF_REQUEST_TIMEOUT_MS, 30_000, 120_000);
}

export function maxResponseChars(): number {
  return positiveInt(process.env.JAMF_MAX_RESPONSE_CHARS, 60_000, 1_000_000);
}

export function tokenCacheMax(): number {
  return positiveInt(process.env.JAMF_TOKEN_CACHE_MAX, 256, 10_000);
}

export function isGatewayMode(): boolean {
  return process.env.AUTH_MODE === 'gateway';
}

/**
 * Local/on-prem escape hatch for private or loopback Jamf hosts and plain
 * http. Ignored in gateway mode: a tenant-supplied header must never reach
 * the sidecar's own network.
 */
export function allowPrivateBaseUrl(): boolean {
  return !isGatewayMode() && process.env.JAMF_ALLOW_PRIVATE_BASE_URL === '1';
}
