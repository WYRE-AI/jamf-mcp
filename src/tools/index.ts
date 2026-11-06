import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import { MissingCredentialsError, resolveCredentials } from '../client.js';
import { ALL_TIERS, maxResponseChars, parseToolTiers, type ToolTier } from '../config.js';
import { runWithAbortSignal } from '../egress.js';
import { renderSafe } from '../redact.js';
import {
  ArgumentError,
  JamfApiError,
  JamfAuthError,
  JamfNotFoundError,
  JamfPermissionError,
  JamfRateLimitError,
  UnsafeBaseUrlError,
} from '../types.js';
import type { JamfCredentials } from '../types.js';
import { logger } from '../utils/logger.js';
import { ADMIN_TOOLS } from './admin.js';
import { BACKUP_TOOLS } from './backup.js';
import { COMPUTER_TOOLS } from './computers.js';
import { ENROLLMENT_TOOLS } from './enrollment.js';
import { GROUP_TOOLS } from './groups.js';
import { LOCATION_TOOLS } from './locations.js';
import { MOBILE_DEVICE_TOOLS } from './mobile-devices.js';
import { PATCHING_TOOLS } from './patching.js';
import type { CallToolResult, ToolArgs, ToolDef } from './types.js';
import { USER_TOOLS } from './users.js';

/** Every tool this server knows, in tools/list order. Tier filtering happens in buildToolset. */
export const ALL_TOOL_DEFS: readonly ToolDef[] = [
  ...COMPUTER_TOOLS,
  ...MOBILE_DEVICE_TOOLS,
  ...USER_TOOLS,
  ...PATCHING_TOOLS,
  ...GROUP_TOOLS,
  ...ENROLLMENT_TOOLS,
  ...LOCATION_TOOLS,
  ...BACKUP_TOOLS,
  ...ADMIN_TOOLS,
];

export interface Toolset {
  tiers: ReadonlySet<ToolTier>;
  tools: Tool[];
  dispatch: (name: string, args: unknown, signal?: AbortSignal) => Promise<CallToolResult>;
}

function errorResult(message: string): CallToolResult {
  return { content: [{ type: 'text', text: `Error: ${message}` }], isError: true };
}

/** Keeps only arguments declared in the tool's input schema; anything else never reaches a handler or Jamf. */
export function pickDeclaredArgs(tool: Tool, args: unknown): ToolArgs {
  const declared = Object.keys(tool.inputSchema.properties ?? {});
  const source = args && typeof args === 'object' && !Array.isArray(args) ? (args as ToolArgs) : {};
  const out: ToolArgs = {};
  for (const key of declared) {
    if (Object.prototype.hasOwnProperty.call(source, key)) out[key] = source[key];
  }
  return out;
}

function describeError(err: unknown): string {
  if (err instanceof JamfRateLimitError) {
    return `${err.message}${err.retryAfterSeconds !== undefined ? ` Retry after ${err.retryAfterSeconds}s.` : ''}`;
  }
  if (
    err instanceof ArgumentError ||
    err instanceof MissingCredentialsError ||
    err instanceof UnsafeBaseUrlError ||
    err instanceof JamfAuthError ||
    err instanceof JamfPermissionError ||
    err instanceof JamfNotFoundError ||
    err instanceof JamfApiError
  ) {
    return err.message;
  }
  return 'Unexpected internal error while calling Jamf Pro.';
}

export function buildToolset(tiers: ReadonlySet<ToolTier>): Toolset {
  const enabled = ALL_TOOL_DEFS.filter((d) => tiers.has(d.tier));
  const byName = new Map(enabled.map((d) => [d.tool.name, d]));
  const tools = enabled.map((d) => d.tool);

  async function dispatch(name: string, rawArgs: unknown, signal?: AbortSignal): Promise<CallToolResult> {
    const def = byName.get(name);
    if (!def || !tiers.has(def.tier)) return errorResult(`Unknown tool: ${name}`);

    const started = Date.now();
    let creds: JamfCredentials | undefined;
    try {
      creds = resolveCredentials();
      const resolved = creds;
      const value = await runWithAbortSignal(signal, () => def.handler(pickDeclaredArgs(def.tool, rawArgs), resolved));
      logger.info('Tool call succeeded', { tool: name, tier: def.tier, ms: Date.now() - started });
      return { content: [{ type: 'text', text: renderSafe(value, maxResponseChars(), [creds.clientSecret]) }] };
    } catch (err) {
      const message = renderSafe(describeError(err), 4000, [creds?.clientSecret]);
      logger.warn('Tool call failed', {
        tool: name,
        tier: def.tier,
        ms: Date.now() - started,
        errorType: err instanceof Error ? err.constructor.name : typeof err,
      });
      if (!(err instanceof Error) || err.constructor === Error || err instanceof TypeError) {
        logger.error('Unexpected tool error', { tool: name, error: renderSafe(String(err), 500, [creds?.clientSecret]) });
      }
      return errorResult(message);
    }
  }

  return { tiers, tools, dispatch };
}

let defaultToolset: Toolset | undefined;
const toolsetCache = new Map<string, Toolset>();

/** Toolset for this process, from JAMF_TOOL_TIERS. Built once so tools/list is stable. */
export function getDefaultToolset(): Toolset {
  defaultToolset ??= buildToolset(parseToolTiers(process.env.JAMF_TOOL_TIERS));
  return defaultToolset;
}

/**
 * Toolset for a per-request tier set (already narrowed against the default
 * toolset's tiers by the caller). Tiers outside the process configuration are
 * dropped here as well, so this can never widen the surface.
 */
export function toolsetForTiers(requested: ReadonlySet<ToolTier>): Toolset {
  const base = getDefaultToolset();
  const tiers = ALL_TIERS.filter((t) => base.tiers.has(t) && requested.has(t));
  if (tiers.length === base.tiers.size) return base;
  const key = tiers.join(',');
  let toolset = toolsetCache.get(key);
  if (!toolset) {
    toolset = buildToolset(new Set(tiers));
    toolsetCache.set(key, toolset);
  }
  return toolset;
}

/** Test-only. */
export function resetToolsets(): void {
  defaultToolset = undefined;
  toolsetCache.clear();
}
