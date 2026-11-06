import { afterEach, describe, expect, it, vi } from 'vitest';
import { resetTokenCache } from '../auth.js';
import { DEFAULT_TIERS, parseToolTiers } from '../config.js';
import { ALL_TOOL_DEFS, buildToolset, pickDeclaredArgs } from '../tools/index.js';
import { CREDS, mockJamf, textOf } from './helpers.js';

/** Admin-tier tools that send nothing and hand the action to a human operator in the Jamf Pro console. */
const OUT_OF_BAND_ADMIN = new Set(['jamf_prepare_computer_lock']);

const count = (tier: string) => ALL_TOOL_DEFS.filter((d) => d.tier === tier).length;

afterEach(() => {
  vi.unstubAllGlobals();
  for (const k of ['JAMF_BASE_URL', 'JAMF_CLIENT_ID', 'JAMF_CLIENT_SECRET', 'AUTH_MODE']) delete process.env[k];
  resetTokenCache();
});

function useEnvCreds() {
  process.env.JAMF_BASE_URL = CREDS.baseUrl;
  process.env.JAMF_CLIENT_ID = CREDS.clientId;
  process.env.JAMF_CLIENT_SECRET = CREDS.clientSecret;
}

describe('tool tiers', () => {
  it('pins the tier counts', () => {
    expect({ read: count('read'), write: count('write'), admin: count('admin') }).toEqual({ read: 21, write: 11, admin: 13 });
  });

  it('defaults to read+write and never enables admin implicitly', () => {
    expect([...parseToolTiers(undefined)].sort()).toEqual([...DEFAULT_TIERS].sort());
    expect([...parseToolTiers('  ')].sort()).toEqual([...DEFAULT_TIERS].sort());
    const names = buildToolset(parseToolTiers(undefined)).tools.map((t) => t.name);
    expect(names).toHaveLength(32);
    expect(names).not.toContain('jamf_wipe_computer');
  });

  it('read-only deployments expose only read tools', () => {
    const ts = buildToolset(parseToolTiers('read'));
    expect(ts.tools).toHaveLength(21);
    expect(ts.tools.every((t) => t.annotations?.readOnlyHint === true)).toBe(true);
  });

  it('admin appears only when named', () => {
    expect(buildToolset(parseToolTiers('read,write,admin')).tools).toHaveLength(45);
  });

  it('rejects unknown tier names', () => {
    expect(() => parseToolTiers('read,admn')).toThrow(/Invalid JAMF_TOOL_TIERS/);
  });

  it('a disabled tool is indistinguishable from an unknown one', async () => {
    const ts = buildToolset(parseToolTiers(undefined));
    const res = await ts.dispatch('jamf_wipe_computer', { id: '1', confirm: true });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toBe('Error: Unknown tool: jamf_wipe_computer');
  });

  it('every tool is jamf_-prefixed, unique, and annotated consistently with its tier', () => {
    const names = ALL_TOOL_DEFS.map((d) => d.tool.name);
    expect(new Set(names).size).toBe(names.length);
    for (const d of ALL_TOOL_DEFS) {
      expect(d.tool.name).toMatch(/^jamf_[a-z_]+$/);
      if (OUT_OF_BAND_ADMIN.has(d.tool.name)) {
        expect(d.tier).toBe('admin');
        expect(d.tool.annotations?.readOnlyHint).toBe(true);
        continue;
      }
      if (d.tier === 'read') expect(d.tool.annotations?.readOnlyHint).toBe(true);
      else expect(d.tool.annotations?.readOnlyHint).toBe(false);
      if (d.tier === 'admin') {
        expect(d.tool.annotations?.destructiveHint).toBe(true);
        expect(d.tool.description).toMatch(/^⚠ (DESTRUCTIVE|HIGH-IMPACT)/);
        expect(d.tool.inputSchema.required).toContain('confirm');
      }
    }
  });

  it('no tool accepts a PIN or passcode from the model', () => {
    for (const d of ALL_TOOL_DEFS) {
      const props = (d.tool.inputSchema.properties ?? {}) as Record<string, { pattern?: string }>;
      for (const [key, schema] of Object.entries(props)) {
        expect(key, d.tool.name).not.toMatch(/pin|passcode|password/i);
        expect(schema.pattern ?? '', `${d.tool.name}.${key}`).not.toMatch(/\{6\}/);
      }
    }
  });

  it('wipe/lock/unmanage/delete and API role changes are admin-only', () => {
    const adminOnly = ALL_TOOL_DEFS.filter((d) => /wipe|lock|unmanage|delete|api_role|api_integration/.test(d.tool.name));
    expect(adminOnly.length).toBeGreaterThan(0);
    for (const d of adminOnly) expect(d.tier, d.tool.name).toBe('admin');
  });

  it('admin tools refuse to run without confirm:true and never reach Jamf', async () => {
    useEnvCreds();
    const jamf = mockJamf();
    const ts = buildToolset(parseToolTiers('read,write,admin'));
    const res = await ts.dispatch('jamf_delete_computer', { id: '5' });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/"confirm": true/);
    const res2 = await ts.dispatch('jamf_delete_computer', { id: '5', confirm: 'yes' });
    expect(res2.isError).toBe(true);
    expect(jamf.calls).toHaveLength(0);
  });
});

describe('argument forwarding', () => {
  it('drops undeclared arguments before the handler runs', () => {
    const tool = ALL_TOOL_DEFS.find((d) => d.tool.name === 'jamf_get_user')!.tool;
    expect(pickDeclaredArgs(tool, { id: '1', __proto__: { x: 1 }, baseUrl: 'https://evil.example.net', extra: 2 })).toEqual({ id: '1' });
    expect(pickDeclaredArgs(tool, ['nope'])).toEqual({});
  });

  it('an undeclared path-ish argument cannot alter the request', async () => {
    useEnvCreds();
    const jamf = mockJamf([(c) => (c.url.pathname === '/api/v1/users/3' ? new Response('{"id":"3"}', { headers: { 'content-type': 'application/json' } }) : undefined)]);
    const ts = buildToolset(parseToolTiers('read'));
    const res = await ts.dispatch('jamf_get_user', { id: '3', path: '/api/v1/api-roles', filter: 'x' });
    expect(res.isError).toBeFalsy();
    expect(jamf.apiCalls().map((c) => c.url.pathname)).toEqual(['/api/v1/users/3']);
    expect(jamf.apiCalls()[0].url.search).toBe('');
  });
});

describe('credentials', () => {
  it('missing credentials yield isError (mcp-assert baseline)', async () => {
    const res = await buildToolset(parseToolTiers(undefined)).dispatch('jamf_search_computers', {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/No Jamf Pro credentials configured/);
  });

  it('a placeholder JAMF_BASE_URL yields isError in stdio without calling out', async () => {
    useEnvCreds();
    process.env.JAMF_BASE_URL = 'https://yourServer.jamfcloud.com';
    const jamf = mockJamf();
    const res = await buildToolset(parseToolTiers(undefined)).dispatch('jamf_list_sites', {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/placeholder/);
    expect(jamf.calls).toHaveLength(0);
  });

  it('gateway mode never falls back to JAMF_* env vars', async () => {
    useEnvCreds();
    process.env.AUTH_MODE = 'gateway';
    const jamf = mockJamf();
    const res = await buildToolset(parseToolTiers(undefined)).dispatch('jamf_list_sites', {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/Gateway mode requires X-Jamf-Base-Url/);
    expect(jamf.calls).toHaveLength(0);
  });
});
