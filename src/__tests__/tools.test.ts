import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resetTokenCache } from '../auth.js';
import { parseToolTiers } from '../config.js';
import { buildToolset } from '../tools/index.js';
import { CREDS, FAKE_CLIENT_SECRET, jsonResponse, mockJamf, route, textOf } from './helpers.js';

const ts = buildToolset(parseToolTiers('read,write,admin'));

beforeEach(() => {
  process.env.JAMF_BASE_URL = CREDS.baseUrl;
  process.env.JAMF_CLIENT_ID = CREDS.clientId;
  process.env.JAMF_CLIENT_SECRET = CREDS.clientSecret;
});

afterEach(() => {
  vi.unstubAllGlobals();
  resetTokenCache();
  delete process.env.JAMF_MAX_RESPONSE_CHARS;
});

async function call(name: string, args: Record<string, unknown> = {}) {
  const res = await ts.dispatch(name, args);
  return { res, text: textOf(res), json: () => JSON.parse(textOf(res)) as any };
}

describe('read tools', () => {
  it('jamf_search_computers builds RSQL, sections, paging against /api/v4', async () => {
    const jamf = mockJamf([route('GET', '/api/v4/computers-inventory', () => jsonResponse({ totalCount: 1, results: [{ id: '1' }] }))]);
    const { res, json } = await call('jamf_search_computers', { name: 'MBP-*', username: 'j"smith', pageSize: 10, sort: ['general.name:asc'] });
    expect(res.isError).toBeFalsy();
    expect(json().totalCount).toBe(1);
    const q = jamf.apiCalls()[0].url.searchParams;
    expect(q.get('filter')).toBe('general.name=="MBP-*";userAndLocation.username=="j\\"smith"');
    expect(q.getAll('section')).toEqual(['GENERAL', 'HARDWARE', 'OPERATING_SYSTEM', 'USER_AND_LOCATION']);
    expect(q.get('page-size')).toBe('10');
    expect(q.get('page')).toBe('0');
    expect(q.get('sort')).toBe('general.name:asc');
  });

  it('jamf_list_patch_policies reads rollout counters with paging, sort and filter', async () => {
    const jamf = mockJamf([
      route('GET', '/api/v2/patch-policies', () =>
        jsonResponse({ totalCount: 1, results: [{ id: '1', policyName: 'Chrome', pending: 2, completed: 8, deferred: 0, failed: 1 }] })
      ),
    ]);
    const { res, json } = await call('jamf_list_patch_policies', { filter: 'failed>0', pageSize: 25, sort: ['id:asc'] });
    expect(res.isError).toBeFalsy();
    expect(json().results[0].failed).toBe(1);
    const q = jamf.apiCalls()[0].url.searchParams;
    expect(q.get('filter')).toBe('failed>0');
    expect(q.get('page-size')).toBe('25');
    expect(q.get('sort')).toBe('id:asc');
  });

  it('rejects out-of-range pageSize and unknown sections before calling Jamf', async () => {
    const jamf = mockJamf();
    expect((await call('jamf_search_computers', { pageSize: 5000 })).res.isError).toBe(true);
    expect((await call('jamf_get_computer', { id: '1', sections: ['SECRETS'] })).res.isError).toBe(true);
    expect(jamf.calls).toHaveLength(0);
  });

  it('rejects path traversal in ids before calling Jamf', async () => {
    const jamf = mockJamf();
    for (const id of ['..', '../api-roles', '1/erase', '.']) {
      const { res } = await call('jamf_get_computer', { id });
      expect(res.isError).toBe(true);
    }
    expect(jamf.calls).toHaveLength(0);
  });

  it('jamf_get_policy unwraps and redacts Classic secrets', async () => {
    mockJamf([
      route('GET', '/JSSResource/policies/id/9', () =>
        jsonResponse({ policy: { general: { id: 9, name: 'Patch' }, account_maintenance: { accounts: [{ name: 'admin', password: 'hunter2', password_sha256: 'abc' }] } } })
      ),
    ]);
    const { text, json } = await call('jamf_get_policy', { id: '9' });
    expect(text).not.toContain('hunter2');
    expect(json().general.name).toBe('Patch');
    expect(json().account_maintenance.accounts[0].password).toBe('[REDACTED]');
  });

  it('jamf_list_policies filters client-side', async () => {
    mockJamf([route('GET', '/JSSResource/policies', () => jsonResponse({ policies: [{ id: 1, name: 'Install Zoom' }, { id: 2, name: 'Patch Chrome' }] }))]);
    const out = (await call('jamf_list_policies', { contains: 'chrome' })).json();
    expect(out).toEqual({ totalMatched: 1, returned: 1, items: [{ id: 2, name: 'Patch Chrome' }] });
  });

  it('jamf_search_users maps fields to RSQL on /api/v1/users', async () => {
    const jamf = mockJamf([route('GET', '/api/v1/users', () => jsonResponse({ totalCount: 0, results: [] }))]);
    await call('jamf_search_users', { email: '*@contoso.com' });
    expect(jamf.apiCalls()[0].url.searchParams.get('filter')).toBe('email=="*@contoso.com"');
  });

  it('truncates oversized output after redaction', async () => {
    process.env.JAMF_MAX_RESPONSE_CHARS = '200';
    mockJamf([route('GET', '/api/v1/sites', () => jsonResponse(Array.from({ length: 50 }, (_, i) => ({ id: String(i), name: `Site ${i}` }))))]);
    const { text } = await call('jamf_list_sites');
    expect(text).toMatch(/\[truncated: \d+ more characters omitted/);
  });

  it('never echoes the client secret even if Jamf does', async () => {
    mockJamf([route('GET', '/api/v1/sites', () => jsonResponse([{ id: '1', name: `leak ${FAKE_CLIENT_SECRET}` }]))]);
    expect((await call('jamf_list_sites')).text).not.toContain(FAKE_CLIENT_SECRET);
  });
});

describe('onboard_user write tools', () => {
  it('jamf_create_user posts only declared fields', async () => {
    const jamf = mockJamf([route('POST', '/api/v1/users', () => jsonResponse({ id: '77', href: 'x' }, 201))]);
    const { json } = await call('jamf_create_user', { username: 'jsmith', realname: 'Jo Smith', email: 'jo@contoso.com', isAdmin: true });
    expect(json().id).toBe('77');
    expect(JSON.parse(jamf.apiCalls()[0].body!)).toEqual({ username: 'jsmith', realname: 'Jo Smith', email: 'jo@contoso.com' });
  });

  it('jamf_update_user merges with the current record before PUT', async () => {
    const jamf = mockJamf([
      route('GET', '/api/v1/users/5', () => jsonResponse({ id: '5', username: 'jsmith', realname: 'Jo', email: 'old@contoso.com', phone: '555' })),
      route('PUT', '/api/v1/users/5', (c) => jsonResponse(JSON.parse(c.body!))),
    ]);
    await call('jamf_update_user', { id: '5', email: 'new@contoso.com' });
    const put = jamf.apiCalls().find((c) => c.method === 'PUT')!;
    expect(JSON.parse(put.body!)).toEqual({ username: 'jsmith', realname: 'Jo', email: 'new@contoso.com', phone: '555' });
  });

  it('jamf_assign_computer PATCHes userAndLocation and site on /api/v4', async () => {
    const jamf = mockJamf([route('PATCH', '/api/v4/computers-inventory-detail/12', () => jsonResponse({ id: '12' }))]);
    await call('jamf_assign_computer', { id: '12', username: 'jsmith', email: 'jo@contoso.com', buildingId: '3', siteId: '2' });
    expect(JSON.parse(jamf.apiCalls()[0].body!)).toEqual({
      userAndLocation: { username: 'jsmith', email: 'jo@contoso.com', buildingId: '3' },
      general: { siteId: '2' },
    });
  });

  it('jamf_assign_computer requires at least one field', async () => {
    mockJamf();
    expect((await call('jamf_assign_computer', { id: '12' })).res.isError).toBe(true);
  });

  it('jamf_assign_mobile_device maps to the v2 location shape', async () => {
    const jamf = mockJamf([route('PATCH', '/api/v2/mobile-devices/4', () => jsonResponse({}))]);
    await call('jamf_assign_mobile_device', { id: '4', realName: 'Jo Smith', email: 'jo@contoso.com', phone: '1' });
    expect(JSON.parse(jamf.apiCalls()[0].body!)).toEqual({ location: { realName: 'Jo Smith', emailAddress: 'jo@contoso.com', phoneNumber: '1' } });
  });

  it('jamf_add_computers_to_static_group sends a Classic computer_additions delta', async () => {
    const jamf = mockJamf([
      route('GET', '/JSSResource/computergroups/id/8', () => jsonResponse({ computer_group: { id: 8, name: 'Onboarding', is_smart: false } })),
      route('PUT', '/JSSResource/computergroups/id/8', () => new Response('<computer_group><id>8</id></computer_group>', { status: 201 })),
    ]);
    const { json } = await call('jamf_add_computers_to_static_group', { groupId: '8', computerIds: ['1', '2'] });
    expect(json()).toEqual({ groupId: '8', groupName: 'Onboarding', added: ['1', '2'] });
    const put = jamf.apiCalls().find((c) => c.method === 'PUT')!;
    expect(put.headers['content-type']).toBe('application/xml');
    expect(put.body).toContain('<computer_additions><computer><id>1</id></computer><computer><id>2</id></computer></computer_additions>');
  });

  it('refuses to edit smart group membership', async () => {
    const jamf = mockJamf([route('GET', '/JSSResource/computergroups/id/8', () => jsonResponse({ computer_group: { id: 8, is_smart: true } }))]);
    const { res, text } = await call('jamf_remove_computers_from_static_group', { groupId: '8', computerIds: ['1'] });
    expect(res.isError).toBe(true);
    expect(text).toMatch(/smart group/);
    expect(jamf.apiCalls().filter((c) => c.method === 'PUT')).toHaveLength(0);
  });

  it('jamf_add_serials_to_computer_prestage uses the current versionLock', async () => {
    const jamf = mockJamf([
      route('GET', '/api/v2/computer-prestages/3/scope', () => jsonResponse({ prestageId: '3', assignments: [], versionLock: 4 })),
      route('POST', '/api/v2/computer-prestages/3/scope', () => jsonResponse({ versionLock: 5 })),
    ]);
    await call('jamf_add_serials_to_computer_prestage', { prestageId: '3', serialNumbers: ['c02abc12def3'] });
    expect(JSON.parse(jamf.apiCalls()[1].body!)).toEqual({ serialNumbers: ['C02ABC12DEF3'], versionLock: 4 });
  });
});

describe('patch_device write tools', () => {
  it('jamf_schedule_os_update builds a plan with deferrals', async () => {
    const jamf = mockJamf([route('POST', '/api/v1/managed-software-updates/plans', () => jsonResponse({ plans: [] }, 201))]);
    await call('jamf_schedule_os_update', {
      deviceType: 'computer',
      deviceIds: ['10', '11'],
      updateAction: 'DOWNLOAD_INSTALL_ALLOW_DEFERRAL',
      versionType: 'LATEST_MINOR',
      maxDeferrals: 3,
    });
    expect(JSON.parse(jamf.apiCalls()[0].body!)).toEqual({
      devices: [
        { deviceId: '10', objectType: 'COMPUTER' },
        { deviceId: '11', objectType: 'COMPUTER' },
      ],
      config: { updateAction: 'DOWNLOAD_INSTALL_ALLOW_DEFERRAL', versionType: 'LATEST_MINOR', maxDeferrals: 3 },
    });
  });

  it('jamf_schedule_os_update refuses forced restarts and incomplete configs', async () => {
    const jamf = mockJamf();
    const base = { deviceType: 'computer', deviceIds: ['1'], versionType: 'LATEST_MINOR' };
    expect((await call('jamf_schedule_os_update', { ...base, updateAction: 'DOWNLOAD_INSTALL_RESTART' })).res.isError).toBe(true);
    expect((await call('jamf_schedule_os_update', { ...base, updateAction: 'DOWNLOAD_INSTALL_SCHEDULE' })).res.isError).toBe(true);
    expect((await call('jamf_schedule_os_update', { ...base, updateAction: 'DOWNLOAD_ONLY', versionType: 'SPECIFIC_VERSION' })).res.isError).toBe(true);
    expect(jamf.calls).toHaveLength(0);
  });

  it('jamf_update_mobile_device_inventory sends a comma id list on the Classic command path', async () => {
    const jamf = mockJamf([route('POST', '/JSSResource/mobiledevicecommands/command/UpdateInventory/id/1,2', () => new Response('<ok/>', { status: 201 }))]);
    const { res, json } = await call('jamf_update_mobile_device_inventory', { ids: ['1', '2'] });
    expect(res.isError).toBeFalsy();
    expect(json().mobileDeviceIds).toEqual(['1', '2']);
    expect(jamf.apiCalls()).toHaveLength(1);
  });

  it('jamf_redeploy_management_framework posts to the redeploy endpoint', async () => {
    const jamf = mockJamf([route('POST', '/api/v1/jamf-management-framework/redeploy/7', () => jsonResponse({ deviceId: '7', commandUuid: 'u' }, 202))]);
    await call('jamf_redeploy_management_framework', { id: '7' });
    expect(jamf.apiCalls()).toHaveLength(1);
  });
});

describe('admin tools (when enabled)', () => {
  it('there is no model-callable Mac lock that takes a PIN', async () => {
    const jamf = mockJamf();
    const { res } = await call('jamf_lock_computer', { id: '5', pin: '123456', confirm: true });
    expect(res.isError).toBe(true);
    expect(jamf.calls).toHaveLength(0);
  });

  it('jamf_prepare_computer_lock sends no MDM command and returns an operator link', async () => {
    const jamf = mockJamf([
      route('GET', '/api/v4/computers-inventory/5', () => jsonResponse({ id: '5', general: { name: 'MBP', managementId: 'mgmt-5' } })),
    ]);
    const { res, json, text } = await call('jamf_prepare_computer_lock', { id: '5', pin: '123456', confirm: true });
    expect(res.isError).toBeFalsy();
    expect(json()).toMatchObject({ sent: false, computerId: '5', name: 'MBP', operatorUrl: `${CREDS.baseUrl}/computers.html?id=5&o=r` });
    expect(text).not.toContain('123456');
    expect(jamf.apiCalls().map((c) => `${c.method} ${c.url.pathname}`)).toEqual(['GET /api/v4/computers-inventory/5']);
  });

  it('jamf_wipe_computer calls the v4 erase endpoint and never forwards a PIN', async () => {
    const jamf = mockJamf([route('POST', '/api/v4/computers-inventory/5/erase', () => jsonResponse({}, 201))]);
    await call('jamf_wipe_computer', { id: '5', pin: '123456', confirm: true });
    expect(JSON.parse(jamf.apiCalls()[0].body!)).toEqual({});
  });

  it('jamf_delete_computer_group deletes via Classic', async () => {
    const jamf = mockJamf([route('DELETE', '/JSSResource/computergroups/id/9', () => new Response('', { status: 200 }))]);
    expect((await call('jamf_delete_computer_group', { id: '9', confirm: true })).json()).toEqual({ deleted: true, computerGroupId: '9' });
    expect(jamf.apiCalls()).toHaveLength(1);
  });
});
