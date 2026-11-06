import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resetTokenCache } from '../auth.js';
import { parseToolTiers } from '../config.js';
import { assessComputer, assessMobileDevice, BACKUP_DISCLAIMER } from '../tools/backup.js';
import { buildToolset } from '../tools/index.js';
import { CREDS, jsonResponse, mockJamf, route, textOf } from './helpers.js';

const NOW = Date.parse('2026-11-06T00:00:00Z');
const daysAgo = (n: number) => new Date(NOW - n * 86_400_000).toISOString();

function mac(overrides: Record<string, any> = {}) {
  return {
    id: '1',
    general: { name: 'MBP-1', reportDate: daysAgo(1), lastContactTime: daysAgo(1), remoteManagement: { managed: true }, ...overrides.general },
    hardware: { serialNumber: 'C02TEST0001' },
    operatingSystem: { version: '15.6', fileVault2Status: 'ALL_ENCRYPTED', ...overrides.operatingSystem },
    diskEncryption: { individualRecoveryKeyValidityStatus: 'VALID', institutionalRecoveryKeyPresent: false, ...overrides.diskEncryption },
  };
}

const codes = (r: { findings: Array<{ code: string }> }) => r.findings.map((f) => f.code).sort();

describe('assessComputer', () => {
  it('a healthy Mac has no findings', () => {
    expect(assessComputer(mac(), NOW, 14).findings).toEqual([]);
  });

  it('flags missing encryption, missing escrow, stale inventory and unmanaged', () => {
    expect(codes(assessComputer(mac({ operatingSystem: { fileVault2Status: 'NOT_ENCRYPTED' } }), NOW, 14))).toEqual(['not_encrypted']);
    expect(codes(assessComputer(mac({ diskEncryption: { individualRecoveryKeyValidityStatus: 'UNKNOWN' } }), NOW, 14))).toEqual([
      'recovery_key_not_escrowed',
    ]);
    expect(codes(assessComputer(mac({ diskEncryption: { individualRecoveryKeyValidityStatus: 'INVALID' } }), NOW, 14))).toEqual(['recovery_key_invalid']);
    expect(codes(assessComputer(mac({ general: { reportDate: daysAgo(30), lastContactTime: undefined } }), NOW, 14))).toEqual([
      'checkin_missing',
      'inventory_stale',
    ]);
    expect(codes(assessComputer(mac({ general: { remoteManagement: { managed: false } } }), NOW, 14))).toEqual(['unmanaged']);
  });

  it('an institutional key counts as escrow', () => {
    expect(assessComputer(mac({ diskEncryption: { individualRecoveryKeyValidityStatus: 'UNKNOWN', institutionalRecoveryKeyPresent: true } }), NOW, 14).findings).toEqual([]);
  });
});

describe('assessMobileDevice', () => {
  const iphone = (o: Record<string, any> = {}) => ({
    mobileDeviceId: '9',
    deviceType: 'iOS',
    general: { displayName: 'iPhone', managed: true, lastInventoryUpdateDate: daysAgo(1), cloudBackupEnabled: true, lastCloudBackupDate: daysAgo(2), ...o.general },
    security: { passcodePresent: true, dataProtected: true, ...o.security },
    hardware: { serialNumber: 'F2LTEST0001' },
  });

  it('a healthy iPhone has no findings', () => {
    expect(assessMobileDevice(iphone(), NOW, 14).findings).toEqual([]);
  });

  it('flags passcode, data protection, and iCloud Backup signals', () => {
    expect(codes(assessMobileDevice(iphone({ security: { passcodePresent: false, dataProtected: false } }), NOW, 14))).toEqual([
      'data_not_protected',
      'no_passcode',
    ]);
    expect(codes(assessMobileDevice(iphone({ general: { cloudBackupEnabled: false } }), NOW, 14))).toEqual(['icloud_backup_disabled']);
    expect(codes(assessMobileDevice(iphone({ general: { lastCloudBackupDate: daysAgo(40) } }), NOW, 14))).toEqual(['icloud_backup_stale']);
  });
});

describe('jamf_backup_check', () => {
  beforeEach(() => {
    process.env.JAMF_BASE_URL = CREDS.baseUrl;
    process.env.JAMF_CLIENT_ID = CREDS.clientId;
    process.env.JAMF_CLIENT_SECRET = CREDS.clientSecret;
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(NOW);
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    resetTokenCache();
  });

  it('pages computers, summarizes findings, lists only non-compliant devices, and never touches FileVault key endpoints', async () => {
    const page0 = Array.from({ length: 200 }, (_, i) => ({ ...mac(), id: String(i) }));
    page0[3] = { ...mac({ operatingSystem: { fileVault2Status: 'NOT_ENCRYPTED' } }), id: '3' };
    const page1 = [{ ...mac({ diskEncryption: { individualRecoveryKeyValidityStatus: 'INVALID' } }), id: '200' }];
    const jamf = mockJamf([
      route('GET', '/api/v4/computers-inventory', (c) =>
        jsonResponse({ totalCount: 201, results: c.url.searchParams.get('page') === '0' ? page0 : page1 })
      ),
    ]);
    const ts = buildToolset(parseToolTiers('read'));
    const res = await ts.dispatch('jamf_backup_check', { platform: 'computers' });
    expect(res.isError).toBeFalsy();
    const out = JSON.parse(textOf(res));
    expect(out.disclaimer).toBe(BACKUP_DISCLAIMER);
    expect(out.computers).toMatchObject({ scanned: 201, totalInJamf: 201, truncated: false, compliant: 199, nonCompliant: 2 });
    expect(out.computers.findingCounts).toEqual({ not_encrypted: 1, recovery_key_invalid: 1 });
    expect(out.computers.devices.map((d: any) => d.id)).toEqual(['3', '200']);
    expect(out.mobileDevices).toBeUndefined();
    const paths = jamf.apiCalls().map((c) => c.url.pathname);
    expect(paths.every((p) => !p.includes('filevault') && !p.includes('recovery'))).toBe(true);
    expect(jamf.apiCalls()[0].url.searchParams.getAll('section')).toEqual(['GENERAL', 'HARDWARE', 'OPERATING_SYSTEM', 'DISK_ENCRYPTION']);
  });

  it('respects maxDevices and reports truncation', async () => {
    mockJamf([route('GET', '/api/v4/computers-inventory', () => jsonResponse({ totalCount: 500, results: Array.from({ length: 5 }, (_, i) => ({ ...mac(), id: String(i) })) }))]);
    const res = await buildToolset(parseToolTiers('read')).dispatch('jamf_backup_check', { platform: 'computers', maxDevices: 5 });
    expect(JSON.parse(textOf(res)).computers).toMatchObject({ scanned: 5, truncated: true });
  });
});
