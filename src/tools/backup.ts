import { jamfRequest } from '../client.js';
import type { JamfCredentials } from '../types.js';
import { optionalBool, optionalEnum, optionalInt, optionalString } from '../validate.js';
import { READ_ONLY } from './shared.js';
import type { ToolDef } from './types.js';

/**
 * Jamf Pro is not a backup product. This check reports the Jamf-native
 * signals an MSP uses as a proxy for "is this device's data recoverable and
 * protected": FileVault state, recovery key escrow, inventory freshness,
 * MDM check-in, and (iOS) device-reported iCloud Backup state. It never
 * calls the FileVault endpoints that return personal recovery keys.
 */
export const BACKUP_DISCLAIMER =
  'Jamf Pro is device management, not backup/BCDR. These are Jamf-native data-protection signals (FileVault encryption, recovery key escrow, inventory freshness, check-in, and device-reported iCloud Backup on iOS). They do not prove a backup exists or is restorable; confirm with the backup product.';

type Severity = 'critical' | 'warning' | 'info';

interface Finding {
  code: string;
  severity: Severity;
  detail: string;
}

interface DeviceReport {
  id: string;
  name?: string;
  serialNumber?: string;
  findings: Finding[];
  [key: string]: unknown;
}

interface PlatformReport {
  scanned: number;
  totalInJamf?: number;
  truncated: boolean;
  compliant: number;
  nonCompliant: number;
  findingCounts: Record<string, number>;
  devices: DeviceReport[];
  devicesOmitted?: number;
}

const PAGE_SIZE = 200;
const MAX_LISTED = 200;
const DAY_MS = 86_400_000;

type Obj = Record<string, unknown>;

function obj(v: unknown): Obj {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : {};
}

function str(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : typeof v === 'number' ? String(v) : undefined;
}

function ageDays(value: unknown, now: number): number | undefined {
  const s = str(value);
  if (!s) return undefined;
  const t = Date.parse(s);
  if (Number.isNaN(t)) return undefined;
  return Math.floor((now - t) / DAY_MS);
}

function freshness(findings: Finding[], value: unknown, now: number, staleDays: number, code: string, label: string): number | undefined {
  const age = ageDays(value, now);
  if (age === undefined) {
    findings.push({ code: `${code}_missing`, severity: 'warning', detail: `No ${label} recorded.` });
  } else if (age > staleDays) {
    findings.push({ code: `${code}_stale`, severity: 'warning', detail: `Last ${label} ${age} days ago (threshold ${staleDays}).` });
  }
  return age;
}

export function assessComputer(record: unknown, now: number, staleDays: number): DeviceReport {
  const r = obj(record);
  const general = obj(r.general);
  const hardware = obj(r.hardware);
  const os = obj(r.operatingSystem);
  const disk = obj(r.diskEncryption);
  const findings: Finding[] = [];

  if (obj(general.remoteManagement).managed === false) {
    findings.push({ code: 'unmanaged', severity: 'critical', detail: 'Computer is not managed by Jamf Pro.' });
  }

  const fv = str(os.fileVault2Status);
  const encrypted = fv === 'ALL_ENCRYPTED' || fv === 'BOOT_ENCRYPTED';
  if (fv === 'NOT_ENCRYPTED' || fv === undefined) {
    findings.push({ code: 'not_encrypted', severity: 'critical', detail: `FileVault status: ${fv ?? 'not reported'}.` });
  } else if (fv === 'SOME_ENCRYPTED') {
    findings.push({ code: 'encryption_incomplete', severity: 'warning', detail: 'FileVault reports only some volumes encrypted.' });
  } else if (fv === 'NOT_APPLICABLE') {
    findings.push({ code: 'encryption_not_applicable', severity: 'info', detail: 'Jamf reports FileVault as not applicable.' });
  }

  const keyStatus = str(disk.individualRecoveryKeyValidityStatus);
  const institutional = disk.institutionalRecoveryKeyPresent === true;
  if (encrypted && keyStatus !== 'VALID' && !institutional) {
    findings.push(
      keyStatus === 'INVALID'
        ? { code: 'recovery_key_invalid', severity: 'critical', detail: 'Escrowed personal recovery key is invalid.' }
        : { code: 'recovery_key_not_escrowed', severity: 'critical', detail: `No valid recovery key escrowed (status: ${keyStatus ?? 'not reported'}).` }
    );
  }

  const inventoryAgeDays = freshness(findings, general.reportDate, now, staleDays, 'inventory', 'inventory report');
  const checkInAgeDays = freshness(findings, general.lastContactTime, now, staleDays, 'checkin', 'check-in');

  return {
    id: str(r.id) ?? '',
    name: str(general.name),
    serialNumber: str(hardware.serialNumber),
    osVersion: str(os.version),
    fileVault2Status: fv,
    recoveryKeyStatus: keyStatus,
    institutionalRecoveryKeyPresent: institutional,
    inventoryAgeDays,
    checkInAgeDays,
    lastCloudBackupDate: str(general.lastCloudBackupDate),
    findings,
  };
}

export function assessMobileDevice(record: unknown, now: number, staleDays: number): DeviceReport {
  const r = obj(record);
  const general = obj(r.general);
  const ios = obj(r.ios);
  const hardware = obj(r.hardware);
  const security = obj(r.security);
  const findings: Finding[] = [];

  if (general.managed === false) {
    findings.push({ code: 'unmanaged', severity: 'critical', detail: 'Device is not managed by Jamf Pro.' });
  }
  if (security.passcodePresent === false) {
    findings.push({ code: 'no_passcode', severity: 'critical', detail: 'No passcode set, so data protection is off.' });
  }
  if (security.dataProtected === false) {
    findings.push({ code: 'data_not_protected', severity: 'critical', detail: 'Data protection (file-level encryption) is not active.' });
  }

  const inventoryAgeDays = freshness(findings, general.lastInventoryUpdateDate, now, staleDays, 'inventory', 'inventory update');

  const cloudBackupEnabled = general.cloudBackupEnabled ?? ios.cloudBackupEnabled;
  const lastCloudBackupDate = general.lastCloudBackupDate ?? ios.lastCloudBackupDate;
  if (cloudBackupEnabled === false) {
    findings.push({ code: 'icloud_backup_disabled', severity: 'warning', detail: 'Device reports iCloud Backup disabled.' });
  } else {
    const age = ageDays(lastCloudBackupDate, now);
    if (age !== undefined && age > staleDays) {
      findings.push({ code: 'icloud_backup_stale', severity: 'warning', detail: `Last iCloud Backup ${age} days ago (threshold ${staleDays}).` });
    }
  }

  return {
    id: str(r.mobileDeviceId) ?? str(r.id) ?? '',
    name: str(general.displayName),
    serialNumber: str(hardware.serialNumber),
    deviceType: str(r.deviceType),
    osVersion: str(general.osVersion),
    passcodePresent: security.passcodePresent,
    dataProtected: security.dataProtected,
    cloudBackupEnabled,
    lastCloudBackupDate: str(lastCloudBackupDate),
    inventoryAgeDays,
    findings,
  };
}

async function scan(
  creds: JamfCredentials,
  endpoint: string,
  sections: string[],
  filter: string | undefined,
  maxDevices: number,
  assess: (record: unknown) => DeviceReport,
  includeCompliant: boolean
): Promise<PlatformReport> {
  const report: PlatformReport = { scanned: 0, truncated: false, compliant: 0, nonCompliant: 0, findingCounts: {}, devices: [] };
  let omitted = 0;
  for (let page = 0; report.scanned < maxDevices; page++) {
    const res = obj(
      await jamfRequest(creds, {
        path: endpoint,
        query: { section: sections, page, 'page-size': Math.min(PAGE_SIZE, maxDevices - report.scanned), filter },
      })
    );
    const results = Array.isArray(res.results) ? res.results : [];
    if (typeof res.totalCount === 'number') report.totalInJamf = res.totalCount;
    for (const record of results) {
      const device = assess(record);
      report.scanned++;
      const actionable = device.findings.filter((f) => f.severity !== 'info');
      if (actionable.length) report.nonCompliant++;
      else report.compliant++;
      for (const f of device.findings) report.findingCounts[f.code] = (report.findingCounts[f.code] ?? 0) + 1;
      if (actionable.length || includeCompliant) {
        if (report.devices.length < MAX_LISTED) report.devices.push(device);
        else omitted++;
      }
    }
    if (results.length === 0 || (report.totalInJamf !== undefined && report.scanned >= report.totalInJamf)) break;
  }
  report.truncated = report.totalInJamf !== undefined ? report.scanned < report.totalInJamf : false;
  if (omitted) report.devicesOmitted = omitted;
  return report;
}

const PLATFORMS = ['all', 'computers', 'mobile_devices'] as const;

const backupCheck: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_backup_check',
    description:
      'Fleet data-protection health check using Jamf-native signals: FileVault encryption and recovery key escrow on Macs, passcode/data protection and device-reported iCloud Backup on iOS, plus stale inventory and check-in. Returns per-platform counts and the non-compliant devices. Jamf is not a backup product: use this as a proxy signal, not proof of backups. Never returns recovery keys.',
    inputSchema: {
      type: 'object',
      properties: {
        platform: { type: 'string', enum: [...PLATFORMS], description: 'Which devices to check. Default all.' },
        staleDays: { type: 'integer', minimum: 1, maximum: 365, description: 'Days after which inventory/check-in/backup counts as stale. Default 14.' },
        maxDevices: { type: 'integer', minimum: 1, maximum: 5000, description: 'Maximum devices to scan per platform. Default 1000.' },
        computerFilter: { type: 'string', maxLength: 2000, description: 'Optional RSQL filter for computers, e.g. general.site.name=="Contoso".' },
        mobileFilter: { type: 'string', maxLength: 2000, description: 'Optional RSQL filter for mobile devices.' },
        includeCompliant: { type: 'boolean', description: 'Also list devices with no findings. Default false.' },
      },
    },
    annotations: READ_ONLY,
  },
  handler: async (args, creds) => {
    const platform = optionalEnum(args, 'platform', PLATFORMS) ?? 'all';
    const staleDays = optionalInt(args, 'staleDays', { min: 1, max: 365 }) ?? 14;
    const maxDevices = optionalInt(args, 'maxDevices', { min: 1, max: 5000 }) ?? 1000;
    const includeCompliant = optionalBool(args, 'includeCompliant') ?? false;
    const now = Date.now();

    const out: Record<string, unknown> = {
      disclaimer: BACKUP_DISCLAIMER,
      generatedAt: new Date(now).toISOString(),
      staleDays,
    };
    if (platform !== 'mobile_devices') {
      out.computers = await scan(
        creds,
        '/api/v4/computers-inventory',
        ['GENERAL', 'HARDWARE', 'OPERATING_SYSTEM', 'DISK_ENCRYPTION'],
        optionalString(args, 'computerFilter', { max: 2000 }),
        maxDevices,
        (r) => assessComputer(r, now, staleDays),
        includeCompliant
      );
    }
    if (platform !== 'computers') {
      out.mobileDevices = await scan(
        creds,
        '/api/v2/mobile-devices/detail',
        ['GENERAL', 'HARDWARE', 'SECURITY'],
        optionalString(args, 'mobileFilter', { max: 2000 }),
        maxDevices,
        (r) => assessMobileDevice(r, now, staleDays),
        includeCompliant
      );
    }
    return out;
  },
};

export const BACKUP_TOOLS: ToolDef[] = [backupCheck];
