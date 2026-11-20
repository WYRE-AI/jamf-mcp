import { jamfRequest, path } from '../client.js';
import { ArgumentError } from '../types.js';
import { idList, optionalInt, optionalString, requiredEnum, requiredId, sortList } from '../validate.js';
import { FILTER_PROP, filterByName, idArrayProp, idProp, PAGING_PROPS, pagingQuery, READ_ONLY, SORT_PROP, WRITE } from './shared.js';
import type { ToolDef } from './types.js';

const CONTAINS_PROPS = {
  contains: { type: 'string', maxLength: 255, description: 'Case-insensitive substring to match against the name.' },
  limit: { type: 'integer', minimum: 1, maximum: 500, description: 'Maximum results to return. Default 100.' },
} as const;

const listPolicies: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_list_policies',
    description:
      'List Jamf Pro policies (id and name). Policies deliver packages, scripts, and patching to computers. Use contains to narrow by name, then jamf_get_policy for scope and payloads.',
    inputSchema: { type: 'object', properties: { ...CONTAINS_PROPS } },
    annotations: READ_ONLY,
  },
  handler: async (args, creds) => {
    const res = (await jamfRequest(creds, { path: '/JSSResource/policies' })) as { policies?: Array<{ id?: unknown; name?: unknown }> } | null;
    return filterByName(res?.policies ?? [], optionalString(args, 'contains', { max: 255 }), optionalInt(args, 'limit', { min: 1, max: 500 }) ?? 100);
  },
};

const getPolicy: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_get_policy',
    description: 'Get one Jamf Pro policy by id: general settings, scope, packages, scripts, and self-service config. Secret-bearing fields are redacted.',
    inputSchema: {
      type: 'object',
      properties: { id: idProp('Policy id (from jamf_list_policies).') },
      required: ['id'],
    },
    annotations: READ_ONLY,
  },
  handler: async (args, creds) => {
    const res = (await jamfRequest(creds, { path: path`/JSSResource/policies/id/${requiredId(args, 'id')}` })) as { policy?: unknown } | null;
    return res?.policy ?? res;
  },
};

const listPatchTitles: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_list_patch_titles',
    description:
      'List Jamf Pro patch management software titles (third-party app patching, e.g. Chrome, Zoom). Each id chains into jamf_get_patch_report.',
    inputSchema: { type: 'object', properties: {} },
    annotations: READ_ONLY,
  },
  handler: async (_args, creds) => jamfRequest(creds, { path: '/api/v3/patch-software-title-configurations' }),
};

const getPatchReport: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_get_patch_report',
    description:
      'Get the patch report for one patch software title: which computers run which version and whether they are up to date. Filter e.g. version!="120.0" to find outdated machines.',
    inputSchema: {
      type: 'object',
      properties: {
        id: idProp('Patch software title configuration id (from jamf_list_patch_titles).'),
        ...FILTER_PROP,
        ...PAGING_PROPS,
        ...SORT_PROP,
      },
      required: ['id'],
    },
    annotations: READ_ONLY,
  },
  handler: async (args, creds) =>
    jamfRequest(creds, {
      path: path`/api/v3/patch-software-title-configurations/${requiredId(args, 'id')}/patch-report`,
      query: { ...pagingQuery(args), sort: sortList(args), filter: optionalString(args, 'filter', { max: 2000 }) },
    }),
};

const listPatchPolicies: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_list_patch_policies',
    description:
      'List Jamf Pro patch policies with their rollout counters (pending, completed, deferred, failed) per policy. Use it to check whether a patch rollout reached its devices; failed or pending counts point at the machines to chase with jamf_get_patch_report. Filter e.g. failed>0.',
    inputSchema: { type: 'object', properties: { ...FILTER_PROP, ...PAGING_PROPS, ...SORT_PROP } },
    annotations: READ_ONLY,
  },
  handler: async (args, creds) =>
    jamfRequest(creds, {
      path: '/api/v2/patch-policies',
      query: { ...pagingQuery(args), sort: sortList(args), filter: optionalString(args, 'filter', { max: 2000 }) },
    }),
};

const listAvailableOsUpdates: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_list_available_os_updates',
    description: 'List the macOS and iOS/iPadOS versions Jamf Pro can currently deploy through managed software updates.',
    inputSchema: { type: 'object', properties: {} },
    annotations: READ_ONLY,
  },
  handler: async (_args, creds) => jamfRequest(creds, { path: '/api/v1/managed-software-updates/available-updates' }),
};

const listUpdatePlans: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_list_software_update_plans',
    description: 'List managed software update plans (scheduled OS updates) and their status. Filter e.g. device.deviceId=="42".',
    inputSchema: { type: 'object', properties: { ...FILTER_PROP, ...PAGING_PROPS, ...SORT_PROP } },
    annotations: READ_ONLY,
  },
  handler: async (args, creds) =>
    jamfRequest(creds, {
      path: '/api/v1/managed-software-updates/plans',
      query: { ...pagingQuery(args), sort: sortList(args), filter: optionalString(args, 'filter', { max: 2000 }) },
    }),
};

/**
 * Only actions that leave the user in control of the restart. Forced
 * DOWNLOAD_INSTALL / DOWNLOAD_INSTALL_RESTART are deliberately absent.
 */
export const OS_UPDATE_ACTIONS = ['DOWNLOAD_ONLY', 'DOWNLOAD_INSTALL_ALLOW_DEFERRAL', 'DOWNLOAD_INSTALL_SCHEDULE'] as const;
const VERSION_TYPES = ['LATEST_MINOR', 'LATEST_MAJOR', 'LATEST_ANY', 'SPECIFIC_VERSION'] as const;
const DEVICE_TYPES = { computer: 'COMPUTER', mobile_device: 'MOBILE_DEVICE' } as const;

const scheduleOsUpdate: ToolDef = {
  tier: 'write',
  tool: {
    name: 'jamf_schedule_os_update',
    description:
      'Create a managed software update plan for up to 50 computers or mobile devices. Supports download-only, install with user deferrals, or install at a scheduled local time. Immediate forced installs/restarts are not offered.',
    inputSchema: {
      type: 'object',
      properties: {
        deviceType: { type: 'string', enum: Object.keys(DEVICE_TYPES), description: 'computer or mobile_device.' },
        deviceIds: idArrayProp('Computer or mobile device ids (max 50).', 50),
        updateAction: {
          type: 'string',
          enum: [...OS_UPDATE_ACTIONS],
          description:
            'DOWNLOAD_ONLY; DOWNLOAD_INSTALL_ALLOW_DEFERRAL (requires maxDeferrals); DOWNLOAD_INSTALL_SCHEDULE (requires forceInstallLocalDateTime).',
        },
        versionType: { type: 'string', enum: [...VERSION_TYPES], description: 'Which version to target. SPECIFIC_VERSION requires specificVersion.' },
        specificVersion: { type: 'string', pattern: '^[0-9]+(\\.[0-9]+){0,2}$', description: 'e.g. "15.6.1" (from jamf_list_available_os_updates).' },
        maxDeferrals: { type: 'integer', minimum: 1, maximum: 99, description: 'Number of times the user may defer.' },
        forceInstallLocalDateTime: {
          type: 'string',
          pattern: '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$',
          description: 'Device-local install time, e.g. "2026-11-14T22:00:00".',
        },
      },
      required: ['deviceType', 'deviceIds', 'updateAction', 'versionType'],
    },
    annotations: WRITE,
  },
  handler: async (args, creds) => {
    const deviceType = requiredEnum(args, 'deviceType', Object.keys(DEVICE_TYPES) as Array<keyof typeof DEVICE_TYPES>);
    const deviceIds = idList(args, 'deviceIds', { max: 50 });
    const updateAction = requiredEnum(args, 'updateAction', OS_UPDATE_ACTIONS);
    const versionType = requiredEnum(args, 'versionType', VERSION_TYPES);
    const specificVersion = optionalString(args, 'specificVersion', { max: 20, pattern: /^[0-9]+(\.[0-9]+){0,2}$/ });
    const maxDeferrals = optionalInt(args, 'maxDeferrals', { min: 1, max: 99 });
    const forceInstallLocalDateTime = optionalString(args, 'forceInstallLocalDateTime', {
      max: 19,
      pattern: /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$/,
    });

    if (versionType === 'SPECIFIC_VERSION' && !specificVersion) throw new ArgumentError('"specificVersion" is required when versionType is SPECIFIC_VERSION.');
    if (updateAction === 'DOWNLOAD_INSTALL_ALLOW_DEFERRAL' && maxDeferrals === undefined) {
      throw new ArgumentError('"maxDeferrals" is required for DOWNLOAD_INSTALL_ALLOW_DEFERRAL.');
    }
    if (updateAction === 'DOWNLOAD_INSTALL_SCHEDULE' && !forceInstallLocalDateTime) {
      throw new ArgumentError('"forceInstallLocalDateTime" is required for DOWNLOAD_INSTALL_SCHEDULE.');
    }

    const config: Record<string, unknown> = { updateAction, versionType };
    if (versionType === 'SPECIFIC_VERSION') config.specificVersion = specificVersion;
    if (updateAction === 'DOWNLOAD_INSTALL_ALLOW_DEFERRAL') config.maxDeferrals = maxDeferrals;
    if (updateAction === 'DOWNLOAD_INSTALL_SCHEDULE') config.forceInstallLocalDateTime = forceInstallLocalDateTime;

    return jamfRequest(creds, {
      method: 'POST',
      path: '/api/v1/managed-software-updates/plans',
      json: { devices: deviceIds.map((deviceId) => ({ deviceId, objectType: DEVICE_TYPES[deviceType] })), config },
    });
  },
};

export const PATCHING_TOOLS: ToolDef[] = [
  listPolicies,
  getPolicy,
  listPatchTitles,
  getPatchReport,
  listAvailableOsUpdates,
  listUpdatePlans,
  listPatchPolicies,
  scheduleOsUpdate,
];
