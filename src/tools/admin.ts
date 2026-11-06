/**
 * Admin tier: irreversible device actions, record deletion, and access
 * (API role) changes. Hidden unless JAMF_TOOL_TIERS includes `admin`, and
 * every call additionally requires `confirm: true`.
 *
 * Deliberately not exposed: minting API client credentials
 * (POST /v1/api-integrations/{id}/client-credentials), which would put a new
 * long-lived secret into model context; and viewing FileVault/recovery lock
 * secrets.
 */
import { jamfRequest, path } from '../client.js';
import type { JamfCredentials } from '../types.js';
import { JamfApiError } from '../types.js';
import { optionalBool, optionalString, requireConfirm, requiredId, requiredString, sortList, stringList } from '../validate.js';
import { getComputerGeneral } from './computers.js';
import { CONFIRM_PROP, FILTER_PROP, idProp, PAGING_PROPS, pagingQuery, SORT_PROP } from './shared.js';
import type { ToolArgs, ToolDef } from './types.js';

const CONFIRM_SUFFIX = ' Confirm with the user before invoking; requires "confirm": true.';

const PIN = /^[0-9]{6}$/;

const MESSAGE_PROPS = {
  message: { type: 'string', maxLength: 255, description: 'Message shown on the locked screen.' },
  phoneNumber: { type: 'string', maxLength: 64, description: 'Contact phone number shown on the locked screen.' },
} as const;

function admin(tool: ToolDef['tool'], handler: (args: ToolArgs, creds: JamfCredentials) => Promise<unknown>): ToolDef {
  return {
    tier: 'admin',
    tool: {
      ...tool,
      inputSchema: {
        ...tool.inputSchema,
        properties: { ...(tool.inputSchema.properties ?? {}), ...CONFIRM_PROP },
        required: [...(tool.inputSchema.required ?? []), 'confirm'],
      },
    },
    handler: async (args, creds) => {
      requireConfirm(args);
      return handler(args, creds);
    },
  };
}

async function sendDeviceLock(creds: JamfCredentials, managementId: unknown, commandData: Record<string, unknown>) {
  if (typeof managementId !== 'string' || !managementId) {
    throw new JamfApiError('Jamf Pro did not return a managementId for this device; it may not be MDM-enrolled.');
  }
  return jamfRequest(creds, {
    method: 'POST',
    path: '/api/v2/mdm/commands',
    json: { clientData: [{ managementId }], commandData: { commandType: 'DEVICE_LOCK', ...commandData } },
  });
}

function lockMessage(args: ToolArgs): Record<string, string> {
  const out: Record<string, string> = {};
  const message = optionalString(args, 'message', { max: 255 });
  const phoneNumber = optionalString(args, 'phoneNumber', { max: 64 });
  if (message) out.message = message;
  if (phoneNumber) out.phoneNumber = phoneNumber;
  return out;
}

const lockComputer = admin(
  {
    name: 'jamf_lock_computer',
    description:
      '⚠ DESTRUCTIVE. Send an MDM Device Lock to a Mac. The Mac restarts to a lock screen and can only be unlocked with the 6-digit PIN you set here.' +
      CONFIRM_SUFFIX,
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        id: idProp('Computer id.'),
        pin: { type: 'string', pattern: '^[0-9]{6}$', description: '6-digit unlock PIN. Record it securely; it is not returned.' },
        ...MESSAGE_PROPS,
      },
      required: ['id', 'pin'],
    },
  },
  async (args, creds) => {
    const id = requiredId(args, 'id');
    const pin = requiredString(args, 'pin', { max: 6, pattern: PIN });
    const general = await getComputerGeneral(creds, id);
    await sendDeviceLock(creds, general.managementId, { pin, ...lockMessage(args) });
    return { queued: true, command: 'DEVICE_LOCK', computerId: id, name: general.name };
  }
);

const wipeComputer = admin(
  {
    name: 'jamf_wipe_computer',
    description:
      '⚠ DESTRUCTIVE. Erase a Mac (MDM EraseDevice). All data on the device is permanently destroyed. Intel Macs without T2 need a 6-digit PIN to unlock firmware afterward.' +
      CONFIRM_SUFFIX,
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        id: idProp('Computer id.'),
        pin: { type: 'string', pattern: '^[0-9]{6}$', description: 'Optional 6-digit firmware PIN (older Intel Macs only).' },
      },
      required: ['id'],
    },
  },
  async (args, creds) => {
    const id = requiredId(args, 'id');
    const pin = optionalString(args, 'pin', { max: 6, pattern: PIN });
    await jamfRequest(creds, { method: 'POST', path: path`/api/v4/computers-inventory/${id}/erase`, json: pin ? { pin } : {} });
    return { queued: true, command: 'ERASE_DEVICE', computerId: id };
  }
);

const unmanageComputer = admin(
  {
    name: 'jamf_unmanage_computer',
    description:
      '⚠ DESTRUCTIVE. Remove the MDM profile from a Mac. Jamf loses the ability to send commands, profiles, and updates until it re-enrolls.' + CONFIRM_SUFFIX,
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: { type: 'object', properties: { id: idProp('Computer id.') }, required: ['id'] },
  },
  async (args, creds) => {
    const id = requiredId(args, 'id');
    await jamfRequest(creds, { method: 'POST', path: path`/api/v4/computers-inventory/${id}/remove-mdm-profile` });
    return { queued: true, command: 'REMOVE_MDM_PROFILE', computerId: id };
  }
);

const deleteComputer = admin(
  {
    name: 'jamf_delete_computer',
    description: '⚠ DESTRUCTIVE. Permanently delete a computer record and its inventory history from Jamf Pro.' + CONFIRM_SUFFIX,
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: { type: 'object', properties: { id: idProp('Computer id.') }, required: ['id'] },
  },
  async (args, creds) => {
    const id = requiredId(args, 'id');
    await jamfRequest(creds, { method: 'DELETE', path: path`/api/v4/computers-inventory/${id}` });
    return { deleted: true, computerId: id };
  }
);

async function mobileManagementId(creds: JamfCredentials, id: string): Promise<{ managementId: unknown; name: unknown }> {
  const d = ((await jamfRequest(creds, { path: path`/api/v2/mobile-devices/${id}` })) ?? {}) as Record<string, unknown>;
  return { managementId: d.managementId, name: d.name };
}

const lockMobile = admin(
  {
    name: 'jamf_lock_mobile_device',
    description: '⚠ DESTRUCTIVE. Lock a mobile device immediately (MDM Device Lock). The user must enter their passcode to continue.' + CONFIRM_SUFFIX,
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: { type: 'object', properties: { id: idProp('Mobile device id.'), ...MESSAGE_PROPS }, required: ['id'] },
  },
  async (args, creds) => {
    const id = requiredId(args, 'id');
    const device = await mobileManagementId(creds, id);
    await sendDeviceLock(creds, device.managementId, lockMessage(args));
    return { queued: true, command: 'DEVICE_LOCK', mobileDeviceId: id, name: device.name };
  }
);

const wipeMobile = admin(
  {
    name: 'jamf_wipe_mobile_device',
    description: '⚠ DESTRUCTIVE. Erase a mobile device (MDM EraseDevice). All data on the device is permanently destroyed.' + CONFIRM_SUFFIX,
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        id: idProp('Mobile device id.'),
        preserveDataPlan: { type: 'boolean', description: 'Keep the eSIM data plan. Default false.' },
        clearActivationLock: { type: 'boolean', description: 'Also clear Activation Lock (supervised devices). Default false.' },
      },
      required: ['id'],
    },
  },
  async (args, creds) => {
    const id = requiredId(args, 'id');
    await jamfRequest(creds, {
      method: 'POST',
      path: path`/api/v2/mobile-devices/${id}/erase`,
      json: {
        preserveDataPlan: optionalBool(args, 'preserveDataPlan') ?? false,
        clearActivationLock: optionalBool(args, 'clearActivationLock') ?? false,
      },
    });
    return { queued: true, command: 'ERASE_DEVICE', mobileDeviceId: id };
  }
);

const unmanageMobile = admin(
  {
    name: 'jamf_unmanage_mobile_device',
    description: '⚠ DESTRUCTIVE. Unmanage a mobile device: removes the MDM profile and Jamf-managed apps, profiles, and data.' + CONFIRM_SUFFIX,
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: { type: 'object', properties: { id: idProp('Mobile device id.') }, required: ['id'] },
  },
  async (args, creds) => {
    const id = requiredId(args, 'id');
    await jamfRequest(creds, { method: 'POST', path: path`/api/v2/mobile-devices/${id}/unmanage` });
    return { queued: true, command: 'UNMANAGE', mobileDeviceId: id };
  }
);

const deleteUser = admin(
  {
    name: 'jamf_delete_user',
    description: '⚠ DESTRUCTIVE. Permanently delete a Jamf Pro user record. Devices assigned to the user lose that assignment.' + CONFIRM_SUFFIX,
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: { type: 'object', properties: { id: idProp('User id.') }, required: ['id'] },
  },
  async (args, creds) => {
    const id = requiredId(args, 'id');
    await jamfRequest(creds, { method: 'DELETE', path: path`/api/v1/users/${id}` });
    return { deleted: true, userId: id };
  }
);

const deleteComputerGroup = admin(
  {
    name: 'jamf_delete_computer_group',
    description:
      '⚠ DESTRUCTIVE. Permanently delete a computer group (smart or static). Policies and profiles scoped to it stop applying to its members.' + CONFIRM_SUFFIX,
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: { type: 'object', properties: { id: idProp('Computer group id.') }, required: ['id'] },
  },
  async (args, creds) => {
    const id = requiredId(args, 'id');
    await jamfRequest(creds, { method: 'DELETE', path: path`/JSSResource/computergroups/id/${id}` });
    return { deleted: true, computerGroupId: id };
  }
);

const listApiRoles = admin(
  {
    name: 'jamf_list_api_roles',
    description: '⚠ HIGH-IMPACT. List Jamf Pro API roles and their privileges (access-control configuration).' + CONFIRM_SUFFIX,
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: { type: 'object', properties: { ...FILTER_PROP, ...PAGING_PROPS, ...SORT_PROP } },
  },
  async (args, creds) =>
    jamfRequest(creds, {
      path: '/api/v1/api-roles',
      query: { ...pagingQuery(args, 100), sort: sortList(args), filter: optionalString(args, 'filter', { max: 2000 }) },
    })
);

const listApiIntegrations = admin(
  {
    name: 'jamf_list_api_integrations',
    description:
      '⚠ HIGH-IMPACT. List Jamf Pro API clients (integrations): display name, client id, enabled state, assigned roles. Client secrets are never returned.' +
      CONFIRM_SUFFIX,
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: { type: 'object', properties: { ...FILTER_PROP, ...PAGING_PROPS, ...SORT_PROP } },
  },
  async (args, creds) =>
    jamfRequest(creds, {
      path: '/api/v1/api-integrations',
      query: { ...pagingQuery(args, 100), sort: sortList(args), filter: optionalString(args, 'filter', { max: 2000 }) },
    })
);

const createApiRole = admin(
  {
    name: 'jamf_create_api_role',
    description:
      '⚠ HIGH-IMPACT. Create a Jamf Pro API role with the given privileges (exact names from Jamf, e.g. "Read Computers"). This changes who can do what in Jamf Pro.' +
      CONFIRM_SUFFIX,
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        displayName: { type: 'string', maxLength: 255, description: 'Role name.' },
        privileges: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 200, description: 'Privilege names.' },
      },
      required: ['displayName', 'privileges'],
    },
  },
  async (args, creds) =>
    jamfRequest(creds, {
      method: 'POST',
      path: '/api/v1/api-roles',
      json: {
        displayName: requiredString(args, 'displayName', { max: 255 }),
        privileges: stringList(args, 'privileges', { max: 200, itemMax: 255 }),
      },
    })
);

const deleteApiRole = admin(
  {
    name: 'jamf_delete_api_role',
    description: '⚠ DESTRUCTIVE. Delete a Jamf Pro API role. API clients relying on it lose those privileges immediately.' + CONFIRM_SUFFIX,
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: { type: 'object', properties: { id: idProp('API role id.') }, required: ['id'] },
  },
  async (args, creds) => {
    const id = requiredId(args, 'id');
    await jamfRequest(creds, { method: 'DELETE', path: path`/api/v1/api-roles/${id}` });
    return { deleted: true, apiRoleId: id };
  }
);

export const ADMIN_TOOLS: ToolDef[] = [
  lockComputer,
  wipeComputer,
  unmanageComputer,
  deleteComputer,
  lockMobile,
  wipeMobile,
  unmanageMobile,
  deleteUser,
  deleteComputerGroup,
  listApiRoles,
  listApiIntegrations,
  createApiRole,
  deleteApiRole,
];
