/**
 * Admin tier: irreversible device actions, record deletion, and access
 * (API role) changes. Hidden unless JAMF_TOOL_TIERS includes `admin`, and
 * every state-changing call additionally requires `confirm: true`.
 *
 * Deliberately not exposed: minting API client credentials
 * (POST /v1/api-integrations/{id}/client-credentials), which would put a new
 * long-lived secret into model context; and viewing FileVault/recovery lock
 * secrets. No tool takes a lock or firmware PIN as an argument.
 */
import { jamfRequest, path } from '../client.js';
import type { JamfCredentials } from '../types.js';
import { JamfApiError } from '../types.js';
import { optionalBool, optionalString, requireConfirm, requiredId, requiredString, sortList, stringList } from '../validate.js';
import { getComputerGeneral } from './computers.js';
import { CONFIRM_PROP, FILTER_PROP, idProp, PAGING_PROPS, pagingQuery, SORT_PROP } from './shared.js';
import type { ToolArgs, ToolDef } from './types.js';

const CONFIRM_SUFFIX = ' Confirm with the user before invoking; requires "confirm": true.';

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

function computerConsoleUrl(creds: JamfCredentials, id: string): string {
  return `${creds.baseUrl}/computers.html?id=${encodeURIComponent(id)}&o=r`;
}

/**
 * A Mac Device Lock is only reversible with its 6-digit PIN, so the PIN must
 * be chosen and recorded by a human operator, never by the model (a
 * model-chosen PIN lives in the transcript, and `confirm: true` is not proof
 * that a human approved anything). This tool sends nothing: it verifies the
 * target and hands back an out-of-band operator link to Jamf Pro, where the
 * operator sets the PIN and sends the lock under their own Jamf login.
 */
const prepareComputerLock: ToolDef = {
  tier: 'admin',
  tool: {
    name: 'jamf_prepare_computer_lock',
    description:
      'Prepare an MDM Device Lock for a Mac without sending it. Mac locks need a 6-digit unlock PIN, which a human operator must set in Jamf Pro; this server never accepts or generates one. Returns the computer and a Jamf Pro console link plus steps for the operator to send the lock (Management > Lock Computer). Give the link to the user; do not claim the Mac is locked.',
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: { type: 'object', properties: { id: idProp('Computer id.') }, required: ['id'] },
  },
  handler: async (args, creds) => {
    const id = requiredId(args, 'id');
    const general = await getComputerGeneral(creds, id);
    return {
      sent: false,
      command: 'DEVICE_LOCK',
      computerId: id,
      name: general.name,
      operatorUrl: computerConsoleUrl(creds, id),
      operatorSteps: [
        'Open the link and sign in to Jamf Pro with your own operator account.',
        'Go to Management > Management Commands > Lock Computer.',
        'Choose a 6-digit PIN, record it in your password manager or ticket, and send the command.',
        'Do not paste the PIN into this chat.',
      ],
    };
  },
};

const wipeComputer = admin(
  {
    name: 'jamf_wipe_computer',
    description:
      '⚠ DESTRUCTIVE. Erase a Mac (MDM EraseDevice). All data on the device is permanently destroyed. Intel Macs without a T2 chip need a firmware PIN, which this tool does not accept: for those, have an operator send Erase Computer from the Jamf Pro console (use jamf_prepare_computer_lock for the link).' +
      CONFIRM_SUFFIX,
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: { type: 'object', properties: { id: idProp('Computer id.') }, required: ['id'] },
  },
  async (args, creds) => {
    const id = requiredId(args, 'id');
    await jamfRequest(creds, { method: 'POST', path: path`/api/v4/computers-inventory/${id}/erase`, json: {} });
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
  prepareComputerLock,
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
