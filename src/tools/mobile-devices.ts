import { idListSegment, jamfRequest, path } from '../client.js';
import { buildRsql, enumList, idList, optionalString, requiredId, sortList } from '../validate.js';
import { ASSIGNMENT_PROPS, readAssignment } from './computers.js';
import { FILTER_PROP, idArrayProp, idProp, PAGING_PROPS, pagingQuery, READ_ONLY, SORT_PROP, WRITE } from './shared.js';
import type { ToolDef } from './types.js';

export const MOBILE_SECTIONS = [
  'GENERAL',
  'HARDWARE',
  'USER_AND_LOCATION',
  'PURCHASING',
  'SECURITY',
  'APPLICATIONS',
  'EBOOKS',
  'NETWORK',
  'SERVICE_SUBSCRIPTIONS',
  'CERTIFICATES',
  'PROFILES',
  'USER_PROFILES',
  'PROVISIONING_PROFILES',
  'SHARED_USERS',
  'GROUPS',
  'EXTENSION_ATTRIBUTES',
] as const;

type MobileSection = (typeof MOBILE_SECTIONS)[number];

const DEFAULT_SECTIONS: MobileSection[] = ['GENERAL', 'HARDWARE', 'USER_AND_LOCATION'];

const searchMobileDevices: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_search_mobile_devices',
    description:
      'Search Jamf Pro mobile device inventory (iPhone, iPad, Apple TV). Filter by display name, serial number, username, or email (all support * wildcards), or pass a raw RSQL filter.',
    inputSchema: {
      type: 'object',
      properties: {
        name: { type: 'string', maxLength: 255, description: 'Device display name.' },
        serialNumber: { type: 'string', maxLength: 64, description: 'Serial number.' },
        username: { type: 'string', maxLength: 255, description: 'Assigned username.' },
        email: { type: 'string', maxLength: 255, description: 'Assigned user email.' },
        ...FILTER_PROP,
        sections: {
          type: 'array',
          items: { type: 'string', enum: [...MOBILE_SECTIONS] },
          description: `Inventory sections to include. Default: ${DEFAULT_SECTIONS.join(', ')}.`,
        },
        ...PAGING_PROPS,
        ...SORT_PROP,
      },
    },
    annotations: READ_ONLY,
  },
  handler: async (args, creds) => {
    const filter = buildRsql(
      [
        ['displayName', optionalString(args, 'name', { max: 255 })],
        ['serialNumber', optionalString(args, 'serialNumber', { max: 64 })],
        ['username', optionalString(args, 'username', { max: 255 })],
        ['emailAddress', optionalString(args, 'email', { max: 255 })],
      ],
      optionalString(args, 'filter', { max: 2000 })
    );
    return jamfRequest(creds, {
      path: '/api/v2/mobile-devices/detail',
      query: {
        section: enumList(args, 'sections', MOBILE_SECTIONS, DEFAULT_SECTIONS),
        ...pagingQuery(args),
        sort: sortList(args),
        filter,
      },
    });
  },
};

const getMobileDevice: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_get_mobile_device',
    description: 'Get full details for one Jamf Pro mobile device by id.',
    inputSchema: {
      type: 'object',
      properties: { id: idProp('Mobile device id (from jamf_search_mobile_devices).') },
      required: ['id'],
    },
    annotations: READ_ONLY,
  },
  handler: async (args, creds) => jamfRequest(creds, { path: path`/api/v2/mobile-devices/${requiredId(args, 'id')}/detail` }),
};

const assignMobileDevice: ToolDef = {
  tier: 'write',
  tool: {
    name: 'jamf_assign_mobile_device',
    description:
      'Assign a mobile device to a user and/or location (username, name, email, department, building, room) and optionally a site. Only the fields you pass are changed.',
    inputSchema: {
      type: 'object',
      properties: { id: idProp('Mobile device id.'), ...ASSIGNMENT_PROPS },
      required: ['id'],
    },
    annotations: { ...WRITE, idempotentHint: true },
  },
  handler: async (args, creds) => {
    const id = requiredId(args, 'id');
    const a = readAssignment(args);
    const location = Object.fromEntries(
      Object.entries({
        username: a.username,
        realName: a.realName,
        emailAddress: a.email,
        position: a.position,
        phoneNumber: a.phone,
        departmentId: a.departmentId,
        buildingId: a.buildingId,
        room: a.room,
      }).filter(([, v]) => v !== undefined)
    );
    const body: Record<string, unknown> = {};
    if (Object.keys(location).length) body.location = location;
    if (a.siteId) body.siteId = a.siteId;
    return jamfRequest(creds, { method: 'PATCH', path: path`/api/v2/mobile-devices/${id}`, json: body });
  },
};

const updateMobileInventory: ToolDef = {
  tier: 'write',
  tool: {
    name: 'jamf_update_mobile_device_inventory',
    description:
      'Send the non-destructive UpdateInventory MDM command to one or more mobile devices so Jamf Pro collects fresh inventory (OS version, apps, encryption state).',
    inputSchema: {
      type: 'object',
      properties: { ids: idArrayProp('Mobile device ids (max 100).', 100) },
      required: ['ids'],
    },
    annotations: WRITE,
  },
  handler: async (args, creds) => {
    const ids = idList(args, 'ids', { max: 100 });
    const result = await jamfRequest(creds, {
      method: 'POST',
      path: path`/JSSResource/mobiledevicecommands/command/UpdateInventory/id/${idListSegment(ids)}`,
    });
    return { queued: true, command: 'UpdateInventory', mobileDeviceIds: ids, response: result };
  },
};

export const MOBILE_DEVICE_TOOLS: ToolDef[] = [searchMobileDevices, getMobileDevice, assignMobileDevice, updateMobileInventory];
