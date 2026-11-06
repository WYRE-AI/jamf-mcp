import { jamfRequest, path } from '../client.js';
import { ArgumentError } from '../types.js';
import { buildRsql, enumList, optionalId, optionalString, requiredId, sortList } from '../validate.js';
import { FILTER_PROP, idProp, PAGING_PROPS, pagingQuery, READ_ONLY, SORT_PROP, WRITE } from './shared.js';
import type { ToolArgs, ToolDef } from './types.js';

export const COMPUTER_SECTIONS = [
  'GENERAL',
  'DISK_ENCRYPTION',
  'PURCHASING',
  'APPLICATIONS',
  'STORAGE',
  'USER_AND_LOCATION',
  'CONFIGURATION_PROFILES',
  'PRINTERS',
  'SERVICES',
  'HARDWARE',
  'LOCAL_USER_ACCOUNTS',
  'CERTIFICATES',
  'ATTACHMENTS',
  'PACKAGE_RECEIPTS',
  'SECURITY',
  'OPERATING_SYSTEM',
  'LICENSED_SOFTWARE',
  'IBEACONS',
  'SOFTWARE_UPDATES',
  'EXTENSION_ATTRIBUTES',
  'CONTENT_CACHING',
  'GROUP_MEMBERSHIPS',
] as const;

type ComputerSection = (typeof COMPUTER_SECTIONS)[number];

const SEARCH_DEFAULT_SECTIONS: ComputerSection[] = ['GENERAL', 'HARDWARE', 'OPERATING_SYSTEM', 'USER_AND_LOCATION'];
const GET_DEFAULT_SECTIONS: ComputerSection[] = [
  'GENERAL',
  'HARDWARE',
  'OPERATING_SYSTEM',
  'USER_AND_LOCATION',
  'DISK_ENCRYPTION',
  'SECURITY',
];

const SECTIONS_PROP = (defaults: readonly string[]) => ({
  sections: {
    type: 'array',
    items: { type: 'string', enum: [...COMPUTER_SECTIONS] },
    description: `Inventory sections to include. Default: ${defaults.join(', ')}. Large sections (APPLICATIONS, PACKAGE_RECEIPTS) inflate output.`,
  },
});

/** Reads one computer's General section; shared by tools that need its managementId or name. */
export async function getComputerGeneral(creds: Parameters<typeof jamfRequest>[0], id: string): Promise<Record<string, unknown>> {
  const result = (await jamfRequest(creds, {
    path: path`/api/v4/computers-inventory/${id}`,
    query: { section: ['GENERAL'] },
  })) as { general?: Record<string, unknown> } | null;
  return result?.general ?? {};
}

const searchComputers: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_search_computers',
    description:
      'Search Jamf Pro computer inventory (macOS). Filter by name, serial number, or assigned username (all support * wildcards), or pass a raw RSQL filter. Returns paged inventory records; each id chains into jamf_get_computer and the device actions.',
    inputSchema: {
      type: 'object',
      properties: {
        name: { type: 'string', maxLength: 255, description: 'Computer name, e.g. "MBP-JSMITH" or "MBP-*".' },
        serialNumber: { type: 'string', maxLength: 64, description: 'Hardware serial number.' },
        username: { type: 'string', maxLength: 255, description: 'Assigned user (User and Location > Username).' },
        ...FILTER_PROP,
        ...SECTIONS_PROP(SEARCH_DEFAULT_SECTIONS),
        ...PAGING_PROPS,
        ...SORT_PROP,
      },
    },
    annotations: READ_ONLY,
  },
  handler: async (args, creds) => {
    const filter = buildRsql(
      [
        ['general.name', optionalString(args, 'name', { max: 255 })],
        ['hardware.serialNumber', optionalString(args, 'serialNumber', { max: 64 })],
        ['userAndLocation.username', optionalString(args, 'username', { max: 255 })],
      ],
      optionalString(args, 'filter', { max: 2000 })
    );
    return jamfRequest(creds, {
      path: '/api/v4/computers-inventory',
      query: {
        section: enumList(args, 'sections', COMPUTER_SECTIONS, SEARCH_DEFAULT_SECTIONS),
        ...pagingQuery(args),
        sort: sortList(args),
        filter,
      },
    });
  },
};

const getComputer: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_get_computer',
    description: 'Get one Jamf Pro computer inventory record by id, with the requested sections.',
    inputSchema: {
      type: 'object',
      properties: {
        id: idProp('Computer id (from jamf_search_computers).'),
        ...SECTIONS_PROP(GET_DEFAULT_SECTIONS),
      },
      required: ['id'],
    },
    annotations: READ_ONLY,
  },
  handler: async (args, creds) =>
    jamfRequest(creds, {
      path: path`/api/v4/computers-inventory/${requiredId(args, 'id')}`,
      query: { section: enumList(args, 'sections', COMPUTER_SECTIONS, GET_DEFAULT_SECTIONS) },
    }),
};

export const ASSIGNMENT_PROPS = {
  username: { type: 'string', maxLength: 255, description: 'Username to assign (ideally an existing Jamf user from jamf_search_users).' },
  realName: { type: 'string', maxLength: 255, description: 'Full name.' },
  email: { type: 'string', maxLength: 255, description: 'Email address.' },
  position: { type: 'string', maxLength: 255, description: 'Job title.' },
  phone: { type: 'string', maxLength: 64, description: 'Phone number.' },
  departmentId: idProp('Department id (from jamf_list_departments).'),
  buildingId: idProp('Building id (from jamf_list_buildings).'),
  room: { type: 'string', maxLength: 255, description: 'Room.' },
  siteId: idProp('Site id (from jamf_list_sites).'),
} as const;

export interface Assignment {
  username?: string;
  realName?: string;
  email?: string;
  position?: string;
  phone?: string;
  departmentId?: string;
  buildingId?: string;
  room?: string;
  siteId?: string;
}

export function readAssignment(args: ToolArgs): Assignment {
  const a: Assignment = {
    username: optionalString(args, 'username', { max: 255 }),
    realName: optionalString(args, 'realName', { max: 255 }),
    email: optionalString(args, 'email', { max: 255 }),
    position: optionalString(args, 'position', { max: 255 }),
    phone: optionalString(args, 'phone', { max: 64 }),
    departmentId: optionalId(args, 'departmentId'),
    buildingId: optionalId(args, 'buildingId'),
    room: optionalString(args, 'room', { max: 255 }),
    siteId: optionalId(args, 'siteId'),
  };
  if (Object.values(a).every((v) => v === undefined)) {
    throw new ArgumentError('Provide at least one field to assign (username, realName, email, departmentId, buildingId, siteId, ...).');
  }
  return a;
}

function compact<T extends Record<string, unknown>>(obj: T): Partial<T> | undefined {
  const entries = Object.entries(obj).filter(([, v]) => v !== undefined);
  return entries.length ? (Object.fromEntries(entries) as Partial<T>) : undefined;
}

const assignComputer: ToolDef = {
  tier: 'write',
  tool: {
    name: 'jamf_assign_computer',
    description:
      'Assign a computer to a user and/or location: sets User and Location fields (username, name, email, department, building, room) and optionally the site. Only the fields you pass are changed.',
    inputSchema: {
      type: 'object',
      properties: { id: idProp('Computer id.'), ...ASSIGNMENT_PROPS },
      required: ['id'],
    },
    annotations: { ...WRITE, idempotentHint: true },
  },
  handler: async (args, creds) => {
    const id = requiredId(args, 'id');
    const a = readAssignment(args);
    const body = compact({
      userAndLocation: compact({
        username: a.username,
        realname: a.realName,
        email: a.email,
        position: a.position,
        phone: a.phone,
        departmentId: a.departmentId,
        buildingId: a.buildingId,
        room: a.room,
      }),
      general: compact({ siteId: a.siteId }),
    });
    return jamfRequest(creds, { method: 'PATCH', path: path`/api/v4/computers-inventory-detail/${id}`, json: body });
  },
};

const redeployFramework: ToolDef = {
  tier: 'write',
  tool: {
    name: 'jamf_redeploy_management_framework',
    description:
      'Redeploy the Jamf management framework (Jamf binary) to a computer via MDM. Non-destructive; use when a Mac has stopped checking in or submitting inventory, so policies and patching can resume.',
    inputSchema: {
      type: 'object',
      properties: { id: idProp('Computer id.') },
      required: ['id'],
    },
    annotations: WRITE,
  },
  handler: async (args, creds) =>
    jamfRequest(creds, { method: 'POST', path: path`/api/v1/jamf-management-framework/redeploy/${requiredId(args, 'id')}` }),
};

export const COMPUTER_TOOLS: ToolDef[] = [searchComputers, getComputer, assignComputer, redeployFramework];
