import { jamfRequest, path } from '../client.js';
import type { JamfCredentials } from '../types.js';
import { ArgumentError } from '../types.js';
import { idList, optionalBool, optionalId, optionalString, requiredId, requiredString } from '../validate.js';
import { computerGroupMembershipXml } from '../xml.js';
import { idArrayProp, idProp, READ_ONLY, WRITE, WRITE_DESTRUCTIVE } from './shared.js';
import type { ToolArgs, ToolDef } from './types.js';

const listComputerGroups: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_list_computer_groups',
    description: 'List all Jamf Pro computer groups (smart and static) with ids and whether each is smart.',
    inputSchema: { type: 'object', properties: {} },
    annotations: READ_ONLY,
  },
  handler: async (_args, creds) => jamfRequest(creds, { path: '/api/v1/computer-groups' }),
};

async function getClassicComputerGroup(creds: JamfCredentials, id: string): Promise<Record<string, unknown>> {
  const res = (await jamfRequest(creds, { path: path`/JSSResource/computergroups/id/${id}` })) as { computer_group?: Record<string, unknown> } | null;
  return res?.computer_group ?? {};
}

const getComputerGroup: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_get_computer_group',
    description: 'Get one computer group by id, including smart-group criteria and current member computers.',
    inputSchema: {
      type: 'object',
      properties: { id: idProp('Computer group id (from jamf_list_computer_groups).') },
      required: ['id'],
    },
    annotations: READ_ONLY,
  },
  handler: async (args, creds) => getClassicComputerGroup(creds, requiredId(args, 'id')),
};

const listMobileGroups: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_list_mobile_device_groups',
    description: 'List all Jamf Pro mobile device groups (smart and static).',
    inputSchema: { type: 'object', properties: {} },
    annotations: READ_ONLY,
  },
  handler: async (_args, creds) => jamfRequest(creds, { path: '/api/v2/mobile-device-groups' }),
};

async function changeStaticMembership(args: ToolArgs, creds: JamfCredentials, mode: 'computer_additions' | 'computer_deletions') {
  const groupId = requiredId(args, 'groupId');
  const computerIds = idList(args, 'computerIds', { max: 100 });
  const group = await getClassicComputerGroup(creds, groupId);
  if (group.is_smart === true) {
    throw new ArgumentError(`Computer group ${groupId} is a smart group; membership is criteria-driven and cannot be edited directly.`);
  }
  await jamfRequest(creds, {
    method: 'PUT',
    path: path`/JSSResource/computergroups/id/${groupId}`,
    xml: computerGroupMembershipXml(mode, computerIds),
  });
  return {
    groupId,
    groupName: group.name,
    [mode === 'computer_additions' ? 'added' : 'removed']: computerIds,
  };
}

const addToStaticGroup: ToolDef = {
  tier: 'write',
  tool: {
    name: 'jamf_add_computers_to_static_group',
    description:
      'Add computers to a static computer group (e.g. scope a new hire\'s Mac to an onboarding or patch group). Refuses smart groups. Existing members are kept.',
    inputSchema: {
      type: 'object',
      properties: {
        groupId: idProp('Static computer group id.'),
        computerIds: idArrayProp('Computer ids to add (max 100).', 100),
      },
      required: ['groupId', 'computerIds'],
    },
    annotations: { ...WRITE, idempotentHint: true },
  },
  handler: async (args, creds) => changeStaticMembership(args, creds, 'computer_additions'),
};

const removeFromStaticGroup: ToolDef = {
  tier: 'write',
  tool: {
    name: 'jamf_remove_computers_from_static_group',
    description:
      '⚠ HIGH-IMPACT. Remove computers from a static computer group. Policies and profiles scoped through that group stop applying to them. Refuses smart groups. Confirm with the user before invoking.',
    inputSchema: {
      type: 'object',
      properties: {
        groupId: idProp('Static computer group id.'),
        computerIds: idArrayProp('Computer ids to remove (max 100).', 100),
      },
      required: ['groupId', 'computerIds'],
    },
    annotations: { ...WRITE_DESTRUCTIVE, destructiveHint: true, idempotentHint: true },
  },
  handler: async (args, creds) => changeStaticMembership(args, creds, 'computer_deletions'),
};

const AND_OR = ['and', 'or'] as const;

const createSmartGroup: ToolDef = {
  tier: 'write',
  tool: {
    name: 'jamf_create_smart_computer_group',
    description:
      'Create a smart computer group from inventory criteria, e.g. [{"name":"Operating System Version","searchType":"less than","value":"15.6"}] to target Macs that need patching. Criterion names match the Jamf Pro UI.',
    inputSchema: {
      type: 'object',
      properties: {
        name: { type: 'string', maxLength: 255, description: 'Group name.' },
        description: { type: 'string', maxLength: 1000, description: 'Optional description.' },
        siteId: idProp('Optional site id.'),
        criteria: {
          type: 'array',
          minItems: 1,
          maxItems: 20,
          description: 'Criteria in evaluation order.',
          items: {
            type: 'object',
            properties: {
              name: { type: 'string', description: 'Criterion, e.g. "Computer Name", "Operating System Version", "FileVault 2 Status".' },
              searchType: { type: 'string', description: 'Operator, e.g. "is", "is not", "like", "less than", "greater than".' },
              value: { type: 'string', description: 'Value to compare.' },
              andOr: { type: 'string', enum: [...AND_OR], description: 'Joins this criterion to the previous one. Default "and".' },
              openingParen: { type: 'boolean' },
              closingParen: { type: 'boolean' },
            },
            required: ['name', 'searchType', 'value'],
          },
        },
      },
      required: ['name', 'criteria'],
    },
    annotations: WRITE,
  },
  handler: async (args, creds) => {
    const raw = args.criteria;
    if (!Array.isArray(raw) || raw.length === 0 || raw.length > 20) throw new ArgumentError('"criteria" must have 1-20 entries.');
    const criteria = raw.map((c, i) => {
      if (!c || typeof c !== 'object') throw new ArgumentError(`criteria[${i}] must be an object.`);
      const item = c as ToolArgs;
      const andOr = optionalString(item, 'andOr', { max: 3 }) ?? 'and';
      if (!(AND_OR as readonly string[]).includes(andOr)) throw new ArgumentError(`criteria[${i}].andOr must be "and" or "or".`);
      return {
        name: requiredString(item, 'name', { max: 255 }),
        priority: i,
        andOr,
        searchType: requiredString(item, 'searchType', { max: 64 }),
        value: typeof item.value === 'string' ? item.value.slice(0, 1000) : requiredString(item, 'value', { max: 1000 }),
        openingParen: optionalBool(item, 'openingParen') ?? false,
        closingParen: optionalBool(item, 'closingParen') ?? false,
      };
    });
    const body: Record<string, unknown> = { name: requiredString(args, 'name', { max: 255 }), criteria };
    const description = optionalString(args, 'description', { max: 1000 });
    const siteId = optionalId(args, 'siteId');
    if (description) body.description = description;
    if (siteId) body.siteId = siteId;
    return jamfRequest(creds, { method: 'POST', path: '/api/v3/computer-groups/smart-groups', json: body });
  },
};

export const GROUP_TOOLS: ToolDef[] = [
  listComputerGroups,
  getComputerGroup,
  listMobileGroups,
  addToStaticGroup,
  removeFromStaticGroup,
  createSmartGroup,
];
