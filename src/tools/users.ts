import { jamfRequest, path } from '../client.js';
import { ArgumentError } from '../types.js';
import { buildRsql, optionalString, requiredId, requiredString, sortList } from '../validate.js';
import { FILTER_PROP, idProp, PAGING_PROPS, pagingQuery, READ_ONLY, SORT_PROP, WRITE } from './shared.js';
import type { ToolArgs, ToolDef } from './types.js';

const USER_FIELDS = {
  realname: { type: 'string', maxLength: 255, description: 'Full name.' },
  email: { type: 'string', maxLength: 255, description: 'Email address.' },
  phone: { type: 'string', maxLength: 64, description: 'Phone number.' },
  position: { type: 'string', maxLength: 255, description: 'Job title.' },
  managedAppleId: { type: 'string', maxLength: 255, description: 'Managed Apple Account, if used.' },
} as const;

const USERNAME = /^[^\s/\\][^/\\]{0,254}$/;

function readUserFields(args: ToolArgs): Record<string, string | undefined> {
  return {
    realname: optionalString(args, 'realname', { max: 255 }),
    email: optionalString(args, 'email', { max: 255 }),
    phone: optionalString(args, 'phone', { max: 64 }),
    position: optionalString(args, 'position', { max: 255 }),
    managedAppleId: optionalString(args, 'managedAppleId', { max: 255 }),
  };
}

function defined(obj: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(obj).filter(([, v]) => v !== undefined));
}

const searchUsers: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_search_users',
    description:
      'Search Jamf Pro users (the people devices are assigned to). Filter by username, full name, or email (all support * wildcards, e.g. email "*@contoso.com"), or pass a raw RSQL filter.',
    inputSchema: {
      type: 'object',
      properties: {
        username: { type: 'string', maxLength: 255, description: 'Username, e.g. "jsmith" or "j*".' },
        realname: { type: 'string', maxLength: 255, description: 'Full name.' },
        email: { type: 'string', maxLength: 255, description: 'Email address.' },
        ...FILTER_PROP,
        ...PAGING_PROPS,
        ...SORT_PROP,
      },
    },
    annotations: READ_ONLY,
  },
  handler: async (args, creds) =>
    jamfRequest(creds, {
      path: '/api/v1/users',
      query: {
        ...pagingQuery(args),
        sort: sortList(args),
        filter: buildRsql(
          [
            ['username', optionalString(args, 'username', { max: 255 })],
            ['realname', optionalString(args, 'realname', { max: 255 })],
            ['email', optionalString(args, 'email', { max: 255 })],
          ],
          optionalString(args, 'filter', { max: 2000 })
        ),
      },
    }),
};

const getUser: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_get_user',
    description: 'Get one Jamf Pro user by id.',
    inputSchema: {
      type: 'object',
      properties: { id: idProp('User id (from jamf_search_users).') },
      required: ['id'],
    },
    annotations: READ_ONLY,
  },
  handler: async (args, creds) => jamfRequest(creds, { path: path`/api/v1/users/${requiredId(args, 'id')}` }),
};

const createUser: ToolDef = {
  tier: 'write',
  tool: {
    name: 'jamf_create_user',
    description:
      'Create a Jamf Pro user record for a new hire so devices can be assigned to them (jamf_assign_computer / jamf_assign_mobile_device). Check jamf_search_users first to avoid duplicates.',
    inputSchema: {
      type: 'object',
      properties: {
        username: { type: 'string', maxLength: 255, description: 'Unique username, usually matching the IdP username.' },
        ...USER_FIELDS,
      },
      required: ['username'],
    },
    annotations: WRITE,
  },
  handler: async (args, creds) => {
    const body = defined({ username: requiredString(args, 'username', { max: 255, pattern: USERNAME }), ...readUserFields(args) });
    return jamfRequest(creds, { method: 'POST', path: '/api/v1/users', json: body });
  },
};

const UPDATABLE_KEYS = ['username', 'realname', 'email', 'phone', 'position', 'managedAppleId', 'enableCustomPhotoUrl', 'customPhotoUrl'] as const;

const updateUser: ToolDef = {
  tier: 'write',
  tool: {
    name: 'jamf_update_user',
    description:
      'Update fields on an existing Jamf Pro user. Reads the current record and changes only the fields you pass; everything else is preserved.',
    inputSchema: {
      type: 'object',
      properties: {
        id: idProp('User id.'),
        username: { type: 'string', maxLength: 255, description: 'New username.' },
        ...USER_FIELDS,
      },
      required: ['id'],
    },
    annotations: { ...WRITE, idempotentHint: true },
  },
  handler: async (args, creds) => {
    const id = requiredId(args, 'id');
    const changes = defined({
      username: optionalString(args, 'username', { max: 255, pattern: USERNAME }),
      ...readUserFields(args),
    });
    if (Object.keys(changes).length === 0) throw new ArgumentError('Provide at least one field to update.');
    const current = ((await jamfRequest(creds, { path: path`/api/v1/users/${id}` })) ?? {}) as Record<string, unknown>;
    const merged: Record<string, unknown> = {};
    for (const key of UPDATABLE_KEYS) {
      if (current[key] !== undefined && current[key] !== null) merged[key] = current[key];
    }
    Object.assign(merged, changes);
    return jamfRequest(creds, { method: 'PUT', path: path`/api/v1/users/${id}`, json: merged });
  },
};

export const USER_TOOLS: ToolDef[] = [searchUsers, getUser, createUser, updateUser];
