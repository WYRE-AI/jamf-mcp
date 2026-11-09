import { jamfRequest, path } from '../client.js';
import { JamfApiError } from '../types.js';
import { requiredId, sortList, stringList } from '../validate.js';
import { idProp, PAGING_PROPS, pagingQuery, READ_ONLY, SORT_PROP, WRITE } from './shared.js';
import type { ToolDef } from './types.js';

const listComputerPrestages: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_list_computer_prestages',
    description:
      'List computer PreStage enrollments (Automated Device Enrollment profiles). Use the id with jamf_add_serials_to_computer_prestage when onboarding a new Mac.',
    inputSchema: { type: 'object', properties: { ...PAGING_PROPS, ...SORT_PROP } },
    annotations: READ_ONLY,
  },
  handler: async (args, creds) =>
    jamfRequest(creds, { path: '/api/v3/computer-prestages', query: { ...pagingQuery(args), sort: sortList(args) } }),
};

const listMobilePrestages: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_list_mobile_device_prestages',
    description: 'List mobile device PreStage enrollments (Automated Device Enrollment profiles for iPhone/iPad).',
    inputSchema: { type: 'object', properties: { ...PAGING_PROPS, ...SORT_PROP } },
    annotations: READ_ONLY,
  },
  handler: async (args, creds) =>
    jamfRequest(creds, { path: '/api/v3/mobile-device-prestages', query: { ...pagingQuery(args), sort: sortList(args) } }),
};

const SERIAL = /^[A-Za-z0-9]{8,20}$/;

const addSerialsToPrestage: ToolDef = {
  tier: 'write',
  tool: {
    name: 'jamf_add_serials_to_computer_prestage',
    description:
      'Scope Macs (by serial number) to a computer PreStage enrollment so they enroll with that configuration at Setup Assistant. Serials must already be in Apple Business/School Manager and assigned to this Jamf instance.',
    inputSchema: {
      type: 'object',
      properties: {
        prestageId: idProp('Computer PreStage id (from jamf_list_computer_prestages).'),
        serialNumbers: {
          type: 'array',
          items: { type: 'string', pattern: '^[A-Za-z0-9]{8,20}$' },
          minItems: 1,
          maxItems: 100,
          description: 'Hardware serial numbers (max 100).',
        },
      },
      required: ['prestageId', 'serialNumbers'],
    },
    annotations: { ...WRITE, idempotentHint: true },
  },
  handler: async (args, creds) => {
    const id = requiredId(args, 'prestageId');
    const serialNumbers = stringList(args, 'serialNumbers', { max: 100, itemMax: 20, pattern: SERIAL }).map((s) => s.toUpperCase());
    const scope = (await jamfRequest(creds, { path: path`/api/v2/computer-prestages/${id}/scope` })) as { versionLock?: unknown } | null;
    if (typeof scope?.versionLock !== 'number') {
      throw new JamfApiError('Jamf Pro did not return a versionLock for this PreStage scope; cannot update it safely.');
    }
    return jamfRequest(creds, {
      method: 'POST',
      path: path`/api/v2/computer-prestages/${id}/scope`,
      json: { serialNumbers, versionLock: scope.versionLock },
    });
  },
};

export const ENROLLMENT_TOOLS: ToolDef[] = [listComputerPrestages, listMobilePrestages, addSerialsToPrestage];
