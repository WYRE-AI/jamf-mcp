import { jamfRequest } from '../client.js';
import { optionalString, sortList } from '../validate.js';
import { FILTER_PROP, PAGING_PROPS, pagingQuery, READ_ONLY, SORT_PROP } from './shared.js';
import type { ToolDef } from './types.js';

function pagedList(name: string, description: string, endpoint: string): ToolDef {
  return {
    tier: 'read',
    tool: {
      name,
      description,
      inputSchema: { type: 'object', properties: { ...FILTER_PROP, ...PAGING_PROPS, ...SORT_PROP } },
      annotations: READ_ONLY,
    },
    handler: async (args, creds) =>
      jamfRequest(creds, {
        path: endpoint,
        query: { ...pagingQuery(args, 100), sort: sortList(args), filter: optionalString(args, 'filter', { max: 2000 }) },
      }),
  };
}

const listSites: ToolDef = {
  tier: 'read',
  tool: {
    name: 'jamf_list_sites',
    description: 'List Jamf Pro sites (used to partition devices and admins, e.g. per client or office).',
    inputSchema: { type: 'object', properties: {} },
    annotations: READ_ONLY,
  },
  handler: async (_args, creds) => jamfRequest(creds, { path: '/api/v1/sites' }),
};

export const LOCATION_TOOLS: ToolDef[] = [
  pagedList('jamf_list_buildings', 'List Jamf Pro buildings (ids used by jamf_assign_computer / jamf_assign_mobile_device).', '/api/v1/buildings'),
  pagedList('jamf_list_departments', 'List Jamf Pro departments (ids used by jamf_assign_computer / jamf_assign_mobile_device).', '/api/v1/departments'),
  listSites,
];
