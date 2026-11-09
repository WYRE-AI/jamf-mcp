import type { ToolAnnotations } from '@modelcontextprotocol/sdk/types.js';
import { optionalInt } from '../validate.js';
import type { ToolArgs } from './types.js';

export const READ_ONLY: ToolAnnotations = { readOnlyHint: true, openWorldHint: true };

export const WRITE: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: true,
};

export const WRITE_DESTRUCTIVE: ToolAnnotations = { ...WRITE, destructiveHint: true };

export const ADMIN: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: true,
};

export const MAX_PAGE_SIZE = 200;

export const PAGING_PROPS = {
  page: { type: 'integer', minimum: 0, description: 'Zero-based page number. Default 0.' },
  pageSize: { type: 'integer', minimum: 1, maximum: MAX_PAGE_SIZE, description: `Results per page (1-${MAX_PAGE_SIZE}). Default 50.` },
} as const;

export const SORT_PROP = {
  sort: {
    type: 'array',
    items: { type: 'string' },
    maxItems: 5,
    description: 'Sort criteria as "field:asc" or "field:desc", e.g. ["general.name:asc"].',
  },
} as const;

export const FILTER_PROP = {
  filter: {
    type: 'string',
    maxLength: 2000,
    description: 'Optional raw RSQL filter, e.g. general.name=="MBP-*". Combined with AND when other filters are given.',
  },
} as const;

export const CONFIRM_PROP = {
  confirm: {
    type: 'boolean',
    description: 'Must be true. Set only after the user has explicitly confirmed this exact action and target.',
  },
} as const;

export function idProp(description: string) {
  return { type: 'string', pattern: '^[0-9]{1,12}$', description } as const;
}

export function idArrayProp(description: string, maxItems: number) {
  return {
    type: 'array',
    items: { type: 'string', pattern: '^[0-9]{1,12}$' },
    minItems: 1,
    maxItems,
    description,
  } as const;
}

/** Jamf Pro API paging query params from the tool's page/pageSize args. */
export function pagingQuery(args: ToolArgs, defaultSize = 50): { page: number; 'page-size': number } {
  return {
    page: optionalInt(args, 'page', { min: 0, max: 100_000 }) ?? 0,
    'page-size': optionalInt(args, 'pageSize', { min: 1, max: MAX_PAGE_SIZE }) ?? defaultSize,
  };
}

/** Case-insensitive substring filter + cap for Classic API list endpoints, which have no server-side search. */
export function filterByName<T extends { name?: unknown }>(items: T[], contains: string | undefined, limit: number): { totalMatched: number; returned: number; items: T[] } {
  const needle = contains?.toLowerCase();
  const matched = needle ? items.filter((i) => typeof i.name === 'string' && i.name.toLowerCase().includes(needle)) : items;
  const out = matched.slice(0, limit);
  return { totalMatched: matched.length, returned: out.length, items: out };
}
