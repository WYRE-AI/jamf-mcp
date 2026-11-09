import { ArgumentError } from './types.js';

type Args = Record<string, unknown>;

/**
 * Rejects path segments that could change which Jamf endpoint is hit:
 * empty, `.`, `..`, anything containing `/` or `\`, percent-encoded
 * separators, or control characters. Callers still encodeURIComponent.
 */
export function assertSafePathSegment(value: string, label = 'path parameter'): string {
  if (
    value.length === 0 ||
    value === '.' ||
    value === '..' ||
    /[/\\]/.test(value) ||
    /%(2f|5c|2e)/i.test(value) ||
    // eslint-disable-next-line no-control-regex
    /[\u0000-\u001f\u007f]/.test(value)
  ) {
    throw new ArgumentError(`Invalid ${label}: must be a single path segment without ".", "..", or "/".`);
  }
  return value;
}

export function optionalString(args: Args, key: string, opts: { max?: number; pattern?: RegExp } = {}): string | undefined {
  const v = args[key];
  if (v === undefined || v === null) return undefined;
  if (typeof v !== 'string') throw new ArgumentError(`"${key}" must be a string.`);
  const trimmed = v.trim();
  if (trimmed.length === 0) return undefined;
  if (trimmed.length > (opts.max ?? 1000)) throw new ArgumentError(`"${key}" is too long (max ${opts.max ?? 1000}).`);
  if (opts.pattern && !opts.pattern.test(trimmed)) throw new ArgumentError(`"${key}" has an invalid format.`);
  return trimmed;
}

export function requiredString(args: Args, key: string, opts: { max?: number; pattern?: RegExp } = {}): string {
  const v = optionalString(args, key, opts);
  if (v === undefined) throw new ArgumentError(`"${key}" is required.`);
  return v;
}

const JAMF_ID = /^[0-9]{1,12}$/;

/** Jamf object ids are numeric strings. Accepts a number or digit string; rejects anything else. */
export function requiredId(args: Args, key: string): string {
  const v = args[key];
  const s = typeof v === 'number' && Number.isInteger(v) && v >= 0 ? String(v) : typeof v === 'string' ? v.trim() : '';
  if (!s) throw new ArgumentError(`"${key}" is required.`);
  assertSafePathSegment(s, key);
  if (!JAMF_ID.test(s)) throw new ArgumentError(`"${key}" must be a numeric Jamf id.`);
  return s;
}

export function optionalId(args: Args, key: string): string | undefined {
  if (args[key] === undefined || args[key] === null || args[key] === '') return undefined;
  return requiredId(args, key);
}

export function idList(args: Args, key: string, opts: { min?: number; max: number }): string[] {
  const v = args[key];
  if (!Array.isArray(v)) throw new ArgumentError(`"${key}" must be an array of numeric Jamf ids.`);
  const ids = v.map((item, i) => requiredId({ [`${key}[${i}]`]: item }, `${key}[${i}]`));
  const unique = [...new Set(ids)];
  if (unique.length < (opts.min ?? 1)) throw new ArgumentError(`"${key}" needs at least ${opts.min ?? 1} id(s).`);
  if (unique.length > opts.max) throw new ArgumentError(`"${key}" accepts at most ${opts.max} ids per call.`);
  return unique;
}

export function stringList(
  args: Args,
  key: string,
  opts: { min?: number; max: number; itemMax?: number; pattern?: RegExp }
): string[] {
  const v = args[key];
  if (!Array.isArray(v)) throw new ArgumentError(`"${key}" must be an array of strings.`);
  const items = v.map((item, i) => requiredString({ [`${key}[${i}]`]: item }, `${key}[${i}]`, { max: opts.itemMax ?? 255, pattern: opts.pattern }));
  const unique = [...new Set(items)];
  if (unique.length < (opts.min ?? 1)) throw new ArgumentError(`"${key}" needs at least ${opts.min ?? 1} item(s).`);
  if (unique.length > opts.max) throw new ArgumentError(`"${key}" accepts at most ${opts.max} items per call.`);
  return unique;
}

export function optionalInt(args: Args, key: string, opts: { min: number; max: number }): number | undefined {
  const v = args[key];
  if (v === undefined || v === null) return undefined;
  const n = typeof v === 'string' && v.trim() !== '' ? Number(v) : v;
  if (typeof n !== 'number' || !Number.isInteger(n)) throw new ArgumentError(`"${key}" must be an integer.`);
  if (n < opts.min || n > opts.max) throw new ArgumentError(`"${key}" must be between ${opts.min} and ${opts.max}.`);
  return n;
}

export function optionalBool(args: Args, key: string): boolean | undefined {
  const v = args[key];
  if (v === undefined || v === null) return undefined;
  if (typeof v !== 'boolean') throw new ArgumentError(`"${key}" must be a boolean.`);
  return v;
}

export function optionalEnum<T extends string>(args: Args, key: string, allowed: readonly T[]): T | undefined {
  const v = optionalString(args, key, { max: 100 });
  if (v === undefined) return undefined;
  if (!(allowed as readonly string[]).includes(v)) throw new ArgumentError(`"${key}" must be one of: ${allowed.join(', ')}.`);
  return v as T;
}

export function requiredEnum<T extends string>(args: Args, key: string, allowed: readonly T[]): T {
  const v = optionalEnum(args, key, allowed);
  if (v === undefined) throw new ArgumentError(`"${key}" is required (one of: ${allowed.join(', ')}).`);
  return v;
}

export function enumList<T extends string>(args: Args, key: string, allowed: readonly T[], fallback: readonly T[]): T[] {
  const v = args[key];
  if (v === undefined || v === null) return [...fallback];
  if (!Array.isArray(v) || v.length === 0) throw new ArgumentError(`"${key}" must be a non-empty array.`);
  const out = new Set<T>();
  for (const item of v) {
    if (typeof item !== 'string' || !(allowed as readonly string[]).includes(item)) {
      throw new ArgumentError(`"${key}" entries must be one of: ${allowed.join(', ')}.`);
    }
    out.add(item as T);
  }
  return [...out];
}

/** Quotes a value for an RSQL `==` comparison. `*` is kept so callers can wildcard. */
export function rsqlQuote(value: string): string {
  return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

/** Builds an RSQL AND-expression from field/value pairs plus an optional raw filter supplied by the caller. */
export function buildRsql(pairs: Array<[string, string | undefined]>, rawFilter?: string): string | undefined {
  const parts = pairs.filter(([, v]) => v !== undefined).map(([field, v]) => `${field}==${rsqlQuote(v as string)}`);
  if (rawFilter) parts.push(parts.length ? `(${rawFilter})` : rawFilter);
  return parts.length ? parts.join(';') : undefined;
}

const SORT = /^[A-Za-z][A-Za-z0-9_.]{0,80}:(asc|desc)$/;

export function sortList(args: Args, key = 'sort'): string[] | undefined {
  const v = args[key];
  if (v === undefined || v === null) return undefined;
  const list = typeof v === 'string' ? [v] : v;
  if (!Array.isArray(list) || list.length > 5) throw new ArgumentError(`"${key}" must be up to 5 "field:asc|desc" strings.`);
  return list.map((s) => {
    if (typeof s !== 'string' || !SORT.test(s.trim())) throw new ArgumentError(`"${key}" entries must look like "general.name:asc".`);
    return s.trim();
  });
}

/** Requires the explicit `confirm: true` flag on admin-tier tools. */
export function requireConfirm(args: Args): void {
  if (args.confirm !== true) {
    throw new ArgumentError(
      'This is an admin-tier action. Confirm with the user, then call again with "confirm": true.'
    );
  }
}
