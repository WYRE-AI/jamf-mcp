/**
 * Output hygiene for anything returned to the model or written to logs.
 * Order matters: redact first, then truncate, so a secret straddling the
 * truncation boundary can never survive as a partial prefix.
 *
 * Every pass here is linear in the text length: Jamf free-text fields
 * (notes, extension attributes, script output) are written by anyone with
 * Jamf write access, and one hostile record must not stall the event loop.
 */

export const REDACTED = '[REDACTED]';

/**
 * Normalized (lower-case, no `_`/`-`) key fragments whose string values are
 * secrets. Booleans and numbers under these keys (e.g. `bootstrapTokenEscrowed`,
 * `passcodePresent`) are status flags and are kept.
 */
const SENSITIVE_KEY_FRAGMENTS = [
  'password',
  'passcode',
  'passphrase',
  'secret',
  'token',
  'recoverykey',
  'privatekey',
  'apikey',
  'authorization',
  'cookie',
  'credential',
  'sharedsecret',
  'unlocktoken',
];

function isSensitiveKey(key: string): boolean {
  const k = key.toLowerCase().replace(/[_-]/g, '');
  if (k === 'pin' || k.endsWith('pin') || k.endsWith('pincode')) return true;
  return SENSITIVE_KEY_FRAGMENTS.some((f) => k.includes(f));
}

/** Recursively replaces string values under sensitive keys. Returns a new value; the input is not mutated. */
export function redactValue(value: unknown, depth = 0): unknown {
  if (depth > 64) return REDACTED;
  if (Array.isArray(value)) return value.map((v) => redactValue(v, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
      if (isSensitiveKey(key) && (typeof v === 'string' || Array.isArray(v))) {
        out[key] = typeof v === 'string' && v.length === 0 ? v : REDACTED;
      } else {
        out[key] = redactValue(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

const DOT = 0x2e;

/** Base64url characters plus ".": [A-Za-z0-9_.-]. */
function isTokenChar(c: number): boolean {
  return (c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a) || (c >= 0x30 && c <= 0x39) || c === 0x5f || c === 0x2d || c === DOT;
}

/** Index of the first "eyJ" inside text[from, to), or -1. Never looks past `to`. */
function findEyJ(text: string, from: number, to: number): number {
  for (let i = from; i + 3 <= to; i++) {
    if (text.charCodeAt(i) === 0x65 && text.charCodeAt(i + 1) === 0x79 && text.charCodeAt(i + 2) === 0x4a) return i;
  }
  return -1;
}

/**
 * Redacts JWT-shaped tokens: three consecutive dot-separated segments of
 * [A-Za-z0-9_-], each at least 8 characters, the first counted from an "eyJ".
 * No word boundary is needed, so a token glued to other text still matches;
 * the text before its "eyJ" is kept.
 *
 * Every segment is tried as a header and overlapping or adjacent matches
 * merge into one redaction, so back-to-back tokens are removed whole: e.g.
 * `<jwt><jwt>` (the first signature glued to the second header), or a
 * JWT-shaped decoy whose third segment swallows a real token's header.
 *
 * O(n): each maximal run of [A-Za-z0-9_.-] is scanned once to record its
 * segment bounds, each segment is searched for "eyJ" once and only within
 * itself, and untouched text is copied in slices. A regex such as
 * \beyJ[...]{8,}\.[...]{8,}\.[...]{8,} instead retries from every "eyJ" of a
 * long run, which is quadratic on input such as "-eyJ" repeated.
 */
function redactJwts(text: string): string {
  const out: string[] = [];
  let copied = 0; // text[0, copied) is already in `out`, as itself or as REDACTED
  let i = 0;
  while (i < text.length) {
    if (!isTokenChar(text.charCodeAt(i))) {
      i++;
      continue;
    }
    const starts: number[] = [];
    const ends: number[] = [];
    let start = i;
    for (; i < text.length && isTokenChar(text.charCodeAt(i)); i++) {
      if (text.charCodeAt(i) === DOT) {
        starts.push(start);
        ends.push(i);
        start = i + 1;
      }
    }
    starts.push(start);
    ends.push(i);
    for (let k = 0; k + 2 < starts.length; k++) {
      const at = findEyJ(text, starts[k], ends[k]);
      if (at < 0 || ends[k] - at < 11 || ends[k + 1] - starts[k + 1] < 8 || ends[k + 2] - starts[k + 2] < 8) continue;
      // A match starting at or inside the previous redaction extends it instead of adding another marker.
      if (at > copied || out.length === 0) out.push(text.slice(copied, at), REDACTED);
      copied = Math.max(copied, ends[k + 2]);
    }
  }
  out.push(text.slice(copied));
  return out.join('');
}

/**
 * Classic API XML elements whose content is a secret. The tag name is matched
 * by a bounded generic pattern and checked in code; the previous
 * `[a-z_]*password[a-z_0-9]*` tag pattern backtracked quadratically on
 * "<passwordpassword...".
 */
const XML_ELEMENT = /<([a-z_0-9]{1,64})>[^<]*<\/\1>/gi;

function isSecretTag(tag: string): boolean {
  const t = tag.toLowerCase();
  return t.includes('password') || t === 'passcode' || t === 'pin' || t === 'secret' || t === 'token';
}

const TEXT_PATTERNS: RegExp[] = [
  // FileVault personal recovery key format (XXXX-XXXX-XXXX-XXXX-XXXX-XXXX).
  /\b[A-Z0-9]{4}(?:-[A-Z0-9]{4}){5}\b/g,
  /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi,
];

/** Pattern-based redaction plus exact removal of any secrets known for this request. */
export function redactText(text: string, knownSecrets: readonly (string | undefined)[] = []): string {
  let out = text;
  for (const secret of knownSecrets) {
    if (secret && secret.length >= 4) out = out.split(secret).join(REDACTED);
  }
  for (const pattern of TEXT_PATTERNS) out = out.replace(pattern, REDACTED);
  out = out.replace(XML_ELEMENT, (match, tag: string) => (isSecretTag(tag) ? `<${tag}>${REDACTED}</${tag}>` : match));
  return redactJwts(out);
}

export function truncate(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  const omitted = text.length - maxChars;
  return `${text.slice(0, maxChars)}\n\n[truncated: ${omitted} more characters omitted. Narrow the query with filter, sections, page, or pageSize.]`;
}

/** Top-level array fields that hold a list page: Jamf Pro API `results`, this server's `items`. */
const PAGE_KEYS = ['results', 'items'];

function pageKey(value: unknown): string | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  return PAGE_KEYS.find((k) => Array.isArray((value as Record<string, unknown>)[k]));
}

/**
 * Fits a list page under the cap by dropping items from the end while keeping
 * every other top-level field (totalCount, totalMatched, ...), so the output
 * stays valid JSON the model can page from. When even the first item does not
 * fit, returns the page with no items followed by that item as clearly marked
 * truncated text, never a bare empty page. Returns undefined when the page's
 * other fields alone do not fit.
 *
 * The other fields and each item are serialized and redacted once, up front;
 * the binary search only joins already-redacted strings. Redacting the pieces
 * separately matches redacting the whole text: they are joined by JSON
 * punctuation, which no redaction pattern crosses. The list is written last.
 */
function shrinkPage(page: Record<string, unknown>, key: string, maxChars: number, redact: (s: string) => string): string | undefined {
  const list = page[key] as unknown[];
  const total = list.length;
  const fields = redact(JSON.stringify({ ...page, [key]: undefined })).slice(1, -1);
  const items = list.map((v) => redact(JSON.stringify(v) ?? 'null'));
  const build = (n: number, hint: string) => {
    const meta = JSON.stringify({ truncated: true, returned_items: n, total_items_in_page: total, truncation_hint: hint }).slice(1, -1);
    return `{${fields ? `${fields},` : ''}${meta},${JSON.stringify(key)}:[${items.slice(0, n).join(',')}]}`;
  };
  const fitHint = (n: number) =>
    `Only the first ${n} of ${total} items in this page fit in the response; the next page at the same pageSize would skip the rest. ` +
    `Repeat this request with pageSize (or limit) at most ${n}, or narrow it with filter or sections.`;

  // Output length only grows with n, so binary-search the largest n that fits.
  let lo = 0;
  let hi = total;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (build(mid, fitHint(mid)).length <= maxChars) lo = mid;
    else hi = mid - 1;
  }
  if (lo > 0) return build(lo, fitHint(lo));
  if (total === 0) return undefined;

  const head = build(
    0,
    `The first of ${total} items alone exceeds the ${maxChars}-character response limit, so no items are returned as JSON; ` +
      'the start of that item follows as truncated text. Narrow the request with filter or sections, or fetch the item by id.'
  );
  const room = maxChars - head.length - 2;
  return room > 0 ? `${head}\n\n${truncate(items[0], room)}` : undefined;
}

/**
 * Serializes, redacts, then fits the cap. The single exit path for tool
 * output. Length is measured on the redacted text. An oversized list page is
 * shrunk structurally (compact JSON, other top-level fields kept); anything
 * else is cut as text.
 */
export function renderSafe(value: unknown, maxChars: number, knownSecrets: readonly (string | undefined)[] = []): string {
  const redact = (text: string) => redactText(text, knownSecrets);
  if (typeof value === 'string') return truncate(redact(value), maxChars);
  const redacted = redactValue(value);
  const text = redact(JSON.stringify(redacted, null, 2) ?? 'null');
  if (text.length <= maxChars) return text;
  const key = pageKey(redacted);
  return (key && shrinkPage(redacted as Record<string, unknown>, key, maxChars, redact)) || truncate(text, maxChars);
}
