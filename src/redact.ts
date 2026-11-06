/**
 * Output hygiene for anything returned to the model or written to logs.
 * Order matters: redact first, then truncate, so a secret straddling the
 * truncation boundary can never survive as a partial prefix.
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

const TEXT_PATTERNS: RegExp[] = [
  // FileVault personal recovery key format (XXXX-XXXX-XXXX-XXXX-XXXX-XXXX).
  /\b[A-Z0-9]{4}(?:-[A-Z0-9]{4}){5}\b/g,
  /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  // XML elements from the Classic API that carry secrets.
  /<((?:[a-z_]*password[a-z_0-9]*)|passcode|pin|secret|token)>[^<]*<\/\1>/gi,
];

/** Pattern-based redaction plus exact removal of any secrets known for this request. */
export function redactText(text: string, knownSecrets: readonly (string | undefined)[] = []): string {
  let out = text;
  for (const secret of knownSecrets) {
    if (secret && secret.length >= 4) out = out.split(secret).join(REDACTED);
  }
  for (const pattern of TEXT_PATTERNS) {
    out = out.replace(pattern, (match, tag?: string) =>
      typeof tag === 'string' && match.startsWith('<') ? `<${tag}>${REDACTED}</${tag}>` : REDACTED
    );
  }
  return out;
}

export function truncate(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  const omitted = text.length - maxChars;
  return `${text.slice(0, maxChars)}\n\n[truncated: ${omitted} more characters omitted. Narrow the query with filter, sections, page, or pageSize.]`;
}

/** Serializes, redacts, then truncates. The single exit path for tool output. */
export function renderSafe(value: unknown, maxChars: number, knownSecrets: readonly (string | undefined)[] = []): string {
  const text = typeof value === 'string' ? value : JSON.stringify(redactValue(value), null, 2) ?? 'null';
  return truncate(redactText(text, knownSecrets), maxChars);
}
