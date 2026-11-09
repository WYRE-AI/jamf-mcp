import { describe, expect, it } from 'vitest';
import { redactText, redactValue, renderSafe, truncate } from '../redact.js';
import { FAKE_CLIENT_SECRET, FAKE_JWT } from './helpers.js';

/**
 * The redaction shipped before the linear-time rewrite, verbatim. It is quadratic on hostile input,
 * so it only ever sees the small corpus below. The rewrite may redact more, never less.
 */
const LEGACY_PATTERNS: RegExp[] = [
  /\b[A-Z0-9]{4}(?:-[A-Z0-9]{4}){5}\b/g,
  /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  /<((?:[a-z_]*password[a-z_0-9]*)|passcode|pin|secret|token)>[^<]*<\/\1>/gi,
];

function legacyRedactText(text: string, knownSecrets: readonly string[] = []): string {
  let out = text;
  for (const secret of knownSecrets) out = out.split(secret).join('[REDACTED]');
  for (const pattern of LEGACY_PATTERNS) {
    out = out.replace(pattern, (match, tag?: string) =>
      typeof tag === 'string' && match.startsWith('<') ? `<${tag}>[REDACTED]</${tag}>` : '[REDACTED]'
    );
  }
  return out;
}

function legacyRenderSafe(value: unknown, maxChars: number): string {
  return truncate(legacyRedactText(JSON.stringify(redactValue(value), null, 2)), maxChars);
}

const SECRET = 'S3cr3tValue';
const SIGNATURE = FAKE_JWT.split('.')[2];
const LONG_TAG_70 = `${'a'.repeat(62)}password`;
const LONG_TAG_200 = `${'x'.repeat(190)}password${'y'.repeat(2)}`;

// [description, text, the secret that must not survive]
const TEXT_CORPUS: [string, string, string][] = [
  ['plain password element', `<password>${SECRET}</password>`, SECRET],
  ['70-char password tag', `<${LONG_TAG_70}>${SECRET}</${LONG_TAG_70}>`, SECRET],
  ['200-char password tag', `<${LONG_TAG_200}>${SECRET}</${LONG_TAG_200}>`, SECRET],
  ['10k-char password tag', `<${'p'.repeat(10_000)}password>${SECRET}</${'p'.repeat(10_000)}password>`, SECRET],
  ['suffixed password tag', `<ldap_password_sha256>${SECRET}</ldap_password_sha256>`, SECRET],
  ['mixed-case closing tag', `<PIN>${SECRET}</pin>`, SECRET],
  ['passcode / secret / token', `<passcode>${SECRET}</passcode><secret>x</secret><token>y</token>`, SECRET],
  ['element after a near-miss', `<a<password>${SECRET}</password>`, SECRET],
  ['element inside JSON text', `{"xml": "<pin>${SECRET}</pin>", "next": "<name>keep</name>"}`, SECRET],
  ['bearer value', `Authorization: Bearer ${SECRET}`, SECRET],
  ['bearer, any case, tab', `bearer\t${SECRET}==`, SECRET],
  ['recovery key', 'key ABCD-EFGH-IJKL-MNOP-QRST-UVWX.', 'ABCD-EFGH-IJKL-MNOP-QRST-UVWX'],
  ['bare JWT', `a ${FAKE_JWT} b`, SIGNATURE],
  ['JWT after a dash', `id-${FAKE_JWT}`, SIGNATURE],
  ['JWT in parentheses', `(${FAKE_JWT})`, SIGNATURE],
];

describe('redaction never covers less than the legacy patterns', () => {
  it.each(TEXT_CORPUS)('redactText: %s', (_why, text, secret) => {
    expect(legacyRedactText(text)).not.toContain(secret); // the corpus entry is one the legacy code redacted
    expect(redactText(text)).not.toContain(secret);
  });

  it('known secrets', () => {
    const text = `x${FAKE_CLIENT_SECRET}y`;
    expect(legacyRedactText(text, [FAKE_CLIENT_SECRET])).not.toContain(FAKE_CLIENT_SECRET);
    expect(redactText(text, [FAKE_CLIENT_SECRET])).not.toContain(FAKE_CLIENT_SECRET);
  });

  // The legacy code redacted the whole serialized page and then cut it, so an XML element whose
  // opening and closing tags sit in different items was redacted. Shrinking the page must not undo that.
  it.each([
    ['split across adjacent items', [{ note: `<password>${SECRET}` }, { note: 'tail</password>' }]],
    ['split across fields of one item', [{ a: `<pin>${SECRET}`, b: '</pin>' }]],
    ['split with plain items between', [{ note: `<token>${SECRET}` }, { note: 'x' }, { note: 'y</token>' }]],
  ])('renderSafe on an oversized page: XML element %s', (_why, head) => {
    const page = {
      totalCount: 99,
      results: [...head, ...Array.from({ length: 60 }, (_, i) => ({ id: String(i), note: 'n'.repeat(100) }))],
    };
    for (const cap of [500, 3_000]) {
      expect(legacyRenderSafe(page, cap)).not.toContain(SECRET);
      const out = renderSafe(page, cap);
      expect(out).not.toContain(SECRET);
      expect(out.length).toBeLessThanOrEqual(cap + 200); // a cut text page carries the truncation note
    }
  });
});

describe('redaction does not overflow the regex stack on 32M-character input', () => {
  const N = 32 * 1024 * 1024;
  it.each([
    ['Bearer followed by a 32M token', () => `Bearer ${'A'.repeat(N)}`],
    ['Bearer followed by 32M spaces', () => `Bearer${' '.repeat(N)}A`],
    ['Bearer token followed by 32M "="', () => `Bearer A${'='.repeat(N)}`],
    ['a 16M password tag, opened and closed', () => `<${'p'.repeat(N / 2)}password>${SECRET}</${'p'.repeat(N / 2)}password>`],
    ['"<password" repeated', () => `<${'password'.repeat(N / 8)}`],
    ['a <pin> with 32M of content', () => `<pin>${'a'.repeat(N)}</pin>`],
    ['a 32M JWT', () => `eyJ${'a'.repeat(N / 3)}.${'b'.repeat(N / 3)}.${'c'.repeat(N / 3)}`],
    ['recovery-key near-miss', () => 'ABCD-'.repeat(N / 5)],
  ])('%s', (_why, make) => {
    // A boolean, so a failure does not ship a 32M-character diff to the test runner.
    expect(redactText(make()).includes(SECRET)).toBe(false);
  });
});
