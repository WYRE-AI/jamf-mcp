import { describe, expect, it } from 'vitest';
import { REDACTED, redactText, renderSafe } from '../redact.js';
import { FAKE_CLIENT_SECRET, FAKE_JWT } from './helpers.js';

const JWT_SEGMENTS = FAKE_JWT.split('.');

function expectNoJwtFragment(text: string): void {
  for (const segment of JWT_SEGMENTS) expect(text).not.toContain(segment);
}

describe('JWT redaction', () => {
  it('redacts a JWT anywhere, including glued to other text, and keeps the text around it', () => {
    expect(redactText(`a ${FAKE_JWT} b`)).toBe(`a ${REDACTED} b`);
    expect(redactText(`id=abc${FAKE_JWT}`)).toBe(`id=abc${REDACTED}`);
    expect(redactText(`(${FAKE_JWT})`)).toBe(`(${REDACTED})`);
  });

  it('fully redacts back-to-back, glued and chained JWTs', () => {
    for (const text of [
      `${FAKE_JWT}${FAKE_JWT}`, // signature glued to the next header
      `${FAKE_JWT}.${FAKE_JWT}`,
      `${FAKE_JWT}-${FAKE_JWT}`,
      `eyJaaaaaaaa.abcdefgh.${FAKE_JWT}`, // a JWT-shaped decoy in front of a real one
      `v1.${FAKE_JWT}.tail`,
      Array(1_000).fill(FAKE_JWT).join('.'),
      Array(1_000).fill(FAKE_JWT).join(''),
    ]) {
      expectNoJwtFragment(redactText(text));
    }
    expect(redactText(`a ${FAKE_JWT} b ${FAKE_JWT}`)).toBe(`a ${REDACTED} b ${REDACTED}`);
  });

  it('leaves ordinary text, serials, versions and dotted names untouched', () => {
    const text =
      'MacBook Pro C02XK1JHJG5J v14.2.1 budget.final.xlsx com.jamf.management.Jamf user_name-01 ' +
      'eyJ alone, eyJshort.abcdefghij.abcdefghij, abcdefghij.abcdefghij.abcdefghij';
    expect(redactText(text)).toBe(text);
    expect(redactText('plain text '.repeat(10_000))).toBe('plain text '.repeat(10_000));
  });
});

describe('other secret patterns still redact', () => {
  it('recovery keys, bearer values and Classic API XML secrets', () => {
    const out = redactText(
      'key ABCD-EFGH-IJKL-MNOP-QRST-UVWX; Authorization: Bearer abc.def-ghi; ' +
        '<password>p1</password><PASSCODE>p2</PASSCODE><pin>1234</pin><secret>p3</secret>' +
        '<token>p4</token><ldap_password_sha256>p5</ldap_password_sha256><name>Alice</name>'
    );
    for (const leaked of ['ABCD-EFGH', 'abc.def-ghi', 'p1', 'p2', '1234', 'p3', 'p4', 'p5']) expect(out).not.toContain(leaked);
    expect(out).toContain(`<password>${REDACTED}</password>`);
    expect(out).toContain(`<ldap_password_sha256>${REDACTED}</ldap_password_sha256>`);
    expect(out).toContain('<name>Alice</name>');
  });

  it('known secrets', () => {
    expect(redactText(`x${FAKE_CLIENT_SECRET}y`, [FAKE_CLIENT_SECRET])).toBe(`x${REDACTED}y`);
  });
});

// Jamf inventory fields (notes, extension attributes, script output) are free text that anyone with
// Jamf write access controls. Redaction must stay linear so one hostile record cannot stall the
// shared sidecar's event loop.
describe('redaction runs in linear time on hostile input', () => {
  const M = 1_000_000;
  const rep = (unit: string, size: number) => unit.repeat(Math.ceil(size / unit.length));
  const bestMs = (fn: () => unknown) => {
    let best = Infinity;
    for (let run = 0; run < 3; run++) {
      const started = performance.now();
      fn();
      best = Math.min(best, performance.now() - started);
    }
    return best;
  };
  const expectLinear = <T>(fn: (input: T) => unknown, make: (size: number) => T) => {
    const small = make(M);
    const large = make(4 * M);
    const t1 = bestMs(() => fn(small));
    const t4 = bestMs(() => fn(large));
    expect(t4).toBeLessThan(500);
    // 4x the input should cost about 4x the time; quadratic code costs 16x. Floor t1 against timer noise.
    expect(t4 / Math.max(t1, 2)).toBeLessThan(8);
  };

  it.each([
    ['"-eyJ" repeated', (n: number) => rep('-eyJ', n)],
    ['"eyJ" repeated', (n: number) => rep('eyJ', n)],
    ['chained JWTs', (n: number) => rep(`${FAKE_JWT}.`, n)],
    ['glued JWTs', (n: number) => rep(FAKE_JWT, n)],
    ['dotted JWT near-misses', (n: number) => rep('eyJabcdefgh.abc.', n)],
    ['"<password" tag-name near-miss', (n: number) => `<${rep('password', n)}`],
    ['unclosed <pin> elements', (n: number) => rep('<pin>aaaaaaaa', n)],
    ['recovery-key near-miss', (n: number) => rep('ABCD-', n)],
    ['"Bearer" without a value', (n: number) => rep('Bearer         ', n)],
  ])('redactText: %s', (_why, make) => {
    expectLinear((text: string) => redactText(text, [FAKE_CLIENT_SECRET]), make);
  });

  it('renderSafe: a page whose items each hold a hostile notes field', () => {
    const page = (notes: string) => ({ totalCount: 4, results: Array.from({ length: 4 }, (_, i) => ({ id: String(i), notes })) });
    expectLinear((value) => renderSafe(value, 60_000), (n) => page(rep('-eyJ', n / 4)));
  });
});

describe('truncation keeps the page usable', () => {
  const page = (count: number, noteSize: number) => ({
    totalCount: 1234,
    results: Array.from({ length: count }, (_, i) => ({ id: String(i), note: `${'n'.repeat(noteSize)} ${FAKE_JWT}` })),
  });

  it('drops whole items from the end, keeps totalCount and returns valid JSON', () => {
    const out = renderSafe(page(50, 40), 1_500);
    const parsed = JSON.parse(out);
    expect(parsed.totalCount).toBe(1234);
    expect(parsed).toMatchObject({ truncated: true, total_items_in_page: 50 });
    expect(parsed.returned_items).toBeGreaterThan(0);
    expect(parsed.results).toHaveLength(parsed.returned_items);
    expect(parsed.results[0]).toEqual({ id: '0', note: `${'n'.repeat(40)} ${REDACTED}` });
    expect(parsed.truncation_hint).toMatch(/pageSize/);
    expect(out.length).toBeLessThanOrEqual(1_500);
    expectNoJwtFragment(out);
  });

  it('shrinks filterByName-style { items } results the same way', () => {
    const items = Array.from({ length: 50 }, (_, i) => ({ id: i, name: `Policy ${i} ${'p'.repeat(40)}` }));
    const parsed = JSON.parse(renderSafe({ totalMatched: 50, returned: 50, items }, 1_000));
    expect(parsed).toMatchObject({ totalMatched: 50, truncated: true, total_items_in_page: 50 });
    expect(parsed.items.length).toBe(parsed.returned_items);
  });

  it('a single item larger than the cap is shown as clearly marked truncated text, not an empty page', () => {
    const out = renderSafe(page(3, 5_000), 1_000);
    expect(out).toContain('"totalCount":1234');
    expect(out).toContain('"returned_items":0');
    expect(out).toMatch(/first of 3 items alone exceeds/);
    expect(out).toContain('{"id":"0","note":"nnnn');
    expect(out).toMatch(/\[truncated: \d+ more characters omitted/);
    expectNoJwtFragment(out);
  });

  it('non-page values still fall back to text truncation', () => {
    expect(renderSafe({ blob: 'x'.repeat(500) }, 100)).toMatch(/\[truncated: \d+ more characters omitted/);
  });
});
