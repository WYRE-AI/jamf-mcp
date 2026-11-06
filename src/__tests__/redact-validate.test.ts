import { describe, expect, it } from 'vitest';
import { path } from '../client.js';
import { REDACTED, redactText, redactValue, renderSafe, truncate } from '../redact.js';
import { ArgumentError } from '../types.js';
import { assertSafePathSegment, buildRsql, idList, requiredId, rsqlQuote, sortList } from '../validate.js';
import { FAKE_CLIENT_SECRET } from './helpers.js';

describe('redaction', () => {
  it('redacts string values under sensitive keys and keeps status booleans', () => {
    const out = redactValue({
      personalRecoveryKey: 'ABCD-EFGH-IJKL-MNOP-QRST-UVWX',
      general: { bootstrapTokenEscrowed: true, passcodePresent: false, deviceLockPin: '123456' },
      account: { password_sha256: 'deadbeef', name: 'admin' },
      tvos: { airplayPassword: 'hunter2' },
      list: [{ clientSecret: 'x1' }],
    }) as Record<string, any>;
    expect(out.personalRecoveryKey).toBe(REDACTED);
    expect(out.general.bootstrapTokenEscrowed).toBe(true);
    expect(out.general.passcodePresent).toBe(false);
    expect(out.general.deviceLockPin).toBe(REDACTED);
    expect(out.account.password_sha256).toBe(REDACTED);
    expect(out.account.name).toBe('admin');
    expect(out.tvos.airplayPassword).toBe(REDACTED);
    expect(out.list[0].clientSecret).toBe(REDACTED);
  });

  it('redacts recovery-key, bearer, JWT and XML secret patterns in free text', () => {
    const text = redactText(
      'key ABCD-EFGH-IJKL-MNOP-QRST-UVWX auth Bearer abc.def.ghi <password>p@ss</password> eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.SflKxwRJSMeKKF2Q'
    );
    expect(text).not.toContain('ABCD-EFGH');
    expect(text).not.toContain('abc.def.ghi');
    expect(text).not.toContain('p@ss');
    expect(text).toContain(`<password>${REDACTED}</password>`);
    expect(text).not.toContain('eyJhbGciOiJIUzI1');
  });

  it('removes known secrets verbatim', () => {
    expect(redactText(`echo ${FAKE_CLIENT_SECRET}!`, [FAKE_CLIENT_SECRET])).toBe(`echo ${REDACTED}!`);
  });

  it('redacts before truncating so a secret at the cut point never leaks a prefix', () => {
    const value = `${'a'.repeat(95)}${FAKE_CLIENT_SECRET}`;
    const out = renderSafe(value, 100, [FAKE_CLIENT_SECRET]);
    expect(out).not.toContain(FAKE_CLIENT_SECRET.slice(0, 5));
    expect(out.startsWith('a'.repeat(95))).toBe(true);
  });

  it('truncate appends a notice', () => {
    expect(truncate('x'.repeat(20), 10)).toMatch(/^x{10}\n\n\[truncated: 10 more characters/);
  });
});

describe('path parameter validation', () => {
  it.each(['', '.', '..', 'a/b', 'a\\b', '%2e%2e', '..%2f', 'a\u0000b'])('rejects %j', (value) => {
    expect(() => assertSafePathSegment(value)).toThrow(ArgumentError);
  });

  it('path`` encodes and validates interpolations', () => {
    expect(path`/api/v1/users/${'12'}`).toBe('/api/v1/users/12');
    expect(() => path`/api/v1/users/${'../api-roles'}`).toThrow(ArgumentError);
    expect(path`/JSSResource/x/name/${'a b?c'}`).toBe('/JSSResource/x/name/a%20b%3Fc');
  });

  it('ids must be numeric', () => {
    expect(requiredId({ id: 42 }, 'id')).toBe('42');
    expect(requiredId({ id: ' 7 ' }, 'id')).toBe('7');
    for (const bad of ['..', '1/2', '1;DROP', '-1', 'abc', 1.5]) {
      expect(() => requiredId({ id: bad }, 'id')).toThrow(ArgumentError);
    }
  });

  it('idList dedupes and enforces limits', () => {
    expect(idList({ ids: ['1', 1, '2'] }, 'ids', { max: 5 })).toEqual(['1', '2']);
    expect(() => idList({ ids: ['1', '2', '3'] }, 'ids', { max: 2 })).toThrow(/at most 2/);
    expect(() => idList({ ids: [] }, 'ids', { max: 2 })).toThrow(/at least 1/);
  });
});

describe('RSQL helpers', () => {
  it('quotes and escapes values', () => {
    expect(rsqlQuote('a"b\\c')).toBe('"a\\"b\\\\c"');
  });

  it('ANDs field filters with a parenthesized raw filter', () => {
    expect(buildRsql([['general.name', 'MBP*'], ['x', undefined]], 'id=gt=5')).toBe('general.name=="MBP*";(id=gt=5)');
    expect(buildRsql([], 'id=gt=5')).toBe('id=gt=5');
    expect(buildRsql([['a', undefined]])).toBeUndefined();
  });

  it('sort accepts field:dir only', () => {
    expect(sortList({ sort: ['general.name:asc'] })).toEqual(['general.name:asc']);
    expect(() => sortList({ sort: ['name;drop:asc'] })).toThrow(ArgumentError);
  });
});
