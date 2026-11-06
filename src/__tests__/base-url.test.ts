import { describe, expect, it } from 'vitest';
import { normalizeBaseUrl } from '../base-url.js';
import { UnsafeBaseUrlError } from '../types.js';

describe('normalizeBaseUrl', () => {
  it('accepts a Jamf Cloud URL and strips trailing slashes', () => {
    expect(normalizeBaseUrl('https://Contoso.jamfcloud.com/')).toBe('https://contoso.jamfcloud.com');
  });

  it('accepts an on-prem host with a port and context path', () => {
    expect(normalizeBaseUrl('https://jamf.contoso.com:8443/jamf/')).toBe('https://jamf.contoso.com:8443/jamf');
  });

  it.each([
    ['', 'empty'],
    ['contoso.jamfcloud.com', 'not absolute'],
    ['http://contoso.jamfcloud.com', 'plain http'],
    ['ftp://contoso.jamfcloud.com', 'other scheme'],
    ['https://user:pass@contoso.jamfcloud.com', 'embedded creds'],
    ['https://contoso.jamfcloud.com/?x=1', 'query'],
    ['https://contoso.jamfcloud.com/#frag', 'fragment'],
    ['https://contoso.jamfcloud.com/a/../b', 'dot segments'],
  ])('rejects %s (%s)', (value) => {
    expect(() => normalizeBaseUrl(value)).toThrow(UnsafeBaseUrlError);
  });

  it.each([
    'https://yourServer.jamfcloud.com',
    'https://your-instance.jamfcloud.com',
    'https://org.jamfcloud.com',
    'https://example.jamfcloud.com',
    'https://jamf.example.com',
    'https://<org>.jamfcloud.com',
  ])('rejects placeholder %s', (value) => {
    expect(() => normalizeBaseUrl(value)).toThrow(/placeholder|valid absolute URL/);
  });

  it.each([
    'https://127.0.0.1',
    'https://10.1.2.3',
    'https://169.254.169.254',
    'https://192.168.1.10',
    'https://172.20.0.5',
    'https://100.64.0.1',
    'https://[::1]',
    'https://[fd00::1]',
    'https://[::ffff:10.0.0.1]',
    'https://localhost',
    'https://jamf.local',
    'https://metadata.google.internal',
  ])('rejects private/reserved host %s by default', (value) => {
    expect(() => normalizeBaseUrl(value)).toThrow(UnsafeBaseUrlError);
  });

  it('allows private hosts and http only with allowPrivate', () => {
    expect(normalizeBaseUrl('http://127.0.0.1:9999', { allowPrivate: true })).toBe('http://127.0.0.1:9999');
  });

  it('still rejects placeholders with allowPrivate', () => {
    expect(() => normalizeBaseUrl('https://org.jamfcloud.com', { allowPrivate: true })).toThrow(/placeholder/);
  });
});
