/** Minimal XML helpers for the few Classic API writes that only accept XML. */

export function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

/** `<computer_group><computer_additions|computer_deletions>...` body for a static-group membership delta. */
export function computerGroupMembershipXml(mode: 'computer_additions' | 'computer_deletions', computerIds: readonly string[]): string {
  const items = computerIds.map((id) => `<computer><id>${escapeXml(id)}</id></computer>`).join('');
  return `<?xml version="1.0" encoding="UTF-8"?><computer_group><${mode}>${items}</${mode}></computer_group>`;
}
