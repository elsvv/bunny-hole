// src/invite.ts — Shared builder for the user's cached invite URL (no Touch ID needed)
import { encodePayload, fromBase64url } from './encoding.ts';
import { getProfile, getCachedPubKey } from './profile.ts';

export type InviteFormat = 'pqc' | 'compact';

/** Build the user's invite URL from locally cached public keys, or null if no key is cached. */
export async function buildMyInviteUrl(
  format: InviteFormat = 'pqc',
  labelOverride?: string,
): Promise<string | null> {
  const xwingKey = getCachedPubKey('xwing');
  const x25519Key = getCachedPubKey('x25519');
  const p256Key = getCachedPubKey('p256');
  if (!xwingKey && !x25519Key && !p256Key) return null;

  const clean = (labelOverride ?? getProfile().label).trim() || 'Anonymous';
  const base = `${location.origin}${location.pathname}`;

  if (format === 'pqc' && xwingKey) {
    const { encodeInviteV2 } = await import('./crypto-v2.ts');
    const entries: { alg: 'xwing' | 'x25519' | 'p256'; bytes: Uint8Array }[] = [
      { alg: 'xwing', bytes: fromBase64url(xwingKey.pub) },
    ];
    if (x25519Key) entries.push({ alg: 'x25519', bytes: fromBase64url(x25519Key.pub) });
    if (p256Key) entries.push({ alg: 'p256', bytes: fromBase64url(p256Key.pub) });
    return `${base}#${encodeInviteV2(clean, entries)}`;
  }

  if (x25519Key) {
    const { encodeInviteV2 } = await import('./crypto-v2.ts');
    return `${base}#${encodeInviteV2(clean, [{ alg: 'x25519', bytes: fromBase64url(x25519Key.pub) }])}`;
  }

  const pubRaw = fromBase64url(p256Key!.pub);
  return `${base}#${encodePayload(0x03, pubRaw, new TextEncoder().encode(clean))}`;
}
