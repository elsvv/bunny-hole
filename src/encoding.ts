// src/encoding.ts — Base64url + v1 (0x01..0x05) & v2 (0x11..0x15) binary payload framing

export const MODE_PWD_V1 = 0x01;
export const MODE_P256_V1 = 0x02;
export const MODE_INVITE_V1 = 0x03;
export const MODE_CHUNK_PWD_V1 = 0x04;
export const MODE_CHUNK_P256_V1 = 0x05;

export const MODE_PWD_V2 = 0x11;
export const MODE_X25519_V2 = 0x12;
export const MODE_XWING_V2 = 0x13;
export const MODE_PSK_V2 = 0x14;
export const MODE_INVITE_V2 = 0x15;
export const MODE_DENIABLE_V2 = 0x16;

export const FLAG_COMPRESSED = 0x01;
export const FLAG_CHUNK = 0x02;
export const FLAG_EXTRA_PWD = 0x04;

export function toBase64url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64url(str: string): Uint8Array {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

// Fixed-size prefix parts per mode (last part is always the remaining bytes):
// 0x01: salt(16) | iv(12) | ciphertext
// 0x02: eph_p256(65) | iv(12) | ciphertext
// 0x03: p256_pub(65) | label
// 0x04: salt(16) | iv(12) | ciphertext (chunk v1 password)
// 0x05: eph_p256(65) | iv(12) | ciphertext (chunk v1 p256)
// 0x11: flags(1) | salt(16) | iv(12) | ciphertext
// 0x12: flags(1) | eph_x25519(32) | iv(12) | [extraSalt(16)] ciphertext
// 0x13: flags(1) | eph_x25519(32) | mlkem768_ct(1088) | iv(12) | [extraSalt(16)] ciphertext
// 0x14: flags(1) | key_id(8) | iv(12) | [extraSalt(16)] ciphertext
// 0x15: invite_v2_body(rest)

const MODE_LAYOUT: Record<number, number[]> = {
  [MODE_PWD_V1]: [16, 12],
  [MODE_P256_V1]: [65, 12],
  [MODE_INVITE_V1]: [65],
  [MODE_CHUNK_PWD_V1]: [16, 12],
  [MODE_CHUNK_P256_V1]: [65, 12],
  [MODE_PWD_V2]: [1, 16, 12],
  [MODE_X25519_V2]: [1, 32, 12],
  [MODE_XWING_V2]: [1, 32, 1088, 12],
  [MODE_PSK_V2]: [1, 8, 12],
  [MODE_INVITE_V2]: [],
  [MODE_DENIABLE_V2]: [1, 2],
};

export function encodePayload(mode: number, ...parts: Uint8Array[]): string {
  let totalLen = 1;
  for (const p of parts) totalLen += p.length;
  const buf = new Uint8Array(totalLen);
  buf[0] = mode;
  let offset = 1;
  for (const p of parts) {
    buf.set(p, offset);
    offset += p.length;
  }
  return toBase64url(buf);
}

export function decodePayload(encoded: string): { mode: number; parts: Uint8Array[] } {
  const buf = fromBase64url(encoded);
  if (buf.length < 1) throw new Error('Empty payload');
  const mode = buf[0];
  const layout = MODE_LAYOUT[mode];
  if (!layout) throw new Error(`Unknown mode: 0x${mode.toString(16)}`);

  const minLen = 1 + layout.reduce((a, b) => a + b, 0);
  if (buf.length < minLen) throw new Error(`Truncated payload for mode 0x${mode.toString(16)}`);

  const parts: Uint8Array[] = [];
  let offset = 1;
  for (const size of layout) {
    parts.push(buf.slice(offset, offset + size));
    offset += size;
  }
  parts.push(buf.slice(offset));
  return { mode, parts };
}

/** Extract all valid Bunny Hole payload fragments from text (URLs or raw fragments). */
export function extractFragments(input: string): string[] {
  const tokens = input.trim().split(/\s+/).filter(Boolean);
  const found: string[] = [];
  const seen = new Set<string>();
  for (const token of tokens) {
    const hashIdx = token.indexOf('#');
    const candidate = (hashIdx >= 0 ? token.slice(hashIdx + 1) : token).replace(/[.,;)>]+$/, '');
    if (!candidate || seen.has(candidate)) continue;
    try {
      decodePayload(candidate);
      seen.add(candidate);
      found.push(candidate);
    } catch {
      // ignore non-payload tokens
    }
  }
  return found;
}
