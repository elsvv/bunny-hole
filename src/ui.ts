// src/ui.ts — Lightweight URL-hash router supporting v1 (0x01..0x05) & v2 (0x11..0x15)

import {
  MODE_PWD_V1,
  MODE_P256_V1,
  MODE_INVITE_V1,
  MODE_CHUNK_PWD_V1,
  MODE_CHUNK_P256_V1,
  MODE_PWD_V2,
  MODE_X25519_V2,
  MODE_XWING_V2,
  MODE_PSK_V2,
  MODE_INVITE_V2,
  MODE_DENIABLE_V2,
  decodePayload,
  toBase64url,
} from './encoding.ts';

export type TabName = 'compose' | 'decrypt' | 'contacts' | 'keys';

export type DecryptMode =
  | typeof MODE_PWD_V1
  | typeof MODE_P256_V1
  | typeof MODE_CHUNK_PWD_V1
  | typeof MODE_CHUNK_P256_V1
  | typeof MODE_PWD_V2
  | typeof MODE_X25519_V2
  | typeof MODE_XWING_V2
  | typeof MODE_PSK_V2
  | typeof MODE_DENIABLE_V2;

export type View =
  | { kind: 'tab'; tab: TabName }
  | { kind: 'decrypt'; mode: DecryptMode; fragment: string }
  | { kind: 'add-contact'; pubkey: string; label: string }
  | { kind: 'add-contact-v2'; fragment: string };

export function resolveView(hashOverride?: string): View {
  const hash = (hashOverride ?? location.hash).replace(/^#/, '');
  if (!hash) return { kind: 'tab', tab: 'compose' };

  try {
    const { mode, parts } = decodePayload(hash);
    switch (mode) {
      case MODE_PWD_V1:
      case MODE_P256_V1:
      case MODE_CHUNK_PWD_V1:
      case MODE_CHUNK_P256_V1:
      case MODE_PWD_V2:
      case MODE_X25519_V2:
      case MODE_XWING_V2:
      case MODE_PSK_V2:
      case MODE_DENIABLE_V2:
        return { kind: 'decrypt', mode: mode as DecryptMode, fragment: hash };
      case MODE_INVITE_V1: {
        const pubkeyBytes = parts[0];
        const label = new TextDecoder().decode(parts[1]);
        const pubkey = toBase64url(pubkeyBytes);
        return { kind: 'add-contact', pubkey, label };
      }
      case MODE_INVITE_V2:
        return { kind: 'add-contact-v2', fragment: hash };
      default:
        return { kind: 'tab', tab: 'compose' };
    }
  } catch {
    return { kind: 'tab', tab: 'compose' };
  }
}
