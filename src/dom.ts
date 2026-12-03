// src/dom.ts — Tiny UI & crypto-formatting helpers (no dependencies)
import { fromBase64url } from './encoding.ts';

export function $(sel: string, root: ParentNode = document): HTMLElement {
  return root.querySelector(sel) as HTMLElement;
}

export function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export async function copyWithFeedback(
  text: string,
  btn: HTMLButtonElement,
  copiedLabel: string,
): Promise<void> {
  const original = btn.textContent || '';
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
  } else {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
  }
  btn.textContent = copiedLabel;
  setTimeout(() => {
    if (btn.isConnected) btn.textContent = original;
  }, 1600);
}

export function algTag(alg: 'p256' | 'x25519' | 'xwing' | 'psk'): string {
  return alg === 'xwing' ? 'X-WING PQC' : alg === 'psk' ? 'PSK PQC' : alg.toUpperCase();
}

export function canNativeShare(): boolean {
  return typeof navigator !== 'undefined' && typeof navigator.share === 'function';
}

/** Open native OS share sheet (Telegram/WhatsApp/AirDrop), falling back to clipboard copy. */
export async function shareOrCopy(
  data: { title: string; text: string; url: string },
  btn: HTMLButtonElement,
  copiedLabel: string,
): Promise<void> {
  if (canNativeShare()) {
    try {
      await navigator.share(data);
      return;
    } catch (e: any) {
      if (e?.name === 'AbortError') return; // user closed share sheet
    }
  }
  await copyWithFeedback(data.url, btn, copiedLabel);
}

/** Generate a readable high-entropy passphrase (~80 bits: 4 groups of 4 unambiguous chars). */
export function generatePassphrase(): string {
  const alphabet = 'abcdefghjkmnpqrstuvwxyz23456789'; // 31 chars (no 0/O/1/l/i)
  const buf = crypto.getRandomValues(new Uint8Array(16));
  const groups: string[] = [];
  for (let g = 0; g < 4; g++) {
    let part = '';
    for (let i = 0; i < 4; i++) {
      part += alphabet[buf[g * 4 + i] % alphabet.length];
    }
    groups.push(part);
  }
  return groups.join('-');
}

/** Compute short human-verifiable fingerprint: SHA-256 -> "XXXX-XXXX-XXXX-XXXX" (64 bits). */
export async function computeFingerprint(rawBytes: Uint8Array): Promise<string> {
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', rawBytes as BufferSource));
  const hex: string[] = [];
  for (let i = 0; i < 8; i++) {
    hex.push(hash[i].toString(16).padStart(2, '0').toUpperCase());
  }
  return `${hex[0]}${hex[1]}-${hex[2]}${hex[3]}-${hex[4]}${hex[5]}-${hex[6]}${hex[7]}`;
}

/** Validate a base64url-encoded key for any supported algorithm. */
export async function validateKeyMaterial(
  alg: 'p256' | 'x25519' | 'xwing' | 'psk',
  pubkeyB64: string,
): Promise<Uint8Array> {
  let raw: Uint8Array;
  try {
    raw = fromBase64url(pubkeyB64.trim());
  } catch {
    throw new Error('Invalid base64url key');
  }
  if (alg === 'p256') {
    if (raw.length !== 65 || raw[0] !== 0x04) {
      throw new Error('Invalid P-256 public key length or prefix');
    }
    await crypto.subtle.importKey(
      'raw',
      raw as BufferSource,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      [],
    );
    return raw;
  }
  if (alg === 'x25519') {
    if (raw.length !== 32) throw new Error('Invalid X25519 public key length');
    await crypto.subtle.importKey('raw', raw as BufferSource, 'X25519', false, []);
    return raw;
  }
  if (alg === 'xwing') {
    if (raw.length !== 1216) throw new Error('Invalid X-Wing public key length');
    // Validate the X25519 prefix natively
    await crypto.subtle.importKey('raw', raw.slice(0, 32) as BufferSource, 'X25519', false, []);
    return raw;
  }
  if (alg === 'psk') {
    if (raw.length !== 32) throw new Error('Invalid PSK length (must be 32 bytes)');
    return raw;
  }
  throw new Error(`Unknown key algorithm: ${alg}`);
}

export async function validateP256PublicKey(pubkeyB64: string): Promise<Uint8Array> {
  return validateKeyMaterial('p256', pubkeyB64);
}
