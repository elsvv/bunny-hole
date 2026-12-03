// src/contacts.ts — Multi-algorithm contact book v2 (X-Wing PQC, X25519, PSK, P-256) + encrypted backup
import {
  MODE_INVITE_V1,
  MODE_INVITE_V2,
  decodePayload,
  toBase64url,
  fromBase64url,
} from './encoding.ts';
import { computeFingerprint, validateKeyMaterial } from './dom.ts';
import type { ContactKey, KeyAlg } from './profile.ts';

export type { ContactKey, KeyAlg };

const STORAGE_V2 = 'bh_contacts_v2';
const STORAGE_LEGACY = 'bh_contacts';
const BACKUP_PREFIX = 'BH-CONTACTS-V1:';

export interface Contact {
  id: string;
  label: string;
  keys: ContactKey[];
  verified: boolean;
  createdAt: string;
}

interface LegacyContact {
  label: string;
  pubkey: string;
  added_at: string;
}

function makeId(): string {
  return toBase64url(crypto.getRandomValues(new Uint8Array(6)));
}

function migrateLegacyIfNeeded(): Contact[] | null {
  const legacyRaw = localStorage.getItem(STORAGE_LEGACY);
  if (!legacyRaw) return null;
  try {
    const legacy = JSON.parse(legacyRaw) as LegacyContact[];
    if (!Array.isArray(legacy)) return null;
    const migrated: Contact[] = legacy.map(c => ({
      id: makeId(),
      label: c.label || 'Contact',
      keys: [{
        alg: 'p256',
        pub: c.pubkey,
        fingerprint: '',
        addedAt: c.added_at || new Date().toISOString(),
      }],
      verified: false,
      createdAt: c.added_at || new Date().toISOString(),
    }));
    saveContacts(migrated);
    localStorage.removeItem(STORAGE_LEGACY);
    return migrated;
  } catch {
    return null;
  }
}

export function getContacts(): Contact[] {
  const raw = localStorage.getItem(STORAGE_V2);
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) return parsed as Contact[];
    } catch {
      return [];
    }
  }
  return migrateLegacyIfNeeded() || [];
}

function saveContacts(contacts: Contact[]): void {
  localStorage.setItem(STORAGE_V2, JSON.stringify(contacts));
}

const ALG_PRIORITY: KeyAlg[] = ['xwing', 'psk', 'x25519', 'p256'];

export function getPrimaryKey(contact: Contact): ContactKey | undefined {
  for (const alg of ALG_PRIORITY) {
    const k = contact.keys.find(x => x.alg === alg);
    if (k) return k;
  }
  return contact.keys[0];
}

export function getSortedKeys(contact: Contact): ContactKey[] {
  return [...contact.keys].sort(
    (a, b) => ALG_PRIORITY.indexOf(a.alg) - ALG_PRIORITY.indexOf(b.alg),
  );
}

export function findContactByPub(pub: string): Contact | undefined {
  return getContacts().find(c => c.keys.some(k => k.pub === pub));
}

/** Find a contact whose PSK matches an 8-byte keyId from a mode 0x14 message. */
export async function findContactByPskKeyId(
  keyId: Uint8Array,
): Promise<{ contact: Contact; psk: Uint8Array } | null> {
  const { computePskKeyId } = await import('./crypto-v2.ts');
  const targetB64 = toBase64url(keyId);
  for (const contact of getContacts()) {
    for (const k of contact.keys) {
      if (k.alg !== 'psk') continue;
      try {
        const psk = fromBase64url(k.pub);
        const id = await computePskKeyId(psk);
        if (toBase64url(id) === targetB64) {
          return { contact, psk };
        }
      } catch { /* ignore invalid */ }
    }
  }
  return null;
}

/** Ensure all keys have computed SHA-256 fingerprints (backfills migrated legacy contacts). */
export async function ensureFingerprints(): Promise<Contact[]> {
  const contacts = getContacts();
  let changed = false;
  for (const c of contacts) {
    for (const k of c.keys) {
      if (!k.fingerprint) {
        try {
          k.fingerprint = await computeFingerprint(fromBase64url(k.pub));
          changed = true;
        } catch {
          k.fingerprint = k.pub.slice(0, 16);
          changed = true;
        }
      }
    }
  }
  if (changed) saveContacts(contacts);
  return contacts;
}

export interface ParsedContactInvite {
  label: string;
  keys: ContactKey[];
}

/**
 * Parse user input that can be:
 * - Invite v2 URL or fragment (`mode 0x15` — multi-key X-Wing / X25519 / P-256 / PSK)
 * - Invite v1 URL or fragment (`mode 0x03` — legacy P-256)
 * - Raw base64url key (auto-detects X-Wing 1216B, P-256 65B, or X25519 32B)
 */
export async function parseContactInput(
  input: string,
  fallbackLabel = '',
): Promise<ParsedContactInvite> {
  const trimmed = input.trim();
  if (!trimmed) throw new Error('Empty contact input');

  const hashIdx = trimmed.indexOf('#');
  const candidate = hashIdx >= 0 ? trimmed.slice(hashIdx + 1) : trimmed;
  const now = new Date().toISOString();

  // 1. Try decoding as invite v2 (0x15) or invite v1 (0x03)
  try {
    const decoded = decodePayload(candidate);
    if (decoded.mode === MODE_INVITE_V2) {
      const { decodeInviteV2 } = await import('./crypto-v2.ts');
      const inv = decodeInviteV2(candidate);
      const keys: ContactKey[] = [];
      for (const entry of inv.keys) {
        const pubB64 = toBase64url(entry.bytes);
        await validateKeyMaterial(entry.alg, pubB64);
        const fingerprint = await computeFingerprint(entry.bytes);
        keys.push({ alg: entry.alg, pub: pubB64, fingerprint, addedAt: now });
      }
      if (keys.length === 0) throw new Error('Invite has no valid keys');
      return {
        label: fallbackLabel.trim() || inv.label.trim() || 'Contact',
        keys,
      };
    }
    if (decoded.mode === MODE_INVITE_V1) {
      const pubBytes = decoded.parts[0];
      const pubB64 = toBase64url(pubBytes);
      await validateKeyMaterial('p256', pubB64);
      const urlLabel = new TextDecoder().decode(decoded.parts[1]).trim();
      const fingerprint = await computeFingerprint(pubBytes);
      return {
        label: fallbackLabel.trim() || urlLabel || 'Contact',
        keys: [{ alg: 'p256', pub: pubB64, fingerprint, addedAt: now }],
      };
    }
  } catch (e) {
    // If candidate explicitly decoded as 0x15/0x03 and failed validation, rethrow
    if (e instanceof Error && e.message.includes('Invalid')) throw e;
  }

  // 2. Try raw public key (detect by byte length: 1216=xwing, 65=p256, 32=x25519)
  const raw = fromBase64url(trimmed);
  let alg: KeyAlg;
  if (raw.length === 1216) alg = 'xwing';
  else if (raw.length === 65) alg = 'p256';
  else if (raw.length === 32) alg = 'x25519';
  else throw new Error('Invalid key length');

  await validateKeyMaterial(alg, trimmed);
  const fingerprint = await computeFingerprint(raw);
  const keys: ContactKey[] = [{ alg, pub: toBase64url(raw), fingerprint, addedAt: now }];
  // Note: X-Wing public key embeds X25519 in its first 32 bytes — also offer X25519 directly!
  if (alg === 'xwing') {
    const x25519Raw = raw.slice(0, 32);
    keys.push({
      alg: 'x25519',
      pub: toBase64url(x25519Raw),
      fingerprint: await computeFingerprint(x25519Raw),
      addedAt: now,
    });
  }

  return {
    label: fallbackLabel.trim() || 'Contact',
    keys,
  };
}

/** Add a new contact with one or multiple keys, or merge new keys into an existing matching contact. */
export async function addOrMergeContact(
  label: string,
  keys: ContactKey[],
): Promise<{ contact: Contact; merged: boolean }> {
  if (!keys.length) throw new Error('No keys provided');
  const contacts = getContacts();

  // Check if any incoming key already belongs to an existing contact
  const existing = contacts.find(c =>
    c.keys.some(ek => keys.some(ik => ik.pub === ek.pub)),
  );

  if (existing) {
    let addedNew = false;
    for (const ik of keys) {
      if (!existing.keys.some(ek => ek.pub === ik.pub)) {
        // Replace older key of same alg or append new alg
        const filtered = existing.keys.filter(ek => ek.alg !== ik.alg);
        filtered.push(ik);
        existing.keys = filtered;
        addedNew = true;
      }
    }
    if (!addedNew) {
      throw new Error('Contact with this public key already exists');
    }
    saveContacts(contacts);
    return { contact: existing, merged: true };
  }

  // Also expand X-Wing to include its embedded X25519 if not already present
  const expanded = [...keys];
  const xwing = expanded.find(k => k.alg === 'xwing');
  if (xwing && !expanded.some(k => k.alg === 'x25519')) {
    const x25519Raw = fromBase64url(xwing.pub).slice(0, 32);
    expanded.push({
      alg: 'x25519',
      pub: toBase64url(x25519Raw),
      fingerprint: await computeFingerprint(x25519Raw),
      addedAt: xwing.addedAt,
    });
  }

  const contact: Contact = {
    id: makeId(),
    label: label.trim() || 'Contact',
    keys: expanded,
    verified: false,
    createdAt: new Date().toISOString(),
  };
  contacts.push(contact);
  saveContacts(contacts);
  return { contact, merged: false };
}

export async function addContact(
  label: string,
  pubkey: string,
  alg: KeyAlg = 'p256',
  skipValidation = false,
): Promise<Contact> {
  let fingerprint: string;
  if (!skipValidation) {
    const raw = await validateKeyMaterial(alg, pubkey);
    fingerprint = await computeFingerprint(raw);
  } else {
    try {
      fingerprint = await computeFingerprint(fromBase64url(pubkey));
    } catch {
      fingerprint = pubkey.slice(0, 16);
    }
  }
  const now = new Date().toISOString();
  const { contact } = await addOrMergeContact(label, [
    { alg, pub: pubkey, fingerprint, addedAt: now },
  ]);
  return contact;
}

export function renameContact(idOrPub: string, newLabel: string): void {
  const contacts = getContacts();
  const contact = contacts.find(c => c.id === idOrPub || c.keys.some(k => k.pub === idOrPub));
  if (contact) {
    contact.label = newLabel.trim();
    saveContacts(contacts);
  }
}

export function setContactVerified(idOrPub: string, verified: boolean): void {
  const contacts = getContacts();
  const contact = contacts.find(c => c.id === idOrPub || c.keys.some(k => k.pub === idOrPub));
  if (contact) {
    contact.verified = verified;
    saveContacts(contacts);
  }
}

export function removeContact(idOrPub: string): void {
  const contacts = getContacts().filter(
    c => c.id !== idOrPub && !c.keys.some(k => k.pub === idOrPub),
  );
  saveContacts(contacts);
}

/** Export entire contact book encrypted with a backup password (v2 PBKDF2 600k + AAD). */
export async function exportContactsEncrypted(password: string): Promise<string> {
  const { encryptPasswordV2Text } = await import('./crypto-v2.ts');
  const contacts = await ensureFingerprints();
  const payload = JSON.stringify({ v: 2, contacts });
  const encrypted = await encryptPasswordV2Text(payload, password);
  return BACKUP_PREFIX + encrypted;
}

/** Import encrypted contact backup (supports both v1 and v2 backup blocks), merging without duplicates. */
export async function importContactsEncrypted(
  backupText: string,
  password: string,
): Promise<{ added: number; skipped: number }> {
  const trimmed = backupText.trim();
  const fragment = trimmed.startsWith(BACKUP_PREFIX)
    ? trimmed.slice(BACKUP_PREFIX.length).trim()
    : trimmed;

  const { mode } = decodePayload(fragment);
  let json: string;
  if (mode === 0x11) {
    const { decryptPasswordV2Bytes } = await import('./crypto-v2.ts');
    const { data } = await decryptPasswordV2Bytes(fragment, password);
    json = new TextDecoder().decode(data);
  } else {
    const { decryptPassword } = await import('./crypto-password.ts');
    json = await decryptPassword(fragment, password);
  }

  const parsed = JSON.parse(json) as { v: number; contacts: Contact[] };
  if (!parsed || !Array.isArray(parsed.contacts)) {
    throw new Error('Invalid contacts backup structure');
  }

  const existing = getContacts();
  const knownPubs = new Set(existing.flatMap(c => c.keys.map(k => k.pub)));
  let added = 0;
  let skipped = 0;

  for (const incoming of parsed.contacts) {
    if (!incoming?.label || !Array.isArray(incoming.keys) || incoming.keys.length === 0) continue;
    const isDup = incoming.keys.some(k => knownPubs.has(k.pub));
    if (isDup) {
      skipped++;
      continue;
    }
    const clean: Contact = {
      id: incoming.id || makeId(),
      label: String(incoming.label),
      keys: incoming.keys.map(k => ({
        alg: k.alg || 'p256',
        pub: String(k.pub),
        fingerprint: String(k.fingerprint || ''),
        addedAt: k.addedAt || new Date().toISOString(),
      })),
      verified: !!incoming.verified,
      createdAt: incoming.createdAt || new Date().toISOString(),
    };
    existing.push(clean);
    for (const k of clean.keys) knownPubs.add(k.pub);
    added++;
  }

  if (added > 0) {
    saveContacts(existing);
    await ensureFingerprints();
  }
  return { added, skipped };
}
