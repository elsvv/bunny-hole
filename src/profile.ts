// src/profile.ts — Local device profile & lightweight counts (safe for boot shell)

export type KeyAlg = 'p256' | 'x25519' | 'xwing' | 'psk';

export interface ContactKey {
  alg: KeyAlg;
  pub: string;         // base64url public key material
  fingerprint: string; // "XXXX-XXXX-XXXX-XXXX"
  addedAt: string;     // ISO date
}

export interface LocalProfile {
  label: string;
  credentialId?: string;
  cachedPubKeys?: ContactKey[];
}

const PROFILE_KEY = 'bh_profile';
const LEGACY_CRED_KEY = 'bh_credential_id';
const CONTACTS_V2_KEY = 'bh_contacts_v2';
const LEGACY_CONTACTS_KEY = 'bh_contacts';

export function getProfile(): LocalProfile {
  try {
    const raw = localStorage.getItem(PROFILE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as LocalProfile;
      if (!parsed.credentialId) {
        const legacyCred = localStorage.getItem(LEGACY_CRED_KEY);
        if (legacyCred) parsed.credentialId = legacyCred;
      }
      return { label: parsed.label || '', credentialId: parsed.credentialId, cachedPubKeys: parsed.cachedPubKeys };
    }
  } catch { /* ignore */ }
  const legacyCred = localStorage.getItem(LEGACY_CRED_KEY) || undefined;
  return { label: '', credentialId: legacyCred };
}

export function saveProfile(profile: LocalProfile): void {
  localStorage.setItem(PROFILE_KEY, JSON.stringify(profile));
  if (profile.credentialId) {
    localStorage.setItem(LEGACY_CRED_KEY, profile.credentialId);
  } else {
    localStorage.removeItem(LEGACY_CRED_KEY);
  }
}

export function getCredentialId(): string | null {
  return getProfile().credentialId || null;
}

export function setIdentity(credentialId: string, pubKeys?: ContactKey | ContactKey[]): void {
  const p = getProfile();
  p.credentialId = credentialId;
  if (pubKeys) {
    const incoming = Array.isArray(pubKeys) ? pubKeys : [pubKeys];
    const incomingAlgs = new Set(incoming.map(k => k.alg));
    const kept = (p.cachedPubKeys || []).filter(k => !incomingAlgs.has(k.alg));
    p.cachedPubKeys = [...kept, ...incoming];
  }
  saveProfile(p);
}

export function getCachedPubKeys(): ContactKey[] {
  return getProfile().cachedPubKeys || [];
}

export function setProfileLabel(label: string): void {
  const p = getProfile();
  p.label = label;
  saveProfile(p);
}

export function getCachedPubKey(alg: KeyAlg = 'p256'): ContactKey | undefined {
  return getProfile().cachedPubKeys?.find(k => k.alg === alg);
}

export function clearIdentity(): void {
  const p = getProfile();
  delete p.credentialId;
  delete p.cachedPubKeys;
  saveProfile(p);
}

/** Fast contact count for the nav bar without importing full contacts module. */
export function getContactsCountFast(): number {
  try {
    const raw = localStorage.getItem(CONTACTS_V2_KEY) || localStorage.getItem(LEGACY_CONTACTS_KEY);
    if (!raw) return 0;
    const arr = JSON.parse(raw);
    return Array.isArray(arr) ? arr.length : 0;
  } catch {
    return 0;
  }
}
