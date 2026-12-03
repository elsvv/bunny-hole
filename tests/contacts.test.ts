// tests/contacts.test.ts
import { describe, it, beforeEach } from 'node:test';
import { strict as assert } from 'node:assert';

// Mock localStorage for Node.js
const store: Record<string, string> = {};
(globalThis as any).localStorage = {
  getItem: (k: string) => store[k] ?? null,
  setItem: (k: string, v: string) => { store[k] = v; },
  removeItem: (k: string) => { delete store[k]; },
};

import {
  getContacts,
  addContact,
  renameContact,
  setContactVerified,
  removeContact,
  getPrimaryKey,
  ensureFingerprints,
  parseContactInput,
  exportContactsEncrypted,
  importContactsEncrypted,
} from '../src/contacts.ts';
import { encodePayload, toBase64url, extractFragments } from '../src/encoding.ts';

async function makeValidP256PubkeyB64(): Promise<string> {
  const kp = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  );
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  return toBase64url(raw);
}

describe('contacts v2', () => {
  beforeEach(() => {
    delete store['bh_contacts'];
    delete store['bh_contacts_v2'];
  });

  it('returns empty array when no contacts', () => {
    assert.deepStrictEqual(getContacts(), []);
  });

  it('adds a validated P-256 contact with fingerprint', async () => {
    const pub = await makeValidP256PubkeyB64();
    const added = await addContact('Alice', pub);
    const contacts = getContacts();
    assert.equal(contacts.length, 1);
    assert.equal(contacts[0].id, added.id);
    assert.equal(contacts[0].label, 'Alice');
    assert.equal(contacts[0].verified, false);
    const key = getPrimaryKey(contacts[0])!;
    assert.equal(key.alg, 'p256');
    assert.equal(key.pub, pub);
    assert.match(key.fingerprint, /^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/);
  });

  it('rejects invalid P-256 key material', async () => {
    await assert.rejects(() => addContact('Bad', 'not-a-valid-p256-key'));
  });

  it('rejects duplicate pubkey', async () => {
    const pub = await makeValidP256PubkeyB64();
    await addContact('Alice', pub);
    await assert.rejects(() => addContact('Bob', pub), /already exists/);
  });

  it('renames, verifies, and removes a contact', async () => {
    const pub = await makeValidP256PubkeyB64();
    const c = await addContact('Alice', pub);
    renameContact(c.id, 'Alice Smith');
    setContactVerified(c.id, true);

    const updated = getContacts();
    assert.equal(updated[0].label, 'Alice Smith');
    assert.equal(updated[0].verified, true);

    removeContact(c.id);
    assert.equal(getContacts().length, 0);
  });

  it('migrates legacy bh_contacts automatically and backfills fingerprints', async () => {
    const pub = await makeValidP256PubkeyB64();
    store['bh_contacts'] = JSON.stringify([
      { label: 'Legacy Bob', pubkey: pub, added_at: '2026-03-16T00:00:00.000Z' },
    ]);

    const contacts = await ensureFingerprints();
    assert.equal(contacts.length, 1);
    assert.equal(contacts[0].label, 'Legacy Bob');
    assert.equal(store['bh_contacts'], undefined);
    assert.ok(store['bh_contacts_v2']);
    assert.match(contacts[0].keys[0].fingerprint, /^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/);
  });

  it('parses both invite URLs (mode 0x03) and raw public keys', async () => {
    const pub = await makeValidP256PubkeyB64();
    const rawBytes = new Uint8Array(
      Buffer.from(pub.replace(/-/g, '+').replace(/_/g, '/'), 'base64'),
    );
    const frag = encodePayload(0x03, rawBytes, new TextEncoder().encode('Charlie'));
    const url = `https://bunny.example/#${frag}`;

    const fromUrl = await parseContactInput(url);
    assert.equal(fromUrl.label, 'Charlie');
    assert.equal(fromUrl.keys[0].pub, pub);

    const fromRaw = await parseContactInput(pub, 'Dave');
    assert.equal(fromRaw.label, 'Dave');
    assert.equal(fromRaw.keys[0].pub, pub);
  });

  it('exports and imports encrypted contacts backup without duplicates', async () => {
    const pub1 = await makeValidP256PubkeyB64();
    const pub2 = await makeValidP256PubkeyB64();
    const c1 = await addContact('Alice', pub1);
    setContactVerified(c1.id, true);
    await addContact('Bob', pub2);

    const backup = await exportContactsEncrypted('backup-secret-123');
    assert.ok(backup.startsWith('BH-CONTACTS-V1:'));

    // Clear storage, leave one duplicate to test merge
    delete store['bh_contacts_v2'];
    await addContact('Alice Local', pub1);

    const res = await importContactsEncrypted(backup, 'backup-secret-123');
    assert.equal(res.added, 1);
    assert.equal(res.skipped, 1);
    assert.equal(getContacts().length, 2);

    // Wrong password must fail
    await assert.rejects(() => importContactsEncrypted(backup, 'wrong-password'));
  });
});

describe('extractFragments', () => {
  it('extracts multiple valid URLs and raw fragments while ignoring noise', () => {
    const f1 = encodePayload(0x01, new Uint8Array(16), new Uint8Array(12), new Uint8Array([1, 2, 3]));
    const f2 = encodePayload(0x04, new Uint8Array(16), new Uint8Array(12), new Uint8Array([4, 5, 6]));
    const text = `
      Here are the parts:
      https://bunny.example/#${f1}
      some random text
      https://bunny.example/#${f2},
      ${f1}
    `;
    const list = extractFragments(text);
    assert.deepStrictEqual(list, [f1, f2]);
  });
});
