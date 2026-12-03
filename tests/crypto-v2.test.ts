// tests/crypto-v2.test.ts — Full test suite for Protocol v2 (Password v2, X25519, X-Wing PQC, PSK, 2FA, Compression, Chunk v2, Invite v2)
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
  deriveX25519FromSecret,
  deriveXWingPublicKey,
  generatePsk,
  computePskKeyId,
  encryptPasswordV2Bytes,
  decryptPasswordV2Bytes,
  encryptX25519V2Bytes,
  decryptX25519V2Bytes,
  encryptXWingV2Bytes,
  decryptXWingV2Bytes,
  encryptPskV2Bytes,
  decryptPskV2Bytes,
  encryptFileV2,
  decodeChunkV2,
  encodeInviteV2,
  decodeInviteV2,
} from '../src/crypto-v2.ts';
import {
  FLAG_COMPRESSED,
  FLAG_CHUNK,
  FLAG_EXTRA_PWD,
  decodePayload,
  fromBase64url,
  toBase64url,
} from '../src/encoding.ts';
import {
  parseContactInput,
  addOrMergeContact,
  findContactByPskKeyId,
  getContacts,
} from '../src/contacts.ts';

const te = new TextEncoder();
const td = new TextDecoder();

describe('protocol v2 — Password v2 (0x11)', () => {
  it('round-trips short and long compressed messages', async () => {
    const shortMsg = 'Привет, Bunny Hole!';
    const frag1 = await encryptPasswordV2Bytes(te.encode(shortMsg), 'pw-123');
    const dec1 = await decryptPasswordV2Bytes(frag1, 'pw-123');
    assert.equal(td.decode(dec1.data), shortMsg);
    assert.equal(dec1.flags & FLAG_COMPRESSED, 0);

    const longMsg = 'Secret post-quantum text! '.repeat(100);
    const frag2 = await encryptPasswordV2Bytes(te.encode(longMsg), 'pw-123');
    const dec2 = await decryptPasswordV2Bytes(frag2, 'pw-123');
    assert.equal(td.decode(dec2.data), longMsg);
    assert.equal(dec2.flags & FLAG_COMPRESSED, FLAG_COMPRESSED);
    // Compressed payload must be drastically smaller than plaintext
    assert.ok(frag2.length < longMsg.length / 2);
  });

  it('rejects wrong password and AAD header tampering', async () => {
    const frag = await encryptPasswordV2Bytes(te.encode('Hello'), 'good-pass');
    await assert.rejects(() => decryptPasswordV2Bytes(frag, 'bad-pass'));

    // Flip flags byte in payload — AAD verification must catch it
    const raw = fromBase64url(frag);
    raw[1] ^= 0x01;
    const tampered = toBase64url(raw);
    await assert.rejects(() => decryptPasswordV2Bytes(tampered, 'good-pass'));
  });
});

describe('protocol v2 — Native X25519 (0x12)', () => {
  it('derives deterministic 32-byte key pair and round-trips with optional 2FA', async () => {
    const secret = crypto.getRandomValues(new Uint8Array(32));
    const kp1 = await deriveX25519FromSecret(secret);
    const kp2 = await deriveX25519FromSecret(secret);
    assert.equal(kp1.publicRaw.length, 32);
    assert.deepStrictEqual(kp1.publicRaw, kp2.publicRaw);

    // Without 2FA
    const frag = await encryptX25519V2Bytes(te.encode('X25519 works!'), kp1.publicRaw);
    const dec = await decryptX25519V2Bytes(frag, secret);
    assert.equal(td.decode(dec.data), 'X25519 works!');

    // Wrong secret fails
    const otherSecret = crypto.getRandomValues(new Uint8Array(32));
    await assert.rejects(() => decryptX25519V2Bytes(frag, otherSecret));

    // With 2FA extra password
    const frag2fa = await encryptX25519V2Bytes(te.encode('Top secret 2FA'), kp1.publicRaw, {
      extraPassword: 'second-factor',
    });
    const dec2fa = await decryptX25519V2Bytes(frag2fa, secret, 'second-factor');
    assert.equal(td.decode(dec2fa.data), 'Top secret 2FA');
    assert.equal(dec2fa.flags & FLAG_EXTRA_PWD, FLAG_EXTRA_PWD);
    await assert.rejects(() => decryptX25519V2Bytes(frag2fa, secret, 'wrong-factor'));
    await assert.rejects(() => decryptX25519V2Bytes(frag2fa, secret));
  });
});

describe('protocol v2 — Post-Quantum Hybrid X-Wing (0x13)', () => {
  it('derives deterministic 1216-byte X-Wing key and round-trips with 2FA', async () => {
    const secret = crypto.getRandomValues(new Uint8Array(32));
    const k1 = await deriveXWingPublicKey(secret);
    const k2 = await deriveXWingPublicKey(secret);
    assert.equal(k1.xwingPub.length, 1216);
    assert.equal(k1.x25519Pub.length, 32);
    assert.deepStrictEqual(k1.xwingPub, k2.xwingPub);
    assert.deepStrictEqual(k1.xwingPub.slice(0, 32), k1.x25519Pub);

    const message = 'Постквантовое сообщение X-Wing (X25519 + ML-KEM-768)!';
    const frag = await encryptXWingV2Bytes(te.encode(message), k1.xwingPub);
    const dec = await decryptXWingV2Bytes(frag, secret);
    assert.equal(td.decode(dec.data), message);

    // Wrong secret must fail
    const wrongSecret = crypto.getRandomValues(new Uint8Array(32));
    await assert.rejects(() => decryptXWingV2Bytes(frag, wrongSecret));

    // Tampered ML-KEM ciphertext must fail
    const raw = fromBase64url(frag);
    raw[40] ^= 0xff;
    await assert.rejects(() => decryptXWingV2Bytes(toBase64url(raw), secret));

    // With 2FA extra password
    const frag2fa = await encryptXWingV2Bytes(te.encode('PQ + 2FA'), k1.xwingPub, {
      extraPassword: 'quantum-2fa',
    });
    const dec2fa = await decryptXWingV2Bytes(frag2fa, secret, 'quantum-2fa');
    assert.equal(td.decode(dec2fa.data), 'PQ + 2FA');
    await assert.rejects(() => decryptXWingV2Bytes(frag2fa, secret, 'nope'));
  });
});

describe('protocol v2 — Post-Quantum PSK (0x14)', () => {
  beforeEach(() => {
    delete store['bh_contacts'];
    delete store['bh_contacts_v2'];
  });

  it('encrypts, matches contact by 8-byte keyId, and decrypts', async () => {
    const psk = generatePsk();
    assert.equal(psk.length, 32);
    const keyId = await computePskKeyId(psk);
    assert.equal(keyId.length, 8);

    // Share via Invite v2 and import into contacts
    const inv = encodeInviteV2('Alice PSK', [{ alg: 'psk', bytes: psk }]);
    const parsed = await parseContactInput(`https://bh.example/#${inv}`);
    await addOrMergeContact(parsed.label, parsed.keys);

    const frag = await encryptPskV2Bytes(te.encode('Ultra short PQ message'), psk);
    const decoded = decodePayload(frag);
    const msgKeyId = decoded.parts[1];
    const match = await findContactByPskKeyId(msgKeyId);
    assert.ok(match);
    assert.equal(match.contact.label, 'Alice PSK');

    const dec = await decryptPskV2Bytes(frag, match.psk);
    assert.equal(td.decode(dec.data), 'Ultra short PQ message');

    // Wrong PSK fails
    await assert.rejects(() => decryptPskV2Bytes(frag, generatePsk()));
  });
});

describe('protocol v2 — Chunked files with original filename', () => {
  it('round-trips multi-chunk file with Cyrillic filename across Password v2 and X-Wing', async () => {
    const bigData = new Uint8Array(90_000);
    for (let i = 0; i < bigData.length; i++) bigData[i] = (i * 31) & 0xff;

    // 1. Password v2 chunks (group salt cached!)
    const pwdFrags = await encryptFileV2(bigData, 'application/pdf', 'договор-2026.pdf', 'password', {
      password: 'file-pass',
    });
    assert.equal(pwdFrags.length, 3);
    const cache = new Map<string, CryptoKey>();
    const assembled1: Uint8Array[] = [];
    for (let i = 0; i < pwdFrags.length; i++) {
      const { data, flags } = await decryptPasswordV2Bytes(pwdFrags[i], 'file-pass', cache);
      assert.equal(flags & FLAG_CHUNK, FLAG_CHUNK);
      const meta = decodeChunkV2(data);
      assert.equal(meta.fileName, 'договор-2026.pdf');
      assert.equal(meta.mimeType, 'application/pdf');
      assert.equal(meta.chunkIndex, i);
      assert.equal(meta.totalChunks, 3);
      assembled1.push(meta.data);
    }
    assert.equal(cache.size, 1); // single PBKDF2 derivation for all 3 chunks!
    const joined = new Uint8Array(bigData.length);
    let off = 0;
    for (const part of assembled1) { joined.set(part, off); off += part.length; }
    assert.deepStrictEqual(joined, bigData);

    // 2. X-Wing PQC file chunk
    const secret = crypto.getRandomValues(new Uint8Array(32));
    const { xwingPub } = await deriveXWingPublicKey(secret);
    const smallFile = te.encode('Hello PQ file!');
    const pqFrags = await encryptFileV2(smallFile, 'text/plain', 'readme.txt', 'xwing', {
      keyBytes: xwingPub,
    });
    assert.equal(pqFrags.length, 1);
    const decPq = await decryptXWingV2Bytes(pqFrags[0], secret);
    const metaPq = decodeChunkV2(decPq.data);
    assert.equal(metaPq.fileName, 'readme.txt');
    assert.deepStrictEqual(metaPq.data, smallFile);
  });
});

describe('protocol v2 — Multi-key Invite v2 (0x15)', () => {
  beforeEach(() => {
    delete store['bh_contacts'];
    delete store['bh_contacts_v2'];
  });

  it('encodes, decodes, validates, and merges multi-key contacts', async () => {
    const secret = crypto.getRandomValues(new Uint8Array(32));
    const { xwingPub, x25519Pub } = await deriveXWingPublicKey(secret);

    // First add compact X25519 contact
    const compactInv = encodeInviteV2('Bob', [{ alg: 'x25519', bytes: x25519Pub }]);
    const p1 = await parseContactInput(compactInv);
    const r1 = await addOrMergeContact(p1.label, p1.keys);
    assert.equal(r1.merged, false);
    assert.equal(r1.contact.keys.length, 1);

    // Later Bob shares full Post-Quantum X-Wing + X25519 invite -> merges into same contact!
    const fullInv = encodeInviteV2('Bob', [
      { alg: 'xwing', bytes: xwingPub },
      { alg: 'x25519', bytes: x25519Pub },
    ]);
    const decoded = decodeInviteV2(fullInv);
    assert.equal(decoded.label, 'Bob');
    assert.equal(decoded.keys.length, 2);

    const p2 = await parseContactInput(`https://bh.example/#${fullInv}`);
    const r2 = await addOrMergeContact(p2.label, p2.keys);
    assert.equal(r2.merged, true);
    assert.equal(getContacts().length, 1);
    assert.equal(r2.contact.keys.length, 2);
  });
});
