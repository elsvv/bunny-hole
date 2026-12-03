// src/crypto-v2.ts — Protocol v2: Password-v2 (600k), X25519, Post-Quantum X-Wing, PSK, Deniable 0x16, 2FA, Compression & Chunk v2

import {
  MODE_PWD_V2,
  MODE_X25519_V2,
  MODE_XWING_V2,
  MODE_PSK_V2,
  MODE_INVITE_V2,
  MODE_DENIABLE_V2,
  FLAG_COMPRESSED,
  FLAG_CHUNK,
  FLAG_EXTRA_PWD,
  encodePayload,
  decodePayload,
  fromBase64url,
  toBase64url,
} from './encoding.ts';
import { maybeCompress, decompressDeflate } from './deflate.ts';
import type { KeyAlg } from './profile.ts';

export const ITERATIONS_V2 = 600_000;
export const CHUNK_V2_DATA_SIZE = 42_000;

const X25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
]);

const te = new TextEncoder();
const td = new TextDecoder();
const ZERO32 = new Uint8Array(32);

function concatBytes(...arrays: Uint8Array[]): Uint8Array<ArrayBuffer> {
  let len = 0;
  for (const a of arrays) len += a.byteLength;
  const out = new Uint8Array(new ArrayBuffer(len));
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.byteLength;
  }
  return out;
}

const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n));

async function aesEnc(key: CryptoKey, iv: Uint8Array, aad: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv as BufferSource, additionalData: aad as BufferSource },
      key,
      data as BufferSource,
    ),
  );
}

async function aesDec(key: CryptoKey, iv: Uint8Array, aad: Uint8Array, ct: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv as BufferSource, additionalData: aad as BufferSource },
      key,
      ct as BufferSource,
    ),
  );
}

async function hkdfBits(ikm: Uint8Array, salt: Uint8Array, info: string, byteLen: number): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey('raw', ikm as BufferSource, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource, info: te.encode(info) },
      key,
      byteLen * 8,
    ),
  );
}

async function hkdfAesKey(ikm: Uint8Array, salt: Uint8Array, info: string): Promise<CryptoKey> {
  const key = await crypto.subtle.importKey('raw', ikm as BufferSource, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource, info: te.encode(info) },
    key,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function pbkdf2Bits(password: string, salt: Uint8Array): Promise<Uint8Array> {
  const mat = await crypto.subtle.importKey('raw', te.encode(password), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: salt as BufferSource, iterations: ITERATIONS_V2, hash: 'SHA-256' },
      mat,
      256,
    ),
  );
}

async function pbkdf2AesKey(password: string, salt: Uint8Array): Promise<CryptoKey> {
  const mat = await crypto.subtle.importKey('raw', te.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: salt as BufferSource, iterations: ITERATIONS_V2, hash: 'SHA-256' },
    mat,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function mixExtraForEncrypt(
  baseIkm: Uint8Array,
  extraPassword?: string,
): Promise<{ ikm: Uint8Array; extraSalt: Uint8Array }> {
  if (!extraPassword) return { ikm: baseIkm, extraSalt: new Uint8Array(0) };
  const extraSalt = rand(16);
  return { ikm: concatBytes(baseIkm, await pbkdf2Bits(extraPassword, extraSalt)), extraSalt };
}

async function mixExtraForDecrypt(
  baseIkm: Uint8Array,
  flags: number,
  rest: Uint8Array,
  extraPassword?: string,
): Promise<{ ikm: Uint8Array; extraSalt: Uint8Array; ct: Uint8Array }> {
  if (!(flags & FLAG_EXTRA_PWD)) return { ikm: baseIkm, extraSalt: new Uint8Array(0), ct: rest };
  if (!extraPassword) throw new Error('2FA password required');
  const extraSalt = rest.slice(0, 16);
  return {
    ikm: concatBytes(baseIkm, await pbkdf2Bits(extraPassword, extraSalt)),
    extraSalt,
    ct: rest.slice(16),
  };
}

// ─── Deterministic Key Derivation from Passkey PRF ───

export async function deriveX25519FromSecret(
  secret: Uint8Array,
): Promise<{ privateKey: CryptoKey; publicKey: CryptoKey; publicRaw: Uint8Array }> {
  const seed = await hkdfBits(secret, ZERO32, 'bunny-hole-x25519-v2', 32);
  const privateKey = await crypto.subtle.importKey(
    'pkcs8',
    concatBytes(X25519_PKCS8_PREFIX, seed) as BufferSource,
    'X25519',
    true,
    ['deriveBits'],
  );
  const jwk = await crypto.subtle.exportKey('jwk', privateKey);
  if (!jwk.x) throw new Error('X25519 JWK x missing');
  const publicRaw = fromBase64url(jwk.x);
  const publicKey = await crypto.subtle.importKey('raw', publicRaw as BufferSource, 'X25519', true, []);
  return { privateKey, publicKey, publicRaw };
}

export async function deriveMlKemSeed(secret: Uint8Array): Promise<Uint8Array> {
  return hkdfBits(secret, ZERO32, 'bunny-hole-mlkem768-v2', 64);
}

export async function deriveXWingPublicKey(secret: Uint8Array): Promise<{
  xwingPub: Uint8Array;
  x25519Pub: Uint8Array;
}> {
  const { publicRaw: x25519Pub } = await deriveX25519FromSecret(secret);
  const { mlkem768Keygen } = await import('./crypto-pqc.ts');
  const { publicKey: mlkemPub } = await mlkem768Keygen(await deriveMlKemSeed(secret));
  return { xwingPub: concatBytes(x25519Pub, mlkemPub), x25519Pub };
}

// ─── PSK (Post-Quantum 256-bit Pre-Shared Key) ───

export const generatePsk = (): Uint8Array => rand(32);

export async function computePskKeyId(psk: Uint8Array): Promise<Uint8Array> {
  const h = new Uint8Array(
    await crypto.subtle.digest('SHA-256', concatBytes(te.encode('bh-psk-id-v1'), psk) as BufferSource),
  );
  return h.slice(0, 8);
}

// ─── Chunk v2 Plaintext (preserves original filename) ───

export interface ChunkV2Meta {
  groupId: Uint8Array;
  chunkIndex: number;
  totalChunks: number;
  mimeType: string;
  fileName: string;
  data: Uint8Array;
}

export function encodeChunkV2(meta: ChunkV2Meta): Uint8Array {
  const mimeBytes = te.encode(meta.mimeType).slice(0, 255);
  const nameBytes = te.encode(meta.fileName).slice(0, 255);
  const buf = new Uint8Array(22 + mimeBytes.length + nameBytes.length + meta.data.length);
  const view = new DataView(buf.buffer);
  let off = 0;
  buf.set(meta.groupId, off); off += 16;
  view.setUint16(off, meta.chunkIndex); off += 2;
  view.setUint16(off, meta.totalChunks); off += 2;
  buf[off++] = mimeBytes.length;
  buf.set(mimeBytes, off); off += mimeBytes.length;
  buf[off++] = nameBytes.length;
  buf.set(nameBytes, off); off += nameBytes.length;
  buf.set(meta.data, off);
  return buf;
}

export function decodeChunkV2(plain: Uint8Array): ChunkV2Meta {
  const view = new DataView(plain.buffer, plain.byteOffset, plain.byteLength);
  let off = 0;
  const groupId = plain.slice(off, off + 16); off += 16;
  const chunkIndex = view.getUint16(off); off += 2;
  const totalChunks = view.getUint16(off); off += 2;
  if (!totalChunks || chunkIndex >= totalChunks) throw new Error('Invalid chunk v2');
  const mimeLen = plain[off++];
  const mimeType = td.decode(plain.slice(off, off + mimeLen)); off += mimeLen;
  const nameLen = plain[off++];
  const fileName = td.decode(plain.slice(off, off + nameLen)); off += nameLen;
  return { groupId, chunkIndex, totalChunks, mimeType, fileName, data: plain.slice(off) };
}

export function splitFileV2(fileData: Uint8Array, mimeType: string, fileName: string): ChunkV2Meta[] {
  const groupId = rand(16);
  const totalChunks = Math.max(1, Math.ceil(fileData.length / CHUNK_V2_DATA_SIZE));
  const out: ChunkV2Meta[] = [];
  for (let i = 0; i < totalChunks; i++) {
    const start = i * CHUNK_V2_DATA_SIZE;
    out.push({
      groupId,
      chunkIndex: i,
      totalChunks,
      mimeType,
      fileName,
      data: fileData.slice(start, Math.min(start + CHUNK_V2_DATA_SIZE, fileData.length)),
    });
  }
  return out;
}

// ─── Core v2 Encrypt / Decrypt ───

export interface EncryptV2Opts {
  isChunk?: boolean;
  extraPassword?: string;
  skipCompress?: boolean;
  cachedPwd?: { salt: Uint8Array; key: CryptoKey };
}

async function prepPlaintext(raw: Uint8Array, opts?: EncryptV2Opts): Promise<{ body: Uint8Array; flags: number }> {
  let flags = opts?.isChunk ? FLAG_CHUNK : 0;
  let body = raw;
  if (!opts?.skipCompress) {
    const comp = await maybeCompress(raw);
    if (comp.compressed) {
      body = comp.data;
      flags |= FLAG_COMPRESSED;
    }
  }
  if (opts?.extraPassword) flags |= FLAG_EXTRA_PWD;
  return { body, flags };
}

const finalizePlaintext = (plain: Uint8Array, flags: number) =>
  flags & FLAG_COMPRESSED ? decompressDeflate(plain) : Promise.resolve(plain);

/** Mode 0x11: Password v2 (PBKDF2 600k + AES-256-GCM + AAD + optional deflate). */
export async function encryptPasswordV2Bytes(raw: Uint8Array, password: string, opts?: EncryptV2Opts): Promise<string> {
  const { body, flags } = await prepPlaintext(raw, { ...opts, extraPassword: undefined });
  const salt = opts?.cachedPwd?.salt ?? rand(16);
  const iv = rand(12);
  const key = opts?.cachedPwd?.key ?? await pbkdf2AesKey(password, salt);
  const ct = await aesEnc(key, iv, concatBytes(new Uint8Array([MODE_PWD_V2, flags]), salt, iv), body);
  return encodePayload(MODE_PWD_V2, new Uint8Array([flags]), salt, iv, ct);
}

export async function decryptPasswordV2Bytes(
  fragment: string,
  password: string,
  keyCache?: Map<string, CryptoKey>,
): Promise<{ data: Uint8Array; flags: number }> {
  const { mode, parts } = decodePayload(fragment);
  if (mode !== MODE_PWD_V2) throw new Error('Bad mode');
  const [flagsArr, salt, iv, ct] = parts;
  const flags = flagsArr[0];
  const saltKey = toBase64url(salt);
  let key = keyCache?.get(saltKey);
  if (!key) {
    key = await pbkdf2AesKey(password, salt);
    keyCache?.set(saltKey, key);
  }
  const plain = await aesDec(key, iv, concatBytes(new Uint8Array([MODE_PWD_V2, flags]), salt, iv), ct);
  return { data: await finalizePlaintext(plain, flags), flags };
}

async function x25519Shared(privateKey: CryptoKey, peerRaw: Uint8Array): Promise<Uint8Array> {
  const peer = await crypto.subtle.importKey('raw', peerRaw as BufferSource, 'X25519', true, []);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'X25519', public: peer }, privateKey, 256));
}

/** Mode 0x12: X25519 ECIES v2. */
export async function encryptX25519V2Bytes(raw: Uint8Array, recipientPubRaw: Uint8Array, opts?: EncryptV2Opts): Promise<string> {
  if (recipientPubRaw.length !== 32) throw new Error('Bad X25519 key');
  const { body, flags } = await prepPlaintext(raw, opts);
  const eph = await crypto.subtle.generateKey('X25519', true, ['deriveBits']) as CryptoKeyPair;
  const ephPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  const shared = await x25519Shared(eph.privateKey, recipientPubRaw);
  const { ikm, extraSalt } = await mixExtraForEncrypt(shared, opts?.extraPassword);
  const aesKey = await hkdfAesKey(ikm, concatBytes(ephPubRaw, recipientPubRaw), 'bunny-hole-x25519-v2');
  const iv = rand(12);
  const ct = await aesEnc(aesKey, iv, concatBytes(new Uint8Array([MODE_X25519_V2, flags]), ephPubRaw, iv, extraSalt), body);
  return encodePayload(MODE_X25519_V2, new Uint8Array([flags]), ephPubRaw, iv, concatBytes(extraSalt, ct));
}

export async function decryptX25519V2Bytes(
  fragment: string,
  recipientSecret: Uint8Array,
  extraPassword?: string,
): Promise<{ data: Uint8Array; flags: number }> {
  const { mode, parts } = decodePayload(fragment);
  if (mode !== MODE_X25519_V2) throw new Error('Bad mode');
  const [flagsArr, ephPubRaw, iv, rest] = parts;
  const flags = flagsArr[0];
  const { privateKey, publicRaw } = await deriveX25519FromSecret(recipientSecret);
  const shared = await x25519Shared(privateKey, ephPubRaw);
  const { ikm, extraSalt, ct } = await mixExtraForDecrypt(shared, flags, rest, extraPassword);
  const aesKey = await hkdfAesKey(ikm, concatBytes(ephPubRaw, publicRaw), 'bunny-hole-x25519-v2');
  const plain = await aesDec(aesKey, iv, concatBytes(new Uint8Array([MODE_X25519_V2, flags]), ephPubRaw, iv, extraSalt), ct);
  return { data: await finalizePlaintext(plain, flags), flags };
}

/** Mode 0x13: Post-Quantum Hybrid X-Wing (X25519 + ML-KEM-768). */
export async function encryptXWingV2Bytes(raw: Uint8Array, recipientXWingPub: Uint8Array, opts?: EncryptV2Opts): Promise<string> {
  if (recipientXWingPub.length !== 1216) throw new Error('Bad X-Wing key');
  const { body, flags } = await prepPlaintext(raw, opts);
  const recipX25519 = recipientXWingPub.slice(0, 32);
  const eph = await crypto.subtle.generateKey('X25519', true, ['deriveBits']) as CryptoKeyPair;
  const ephX25519 = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  const ssX25519 = await x25519Shared(eph.privateKey, recipX25519);

  const { mlkem768Encapsulate } = await import('./crypto-pqc.ts');
  const { cipherText: mlkemCt, sharedSecret: ssMlKem } = await mlkem768Encapsulate(recipientXWingPub.slice(32));

  const { ikm, extraSalt } = await mixExtraForEncrypt(concatBytes(ssMlKem, ssX25519), opts?.extraPassword);
  const ctHash = new Uint8Array(await crypto.subtle.digest('SHA-256', mlkemCt as BufferSource));
  const aesKey = await hkdfAesKey(ikm, concatBytes(ephX25519, recipX25519, ctHash), 'bunny-hole-xwing-v2');
  const iv = rand(12);
  const ct = await aesEnc(aesKey, iv, concatBytes(new Uint8Array([MODE_XWING_V2, flags]), ephX25519, mlkemCt, iv, extraSalt), body);
  return encodePayload(MODE_XWING_V2, new Uint8Array([flags]), ephX25519, mlkemCt, iv, concatBytes(extraSalt, ct));
}

export async function decryptXWingV2Bytes(
  fragment: string,
  recipientSecret: Uint8Array,
  extraPassword?: string,
): Promise<{ data: Uint8Array; flags: number }> {
  const { mode, parts } = decodePayload(fragment);
  if (mode !== MODE_XWING_V2) throw new Error('Bad mode');
  const [flagsArr, ephX25519, mlkemCt, iv, rest] = parts;
  const flags = flagsArr[0];
  const { privateKey, publicRaw: recipX25519 } = await deriveX25519FromSecret(recipientSecret);
  const ssX25519 = await x25519Shared(privateKey, ephX25519);

  const { mlkem768Decapsulate } = await import('./crypto-pqc.ts');
  const ssMlKem = await mlkem768Decapsulate(mlkemCt, await deriveMlKemSeed(recipientSecret));

  const { ikm, extraSalt, ct } = await mixExtraForDecrypt(concatBytes(ssMlKem, ssX25519), flags, rest, extraPassword);
  const ctHash = new Uint8Array(await crypto.subtle.digest('SHA-256', mlkemCt as BufferSource));
  const aesKey = await hkdfAesKey(ikm, concatBytes(ephX25519, recipX25519, ctHash), 'bunny-hole-xwing-v2');
  const plain = await aesDec(aesKey, iv, concatBytes(new Uint8Array([MODE_XWING_V2, flags]), ephX25519, mlkemCt, iv, extraSalt), ct);
  return { data: await finalizePlaintext(plain, flags), flags };
}

/** Mode 0x14: Post-Quantum PSK (256-bit Pre-Shared Key). */
export async function encryptPskV2Bytes(raw: Uint8Array, psk: Uint8Array, opts?: EncryptV2Opts): Promise<string> {
  if (psk.length !== 32) throw new Error('Bad PSK');
  const { body, flags } = await prepPlaintext(raw, opts);
  const keyId = await computePskKeyId(psk);
  const iv = rand(12);
  const { ikm, extraSalt } = await mixExtraForEncrypt(psk, opts?.extraPassword);
  const aesKey = await hkdfAesKey(ikm, concatBytes(keyId, iv), 'bunny-hole-psk-v2');
  const ct = await aesEnc(aesKey, iv, concatBytes(new Uint8Array([MODE_PSK_V2, flags]), keyId, iv, extraSalt), body);
  return encodePayload(MODE_PSK_V2, new Uint8Array([flags]), keyId, iv, concatBytes(extraSalt, ct));
}

export async function decryptPskV2Bytes(
  fragment: string,
  psk: Uint8Array,
  extraPassword?: string,
): Promise<{ data: Uint8Array; flags: number }> {
  const { mode, parts } = decodePayload(fragment);
  if (mode !== MODE_PSK_V2) throw new Error('Bad mode');
  const [flagsArr, keyId, iv, rest] = parts;
  const flags = flagsArr[0];
  const { ikm, extraSalt, ct } = await mixExtraForDecrypt(psk, flags, rest, extraPassword);
  const aesKey = await hkdfAesKey(ikm, concatBytes(keyId, iv), 'bunny-hole-psk-v2');
  const plain = await aesDec(aesKey, iv, concatBytes(new Uint8Array([MODE_PSK_V2, flags]), keyId, iv, extraSalt), ct);
  return { data: await finalizePlaintext(plain, flags), flags };
}

export const encryptPasswordV2Text = (text: string, password: string) =>
  encryptPasswordV2Bytes(te.encode(text), password);

export async function encryptFileV2(
  fileData: Uint8Array,
  mimeType: string,
  fileName: string,
  mode: 'password' | 'x25519' | 'xwing' | 'psk',
  cred: { password?: string; keyBytes?: Uint8Array; extraPassword?: string },
): Promise<string[]> {
  const chunks = splitFileV2(fileData, mimeType, fileName);
  const fragments: string[] = [];
  const skipCompress = /^(image|video|audio)\//.test(mimeType);
  let cachedPwd: { salt: Uint8Array; key: CryptoKey } | undefined;
  if (mode === 'password') {
    const salt = rand(16);
    cachedPwd = { salt, key: await pbkdf2AesKey(cred.password!, salt) };
  }
  for (const ch of chunks) {
    const plain = encodeChunkV2(ch);
    const o: EncryptV2Opts = { isChunk: true, skipCompress, extraPassword: cred.extraPassword, cachedPwd };
    if (mode === 'password') fragments.push(await encryptPasswordV2Bytes(plain, cred.password!, o));
    else if (mode === 'x25519') fragments.push(await encryptX25519V2Bytes(plain, cred.keyBytes!, o));
    else if (mode === 'xwing') fragments.push(await encryptXWingV2Bytes(plain, cred.keyBytes!, o));
    else fragments.push(await encryptPskV2Bytes(plain, cred.keyBytes!, o));
  }
  return fragments;
}

// ─── Multi-Key Contact Invite v2 (mode 0x15) ───

const ALG_LIST: KeyAlg[] = ['p256', 'x25519', 'xwing', 'psk'];

export interface InviteKeyEntry {
  alg: KeyAlg;
  bytes: Uint8Array;
}

export function encodeInviteV2(label: string, keys: InviteKeyEntry[]): string {
  const labelBytes = te.encode(label.trim() || 'Anonymous').slice(0, 255);
  let total = 3 + labelBytes.length;
  for (const k of keys) total += 3 + k.bytes.length;
  const buf = new Uint8Array(total);
  const view = new DataView(buf.buffer);
  let off = 0;
  buf[off++] = 0x01;
  buf[off++] = labelBytes.length;
  buf.set(labelBytes, off); off += labelBytes.length;
  buf[off++] = keys.length;
  for (const k of keys) {
    buf[off++] = ALG_LIST.indexOf(k.alg) + 1;
    view.setUint16(off, k.bytes.length); off += 2;
    buf.set(k.bytes, off); off += k.bytes.length;
  }
  return encodePayload(MODE_INVITE_V2, buf);
}

export function decodeInviteV2(fragment: string): { label: string; keys: InviteKeyEntry[] } {
  const { mode, parts } = decodePayload(fragment);
  if (mode !== MODE_INVITE_V2) throw new Error('Bad invite');
  const buf = parts[0];
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let off = 0;
  if (buf[off++] !== 0x01) throw new Error('Bad invite ver');
  const labelLen = buf[off++];
  const label = td.decode(buf.slice(off, off + labelLen)); off += labelLen;
  const count = buf[off++];
  const keys: InviteKeyEntry[] = [];
  for (let i = 0; i < count; i++) {
    const alg = ALG_LIST[buf[off++] - 1];
    const len = view.getUint16(off); off += 2;
    const bytes = buf.slice(off, off + len); off += len;
    if (alg) keys.push({ alg, bytes });
  }
  return { label, keys };
}

// ─── Mode 0x16: Deniable Encryption (two equal-length randomly shuffled slots) ───

function padSlot(raw: Uint8Array, targetLen: number): Uint8Array {
  const buf = new Uint8Array(targetLen);
  new DataView(buf.buffer).setUint16(0, raw.byteLength);
  buf.set(raw, 2);
  if (2 + raw.byteLength < targetLen) crypto.getRandomValues(buf.subarray(2 + raw.byteLength));
  return buf;
}

export async function encryptDeniableV2(
  realMessage: string,
  realPassword: string,
  decoyMessage: string,
  decoyPassword: string,
): Promise<string> {
  if (realPassword === decoyPassword) throw new Error('Real and decoy passwords must be different');
  const realBytes = te.encode(realMessage);
  const decoyBytes = te.encode(decoyMessage);
  const maxBody = Math.max(realBytes.byteLength, decoyBytes.byteLength, 32);
  if (maxBody > 65_000) throw new Error('Message too large');

  const paddedLen = Math.ceil((2 + maxBody) / 32) * 32;
  const swap = (rand(1)[0] & 1) === 1;
  const pair: [Uint8Array, string][] = swap
    ? [[padSlot(decoyBytes, paddedLen), decoyPassword], [padSlot(realBytes, paddedLen), realPassword]]
    : [[padSlot(realBytes, paddedLen), realPassword], [padSlot(decoyBytes, paddedLen), decoyPassword]];

  const slotLen = 44 + paddedLen; // salt(16) + iv(12) + ct(paddedLen + 16)
  const slotLenBytes = new Uint8Array(2);
  new DataView(slotLenBytes.buffer).setUint16(0, slotLen);

  const slots: Uint8Array[] = [];
  for (let i = 0; i < 2; i++) {
    const [plain, pwd] = pair[i];
    const salt = rand(16);
    const iv = rand(12);
    const key = await pbkdf2AesKey(pwd, salt);
    const ct = await aesEnc(key, iv, concatBytes(new Uint8Array([MODE_DENIABLE_V2, 0, i]), slotLenBytes, salt, iv), plain);
    slots.push(concatBytes(salt, iv, ct));
  }
  return encodePayload(MODE_DENIABLE_V2, new Uint8Array([0]), slotLenBytes, concatBytes(slots[0], slots[1]));
}

export async function decryptDeniableV2(fragment: string, password: string): Promise<string> {
  const { mode, parts } = decodePayload(fragment);
  if (mode !== MODE_DENIABLE_V2) throw new Error('Bad mode');
  const [flagsArr, slotLenBytes, body] = parts;
  const flags = flagsArr[0];
  const slotLen = new DataView(slotLenBytes.buffer, slotLenBytes.byteOffset, 2).getUint16(0);
  if (body.byteLength !== slotLen * 2) throw new Error('Corrupted');

  for (let i = 0; i < 2; i++) {
    const slot = body.slice(i * slotLen, (i + 1) * slotLen);
    const salt = slot.slice(0, 16);
    const iv = slot.slice(16, 28);
    try {
      const key = await pbkdf2AesKey(password, salt);
      const padded = await aesDec(key, iv, concatBytes(new Uint8Array([MODE_DENIABLE_V2, flags, i]), slotLenBytes, salt, iv), slot.slice(28));
      const len = new DataView(padded.buffer, padded.byteOffset, padded.byteLength).getUint16(0);
      if (2 + len > padded.byteLength) throw new Error('Bad len');
      return td.decode(padded.slice(2, 2 + len));
    } catch { /* try next slot */ }
  }
  throw new Error('Decryption failed');
}
