// src/crypto-pqc.ts — Native-first ML-KEM-768 (WICG WebCrypto) + lazy 7.3KB @noble/post-quantum fallback

let nativeSupportCache: boolean | null = null;

/** Detect native browser Web Crypto ML-KEM-768 (WICG Modern Algorithms spec). */
export async function isNativeMlKemSupported(): Promise<boolean> {
  if (nativeSupportCache !== null) return nativeSupportCache;
  try {
    const s = crypto.subtle as any;
    if (typeof s?.encapsulateBits !== 'function' || typeof s?.decapsulateBits !== 'function') {
      nativeSupportCache = false;
      return false;
    }
    if (typeof (SubtleCrypto as any)?.supports === 'function') {
      const ok = !!(SubtleCrypto as any).supports('encapsulateBits', 'ML-KEM-768');
      nativeSupportCache = ok;
      return ok;
    }
    // Probe with a dummy seed import
    const probeSeed = new Uint8Array(64);
    const priv = await s.importKey('raw-seed', probeSeed, 'ML-KEM-768', false, ['decapsulateBits']);
    nativeSupportCache = !!priv;
    return nativeSupportCache;
  } catch {
    nativeSupportCache = false;
    return false;
  }
}

/** Deterministic ML-KEM-768 public key (1184 bytes) from 64-byte FIPS 203 seed (d || z). */
export async function mlkem768Keygen(seed64: Uint8Array): Promise<{ publicKey: Uint8Array }> {
  if (seed64.length !== 64) throw new Error('ML-KEM-768 seed must be 64 bytes');

  if (await isNativeMlKemSupported()) {
    try {
      const s = crypto.subtle as any;
      const priv = await s.importKey('raw-seed', seed64, 'ML-KEM-768', false, ['decapsulateBits']);
      const pub = await s.getPublicKey(priv, ['encapsulateBits']);
      const raw = new Uint8Array(await s.exportKey('raw-public', pub));
      if (raw.length === 1184) return { publicKey: raw };
    } catch {
      // Fall through to lazy JS implementation
    }
  }

  const { ml_kem768 } = await import('@noble/post-quantum/ml-kem.js');
  const { publicKey } = ml_kem768.keygen(seed64);
  return { publicKey };
}

/** Encapsulate against recipient's 1184-byte ML-KEM-768 public key -> (1088B ciphertext, 32B secret). */
export async function mlkem768Encapsulate(
  publicKey: Uint8Array,
): Promise<{ cipherText: Uint8Array; sharedSecret: Uint8Array }> {
  if (publicKey.length !== 1184) throw new Error('Invalid ML-KEM-768 public key length');

  if (await isNativeMlKemSupported()) {
    try {
      const s = crypto.subtle as any;
      const pub = await s.importKey('raw-public', publicKey, 'ML-KEM-768', false, ['encapsulateBits']);
      const res = await s.encapsulateBits('ML-KEM-768', pub);
      const cipherText = new Uint8Array(res.ciphertext);
      const sharedSecret = new Uint8Array(res.sharedKey);
      if (cipherText.length === 1088 && sharedSecret.length === 32) {
        return { cipherText, sharedSecret };
      }
    } catch {
      // Fall through to lazy JS implementation
    }
  }

  const { ml_kem768 } = await import('@noble/post-quantum/ml-kem.js');
  return ml_kem768.encapsulate(publicKey);
}

/** Decapsulate 1088-byte ciphertext using 64-byte deterministic seed -> 32B shared secret. */
export async function mlkem768Decapsulate(
  cipherText: Uint8Array,
  seed64: Uint8Array,
): Promise<Uint8Array> {
  if (cipherText.length !== 1088) throw new Error('Invalid ML-KEM-768 ciphertext length');
  if (seed64.length !== 64) throw new Error('ML-KEM-768 seed must be 64 bytes');

  if (await isNativeMlKemSupported()) {
    try {
      const s = crypto.subtle as any;
      const priv = await s.importKey('raw-seed', seed64, 'ML-KEM-768', false, ['decapsulateBits']);
      const ss = new Uint8Array(await s.decapsulateBits('ML-KEM-768', priv, cipherText));
      if (ss.length === 32) return ss;
    } catch {
      // Fall through to lazy JS implementation
    }
  }

  const { ml_kem768 } = await import('@noble/post-quantum/ml-kem.js');
  const { secretKey } = ml_kem768.keygen(seed64);
  return ml_kem768.decapsulate(cipherText, secretKey);
}
