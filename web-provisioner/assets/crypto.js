/* Auto-Authorization Protocol v1 Split-Knowledge WebCrypto (HKDF-SHA256 + AES-256-GCM 64B fixed block + 16B split tag) */

export const FORBIDDEN_BUNDLE_KEYS = Object.freeze([
  'passcode',
  'pin',
  'password',
  'share_a',
  'ct',
  'ciphertext',
  'tag',
  'nonce',
  'salt',
  'wifi_pass',
  'ble_passkey',
  'private_key',
]);

export function bytesToBase64(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
  return btoa(s);
}

export function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function hexToBytes(hex) {
  if (hex.length % 2 !== 0) throw new Error('Invalid hex length');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(u8) {
  return Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function utf8ByteLen(str) {
  return new TextEncoder().encode(String(str || '')).length;
}

export function validateDeviceIdHash(hash) {
  return /^sha256:[0-9a-f]{64}$/.test(hash);
}

export function validateKeyId(keyId) {
  return /^[a-z0-9][a-z0-9_-]{0,31}$/.test(keyId);
}

export function validatePasscode(passcode, mode) {
  if (typeof passcode !== 'string' || passcode.length < 4 || passcode.length > 63) return false;
  if (mode === 'numeric_4') return /^\d{4}$/.test(passcode);
  if (mode === 'numeric_6') return /^\d{6}$/.test(passcode);
  if (mode === 'numeric_custom') return /^\d{4,63}$/.test(passcode);
  if (mode === 'alphanumeric') return /^[\x20-\x7e]{4,63}$/.test(passcode);
  return false;
}

export function validateBlePasskey(pin) {
  if (!/^\d{6}$/.test(pin)) return false;
  return !['000000', '111111', '123456', '654321', '999999'].includes(pin);
}

/**
 * Derive DEK and seal 64-byte fixed-padded passcode block via WebCrypto.
 * Splits WebCrypto's 80B (ciphertext || tag) into 64B ciphertext_b64 and 16B tag_b64
 * for ESP32 mbedTLS / PSA Crypto interoperability.
 */
export async function splitAndSealPasscode({
  passcode,
  deviceIdHash,
  passcodeMode,
  keyId = 'k1',
  shareA,
  shareB,
  salt,
  nonce,
  includeDebugDek = false,
  subtle = globalThis.crypto.subtle,
}) {
  if (!validateDeviceIdHash(deviceIdHash)) throw new Error('Invalid device_id_hash');
  if (!validateKeyId(keyId)) throw new Error('Invalid key_id');
  if (!validatePasscode(passcode, passcodeMode)) throw new Error('Invalid passcode for mode');
  if (!(shareA instanceof Uint8Array) || shareA.length !== 32) throw new Error('Invalid shareA');
  if (!(shareB instanceof Uint8Array) || shareB.length !== 32) throw new Error('Invalid shareB');
  if (!(salt instanceof Uint8Array) || salt.length !== 32) throw new Error('Invalid salt');
  if (!(nonce instanceof Uint8Array) || nonce.length !== 12) throw new Error('Invalid nonce');

  const enc = new TextEncoder();
  const pt = new Uint8Array(64);
  const pb = enc.encode(passcode);
  pt[0] = pb.length;
  pt.set(pb, 1);

  const ikm = new Uint8Array(64);
  ikm.set(shareA, 0);
  ikm.set(shareB, 32);

  let dekBytes = null;
  try {
    const baseKey = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    const info = enc.encode(`iosbackup-autoauth-v1:dek:${deviceIdHash}:${keyId}`);
    const dekBits = await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt, info },
      baseKey,
      256
    );
    dekBytes = new Uint8Array(dekBits);
    const dekKey = await subtle.importKey('raw', dekBytes, { name: 'AES-GCM' }, false, ['encrypt']);
    const aad = enc.encode(`iosbackup-autoauth-v1|aad|${deviceIdHash}|${passcodeMode}|${keyId}`);
    const sealedBuf = await subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
      dekKey,
      pt
    );
    const sealed = new Uint8Array(sealedBuf);
    if (sealed.length !== 80) throw new Error('Unexpected AES-GCM output length');

    const ciphertext = sealed.slice(0, 64);
    const tag = sealed.slice(64, 80);
    const out = {
      ciphertext,
      tag,
      ciphertext_b64: bytesToBase64(ciphertext),
      tag_b64: bytesToBase64(tag),
      share_a_b64: bytesToBase64(shareA),
      share_b_b64: bytesToBase64(shareB),
      salt_b64: bytesToBase64(salt),
      nonce_b64: bytesToBase64(nonce),
    };
    if (includeDebugDek) {
      out.dekHex = bytesToHex(dekBytes);
    }
    return out;
  } finally {
    if (dekBytes) dekBytes.fill(0);
    ikm.fill(0);
    pt.fill(0);
    pb.fill(0);
  }
}

export function buildPairingBundle({
  receiver,
  ip,
  port = 8443,
  spkiSha256,
  deviceIdHash,
  keyId = 'k1',
  passcodeMode,
  shareB_b64,
  hmacSecret,
}) {
  const bundle = {
    schema_version: 1,
    receiver,
    endpoint: `https://${ip}:${port}`,
    tls_mode: 'pinned_spki',
    spki_sha256: spkiSha256,
    replay_mode: 'challenge',
    device_id_hash: deviceIdHash,
    key_id: keyId,
    passcode_mode: passcodeMode,
    share_b: shareB_b64,
    hmac_secret: hmacSecret,
  };
  assertNoForbiddenKeys(bundle);
  return bundle;
}

export function assertNoForbiddenKeys(obj) {
  if (!obj || typeof obj !== 'object') return;
  for (const [k, v] of Object.entries(obj)) {
    if (FORBIDDEN_BUNDLE_KEYS.includes(k.toLowerCase())) {
      throw new Error(`Forbidden secret key "${k}" detected in pairing bundle`);
    }
    if (v && typeof v === 'object') assertNoForbiddenKeys(v);
  }
}
