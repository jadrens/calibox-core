import { x25519 } from '@noble/curves/ed25519';

const STD_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const PASSWORD_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_';

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function hexEncode(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function base64StdEncode(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const has1 = i + 1 < bytes.length;
    const has2 = i + 2 < bytes.length;
    const b1 = has1 ? bytes[i + 1] : 0;
    const b2 = has2 ? bytes[i + 2] : 0;
    const n = (b0 << 16) | (b1 << 8) | b2;
    out += STD_ALPHABET[(n >> 18) & 63];
    out += STD_ALPHABET[(n >> 12) & 63];
    out += has1 ? STD_ALPHABET[(n >> 6) & 63] : '=';
    out += has2 ? STD_ALPHABET[n & 63] : '=';
  }
  return out;
}

export function base64UrlNoPadEncode(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const has1 = i + 1 < bytes.length;
    const has2 = i + 2 < bytes.length;
    const b1 = has1 ? bytes[i + 1] : 0;
    const b2 = has2 ? bytes[i + 2] : 0;
    const n = (b0 << 16) | (b1 << 8) | b2;
    out += URL_ALPHABET[(n >> 18) & 63];
    out += URL_ALPHABET[(n >> 12) & 63];
    if (has1) out += URL_ALPHABET[(n >> 6) & 63];
    if (has2) out += URL_ALPHABET[n & 63];
  }
  return out;
}

export function base64UrlNoPadDecode(raw: string): Uint8Array {
  const trimmed = raw.trim().replace(/=+$/, '');
  if (trimmed.length % 4 === 1) {
    throw new Error('Invalid base64url length');
  }
  const values: number[] = [];
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    let idx = URL_ALPHABET.indexOf(ch);
    if (idx === -1 && ch === '+') idx = 62;
    if (idx === -1 && ch === '/') idx = 63;
    if (idx === -1) {
      throw new Error('Invalid base64url character');
    }
    values.push(idx);
  }
  const outLen = Math.floor((values.length * 3) / 4);
  const out = new Uint8Array(outLen);
  let outIdx = 0;
  for (let i = 0; i < values.length; i += 4) {
    const v0 = values[i];
    const v1 = values[i + 1] ?? 0;
    const v2 = values[i + 2] ?? 0;
    const v3 = values[i + 3] ?? 0;
    const n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    if (outIdx < outLen) out[outIdx++] = (n >> 16) & 0xff;
    if (outIdx < outLen) out[outIdx++] = (n >> 8) & 0xff;
    if (outIdx < outLen) out[outIdx++] = n & 0xff;
  }
  return out;
}

/**
 * Generates an RFC 4122 v4 UUID using `crypto.getRandomValues` so it also works
 * on plain HTTP origins where `crypto.randomUUID` is unavailable.
 */
export function generateUuidV4(): string {
  const bytes = randomBytes(16);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = hexEncode(bytes);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

/**
 * Generates a high-entropy password string without modulo bias using `crypto.getRandomValues`.
 */
export function generatePassword(length = 24): string {
  const alphabetLen = PASSWORD_CHARS.length;
  const limit = 256 - (256 % alphabetLen);
  let out = '';
  while (out.length < length) {
    const buf = randomBytes(Math.max(32, (length - out.length) * 2));
    for (let i = 0; i < buf.length && out.length < length; i += 1) {
      if (buf[i] < limit) {
        out += PASSWORD_CHARS[buf[i] % alphabetLen];
      }
    }
  }
  return out;
}

/**
 * Generates an even-length lowercase hex REALITY `short-id` (default 4 bytes = 8 hex chars).
 */
export function generateShortId(byteLength = 4): string {
  return hexEncode(randomBytes(byteLength));
}

/**
 * Generates a REALITY X25519 key pair encoded as 43-char Base64URL without padding,
 * matching `calibox-core keygen reality`. Works over plain HTTP without `crypto.subtle`.
 */
export function generateRealityKeyPair(): { privateKey: string; publicKey: string } {
  const priv = randomBytes(32);
  const pub = x25519.getPublicKey(priv);
  return {
    privateKey: base64UrlNoPadEncode(priv),
    publicKey: base64UrlNoPadEncode(pub),
  };
}

/**
 * Derives the 43-char Base64URL-no-pad REALITY client `public-key` from a server `private-key`.
 * Returns `null` if the private key is not a valid 32-byte Base64URL key.
 */
export function deriveRealityPublicKey(privateKeyB64Url: string): string | null {
  try {
    const priv = base64UrlNoPadDecode(privateKeyB64Url);
    if (priv.length !== 32) return null;
    const pub = x25519.getPublicKey(priv);
    let nonZero = 0;
    for (let i = 0; i < pub.length; i += 1) {
      nonZero |= pub[i];
    }
    if (nonZero === 0) return null;
    return base64UrlNoPadEncode(pub);
  } catch {
    return null;
  }
}

/**
 * Generates a standard Base64 Shadowsocks 2022 key of the exact byte length required by the cipher.
 */
export function generateSs2022Key(cipher: string): string {
  const keyBytes = cipher === '2022-blake3-aes-128-gcm' ? 16 : 32;
  return base64StdEncode(randomBytes(keyBytes));
}

/**
 * Generates a 32-byte standard Base64 PSK for ADTP carriers (`adtp-udp-quic`, `adtp-ftcp-tls`, etc.).
 */
export function generateAdtpPsk(): string {
  return base64StdEncode(randomBytes(32));
}
