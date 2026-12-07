export const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export const TOTP_PERIOD = 30;
export const TOTP_DIGITS = 6;
export const TOTP_ALGORITHM = 'SHA1' as const;

export type SecretLength = 16 | 32;

const BASE32_LOOKUP: Record<string, number> = Object.fromEntries(
  BASE32_ALPHABET.split('').map((char, index) => [char, index]),
);

const STRICT_BASE32_REGEX = /^[A-Z2-7]+$/;

/**
 * Encodes raw bytes into an RFC 4648 Base32 string without '=' padding.
 */
export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = '';

  for (let i = 0; i < bytes.length; i += 1) {
    value = (value << 8) | bytes[i];
    bits += 8;

    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }

  return output;
}

/**
 * Strictly decodes an RFC 4648 Base32 string (A-Z, 2-7, no spaces/lowercase/padding).
 */
export function base32Decode(secret: string): Uint8Array {
  if (!secret || !STRICT_BASE32_REGEX.test(secret)) {
    throw new Error('Secret must only contain RFC 4648 Base32 characters (A-Z, 2-7) without spaces or padding.');
  }

  let bits = 0;
  let value = 0;
  const output: number[] = [];

  for (let i = 0; i < secret.length; i += 1) {
    const idx = BASE32_LOOKUP[secret[i]];
    if (idx === undefined) {
      throw new Error(`Invalid Base32 character: ${secret[i]}`);
    }

    value = (value << 5) | idx;
    bits += 5;

    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return new Uint8Array(output);
}

/**
 * Generates a cryptographically secure RFC 4648 Base32 secret.
 * - 16 chars = 10 random bytes (80 bits)
 * - 32 chars = 20 random bytes (160 bits)
 */
export function generateBase32Secret(length: SecretLength = 32): string {
  const byteLength = length === 16 ? 10 : 20;
  const randomBytes = new Uint8Array(byteLength);
  crypto.getRandomValues(randomBytes);
  return base32Encode(randomBytes);
}

/**
 * Checks whether a string is a strictly valid 16-char or 32-char RFC 4648 Base32 secret.
 */
export function isValidSecret(secret: string): boolean {
  return (secret.length === 16 || secret.length === 32) && STRICT_BASE32_REGEX.test(secret);
}

export interface OtpAuthUriParams {
  issuer: string;
  account: string;
  secret: string;
}

export interface OtpAuthValidationResult {
  valid: boolean;
  issuerError?: string;
  accountError?: string;
  secretError?: string;
}

export function validateOtpAuthParams({
  issuer,
  account,
  secret,
}: OtpAuthUriParams): OtpAuthValidationResult {
  const trimmedIssuer = issuer.trim();
  const trimmedAccount = account.trim();

  let issuerError: string | undefined;
  let accountError: string | undefined;
  let secretError: string | undefined;

  if (!trimmedIssuer) {
    issuerError = '请输入发行方名称（Issuer）';
  } else if (trimmedIssuer.includes(':')) {
    issuerError = '发行方名称不能包含冒号 (:)';
  }

  if (!trimmedAccount) {
    accountError = '请输入用户账号（Account）';
  } else if (trimmedAccount.includes(':')) {
    accountError = '用户账号不能包含冒号 (:)';
  }

  if (!isValidSecret(secret)) {
    secretError = 'Secret 必须为 16 位或 32 位大写 Base32 字符（A-Z, 2-7）';
  }

  return {
    valid: !issuerError && !accountError && !secretError,
    issuerError,
    accountError,
    secretError,
  };
}

/**
 * Builds a Google Authenticator compatible otpauth://totp URI.
 * Ensures path {Issuer} and query issuer={Issuer} are identically URL-encoded.
 */
export function buildOtpAuthUri({ issuer, account, secret }: OtpAuthUriParams): string {
  const validation = validateOtpAuthParams({ issuer, account, secret });
  if (!validation.valid) {
    throw new Error(
      validation.issuerError ?? validation.accountError ?? validation.secretError ?? 'Invalid otpauth parameters',
    );
  }

  const encodedIssuer = encodeURIComponent(issuer.trim());
  const encodedAccount = encodeURIComponent(account.trim());

  return `otpauth://totp/${encodedIssuer}:${encodedAccount}?secret=${secret}&issuer=${encodedIssuer}&algorithm=${TOTP_ALGORITHM}&digits=${TOTP_DIGITS}&period=${TOTP_PERIOD}`;
}

/**
 * Pure TypeScript FIPS 180-4 SHA-1 implementation (used as fallback when crypto.subtle is unavailable).
 */
export function sha1(message: Uint8Array): Uint8Array {
  const msgLen = message.length;
  const bitLen = msgLen * 8;
  const paddedLen = Math.ceil((msgLen + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(message);
  padded[msgLen] = 0x80;

  const view = new DataView(padded.buffer);
  // Write 64-bit big-endian bit length
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;

  const w = new Uint32Array(80);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 80; i += 1) {
      const val = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
      w[i] = (val << 1) | (val >>> 31);
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;

    for (let i = 0; i < 80; i += 1) {
      let f: number;
      let k: number;
      if (i < 20) {
        f = (b & c) | (~b & d);
        k = 0x5a827999;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6;
      }

      const temp = (((a << 5) | (a >>> 27)) + f + e + k + w[i]) >>> 0;
      e = d;
      d = c;
      c = ((b << 30) | (b >>> 2)) >>> 0;
      b = a;
      a = temp;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
  }

  const digest = new Uint8Array(20);
  const digestView = new DataView(digest.buffer);
  digestView.setUint32(0, h0, false);
  digestView.setUint32(4, h1, false);
  digestView.setUint32(8, h2, false);
  digestView.setUint32(12, h3, false);
  digestView.setUint32(16, h4, false);
  return digest;
}

/**
 * Pure TypeScript RFC 2104 HMAC-SHA1 implementation.
 */
export function hmacSha1Fallback(key: Uint8Array, message: Uint8Array): Uint8Array {
  const blockSize = 64;
  let normalizedKey = key;

  if (normalizedKey.length > blockSize) {
    normalizedKey = sha1(normalizedKey);
  }

  const keyBlock = new Uint8Array(blockSize);
  keyBlock.set(normalizedKey);

  const oKeyPad = new Uint8Array(blockSize);
  const iKeyPad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i += 1) {
    oKeyPad[i] = keyBlock[i] ^ 0x5c;
    iKeyPad[i] = keyBlock[i] ^ 0x36;
  }

  const innerData = new Uint8Array(blockSize + message.length);
  innerData.set(iKeyPad);
  innerData.set(message, blockSize);
  const innerHash = sha1(innerData);

  const outerData = new Uint8Array(blockSize + innerHash.length);
  outerData.set(oKeyPad);
  outerData.set(innerHash, blockSize);
  return sha1(outerData);
}

/**
 * Computes HMAC-SHA1 using Web Crypto API when available, falling back to pure-JS HMAC-SHA1.
 */
export async function hmacSha1(key: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    const keyBuffer = new Uint8Array(key);
    const msgBuffer = new Uint8Array(message);
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      'raw',
      keyBuffer,
      { name: 'HMAC', hash: 'SHA-1' },
      false,
      ['sign'],
    );
    const signature = await globalThis.crypto.subtle.sign('HMAC', cryptoKey, msgBuffer);
    return new Uint8Array(signature);
  }

  return hmacSha1Fallback(key, message);
}

/**
 * Encodes an unsigned integer counter as an 8-byte big-endian buffer (RFC 4226 §5.3).
 */
export function encodeCounter(counter: number): Uint8Array {
  const buffer = new Uint8Array(8);
  const view = new DataView(buffer.buffer);
  view.setUint32(0, Math.floor(counter / 0x100000000), false);
  view.setUint32(4, counter >>> 0, false);
  return buffer;
}

/**
 * Computes an RFC 4226 HOTP / RFC 6238 TOTP code from a raw key and counter.
 */
export async function generateHotpFromBytes(
  keyBytes: Uint8Array,
  counter: number,
  digits = TOTP_DIGITS,
): Promise<string> {
  const counterBytes = encodeCounter(counter);
  const digest = await hmacSha1(keyBytes, counterBytes);

  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);

  const modulo = 10 ** digits;
  return (binary % modulo).toString().padStart(digits, '0');
}

/**
 * Computes a standard 6-digit RFC 6238 TOTP code (HMAC-SHA1, 30s period).
 */
export async function generateTotp(
  base32Secret: string,
  timestampMs: number = Date.now(),
  period = TOTP_PERIOD,
  digits = TOTP_DIGITS,
): Promise<string> {
  const keyBytes = base32Decode(base32Secret);
  const counter = Math.floor(timestampMs / 1000 / period);
  return generateHotpFromBytes(keyBytes, counter, digits);
}

export interface TotpWindowInfo {
  counter: number;
  remainingMs: number;
  remainingSeconds: number;
  progress: number;
}

export function getTotpWindowInfo(
  timestampMs: number = Date.now(),
  period = TOTP_PERIOD,
): TotpWindowInfo {
  const periodMs = period * 1000;
  const counter = Math.floor(timestampMs / periodMs);
  const nextBoundaryMs = (counter + 1) * periodMs;
  const remainingMs = Math.max(0, nextBoundaryMs - timestampMs);
  const remainingSeconds = Math.max(1, Math.ceil(remainingMs / 1000));
  const progress = remainingMs / periodMs;

  return {
    counter,
    remainingMs,
    remainingSeconds,
    progress,
  };
}
