import { describe, expect, it } from 'vitest';
import {
  base32Decode,
  base32Encode,
  buildOtpAuthUri,
  generateBase32Secret,
  generateHotpFromBytes,
  generateTotp,
  getTotpWindowInfo,
  hmacSha1,
  hmacSha1Fallback,
  isValidSecret,
  validateOtpAuthParams,
} from '../src/lib/totp';
import { generateQrPngDataUrl } from '../src/lib/qr';

const RFC_SECRET_ASCII = '12345678901234567890';
const RFC_SECRET_BYTES = new TextEncoder().encode(RFC_SECRET_ASCII);
const RFC_SECRET_BASE32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

describe('RFC 4648 Base32 Secret Generation', () => {
  it('encodes and decodes RFC test vector accurately without padding', () => {
    expect(base32Encode(RFC_SECRET_BYTES)).toBe(RFC_SECRET_BASE32);
    expect(base32Decode(RFC_SECRET_BASE32)).toEqual(RFC_SECRET_BYTES);
  });

  it('generates strictly valid 16-char (10 bytes) and 32-char (20 bytes) Base32 secrets', () => {
    const strictRegex = /^[A-Z2-7]+$/;

    for (let i = 0; i < 30; i += 1) {
      const s16 = generateBase32Secret(16);
      expect(s16).toHaveLength(16);
      expect(strictRegex.test(s16)).toBe(true);
      expect(s16).not.toMatch(/[a-z\s=0189]/);
      expect(base32Decode(s16)).toHaveLength(10);
      expect(isValidSecret(s16)).toBe(true);

      const s32 = generateBase32Secret(32);
      expect(s32).toHaveLength(32);
      expect(strictRegex.test(s32)).toBe(true);
      expect(s32).not.toMatch(/[a-z\s=0189]/);
      expect(base32Decode(s32)).toHaveLength(20);
      expect(isValidSecret(s32)).toBe(true);
    }
  });

  it('produces unique random secrets', () => {
    const set = new Set(Array.from({ length: 20 }, () => generateBase32Secret(32)));
    expect(set.size).toBe(20);
  });

  it('rejects lowercase, spaces, padding, or invalid lengths', () => {
    expect(isValidSecret('gezdgnbvgy3tqojq')).toBe(false);
    expect(isValidSecret('GEZD GNBV GY3T QOJQ')).toBe(false);
    expect(isValidSecret('GEZDGNBVGY3TQOJQ====')).toBe(false);
    expect(isValidSecret('GEZDGNBV')).toBe(false);
    expect(() => base32Decode('INVALID=SECRET')).toThrow();
  });
});

describe('otpauth:// URI Specification', () => {
  it('formats standard URI with identical encoded Issuer in path and query', () => {
    const uri = buildOtpAuthUri({
      issuer: 'MyApp Cloud',
      account: 'user@example.com',
      secret: RFC_SECRET_BASE32,
    });

    expect(uri).toBe(
      `otpauth://totp/MyApp%20Cloud:user%40example.com?secret=${RFC_SECRET_BASE32}&issuer=MyApp%20Cloud&algorithm=SHA1&digits=6&period=30`,
    );

    const parsed = new URL(uri);
    const label = parsed.pathname.replace(/^\//, '');
    const [pathIssuer] = label.split(':');
    const rawIssuerQuery = uri.match(/[?&]issuer=([^&]+)/)?.[1];
    expect(pathIssuer).toBe(rawIssuerQuery);
  });

  it('rejects colons in Issuer or Account and empty values', () => {
    expect(
      validateOtpAuthParams({
        issuer: 'My:App',
        account: 'user@example.com',
        secret: RFC_SECRET_BASE32,
      }).valid,
    ).toBe(false);

    expect(
      validateOtpAuthParams({
        issuer: 'MyApp',
        account: 'team:user',
        secret: RFC_SECRET_BASE32,
      }).valid,
    ).toBe(false);

    expect(() =>
      buildOtpAuthUri({
        issuer: 'Bad:Issuer',
        account: 'user@example.com',
        secret: RFC_SECRET_BASE32,
      }),
    ).toThrow();
  });
});

describe('RFC 4226 & RFC 6238 TOTP (HMAC-SHA1)', () => {
  it('matches pure-JS HMAC-SHA1 fallback identically with Web Crypto HMAC-SHA1', async () => {
    const message = new TextEncoder().encode('The quick brown fox jumps over the lazy dog');
    const webCryptoDigest = await hmacSha1(RFC_SECRET_BYTES, message);
    const fallbackDigest = hmacSha1Fallback(RFC_SECRET_BYTES, message);
    expect(Array.from(fallbackDigest)).toEqual(Array.from(webCryptoDigest));
  });

  it('matches RFC 4226 Appendix D HOTP 6-digit test vectors', async () => {
    const expected = [
      '755224',
      '287082',
      '359152',
      '969429',
      '338314',
      '254676',
      '287922',
      '162583',
      '399871',
      '520489',
    ];

    for (let counter = 0; counter < expected.length; counter += 1) {
      const code = await generateHotpFromBytes(RFC_SECRET_BYTES, counter, 6);
      expect(code).toBe(expected[counter]);
    }
  });

  it('matches RFC 6238 Appendix B TOTP SHA-1 test vectors', async () => {
    const vectors: Array<[number, string, string]> = [
      [59, '94287082', '287082'],
      [1111111109, '07081804', '081804'],
      [1111111111, '14050471', '050471'],
      [1234567890, '89005924', '005924'],
      [2000000000, '69279037', '279037'],
      [20000000000, '65353130', '353130'],
    ];

    for (const [timeSec, expected8, expected6] of vectors) {
      const code8 = await generateTotp(RFC_SECRET_BASE32, timeSec * 1000, 30, 8);
      const code6 = await generateTotp(RFC_SECRET_BASE32, timeSec * 1000, 30, 6);
      expect(code8).toBe(expected8);
      expect(code6).toBe(expected6);
    }
  });

  it('computes accurate 30-second countdown boundaries', () => {
    const start = getTotpWindowInfo(30_000, 30);
    expect(start.counter).toBe(1);
    expect(start.remainingSeconds).toBe(30);

    const end = getTotpWindowInfo(59_500, 30);
    expect(end.counter).toBe(1);
    expect(end.remainingSeconds).toBe(1);
  });
});

describe('ISO/IEC 18004 QR Generation', () => {
  it('generates PNG data URL using qrcode library with M and H error correction', async () => {
    const uri = buildOtpAuthUri({
      issuer: 'MyApp',
      account: 'user@example.com',
      secret: RFC_SECRET_BASE32,
    });

    const pngM = await generateQrPngDataUrl(uri, { errorCorrectionLevel: 'M' });
    const pngH = await generateQrPngDataUrl(uri, { errorCorrectionLevel: 'H' });

    expect(pngM.startsWith('data:image/png;base64,')).toBe(true);
    expect(pngH.startsWith('data:image/png;base64,')).toBe(true);
    expect(pngM.length).toBeGreaterThan(200);
    expect(pngH.length).toBeGreaterThan(200);
  });
});
