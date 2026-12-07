import { describe, expect, it } from 'vitest';
import {
  buildMigrationChunks,
  decodeMigrationUri,
  MIGRATION_ALGORITHM_SHA1,
  MIGRATION_DIGIT_COUNT_SIX,
  MIGRATION_OTP_TYPE_TOTP,
  MIGRATION_VERSION,
} from '../src/lib/migration';
import {
  buildCsvExport,
  buildJsonExport,
  buildUriListExport,
  generateBatchAccounts,
  parseBatchImportText,
} from '../src/lib/batch';
import { buildOtpAuthUri, generateBase32Secret } from '../src/lib/totp';
import { generateQrPngDataUrl } from '../src/lib/qr';

describe('Google Authenticator otpauth-migration Protobuf Protocol', () => {
  it('encodes and round-trip decodes single chunk with Unicode issuer/account cleanly', () => {
    const accounts = [
      {
        issuer: 'MyApp 云服务',
        account: 'alice@example.com',
        secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
      },
      {
        issuer: 'OneKey',
        account: 'ops-admin',
        secret: 'JBSWY3DPEHPK3PXP',
      },
    ];

    const chunks = buildMigrationChunks(accounts, 10, 987654321);
    expect(chunks).toHaveLength(1);
    expect(chunks[0].uri.startsWith('otpauth-migration://offline?data=')).toBe(true);
    // Ensure '+' '/' '=' are percent-encoded in query string
    const rawQueryData = chunks[0].uri.split('data=')[1];
    expect(rawQueryData).not.toMatch(/[+/=]/);

    const decoded = decodeMigrationUri(chunks[0].uri);
    expect(decoded.version).toBe(MIGRATION_VERSION);
    expect(decoded.batchSize).toBe(1);
    expect(decoded.batchIndex).toBe(0);
    expect(decoded.batchId).toBe(987654321);
    expect(decoded.items).toHaveLength(2);

    expect(decoded.items[0]).toEqual({
      secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
      account: 'alice@example.com',
      issuer: 'MyApp 云服务',
      algorithm: MIGRATION_ALGORITHM_SHA1,
      digits: MIGRATION_DIGIT_COUNT_SIX,
      type: MIGRATION_OTP_TYPE_TOTP,
    });
    expect(decoded.items[1]).toEqual({
      secret: 'JBSWY3DPEHPK3PXP',
      account: 'ops-admin',
      issuer: 'OneKey',
      algorithm: MIGRATION_ALGORITHM_SHA1,
      digits: MIGRATION_DIGIT_COUNT_SIX,
      type: MIGRATION_OTP_TYPE_TOTP,
    });
  });

  it('automatically chunks 25 accounts into 3 QR payloads sharing batchId', async () => {
    const generated = generateBatchAccounts({
      issuer: 'CorpSSO',
      accountPattern: 'dev@corp.io',
      startNumber: 1,
      count: 25,
      secretLength: 16,
    });

    const chunks = buildMigrationChunks(generated, 10);
    expect(chunks).toHaveLength(3);
    expect(chunks.map((c) => c.items.length)).toEqual([10, 10, 5]);
    expect(chunks[0].startItem).toBe(1);
    expect(chunks[0].endItem).toBe(10);
    expect(chunks[2].startItem).toBe(21);
    expect(chunks[2].endItem).toBe(25);

    const sharedBatchId = chunks[0].batchId;
    expect(sharedBatchId).toBeGreaterThan(0);

    const recovered = [];
    for (let i = 0; i < chunks.length; i += 1) {
      const decoded = decodeMigrationUri(chunks[i].uri);
      expect(decoded.batchSize).toBe(3);
      expect(decoded.batchIndex).toBe(i);
      expect(decoded.batchId).toBe(sharedBatchId);
      recovered.push(...decoded.items);

      // Verify QR library can render a full 10-account migration payload cleanly
      const png = await generateQrPngDataUrl(chunks[i].uri, { errorCorrectionLevel: 'M' });
      expect(png.startsWith('data:image/png;base64,')).toBe(true);
    }

    expect(recovered).toHaveLength(25);
    expect(recovered.map((r) => r.secret)).toEqual(generated.map((g) => g.secret));
    expect(recovered.map((r) => r.account)).toEqual(generated.map((g) => g.account));
  });
});

describe('Batch Generation, Parsing & Exporters', () => {
  it('generates padded accounts for email and placeholder patterns', () => {
    const emailBatch = generateBatchAccounts({
      issuer: 'MyApp',
      accountPattern: 'user@example.com',
      startNumber: 1,
      count: 12,
      secretLength: 32,
    });
    expect(emailBatch[0].account).toBe('user01@example.com');
    expect(emailBatch[11].account).toBe('user12@example.com');
    expect(emailBatch.every((i) => i.secret.length === 32)).toBe(true);

    const customBatch = generateBatchAccounts({
      issuer: 'Cluster',
      accountPattern: 'node-{n}.prod',
      startNumber: 5,
      count: 3,
      secretLength: 16,
    });
    expect(customBatch.map((i) => i.account)).toEqual(['node-05.prod', 'node-06.prod', 'node-07.prod']);
  });

  it('parses mixed accounts, CSV rows, otpauth:// URIs, and otpauth-migration:// URIs', () => {
    const s1 = generateBase32Secret(16);
    const s2 = generateBase32Secret(32);
    const singleUri = buildOtpAuthUri({
      issuer: 'GitHub',
      account: 'octocat@github.com',
      secret: s1,
    });
    const migrationChunk = buildMigrationChunks(
      [{ issuer: 'AWS', account: 'root@aws.com', secret: s2 }],
      10,
    )[0];

    const input = [
      'issuer,account,secret',
      'bob@example.com',
      'Stripe,finance@company.com',
      `Cloudflare,ops@company.com,${s1}`,
      singleUri,
      migrationChunk.uri,
      'Bad:Issuer,user1',
      'GoodIssuer,user2,not_base32===',
    ].join('\n');

    const result = parseBatchImportText(input, 'DefaultApp', 32);
    expect(result.items).toHaveLength(5);
    expect(result.items[0].issuer).toBe('DefaultApp');
    expect(result.items[0].account).toBe('bob@example.com');
    expect(result.items[1].issuer).toBe('Stripe');
    expect(result.items[2].secret).toBe(s1);
    expect(result.items[3]).toMatchObject({ issuer: 'GitHub', account: 'octocat@github.com', secret: s1 });
    expect(result.items[4]).toMatchObject({ issuer: 'AWS', account: 'root@aws.com', secret: s2 });

    expect(result.errors).toHaveLength(2);
    expect(result.errors[0].line).toBe(7);
    expect(result.errors[1].line).toBe(8);
  });

  it('exports valid CSV (with UTF-8 BOM), JSON, and TXT URI list', () => {
    const items = generateBatchAccounts({
      issuer: 'MyApp',
      accountPattern: 'u@test.com',
      startNumber: 1,
      count: 2,
      secretLength: 16,
    });
    const chunks = buildMigrationChunks(items, 10);

    const csv = buildCsvExport(items);
    expect(csv.startsWith('\uFEFFissuer,account,secret,otpauth_uri\r\n')).toBe(true);
    expect(csv).toContain(items[0].secret);

    const json = JSON.parse(buildJsonExport(items, chunks));
    expect(json.count).toBe(2);
    expect(json.accounts).toHaveLength(2);
    expect(json.googleAuthenticatorMigrationUris).toHaveLength(1);

    const txt = buildUriListExport(items).trim().split('\n');
    expect(txt).toHaveLength(2);
    expect(txt[0].startsWith('otpauth://totp/MyApp:u01%40test.com?secret=')).toBe(true);
  });
});
