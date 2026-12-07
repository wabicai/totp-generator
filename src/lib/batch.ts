import {
  buildOtpAuthUri,
  generateBase32Secret,
  isValidSecret,
  TOTP_ALGORITHM,
  TOTP_DIGITS,
  TOTP_PERIOD,
  validateOtpAuthParams,
  type SecretLength,
} from './totp';
import { decodeMigrationUri, type MigrationChunk } from './migration';

export interface BatchAccountItem {
  id: string;
  issuer: string;
  account: string;
  secret: string;
}

export interface BatchGenerateOptions {
  issuer: string;
  accountPattern: string;
  startNumber: number;
  count: number;
  secretLength: SecretLength;
}

export interface BatchParseError {
  line: number;
  content: string;
  reason: string;
}

export interface BatchParseResult {
  items: BatchAccountItem[];
  errors: BatchParseError[];
}

function createItemId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function formatAccountWithIndex(pattern: string, num: number, padWidth: number): string {
  const numStr = String(num).padStart(padWidth, '0');
  const trimmed = pattern.trim();

  if (trimmed.includes('{n}')) {
    return trimmed.replace(/\{n\}/g, numStr);
  }

  const atIndex = trimmed.indexOf('@');
  if (atIndex > 0) {
    return `${trimmed.slice(0, atIndex)}${numStr}${trimmed.slice(atIndex)}`;
  }

  return `${trimmed}${numStr}`;
}

export function generateBatchAccounts(options: BatchGenerateOptions): BatchAccountItem[] {
  const cleanIssuer = options.issuer.trim();
  const cleanPattern = options.accountPattern.trim();
  if (!cleanIssuer || cleanIssuer.includes(':')) {
    throw new Error('发行方（Issuer）不能为空且不能包含冒号 (:)');
  }
  if (!cleanPattern || cleanPattern.includes(':')) {
    throw new Error('账号模板不能为空且不能包含冒号 (:)');
  }

  const safeCount = Math.max(1, Math.min(200, Math.floor(options.count)));
  const safeStart = Math.max(0, Math.floor(options.startNumber));
  const maxNum = safeStart + safeCount - 1;
  const padWidth = Math.max(2, String(maxNum).length);

  const result: BatchAccountItem[] = [];
  for (let i = 0; i < safeCount; i += 1) {
    const num = safeStart + i;
    const account = formatAccountWithIndex(cleanPattern, num, padWidth);
    result.push({
      id: createItemId(),
      issuer: cleanIssuer,
      account,
      secret: generateBase32Secret(options.secretLength),
    });
  }

  return result;
}

function parseSingleOtpAuthUri(uri: string): { issuer: string; account: string; secret: string } {
  const parsed = new URL(uri);
  if (parsed.protocol !== 'otpauth:' || parsed.hostname.toLowerCase() !== 'totp') {
    throw new Error('仅支持标准 otpauth://totp/ 协议链接');
  }

  const secret = (parsed.searchParams.get('secret') ?? '').trim();
  const queryIssuer = (parsed.searchParams.get('issuer') ?? '').trim();
  const rawLabel = decodeURIComponent(parsed.pathname.replace(/^\//, ''));

  let issuer = queryIssuer;
  let account = rawLabel;

  const colonIdx = rawLabel.indexOf(':');
  if (colonIdx !== -1) {
    const pathIssuer = rawLabel.slice(0, colonIdx).trim();
    account = rawLabel.slice(colonIdx + 1).trim();
    if (!issuer) {
      issuer = pathIssuer;
    }
  }

  const check = validateOtpAuthParams({ issuer, account, secret });
  if (!check.valid) {
    throw new Error(check.issuerError ?? check.accountError ?? check.secretError ?? 'URI 参数无效');
  }

  return { issuer, account, secret };
}

/**
 * Parses multi-line batch input. Supported formats per line:
 * - `otpauth://totp/...`
 * - `otpauth-migration://offline?data=...`
 * - `issuer,account,secret` (comma or tab separated)
 * - `issuer,account` (generates new Base32 secret)
 * - `account` (uses defaultIssuer and generates new Base32 secret)
 */
export function parseBatchImportText(
  rawText: string,
  defaultIssuer: string,
  secretLength: SecretLength,
): BatchParseResult {
  const lines = rawText.split(/\r?\n/);
  const items: BatchAccountItem[] = [];
  const errors: BatchParseError[] = [];
  const cleanDefaultIssuer = defaultIssuer.trim();

  for (let i = 0; i < lines.length; i += 1) {
    const lineNum = i + 1;
    const line = lines[i].trim();
    if (!line) continue;

    // Skip standard CSV header row if pasted directly
    if (i === 0 && /^issuer[\s,\t]+account/i.test(line)) {
      continue;
    }

    try {
      if (line.startsWith('otpauth-migration://')) {
        const decoded = decodeMigrationUri(line);
        if (decoded.items.length === 0) {
          throw new Error('Migration URI 中不包含任何账号');
        }
        for (const entry of decoded.items) {
          const issuer = (entry.issuer || cleanDefaultIssuer).trim();
          const account = entry.account.trim();
          const secret = entry.secret.trim();
          const check = validateOtpAuthParams({ issuer, account, secret });
          if (!check.valid) {
            throw new Error(check.issuerError ?? check.accountError ?? check.secretError ?? '数据无效');
          }
          items.push({ id: createItemId(), issuer, account, secret });
        }
        continue;
      }

      if (line.startsWith('otpauth://')) {
        const parsed = parseSingleOtpAuthUri(line);
        items.push({ id: createItemId(), ...parsed });
        continue;
      }

      const parts = line
        .split(/[,\t]/)
        .map((p) => p.trim().replace(/^"(.*)"$/, '$1'))
        .filter((p) => p.length > 0);

      let issuer = cleanDefaultIssuer;
      let account = '';
      let secret = '';

      if (parts.length === 1) {
        account = parts[0];
        secret = generateBase32Secret(secretLength);
      } else if (parts.length === 2) {
        issuer = parts[0];
        account = parts[1];
        secret = generateBase32Secret(secretLength);
      } else if (parts.length >= 3) {
        issuer = parts[0];
        account = parts[1];
        secret = parts[2];
        if (!isValidSecret(secret)) {
          throw new Error('Secret 必须为 16 位或 32 位大写 Base32（A-Z, 2-7），禁止空格或 =');
        }
      }

      const check = validateOtpAuthParams({ issuer, account, secret });
      if (!check.valid) {
        throw new Error(check.issuerError ?? check.accountError ?? check.secretError ?? '字段无效');
      }

      items.push({ id: createItemId(), issuer, account, secret });
    } catch (err: unknown) {
      errors.push({
        line: lineNum,
        content: line,
        reason: err instanceof Error ? err.message : '无法解析此行',
      });
    }
  }

  return { items, errors };
}

function escapeCsvCell(value: string): string {
  if (/[",\r\n]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

export function buildCsvExport(items: BatchAccountItem[]): string {
  const header = ['issuer', 'account', 'secret', 'otpauth_uri'].join(',');
  const rows = items.map((item) => {
    const uri = buildOtpAuthUri(item);
    return [item.issuer, item.account, item.secret, uri].map(escapeCsvCell).join(',');
  });
  // Prefix UTF-8 BOM so Excel opens Chinese headers/issuers cleanly
  return `\uFEFF${[header, ...rows].join('\r\n')}\r\n`;
}

export function buildJsonExport(
  items: BatchAccountItem[],
  migrationChunks: MigrationChunk[],
): string {
  const payload = {
    exportedAt: new Date().toISOString(),
    count: items.length,
    accounts: items.map((item) => ({
      issuer: item.issuer,
      account: item.account,
      secret: item.secret,
      algorithm: TOTP_ALGORITHM,
      digits: TOTP_DIGITS,
      period: TOTP_PERIOD,
      otpauthUri: buildOtpAuthUri(item),
    })),
    googleAuthenticatorMigrationUris: migrationChunks.map((chunk) => ({
      page: chunk.index + 1,
      totalPages: chunk.total,
      range: `${chunk.startItem}-${chunk.endItem}`,
      uri: chunk.uri,
    })),
  };

  return JSON.stringify(payload, null, 2);
}

export function buildUriListExport(items: BatchAccountItem[]): string {
  return `${items.map((item) => buildOtpAuthUri(item)).join('\n')}\n`;
}

export function triggerFileDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
