import { base32Decode, base32Encode, isValidSecret, type OtpAuthUriParams } from './totp';

export const MIGRATION_VERSION = 1;
export const MIGRATION_ALGORITHM_SHA1 = 1;
export const MIGRATION_DIGIT_COUNT_SIX = 1;
export const MIGRATION_OTP_TYPE_TOTP = 2;
export const DEFAULT_ACCOUNTS_PER_QR = 10;

export interface MigrationChunk {
  index: number;
  total: number;
  batchId: number;
  startItem: number;
  endItem: number;
  items: OtpAuthUriParams[];
  uri: string;
  payloadBytes: Uint8Array;
}

export interface DecodedMigrationPayload {
  items: Array<{
    secret: string;
    account: string;
    issuer: string;
    algorithm: number;
    digits: number;
    type: number;
  }>;
  version: number;
  batchSize: number;
  batchIndex: number;
  batchId: number;
}

function writeVarint(out: number[], value: number): void {
  let v = value >>> 0;
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  out.push(v);
}

function writeTag(out: number[], fieldNumber: number, wireType: 0 | 2): void {
  writeVarint(out, (fieldNumber << 3) | wireType);
}

function writeBytesField(out: number[], fieldNumber: number, bytes: Uint8Array): void {
  writeTag(out, fieldNumber, 2);
  writeVarint(out, bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    out.push(bytes[i]);
  }
}

function writeStringField(out: number[], fieldNumber: number, text: string): void {
  if (!text) return;
  const bytes = new TextEncoder().encode(text);
  writeBytesField(out, fieldNumber, bytes);
}

function writeVarintField(out: number[], fieldNumber: number, value: number): void {
  writeTag(out, fieldNumber, 0);
  writeVarint(out, value);
}

function encodeOtpParameters(item: OtpAuthUriParams): Uint8Array {
  if (!isValidSecret(item.secret)) {
    throw new Error(`Invalid Base32 secret for account "${item.account}"`);
  }

  const out: number[] = [];
  const rawSecret = base32Decode(item.secret);
  const cleanIssuer = item.issuer.trim();
  const cleanAccount = item.account.trim();

  // Field 1: bytes secret (raw decoded bytes)
  writeBytesField(out, 1, rawSecret);
  // Field 2: string name (account identifier without redundant Issuer: prefix)
  writeStringField(out, 2, cleanAccount);
  // Field 3: string issuer
  writeStringField(out, 3, cleanIssuer);
  // Field 4: Algorithm algorithm = 1 (SHA1)
  writeVarintField(out, 4, MIGRATION_ALGORITHM_SHA1);
  // Field 5: DigitCount digits = 1 (SIX)
  writeVarintField(out, 5, MIGRATION_DIGIT_COUNT_SIX);
  // Field 6: OtpType type = 2 (TOTP)
  writeVarintField(out, 6, MIGRATION_OTP_TYPE_TOTP);

  return new Uint8Array(out);
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function generateBatchId(): number {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  // Keep positive signed 32-bit int (1 .. 2147483647) for cross-platform protobuf safety
  return (buf[0] & 0x7fffffff) || 1;
}

/**
 * Encodes one MigrationPayload protobuf chunk into raw bytes.
 */
export function encodeMigrationPayloadBytes(
  items: OtpAuthUriParams[],
  batchSize: number,
  batchIndex: number,
  batchId: number,
): Uint8Array {
  const out: number[] = [];

  for (const item of items) {
    const paramBytes = encodeOtpParameters(item);
    writeBytesField(out, 1, paramBytes);
  }

  // Field 2: int32 version = 1
  writeVarintField(out, 2, MIGRATION_VERSION);
  // Field 3: int32 batch_size
  writeVarintField(out, 3, batchSize);
  // Field 4: int32 batch_index (0-based)
  writeVarintField(out, 4, batchIndex);
  // Field 5: int32 batch_id
  writeVarintField(out, 5, batchId);

  return new Uint8Array(out);
}

/**
 * Splits a list of TOTP accounts into Google Authenticator compatible
 * `otpauth-migration://offline?data=...` QR chunks (default 10 accounts per QR).
 */
export function buildMigrationChunks(
  items: OtpAuthUriParams[],
  maxPerQr: number = DEFAULT_ACCOUNTS_PER_QR,
  fixedBatchId?: number,
): MigrationChunk[] {
  if (items.length === 0) return [];

  const chunkSize = Math.max(1, Math.min(10, Math.floor(maxPerQr)));
  const total = Math.ceil(items.length / chunkSize);
  const batchId = fixedBatchId ?? generateBatchId();
  const chunks: MigrationChunk[] = [];

  for (let index = 0; index < total; index += 1) {
    const start = index * chunkSize;
    const slice = items.slice(start, start + chunkSize);
    const payloadBytes = encodeMigrationPayloadBytes(slice, total, index, batchId);
    const base64 = bytesToBase64(payloadBytes);
    const uri = `otpauth-migration://offline?data=${encodeURIComponent(base64)}`;

    chunks.push({
      index,
      total,
      batchId,
      startItem: start + 1,
      endItem: start + slice.length,
      items: slice,
      uri,
      payloadBytes,
    });
  }

  return chunks;
}

function readVarint(bytes: Uint8Array, startOffset: number): { value: number; nextOffset: number } {
  let result = 0;
  let shift = 0;
  let offset = startOffset;

  while (offset < bytes.length) {
    const byte = bytes[offset];
    offset += 1;
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result >>> 0, nextOffset: offset };
    }
    shift += 7;
    if (shift > 35) {
      throw new Error('Malformed protobuf varint');
    }
  }

  throw new Error('Unexpected end of protobuf varint');
}

function decodeOtpParameters(bytes: Uint8Array) {
  let offset = 0;
  let secretBytes: Uint8Array = new Uint8Array();
  let account = '';
  let issuer = '';
  let algorithm = 0;
  let digits = 0;
  let type = 0;
  const decoder = new TextDecoder();

  while (offset < bytes.length) {
    const tag = readVarint(bytes, offset);
    offset = tag.nextOffset;
    const fieldNumber = tag.value >>> 3;
    const wireType = tag.value & 0x07;

    if (wireType === 2) {
      const len = readVarint(bytes, offset);
      offset = len.nextOffset;
      const slice = bytes.slice(offset, offset + len.value);
      offset += len.value;

      if (fieldNumber === 1) secretBytes = slice;
      else if (fieldNumber === 2) account = decoder.decode(slice);
      else if (fieldNumber === 3) issuer = decoder.decode(slice);
    } else if (wireType === 0) {
      const val = readVarint(bytes, offset);
      offset = val.nextOffset;

      if (fieldNumber === 4) algorithm = val.value;
      else if (fieldNumber === 5) digits = val.value;
      else if (fieldNumber === 6) type = val.value;
    } else {
      throw new Error(`Unsupported protobuf wire type: ${wireType}`);
    }
  }

  return {
    secret: base32Encode(secretBytes),
    account,
    issuer,
    algorithm,
    digits,
    type,
  };
}

/**
 * Decodes an `otpauth-migration://offline?data=...` URI back into structured accounts.
 */
export function decodeMigrationUri(uri: string): DecodedMigrationPayload {
  const parsed = new URL(uri);
  if (parsed.protocol !== 'otpauth-migration:') {
    throw new Error('URI protocol must be otpauth-migration:');
  }
  const dataParam = parsed.searchParams.get('data');
  if (!dataParam) {
    throw new Error('Missing data query parameter');
  }

  const bytes = base64ToBytes(dataParam);
  let offset = 0;
  const items: DecodedMigrationPayload['items'] = [];
  let version = 0;
  let batchSize = 0;
  let batchIndex = 0;
  let batchId = 0;

  while (offset < bytes.length) {
    const tag = readVarint(bytes, offset);
    offset = tag.nextOffset;
    const fieldNumber = tag.value >>> 3;
    const wireType = tag.value & 0x07;

    if (wireType === 2) {
      const len = readVarint(bytes, offset);
      offset = len.nextOffset;
      const slice = bytes.slice(offset, offset + len.value);
      offset += len.value;

      if (fieldNumber === 1) {
        items.push(decodeOtpParameters(slice));
      }
    } else if (wireType === 0) {
      const val = readVarint(bytes, offset);
      offset = val.nextOffset;

      if (fieldNumber === 2) version = val.value;
      else if (fieldNumber === 3) batchSize = val.value;
      else if (fieldNumber === 4) batchIndex = val.value;
      else if (fieldNumber === 5) batchId = val.value;
    } else {
      throw new Error(`Unsupported protobuf wire type: ${wireType}`);
    }
  }

  return { items, version, batchSize, batchIndex, batchId };
}
