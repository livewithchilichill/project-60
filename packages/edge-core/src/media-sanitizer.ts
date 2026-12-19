import { MEDIA_IMAGE_CONSTRAINTS, MEDIA_VALIDATION_ERROR_PREFIXES } from '@lwcc/contracts/media-v2';
import type { MediaMimeType, MediaVariantName } from '@lwcc/contracts/media-v2';
import { fail } from './errors.ts';
import type { ImageSanitizerPort, SanitizedImageResult } from './core-ports.ts';

const PNG_SIGNATURE = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const JFIF_PREFIX = new Uint8Array([0x4a, 0x46, 0x49, 0x46, 0x00]);
const ICC_PROFILE_PREFIX = new Uint8Array([0x49, 0x43, 0x43, 0x5f, 0x50, 0x52, 0x4f, 0x46, 0x49, 0x4c, 0x45, 0x00]);
const DEFAULT_FALLBACK_DOMINANT_COLOR = '#212c3b';
const JPEG_SOF_MARKERS = new Set([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf]);
const PNG_STRIPPED_CHUNKS = new Set(['eXIf', 'tEXt', 'zTXt', 'iTXt', 'tIME']);
const WEBP_STRIPPED_CHUNKS = new Set(['EXIF', 'XMP ']);
const VARIANT_MAX_EDGES: Record<MediaVariantName, number> = { thumb: 320, card: 800, lightbox: 1600 };

function unsupported(): never {
  return fail('validation_failed', MEDIA_VALIDATION_ERROR_PREFIXES.unsupportedFormat);
}

function payloadTooLarge(): never {
  return fail('validation_failed', MEDIA_VALIDATION_ERROR_PREFIXES.payloadTooLarge);
}

function dimensionsExceeded(): never {
  return fail('validation_failed', MEDIA_VALIDATION_ERROR_PREFIXES.dimensionsExceeded);
}

function checkDimensions(width: number, height: number): void {
  if (!Number.isSafeInteger(width) || !Number.isSafeInteger(height) || width < 1 || height < 1) {
    unsupported();
  }
  if (
    width > MEDIA_IMAGE_CONSTRAINTS.maxDimension
    || height > MEDIA_IMAGE_CONSTRAINTS.maxDimension
    || width * height > MEDIA_IMAGE_CONSTRAINTS.maxTotalPixels
  ) {
    dimensionsExceeded();
  }
}

function u16BE(bytes: Uint8Array, offset: number): number {
  return (bytes[offset]! << 8) | bytes[offset + 1]!;
}

function u24LE(bytes: Uint8Array, offset: number): number {
  return bytes[offset]! | (bytes[offset + 1]! << 8) | (bytes[offset + 2]! << 16);
}

function u32BE(bytes: Uint8Array, offset: number): number {
  return ((bytes[offset]! << 24) | (bytes[offset + 1]! << 16) | (bytes[offset + 2]! << 8) | bytes[offset + 3]!) >>> 0;
}

function u32LE(bytes: Uint8Array, offset: number): number {
  return (bytes[offset]! | (bytes[offset + 1]! << 8) | (bytes[offset + 2]! << 16) | (bytes[offset + 3]! << 24)) >>> 0;
}

function writeU32BE(target: Uint8Array, offset: number, value: number): void {
  target[offset] = (value >>> 24) & 0xff;
  target[offset + 1] = (value >>> 16) & 0xff;
  target[offset + 2] = (value >>> 8) & 0xff;
  target[offset + 3] = value & 0xff;
}

function writeU32LE(target: Uint8Array, offset: number, value: number): void {
  target[offset] = value & 0xff;
  target[offset + 1] = (value >>> 8) & 0xff;
  target[offset + 2] = (value >>> 16) & 0xff;
  target[offset + 3] = (value >>> 24) & 0xff;
}

function readAscii(bytes: Uint8Array, offset: number, length: number): string {
  let out = '';
  for (let i = 0; i < length; i++) {
    out += String.fromCharCode(bytes[offset + i]!);
  }
  return out;
}

function readUintBE(bytes: Uint8Array, offset: number, byteSize: number): number {
  if (byteSize === 0) return 0;
  if (offset + byteSize > bytes.length) unsupported();
  let value = 0;
  for (let i = 0; i < byteSize; i++) {
    value = value * 256 + bytes[offset + i]!;
  }
  if (!Number.isSafeInteger(value)) unsupported();
  return value;
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) total += part.byteLength;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const part of parts) {
    out.set(part, pos);
    pos += part.byteLength;
  }
  return out;
}

function startsWithBytes(bytes: Uint8Array, offset: number, prefix: Uint8Array): boolean {
  if (offset + prefix.length > bytes.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    if (bytes[offset + i] !== prefix[i]) return false;
  }
  return true;
}

export function sniffImageMime(bytes: Uint8Array): MediaMimeType | null {
  if (bytes.byteLength >= 4 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return 'image/jpeg';
  }
  if (startsWithBytes(bytes, 0, PNG_SIGNATURE)) {
    return 'image/png';
  }
  if (
    bytes.byteLength >= 12
    && readAscii(bytes, 0, 4) === 'RIFF'
    && readAscii(bytes, 8, 4) === 'WEBP'
  ) {
    return 'image/webp';
  }
  if (bytes.byteLength >= 16 && readAscii(bytes, 4, 4) === 'ftyp') {
    const size = u32BE(bytes, 0);
    const boxEnd = size === 0 ? bytes.length : size === 1 ? (bytes.length >= 16 ? readUintBE(bytes, 8, 8) : 0) : size;
    if (boxEnd >= 16 && boxEnd <= bytes.length) {
      const headerLen = size === 1 ? 16 : 8;
      const majorBrand = readAscii(bytes, headerLen, 4);
      if (majorBrand === 'avif' || majorBrand === 'avis') return 'image/avif';
      for (let off = headerLen + 8; off + 4 <= boxEnd; off += 4) {
        const brand = readAscii(bytes, off, 4);
        if (brand === 'avif' || brand === 'avis') return 'image/avif';
      }
    }
  }
  return null;
}

function sanitizeJpeg(bytes: Uint8Array): { bytes: Uint8Array; width: number; height: number } {
  if (bytes.byteLength < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) unsupported();
  const kept: Uint8Array[] = [new Uint8Array([0xff, 0xd8])];
  let pos = 2;
  let width = 0;
  let height = 0;
  let hasScan = false;
  let hasEoi = false;

  while (pos < bytes.length) {
    if (bytes[pos] !== 0xff) unsupported();
    while (pos < bytes.length && bytes[pos] === 0xff) pos++;
    if (pos >= bytes.length) unsupported();
    const marker = bytes[pos++]!;
    if (marker === 0x00) unsupported();
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      kept.push(new Uint8Array([0xff, marker]));
      continue;
    }
    if (marker === 0xd8) unsupported();
    if (marker === 0xd9) {
      kept.push(new Uint8Array([0xff, 0xd9]));
      hasEoi = true;
      break;
    }
    if (pos + 2 > bytes.length) unsupported();
    const segLen = u16BE(bytes, pos);
    if (segLen < 2 || pos + segLen > bytes.length) unsupported();

    if (marker === 0xda) {
      if (width === 0 || height === 0) unsupported();
      const sosStart = pos - 2;
      let scanPos = pos + segLen;
      let nextMarkerPos = -1;
      while (scanPos < bytes.length) {
        if (bytes[scanPos] === 0xff) {
          let ffEnd = scanPos;
          while (ffEnd + 1 < bytes.length && bytes[ffEnd + 1] === 0xff) {
            ffEnd++;
          }
          if (ffEnd + 1 >= bytes.length) unsupported();
          const next = bytes[ffEnd + 1]!;
          if (next === 0x00 || (next >= 0xd0 && next <= 0xd7)) {
            scanPos = ffEnd + 2;
            continue;
          }
          // Stop before the next JPEG marker so multi-scan progressive JPEGs
          // (subsequent SOS/DHT/DAC/DRI/EOI segments) keep being parsed cleanly.
          nextMarkerPos = ffEnd;
          break;
        }
        scanPos++;
      }
      if (nextMarkerPos === -1) unsupported();
      kept.push(bytes.subarray(sosStart, nextMarkerPos));
      hasScan = true;
      pos = nextMarkerPos;
      continue;
    }

    if (JPEG_SOF_MARKERS.has(marker)) {
      if (segLen < 7) unsupported();
      const h = u16BE(bytes, pos + 3);
      const w = u16BE(bytes, pos + 5);
      checkDimensions(w, h);
      if (width === 0) {
        width = w;
        height = h;
      }
    }

    const segStart = pos - 2;
    const segEnd = pos + segLen;
    pos = segEnd;

    if (marker === 0xe0) {
      const payloadStart = segStart + 4;
      if (!startsWithBytes(bytes, payloadStart, JFIF_PREFIX)) {
        // Strip JFXX thumbnail extensions and non-JFIF APP0 segments.
        continue;
      }
      if (segEnd - payloadStart >= 14 && (bytes[payloadStart + 12]! !== 0 || bytes[payloadStart + 13]! !== 0)) {
        // Strip any embedded uncompressed thumbnail trailing the 14-byte JFIF header.
        const cleanApp0 = new Uint8Array(18);
        cleanApp0.set([0xff, 0xe0, 0x00, 16], 0);
        cleanApp0.set(bytes.subarray(payloadStart, payloadStart + 12), 4);
        kept.push(cleanApp0);
        continue;
      }
    }
    if (marker === 0xfe || (marker >= 0xe1 && marker <= 0xef)) {
      if (marker === 0xe2) {
        const payloadStart = segStart + 4;
        if (startsWithBytes(bytes, payloadStart, ICC_PROFILE_PREFIX)) {
          kept.push(bytes.subarray(segStart, segEnd));
        }
      }
      continue;
    }
    kept.push(bytes.subarray(segStart, segEnd));
  }

  if (width === 0 || height === 0 || !hasScan || !hasEoi) unsupported();
  return { bytes: concatBytes(kept), width, height };
}

function sanitizePng(bytes: Uint8Array): { bytes: Uint8Array; width: number; height: number } {
  if (!startsWithBytes(bytes, 0, PNG_SIGNATURE)) unsupported();
  const kept: Uint8Array[] = [PNG_SIGNATURE];
  let pos = 8;
  let width = 0;
  let height = 0;
  let chunkIndex = 0;
  let hasIdat = false;
  let hasIend = false;

  while (pos < bytes.length) {
    if (pos + 12 > bytes.length) unsupported();
    const length = u32BE(bytes, pos);
    const totalChunkLen = 12 + length;
    if (length > 0x7fffffff || pos + totalChunkLen > bytes.length) unsupported();
    const type = readAscii(bytes, pos + 4, 4);
    const chunkSlice = bytes.subarray(pos, pos + totalChunkLen);

    if (chunkIndex === 0) {
      if (type !== 'IHDR' || length !== 13) unsupported();
      width = u32BE(bytes, pos + 8);
      height = u32BE(bytes, pos + 12);
      checkDimensions(width, height);
    }

    chunkIndex++;
    pos += totalChunkLen;

    if (type === 'IDAT') hasIdat = true;
    if (PNG_STRIPPED_CHUNKS.has(type)) {
      continue;
    }
    kept.push(chunkSlice);
    if (type === 'IEND') {
      if (length !== 0) unsupported();
      hasIend = true;
      break;
    }
  }

  if (width === 0 || height === 0 || !hasIdat || !hasIend) unsupported();
  return { bytes: concatBytes(kept), width, height };
}

function sanitizeWebp(bytes: Uint8Array): { bytes: Uint8Array; width: number; height: number } {
  if (bytes.byteLength < 20 || readAscii(bytes, 0, 4) !== 'RIFF' || readAscii(bytes, 8, 4) !== 'WEBP') {
    unsupported();
  }
  const declaredRiffSize = u32LE(bytes, 4);
  if (declaredRiffSize < 12 || 8 + declaredRiffSize > bytes.length) unsupported();
  const riffEnd = 8 + declaredRiffSize;

  let pos = 12;
  let width = 0;
  let height = 0;
  let hasImageBitstream = false;
  const keptChunks: Uint8Array[] = [];

  while (pos < riffEnd) {
    if (pos + 8 > riffEnd) unsupported();
    const fourcc = readAscii(bytes, pos, 4);
    const chunkSize = u32LE(bytes, pos + 4);
    const paddedSize = chunkSize + (chunkSize & 1);
    if (pos + 8 + chunkSize > riffEnd) unsupported();
    const chunkEnd = Math.min(riffEnd, pos + 8 + paddedSize);
    const dataOffset = pos + 8;

    if (fourcc === 'VP8 ') {
      if (chunkSize < 10) unsupported();
      if (bytes[dataOffset + 3] === 0x9d && bytes[dataOffset + 4] === 0x01 && bytes[dataOffset + 5] === 0x2a) {
        const w = (bytes[dataOffset + 6]! | (bytes[dataOffset + 7]! << 8)) & 0x3fff;
        const h = (bytes[dataOffset + 8]! | (bytes[dataOffset + 9]! << 8)) & 0x3fff;
        checkDimensions(w, h);
        if (width === 0) { width = w; height = h; }
      }
      hasImageBitstream = true;
    } else if (fourcc === 'VP8L') {
      if (chunkSize < 5 || bytes[dataOffset] !== 0x2f) unsupported();
      const bits = u32LE(bytes, dataOffset + 1);
      const w = (bits & 0x3fff) + 1;
      const h = ((bits >> 14) & 0x3fff) + 1;
      checkDimensions(w, h);
      if (width === 0) { width = w; height = h; }
      hasImageBitstream = true;
    } else if (fourcc === 'VP8X') {
      if (chunkSize < 10) unsupported();
      const w = 1 + u24LE(bytes, dataOffset + 4);
      const h = 1 + u24LE(bytes, dataOffset + 7);
      checkDimensions(w, h);
      if (width === 0) { width = w; height = h; }
    } else if (fourcc === 'ANMF') {
      hasImageBitstream = true;
    }

    if (WEBP_STRIPPED_CHUNKS.has(fourcc)) {
      pos = chunkEnd;
      continue;
    }

    const copyLen = 8 + paddedSize;
    const chunkOut = new Uint8Array(copyLen);
    chunkOut.set(bytes.subarray(pos, Math.min(chunkEnd, pos + 8 + chunkSize)), 0);
    if (fourcc === 'VP8X') {
      // Clear EXIF (bit 3 = 0x08) and XMP (bit 2 = 0x04) metadata flags in VP8X.
      chunkOut[8] = chunkOut[8]! & ~(0x08 | 0x04);
    }
    keptChunks.push(chunkOut);
    pos = chunkEnd;
  }

  if (width === 0 || height === 0 || !hasImageBitstream || keptChunks.length === 0) unsupported();
  let chunksTotal = 0;
  for (const chunk of keptChunks) chunksTotal += chunk.byteLength;
  const header = new Uint8Array(12);
  header.set([0x52, 0x49, 0x46, 0x46], 0); // RIFF
  writeU32LE(header, 4, 4 + chunksTotal);
  header.set([0x57, 0x45, 0x42, 0x50], 8); // WEBP
  return { bytes: concatBytes([header, ...keptChunks]), width, height };
}

interface IsoBox {
  type: string;
  start: number;
  headerSize: number;
  end: number;
}

function readIsoBoxes(bytes: Uint8Array, from: number, to: number): IsoBox[] {
  const boxes: IsoBox[] = [];
  let pos = from;
  while (pos < to) {
    if (pos + 8 > to) unsupported();
    const size32 = u32BE(bytes, pos);
    const type = readAscii(bytes, pos + 4, 4);
    let headerSize = 8;
    let end: number;
    if (size32 === 0) {
      end = to;
    } else if (size32 === 1) {
      if (pos + 16 > to) unsupported();
      headerSize = 16;
      const size64 = readUintBE(bytes, pos + 8, 8);
      if (size64 < 16) unsupported();
      end = pos + size64;
    } else {
      if (size32 < 8) unsupported();
      end = pos + size32;
    }
    if (end > to || end <= pos) unsupported();
    boxes.push({ type, start: pos, headerSize, end });
    pos = end;
  }
  return boxes;
}

function sanitizeAvif(bytes: Uint8Array): { bytes: Uint8Array; width: number; height: number } {
  const topBoxes = readIsoBoxes(bytes, 0, bytes.length);
  if (topBoxes.length === 0 || topBoxes[0]!.type !== 'ftyp') unsupported();

  const out = new Uint8Array(bytes);
  let width = 0;
  let height = 0;
  let metaBox: IsoBox | null = null;
  for (const box of topBoxes) {
    if (box.type === 'meta') {
      metaBox = box;
      break;
    }
  }
  if (!metaBox) unsupported();

  const metaChildStart = metaBox.start + metaBox.headerSize + 4;
  if (metaChildStart > metaBox.end) unsupported();
  const metaChildren = readIsoBoxes(out, metaChildStart, metaBox.end);

  let idatBox: IsoBox | null = null;
  const blockedItemIds = new Set<number>();

  // 1. Inspect iinf to locate Exif / mime (XMP) items and collect spatial dimensions from iprp -> ipco -> ispe.
  for (const child of metaChildren) {
    if (child.type === 'idat') idatBox = child;
    if (child.type === 'iprp') {
      const iprpChildren = readIsoBoxes(out, child.start + child.headerSize, child.end);
      for (const iprpChild of iprpChildren) {
        if (iprpChild.type !== 'ipco') continue;
        const props = readIsoBoxes(out, iprpChild.start + iprpChild.headerSize, iprpChild.end);
        for (const prop of props) {
          if (prop.type === 'ispe' && prop.start + prop.headerSize + 12 <= prop.end) {
            const w = u32BE(out, prop.start + prop.headerSize + 4);
            const h = u32BE(out, prop.start + prop.headerSize + 8);
            checkDimensions(w, h);
            if (w * h > width * height) {
              width = w;
              height = h;
            }
          }
        }
      }
    }
    if (child.type === 'iinf') {
      const iinfHeader = child.start + child.headerSize;
      if (iinfHeader + 6 > child.end) unsupported();
      const version = out[iinfHeader]!;
      const countOffset = iinfHeader + 4;
      const entryStart = version === 0 ? countOffset + 2 : countOffset + 4;
      if (entryStart > child.end) unsupported();
      const entryCount = version === 0 ? u16BE(out, countOffset) : u32BE(out, countOffset);
      const infeBoxes = readIsoBoxes(out, entryStart, child.end);
      const keptInfe: Uint8Array[] = [];
      for (const infe of infeBoxes) {
        if (infe.type === 'infe' && infe.start + infe.headerSize + 12 <= infe.end) {
          const p = infe.start + infe.headerSize;
          const infeVer = out[p]!;
          let itemId = 0;
          let itemType = '';
          if (infeVer === 2 && p + 12 <= infe.end) {
            itemId = u16BE(out, p + 4);
            itemType = readAscii(out, p + 8, 4);
          } else if (infeVer === 3 && p + 14 <= infe.end) {
            itemId = u32BE(out, p + 4);
            itemType = readAscii(out, p + 10, 4);
          }
          if (itemType === 'Exif' || itemType === 'mime') {
            blockedItemIds.add(itemId);
            continue;
          }
        }
        keptInfe.push(out.subarray(infe.start, infe.end));
      }
      if (keptInfe.length !== entryCount && keptInfe.length < infeBoxes.length) {
        // Rewrite iinf without blocked infe entries and pad exact remaining space with an ISO 'free' box
        // so meta / mdat file offsets remain invariant.
        const keptBytes = concatBytes(keptInfe);
        const newIinfLen = (entryStart - child.start) + keptBytes.byteLength;
        const removedBytes = (child.end - child.start) - newIinfLen;
        if (removedBytes >= 8) {
          if (version === 0) {
            out[countOffset] = (keptInfe.length >>> 8) & 0xff;
            out[countOffset + 1] = keptInfe.length & 0xff;
          } else {
            writeU32BE(out, countOffset, keptInfe.length);
          }
          writeU32BE(out, child.start, newIinfLen);
          out.set(keptBytes, entryStart);
          const freeStart = child.start + newIinfLen;
          writeU32BE(out, freeStart, removedBytes);
          out.set([0x66, 0x72, 0x65, 0x65], freeStart + 4); // 'free'
          out.fill(0, freeStart + 8, child.end);
        } else {
          // Rare tiny infe fallback: neutralize itemType marker in place.
          for (const infe of infeBoxes) {
            const p = infe.start + infe.headerSize;
            const infeVer = out[p]!;
            const typeOff = infeVer === 2 ? p + 8 : infeVer === 3 ? p + 10 : -1;
            if (typeOff > 0 && typeOff + 4 <= infe.end) {
              const t = readAscii(out, typeOff, 4);
              if (t === 'Exif' || t === 'mime') {
                out.fill(0x20, typeOff, infe.end);
              }
            }
          }
        }
      }
    }
  }

  checkDimensions(width, height);

  // 2. Locate and physically zero out any Exif/XMP item extents recorded in iloc.
  if (blockedItemIds.size > 0) {
    for (const child of metaChildren) {
      if (child.type !== 'iloc') continue;
      const p0 = child.start + child.headerSize;
      if (p0 + 8 > child.end) unsupported();
      const version = out[p0]!;
      const sizeByte1 = out[p0 + 4]!;
      const sizeByte2 = out[p0 + 5]!;
      const offsetSize = (sizeByte1 >> 4) & 0x0f;
      const lengthSize = sizeByte1 & 0x0f;
      const baseOffsetSize = (sizeByte2 >> 4) & 0x0f;
      const indexSize = (version === 1 || version === 2) ? (sizeByte2 & 0x0f) : 0;
      let cursor = p0 + 6;
      const itemCount = version < 2 ? u16BE(out, cursor) : u32BE(out, cursor);
      cursor += version < 2 ? 2 : 4;

      for (let i = 0; i < itemCount && cursor < child.end; i++) {
        const itemId = version < 2 ? u16BE(out, cursor) : u32BE(out, cursor);
        cursor += version < 2 ? 2 : 4;
        let constructionMethod = 0;
        if (version === 1 || version === 2) {
          if (cursor + 2 > child.end) break;
          constructionMethod = u16BE(out, cursor) & 0x0f;
          cursor += 2;
        }
        if (cursor + 2 + baseOffsetSize + 2 > child.end) break;
        cursor += 2; // data_reference_index
        const baseOffset = readUintBE(out, cursor, baseOffsetSize);
        cursor += baseOffsetSize;
        const extentCount = u16BE(out, cursor);
        cursor += 2;
        for (let e = 0; e < extentCount; e++) {
          if (version === 1 || version === 2) cursor += indexSize;
          if (cursor + offsetSize + lengthSize > child.end) break;
          const extentOffset = readUintBE(out, cursor, offsetSize);
          cursor += offsetSize;
          const extentLength = readUintBE(out, cursor, lengthSize);
          cursor += lengthSize;
          if (blockedItemIds.has(itemId) && extentLength > 0) {
            const absBase = constructionMethod === 1 && idatBox
              ? idatBox.start + idatBox.headerSize
              : 0;
            const start = absBase + baseOffset + extentOffset;
            const end = Math.min(out.length, start + extentLength);
            if (start >= 0 && start < end) {
              out.fill(0, start, end);
            }
          }
        }
      }
    }
  }

  return { bytes: out, width, height };
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest('SHA-256', copy.buffer);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function formatHexColor(r: number, g: number, b: number): string {
  const hex = (n: number) => Math.max(0, Math.min(255, Math.round(n))).toString(16).padStart(2, '0');
  return `#${hex(r)}${hex(g)}${hex(b)}`;
}

function extractPngEmbeddedColor(bytes: Uint8Array): string | null {
  if (!startsWithBytes(bytes, 0, PNG_SIGNATURE)) return null;
  let pos = 8;
  let colorType = -1;
  let bitDepth = 8;
  let palette: Uint8Array | null = null;
  let bkgd: Uint8Array | null = null;
  while (pos + 12 <= bytes.length) {
    const length = u32BE(bytes, pos);
    const totalLen = 12 + length;
    if (length > 0x7fffffff || pos + totalLen > bytes.length) break;
    const type = readAscii(bytes, pos + 4, 4);
    const dataStart = pos + 8;
    const data = bytes.subarray(dataStart, dataStart + length);
    if (type === 'IHDR' && length === 13) {
      bitDepth = data[8]!;
      colorType = data[9]!;
    } else if (type === 'PLTE' && length >= 3 && length % 3 === 0) {
      palette = data;
    } else if (type === 'bKGD') {
      bkgd = data;
    } else if (type === 'IDAT' || type === 'IEND') {
      break;
    }
    pos += totalLen;
  }

  if (colorType === 3 && palette && bkgd && bkgd.byteLength >= 1) {
    const idx = bkgd[0]!;
    if (idx * 3 + 2 < palette.byteLength) {
      return formatHexColor(palette[idx * 3]!, palette[idx * 3 + 1]!, palette[idx * 3 + 2]!);
    }
  }
  if ((colorType === 2 || colorType === 6) && bkgd && bkgd.byteLength === 6) {
    const scale = bitDepth === 16 ? (v: number) => v >> 8 : (v: number) => v & 0xff;
    return formatHexColor(scale(u16BE(bkgd, 0)), scale(u16BE(bkgd, 2)), scale(u16BE(bkgd, 4)));
  }
  if (palette && palette.byteLength >= 3) {
    const entries = palette.byteLength / 3;
    let r = 0;
    let g = 0;
    let b = 0;
    for (let i = 0; i < palette.byteLength; i += 3) {
      r += palette[i]!;
      g += palette[i + 1]!;
      b += palette[i + 2]!;
    }
    return formatHexColor(r / entries, g / entries, b / entries);
  }
  return null;
}

function computeDominantColor(bytes: Uint8Array, mimeType: MediaMimeType): string {
  if (mimeType === 'image/png') {
    const embedded = extractPngEmbeddedColor(bytes);
    if (embedded) return embedded;
  }
  return DEFAULT_FALLBACK_DOMINANT_COLOR;
}

export function scaleVariantDimensions(
  width: number,
  height: number,
  variant: MediaVariantName,
): { width: number; height: number } {
  const maxEdge = VARIANT_MAX_EDGES[variant];
  const longest = Math.max(width, height);
  if (longest <= maxEdge) return { width, height };
  const ratio = maxEdge / longest;
  return {
    width: Math.max(1, Math.round(width * ratio)),
    height: Math.max(1, Math.round(height * ratio)),
  };
}

export function createImageSanitizer(): ImageSanitizerPort {
  return {
    async sanitize(bytes: Uint8Array, declaredMime: MediaMimeType): Promise<SanitizedImageResult> {
      if (!(bytes instanceof Uint8Array)) unsupported();
      if (bytes.byteLength === 0) unsupported();
      if (bytes.byteLength > MEDIA_IMAGE_CONSTRAINTS.maxInputBytes) payloadTooLarge();
      if (!MEDIA_IMAGE_CONSTRAINTS.allowedMimeTypes.includes(declaredMime)) unsupported();

      const sniffed = sniffImageMime(bytes);
      if (!sniffed || sniffed !== declaredMime) {
        unsupported();
      }

      let sanitized: { bytes: Uint8Array; width: number; height: number };
      switch (sniffed) {
        case 'image/jpeg':
          sanitized = sanitizeJpeg(bytes);
          break;
        case 'image/png':
          sanitized = sanitizePng(bytes);
          break;
        case 'image/webp':
          sanitized = sanitizeWebp(bytes);
          break;
        case 'image/avif':
          sanitized = sanitizeAvif(bytes);
          break;
      }

      if (sanitized.bytes.byteLength === 0 || sanitized.bytes.byteLength > MEDIA_IMAGE_CONSTRAINTS.maxInputBytes) {
        unsupported();
      }
      const hex = await sha256Hex(sanitized.bytes);
      const dominantColor = computeDominantColor(sanitized.bytes, sniffed);
      return {
        mimeType: sniffed,
        bytes: sanitized.bytes,
        width: sanitized.width,
        height: sanitized.height,
        sha256Hex: hex,
        exifStripped: true,
        dominantColor,
      };
    },
  };
}
