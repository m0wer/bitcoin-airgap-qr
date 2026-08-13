export const MAX_BINARY_FILE_BYTES = 16 * 1024 * 1024;
export const MAX_IMAGE_FILE_BYTES = 32 * 1024 * 1024;
export const MAX_IMAGE_PIXELS = 25_000_000;
export const MAX_IMAGE_DIMENSION = 16384;
export const MAX_TEXT_INPUT_CHARS = MAX_BINARY_FILE_BYTES * 2;
export const MAX_IMAGE_HEADER_BYTES = 1024 * 1024;

export function assertFileSize(file, maxBytes, label = "File") {
  if (!file || !Number.isFinite(file.size) || file.size < 0) throw new TypeError(`${label} size is unavailable`);
  if (!Number.isInteger(maxBytes) || maxBytes < 0) throw new RangeError("File size limit must be a non-negative integer");
  if (file.size > maxBytes) throw new RangeError(`${label} exceeds the ${maxBytes.toLocaleString("en-US")}-byte limit`);
}

export function assertImageDimensions(width, height, { maxPixels = MAX_IMAGE_PIXELS, maxDimension = MAX_IMAGE_DIMENSION } = {}) {
  if (!Number.isInteger(width) || !Number.isInteger(height) || width < 1 || height < 1) {
    throw new TypeError("Image source must have non-zero integer dimensions");
  }
  if (width > maxDimension || height > maxDimension || width > Math.floor(maxPixels / height)) {
    throw new RangeError(`Image exceeds the ${maxPixels.toLocaleString("en-US")}-pixel or ${maxDimension.toLocaleString("en-US")}-pixel dimension limit`);
  }
}

function ascii(bytes, offset, length) {
  return String.fromCharCode(...bytes.subarray(offset, offset + length));
}

function uint24le(bytes, offset) {
  return bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16);
}

function jpegDimensions(bytes) {
  let offset = 2;
  while (offset + 3 < bytes.length) {
    if (bytes[offset] !== 0xff) return null;
    while (bytes[offset] === 0xff) offset += 1;
    const marker = bytes[offset];
    offset += 1;
    if (marker === 0xd8 || marker === 0xd9 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
    if (offset + 2 > bytes.length) return null;
    const length = (bytes[offset] << 8) | bytes[offset + 1];
    if (length < 2 || offset + length > bytes.length) return null;
    const isStartOfFrame = (marker >= 0xc0 && marker <= 0xc3)
      || (marker >= 0xc5 && marker <= 0xc7)
      || (marker >= 0xc9 && marker <= 0xcb)
      || (marker >= 0xcd && marker <= 0xcf);
    if (isStartOfFrame && length >= 7) {
      return [(bytes[offset + 5] << 8) | bytes[offset + 6], (bytes[offset + 3] << 8) | bytes[offset + 4]];
    }
    offset += length;
  }
  return null;
}

export function imageDimensionsFromBytes(value) {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (bytes.length >= 24 && bytes.subarray(0, 8).every((byte, index) => byte === [137, 80, 78, 71, 13, 10, 26, 10][index])) {
    return [view.getUint32(16), view.getUint32(20)];
  }
  if (bytes.length >= 10 && (ascii(bytes, 0, 6) === "GIF87a" || ascii(bytes, 0, 6) === "GIF89a")) {
    return [view.getUint16(6, true), view.getUint16(8, true)];
  }
  if (bytes.length >= 26 && ascii(bytes, 0, 2) === "BM") {
    const dibSize = view.getUint32(14, true);
    if (dibSize === 12) return [view.getUint16(18, true), view.getUint16(20, true)];
    if (dibSize >= 40) return [Math.abs(view.getInt32(18, true)), Math.abs(view.getInt32(22, true))];
  }
  if (bytes.length >= 30 && ascii(bytes, 0, 4) === "RIFF" && ascii(bytes, 8, 4) === "WEBP") {
    const format = ascii(bytes, 12, 4);
    if (format === "VP8X") return [1 + uint24le(bytes, 24), 1 + uint24le(bytes, 27)];
    if (format === "VP8 " && bytes[23] === 0x9d && bytes[24] === 0x01 && bytes[25] === 0x2a) {
      return [view.getUint16(26, true) & 0x3fff, view.getUint16(28, true) & 0x3fff];
    }
    if (format === "VP8L" && bytes[20] === 0x2f) {
      const bits = view.getUint32(21, true);
      return [1 + (bits & 0x3fff), 1 + ((bits >>> 14) & 0x3fff)];
    }
  }
  if (bytes.length >= 4 && bytes[0] === 0xff && bytes[1] === 0xd8) return jpegDimensions(bytes);
  return null;
}
