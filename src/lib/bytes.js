const HEX = "0123456789ABCDEF";
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function requireBytes(value, name = "value") {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`${name} must be a Uint8Array`);
  }
  return value;
}

function requireString(value, name = "value") {
  if (typeof value !== "string") {
    throw new TypeError(`${name} must be a string`);
  }
  return value;
}

function bytesToBinary(bytes) {
  let result = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    result += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return result;
}

function binaryToBytes(binary) {
  const result = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    result[index] = binary.charCodeAt(index);
  }
  return result;
}

export function hexToBytes(hex) {
  requireString(hex, "hex");
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new TypeError("hex must contain an even number of hexadecimal characters");
  }

  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

export function bytesToHex(value) {
  const bytes = requireBytes(value, "bytes");
  let hex = "";
  for (const byte of bytes) {
    hex += HEX[byte >>> 4] + HEX[byte & 0x0f];
  }
  return hex;
}

export function base64ToBytes(base64) {
  requireString(base64, "base64");
  const hasPadding = base64.includes("=");
  const paddedPattern = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
  if (
    (hasPadding && !paddedPattern.test(base64)) ||
    (!hasPadding && (!/^[A-Za-z0-9+/]*$/.test(base64) || base64.length % 4 === 1))
  ) {
    throw new TypeError("base64 is not valid standard Base64");
  }

  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  let binary;
  try {
    if (typeof globalThis.atob === "function") {
      binary = globalThis.atob(padded);
    } else if (typeof globalThis.Buffer !== "undefined") {
      binary = globalThis.Buffer.from(padded, "base64").toString("latin1");
    } else {
      throw new TypeError("Base64 decoding is not available in this runtime");
    }
  } catch {
    throw new TypeError("base64 is not valid standard Base64");
  }

  const bytes = binaryToBytes(binary);
  if (bytesToBase64(bytes) !== padded) {
    throw new TypeError("base64 is not canonically encoded");
  }
  return bytes;
}

export function bytesToBase64(value) {
  const bytes = requireBytes(value, "bytes");
  if (typeof globalThis.btoa === "function") {
    return globalThis.btoa(bytesToBinary(bytes));
  }
  if (typeof globalThis.Buffer !== "undefined") {
    return globalThis.Buffer.from(bytes).toString("base64");
  }
  throw new TypeError("Base64 encoding is not available in this runtime");
}

export function base32ToBytes(base32) {
  requireString(base32, "base32");
  const remainder = base32.length % 8;
  if (!/^[A-Z2-7]*$/.test(base32) || ![0, 2, 4, 5, 7].includes(remainder)) {
    throw new TypeError("base32 must be unpadded RFC4648 Base32");
  }

  let buffer = 0;
  let bits = 0;
  const output = [];
  for (const character of base32) {
    buffer = (buffer << 5) | BASE32.indexOf(character);
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      output.push((buffer >>> bits) & 0xff);
    }
  }
  if (bits > 0 && (buffer & ((1 << bits) - 1)) !== 0) {
    throw new TypeError("base32 has non-zero trailing bits");
  }
  return new Uint8Array(output);
}

export function bytesToBase32(value) {
  const bytes = requireBytes(value, "bytes");
  let buffer = 0;
  let bits = 0;
  let output = "";
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += BASE32[(buffer >>> bits) & 0x1f];
    }
  }
  if (bits > 0) {
    output += BASE32[(buffer << (5 - bits)) & 0x1f];
  }
  return output;
}

export function concatBytes(...parts) {
  const total = parts.reduce((size, part, index) => {
    requireBytes(part, `parts[${index}]`);
    if (size > Number.MAX_SAFE_INTEGER - part.length) {
      throw new RangeError("combined byte length is too large");
    }
    return size + part.length;
  }, 0);
  const result = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

export function utf8ToBytes(text) {
  requireString(text, "text");
  if (typeof globalThis.TextEncoder !== "function") {
    throw new TypeError("UTF-8 encoding is not available in this runtime");
  }
  return new globalThis.TextEncoder().encode(text);
}

export function bytesToUtf8(value) {
  const bytes = requireBytes(value, "bytes");
  if (typeof globalThis.TextDecoder !== "function") {
    throw new TypeError("UTF-8 decoding is not available in this runtime");
  }
  return new globalThis.TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

export function crc32(value) {
  const bytes = requireBytes(value, "bytes");
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}
