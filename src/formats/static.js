import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  hexToBytes,
  utf8ToBytes,
} from "../lib/bytes.js";
import { MAX_TEXT_INPUT_CHARS } from "../intake-limits.js";

export function isPsbtBytes(bytes) {
  return (
    bytes instanceof Uint8Array &&
    bytes.length >= 5 &&
    bytes[0] === 0x70 &&
    bytes[1] === 0x73 &&
    bytes[2] === 0x62 &&
    bytes[3] === 0x74 &&
    bytes[4] === 0xff
  );
}

export function parseStatic(value, { maxLength = MAX_TEXT_INPUT_CHARS } = {}) {
  if (typeof value !== "string") {
    throw new TypeError("static QR content must be a string");
  }
  if (!Number.isInteger(maxLength) || maxLength < 0) throw new RangeError("static QR length limit must be a non-negative integer");
  if (value.length > maxLength) throw new RangeError("Static QR content exceeds the input length limit");

  if (value.startsWith("cHNidP")) {
    const bytes = base64ToBytes(value);
    if (!isPsbtBytes(bytes)) {
      throw new TypeError("Base64 PSBT is missing the PSBT magic bytes");
    }
    return { format: "base64", bytes };
  }

  if (/^[0-9a-fA-F]+$/.test(value)) {
    if (value.length % 2 !== 0) {
      throw new TypeError("hex QR content must contain complete bytes");
    }
    return { format: "hex", bytes: hexToBytes(value) };
  }

  return { format: "text", bytes: utf8ToBytes(value) };
}

export function renderStatic(bytes, format = "base64") {
  if (format === "base64") {
    return bytesToBase64(bytes);
  }
  if (format === "hex") {
    return bytesToHex(bytes);
  }
  throw new TypeError("static QR format must be base64 or hex");
}
