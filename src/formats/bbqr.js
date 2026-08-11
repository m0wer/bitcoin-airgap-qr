import { base32ToBytes, bytesToBase32, bytesToHex, hexToBytes, concatBytes } from "../lib/bytes.js";
import { isPsbtBytes } from "./static.js";

export const BBQR_MAX_FRAMES = 1295;
const HEADER_LENGTH = 8;
const DEFAULT_MAX_FRAME_LENGTH = 400;
const DEFAULT_MAX_BYTES = 16 * 1024 * 1024;

export class BBQRError extends Error {
  constructor(message) {
    super(message);
    this.name = "BBQRError";
  }
}

function assertPsbt(bytes) {
  if (!isPsbtBytes(bytes)) {
    throw new BBQRError("BBQR payload is missing the PSBT magic bytes");
  }
}

function parseBase36(value, name) {
  if (!/^[0-9A-Z]{2}$/.test(value)) {
    throw new BBQRError(`${name} must be two uppercase base36 characters`);
  }
  return Number.parseInt(value, 36);
}

function frameNumber(value) {
  return value.toString(36).toUpperCase().padStart(2, "0");
}

function parseFrame(frame, maxFrameLength) {
  if (typeof frame !== "string" || frame.length < HEADER_LENGTH || frame.length > maxFrameLength) {
    throw new BBQRError("invalid BBQR frame length");
  }
  if (frame.slice(0, 2) !== "B$" || frame[3] !== "P") {
    throw new BBQRError("invalid BBQR header");
  }
  const encoding = frame[2];
  if (!Object.hasOwn({ H: true, 2: true, Z: true }, encoding)) {
    throw new BBQRError("unsupported BBQR encoding");
  }
  const total = parseBase36(frame.slice(4, 6), "BBQR total");
  const index = parseBase36(frame.slice(6, 8), "BBQR index");
  if (total < 1 || total > BBQR_MAX_FRAMES || index >= total) {
    throw new BBQRError("BBQR frame index is out of range");
  }
  const payload = frame.slice(HEADER_LENGTH);
  if (payload.length === 0) {
    throw new BBQRError("BBQR frame has no payload");
  }
  if (encoding === "H") {
    if (!/^[0-9A-F]+$/.test(payload) || payload.length % 2 !== 0) {
      throw new BBQRError("BBQR hexadecimal payload is invalid");
    }
    if (index < total - 1 && payload.length % 2 !== 0) {
      throw new BBQRError("BBQR hexadecimal payload is not byte aligned");
    }
  } else {
    if (!/^[A-Z2-7]+$/.test(payload)) {
      throw new BBQRError("BBQR Base32 payload is invalid");
    }
    // All non-final Base32 chunks must end at an RFC4648 quantum boundary.
    if (index < total - 1 && payload.length % 8 !== 0) {
      throw new BBQRError("BBQR Base32 payload is not quantum aligned");
    }
  }
  return { encoding, total, index, payload };
}

function splitPayload(payload, encoding, maxFrameLength) {
  const payloadLimit = maxFrameLength - HEADER_LENGTH;
  const alignment = encoding === "H" ? 2 : 8;
  if (payloadLimit < alignment) {
    throw new BBQRError(`maxFrameLength is too small for ${encoding} BBQR frames`);
  }
  const chunkLength = payloadLimit - (payloadLimit % alignment);
  const chunks = [];
  for (let offset = 0; offset < payload.length; offset += chunkLength) {
    chunks.push(payload.slice(offset, offset + chunkLength));
  }
  if (chunks.length > BBQR_MAX_FRAMES) {
    throw new BBQRError("BBQR payload requires more than 1295 frames");
  }
  return chunks;
}

export function encodeBBQR(bytes, options = {}) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("bytes must be a Uint8Array");
  }
  assertPsbt(bytes);
  const maxFrameLength = options.maxFrameLength ?? DEFAULT_MAX_FRAME_LENGTH;
  if (!Number.isSafeInteger(maxFrameLength) || maxFrameLength <= HEADER_LENGTH) {
    throw new TypeError("maxFrameLength must be a positive safe integer");
  }
  const requestedEncoding = options.encoding ?? "auto";
  if (!["auto", "H", "2"].includes(requestedEncoding)) {
    throw new TypeError("encoding must be auto, H, or 2");
  }

  const hex = bytesToHex(bytes);
  const encoding = requestedEncoding === "auto" ? (hex.length <= maxFrameLength - HEADER_LENGTH ? "H" : "2") : requestedEncoding;
  const payload = encoding === "H" ? hex : bytesToBase32(bytes);
  const chunks = splitPayload(payload, encoding, maxFrameLength);
  const total = frameNumber(chunks.length);
  return chunks.map((chunk, index) => `B$${encoding}P${total}${frameNumber(index)}${chunk}`);
}

export class BBQRDecoder {
  constructor(options = {}) {
    this.maxFrameLength = options.maxFrameLength ?? 65535;
    this.maxDecodedBytes = options.maxDecodedBytes ?? DEFAULT_MAX_BYTES;
    this.maxCompressedBytes = options.maxCompressedBytes ?? DEFAULT_MAX_BYTES;
    if (!Number.isSafeInteger(this.maxFrameLength) || this.maxFrameLength < HEADER_LENGTH) {
      throw new TypeError("maxFrameLength must be a safe integer at least 8");
    }
    if (!Number.isSafeInteger(this.maxDecodedBytes) || this.maxDecodedBytes < 5) {
      throw new TypeError("maxDecodedBytes must be a safe integer at least 5");
    }
    if (!Number.isSafeInteger(this.maxCompressedBytes) || this.maxCompressedBytes < 1) {
      throw new TypeError("maxCompressedBytes must be a positive safe integer");
    }
    this.header = null;
    this.parts = null;
    this.received = 0;
    this.receivedCharacters = 0;
    this.completedBytes = null;
  }

  snapshot() {
    const total = this.header?.total ?? 0;
    const status = {
      complete: this.completedBytes !== null,
      received: this.received,
      total,
      progress: total === 0 ? 0 : this.received / total,
    };
    if (this.completedBytes !== null) {
      status.bytes = this.completedBytes;
    }
    return status;
  }

  async receivePart(frame) {
    const part = parseFrame(frame, this.maxFrameLength);
    if (this.header === null) {
      this.header = { encoding: part.encoding, total: part.total };
      this.parts = new Array(part.total);
    } else if (this.header.encoding !== part.encoding || this.header.total !== part.total) {
      throw new BBQRError("BBQR frame conflicts with the active header");
    }

    const existing = this.parts[part.index];
    if (existing !== undefined) {
      if (existing !== part.payload) {
        throw new BBQRError("BBQR frame conflicts with an existing index");
      }
      return this.snapshot();
    }

    this.receivedCharacters += part.payload.length;
    const characterCap =
      part.encoding === "H"
        ? this.maxDecodedBytes * 2
        : Math.ceil((this.maxCompressedBytes * 8) / 5);
    if (this.receivedCharacters > characterCap) {
      throw new BBQRError("BBQR payload exceeds the configured size limit");
    }
    this.parts[part.index] = part.payload;
    this.received += 1;

    if (this.received === this.header.total) {
      const bytes = await this.decode(this.parts.join(""));
      assertPsbt(bytes);
      this.completedBytes = bytes;
    }
    return this.snapshot();
  }

  async decode(payload) {
    if (this.header.encoding === "H") {
      const bytes = hexToBytes(payload);
      if (bytes.length > this.maxDecodedBytes) {
        throw new BBQRError("BBQR payload exceeds the configured size limit");
      }
      return bytes;
    }
    const compressed = base32ToBytes(payload);
    if (this.header.encoding === "2") {
      if (compressed.length > this.maxDecodedBytes) {
        throw new BBQRError("BBQR payload exceeds the configured size limit");
      }
      return compressed;
    }
    if (compressed.length > this.maxCompressedBytes) {
      throw new BBQRError("compressed BBQR payload exceeds the configured size limit");
    }
    return this.inflateRaw(compressed);
  }

  async inflateRaw(compressed) {
    if (typeof globalThis.DecompressionStream !== "function" || typeof globalThis.Blob !== "function") {
      throw new BBQRError("raw deflate BBQR decoding is not available in this runtime");
    }
    let stream;
    try {
      stream = new globalThis.Blob([compressed]).stream().pipeThrough(new globalThis.DecompressionStream("deflate-raw"));
    } catch {
      throw new BBQRError("raw deflate BBQR decoding is not available in this runtime");
    }

    const reader = stream.getReader();
    const chunks = [];
    let length = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        length += value.length;
        if (length > this.maxDecodedBytes) {
          await reader.cancel();
          throw new BBQRError("decompressed BBQR payload exceeds the configured size limit");
        }
        chunks.push(value);
      }
    } catch (error) {
      if (error instanceof BBQRError) throw error;
      throw new BBQRError("BBQR raw deflate payload could not be decoded");
    }
    return concatBytes(...chunks);
  }
}
