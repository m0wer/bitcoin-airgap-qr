/* Blockchain Commons MUR CBOR part serialization, BSD-2-Clause-Patent. */

function uintHeader(major, value) {
  if (!Number.isSafeInteger(value) || value < 0) throw new RangeError('Invalid CBOR unsigned integer');
  if (value < 24) return Uint8Array.of((major << 5) | value);
  if (value <= 0xff) return Uint8Array.of((major << 5) | 24, value);
  if (value <= 0xffff) return Uint8Array.of((major << 5) | 25, value >>> 8, value);
  if (value <= 0xffffffff) return Uint8Array.of((major << 5) | 26, value >>> 24, value >>> 16, value >>> 8, value);
  const bytes = new Uint8Array(9);
  bytes[0] = (major << 5) | 27;
  let remaining = BigInt(value);
  for (let index = 8; index > 0; index -= 1) {
    bytes[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return bytes;
}

function concat(parts) {
  const result = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

export function encodeByteString(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('Expected Uint8Array');
  return concat([uintHeader(2, bytes.length), bytes]);
}

export function encodeFountainPart(part) {
  const { seqNum, seqLen, messageLen, checksum, data } = part;
  if (!(data instanceof Uint8Array)) throw new TypeError('Invalid fountain data');
  return concat([uintHeader(4, 5), uintHeader(0, seqNum), uintHeader(0, seqLen), uintHeader(0, messageLen), uintHeader(0, checksum), encodeByteString(data)]);
}

class Reader {
  constructor(bytes) {
    this.bytes = bytes;
    this.offset = 0;
  }

  readByte() {
    if (this.offset >= this.bytes.length) throw new Error('Truncated CBOR');
    return this.bytes[this.offset++];
  }

  readHeader(expectedMajor) {
    const first = this.readByte();
    const major = first >>> 5;
    const additional = first & 31;
    if (major !== expectedMajor || additional === 31) throw new Error('Invalid CBOR type');
    let length = 0;
    if (additional < 24) return additional;
    const byteCount = additional === 24 ? 1 : additional === 25 ? 2 : additional === 26 ? 4 : additional === 27 ? 8 : 0;
    if (byteCount === 0 || this.offset + byteCount > this.bytes.length) throw new Error('Truncated CBOR');
    let value = 0n;
    for (let index = 0; index < byteCount; index += 1) value = (value << 8n) | BigInt(this.readByte());
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('CBOR integer too large');
    length = Number(value);
    const minimum = byteCount === 1 ? 24 : byteCount === 2 ? 0x100 : byteCount === 4 ? 0x10000 : 0x100000000;
    if (length < minimum) throw new Error('Non-canonical CBOR integer');
    return length;
  }

  readBytes() {
    const length = this.readHeader(2);
    if (this.offset + length > this.bytes.length) throw new Error('Truncated CBOR bytes');
    const value = this.bytes.slice(this.offset, this.offset + length);
    this.offset += length;
    return value;
  }

  done() {
    if (this.offset !== this.bytes.length) throw new Error('Trailing CBOR data');
  }
}

export function decodeByteString(cbor) {
  if (!(cbor instanceof Uint8Array)) throw new TypeError('Expected Uint8Array');
  const reader = new Reader(cbor);
  const bytes = reader.readBytes();
  reader.done();
  return bytes;
}

export function decodeFountainPart(cbor) {
  if (!(cbor instanceof Uint8Array)) throw new TypeError('Expected Uint8Array');
  const reader = new Reader(cbor);
  if (reader.readHeader(4) !== 5) throw new Error('Invalid fountain CBOR array');
  const part = {
    seqNum: reader.readHeader(0),
    seqLen: reader.readHeader(0),
    messageLen: reader.readHeader(0),
    checksum: reader.readHeader(0),
    data: reader.readBytes(),
  };
  reader.done();
  return part;
}
