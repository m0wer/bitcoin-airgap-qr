/*
 * SHA-256 and Xoshiro256** used by Blockchain Commons MUR, BCR-2024-001.
 * Xoshiro256** is public domain by David Blackman and Sebastiano Vigna.
 * Blockchain Commons-derived integration is BSD-2-Clause-Patent licensed.
 * See THIRD_PARTY_NOTICES.md.
 */

const U64_MASK = (1n << 64n) - 1n;
const SHA256_INITIAL = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

function rotr(value, amount) {
  return (value >>> amount) | (value << (32 - amount));
}

function add(...values) {
  let total = 0;
  for (const value of values) total = (total + value) >>> 0;
  return total;
}

export function sha256(input) {
  if (!(input instanceof Uint8Array)) throw new TypeError('Expected Uint8Array');
  const bitLength = BigInt(input.length) * 8n;
  const paddedLength = Math.ceil((input.length + 9) / 64) * 64;
  const data = new Uint8Array(paddedLength);
  data.set(input);
  data[input.length] = 0x80;
  for (let index = 0; index < 8; index += 1) {
    data[paddedLength - 1 - index] = Number((bitLength >> BigInt(index * 8)) & 0xffn);
  }

  const state = [...SHA256_INITIAL];
  const words = new Uint32Array(64);
  for (let offset = 0; offset < data.length; offset += 64) {
    for (let index = 0; index < 16; index += 1) {
      const start = offset + index * 4;
      words[index] = ((data[start] << 24) | (data[start + 1] << 16) | (data[start + 2] << 8) | data[start + 3]) >>> 0;
    }
    for (let index = 16; index < 64; index += 1) {
      const a = words[index - 15];
      const b = words[index - 2];
      words[index] = add(words[index - 16], rotr(a, 7) ^ rotr(a, 18) ^ (a >>> 3), words[index - 7], rotr(b, 17) ^ rotr(b, 19) ^ (b >>> 10));
    }
    let [a, b, c, d, e, f, g, h] = state;
    for (let index = 0; index < 64; index += 1) {
      const sigma1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const choice = (e & f) ^ (~e & g);
      const temp1 = add(h, sigma1, choice, SHA256_K[index], words[index]);
      const sigma0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const majority = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = add(sigma0, majority);
      h = g; g = f; f = e; e = add(d, temp1); d = c; c = b; b = a; a = add(temp1, temp2);
    }
    state[0] = add(state[0], a); state[1] = add(state[1], b); state[2] = add(state[2], c); state[3] = add(state[3], d);
    state[4] = add(state[4], e); state[5] = add(state[5], f); state[6] = add(state[6], g); state[7] = add(state[7], h);
  }
  const digest = new Uint8Array(32);
  for (let index = 0; index < state.length; index += 1) {
    const value = state[index];
    digest[index * 4] = value >>> 24;
    digest[index * 4 + 1] = value >>> 16;
    digest[index * 4 + 2] = value >>> 8;
    digest[index * 4 + 3] = value;
  }
  return digest;
}

let crcTable;
function getCrcTable() {
  if (crcTable) return crcTable;
  crcTable = new Uint32Array(256);
  for (let index = 0; index < 256; index += 1) {
    let value = index;
    for (let bit = 0; bit < 8; bit += 1) value = (value & 1) ? (0xedb88320 ^ (value >>> 1)) : (value >>> 1);
    crcTable[index] = value >>> 0;
  }
  return crcTable;
}

export function crc32(input) {
  if (!(input instanceof Uint8Array)) throw new TypeError('Expected Uint8Array');
  const table = getCrcTable();
  let checksum = 0xffffffff;
  for (const byte of input) checksum = (checksum >>> 8) ^ table[(checksum ^ byte) & 0xff];
  return (checksum ^ 0xffffffff) >>> 0;
}

export function crc32Bytes(input) {
  const value = crc32(input);
  return Uint8Array.of(value >>> 24, value >>> 16, value >>> 8, value);
}

function rotl64(value, amount) {
  return ((value << BigInt(amount)) | (value >> BigInt(64 - amount))) & U64_MASK;
}

export class Xoshiro256 {
  constructor(seed) {
    const digest = sha256(seed);
    this.state = [0, 1, 2, 3].map((word) => {
      let value = 0n;
      for (let index = 0; index < 8; index += 1) value = (value << 8n) | BigInt(digest[word * 8 + index]);
      return value;
    });
  }

  next() {
    const result = (rotl64((this.state[1] * 5n) & U64_MASK, 7) * 9n) & U64_MASK;
    const temporary = (this.state[1] << 17n) & U64_MASK;
    this.state[2] ^= this.state[0]; this.state[3] ^= this.state[1]; this.state[1] ^= this.state[2]; this.state[0] ^= this.state[3];
    this.state[2] ^= temporary;
    this.state[3] = rotl64(this.state[3], 45);
    return result;
  }

  nextDouble() {
    return Number(this.next()) / 18446744073709551616;
  }

  nextInt(low, high) {
    return Math.floor(this.nextDouble() * (high - low + 1)) + low;
  }
}
