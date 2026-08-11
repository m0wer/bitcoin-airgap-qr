import assert from "node:assert/strict";
import test from "node:test";

import {
  base32ToBytes,
  base64ToBytes,
  bytesToBase32,
  bytesToBase64,
  bytesToHex,
  bytesToUtf8,
  concatBytes,
  crc32,
  hexToBytes,
  utf8ToBytes,
} from "../src/lib/bytes.js";

test("byte codecs round-trip canonical data", () => {
  const bytes = hexToBytes("000102FAFF");
  assert.equal(bytesToHex(bytes), "000102FAFF");
  assert.equal(bytesToBase64(bytes), "AAEC+v8=");
  assert.deepEqual(base64ToBytes("AAEC+v8"), bytes);
  assert.equal(bytesToBase32(bytes), "AAAQF6X7");
  assert.deepEqual(base32ToBytes("AAAQF6X7"), bytes);
  assert.deepEqual(concatBytes(bytes, new Uint8Array([1])), hexToBytes("000102FAFF01"));
});

test("byte codecs reject malformed and non-canonical input", () => {
  assert.throws(() => hexToBytes("0"));
  assert.throws(() => base64ToBytes("AA=A"));
  assert.throws(() => base64ToBytes("AB=="));
  assert.throws(() => base32ToBytes("MZ"));
  assert.throws(() => base32ToBytes("my"));
  assert.throws(() => bytesToHex([0]));
});

test("UTF-8 and CRC32 use strict browser-native behavior", () => {
  const text = "Bitcoin \u20bf";
  assert.equal(bytesToUtf8(utf8ToBytes(text)), text);
  assert.throws(() => bytesToUtf8(new Uint8Array([0xc3, 0x28])));
  assert.equal(crc32(utf8ToBytes("123456789")), 0xcbf43926);
});
