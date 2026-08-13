import assert from "node:assert/strict";
import { deflateRawSync } from "node:zlib";
import test from "node:test";

import { base64ToBytes, bytesToBase32 } from "../src/lib/bytes.js";
import { BBQRDecoder, BBQRError, encodeBBQR } from "../src/formats/bbqr.js";
import { parseStatic, renderStatic } from "../src/formats/static.js";

const PSBT = base64ToBytes("cHNidP8BAFICAAAAARERERERERERERERERERERERERERERERERERERERERERAAAAAAD+////ATCGAQAAAAAAFgAUwM681sPTyox13F7GLr5VMw75EOIA4QteAAEBK6CGAQAAAAAAIgAgve6VFTWfyd+RIxhSO0zSLxwLVBAjLclDvnP59PB+Oa0iAgKhsJ+TBzxj8gUIZECJgUHAw8bST2mhjbYIIkvPFD+gEUcwRAIgR4YUuVXoUO8ZHk/1lj2OPsl3vxqcU6G2g0i50KAVCJsCIATbp4zgWpO/rOAf4ZupntGDEfbmR/s7aNg6EGwKe/kUAQEDBAEAAAABBSoEAOELXrF1IQKhsJ+TBzxj8gUIZECJgUHAw8bST2mhjbYIIkvPFD+gEawAAA==");
const VECTOR_BYTES = new Uint8Array([0x70, 0x73, 0x62, 0x74, 0xff, 0x00]);

test("static format parsing and rendering round-trip", () => {
  assert.deepEqual(parseStatic(renderStatic(PSBT)).bytes, PSBT);
  assert.deepEqual(parseStatic(renderStatic(PSBT, "hex")).bytes, PSBT);
  assert.equal(parseStatic("scan this").format, "text");
  assert.throws(() => parseStatic("cHNidP0="));
  assert.throws(() => parseStatic("ABC"));
  assert.throws(() => parseStatic("12345", { maxLength: 4 }), /input length limit/);
});

test("BBQR authoritative single and multipart H and Base32 vectors", () => {
  assert.deepEqual(encodeBBQR(VECTOR_BYTES, { encoding: "H" }), ["B$HP010070736274FF00"]);
  assert.deepEqual(encodeBBQR(VECTOR_BYTES, { encoding: "2" }), ["B$2P0100OBZWE5H7AA"]);
  assert.deepEqual(encodeBBQR(VECTOR_BYTES, { encoding: "H", maxFrameLength: 14 }), [
    "B$HP0200707362",
    "B$HP020174FF00",
  ]);
  assert.deepEqual(encodeBBQR(VECTOR_BYTES, { encoding: "2", maxFrameLength: 16 }), [
    "B$2P0200OBZWE5H7",
    "B$2P0201AA",
  ]);
});

test("BBQR accepts out-of-order unique frames and duplicates", async () => {
  const frames = encodeBBQR(PSBT, { encoding: "2", maxFrameLength: 32 });
  const decoder = new BBQRDecoder();
  const first = await decoder.receivePart(frames[1]);
  assert.equal(first.complete, false);
  assert.equal(first.received, 1);
  assert.equal((await decoder.receivePart(frames[1])).received, 1);
  let status = first;
  for (const frame of [frames[0], ...frames.slice(2)]) status = await decoder.receivePart(frame);
  assert.equal(status.complete, true);
  assert.equal(status.progress, 1);
  assert.deepEqual(status.bytes, PSBT);
});

test("BBQR rejects malformed, conflicting, and misaligned frames", async () => {
  const decoder = new BBQRDecoder();
  await assert.rejects(() => decoder.receivePart("B$2P0200ABC"), BBQRError);
  await decoder.receivePart("B$HP0200707362");
  await assert.rejects(() => decoder.receivePart("B$2P0201AA"), BBQRError);
  await assert.rejects(() => decoder.receivePart("B$HP0201DEAD00"), BBQRError);
});

test("BBQR decodes raw-deflate Z payloads without emitting them", async () => {
  const compressed = deflateRawSync(VECTOR_BYTES, { windowBits: 10 });
  const decoder = new BBQRDecoder();
  const status = await decoder.receivePart(`B$ZP0100${bytesToBase32(compressed)}`);
  assert.equal(status.complete, true);
  assert.deepEqual(status.bytes, VECTOR_BYTES);
});
