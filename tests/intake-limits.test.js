import assert from "node:assert/strict";
import test from "node:test";

import { assertFileSize, assertImageDimensions, imageDimensionsFromBytes } from "../src/intake-limits.js";

test("file size declarations are checked before callers read content", () => {
  let read = false;
  const file = { size: 11, arrayBuffer: () => { read = true; return new ArrayBuffer(0); } };

  assert.throws(() => assertFileSize(file, 10, "PSBT file"), /10-byte limit/);
  assert.equal(read, false);
  assert.doesNotThrow(() => assertFileSize({ size: 10 }, 10));
  assert.throws(() => assertFileSize({}, 10), /unavailable/);
});

test("image geometry checks dimensions and total decoded pixels", () => {
  assert.doesNotThrow(() => assertImageDimensions(5000, 5000));
  assert.throws(() => assertImageDimensions(5001, 5000), /pixel.*limit/);
  assert.throws(() => assertImageDimensions(16385, 1), /dimension limit/);
  assert.throws(() => assertImageDimensions(0, 100), /non-zero integer dimensions/);
});

test("image headers expose dimensions without decoding pixel data", () => {
  const png = new Uint8Array(24);
  png.set([137, 80, 78, 71, 13, 10, 26, 10]);
  new DataView(png.buffer).setUint32(16, 640);
  new DataView(png.buffer).setUint32(20, 480);
  assert.deepEqual(imageDimensionsFromBytes(png), [640, 480]);

  const gif = new Uint8Array(10);
  gif.set(new TextEncoder().encode("GIF89a"));
  new DataView(gif.buffer).setUint16(6, 320, true);
  new DataView(gif.buffer).setUint16(8, 240, true);
  assert.deepEqual(imageDimensionsFromBytes(gif), [320, 240]);
  assert.equal(imageDimensionsFromBytes(Uint8Array.of(1, 2, 3)), null);
  for (let length = 0; length < 40; length += 1) {
    assert.doesNotThrow(() => imageDimensionsFromBytes(new Uint8Array(length).fill(0xff)));
  }
});
