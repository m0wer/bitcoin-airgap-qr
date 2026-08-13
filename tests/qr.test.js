import assert from "node:assert/strict";
import test from "node:test";

import { CameraQrScanner, decodeImageData, decodeQrImage, encodeQr, renderQr } from "../src/qr/index.js";

test("QR encoding is deterministic and contains valid finder patterns", () => {
  const first = encodeQr("HELLO WORLD", { ecc: "M" });
  const second = encodeQr("HELLO WORLD", { ecc: "M" });

  assert.deepEqual(first, second);
  assert.equal(first.size, 21);
  assert.equal(first.version, 1);
  assert.equal(first.mode, "alphanumeric");
  assert.equal(first.matrix.length, first.size);
  assert.ok(first.matrix.every((row) => row.length === first.size && row.every((module) => typeof module === "boolean")));

  const finder = [
    "1111111",
    "1000001",
    "1011101",
    "1011101",
    "1011101",
    "1000001",
    "1111111",
  ];
  for (let y = 0; y < 7; y += 1) {
    assert.equal(first.matrix[y].slice(0, 7).map(Number).join(""), finder[y]);
  }
});

test("QR selects compact alphanumeric and UTF-8 byte modes", () => {
  const alphanumeric = encodeQr("BITCOIN:ABC123", { ecc: "H" });
  const byte = encodeQr("bitcoin:bitcoin-airgap-qr", { ecc: "L" });
  const unicode = encodeQr("bitcoin:0.001 BTC", { ecc: "Q" });

  assert.equal(alphanumeric.mode, "alphanumeric");
  assert.equal(alphanumeric.ecc, "H");
  assert.equal(byte.mode, "byte");
  assert.equal(unicode.mode, "byte");
});

test("QR validates arguments and reports capacity errors", () => {
  assert.throws(() => encodeQr(123), /text must be a string/);
  assert.throws(() => encodeQr("x", { ecc: "Z" }), /one of L, M, Q, or H/);
  assert.throws(() => encodeQr("x", { ecc: "m" }), /one of L, M, Q, or H/);
  assert.throws(() => encodeQr("x".repeat(4000), { ecc: "H" }), /maximum capacity/);
  assert.throws(() => renderQr(null, "x"), /canvas/);
  assert.throws(() => new CameraQrScanner({ decodeInterval: -1 }), /decodeInterval/);
  assert.throws(() => decodeImageData({ width: 2, height: 2 }), /RGBA pixel data/);
});

test("rendering uses a fixed four-module quiet zone and integer module size", () => {
  const calls = [];
  const canvas = {
    getContext: () => ({
      set fillStyle(value) { calls.push(["fillStyle", value]); },
      fillRect: (...args) => calls.push(["fillRect", ...args]),
    }),
  };
  const rendered = renderQr(canvas, "A", { ecc: "L", moduleSize: 3, foreground: "#123", background: "#fed" });

  assert.equal(rendered.pixelSize, (rendered.size + 8) * 3);
  assert.equal(canvas.width, rendered.pixelSize);
  assert.equal(canvas.height, rendered.pixelSize);
  assert.deepEqual(calls[1], ["fillRect", 0, 0, rendered.pixelSize, rendered.pixelSize]);
  assert.ok(calls.some((call) => call[0] === "fillRect" && call[1] === 12 && call[2] === 12 && call[3] === 3));
});

test("the local jsQR fallback decodes a locally generated pixel buffer", () => {
  const qr = encodeQr("HELLO WORLD", { ecc: "M" });
  const moduleSize = 10;
  const width = (qr.size + 8) * moduleSize;
  const data = new Uint8ClampedArray(width * width * 4).fill(255);

  for (let y = 0; y < qr.size; y += 1) {
    for (let x = 0; x < qr.size; x += 1) {
      if (!qr.matrix[y][x]) continue;
      for (let row = 0; row < moduleSize; row += 1) {
        for (let column = 0; column < moduleSize; column += 1) {
          const pixel = (((y + 4) * moduleSize + row) * width + (x + 4) * moduleSize + column) * 4;
          data[pixel] = 0;
          data[pixel + 1] = 0;
          data[pixel + 2] = 0;
        }
      }
    }
  }

  const decoded = decodeImageData({ data, width, height: width });
  assert.equal(decoded?.text, "HELLO WORLD");
  assert.equal(decoded?.source, "jsqr");
  assert.equal(decoded?.points.length, 4);
});

test("browser-only APIs import safely in Node", async () => {
  const scanner = new CameraQrScanner();
  assert.equal(scanner.stream, null);
  assert.equal(await decodeQrImage(null).catch((error) => error instanceof TypeError), true);
  scanner.destroy();
});

test("still-image decoding rejects oversized geometry before detector or canvas allocation", async () => {
  const originalDocument = globalThis.document;
  const originalCreateImageBitmap = globalThis.createImageBitmap;
  const originalBarcodeDetector = globalThis.BarcodeDetector;
  let canvasCreated = false;
  let detectorCalled = false;
  globalThis.document = { createElement: () => { canvasCreated = true; return {}; } };
  globalThis.createImageBitmap = async () => { throw new Error("bitmap allocation must not occur"); };
  globalThis.BarcodeDetector = class {
    static async getSupportedFormats() { return ["qr_code"]; }
    async detect() { detectorCalled = true; return []; }
  };

  try {
    const png = new Uint8Array(24);
    png.set([137, 80, 78, 71, 13, 10, 26, 10]);
    new DataView(png.buffer).setUint32(16, 6000);
    new DataView(png.buffer).setUint32(20, 5000);
    await assert.rejects(() => decodeQrImage(new Blob([png], { type: "image/png" })), /pixel.*limit/);
    assert.equal(detectorCalled, false);
    assert.equal(canvasCreated, false);
  } finally {
    if (originalDocument === undefined) delete globalThis.document;
    else globalThis.document = originalDocument;
    if (originalCreateImageBitmap === undefined) delete globalThis.createImageBitmap;
    else globalThis.createImageBitmap = originalCreateImageBitmap;
    if (originalBarcodeDetector === undefined) delete globalThis.BarcodeDetector;
    else globalThis.BarcodeDetector = originalBarcodeDetector;
  }
});
