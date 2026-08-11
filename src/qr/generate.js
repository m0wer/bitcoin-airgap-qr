import { qrcodegen } from "../vendor/nayuki-qrcodegen.js";

const ECC_LEVELS = Object.freeze({
  L: qrcodegen.QrCode.Ecc.LOW,
  M: qrcodegen.QrCode.Ecc.MEDIUM,
  Q: qrcodegen.QrCode.Ecc.QUARTILE,
  H: qrcodegen.QrCode.Ecc.HIGH,
});

const ALPHANUMERIC = /^[A-Z0-9 $%*+./:-]*$/;

function normalizeOptions(options) {
  if (options === undefined) return {};
  if (options === null || Array.isArray(options) || typeof options !== "object") {
    throw new TypeError("QR options must be an object");
  }
  return options;
}

function getEcc(options) {
  const ecc = options.ecc ?? "M";
  if (typeof ecc !== "string" || !(ecc in ECC_LEVELS)) {
    throw new RangeError("QR ecc must be one of L, M, Q, or H");
  }
  return ecc;
}

function getModuleSize(options) {
  const moduleSize = options.moduleSize ?? options.scale ?? 8;
  if (!Number.isInteger(moduleSize) || moduleSize < 1) {
    throw new RangeError("QR moduleSize must be a positive integer");
  }
  return moduleSize;
}

function selectSegments(text) {
  if (qrcodegen.QrSegment.NUMERIC_REGEX.test(text)) {
    return { mode: "numeric", segments: [qrcodegen.QrSegment.makeNumeric(text)] };
  }
  if (ALPHANUMERIC.test(text)) {
    return { mode: "alphanumeric", segments: [qrcodegen.QrSegment.makeAlphanumeric(text)] };
  }
  return { mode: "byte", segments: [qrcodegen.QrSegment.makeBytes(toUtf8Bytes(text))] };
}

function toUtf8Bytes(text) {
  return Array.from(new TextEncoder().encode(text));
}

/**
 * Encodes text into a QR Code Model 2 matrix. The requested ECC is never
 * silently increased, so the returned metadata always matches the input.
 */
export function encodeQr(text, options) {
  if (typeof text !== "string") throw new TypeError("QR text must be a string");

  const normalized = normalizeOptions(options);
  const ecc = getEcc(normalized);
  const { mode, segments } = selectSegments(text);

  let code;
  try {
    code = qrcodegen.QrCode.encodeSegments(segments, ECC_LEVELS[ecc], 1, 40, -1, false);
  } catch (error) {
    if (String(error).includes("Data too long")) {
      throw new RangeError("QR data exceeds the maximum capacity for the selected ECC");
    }
    throw error;
  }

  const matrix = Array.from({ length: code.size }, (_, y) =>
    Array.from({ length: code.size }, (_, x) => code.getModule(x, y)),
  );

  return Object.freeze({
    matrix: Object.freeze(matrix.map((row) => Object.freeze(row))),
    size: code.size,
    version: code.version,
    ecc,
    mask: code.mask,
    mode,
    quietZone: 4,
  });
}

/** Renders a QR symbol into a canvas using whole-pixel QR modules. */
export function renderQr(canvas, text, options) {
  if (!canvas || typeof canvas.getContext !== "function") {
    throw new TypeError("QR canvas must provide getContext()");
  }

  const normalized = normalizeOptions(options);
  const moduleSize = getModuleSize(normalized);
  const foreground = normalized.foreground ?? "#000000";
  const background = normalized.background ?? "#ffffff";
  if (typeof foreground !== "string" || typeof background !== "string") {
    throw new TypeError("QR foreground and background must be CSS color strings");
  }

  const qr = encodeQr(text, normalized);
  const dimension = qr.size + qr.quietZone * 2;
  const pixelSize = dimension * moduleSize;
  const context = canvas.getContext("2d");
  if (!context) throw new Error("Unable to obtain a 2D canvas context");

  canvas.width = pixelSize;
  canvas.height = pixelSize;
  context.fillStyle = background;
  context.fillRect(0, 0, pixelSize, pixelSize);
  context.fillStyle = foreground;

  for (let y = 0; y < qr.size; y += 1) {
    for (let x = 0; x < qr.size; x += 1) {
      if (qr.matrix[y][x]) {
        context.fillRect((x + qr.quietZone) * moduleSize, (y + qr.quietZone) * moduleSize, moduleSize, moduleSize);
      }
    }
  }

  return Object.freeze({ ...qr, moduleSize, pixelSize, foreground, background });
}
