import { createNativeQrDetector, decodeImageData } from "./scanner.js";
import {
  assertFileSize,
  assertImageDimensions,
  imageDimensionsFromBytes,
  MAX_IMAGE_FILE_BYTES,
  MAX_IMAGE_HEADER_BYTES,
} from "../intake-limits.js";

function imageDimensions(image) {
  return [image.naturalWidth || image.videoWidth || image.width, image.naturalHeight || image.videoHeight || image.height];
}

async function waitForImage(image) {
  if (image.complete && image.naturalWidth) return image;
  await new Promise((resolve, reject) => {
    image.addEventListener("load", resolve, { once: true });
    image.addEventListener("error", () => reject(new Error("Unable to load the image for QR decoding")), { once: true });
  });
  return image;
}

function nativeResult(result) {
  return result ? Object.freeze({
    text: result.rawValue,
    points: (result.cornerPoints ?? []).map(({ x, y }) => ({ x, y })),
    raw: result,
    source: "barcode-detector",
  }) : null;
}

/** Decodes a local File, Blob, ImageBitmap, canvas, or loaded image element. */
export async function decodeQrImage(source) {
  if (!source) throw new TypeError("An image source is required");
  if (!globalThis.document) throw new Error("Still-image QR decoding requires a browser document");

  let image = source;
  let bitmap;
  if (typeof Blob !== "undefined" && source instanceof Blob) {
    assertFileSize(source, MAX_IMAGE_FILE_BYTES, "Image file");
    const header = new Uint8Array(await source.slice(0, MAX_IMAGE_HEADER_BYTES).arrayBuffer());
    const dimensions = imageDimensionsFromBytes(header);
    if (!dimensions) throw new Error("Image must be a supported PNG, JPEG, GIF, WebP, or BMP file with dimensions in its header");
    assertImageDimensions(...dimensions);
    if (typeof globalThis.createImageBitmap !== "function") {
      const detector = await createNativeQrDetector();
      if (detector) {
        try {
          const results = await detector.detect(source);
          if (results[0]) return nativeResult(results[0]);
        } catch {
          // Report the unavailable fallback below.
        }
      }
      throw new Error("This browser cannot decode imported images without BarcodeDetector support");
    }
    bitmap = await globalThis.createImageBitmap(source);
    image = bitmap;
  } else if (typeof HTMLImageElement !== "undefined" && source instanceof HTMLImageElement) {
    await waitForImage(source);
  }

  try {
    const [width, height] = imageDimensions(image);
    assertImageDimensions(width, height);
    const detector = await createNativeQrDetector();
    if (detector) {
      try {
        const results = await detector.detect(image);
        if (results[0]) return nativeResult(results[0]);
      } catch {
        // Use the local fallback when a browser rejects this source type.
      }
    }
    const canvas = globalThis.document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const context = canvas.getContext("2d", { willReadFrequently: true });
    if (!context) throw new Error("Unable to obtain a canvas context for QR decoding");
    context.drawImage(image, 0, 0, width, height);
    return decodeImageData(context.getImageData(0, 0, width, height));
  } finally {
    bitmap?.close?.();
  }
}
