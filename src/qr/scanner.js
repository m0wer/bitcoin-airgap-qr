import { jsQR } from "../vendor/jsqr.js";

const DEFAULT_DECODE_INTERVAL = 125;

function browserError(message) {
  return new Error(message);
}

function ensureSecureCameraContext() {
  if (globalThis.isSecureContext === false) {
    throw browserError("Camera access requires a secure context (HTTPS or localhost)");
  }
  if (!globalThis.navigator?.mediaDevices?.getUserMedia) {
    throw browserError("Camera access is not supported by this browser");
  }
}

function describeMediaError(error) {
  switch (error?.name) {
    case "NotAllowedError":
    case "SecurityError":
      return browserError("Camera permission was denied. Allow camera access and try again.");
    case "NotFoundError":
      return browserError("No camera device is available.");
    case "NotReadableError":
      return browserError("The camera is already in use by another application.");
    case "OverconstrainedError":
      return browserError("The selected camera does not support the requested configuration.");
    default:
      return error instanceof Error ? error : browserError("Unable to access the camera.");
  }
}

function toPoints(location) {
  if (!location) return [];
  if (typeof location[Symbol.iterator] === "function") {
    return Array.from(location, ({ x, y }) => ({ x, y }));
  }
  return [
    location.topLeftCorner,
    location.topRightCorner,
    location.bottomRightCorner,
    location.bottomLeftCorner,
  ].filter(Boolean).map(({ x, y }) => ({ x, y }));
}

export async function createNativeQrDetector() {
  const BarcodeDetector = globalThis.BarcodeDetector;
  if (typeof BarcodeDetector !== "function" || typeof BarcodeDetector.getSupportedFormats !== "function") {
    return null;
  }
  try {
    const formats = await BarcodeDetector.getSupportedFormats();
    return formats.includes("qr_code") ? new BarcodeDetector({ formats: ["qr_code"] }) : null;
  } catch {
    return null;
  }
}

export function decodeImageData(imageData) {
  if (!imageData || !Number.isInteger(imageData.width) || !Number.isInteger(imageData.height) || !imageData.data) {
    throw new TypeError("imageData must provide width, height, and RGBA pixel data");
  }
  const result = jsQR(imageData.data, imageData.width, imageData.height, { inversionAttempts: "attemptBoth" });
  return result ? Object.freeze({
    text: result.data,
    points: toPoints(result.location),
    raw: result,
    source: "jsqr",
  }) : null;
}

/**
 * Local camera QR scanner. Subscribe with scanner.on("decode", callback),
 * scanner.on("error", callback), or scanner.on("cameras", callback).
 */
export class CameraQrScanner {
  constructor(options = {}) {
    if (options === null || Array.isArray(options) || typeof options !== "object") {
      throw new TypeError("Camera scanner options must be an object");
    }
    const decodeInterval = options.decodeInterval ?? DEFAULT_DECODE_INTERVAL;
    if (!Number.isFinite(decodeInterval) || decodeInterval < 0) {
      throw new RangeError("decodeInterval must be a non-negative number");
    }

    this.decodeInterval = decodeInterval;
    this.video = options.video ?? null;
    this.stream = null;
    this.cameras = [];
    this._listeners = new Map();
    this._detector = null;
    this._canvas = null;
    this._running = false;
    this._decoding = false;
    this._nextDecodeAt = 0;
    this._frameHandle = null;
    this._pageHideHandler = () => this.stop();
    this._onDecode = typeof options.onDecode === "function" ? options.onDecode : null;
    this._onError = typeof options.onError === "function" ? options.onError : null;
    this._onCameras = typeof options.onCameras === "function" ? options.onCameras : null;

    if (globalThis.addEventListener) globalThis.addEventListener("pagehide", this._pageHideHandler);
  }

  on(type, callback) {
    if (typeof callback !== "function") throw new TypeError("Scanner callback must be a function");
    const listeners = this._listeners.get(type) ?? new Set();
    listeners.add(callback);
    this._listeners.set(type, listeners);
    return () => listeners.delete(callback);
  }

  attachVideo(video) {
    if (!video || !("srcObject" in video)) throw new TypeError("Video preview must support srcObject");
    this.video = video;
    if (this.stream) this._attachStream();
  }

  async listCameras() {
    ensureSecureCameraContext();
    const temporaryStream = await this._getUserMedia().catch((error) => { throw describeMediaError(error); });
    try {
      return await this._enumerateCameras();
    } finally {
      temporaryStream.getTracks().forEach((track) => track.stop());
    }
  }

  async start(deviceId) {
    ensureSecureCameraContext();
    this.stop();
    try {
      this.stream = await this._getUserMedia(deviceId);
      this._detector = await createNativeQrDetector();
      await this._enumerateCameras();
      this._running = true;
      this._attachStream();
      this._scheduleFrame();
      return this.stream;
    } catch (error) {
      this.stop();
      const described = describeMediaError(error);
      this._emit("error", described);
      throw described;
    }
  }

  async switchCamera(deviceId) {
    if (typeof deviceId !== "string" || !deviceId) throw new TypeError("Camera deviceId must be a non-empty string");
    return this.start(deviceId);
  }

  stop() {
    this._running = false;
    this._decoding = false;
    if (this._frameHandle !== null) {
      if (globalThis.cancelAnimationFrame) globalThis.cancelAnimationFrame(this._frameHandle);
      else globalThis.clearTimeout?.(this._frameHandle);
      this._frameHandle = null;
    }
    if (this.stream) this.stream.getTracks().forEach((track) => track.stop());
    this.stream = null;
    if (this.video) {
      this.video.pause?.();
      this.video.srcObject = null;
    }
  }

  destroy() {
    this.stop();
    globalThis.removeEventListener?.("pagehide", this._pageHideHandler);
    this._listeners.clear();
  }

  async _getUserMedia(deviceId) {
    const video = deviceId
      ? { deviceId: { exact: deviceId }, width: { ideal: 1280 }, height: { ideal: 720 } }
      : { facingMode: { ideal: "environment" }, width: { ideal: 1280 }, height: { ideal: 720 } };
    return globalThis.navigator.mediaDevices.getUserMedia({ audio: false, video });
  }

  async _enumerateCameras() {
    const devices = await globalThis.navigator.mediaDevices.enumerateDevices();
    this.cameras = devices
      .filter((device) => device.kind === "videoinput")
      .map(({ deviceId, label, groupId }) => ({ deviceId, label, groupId }));
    this._emit("cameras", this.cameras);
    this._onCameras?.(this.cameras);
    return this.cameras;
  }

  _attachStream() {
    if (!this.video || !this.stream) return;
    this.video.srcObject = this.stream;
    this.video.play?.().catch(() => {});
  }

  _scheduleFrame() {
    if (!this._running) return;
    const schedule = globalThis.requestAnimationFrame
      ? (callback) => globalThis.requestAnimationFrame(callback)
      : (callback) => globalThis.setTimeout(callback, 16);
    this._frameHandle = schedule(() => {
      this._frameHandle = null;
      this._decodeFrame();
      this._scheduleFrame();
    });
  }

  async _decodeFrame() {
    if (!this._running || this._decoding || !this.video || this.video.readyState < 2) return;
    if (Date.now() < this._nextDecodeAt) return;
    this._decoding = true;
    this._nextDecodeAt = Date.now() + this.decodeInterval;
    try {
      const result = this._detector ? await this._decodeNative() : this._decodeFallback();
      if (result) {
        this._emit("decode", result);
        this._onDecode?.(result);
      }
    } catch (error) {
      this._emit("error", error);
      this._onError?.(error);
    } finally {
      this._decoding = false;
    }
  }

  async _decodeNative() {
    const results = await this._detector.detect(this.video);
    const result = results[0];
    return result ? Object.freeze({
      text: result.rawValue,
      points: toPoints(result.cornerPoints),
      raw: result,
      source: "barcode-detector",
    }) : null;
  }

  _decodeFallback() {
    const width = this.video.videoWidth;
    const height = this.video.videoHeight;
    if (!width || !height) return null;
    this._canvas ??= globalThis.document?.createElement("canvas");
    if (!this._canvas) throw browserError("Canvas fallback is not supported by this browser");
    this._canvas.width = width;
    this._canvas.height = height;
    const context = this._canvas.getContext("2d", { willReadFrequently: true });
    if (!context) throw browserError("Unable to obtain a canvas context for QR decoding");
    context.drawImage(this.video, 0, 0, width, height);
    return decodeImageData(context.getImageData(0, 0, width, height));
  }

  _emit(type, value) {
    this._listeners.get(type)?.forEach((callback) => callback(value));
  }
}
