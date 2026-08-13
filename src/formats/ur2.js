/*
 * Blockchain Commons UR and Multipart UR encoding, BCR-2020-005 and BCR-2024-001.
 * Copyright (c) 2020-2024 Blockchain Commons, LLC.
 * Licensed under the BSD-2-Clause-Patent license. See THIRD_PARTY_NOTICES.md.
 */

import { decodeByteString, decodeFountainPart, encodeByteString } from '../ur2/cbor.js';
import { decodeMinimal, encodeMinimal } from '../ur2/bytewords.js';
import { FountainDecoder, FountainEncoder } from '../ur2/fountain.js';
import { isPsbtBytes } from './static.js';

const TYPES = new Set(['psbt', 'crypto-psbt']);
const DEFAULT_LIMITS = Object.freeze({ maxMessageLength: 4 * 1024 * 1024, maxFragmentLength: 4096, maxSequenceLength: 4096, maxFrameLength: 20000, maxFrames: 16384 });

function assertType(type) {
  if (!TYPES.has(type)) throw new RangeError('UR2 type must be psbt or crypto-psbt');
}

function parseFrame(frame, maxFrameLength) {
  if (typeof frame !== 'string' || frame.length > maxFrameLength) throw new Error('Invalid UR frame');
  const lower = frame.toLowerCase();
  const match = /^ur:([a-z0-9-]+)\/(.+)$/.exec(lower);
  if (!match || !TYPES.has(match[1])) throw new Error('Invalid UR type');
  const components = match[2].split('/');
  if (components.length === 1) return { type: match[1], body: components[0], multipart: false };
  if (components.length !== 2 || !/^[1-9][0-9]*-[1-9][0-9]*$/.test(components[0])) throw new Error('Invalid UR sequence');
  const [seqNum, seqLen] = components[0].split('-').map(Number);
  if (!Number.isSafeInteger(seqNum) || !Number.isSafeInteger(seqLen)) throw new Error('Invalid UR sequence');
  return { type: match[1], body: components[1], multipart: true, seqNum, seqLen };
}

export class UR2Encoder {
  constructor(psbtBytes, { type = 'psbt', maxFragmentLength } = {}) {
    if (!(psbtBytes instanceof Uint8Array) || !isPsbtBytes(psbtBytes)) throw new TypeError('PSBT bytes must include PSBT magic');
    assertType(type);
    this.type = type;
    this.cbor = encodeByteString(psbtBytes);
    const maximum = maxFragmentLength ?? this.cbor.length;
    this.fountain = new FountainEncoder(this.cbor, maximum);
    this._currentPart = null;
  }

  get sequenceLength() { return this.fountain.sequenceLength; }
  get isComplete() { return this.fountain.isComplete; }
  get isSinglePart() { return this.sequenceLength === 1; }
  get currentPart() { return this._currentPart; }

  nextPart() {
    if (this.isSinglePart) {
      this._currentPart = `ur:${this.type}/${encodeMinimal(this.cbor)}`;
      return this._currentPart;
    }
    const part = this.fountain.next();
    this._currentPart = `ur:${this.type}/${part.seqNum}-${part.seqLen}/${encodeMinimal(part.cbor)}`;
    return this._currentPart;
  }

  current() {
    return this._currentPart ?? this.nextPart();
  }

  reset() {
    this.fountain.reset();
    this._currentPart = null;
    return this;
  }

  restart() { return this.reset(); }
}

export class UR2Decoder {
  constructor({ type, ...limits } = {}) {
    if (type !== undefined) assertType(type);
    this.requiredType = type;
    this.limits = { ...DEFAULT_LIMITS, ...limits };
    this.fountain = new FountainDecoder(limits);
    this._type = null;
    this._bytes = null;
    this.lastError = null;
    this.frames = 0;
  }

  get complete() { return this._bytes !== null; }
  get type() { return this._type; }
  get bytes() { return this._bytes?.slice() ?? null; }
  get psbtBytes() { return this.bytes; }
  get expected() { return this.fountain.metadata?.seqLen ?? 0; }
  get received() { return this.fountain.processed; }
  get progress() {
    if (this.complete) return 1;
    return this.expected === 0 ? 0 : Math.min(0.99, this.received / (this.expected * 1.75));
  }

  isPartOfCurrentMessage(frame) {
    if (!this.fountain.metadata) return false;
    try {
      const parsed = parseFrame(frame, this.limits.maxFrameLength);
      if (!parsed.multipart || parsed.type !== this._type) return false;
      const part = decodeFountainPart(decodeMinimal(parsed.body));
      return part.seqNum === parsed.seqNum && part.seqLen === parsed.seqLen && this.fountain.validate(part);
    } catch {
      return false;
    }
  }

  receivePart(frame) {
    try {
      if (this.complete || this.frames >= this.limits.maxFrames) return false;
      const parsed = parseFrame(frame, this.limits.maxFrameLength);
      if (this.requiredType && parsed.type !== this.requiredType) throw new Error('Unexpected UR type');
      if (this._type && parsed.type !== this._type) throw new Error('Inconsistent UR type');
      const cbor = decodeMinimal(parsed.body);
      if (!parsed.multipart) {
        if (this.expected !== 0) throw new Error('Cannot mix single and multipart UR frames');
        const bytes = decodeByteString(cbor);
        if (bytes.length === 0 || bytes.length > this.limits.maxMessageLength) throw new Error('PSBT exceeds decoder limit');
        if (!isPsbtBytes(bytes)) throw new Error('UR payload is not a PSBT');
        this._type = parsed.type;
        this._bytes = bytes;
        this.frames += 1;
        return true;
      }
      const part = decodeFountainPart(cbor);
      if (part.seqNum !== parsed.seqNum || part.seqLen !== parsed.seqLen) throw new Error('UR sequence does not match fountain part');
      if (part.seqLen > this.limits.maxSequenceLength || part.messageLen > this.limits.maxMessageLength || part.data.length > this.limits.maxFragmentLength) throw new Error('Fountain part exceeds decoder limit');
      if (part.messageLen > part.seqLen * part.data.length) throw new Error('Invalid fountain dimensions');
      if (!this.fountain.metadata && part.data.length !== Math.ceil(part.messageLen / part.seqLen)) throw new Error('Invalid fountain dimensions');
      if (!this.fountain.receive(part)) throw this.fountain.lastError ?? new Error('Inconsistent fountain part');
      this._type = parsed.type;
      if (this.fountain.lastReceiveChanged) this.frames += 1;
      if (this.fountain.result) {
        const bytes = decodeByteString(this.fountain.result);
        if (bytes.length === 0 || bytes.length > this.limits.maxMessageLength) throw new Error('PSBT exceeds decoder limit');
        if (!isPsbtBytes(bytes)) throw new Error('UR payload is not a PSBT');
        this._bytes = bytes;
      }
      if (this.fountain.failed) throw new Error('Invalid fountain message checksum');
      return true;
    } catch (error) {
      this.lastError = error instanceof Error ? error : new Error(String(error));
      return false;
    }
  }

  receive(frame) { return this.receivePart(frame); }
}

export function createUR2Encoder(psbtBytes, options) {
  return new UR2Encoder(psbtBytes, options);
}

export function createUR2Decoder(options) {
  return new UR2Decoder(options);
}
