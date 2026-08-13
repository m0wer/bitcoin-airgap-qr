/*
 * Blockchain Commons Multipart UR fountain algorithm, BCR-2024-001.
 * Copyright (c) 2024 Blockchain Commons, LLC.
 * Licensed under the BSD-2-Clause-Patent license. See THIRD_PARTY_NOTICES.md.
 */

import { crc32, Xoshiro256 } from './crypto.js';
import { encodeFountainPart } from './cbor.js';

function u32Bytes(value) {
  return Uint8Array.of(value >>> 24, value >>> 16, value >>> 8, value);
}

function xor(left, right) {
  if (left.length !== right.length) throw new Error('Mismatched fragment sizes');
  const result = left.slice();
  for (let index = 0; index < result.length; index += 1) result[index] ^= right[index];
  return result;
}

function setKey(indexes) {
  return [...indexes].sort((a, b) => a - b).join(',');
}

class RandomSampler {
  constructor(probabilities) {
    const count = probabilities.length;
    const total = probabilities.reduce((sum, probability) => sum + probability, 0);
    const scaled = probabilities.map((probability) => (probability * count) / total);
    const small = [];
    const large = [];
    for (let index = count - 1; index >= 0; index -= 1) (scaled[index] < 1 ? small : large).push(index);
    this.probabilities = new Array(count).fill(0);
    this.aliases = new Array(count).fill(0);
    while (small.length && large.length) {
      const smallIndex = small.pop();
      const largeIndex = large.pop();
      this.probabilities[smallIndex] = scaled[smallIndex];
      this.aliases[smallIndex] = largeIndex;
      scaled[largeIndex] += scaled[smallIndex] - 1;
      (scaled[largeIndex] < 1 ? small : large).push(largeIndex);
    }
    for (const index of large) this.probabilities[index] = 1;
    for (const index of small) this.probabilities[index] = 1;
  }

  next(rng) {
    const index = Math.floor(this.probabilities.length * rng.nextDouble());
    return rng.nextDouble() < this.probabilities[index] ? index : this.aliases[index];
  }
}

export class FragmentChooser {
  constructor(seqLen, checksum) {
    this.seqLen = seqLen;
    this.checksum = checksum;
    this.sampler = new RandomSampler(Array.from({ length: seqLen }, (_, index) => 1 / (index + 1)));
  }

  choose(seqNum) {
    if (seqNum <= this.seqLen) return new Set([seqNum - 1]);
    const seed = new Uint8Array(8);
    seed.set(u32Bytes(seqNum), 0);
    seed.set(u32Bytes(this.checksum), 4);
    const rng = new Xoshiro256(seed);
    const degree = this.sampler.next(rng) + 1;
    const remaining = Array.from({ length: this.seqLen }, (_, index) => index);
    const chosen = new Set();
    for (let index = 0; index < degree; index += 1) chosen.add(remaining.splice(rng.nextInt(0, remaining.length - 1), 1)[0]);
    return chosen;
  }
}

export class FountainEncoder {
  constructor(message, maxFragmentLength, firstSeqNum = 0) {
    if (!(message instanceof Uint8Array) || message.length === 0) throw new RangeError('Message must not be empty');
    if (!Number.isInteger(maxFragmentLength) || maxFragmentLength < 1) throw new RangeError('maxFragmentLength must be positive');
    if (message.length > 0xffffffff) throw new RangeError('Message is too large');
    this.message = message.slice();
    this.messageLength = message.length;
    this.checksum = crc32(message);
    this.fragmentLength = FountainEncoder.findNominalFragmentLength(message.length, maxFragmentLength);
    this.fragments = [];
    for (let offset = 0; offset < message.length; offset += this.fragmentLength) {
      const fragment = new Uint8Array(this.fragmentLength);
      fragment.set(message.slice(offset, offset + this.fragmentLength));
      this.fragments.push(fragment);
    }
    this.seqNum = firstSeqNum >>> 0;
    this.chooser = new FragmentChooser(this.fragments.length, this.checksum);
    this.lastFragmentIndexes = new Set();
  }

  get sequenceLength() { return this.fragments.length; }
  get isComplete() { return this.seqNum >= this.sequenceLength; }

  static findNominalFragmentLength(messageLength, maxFragmentLength, minFragmentLength = 10) {
    if (maxFragmentLength >= messageLength) return messageLength;
    if (maxFragmentLength < minFragmentLength) throw new RangeError('Multipart fragments must be at least 10 bytes');
    const maxFragmentCount = Math.floor(messageLength / minFragmentLength);
    let fragmentLength = messageLength;
    for (let count = 1; count <= maxFragmentCount; count += 1) {
      fragmentLength = Math.ceil(messageLength / count);
      if (fragmentLength <= maxFragmentLength) break;
    }
    return fragmentLength;
  }

  reset() {
    this.seqNum = 0;
    this.lastFragmentIndexes = new Set();
  }

  next() {
    this.seqNum = (this.seqNum + 1) >>> 0;
    if (this.seqNum === 0) this.seqNum = 1;
    this.lastFragmentIndexes = this.chooser.choose(this.seqNum);
    let data = new Uint8Array(this.fragmentLength);
    for (const index of this.lastFragmentIndexes) data = xor(data, this.fragments[index]);
    return { seqNum: this.seqNum, seqLen: this.sequenceLength, messageLen: this.messageLength, checksum: this.checksum, data, cbor: encodeFountainPart({ seqNum: this.seqNum, seqLen: this.sequenceLength, messageLen: this.messageLength, checksum: this.checksum, data }) };
  }
}

export class FountainDecoder {
  constructor({ maxMixedParts = 1024, maxMixedIndexes = 65536 } = {}) {
    if (!Number.isInteger(maxMixedParts) || maxMixedParts < 0) throw new RangeError('maxMixedParts must be a non-negative integer');
    if (!Number.isInteger(maxMixedIndexes) || maxMixedIndexes < 0) throw new RangeError('maxMixedIndexes must be a non-negative integer');
    this.maxMixedParts = maxMixedParts;
    this.maxMixedIndexes = maxMixedIndexes;
    this.metadata = null;
    this.simple = new Map();
    this.mixed = new Map();
    this.mixedIndexes = 0;
    this.received = new Set();
    this.result = null;
    this.failed = false;
    this.lastError = null;
    this.processed = 0;
    this.lastReceiveChanged = false;
  }

  validate(part) {
    if (!Number.isInteger(part.seqNum) || part.seqNum < 1 || part.seqNum > 0xffffffff || !Number.isInteger(part.seqLen) || part.seqLen < 1 || !Number.isInteger(part.messageLen) || part.messageLen < 1 || !Number.isInteger(part.checksum) || part.checksum < 0 || part.checksum > 0xffffffff || !(part.data instanceof Uint8Array)) return false;
    if (!this.metadata) {
      if (part.data.length !== Math.ceil(part.messageLen / part.seqLen)) return false;
      this.metadata = { seqLen: part.seqLen, messageLen: part.messageLen, checksum: part.checksum, fragmentLength: part.data.length };
      return true;
    }
    const metadata = this.metadata;
    return metadata.seqLen === part.seqLen && metadata.messageLen === part.messageLen && metadata.checksum === part.checksum && metadata.fragmentLength === part.data.length;
  }

  receive(part) {
    this.lastReceiveChanged = false;
    if (this.result || this.failed || !this.validate(part)) return false;
    const indexes = new FragmentChooser(part.seqLen, part.checksum).choose(part.seqNum);
    const queue = [{ indexes, data: part.data.slice() }];
    const before = this.received.size + this.mixed.size;
    while (queue.length) {
      const candidate = queue.shift();
      this.process(candidate, queue);
      if (this.failed) return false;
    }
    this.lastReceiveChanged = this.received.size + this.mixed.size > before;
    if (this.lastReceiveChanged) this.processed += 1;
    return true;
  }

  reduce(candidate, other) {
    if (candidate.indexes.size <= other.indexes.size) return candidate;
    for (const index of other.indexes) if (!candidate.indexes.has(index)) return candidate;
    const indexes = new Set(candidate.indexes);
    for (const index of other.indexes) indexes.delete(index);
    return { indexes, data: xor(candidate.data, other.data) };
  }

  clearMixed() {
    this.mixed.clear();
    this.mixedIndexes = 0;
  }

  storeMixed(part) {
    const key = setKey(part.indexes);
    if (this.mixed.has(key)) return true;
    if (this.mixed.size >= this.maxMixedParts || this.mixedIndexes + part.indexes.size > this.maxMixedIndexes) {
      this.failed = true;
      this.lastError = new Error('Fountain decoder state limit exceeded');
      return false;
    }
    this.mixed.set(key, part);
    this.mixedIndexes += part.indexes.size;
    return true;
  }

  process(candidate, queue) {
    for (const simple of this.simple.values()) candidate = this.reduce(candidate, simple);
    for (const mixed of this.mixed.values()) candidate = this.reduce(candidate, mixed);
    if (candidate.indexes.size === 0) return;
    if (candidate.indexes.size === 1) {
      const index = candidate.indexes.values().next().value;
      if (this.simple.has(index)) return;
      this.simple.set(index, candidate);
      this.received.add(index);
      if (this.received.size === this.metadata.seqLen) {
        const data = new Uint8Array(this.metadata.seqLen * this.metadata.fragmentLength);
        for (let fragment = 0; fragment < this.metadata.seqLen; fragment += 1) data.set(this.simple.get(fragment).data, fragment * this.metadata.fragmentLength);
        const message = data.slice(0, this.metadata.messageLen);
        if (crc32(message) === this.metadata.checksum) this.result = message;
        else {
          this.failed = true;
          this.lastError = new Error('Invalid fountain message checksum');
        }
        return;
      }
      const reduced = [];
      for (const mixed of this.mixed.values()) reduced.push(this.reduce(mixed, candidate));
      this.clearMixed();
      for (const part of reduced) {
        if (part.indexes.size === 1) queue.push(part);
        else if (part.indexes.size > 1 && !this.storeMixed(part)) return;
      }
      return;
    }
    const key = setKey(candidate.indexes);
    if (this.mixed.has(key)) return;
    const reduced = [];
    for (const mixed of this.mixed.values()) reduced.push(this.reduce(mixed, candidate));
    this.clearMixed();
    for (const part of reduced) {
      if (part.indexes.size === 1) queue.push(part);
      else if (part.indexes.size > 1 && !this.storeMixed(part)) return;
    }
    this.storeMixed(candidate);
  }
}
