import { bytesToHex, concatBytes } from "../lib/bytes.js";
import { isPsbtBytes } from "../formats/static.js";
import { sha256 } from "../ur2/crypto.js";
import { assertBitcoinNetwork, classifyScript, isSameBytes } from "./address.js";

const MAX_PSBT_BYTES = 16 * 1024 * 1024;
const MAX_MAP_ENTRIES = 10000;
const MAX_KEY_LENGTH = 100000;
const MAX_VALUE_LENGTH = 16 * 1024 * 1024;
const MAX_IO_COUNT = 10000;

export class PSBTError extends Error {
  constructor(message) {
    super(message);
    this.name = "PSBTError";
  }
}

function requireAvailable(bytes, offset, length, context) {
  if (!Number.isSafeInteger(length) || length < 0 || offset > bytes.length - length) {
    throw new PSBTError(`${context} exceeds the PSBT boundary`);
  }
}

function readU32(bytes, state, context) {
  requireAvailable(bytes, state.offset, 4, context);
  const offset = state.offset;
  state.offset += 4;
  return (bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24)) >>> 0;
}

function readU64Safe(bytes, state, context) {
  requireAvailable(bytes, state.offset, 8, context);
  let value = 0n;
  for (let index = 7; index >= 0; index -= 1) value = (value << 8n) | BigInt(bytes[state.offset + index]);
  state.offset += 8;
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new PSBTError(`${context} exceeds JavaScript's safe integer range`);
  return Number(value);
}

function readCompactSize(bytes, state, context) {
  requireAvailable(bytes, state.offset, 1, context);
  const first = bytes[state.offset++];
  if (first < 0xfd) return first;
  if (first === 0xfd) {
    requireAvailable(bytes, state.offset, 2, context);
    const value = bytes[state.offset] | (bytes[state.offset + 1] << 8);
    state.offset += 2;
    if (value < 0xfd) throw new PSBTError(`${context} has a non-canonical compact size`);
    return value;
  }
  if (first === 0xfe) {
    const value = readU32(bytes, state, context);
    if (value < 0x10000) throw new PSBTError(`${context} has a non-canonical compact size`);
    return value;
  }
  requireAvailable(bytes, state.offset, 8, context);
  let value = 0n;
  for (let index = 7; index >= 0; index -= 1) value = (value << 8n) | BigInt(bytes[state.offset + index]);
  state.offset += 8;
  if (value < 0x100000000n || value > BigInt(Number.MAX_SAFE_INTEGER)) throw new PSBTError(`${context} has an unsafe compact size`);
  return Number(value);
}

function readCompactValue(bytes, start, length, context) {
  const state = { offset: start };
  const value = readCompactSize(bytes, state, context);
  if (state.offset !== start + length) throw new PSBTError(`${context} must contain exactly one compact size`);
  return value;
}

function readMap(bytes, state, context, onEntry) {
  const keys = new Set();
  let entries = 0;
  while (true) {
    const keyLength = readCompactSize(bytes, state, `${context} key length`);
    if (keyLength === 0) return;
    if (keyLength > MAX_KEY_LENGTH) throw new PSBTError(`${context} key is too large`);
    requireAvailable(bytes, state.offset, keyLength, `${context} key`);
    const keyStart = state.offset;
    state.offset += keyLength;
    const key = bytesToHex(bytes.subarray(keyStart, state.offset));
    if (keys.has(key)) throw new PSBTError(`${context} contains a duplicate key`);
    keys.add(key);
    const valueLength = readCompactSize(bytes, state, `${context} value length`);
    if (valueLength > MAX_VALUE_LENGTH) throw new PSBTError(`${context} value is too large`);
    requireAvailable(bytes, state.offset, valueLength, `${context} value`);
    const valueStart = state.offset;
    state.offset += valueLength;
    entries += 1;
    if (entries > MAX_MAP_ENTRIES) throw new PSBTError(`${context} has too many entries`);
    onEntry({ keyStart, keyLength, valueStart, valueLength, type: bytes[keyStart] });
  }
}

function requireSingletonKey(entry, name) {
  if (entry.keyLength !== 1) throw new PSBTError(`${name} must not have key data`);
}

function reversedHex(bytes) {
  const reversed = new Uint8Array(bytes.length);
  for (let index = 0; index < bytes.length; index += 1) reversed[index] = bytes[bytes.length - 1 - index];
  return bytesToHex(reversed).toLowerCase();
}

function writeU32(value) {
  return Uint8Array.of(value & 0xff, (value >>> 8) & 0xff, (value >>> 16) & 0xff, value >>> 24);
}

function writeU64(value) {
  let remaining = BigInt(value);
  const result = new Uint8Array(8);
  for (let index = 0; index < 8; index += 1) {
    result[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return result;
}

function writeCompactSize(value) {
  if (!Number.isSafeInteger(value) || value < 0) throw new PSBTError("compact size is unsafe");
  if (value < 0xfd) return Uint8Array.of(value);
  if (value <= 0xffff) return Uint8Array.of(0xfd, value & 0xff, value >>> 8);
  if (value <= 0xffffffff) return concatBytes(Uint8Array.of(0xfe), writeU32(value));
  return concatBytes(Uint8Array.of(0xff), writeU64(value));
}

function serializeOutput(output) {
  return concatBytes(writeU64(output.valueSats), writeCompactSize(output.script.length), output.script);
}

function parseTransaction(bytes, start, length, context, allowWitness = true) {
  const state = { offset: start };
  const end = start + length;
  const version = readU32(bytes, state, `${context} version`);
  let hasWitness = false;
  if (allowWitness && state.offset + 2 <= end && bytes[state.offset] === 0 && bytes[state.offset + 1] !== 0) {
    hasWitness = true;
    state.offset += 2;
  }
  const inputCount = readCompactSize(bytes, state, `${context} input count`);
  if (inputCount > MAX_IO_COUNT) throw new PSBTError(`${context} has too many inputs`);
  const inputs = [];
  for (let index = 0; index < inputCount; index += 1) {
    requireAvailable(bytes, state.offset, 36, `${context} input outpoint`);
    const hash = bytes.subarray(state.offset, state.offset + 32);
    state.offset += 32;
    const vout = readU32(bytes, state, `${context} input output index`);
    const scriptLength = readCompactSize(bytes, state, `${context} input script length`);
    if (scriptLength > MAX_VALUE_LENGTH) throw new PSBTError(`${context} input script is too large`);
    requireAvailable(bytes, state.offset, scriptLength, `${context} input script`);
    const scriptSig = bytes.subarray(state.offset, state.offset + scriptLength);
    state.offset += scriptLength;
    const sequence = readU32(bytes, state, `${context} input sequence`);
    inputs.push({ hash, txid: reversedHex(hash), vout, scriptSig, sequence });
  }
  const outputCount = readCompactSize(bytes, state, `${context} output count`);
  if (outputCount > MAX_IO_COUNT) throw new PSBTError(`${context} has too many outputs`);
  const outputs = [];
  let totalOutputSats = 0;
  for (let index = 0; index < outputCount; index += 1) {
    const valueSats = readU64Safe(bytes, state, `${context} output value`);
    const scriptLength = readCompactSize(bytes, state, `${context} output script length`);
    if (scriptLength > MAX_VALUE_LENGTH) throw new PSBTError(`${context} output script is too large`);
    requireAvailable(bytes, state.offset, scriptLength, `${context} output script`);
    const script = bytes.subarray(state.offset, state.offset + scriptLength);
    state.offset += scriptLength;
    if (totalOutputSats > Number.MAX_SAFE_INTEGER - valueSats) throw new PSBTError(`${context} total output exceeds JavaScript's safe integer range`);
    totalOutputSats += valueSats;
    outputs.push({ valueSats, script });
  }
  const witnesses = [];
  if (hasWitness) {
    for (let index = 0; index < inputCount; index += 1) witnesses.push(parseWitnessStack(bytes, state, `${context} input ${index} witness`));
  }
  const locktime = readU32(bytes, state, `${context} locktime`);
  if (state.offset !== end) throw new PSBTError(`${context} has trailing data`);
  return { version, locktime, inputCount, outputCount, inputs, outputs, witnesses, hasWitness };
}

function parseUnsignedTransaction(bytes, start, length) {
  const transaction = parseTransaction(bytes, start, length, "unsigned transaction", false);
  if (transaction.inputs.some((input) => input.scriptSig.length !== 0)) {
    throw new PSBTError("unsigned transaction input scripts must be empty");
  }
  return transaction;
}

function parseTxOut(bytes, start, length, context) {
  const state = { offset: start };
  const valueSats = readU64Safe(bytes, state, `${context} value`);
  const scriptLength = readCompactSize(bytes, state, `${context} script length`);
  if (scriptLength > MAX_VALUE_LENGTH) throw new PSBTError(`${context} script is too large`);
  requireAvailable(bytes, state.offset, scriptLength, `${context} script`);
  const script = bytes.subarray(state.offset, state.offset + scriptLength);
  state.offset += scriptLength;
  if (state.offset !== start + length) throw new PSBTError(`${context} has trailing data`);
  return { valueSats, script };
}

function parseWitnessStack(bytes, state, context) {
  const start = state.offset;
  const count = readCompactSize(bytes, state, `${context} item count`);
  if (count > MAX_IO_COUNT) throw new PSBTError(`${context} has too many items`);
  const items = [];
  for (let index = 0; index < count; index += 1) {
    const length = readCompactSize(bytes, state, `${context} item ${index} length`);
    if (length > MAX_VALUE_LENGTH) throw new PSBTError(`${context} item is too large`);
    requireAvailable(bytes, state.offset, length, `${context} item ${index}`);
    items.push(bytes.subarray(state.offset, state.offset + length));
    state.offset += length;
  }
  return { items, encoded: bytes.subarray(start, state.offset) };
}

function parseFinalWitness(bytes, entry) {
  const state = { offset: entry.valueStart };
  const witness = parseWitnessStack(bytes, state, "PSBT final script witness");
  if (state.offset !== entry.valueStart + entry.valueLength) throw new PSBTError("PSBT final script witness has trailing data");
  return witness;
}

function addClassification(target, script, network) {
  Object.assign(target, classifyScript(script, network));
}

function isCompressedPublicKey(key) {
  return key.length === 33 && (key[0] === 0x02 || key[0] === 0x03);
}

function isSecPublicKey(key) {
  return isCompressedPublicKey(key) || (key.length === 65 && key[0] === 0x04);
}

function isTaprootSignatureLength(length) {
  return length === 64 || length === 65;
}

function isStrictDerSignatureWithHashType(signature, requiredHashType = null) {
  if (signature.length < 9 || signature.length > 73) return false;
  const hashType = signature[signature.length - 1];
  const baseHashType = hashType & 0x1f;
  if (baseHashType < 1 || baseHashType > 3 || (hashType & 0x60) !== 0) return false;
  if (requiredHashType !== null && hashType !== requiredHashType) return false;
  const derLength = signature.length - 1;
  if (signature[0] !== 0x30 || signature[1] !== derLength - 2 || signature[2] !== 0x02) return false;
  const rLength = signature[3];
  if (rLength === 0 || 5 + rLength >= derLength || signature[4] & 0x80 || (rLength > 1 && signature[4] === 0 && !(signature[5] & 0x80))) return false;
  const sStart = 4 + rLength;
  if (signature[sStart] !== 0x02) return false;
  const sLength = signature[sStart + 1];
  if (sLength === 0 || sStart + 2 + sLength !== derLength || signature[sStart + 2] & 0x80 || (sLength > 1 && signature[sStart + 2] === 0 && !(signature[sStart + 3] & 0x80))) return false;
  return true;
}

function parseMinimalPositiveScriptNumber(script) {
  if (script.length < 5) return null;
  let data;
  let offset;
  if (script[0] >= 0x51 && script[0] <= 0x60) {
    data = Uint8Array.of(script[0] - 0x50);
    offset = 1;
  } else if (script[0] >= 1 && script[0] <= 5 && script.length >= script[0] + 4) {
    data = script.subarray(1, 1 + script[0]);
    offset = 1 + script[0];
  } else {
    return null;
  }
  if (data[data.length - 1] & 0x80 || (data.length > 1 && (data[data.length - 1] & 0x7f) === 0 && !(data[data.length - 2] & 0x80))) return null;
  let value = 0;
  for (let index = 0; index < data.length; index += 1) value += data[index] * (2 ** (index * 8));
  if (!Number.isSafeInteger(value) || value <= 0 || script.length !== offset + 37 || script[offset] !== 0xb1 || script[offset + 1] !== 0x75 || script[offset + 2] !== 0x21 || !isCompressedPublicKey(script.subarray(offset + 3, offset + 36)) || script[offset + 36] !== 0xac) return null;
  return { locktime: value, publicKey: script.subarray(offset + 3, offset + 36) };
}

function serializeTransaction(transaction, unlocking) {
  const inputParts = transaction.inputs.map((input, index) => {
    const unlock = unlocking[index];
    return concatBytes(input.hash, writeU32(input.vout), writeCompactSize(unlock.scriptSig.length), unlock.scriptSig, writeU32(input.sequence));
  });
  const outputs = transaction.outputs.map(serializeOutput);
  const hasWitness = unlocking.some((unlock) => unlock.witness !== null);
  const base = concatBytes(writeU32(transaction.version), writeCompactSize(transaction.inputs.length), ...inputParts, writeCompactSize(transaction.outputs.length), ...outputs, writeU32(transaction.locktime));
  const rawBytes = hasWitness
    ? concatBytes(writeU32(transaction.version), Uint8Array.of(0, 1), writeCompactSize(transaction.inputs.length), ...inputParts, writeCompactSize(transaction.outputs.length), ...outputs, ...unlocking.map((unlock) => unlock.witness?.encoded ?? Uint8Array.of(0)), writeU32(transaction.locktime))
    : base;
  return { rawBytes, baseBytes: base };
}

function transactionDetails(serialized, source, warning = null) {
  const txid = reversedHex(sha256(sha256(serialized.baseBytes)));
  const wtxid = reversedHex(sha256(sha256(serialized.rawBytes)));
  const baseSize = serialized.baseBytes.length;
  const totalSize = serialized.rawBytes.length;
  const weight = baseSize * 3 + totalSize;
  return {
    source,
    bytes: new Uint8Array(serialized.rawBytes),
    hex: bytesToHex(serialized.rawBytes).toLowerCase(),
    txid,
    wtxid,
    totalSize,
    baseSize,
    weight,
    vsize: Math.ceil(weight / 4),
    signatureVerified: false,
    ...(warning ? { warning } : {}),
  };
}

function previewUnlocking(input, unsignedInput, transaction) {
  if (input.finalized) return { scriptSig: input.finalScriptSig ?? new Uint8Array(), witness: input.finalWitness };
  if (!input.witnessUtxo || !input.witnessScript || input.finalScriptSig || input.finalWitness || input.partialSignatureRecords.length !== 1 || input.sighashType !== 1 || unsignedInput.scriptSig.length !== 0 || unsignedInput.sequence === 0xffffffff) return null;
  const template = parseMinimalPositiveScriptNumber(input.witnessScript);
  if (!template || !isSameBytes(input.partialSignatureRecords[0].publicKey, template.publicKey) || !isStrictDerSignatureWithHashType(input.partialSignatureRecords[0].signature, 1)) return null;
  const expectedScript = concatBytes(Uint8Array.of(0, 32), sha256(input.witnessScript));
  if (!isSameBytes(input.witnessUtxo.script, expectedScript)) return null;
  const isHeight = transaction.locktime < 500000000;
  if (isHeight !== (template.locktime < 500000000) || transaction.locktime < template.locktime) return null;
  const witness = { items: [input.partialSignatureRecords[0].signature, input.witnessScript], encoded: concatBytes(writeCompactSize(2), writeCompactSize(input.partialSignatureRecords[0].signature.length), input.partialSignatureRecords[0].signature, writeCompactSize(input.witnessScript.length), input.witnessScript) };
  return { scriptSig: new Uint8Array(), witness };
}

function makeOutputDetails(output, network) {
  const result = { valueSats: output.valueSats, scriptHex: bytesToHex(output.script) };
  addClassification(result, output.script, network);
  return result;
}

function sumSats(values, context) {
  let total = 0;
  for (const value of values) {
    if (total > Number.MAX_SAFE_INTEGER - value) throw new PSBTError(`${context} exceeds JavaScript's safe integer range`);
    total += value;
  }
  return total;
}

function nonWitnessUtxoOutput(input, prevoutHash, vout) {
  if (!input.nonWitnessUtxo) return null;
  if (!prevoutHash || vout === null || vout >= input.nonWitnessUtxo.outputs.length) {
    throw new PSBTError("PSBT input non-witness UTXO does not contain the referenced output");
  }
  const unlocking = input.nonWitnessUtxo.inputs.map((transactionInput) => ({ scriptSig: transactionInput.scriptSig, witness: null }));
  const baseBytes = serializeTransaction(input.nonWitnessUtxo, unlocking).baseBytes;
  if (!isSameBytes(sha256(sha256(baseBytes)), prevoutHash)) {
    throw new PSBTError("PSBT input non-witness UTXO transaction id does not match the prevout");
  }
  return input.nonWitnessUtxo.outputs[vout];
}

export function inspectPSBT(bytes, { network = "mainnet" } = {}) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError("bytes must be a Uint8Array");
  assertBitcoinNetwork(network);
  if (bytes.length > MAX_PSBT_BYTES) throw new PSBTError("PSBT exceeds the size limit");
  if (!isPsbtBytes(bytes)) throw new PSBTError("PSBT magic bytes are missing");

  const state = { offset: 5 };
  let versionValue = null;
  let unsignedTransaction = null;
  let v2InputCount = null;
  let v2OutputCount = null;
  let v2TransactionVersion = null;
  readMap(bytes, state, "global map", (entry) => {
    if (entry.type === 0x00) {
      requireSingletonKey(entry, "PSBT global unsigned transaction");
      unsignedTransaction = entry;
    } else if (entry.type === 0xfb) {
      requireSingletonKey(entry, "PSBT global version");
      if (entry.valueLength !== 4) throw new PSBTError("PSBT global version must be four bytes");
      versionValue = readU32(bytes, { offset: entry.valueStart }, "PSBT global version");
    } else if (entry.type === 0x02) {
      requireSingletonKey(entry, "PSBT global transaction version");
      if (entry.valueLength !== 4) throw new PSBTError("PSBT global transaction version must be four bytes");
      v2TransactionVersion = readU32(bytes, { offset: entry.valueStart }, "PSBT global transaction version");
    } else if (entry.type === 0x04) {
      requireSingletonKey(entry, "PSBT global input count");
      v2InputCount = readCompactValue(bytes, entry.valueStart, entry.valueLength, "PSBT global input count");
    } else if (entry.type === 0x05) {
      requireSingletonKey(entry, "PSBT global output count");
      v2OutputCount = readCompactValue(bytes, entry.valueStart, entry.valueLength, "PSBT global output count");
    }
  });

  const version = versionValue ?? 0;
  let inputCount;
  let outputCount;
  let unsignedTx = null;
  if (version === 0) {
    if (unsignedTransaction === null) throw new PSBTError("PSBT v0 requires an unsigned transaction");
    unsignedTx = parseUnsignedTransaction(bytes, unsignedTransaction.valueStart, unsignedTransaction.valueLength);
    inputCount = unsignedTx.inputCount;
    outputCount = unsignedTx.outputCount;
  } else if (version === 2) {
    if (unsignedTransaction !== null) throw new PSBTError("PSBT v2 must not include an unsigned transaction");
    if (v2TransactionVersion === null || v2InputCount === null || v2OutputCount === null) throw new PSBTError("PSBT v2 requires global transaction version and input and output counts");
    if (v2InputCount > MAX_IO_COUNT || v2OutputCount > MAX_IO_COUNT) throw new PSBTError("PSBT v2 has too many inputs or outputs");
    inputCount = v2InputCount;
    outputCount = v2OutputCount;
  } else {
    throw new PSBTError(`unsupported PSBT version ${version}`);
  }

  const inputs = [];
  let partialSignatures = 0;
  let finalizedInputs = 0;
  let sighashDeclarations = 0;
  for (let index = 0; index < inputCount; index += 1) {
    const input = { partialSignatures: 0, partialSignatureRecords: [], taprootSignatures: [], signatureRecords: [], finalized: false, sighashType: null, finalScriptSig: null, finalWitness: null, witnessUtxo: null, nonWitnessUtxo: null, witnessScript: null, redeemScript: null, v2PrevoutHash: null, v2Vout: null, v2Sequence: null };
    readMap(bytes, state, `input map ${index}`, (entry) => {
      const value = bytes.subarray(entry.valueStart, entry.valueStart + entry.valueLength);
      if (entry.type === 0x00) {
        requireSingletonKey(entry, "PSBT input non-witness UTXO");
        input.nonWitnessUtxo = parseTransaction(bytes, entry.valueStart, entry.valueLength, "PSBT input non-witness UTXO");
      } else if (entry.type === 0x01) {
        requireSingletonKey(entry, "PSBT input witness UTXO");
        input.witnessUtxo = parseTxOut(bytes, entry.valueStart, entry.valueLength, "PSBT input witness UTXO");
      } else if (entry.type === 0x02) {
        const publicKey = bytes.subarray(entry.keyStart + 1, entry.keyStart + entry.keyLength);
        if (!isSecPublicKey(publicKey)) throw new PSBTError("PSBT input partial signature requires a valid SEC public key");
        if (!isStrictDerSignatureWithHashType(value)) throw new PSBTError("PSBT input partial signature must use strict DER encoding and a valid sighash type");
        input.partialSignatures += 1;
        const record = { type: "ecdsa", publicKey, publicKeyHex: bytesToHex(publicKey), signature: value, signatureHex: bytesToHex(value) };
        input.partialSignatureRecords.push(record);
        input.signatureRecords.push({ type: record.type, publicKeyHex: record.publicKeyHex, signatureHex: record.signatureHex });
      } else if (entry.type === 0x03) {
        requireSingletonKey(entry, "PSBT input sighash type");
        if (entry.valueLength !== 4) throw new PSBTError("PSBT input sighash type must be four bytes");
        input.sighashType = readU32(bytes, { offset: entry.valueStart }, "PSBT input sighash type");
      } else if (entry.type === 0x04) {
        requireSingletonKey(entry, "PSBT input redeem script");
        input.redeemScript = value;
      } else if (entry.type === 0x05) {
        requireSingletonKey(entry, "PSBT input witness script");
        input.witnessScript = value;
      } else if (entry.type === 0x07) {
        requireSingletonKey(entry, "PSBT input final scriptSig");
        input.finalScriptSig = value;
        input.finalized = true;
      } else if (entry.type === 0x08) {
        requireSingletonKey(entry, "PSBT input final script witness");
        input.finalWitness = parseFinalWitness(bytes, entry);
        input.finalized = true;
      } else if (entry.type === 0x0e) {
        requireSingletonKey(entry, "PSBT input previous transaction id");
        if (entry.valueLength !== 32) throw new PSBTError("PSBT input previous transaction id must be 32 bytes");
        input.v2PrevoutHash = value;
      } else if (entry.type === 0x0f) {
        requireSingletonKey(entry, "PSBT input previous output index");
        if (entry.valueLength !== 4) throw new PSBTError("PSBT input previous output index must be four bytes");
        input.v2Vout = readU32(bytes, { offset: entry.valueStart }, "PSBT input previous output index");
      } else if (entry.type === 0x10) {
        requireSingletonKey(entry, "PSBT input sequence");
        if (entry.valueLength !== 4) throw new PSBTError("PSBT input sequence must be four bytes");
        input.v2Sequence = readU32(bytes, { offset: entry.valueStart }, "PSBT input sequence");
      } else if (entry.type === 0x13) {
        requireSingletonKey(entry, "PSBT input taproot key signature");
        if (!isTaprootSignatureLength(entry.valueLength)) throw new PSBTError("PSBT input taproot key signature must be 64 or 65 bytes");
        const record = { type: "taproot-key", signatureHex: bytesToHex(value) };
        input.taprootSignatures.push(record);
        input.signatureRecords.push(record);
      } else if (entry.type === 0x14) {
        if (entry.keyLength !== 65) throw new PSBTError("PSBT input taproot script signature requires x-only public key and leaf hash");
        if (!isTaprootSignatureLength(entry.valueLength)) throw new PSBTError("PSBT input taproot script signature must be 64 or 65 bytes");
        const record = { type: "taproot-script", publicKeyHex: bytesToHex(bytes.subarray(entry.keyStart + 1, entry.keyStart + 33)), leafHashHex: bytesToHex(bytes.subarray(entry.keyStart + 33, entry.keyStart + 65)), signatureHex: bytesToHex(value) };
        input.taprootSignatures.push(record);
        input.signatureRecords.push(record);
      }
    });
    if (version === 2 && (input.v2PrevoutHash === null || input.v2Vout === null)) {
      throw new PSBTError("PSBT v2 input requires previous transaction id and output index");
    }
    partialSignatures += input.partialSignatures;
    if (input.finalized) finalizedInputs += 1;
    if (input.sighashType !== null) sighashDeclarations += 1;
    inputs.push(input);
  }

  const v2Outputs = [];
  for (let index = 0; index < outputCount; index += 1) {
    const output = { valueSats: null, script: null };
    readMap(bytes, state, `output map ${index}`, (entry) => {
      if (entry.type === 0x03) {
        requireSingletonKey(entry, "PSBT output amount");
        if (entry.valueLength !== 8) throw new PSBTError("PSBT output amount must be eight bytes");
        output.valueSats = readU64Safe(bytes, { offset: entry.valueStart }, "PSBT output amount");
      } else if (entry.type === 0x04) {
        requireSingletonKey(entry, "PSBT output script");
        output.script = bytes.subarray(entry.valueStart, entry.valueStart + entry.valueLength);
      }
    });
    if (version === 2 && (output.valueSats === null || output.script === null)) {
      throw new PSBTError("PSBT v2 output requires amount and script");
    }
    v2Outputs.push(output);
  }
  if (state.offset !== bytes.length) throw new PSBTError("PSBT has trailing data");

  for (let index = 0; index < inputs.length; index += 1) {
    const input = inputs[index];
    const prevoutHash = unsignedTx?.inputs[index].hash ?? input.v2PrevoutHash;
    const vout = unsignedTx?.inputs[index].vout ?? input.v2Vout;
    const nonWitnessOutput = nonWitnessUtxoOutput(input, prevoutHash, vout);
    if (input.witnessUtxo && nonWitnessOutput && (input.witnessUtxo.valueSats !== nonWitnessOutput.valueSats || !isSameBytes(input.witnessUtxo.script, nonWitnessOutput.script))) {
      throw new PSBTError("PSBT input witness and non-witness UTXOs do not match");
    }
    input.nonWitnessReferencedOutput = nonWitnessOutput;
  }

  let raw = null;
  if (version === 0 && unsignedTx && finalizedInputs === inputCount && inputCount > 0) {
    const unlocking = inputs.map((input) => ({ scriptSig: input.finalScriptSig ?? new Uint8Array(), witness: input.finalWitness }));
    raw = transactionDetails(serializeTransaction(unsignedTx, unlocking), "finalized-psbt", "Structural finalization does not establish consensus validity. A Bitcoin script engine or node must validate this transaction.");
  } else if (version === 0 && unsignedTx) {
    const unlocking = inputs.map((input, index) => previewUnlocking(input, unsignedTx.inputs[index], unsignedTx));
    if (unlocking.every((entry) => entry !== null)) {
      raw = transactionDetails(serializeTransaction(unsignedTx, unlocking), "cltv-p2wsh-preview", "Signature verification was not performed. A Bitcoin script engine or node must validate this transaction.");
    }
  }

  const transactionInputs = inputs.map((input, index) => {
    const unsignedInput = unsignedTx?.inputs[index];
    const result = input;
    const prevoutHash = unsignedInput?.hash ?? input.v2PrevoutHash;
    result.txid = prevoutHash ? reversedHex(prevoutHash) : null;
    result.vout = unsignedInput?.vout ?? input.v2Vout;
    result.sequence = unsignedInput?.sequence ?? input.v2Sequence;
    result.amountSats = null;
    result.scriptHex = null;
    result.type = null;
    result.scriptType = null;
    result.address = null;
    result.utxoSource = null;
    if (input.witnessUtxo) {
      result.amountSats = input.witnessUtxo.valueSats;
      result.utxoSource = "witness-utxo";
      addClassification(result, input.witnessUtxo.script, network);
    } else if (input.nonWitnessReferencedOutput) {
      const referenced = input.nonWitnessReferencedOutput;
      result.amountSats = referenced.valueSats;
      result.utxoSource = "non-witness-utxo";
      addClassification(result, referenced.script, network);
    }
    result.missingAmount = result.amountSats === null;
    if (input.witnessUtxo) result.witnessUtxo = { valueSats: input.witnessUtxo.valueSats, scriptHex: bytesToHex(input.witnessUtxo.script) };
    if (input.nonWitnessUtxo) result.nonWitnessUtxo = { version: input.nonWitnessUtxo.version, locktime: input.nonWitnessUtxo.locktime, outputCount: input.nonWitnessUtxo.outputCount };
    result.witnessScriptHex = input.witnessScript ? bytesToHex(input.witnessScript) : null;
    result.redeemScriptHex = input.redeemScript ? bytesToHex(input.redeemScript) : null;
    result.finalScriptSigHex = input.finalScriptSig ? bytesToHex(input.finalScriptSig) : null;
    result.finalScriptWitnessHex = input.finalWitness ? bytesToHex(input.finalWitness.encoded) : null;
    result.taprootSignatureCount = input.taprootSignatures.length;
    delete result.nonWitnessReferencedOutput;
    return result;
  });

  const sourceOutputs = unsignedTx ? unsignedTx.outputs : v2Outputs;
  const transactionOutputs = sourceOutputs.map((output) => output.valueSats === null || output.script === null
    ? { valueSats: output.valueSats, scriptHex: output.script ? bytesToHex(output.script) : null, type: null, scriptType: null, address: null }
    : makeOutputDetails(output, network));
  const totalOutputSats = transactionOutputs.every((output) => output.valueSats !== null)
    ? sumSats(transactionOutputs.map((output) => output.valueSats), "transaction total output") : null;
  const allInputAmountsKnown = transactionInputs.every((input) => input.amountSats !== null);
  const totalInputSats = allInputAmountsKnown ? sumSats(transactionInputs.map((input) => input.amountSats), "transaction total input") : null;
  const feeSats = totalInputSats !== null && totalOutputSats !== null && totalInputSats >= totalOutputSats ? totalInputSats - totalOutputSats : null;
  const missingInputAmounts = transactionInputs.flatMap((input, index) => input.missingAmount ? [index] : []);

  let status;
  if (finalizedInputs === inputCount && inputCount > 0) status = "finalized";
  else if (finalizedInputs > 0) status = "partially-finalized";
  else if (partialSignatures > 0 || inputs.some((input) => input.taprootSignatures.length > 0)) status = "signed-unfinalized";
  else status = "unsigned";
  const statusLabel = { unsigned: "Unsigned", "signed-unfinalized": "Signed, unfinalized", "partially-finalized": "Partially finalized", finalized: "Finalized" }[status];

  const signatureRecords = inputs.flatMap((input, inputIndex) => input.signatureRecords.map((record) => ({ inputIndex, ...record })));
  const publicUnsignedTx = unsignedTx && {
    version: unsignedTx.version,
    locktime: unsignedTx.locktime,
    inputCount: unsignedTx.inputCount,
    outputCount: unsignedTx.outputCount,
    inputs: unsignedTx.inputs.map((input) => ({ txid: input.txid, vout: input.vout, sequence: input.sequence })),
    outputs: transactionOutputs,
    totalOutputSats,
  };
  return {
    version,
    network,
    inputCount,
    outputCount,
    partialSignatures,
    signatureRecords,
    finalizedInputs,
    sighashDeclarations,
    inputs,
    unsignedTx: publicUnsignedTx,
    status,
    statusLabel,
    transaction: {
      network,
      inputs: transactionInputs,
      outputs: transactionOutputs,
      totalInputSats,
      totalOutputSats,
      feeSats,
      missingInputAmounts,
      raw,
      ...(version === 2 ? { construction: { transactionVersion: v2TransactionVersion } } : {}),
    },
  };
}
