import assert from "node:assert/strict";
import test from "node:test";

import { base64ToBytes, concatBytes, hexToBytes } from "../src/lib/bytes.js";
import { inspectPSBT, PSBTError } from "../src/bitcoin/psbt.js";
import { sha256 } from "../src/ur2/crypto.js";

const SIGNED_BOND_PSBT = "cHNidP8BAFICAAAAARERERERERERERERERERERERERERERERERERERERERERAAAAAAD+////ATCGAQAAAAAAFgAUwM681sPTyox13F7GLr5VMw75EOIA4QteAAEBK6CGAQAAAAAAIgAgve6VFTWfyd+RIxhSO0zSLxwLVBAjLclDvnP59PB+Oa0iAgKhsJ+TBzxj8gUIZECJgUHAw8bST2mhjbYIIkvPFD+gEUcwRAIgR4YUuVXoUO8ZHk/1lj2OPsl3vxqcU6G2g0i50KAVCJsCIATbp4zgWpO/rOAf4ZupntGDEfbmR/s7aNg6EGwKe/kUAQEDBAEAAAABBSoEAOELXrF1IQKhsJ+TBzxj8gUIZECJgUHAw8bST2mhjbYIIkvPFD+gEawAAA==";

function compactSize(value) {
  return Uint8Array.of(value);
}

function u32(value) {
  return Uint8Array.of(value & 0xff, (value >>> 8) & 0xff, (value >>> 16) & 0xff, value >>> 24);
}

function u64(value) {
  return concatBytes(u32(value), new Uint8Array(4));
}

function map(entries) {
  return concatBytes(...entries.map(([key, value]) => concatBytes(compactSize(key.length), key, compactSize(value.length), value)), Uint8Array.of(0));
}

function transaction(inputs, outputs) {
  return concatBytes(
    u32(2),
    compactSize(inputs.length),
    ...inputs.map((input) => concatBytes(input.hash, u32(input.vout), compactSize(input.script.length), input.script, u32(input.sequence ?? 0xffffffff))),
    compactSize(outputs.length),
    ...outputs.map((output) => concatBytes(u64(output.valueSats), compactSize(output.script.length), output.script)),
    u32(0),
  );
}

function v0Psbt(unsignedTransaction, inputMaps, outputCount = 1) {
  return concatBytes(
    hexToBytes("70736274ff"),
    map([[Uint8Array.of(0), unsignedTransaction]]),
    ...inputMaps.map((entries) => map(entries)),
    ...Array.from({ length: outputCount }, () => map([])),
  );
}

function transactionHash(transactionBytes) {
  return sha256(sha256(transactionBytes));
}
const UNSIGNED_PSBT = "cHNidP8BAFICAAAAAREREREREREREREREREREREREREREREREREREREREREAAAAAAP7///8BMIYBAAAAAAAWABTAzrzWw9PKjHXcXsYuvlUzDvkQ4gAAAA==";

test("inspects unsigned and signed fidelity-bond PSBTs without mutation", () => {
const unsigned = base64ToBytes("cHNidP8BAFICAAAAARERERERERERERERERERERERERERERERERERERERERERAAAAAAD+////ATCGAQAAAAAAFgAUwM681sPTyox13F7GLr5VMw75EOIA4QteAAAA");
  const signed = base64ToBytes(SIGNED_BOND_PSBT);
  const before = new Uint8Array(signed);
  const unsignedSummary = inspectPSBT(unsigned);
  const signedSummary = inspectPSBT(signed);

  assert.equal(unsignedSummary.version, 0);
  assert.equal(unsignedSummary.inputCount, 1);
  assert.equal(unsignedSummary.outputCount, 1);
  assert.equal(unsignedSummary.partialSignatures, 0);
  assert.equal(signedSummary.partialSignatures, 1);
  assert.equal(signedSummary.inputs[0].partialSignatures, 1);
  assert.equal(signedSummary.signatureRecords.length, 1);
  assert.equal(signedSummary.inputs[0].signatureRecords[0].type, "ecdsa");
  assert.equal(signedSummary.unsignedTx.version, 2);
  assert.equal(signedSummary.unsignedTx.locktime, 1577836800);
  assert.equal(signedSummary.unsignedTx.outputs[0].valueSats, 99888);
  assert.equal(signedSummary.unsignedTx.totalOutputSats, 99888);
  assert.equal(unsignedSummary.status, "unsigned");
  assert.equal(unsignedSummary.transaction.raw, null);
  assert.equal(signedSummary.status, "signed-unfinalized");
  assert.equal(signedSummary.transaction.totalInputSats, 100000);
  assert.equal(signedSummary.transaction.feeSats, 112);
  assert.equal(signedSummary.transaction.inputs[0].type, "p2wsh");
  assert.equal(signedSummary.transaction.outputs[0].type, "p2wpkh");
  assert.equal(signedSummary.transaction.raw.source, "cltv-p2wsh-preview");
  assert.equal(signedSummary.transaction.raw.hex, "0200000000010111111111111111111111111111111111111111111111111111111111111111110000000000feffffff013086010000000000160014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2024730440220478614b955e850ef191e4ff5963d8e3ec977bf1a9c53a1b68348b9d0a015089b022004dba78ce05a93bface01fe19ba99ed18311f6e647fb3b68d83a106c0a7bf914012a0400e10b5eb1752102a1b09f93073c63f205086440898141c0c3c6d24f69a18db608224bcf143fa011ac00e10b5e");
  assert.deepEqual({ totalSize: signedSummary.transaction.raw.totalSize, baseSize: signedSummary.transaction.raw.baseSize, weight: signedSummary.transaction.raw.weight, vsize: signedSummary.transaction.raw.vsize }, { totalSize: 200, baseSize: 82, weight: 446, vsize: 112 });
  assert.deepEqual(signed, before);
});

test("rejects malformed compact sizes, maps, duplicate keys, and missing magic", () => {
  assert.throws(() => inspectPSBT(new Uint8Array([0x70, 0x73, 0x62, 0x74, 0xff, 0xfd, 1, 0])), PSBTError);
  assert.throws(() => inspectPSBT(hexToBytes("70736274FF0101000000")), PSBTError);
  const duplicateGlobal = concatBytes(
    hexToBytes("70736274FF0100"),
    new Uint8Array([0]),
    hexToBytes("0100"),
    new Uint8Array([0]),
    new Uint8Array([0]),
  );
  assert.throws(() => inspectPSBT(duplicateGlobal), /duplicate key/);
  const signedWithoutMaps = base64ToBytes(SIGNED_BOND_PSBT).subarray(0, -2);
  const malformedFinalWitness = concatBytes(signedWithoutMaps, hexToBytes("0108020101"), new Uint8Array([0, 0]));
  assert.throws(() => inspectPSBT(malformedFinalWitness), /final script witness/);
  const malformedPartialSignature = concatBytes(signedWithoutMaps, hexToBytes("0202020100"), new Uint8Array([0, 0]));
  assert.throws(() => inspectPSBT(malformedPartialSignature), /partial signature requires a valid SEC public key/);
});

test("validates unsigned scripts, generic SEC partial keys, and known UTXOs", () => {
  const output = { valueSats: 50, script: Uint8Array.of(0x51) };
  const funding = transaction([{ hash: new Uint8Array(32), vout: 0, script: new Uint8Array() }], [output]);
  const fundingHash = transactionHash(funding);
  const unsigned = transaction([{ hash: fundingHash, vout: 0, script: new Uint8Array() }], [output]);
  const nonWitness = [[Uint8Array.of(0), funding]];
  const summary = inspectPSBT(v0Psbt(unsigned, [nonWitness]));
  assert.equal(summary.transaction.totalInputSats, 50);
  assert.equal(summary.transaction.feeSats, 0);

  const incorrectHash = transaction([{ hash: new Uint8Array(32), vout: 0, script: new Uint8Array() }], [output]);
  assert.throws(() => inspectPSBT(v0Psbt(incorrectHash, [nonWitness])), /transaction id does not match/);
  const outOfRange = transaction([{ hash: fundingHash, vout: 1, script: new Uint8Array() }], [output]);
  assert.throws(() => inspectPSBT(v0Psbt(outOfRange, [nonWitness])), /does not contain the referenced output/);

  const nonemptyScript = transaction([{ hash: fundingHash, vout: 0, script: Uint8Array.of(0x51) }], [output]);
  assert.throws(() => inspectPSBT(v0Psbt(nonemptyScript, [[]])), /input scripts must be empty/);

  const uncompressedKey = concatBytes(Uint8Array.of(0x02, 0x04), new Uint8Array(64));
  const strictDerSignature = hexToBytes("300602010102010101");
  const uncompressed = inspectPSBT(v0Psbt(unsigned, [[[uncompressedKey, strictDerSignature]]]));
  assert.equal(uncompressed.partialSignatures, 1);
  assert.equal(uncompressed.inputs[0].partialSignatureRecords[0].publicKeyHex.length, 130);
  const malformedKey = concatBytes(Uint8Array.of(0x02, 0x05), new Uint8Array(64));
  assert.throws(() => inspectPSBT(v0Psbt(unsigned, [[[malformedKey, strictDerSignature]]])), /valid SEC public key/);
  assert.throws(() => inspectPSBT(v0Psbt(unsigned, [[[uncompressedKey, Uint8Array.of(1)]]])), /strict DER encoding/);
});

test("reports original missing-input indexes and enforces v2 construction metadata", () => {
  const output = { valueSats: 1, script: Uint8Array.of(0x51) };
  const funding = transaction([{ hash: new Uint8Array(32), vout: 0, script: new Uint8Array() }], [output]);
  const unsigned = transaction([
    { hash: transactionHash(funding), vout: 0, script: new Uint8Array() },
    { hash: new Uint8Array(32), vout: 1, script: new Uint8Array() },
  ], [output]);
  assert.deepEqual(inspectPSBT(v0Psbt(unsigned, [[[Uint8Array.of(0), funding]], []])).transaction.missingInputAmounts, [1]);

  const v2Global = [
    [Uint8Array.of(0xfb), u32(2)],
    [Uint8Array.of(0x02), u32(2)],
    [Uint8Array.of(0x04), Uint8Array.of(1)],
    [Uint8Array.of(0x05), Uint8Array.of(1)],
  ];
  const v2Input = [[Uint8Array.of(0x0e), new Uint8Array(32)], [Uint8Array.of(0x0f), u32(0)]];
  const v2Output = [[Uint8Array.of(0x03), u64(1)], [Uint8Array.of(0x04), Uint8Array.of(0x51)]];
  const v2 = concatBytes(hexToBytes("70736274ff"), map(v2Global), map(v2Input), map(v2Output));
  assert.equal(inspectPSBT(v2).transaction.raw, null);
  const missingVersion = concatBytes(hexToBytes("70736274ff"), map(v2Global.filter(([key]) => key[0] !== 0x02)), map(v2Input), map(v2Output));
  assert.throws(() => inspectPSBT(missingVersion), /requires global transaction version/);
  const missingPrevout = concatBytes(hexToBytes("70736274ff"), map(v2Global), map([[Uint8Array.of(0x0f), u32(0)]]), map(v2Output));
  assert.throws(() => inspectPSBT(missingPrevout), /input requires previous transaction id/);
  const missingOutputScript = concatBytes(hexToBytes("70736274ff"), map(v2Global), map(v2Input), map([[Uint8Array.of(0x03), u64(1)]]));
  assert.throws(() => inspectPSBT(missingOutputScript), /output requires amount and script/);
});

test("extracts structurally finalized scriptSig and witness transactions", () => {
  const output = { valueSats: 49, script: Uint8Array.of(0x51) };
  const unsigned = transaction([{ hash: new Uint8Array(32), vout: 0, script: new Uint8Array() }], [output]);

  const witnessFinal = inspectPSBT(v0Psbt(unsigned, [[
    [Uint8Array.of(0x08), hexToBytes("010151")],
  ]]));
  assert.equal(witnessFinal.status, "finalized");
  assert.equal(witnessFinal.finalizedInputs, 1);
  assert.equal(witnessFinal.transaction.raw.source, "finalized-psbt");
  assert.equal(witnessFinal.transaction.raw.totalSize, 66);
  assert.equal(witnessFinal.transaction.raw.baseSize, 61);
  assert.equal(witnessFinal.transaction.raw.weight, 249);
  assert.equal(witnessFinal.transaction.raw.vsize, 63);
  assert.notEqual(witnessFinal.transaction.raw.txid, witnessFinal.transaction.raw.wtxid);

  const scriptSigFinal = inspectPSBT(v0Psbt(unsigned, [[
    [Uint8Array.of(0x07), Uint8Array.of(0x51)],
  ]]));
  assert.equal(scriptSigFinal.status, "finalized");
  assert.equal(scriptSigFinal.transaction.raw.source, "finalized-psbt");
  assert.equal(scriptSigFinal.transaction.raw.totalSize, 62);
  assert.equal(scriptSigFinal.transaction.raw.baseSize, 62);
  assert.equal(scriptSigFinal.transaction.raw.txid, scriptSigFinal.transaction.raw.wtxid);
});
