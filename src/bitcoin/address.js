import { bytesToHex, concatBytes } from "../lib/bytes.js";
import { sha256 } from "../ur2/crypto.js";

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const NETWORKS = {
  mainnet: { p2pkh: 0x00, p2sh: 0x05, hrp: "bc" },
  testnet: { p2pkh: 0x6f, p2sh: 0xc4, hrp: "tb" },
  signet: { p2pkh: 0x6f, p2sh: 0xc4, hrp: "tb" },
  regtest: { p2pkh: 0x6f, p2sh: 0xc4, hrp: "bcrt" },
};

function equalBytes(left, right) {
  if (left.length !== right.length) return false;
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) return false;
  }
  return true;
}

function base58Check(version, payload) {
  const body = concatBytes(Uint8Array.of(version), payload);
  const checksum = sha256(sha256(body)).subarray(0, 4);
  const data = concatBytes(body, checksum);
  let value = 0n;
  for (const byte of data) value = (value << 8n) | BigInt(byte);
  let result = "";
  while (value > 0n) {
    result = BASE58_ALPHABET[Number(value % 58n)] + result;
    value /= 58n;
  }
  for (const byte of data) {
    if (byte !== 0) break;
    result = `1${result}`;
  }
  return result || "1";
}

function bech32Polymod(values) {
  const generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let checksum = 1;
  for (const value of values) {
    const top = checksum >>> 25;
    checksum = ((checksum & 0x1ffffff) << 5) ^ value;
    for (let index = 0; index < generators.length; index += 1) {
      if ((top >>> index) & 1) checksum ^= generators[index];
    }
  }
  return checksum >>> 0;
}

function bech32HrpExpand(hrp) {
  return [...hrp].map((character) => character.charCodeAt(0) >>> 5)
    .concat([0], [...hrp].map((character) => character.charCodeAt(0) & 31));
}

function convertBits(bytes) {
  const result = [];
  let accumulator = 0;
  let bits = 0;
  for (const byte of bytes) {
    accumulator = (accumulator << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      result.push((accumulator >>> bits) & 31);
    }
  }
  if (bits > 0) result.push((accumulator << (5 - bits)) & 31);
  return result;
}

function segwitAddress(hrp, version, program) {
  const data = [version, ...convertBits(program)];
  const constant = version === 0 ? 1 : 0x2bc830a3;
  const values = [...bech32HrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0];
  let polymod = (bech32Polymod(values) ^ constant) >>> 0;
  const checksum = new Array(6);
  for (let index = 5; index >= 0; index -= 1) {
    checksum[index] = polymod & 31;
    polymod >>>= 5;
  }
  const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
  return `${hrp}1${data.concat(checksum).map((value) => charset[value]).join("")}`;
}

export function assertBitcoinNetwork(network) {
  if (!Object.prototype.hasOwnProperty.call(NETWORKS, network)) throw new TypeError(`unsupported Bitcoin network: ${network}`);
  return NETWORKS[network];
}

export function classifyScript(script, network = "mainnet") {
  if (!(script instanceof Uint8Array)) throw new TypeError("script must be a Uint8Array");
  const parameters = assertBitcoinNetwork(network);
  const scriptHex = bytesToHex(script);
  const result = (type, address = null) => ({ type, scriptType: type, scriptHex, address });

  if (script.length === 25 && script[0] === 0x76 && script[1] === 0xa9 && script[2] === 0x14 && script[23] === 0x88 && script[24] === 0xac) {
    return result("p2pkh", base58Check(parameters.p2pkh, script.subarray(3, 23)));
  }
  if (script.length === 23 && script[0] === 0xa9 && script[1] === 0x14 && script[22] === 0x87) {
    return result("p2sh", base58Check(parameters.p2sh, script.subarray(2, 22)));
  }
  if (script.length >= 4 && script.length <= 42 && (script[0] === 0 || (script[0] >= 0x51 && script[0] <= 0x60))) {
    const version = script[0] === 0 ? 0 : script[0] - 0x50;
    const length = script[1];
    if (length >= 2 && length <= 40 && length === script.length - 2) {
      const program = script.subarray(2);
      if (version === 0 && length !== 20 && length !== 32) return result("witness-v0-invalid");
      const type = version === 0 && length === 20 ? "p2wpkh"
        : version === 0 && length === 32 ? "p2wsh"
          : version === 1 && length === 32 ? "p2tr" : `witness-v${version}`;
      return result(type, segwitAddress(parameters.hrp, version, program));
    }
  }
  if (script.length > 0 && script[0] === 0x6a) return result("op_return");
  return result("unknown");
}

export function isSameBytes(left, right) {
  return equalBytes(left, right);
}
