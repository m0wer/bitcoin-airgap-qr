import assert from "node:assert/strict";
import test from "node:test";

import { classifyScript } from "../src/bitcoin/address.js";
import { hexToBytes } from "../src/lib/bytes.js";

test("classifies standard outputs using Base58Check, BIP173, and BIP350 vectors", () => {
  assert.deepEqual(classifyScript(hexToBytes("76a914751e76e8199196d454941c45d1b3a323f1433bd688ac")), {
    type: "p2pkh", scriptType: "p2pkh", scriptHex: "76A914751E76E8199196D454941C45D1B3A323F1433BD688AC", address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
  });
  assert.equal(classifyScript(hexToBytes("0014751e76e8199196d454941c45d1b3a323f1433bd6")).address, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
  assert.equal(classifyScript(hexToBytes("0014751e76e8199196d454941c45d1b3a323f1433bd6"), "testnet").address, "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx");
  assert.equal(classifyScript(hexToBytes("512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")).address, "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0");
  assert.deepEqual(classifyScript(hexToBytes("0002aabb")), {
    type: "witness-v0-invalid", scriptType: "witness-v0-invalid", scriptHex: "0002AABB", address: null,
  });
  assert.equal(classifyScript(hexToBytes("6a01ff")).address, null);
  assert.equal(classifyScript(hexToBytes("6a01ff")).type, "op_return");
  assert.throws(() => classifyScript(hexToBytes("51"), "toString"), /unsupported Bitcoin network/);
});
