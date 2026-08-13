import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";

test("vendored jsQR body matches the documented 1.4.0 distribution", async () => {
  const local = await readFile(new URL("../src/vendor/jsqr.js", import.meta.url), "utf8");
  const upstreamBody = local
    .replace(/^\/\*[\s\S]*?\*\/\nlet jsQR;\n/, "")
    .replace("\t\tjsQR = factory();", "\t\troot[\"jsQR\"] = factory();")
    .replace(/\n\n\/\/ ESM export added by bitcoin-airgap-qr\.[\s\S]*$/, "");
  const digest = createHash("sha256").update(upstreamBody).digest("hex");

  assert.equal(digest, "bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859");
});
