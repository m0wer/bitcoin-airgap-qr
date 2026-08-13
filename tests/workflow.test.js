import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const workflowUrl = new URL("../.github/workflows/pages.yml", import.meta.url);

test("deployment actions are pinned to immutable commit hashes", async () => {
  const workflow = await readFile(workflowUrl, "utf8");
  const references = [...workflow.matchAll(/^\s*uses:\s*([^\s#]+)/gm)].map((match) => match[1]);

  assert.ok(references.length > 0);
  for (const reference of references) {
    assert.match(reference, /^[^@\s]+@[0-9a-f]{40}$/);
  }
});

test("deployment publishes and attests a SHA-256 manifest", async () => {
  const workflow = await readFile(workflowUrl, "utf8");

  assert.match(workflow, /^\s*attestations:\s*write\s*$/m);
  assert.match(workflow, /find \. -type f ! -name SHA256SUMS[^\n]+sha256sum > SHA256SUMS/);
  assert.match(workflow, /uses: actions\/attest@[0-9a-f]{40}[^\n]*\n\s*with:\n\s*subject-path: .*pages-artifact\/SHA256SUMS/);
  assert.match(workflow, /uses: actions\/upload-pages-artifact@[0-9a-f]{40}[^\n]*\n\s*with:\n\s*path: .*pages-artifact/);
});
