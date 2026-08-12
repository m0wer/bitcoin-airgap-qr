import assert from "node:assert/strict";
import test from "node:test";

import { shouldResetCompletedScan } from "../src/scan-session.js";

function completedState(overrides = {}) {
  return {
    complete: true,
    protocol: "Static",
    seenFrames: new Set(["first"]),
    decoder: null,
    ...overrides,
  };
}

test("completed scans reset for a new QR but ignore exact repeats", () => {
  assert.equal(shouldResetCompletedScan(completedState(), "first", "Static"), false);
  assert.equal(shouldResetCompletedScan(completedState(), "second", "Static"), true);
  assert.equal(shouldResetCompletedScan({ ...completedState(), complete: false }, "second", "Static"), false);
});

test("completed UR scans ignore new fountain frames from the same message", () => {
  const decoder = { isPartOfCurrentMessage: (frame) => frame === "same-message-frame" };
  const state = completedState({ protocol: "UR2 psbt", decoder });

  assert.equal(shouldResetCompletedScan(state, "same-message-frame", "UR2 psbt"), false);
  assert.equal(shouldResetCompletedScan(state, "new-message-frame", "UR2 psbt"), true);
  assert.equal(shouldResetCompletedScan(state, "static-payload", "Static"), true);
});
