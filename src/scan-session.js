export function shouldResetCompletedScan(state, text, protocol) {
  if (!state.complete || state.seenFrames.has(text)) return false;
  if (state.protocol?.startsWith("UR2") && protocol.startsWith("UR2") && state.decoder?.isPartOfCurrentMessage(text)) {
    return false;
  }
  return true;
}
