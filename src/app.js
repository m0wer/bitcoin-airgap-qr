import { parseStatic, renderStatic, isPsbtBytes } from "./formats/static.js";
import { encodeBBQR, BBQRDecoder } from "./formats/bbqr.js";
import { UR2Encoder, UR2Decoder } from "./formats/ur2.js";
import { inspectPSBT } from "./bitcoin/psbt.js";
import { bytesToBase64 } from "./lib/bytes.js";
import { renderQr, CameraQrScanner, decodeQrImage } from "./qr/index.js";
import { shouldResetCompletedScan } from "./scan-session.js";
import { assertFileSize, MAX_BINARY_FILE_BYTES } from "./intake-limits.js";

const $ = (id) => document.getElementById(id);
const displayNetwork = $("display-network");
const render = {
  input: $("render-input"), file: $("render-file"), status: $("render-input-status"),
  clear: $("render-clear"), generate: $("render-generate"), canvas: $("render-canvas"),
  formatButtons: [...document.querySelectorAll("[data-render-format]")], staticOptions: $("static-options"),
  urOptions: $("ur2-options"), bbqrOptions: $("bbqr-options"), staticEncoding: $("static-encoding"),
  urType: $("ur2-type"), urFragment: $("ur2-fragment"), bbqrEncoding: $("bbqr-encoding"), bbqrSize: $("bbqr-size"),
  meta: $("render-qr-meta"), previous: $("frame-previous"), play: $("frame-play"), next: $("frame-next"),
  interval: $("frame-interval"), count: $("frame-count"), copy: $("frame-copy"),
  downloadBase64: $("render-download-base64"), downloadBinary: $("render-download-binary"), summary: $("render-summary"),
};
const scan = {
  video: $("camera-video"), overlay: $("scan-overlay"), cameraSelect: $("camera-select"), start: $("camera-start"),
  stop: $("camera-stop"), image: $("scan-image"), backend: $("scanner-backend"), reset: $("scan-reset"),
  protocol: $("scan-protocol"), last: $("scan-last-frame"), progress: $("scan-progress"), progressLabel: $("scan-progress-label"),
  result: $("scan-result"), copy: $("scan-copy"), downloadBase64: $("scan-download-base64"), downloadBinary: $("scan-download-binary"),
};

let renderState = { format: "static", bytes: null, sourceFormat: null, frames: [], index: 0, timer: null };
let scanState = { protocol: null, decoder: null, bytes: null, text: null, session: 0, queue: Promise.resolve(), complete: false, seenFrames: new Set() };
let cameraScanner = null;
let cameraStarting = false;

function message(target, text, kind = "") {
  target.textContent = text;
  target.dataset.state = kind;
}

function erase(bytes) {
  if (bytes instanceof Uint8Array) bytes.fill(0);
}

function formatSats(value) {
  return value === null || value === undefined ? "Unknown" : `${value.toLocaleString("en-US")} sats`;
}

function formatLocktime(value) {
  if (value === null || value === undefined || value === "Unknown") return "Unknown";
  if (value < 500000000) return `${value} (block height)`;
  const date = new Date(value * 1000);
  return Number.isNaN(date.valueOf()) ? String(value) : `${value} (${date.toISOString()})`;
}

function pluralize(value, singular, plural = `${singular}s`) {
  return `${value} ${value === 1 ? singular : plural}`;
}

function scriptByteLength(scriptHex) {
  return scriptHex === null || scriptHex === undefined ? "Unknown" : pluralize(scriptHex.length / 2, "byte");
}

function scriptType(item) {
  const type = item.scriptType ?? item.type;
  if (!type) return "Unknown";
  if (type === "op_return") return "OP_RETURN";
  if (type.startsWith("p2")) return type.toUpperCase();
  if (type.startsWith("witness-v")) return `Witness v${type.slice("witness-v".length)}`;
  return type;
}

function addressOrScript(item) {
  return item.address ?? (item.scriptHex ? `script ${item.scriptHex}` : "Script unavailable");
}

function appendMetricGrid(parent, fields, className = "summary-grid") {
  const grid = document.createElement("dl");
  grid.className = className;
  for (const [label, value] of fields) {
    const cell = document.createElement("div");
    const term = document.createElement("dt");
    const description = document.createElement("dd");
    term.textContent = label;
    description.textContent = String(value);
    cell.append(term, description);
    grid.append(cell);
  }
  parent.append(grid);
  return grid;
}

function appendField(fields, label, value, { wide = false, monospace = false } = {}) {
  const field = document.createElement("div");
  field.className = `transaction-field${wide ? " wide" : ""}`;
  const labelElement = document.createElement("span");
  labelElement.className = "field-label";
  labelElement.textContent = label;
  const valueElement = document.createElement("span");
  valueElement.className = `transaction-value${monospace ? " monospace" : ""}`;
  valueElement.textContent = value;
  field.append(labelElement, valueElement);
  fields.append(field);
}

function appendScripts(row, input, { includeUnlocking = false } = {}) {
  const scripts = [
    ["Locking script", input.scriptHex],
    ["Witness script", input.witnessScriptHex],
    ["Redeem script", input.redeemScriptHex],
  ];
  if (includeUnlocking) scripts.push(["Final scriptSig", input.finalScriptSigHex], ["Final witness", input.finalScriptWitnessHex]);
  const presentScripts = scripts.filter(([, hex]) => hex);
  if (!presentScripts.length) return;
  const details = document.createElement("details");
  details.className = "script-details";
  const summary = document.createElement("summary");
  summary.textContent = "Scripts (hex)";
  const list = document.createElement("div");
  list.className = "script-list";
  for (const [label, hex] of presentScripts) {
    const item = document.createElement("div");
    const name = document.createElement("span");
    name.className = "field-label";
    name.textContent = `${label} (${scriptByteLength(hex)})`;
    const code = document.createElement("code");
    code.textContent = hex;
    item.append(name, code);
    list.append(item);
  }
  details.append(summary, list);
  row.append(details);
}

function inputSignatureState(input) {
  const records = [];
  if (input.partialSignatures) records.push(pluralize(input.partialSignatures, "ECDSA partial signature"));
  if (input.taprootSignatureCount) records.push(pluralize(input.taprootSignatureCount, "Taproot signature record"));
  if (!records.length) records.push("No signature records");
  records.push(input.finalized ? "finalized" : "not finalized");
  return records.join(", ");
}

function appendInputRow(parent, input, index) {
  const row = document.createElement("article");
  row.className = "transaction-row";
  const heading = document.createElement("h4");
  heading.textContent = `Input ${index + 1}`;
  const fields = document.createElement("div");
  fields.className = "transaction-fields";
  const outpoint = input.txid !== null && input.vout !== null ? `${input.txid}:${input.vout}` : "Unknown outpoint";
  appendField(fields, "Outpoint", outpoint, { wide: true, monospace: true });
  appendField(fields, "UTXO address / script", addressOrScript(input), { wide: true, monospace: true });
  appendField(fields, "Amount", formatSats(input.amountSats));
  appendField(fields, "Script", `${scriptType(input)} (${scriptByteLength(input.scriptHex)})`);
  const sequence = input.sequence === null || input.sequence === undefined
    ? "Unknown"
    : `${input.sequence.toLocaleString("en-US")} (0x${input.sequence.toString(16).padStart(8, "0")})`;
  appendField(fields, "Sequence", sequence, { monospace: true });
  appendField(fields, "Signatures / finalization", inputSignatureState(input));
  if (input.witnessScriptHex) appendField(fields, "Witness script", scriptByteLength(input.witnessScriptHex));
  if (input.redeemScriptHex) appendField(fields, "Redeem script", scriptByteLength(input.redeemScriptHex));
  row.append(heading, fields);
  appendScripts(row, input, { includeUnlocking: true });
  parent.append(row);
}

function appendOutputRow(parent, output, index) {
  const row = document.createElement("article");
  row.className = "transaction-row";
  const heading = document.createElement("h4");
  heading.textContent = `Output ${index + 1}`;
  const fields = document.createElement("div");
  fields.className = "transaction-fields";
  appendField(fields, "Address / script", addressOrScript(output), { wide: true, monospace: true });
  appendField(fields, "Amount", formatSats(output.valueSats));
  appendField(fields, "Script", `${scriptType(output)} (${scriptByteLength(output.scriptHex)})`);
  row.append(heading, fields);
  appendScripts(row, output);
  parent.append(row);
}

function appendRawTransaction(parent, raw) {
  const section = document.createElement("section");
  section.className = "summary-section raw-transaction";
  const heading = document.createElement("h3");
  heading.textContent = "Raw transaction (node validation required)";
  const source = raw.source === "cltv-p2wsh-preview"
    ? "Locally assembled one-key CLTV P2WSH witness preview"
    : "Structurally finalized PSBT serialization";
  const note = document.createElement("p");
  note.className = "raw-note";
  note.textContent = raw.source === "cltv-p2wsh-preview"
    ? "This PSBT still contains a partial signature and is not finalized. The exact recognized one-key CLTV P2WSH witness was assembled locally for raw preview. The browser did not verify the signature; a Bitcoin node or script engine must validate it."
    : "This PSBT is structurally finalized, not consensus or policy verified. A Bitcoin node or script engine must validate it.";
  section.append(heading, note);
  appendMetricGrid(section, [
    ["Source", source], ["Transaction ID", raw.txid], ["Witness transaction ID", raw.wtxid],
    ["Total bytes", raw.totalSize], ["Base bytes", raw.baseSize], ["Weight", raw.weight], ["Virtual size", `${raw.vsize} vbytes`],
  ], "summary-grid raw-meta");
  const hex = document.createElement("textarea");
  hex.className = "raw-hex";
  hex.readOnly = true;
  hex.wrap = "off";
  hex.setAttribute("aria-label", "Raw transaction hex");
  hex.value = raw.hex;
  const commands = document.createElement("div");
  commands.className = "command-row";
  const copy = document.createElement("button");
  copy.type = "button";
  copy.textContent = "Copy transaction hex";
  const downloadButton = document.createElement("button");
  downloadButton.type = "button";
  downloadButton.textContent = "Download .hex";
  const status = document.createElement("span");
  status.className = "status";
  status.setAttribute("aria-live", "polite");
  copy.addEventListener("click", () => copyText(raw.hex, status));
  downloadButton.addEventListener("click", () => download(new TextEncoder().encode(raw.hex), "transaction.hex", "text/plain"));
  commands.append(copy, downloadButton, status);
  section.append(hex, commands);
  parent.append(section);
}

function buildSummary(container, bytes) {
  let details;
  try {
    details = inspectPSBT(bytes, { network: displayNetwork.value });
  } catch (error) {
    container.className = "empty";
    container.textContent = `PSBT inspection error: ${error.message}`;
    return null;
  }
  container.className = "";
  const status = document.createElement("div");
  status.className = "transaction-status";
  status.dataset.status = details.status;
  status.setAttribute("role", "status");
  const statusHeading = document.createElement("strong");
  statusHeading.textContent = details.statusLabel;
  const statusDescription = document.createElement("span");
  statusDescription.textContent = {
    unsigned: "No signature or final unlocking records are present.",
    "signed-unfinalized": "Signature records are present, but the PSBT inputs do not contain final unlocking data.",
    "partially-finalized": "Some inputs contain final unlocking data; at least one input still requires finalization.",
    finalized: "Every input contains final unlocking data. Consensus and policy validity have not been verified.",
  }[details.status];
  status.append(statusHeading, statusDescription);
  const transaction = details.transaction;
  const txVersion = details.unsignedTx?.version ?? transaction.construction?.transactionVersion ?? "Unknown";
  const locktime = formatLocktime(details.unsignedTx?.locktime ?? "Unknown");
  const ecdsaDetail = pluralize(details.partialSignatures, "ECDSA partial signature");
  const signatureDetail = `${pluralize(details.signatureRecords.length, "record")} (${ecdsaDetail})`;
  const missingInputs = transaction.missingInputAmounts.map((index) => `Input ${index + 1}`);
  const totalInput = transaction.totalInputSats === null
    ? `Unknown (${missingInputs.join(", ") || "input amount unavailable"})`
    : formatSats(transaction.totalInputSats);
  const fee = transaction.feeSats === null
    ? transaction.missingInputAmounts.length ? `Unknown (${missingInputs.join(", ")} amount unavailable)` : "Unknown"
    : formatSats(transaction.feeSats);
  const feeRate = transaction.feeSats !== null && transaction.raw
    ? `${(transaction.feeSats / transaction.raw.vsize).toLocaleString("en-US", { maximumFractionDigits: 2 })} sat/vB`
    : "Unknown until exact virtual size is available";
  const fields = [
    ["PSBT version", details.version], ["Transaction version", txVersion], ["Status", details.statusLabel], ["Inputs", details.inputCount], ["Outputs", details.outputCount],
    ["Signature records", signatureDetail], ["Finalized inputs", `${details.finalizedInputs} / ${details.inputCount}`], ["Locktime", locktime],
    ["Total input", totalInput], ["Total output", formatSats(transaction.totalOutputSats)], ["Fee", fee], ["Fee rate", feeRate],
  ];
  const fragment = document.createDocumentFragment();
  fragment.append(status);
  appendMetricGrid(fragment, fields);
  const flow = document.createElement("section");
  flow.className = "transaction-flow";
  const inputGroup = document.createElement("section");
  inputGroup.className = "flow-group";
  const inputHeading = document.createElement("h3");
  inputHeading.className = "section-heading";
  inputHeading.textContent = "Inputs";
  inputGroup.append(inputHeading);
  transaction.inputs.forEach((input, index) => appendInputRow(inputGroup, input, index));
  const connector = document.createElement("div");
  connector.className = "flow-connector";
  connector.setAttribute("aria-hidden", "true");
  const outputGroup = document.createElement("section");
  outputGroup.className = "flow-group";
  const outputHeading = document.createElement("h3");
  outputHeading.className = "section-heading";
  outputHeading.textContent = "Outputs";
  outputGroup.append(outputHeading);
  transaction.outputs.forEach((output, index) => appendOutputRow(outputGroup, output, index));
  flow.append(inputGroup, connector, outputGroup);
  const list = document.createElement("ul");
  list.className = "input-signatures";
  for (const [index, input] of details.inputs.entries()) {
    const item = document.createElement("li");
    const signature = inputSignatureState(input);
    const sighash = input.sighashType === null ? "sighash not declared" : `sighash ${input.sighashType}`;
    item.textContent = `Input ${index + 1}: ${signature}, ${sighash}.`;
    list.append(item);
  }
  const signatures = document.createElement("section");
  signatures.className = "summary-section";
  const signatureHeading = document.createElement("h3");
  signatureHeading.className = "section-heading";
  signatureHeading.textContent = "Input signatures";
  const signatureNote = document.createElement("p");
  signatureNote.className = "signature-note";
  signatureNote.textContent = "The unsigned transaction template remains unchanged when PSBT signature records are added; that does not mean the PSBT lacks signatures.";
  signatures.append(signatureHeading, signatureNote, list);
  fragment.append(flow, signatures);
  if (transaction.raw) appendRawTransaction(fragment, transaction.raw);
  container.replaceChildren(fragment);
  return details;
}

function setRenderFormat(format) {
  renderState.format = format;
  for (const button of render.formatButtons) button.setAttribute("aria-selected", String(button.dataset.renderFormat === format));
  render.staticOptions.hidden = format !== "static";
  render.urOptions.hidden = format !== "ur2";
  render.bbqrOptions.hidden = format !== "bbqr";
}

function setRenderBytes(bytes, sourceFormat, label) {
  erase(renderState.bytes);
  renderState.bytes = bytes;
  renderState.sourceFormat = sourceFormat;
  if (isPsbtBytes(bytes)) {
    buildSummary(render.summary, bytes);
    render.downloadBase64.disabled = false;
    render.downloadBinary.disabled = false;
    message(render.status, `${label}: PSBT, ${bytes.length.toLocaleString()} bytes`, "complete");
  } else {
    render.summary.className = "empty";
    render.summary.textContent = "This is not a PSBT. Static QR can still render text or bytes.";
    render.downloadBase64.disabled = true;
    render.downloadBinary.disabled = true;
    message(render.status, `${label}: ${bytes.length.toLocaleString()} bytes`, "");
  }
}

function readRenderInput() {
  const value = render.input.value;
  if (!value) throw new Error("Paste a payload or import a .psbt file first.");
  const parsed = parseStatic(value);
  setRenderBytes(parsed.bytes, parsed.format, parsed.format === "text" ? "Text payload" : `${parsed.format.toUpperCase()} payload`);
  return parsed;
}

function stopAnimation() {
  if (renderState.timer !== null) window.clearInterval(renderState.timer);
  renderState.timer = null;
  render.play.textContent = "Play";
}

function setFrames(frames) {
  stopAnimation();
  renderState.frames = frames;
  renderState.index = 0;
  drawFrame();
}

function drawFrame() {
  const frame = renderState.frames[renderState.index];
  const total = renderState.frames.length;
  render.count.textContent = `Frame ${total ? renderState.index + 1 : 0} / ${total}`;
  render.previous.disabled = total < 2;
  render.next.disabled = total < 2;
  render.copy.disabled = !frame;
  if (!frame) return;
  try {
    const probe = renderQr(render.canvas, frame, { moduleSize: 1, ecc: "M", foreground: "#101820", background: "#ffffff" });
    const moduleSize = Math.max(1, Math.floor(720 / (probe.size + probe.quietZone * 2)));
    const qr = renderQr(render.canvas, frame, { moduleSize, ecc: "M", foreground: "#101820", background: "#ffffff" });
    render.meta.textContent = `Version ${qr.version}, ${qr.size} x ${qr.size} modules`;
  } catch (error) {
    render.meta.textContent = `QR error: ${error.message}`;
    render.copy.disabled = true;
  }
}

function generateRender() {
  try {
    const parsed = renderState.bytes ? { bytes: renderState.bytes, format: renderState.sourceFormat } : readRenderInput();
    let frames;
    if (renderState.format === "static") {
      frames = [parsed.format === "text" ? render.input.value : renderStatic(parsed.bytes, render.staticEncoding.value)];
    } else {
      if (!isPsbtBytes(parsed.bytes)) throw new Error(`${renderState.format === "ur2" ? "UR2" : "BBQR"} requires PSBT bytes.`);
      if (renderState.format === "ur2") {
        const maxFragmentLength = Number(render.urFragment.value);
        if (!Number.isInteger(maxFragmentLength) || maxFragmentLength < 10 || maxFragmentLength > 4096) throw new Error("UR2 fragment length must be between 10 and 4096.");
        const encoder = new UR2Encoder(parsed.bytes, { type: render.urType.value, maxFragmentLength });
        frames = Array.from({ length: encoder.sequenceLength }, () => encoder.nextPart());
      } else {
        const maxFrameLength = Number(render.bbqrSize.value);
        if (!Number.isInteger(maxFrameLength) || maxFrameLength < 16 || maxFrameLength > 2000) throw new Error("BBQR frame size must be between 16 and 2000.");
        frames = encodeBBQR(parsed.bytes, { encoding: render.bbqrEncoding.value, maxFrameLength });
      }
    }
    setFrames(frames);
    message(render.status, `Generated ${frames.length} QR frame${frames.length === 1 ? "" : "s"}.`, "complete");
  } catch (error) {
    message(render.status, error.message, "error");
  }
}

function moveFrame(delta) {
  if (renderState.frames.length < 2) return;
  renderState.index = (renderState.index + delta + renderState.frames.length) % renderState.frames.length;
  drawFrame();
}

function toggleAnimation() {
  if (renderState.frames.length < 2) return;
  if (renderState.timer !== null) return stopAnimation();
  const interval = Number(render.interval.value);
  if (!Number.isInteger(interval) || interval < 150 || interval > 1500) {
    message(render.status, "Frame interval must be between 150 and 1500 ms.", "error");
    return;
  }
  renderState.timer = window.setInterval(() => moveFrame(1), interval);
  render.play.textContent = "Pause";
}

async function copyText(text, statusTarget) {
  try {
    if (!navigator.clipboard?.writeText) throw new Error("Clipboard access is unavailable in this browser.");
    await navigator.clipboard.writeText(text);
    message(statusTarget, "Copied to clipboard.", "complete");
  } catch (error) {
    message(statusTarget, error.message, "error");
  }
}

function download(bytes, name, type) {
  const url = URL.createObjectURL(new Blob([bytes], { type }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}

function clearRender() {
  stopAnimation();
  erase(renderState.bytes);
  renderState = { format: renderState.format, bytes: null, sourceFormat: null, frames: [], index: 0, timer: null };
  render.input.value = "";
  render.file.value = "";
  render.canvas.width = 1;
  render.canvas.height = 1;
  render.meta.textContent = "Awaiting payload";
  render.count.textContent = "Frame 0 / 0";
  render.copy.disabled = true;
  render.previous.disabled = true;
  render.next.disabled = true;
  render.downloadBase64.disabled = true;
  render.downloadBinary.disabled = true;
  render.summary.className = "empty";
  render.summary.textContent = "Load a PSBT to inspect transaction metadata.";
  message(render.status, "Cleared from this page.");
}

function invalidateRenderInput() {
  stopAnimation();
  erase(renderState.bytes);
  renderState.bytes = null;
  renderState.sourceFormat = null;
  renderState.frames = [];
  renderState.index = 0;
  render.file.value = "";
  render.canvas.width = 1;
  render.canvas.height = 1;
  render.meta.textContent = "Awaiting payload";
  render.count.textContent = "Frame 0 / 0";
  render.copy.disabled = true;
  render.previous.disabled = true;
  render.next.disabled = true;
  render.downloadBase64.disabled = true;
  render.downloadBinary.disabled = true;
  render.summary.className = "empty";
  render.summary.textContent = "Generate the current payload to inspect it.";
  message(render.status, render.input.value ? "Input changed. Generate a new QR to validate it." : "No payload loaded");
}

function setProtocol(protocol, state = "active") {
  scan.protocol.textContent = protocol;
  scan.protocol.dataset.state = state;
}

function setProgress(received, total, progress) {
  scan.progress.value = Math.max(0, Math.min(1, progress));
  scan.progressLabel.textContent = `${received} / ${total} frame${total === 1 ? "" : "s"}`;
}

function setScanResult(bytes, text = null) {
  erase(scanState.bytes);
  scanState.bytes = bytes;
  scanState.text = text;
  scanState.complete = true;
  scan.copy.disabled = false;
  if (bytes && isPsbtBytes(bytes)) {
    const details = buildSummary(scan.result, bytes);
    scan.downloadBase64.disabled = false;
    scan.downloadBinary.disabled = false;
    const signingState = details ? ` ${details.statusLabel}.` : " Inspection failed.";
    message(scan.last, `PSBT scan complete, ${bytes.length.toLocaleString()} bytes.${signingState}`, details ? "complete" : "error");
  } else {
    scan.downloadBase64.disabled = true;
    scan.downloadBinary.disabled = true;
    scan.result.className = "raw-result";
    scan.result.textContent = text ?? "Received non-PSBT payload.";
    message(scan.last, "Complete static text payload.", "complete");
  }
  setProtocol(scanState.protocol ?? "Static", "complete");
  if (scanState.protocol === "Static") setProgress(1, 1, 1);
  else scan.progress.value = 1;
}

function clearOverlay() {
  const context = scan.overlay.getContext("2d");
  context?.clearRect(0, 0, scan.overlay.width, scan.overlay.height);
}

function drawOverlay(points) {
  if (!points?.length || !scan.video.videoWidth || !scan.video.videoHeight) return;
  scan.overlay.width = scan.video.videoWidth;
  scan.overlay.height = scan.video.videoHeight;
  const context = scan.overlay.getContext("2d");
  if (!context) return;
  context.clearRect(0, 0, scan.overlay.width, scan.overlay.height);
  context.beginPath();
  points.forEach((point, index) => index === 0 ? context.moveTo(point.x, point.y) : context.lineTo(point.x, point.y));
  context.closePath();
  context.lineWidth = Math.max(3, scan.video.videoWidth / 300);
  context.strokeStyle = "#25b66a";
  context.stroke();
}

function protocolFor(text) {
  if (text.startsWith("B$")) return "BBQR";
  const normalized = text.toLowerCase();
  if (normalized.startsWith("ur:psbt/")) return "UR2 psbt";
  if (normalized.startsWith("ur:crypto-psbt/")) return "UR2 crypto-psbt";
  if (normalized.startsWith("ur:")) return "Unsupported UR";
  return "Static";
}

function resetScan() {
  scanState.session += 1;
  erase(scanState.bytes);
  scanState = { protocol: null, decoder: null, bytes: null, text: null, session: scanState.session, queue: Promise.resolve(), complete: false, seenFrames: new Set() };
  scan.result.className = "empty";
  scan.result.textContent = "Point the camera at a QR code or import a local image.";
  scan.copy.disabled = true;
  scan.downloadBase64.disabled = true;
  scan.downloadBinary.disabled = true;
  setProtocol("Waiting");
  message(scan.last, "No frame received");
  setProgress(0, 0, 0);
  clearOverlay();
}

function acceptStatic(text) {
  try {
    const parsed = parseStatic(text);
    scanState.protocol = "Static";
    if (isPsbtBytes(parsed.bytes)) setScanResult(parsed.bytes);
    else setScanResult(null, text);
  } catch (error) {
    message(scan.last, `Malformed static payload: ${error.message}`, "error");
    setProtocol("Static", "error");
  }
}

function receiveUr(text) {
  if (!scanState.decoder) scanState.decoder = new UR2Decoder();
  const receivedBefore = scanState.decoder.received;
  if (!scanState.decoder.receivePart(text)) {
    message(scan.last, `Malformed UR frame: ${scanState.decoder.lastError?.message ?? "decoder rejected it"}`, "error");
    return;
  }
  const decoder = scanState.decoder;
  setProgress(decoder.received, decoder.expected, decoder.progress);
  message(scan.last, decoder.complete ? "UR complete." : decoder.received === receivedBefore ? "Repeat or redundant UR frame ignored." : "UR frame accepted.");
  if (decoder.complete) setScanResult(decoder.psbtBytes);
}

function receiveBbqr(text, session) {
  if (!scanState.decoder) scanState.decoder = new BBQRDecoder();
  const decoder = scanState.decoder;
  scanState.queue = scanState.queue.then(async () => {
    try {
      const receivedBefore = decoder.received;
      const snapshot = await decoder.receivePart(text);
      if (session !== scanState.session) return;
      setProgress(snapshot.received, snapshot.total, snapshot.progress);
      message(scan.last, snapshot.complete ? "BBQR complete." : snapshot.received === receivedBefore ? "Repeat BBQR frame ignored." : "BBQR frame accepted.");
      if (snapshot.complete) setScanResult(snapshot.bytes);
    } catch (error) {
      if (session !== scanState.session) return;
      message(scan.last, `Malformed BBQR frame: ${error.message}`, "error");
    }
  });
}

function receiveDecoded(result) {
  const text = result?.text;
  if (typeof text !== "string" || !text) return;
  if (result.source) scan.backend.textContent = `Backend: ${result.source === "jsqr" ? "local jsQR" : "BarcodeDetector"}`;
  const protocol = protocolFor(text);
  if (shouldResetCompletedScan(scanState, text, protocol)) resetScan();
  drawOverlay(result.points);
  if (scanState.complete) return;
  if (protocol === "Unsupported UR") {
    scanState.protocol = protocol;
    message(scan.last, "This UR type is not a PSBT. Reset before scanning another protocol.", "error");
    setProtocol("Unsupported UR", "error");
    return;
  }
  if (scanState.protocol && scanState.protocol !== protocol) {
    message(scan.last, `Active ${scanState.protocol} session. Reset before scanning ${protocol}.`, "error");
    return;
  }
  scanState.protocol ??= protocol;
  setProtocol(protocol, "active");
  if (scanState.seenFrames.has(text)) {
    message(scan.last, `Repeat ${protocol} frame ignored.`);
    return;
  }
  if (scanState.seenFrames.size >= 16384) {
    message(scan.last, "Scan session frame limit reached. Reset before continuing.", "error");
    return;
  }
  scanState.seenFrames.add(text);
  if (protocol === "Static") return acceptStatic(text);
  if (protocol.startsWith("UR2")) return receiveUr(text);
  receiveBbqr(text, scanState.session);
}

async function startCamera() {
  if (cameraStarting) return;
  if (!cameraScanner) {
    cameraScanner = new CameraQrScanner({ video: scan.video });
    cameraScanner.on("decode", receiveDecoded);
    cameraScanner.on("error", (error) => message(scan.last, error.message, "error"));
    cameraScanner.on("cameras", (cameras) => {
      const selectedCamera = scan.cameraSelect.value;
      scan.cameraSelect.replaceChildren();
      for (const [index, camera] of cameras.entries()) {
        const option = document.createElement("option");
        option.value = camera.deviceId;
        option.textContent = camera.label || `Camera ${index + 1}`;
        scan.cameraSelect.append(option);
      }
      if (cameras.some((camera) => camera.deviceId === selectedCamera)) scan.cameraSelect.value = selectedCamera;
      scan.cameraSelect.disabled = cameraStarting || cameras.length === 0;
    });
  }
  cameraStarting = true;
  scan.start.disabled = true;
  scan.cameraSelect.disabled = true;
  message(scan.last, "Starting camera...");
  try {
    await cameraScanner.start(scan.cameraSelect.value || undefined);
    scan.start.disabled = true;
    scan.stop.disabled = false;
    message(scan.last, "Camera running.");
  } catch (error) {
    scan.start.disabled = false;
    scan.stop.disabled = true;
    message(scan.last, error.message, "error");
  } finally {
    cameraStarting = false;
    scan.cameraSelect.disabled = cameraScanner.cameras.length === 0;
  }
}

function stopCamera() {
  cameraScanner?.stop();
  scan.start.disabled = false;
  scan.stop.disabled = true;
  message(scan.last, "Camera stopped.");
  clearOverlay();
}

function clearAll() {
  clearRender();
  resetScan();
  cameraScanner?.destroy();
  cameraScanner = null;
}

$("render-tab").addEventListener("click", () => switchView("render"));
$("scan-tab").addEventListener("click", () => switchView("scan"));
function switchView(view) {
  const isRender = view === "render";
  $("render-view").hidden = !isRender;
  $("scan-view").hidden = isRender;
  $("render-tab").setAttribute("aria-selected", String(isRender));
  $("scan-tab").setAttribute("aria-selected", String(!isRender));
  if (isRender) stopCamera();
}

for (const button of render.formatButtons) button.addEventListener("click", () => setRenderFormat(button.dataset.renderFormat));
render.generate.addEventListener("click", generateRender);
render.clear.addEventListener("click", clearRender);
render.previous.addEventListener("click", () => moveFrame(-1));
render.next.addEventListener("click", () => moveFrame(1));
render.play.addEventListener("click", toggleAnimation);
render.interval.addEventListener("change", () => { if (renderState.timer !== null) { stopAnimation(); toggleAnimation(); } });
render.copy.addEventListener("click", () => copyText(renderState.frames[renderState.index] ?? "", render.status));
render.downloadBase64.addEventListener("click", () => download(new TextEncoder().encode(bytesToBase64(renderState.bytes)), "payload.psbt.txt", "text/plain"));
render.downloadBinary.addEventListener("click", () => download(renderState.bytes, "payload.psbt", "application/octet-stream"));
render.file.addEventListener("change", async () => {
  const file = render.file.files?.[0];
  if (!file) return;
  try {
    assertFileSize(file, MAX_BINARY_FILE_BYTES, "PSBT file");
    const bytes = new Uint8Array(await file.arrayBuffer());
    setRenderBytes(bytes, "binary", file.name);
    render.input.value = "";
  } catch (error) { message(render.status, `Unable to read file: ${error.message}`, "error"); }
});
render.input.addEventListener("input", invalidateRenderInput);
displayNetwork.addEventListener("change", () => {
  if (renderState.bytes && isPsbtBytes(renderState.bytes)) buildSummary(render.summary, renderState.bytes);
  if (scanState.bytes && isPsbtBytes(scanState.bytes)) buildSummary(scan.result, scanState.bytes);
});

scan.start.addEventListener("click", startCamera);
scan.stop.addEventListener("click", stopCamera);
scan.cameraSelect.addEventListener("change", () => { if (cameraScanner?.stream) startCamera(); });
scan.reset.addEventListener("click", resetScan);
scan.copy.addEventListener("click", () => copyText(scanState.bytes ? bytesToBase64(scanState.bytes) : scanState.text ?? "", scan.last));
scan.downloadBase64.addEventListener("click", () => download(new TextEncoder().encode(bytesToBase64(scanState.bytes)), "scanned.psbt.txt", "text/plain"));
scan.downloadBinary.addEventListener("click", () => download(scanState.bytes, "scanned.psbt", "application/octet-stream"));
scan.image.addEventListener("change", async () => {
  const image = scan.image.files?.[0];
  if (!image) return;
  try {
    const result = await decodeQrImage(image);
    if (!result) throw new Error("No QR code was found in the imported image. The QR may be too dense or the image may be unclear.");
    receiveDecoded(result);
  } catch (error) { message(scan.last, `Image scan failed: ${error.message}`, "error"); }
  finally { scan.image.value = ""; }
});
window.addEventListener("pagehide", clearAll, { once: true });
setRenderFormat("static");
resetScan();
