# Bitcoin Airgap QR Workbench

A browser-only workbench for rendering and receiving Bitcoin PSBT QR codes. It is a test and development utility. In particular, do not use its QR generation with real funds.

It supports:

- Static QR: Base64 or hexadecimal PSBT bytes, plus direct text QR payloads.
- UR2: modern `ur:psbt` and legacy SeedSigner-compatible `ur:crypto-psbt` multipart frames.
- BBQR: decode `H`, `2`, and compressed `Z` frames; encode `H` and `2` frames.

## Use

Run the local static server:

```sh
npm run serve
```

Open `http://localhost:4173`. The Render view accepts pasted Base64 or hex PSBTs, text for a static QR, or an imported `.psbt` file. Choose Static, UR2, or BBQR, then generate and cycle the frames. The Scan view reconstructs a static, UR2, or BBQR payload from the camera or a locally selected image and makes received PSBTs available for inspection and download. It is a no-wallet workflow: no wallet connection, key storage, signing, or broadcast occurs.

Camera access requires HTTPS or `localhost` and a browser that provides `getUserMedia`. Current evergreen browsers are supported. Where available, the native `BarcodeDetector` is used; otherwise bundled `jsQR` decodes camera frames and imported PNG, JPEG, GIF, WebP, or BMP images. Compressed BBQR `Z` decoding also requires `DecompressionStream`, so it may be unavailable in older browsers.

## Privacy and Limitations

All application logic runs in the browser. There are no runtime or build dependencies, no network requests after the initial static assets load, and no persistence. Payloads remain in page memory until cleared, reset, or page exit. Camera permissions and browser clipboard/download behavior remain controlled by the browser.

QR payloads and PSBT inspection expose transaction metadata, which can reveal amounts, inputs, outputs, addresses, derivation data, signatures, and wallet relationships. Scan only in an appropriate private environment.

The address network selector is display-only. PSBT output and UTXO scripts do not identify a Bitcoin network, so the selected network only controls the rendered address form.

The PSBT inspection visualizes inputs and outputs, available UTXO amounts, script and address types, signature records, finalization state, locktime, and sequences. It calculates a fee only when every input amount is available. When raw transaction bytes are available, it reports exact total bytes, base bytes, weight, virtual size, transaction ID, and witness transaction ID.

QR receive completion only means that the scanner reconstructed a payload. It does not establish PSBT finalization or transaction validity. A signed, unfinalized PSBT has signature records but lacks final unlocking data. A structurally finalized PSBT has final unlocking data for every input. Neither state establishes consensus or policy validity.

In SeedSigner and JoinMarket BIP46 workflows, SeedSigner can return a PSBT containing a partial signature. For the exact recognized one-key CLTV P2WSH template only, the workbench can deterministically assemble a raw transaction preview after structural checks. It checks the P2WSH commitment, template public key, declared `SIGHASH_ALL`, locktime, and sequence conditions, but does not cryptographically verify the signature or run Bitcoin Script. A Bitcoin node must validate the transaction.

Raw hex is locally copyable and downloadable for manual submission to a node or mempool interface. The application never broadcasts a transaction or makes a network request. Copying or submitting raw hex is outside the application's privacy boundary.

This tool is not a signer, broadcaster, wallet, or general transaction verifier. Its PSBT summary and any raw hex are informational and must not be used to approve a transaction. Verify all transaction details independently on a trusted device.

## Development

No package installation is required. Run the test suite with:

```sh
npm test
```

GitHub Pages deploys the static application from pushes to `main` or a manual workflow dispatch. The deployment workflow runs `npm test`, then publishes only `index.html`, `styles.css`, `src`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, and a generated `SHA256SUMS`; it does not install dependencies or create a bundle. Actions are pinned to immutable commits, and the hash manifest receives a GitHub artifact attestation before deployment. See [SECURITY.md](SECURITY.md) for signed-release and deployment verification commands.

## Attribution

Protocol references, vendored-source revisions, and license notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). UR/Bytewords implementations follow Blockchain Commons specifications and reference material; QR generation and scanning include the identified vendored upstream sources.
