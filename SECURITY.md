# Security Policy

## Intended Use

This is a development and testing utility. Do not generate or handle QR payloads for real funds. A correct QR encoding does not establish that a PSBT is safe, valid, correctly funded, or approved.

The address display network is a user-selected presentation setting only. PSBT scripts do not identify a Bitcoin network.

## Threat Model

The application processes sensitive wallet and transaction metadata in the browser. An observer, camera, screen recorder, browser extension, compromised host, or untrusted deployment can capture scanned or rendered payloads. PSBTs can disclose inputs, outputs, amounts, addresses, derivation information, signatures, and relationships between wallet activity.

For sensitive testing, use an offline machine and a locally served, independently verified copy of the source. Treat the GitHub Pages deployment and any network-connected browser as unsuitable for confidential wallet metadata. Clear the page when finished and deny unnecessary camera permissions.

Untrusted QR input can be malformed, oversized, mixed with another multipart session, or compressed to consume resources. Decoders impose frame, message, and decompression limits, but resource exhaustion and browser implementation risks remain. Reset the receive session before scanning a different payload and do not scan untrusted codes on a security-sensitive device.

Extracted or assembled raw transaction hex is not a validity claim. A node can reject it because of an invalid signature or script, locktime, spent input, fee, or relay and mining policy. Copying or submitting raw hex to a node or mempool interface leaves the application's privacy boundary.

For its custom one-key CLTV P2WSH assembly, the application checks the structure, P2WSH commitment, public-key match, declared `SIGHASH_ALL`, locktime, and sequence conditions. It does not verify the ECDSA signature or execute Bitcoin Script.

This project does not sign, broadcast, safeguard keys, or provide general transaction verification. Independently validate every transaction with trusted wallet software before any real-world use.

## Reporting Issues

Report security issues privately through the repository's available security-reporting mechanism or repository maintainers. Include a minimal reproduction, affected browser/version, and impact. Do not include seed phrases, private keys, real PSBTs, transaction data, or other sensitive payloads. No external reporting address is promised by this document.

## Supply Chain Review

The project intentionally vendors QR and protocol-related sources. Review the vendored files, their revisions, checksums, and licenses listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) when assessing or updating this project. Deployment actions are pinned to full commit hashes. Each Pages deployment includes a `SHA256SUMS` manifest covering the shipped files, and the deployment workflow creates a GitHub artifact attestation for that manifest before uploading the Pages artifact.

To verify a signed release and run it locally:

```sh
git clone https://github.com/m0wer/bitcoin-airgap-qr.git
cd bitcoin-airgap-qr
git fetch --tags
git verify-tag <release-tag>
git checkout --detach <release-tag>
git verify-commit HEAD
npm test
npm run serve
```

To verify that a local checkout's deployable files match an attested Pages deployment, download that deployment's manifest, verify its repository and workflow identity, then check every listed file:

```sh
curl --proto '=https' --tlsv1.2 --fail --remote-name \
  https://m0wer.github.io/bitcoin-airgap-qr/SHA256SUMS
gh attestation verify SHA256SUMS \
  --repo m0wer/bitcoin-airgap-qr \
  --signer-workflow m0wer/bitcoin-airgap-qr/.github/workflows/pages.yml
sha256sum --check SHA256SUMS
```

The attestation identifies the source commit used by the workflow. Confirm that it is the commit you intend to review. A successful manifest check covers only the files shipped by Pages, not unlisted development files. Verification establishes provenance and byte identity, not application correctness or host security.
