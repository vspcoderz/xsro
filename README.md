# XSRO reference prototype

XSRO is an experimental TypeScript project about key rotation, encrypted messages, and recoverable private-key archives. It is **not production-ready** and is not a new cryptographic algorithm.

## What this prototype does

- Generates hybrid post-quantum recipient keys (X25519 + ML-KEM-1024, FIPS 203 Category 5) for message key establishment. Keys are two-block PEM bundles (X25519‖ML-KEM-1024); parsing is strict about block count and order.
- Encrypts with RFC 9180 HPKE (base mode): a hybrid X25519 + ML-KEM-1024 KEM using the QSF combiner (`SHA3-256(ss_PQ‖ss_T‖ct_T‖ek_T‖label)`), HKDF-SHA-384 key schedule, and AES-256-GCM single-shot seal. Secure if either component stays secure. The HPKE core (`src/hpke.ts`) is validated byte-exact against RFC 9180 Appendix A.1 test vectors.
- Signs the complete envelope with hybrid Ed25519 + ML-DSA-87 (FIPS 204) sender signatures; both must verify.
- Requires the recipient to verify against a caller-pinned sender public key.
- Archives an old recipient private key using a separate random 32-byte archive root key, HKDF-SHA-256, and AES-256-GCM.
- Requires a replay-store implementation when decrypting and limits messages to 16 MiB.
- Claims a message ID after signature verification but before key establishment, so a rejected replay does not force decapsulation/DH work.
- Still decrypts legacy v1 (RSA-OAEP + Ed25519) and v2 envelopes and restores v1/v2 key archives for crypto-agility; all new encryption is v3 (HPKE). See `examples/file-vault-demo.ts` for an end-to-end run.

The envelope binds its version, suite, recipient key ID, sender key ID, message ID, and wrapped key as AEAD associated data. The sender signature covers the envelope metadata, nonce, wrapped key, ciphertext, and authentication tag. Both the AEAD associated data and the signature input use a deterministic, length-prefixed, domain-separated encoding rather than JSON. Envelope and archive key IDs must be canonical 32-byte base64url values.

## Run

Requirements: Node.js 22.6 or newer and npm.

```sh
npm install
npm test
npm run typecheck
```

The test suite exercises encryption/decryption, empty and oversized messages, signature and tamper rejection, wrong-recipient rejection, replay-store behavior, archive tampering, and historical key recovery after rotation.

## Claim validation

| Claim or limitation | Validation | Result |
|---|---|---|
| Correctly formed messages decrypt to the original bytes | Round-trip tests, including empty input | Verified for this implementation |
| Envelope changes are rejected | Tests alter signed fields, ciphertext, wrapped key, and metadata | Verified for tested mutations |
| Sender key is checked | Test decrypts with a different expected sender key | Verified against the caller-supplied key; identity/key distribution is not verified |
| Duplicate messages are rejected | Same replay store rejects a second successful claim | Verified for the in-memory implementation |
| Rejected replays avoid key establishment (decapsulation + DH) | Timing regression test compares a rejected replay with a full decrypt (best-of batches) | Verified for the in-memory store; the store contract still governs |
| Key IDs are canonical 32-byte base64url values | Parser and archive tests reject short, non-canonical, and oversized IDs | Verified for tested cases |
| Replay protection survives restart or multiple processes | Two independent in-memory stores accept the same envelope | **Not provided**, as documented |
| Archived keys are recoverable with the archive root | Test restores multiple archived private keys and decrypts old envelopes | Verified for this implementation; demonstrates the recovery/forward-secrecy trade-off |
| Wrong archive root or modified archive is rejected | Archive tampering and wrong-root tests | Verified for tested cases |
| The format uses the documented key families and sizes | Test inspects the generated X25519 + ML-KEM-1024 recipient bundle and Ed25519 + ML-DSA-87 sender bundle; non-bundle and swapped-block keys are rejected | Verified for generated keys |
| Legacy v1 RSA envelopes and archives still decrypt/restore | Hand-built v1 envelope and archive fixtures round-trip through the v2-aware decrypt/restore paths | Verified for this implementation |
| Low-order X25519 ephemeral points are rejected | Forged, correctly signed v3 envelope with an all-zero X25519 ephemeral tail fails at DH | Verified for the tested case |
| HPKE key schedule matches RFC 9180 | Appendix A.1 vectors (DHKEM decap, key schedule, seq-0 ciphertext) reproduced exactly in `src/hpke.test.ts` | Verified |
| The original design’s 60-second epoch rotation works | Prototype has no epoch scheduler or time-derived RSA generation | **Not implemented** |
| Algorithms are cryptographically secure or production-ready | Unit tests cannot establish this | **Not established**; external cryptographic and implementation review is required |

## Example

```ts
import { randomBytes } from "node:crypto";
import {
  archivePrivateKey,
  decryptMessage,
  encryptMessage,
  generateRecipientKeyPair,
  generateSenderSigningKeyPair,
  InMemoryReplayStore,
  restorePrivateKey,
} from "./src/xsro.ts";

const recipient = generateRecipientKeyPair();
const sender = generateSenderSigningKeyPair();
const archiveRootKey = randomBytes(32);

const envelope = encryptMessage(
  recipient.publicKeyPem,
  Buffer.from("Example message"),
  sender.privateKeyPem,
);

// The sender public key must be authenticated and pinned by the application.
const message = decryptMessage(
  envelope,
  recipient.privateKeyPem,
  sender.publicKeyPem,
  new InMemoryReplayStore(),
);
console.log(message.toString("utf8"));

const oldKeyArchive = archivePrivateKey(
  recipient.privateKeyPem,
  archiveRootKey,
  recipient.keyId,
);
const recoveredPrivateKey = restorePrivateKey(oldKeyArchive, archiveRootKey);
```

This example uses an in-memory replay store only to demonstrate the API. A real application must supply a durable, atomic implementation of `ReplayStore.claim` that safely coordinates all processes and devices handling the same recipient's messages. Do not copy the example's key handling into a deployed service.

## Durable replay store

`src/directory-replay-store.ts` provides `DirectoryReplayStore`, a single-host example that keeps one exclusive file per claimed message ID. It uses `O_CREAT | O_EXCL`, so the claim is atomic across processes on a local filesystem, and the claim survives process restarts. Message IDs are SHA-256 hashed before use as file names, so input cannot escape the directory.

```ts
import { DirectoryReplayStore } from "./src/directory-replay-store.ts";

const replayStore = new DirectoryReplayStore("/var/lib/xsro/replay");
decryptMessage(envelope, recipientPrivateKeyPem, senderPublicKeyPem, replayStore);
```

Limitations: it creates one file per claimed message and does not prune them; `O_EXCL` atomicity is not guaranteed on every network filesystem. Multi-device deployments need a store backed by a shared database with an atomic unique constraint on the message ID.

## Limitations and threat model

- **Not a custom cipher:** X25519, ML-KEM, ML-DSA, Ed25519, AES-GCM, and HKDF are established primitives provided by Node.js/OpenSSL (no third-party dependencies). XSRO defines a small envelope and key-archiving composition around them; it does not invent replacement mathematics.
- **Sender identity depends on key pinning:** A valid signature proves possession of a signing key, not the real-world identity behind it. The application must authenticate and pin the expected sender key, and define rotation and revocation.
- **No forward secrecy:** Recorded messages can be decrypted if the corresponding recipient private key is later compromised. Archived keys and the archive root key preserve historical access by design.
- **Archive-root compromise:** Anyone with the archive root key and archive ciphertext can restore all archives protected by that root. The prototype does not store, back up, rotate, or revoke this key.
- **Replay-store examples:** `InMemoryReplayStore` loses state on restart, is not shared across instances, and grows without bound. `DirectoryReplayStore` survives restarts and coordinates sibling processes on a local filesystem, but it creates one file per claim, does not prune, and does not provide multi-device coordination. Multi-device deployments still need a shared database with an atomic unique constraint.
- **Replay claim ordering:** the message ID is claimed after signature verification but before key establishment. A malformed envelope from an authenticated sender can therefore burn its own message ID before decryption fails; this is deliberate to avoid replay-driven decapsulation/DH work.
- **No message expiry:** an envelope has no timestamp or freshness window. A captured envelope stays valid indefinitely unless the replay store still remembers its message ID.
- **AES-GCM is not key-committing:** there is no invisible-salamander/key-commitment protection if a ciphertext is ever decrypted under multiple keys. The current single-recipient, sender-signed flow does not rely on that property, but multi-recipient extensions must address it.
- **Secrets are not isolated:** Private keys and the archive root key are ordinary values handled in process memory. The prototype does not use an OS keychain, HSM, secure element, or protected backup.
- **No production transport/API protections:** There is no network service, access control, rate limiting, streaming format, durable archive-set/rollback protection, or bounded JSON parser. The 16 MiB message limit is not a substitute for transport-level limits.
- **No key directory or revocation protocol:** Key IDs are SHA-256 fingerprints of public-key bytes. A fingerprint does not establish trust or prove who published a key.
- **Post-quantum, with caveats:** v3 uses RFC 9180 HPKE base mode with a hybrid X25519 + ML-KEM-1024 QSF combiner and hybrid Ed25519 + ML-DSA-87 signatures, so confidentiality survives failure of either component. Two documented deviations from the drafts: the X25519+ML-KEM-1024 pairing is not IANA-registered (local code point 0x0043; the registered Category-5 hybrid is MLKEM1024-P384), and component keys are generated independently rather than from a single expanded seed (Node has no seeded ML-KEM key generation). Note the Nov 2026 lattice results reduced long-term confidence in structured lattices without any practical break; the hybrid design is the industry-recommended hedge, but component-level algorithm agility is still required over a long service life. The v1/v2 paths exist only to decrypt legacy envelopes.
- **Tests are not a security proof:** They demonstrate expected functional behavior, not resistance to cryptanalysis, side channels, compromised hosts, unsafe integrations, or operational mistakes.

## Why not invent a cipher?

Writing a novel cipher does not make the system more independent or secure. A cipher can pass round-trip tests and still be easy to break; meaningful confidence comes from public cryptanalysis, years of review, and careful protocol composition. Tests cannot validate cryptographic strength.

For that reason, this project will not replace standard encryption primitives with a custom cipher for protecting real data. We can make XSRO's **protocol and software** our own while using reviewed primitives. A custom cipher could only be added as a clearly labeled educational toy, disabled for real data, and never described as secure.

## Research and review

See [RESEARCH.md](RESEARCH.md) for design analysis, references, and the recommended direction. See [REVIEW.md](REVIEW.md) for risks in the original proposal. Neither document is an independent certification of this prototype.
