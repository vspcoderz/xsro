# XSRO reference prototype

XSRO is an experimental TypeScript project about key rotation, encrypted messages, and recoverable private-key archives. It is **not production-ready** and is not a new cryptographic algorithm.

## What this prototype does

- Generates 3072-bit RSA recipient keys for message key wrapping.
- Encrypts each message with a fresh random AES-256-GCM key.
- Signs the complete envelope with an Ed25519 sender key.
- Requires the recipient to verify against a caller-pinned sender public key.
- Archives an old RSA private key using a separate random 32-byte archive root key, HKDF-SHA-256, and AES-256-GCM.
- Requires a replay-store implementation when decrypting and limits messages to 16 MiB.
- Claims a message ID after signature verification but before the RSA private-key unwrap, so a rejected replay does not force expensive private-key work.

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
| Rejected replays avoid the RSA private-key unwrap | Timing regression test compares a rejected replay with a full decrypt | Verified for the in-memory store; the store contract still governs |
| Key IDs are canonical 32-byte base64url values | Parser and archive tests reject short, non-canonical, and oversized IDs | Verified for tested cases |
| Replay protection survives restart or multiple processes | Two independent in-memory stores accept the same envelope | **Not provided**, as documented |
| Archived keys are recoverable with the archive root | Test restores multiple archived private keys and decrypts old envelopes | Verified for this implementation; demonstrates the recovery/forward-secrecy trade-off |
| Wrong archive root or modified archive is rejected | Archive tampering and wrong-root tests | Verified for tested cases |
| The format uses the documented key families and sizes | Test inspects generated RSA-3072 and Ed25519 public keys; RSA-2048 is rejected | Verified for generated keys |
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

- **Not a custom cipher:** RSA-OAEP, AES-GCM, Ed25519, and HKDF are established primitives provided by Node.js/OpenSSL. XSRO defines a small envelope and key-archiving composition around them; it does not invent replacement mathematics.
- **Sender identity depends on key pinning:** A valid signature proves possession of a signing key, not the real-world identity behind it. The application must authenticate and pin the expected sender key, and define rotation and revocation.
- **No forward secrecy:** Recorded messages can be decrypted if the corresponding recipient private key is later compromised. Archived keys and the archive root key preserve historical access by design.
- **Archive-root compromise:** Anyone with the archive root key and archive ciphertext can restore all archives protected by that root. The prototype does not store, back up, rotate, or revoke this key.
- **Replay-store examples:** `InMemoryReplayStore` loses state on restart, is not shared across instances, and grows without bound. `DirectoryReplayStore` survives restarts and coordinates sibling processes on a local filesystem, but it creates one file per claim, does not prune, and does not provide multi-device coordination. Multi-device deployments still need a shared database with an atomic unique constraint.
- **Replay claim ordering:** the message ID is claimed after signature verification but before the RSA unwrap. A malformed envelope from an authenticated sender can therefore burn its own message ID before decryption fails; this is deliberate to avoid replay-driven private-key work.
- **No message expiry:** an envelope has no timestamp or freshness window. A captured envelope stays valid indefinitely unless the replay store still remembers its message ID.
- **AES-GCM is not key-committing:** there is no invisible-salamander/key-commitment protection if a ciphertext is ever decrypted under multiple keys. The current single-recipient, sender-signed flow does not rely on that property, but multi-recipient extensions must address it.
- **Secrets are not isolated:** Private keys and the archive root key are ordinary values handled in process memory. The prototype does not use an OS keychain, HSM, secure element, or protected backup.
- **No production transport/API protections:** There is no network service, access control, rate limiting, streaming format, durable archive-set/rollback protection, or bounded JSON parser. The 16 MiB message limit is not a substitute for transport-level limits.
- **No key directory or revocation protocol:** Key IDs are SHA-256 fingerprints of public-key bytes. A fingerprint does not establish trust or prove who published a key.
- **No post-quantum migration:** The prototype uses RSA and Ed25519, not a post-quantum design.
- **Tests are not a security proof:** They demonstrate expected functional behavior, not resistance to cryptanalysis, side channels, compromised hosts, unsafe integrations, or operational mistakes.

## Why not invent a cipher?

Writing a novel cipher does not make the system more independent or secure. A cipher can pass round-trip tests and still be easy to break; meaningful confidence comes from public cryptanalysis, years of review, and careful protocol composition. Tests cannot validate cryptographic strength.

For that reason, this project will not replace standard encryption primitives with a custom cipher for protecting real data. We can make XSRO's **protocol and software** our own while using reviewed primitives. A custom cipher could only be added as a clearly labeled educational toy, disabled for real data, and never described as secure.

## Research and review

See [RESEARCH.md](RESEARCH.md) for design analysis, references, and the recommended direction. See [REVIEW.md](REVIEW.md) for risks in the original proposal. Neither document is an independent certification of this prototype.
