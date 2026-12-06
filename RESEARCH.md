# XSRO: Cryptographic Design Research

**Scope:** Review of the proposed XSRO protocol in this repository. No implementation or independent cryptographic audit was available for this review.

**Status:** Experimental design analysis; not a protocol specification or production recommendation.

## Executive summary

XSRO combines established cryptographic primitives, but the proposed lifecycle does not establish a useful security property merely by changing an RSA key every 60 seconds. Its strongest security boundary is the long-lived Refresh Secret: anyone who obtains it can derive archive keys for arbitrary epochs and attempt to recover every retained private key. Keeping historical keys recoverable therefore creates an explicit trade-off with key-erasure-based forward secrecy.

The current proposal also leaves important correctness and protocol details undefined: what key epoch an envelope names, how senders learn current keys, how envelope metadata is authenticated, how replay is handled, and how recovery works after missed epochs. These are design blockers, not just implementation details.

**Recommendation:** Do not implement the per-minute RSA design as specified. First define the threat model and whether historical recovery or forward secrecy is required for each data class. For recoverable data, use a well-specified, versioned hybrid-encryption envelope and a separately designed, access-controlled backup/key-management system. For forward-secret messaging, use a reviewed ratcheting protocol with key erasure and accept that erased messages cannot be recovered. Treat epoch-derived archive encryption as defense in depth only; it is not a substitute for secure key storage, revocation, or a recovery design.

## 1. Proposed design at a glance

The proposal describes 60-second epochs, an epoch-specific RSA-OAEP recipient key pair, and a persistent 256-bit Refresh Secret. The secret and epoch counter produce an HMAC value; HKDF derives an archive key; AES-GCM encrypts the expired epoch's private key. Senders encrypt a random data-encryption key (DEK) to the recipient's published RSA key and encrypt message data with AES-GCM. An identity signing key is intended to authenticate public-key manifests.

The hybrid-encryption shape is conventional. The unresolved risk is primarily in key lifecycle, distribution, recovery, and protocol composition—not in inventing a new cipher.

## 2. Security properties and limits

### 2.1 Rotation is not forward secrecy

Changing the active public key can limit exposure to that key **only if** old private keys are removed from active use, remain protected in archives, and senders actually switch to the new key. XSRO instead retains old private keys for recovery. An attacker who obtains the Refresh Secret can calculate the archive key for any epoch and decrypt the corresponding archived keys, subject to access to the archives.

Consequently:

- Compromise of only one active private key may be limited to data encrypted to that key, if archives and the Refresh Secret remain protected.
- Compromise of the Refresh Secret plus the archives can expose all retained epochs, not just the current one.
- A process compromise that can read both the active key and Refresh Secret defeats the intended separation.
- A static secret used to derive every epoch does not provide key evolution with erasure. Deriving an epoch-specific value does not make past values unrecoverable.

Historical recovery and forward secrecy are different, conflicting goals for the same key material. The design must choose explicitly per data class rather than imply both properties from rotation.

### 2.2 The Refresh Secret is a high-impact root of trust

The Refresh Secret is more important than any individual epoch key: loss can make all archives unrecoverable, while theft can enable recovery of all epochs for which archive ciphertext is available. If the application process can derive archive keys, a compromise with memory access can likely capture the secret or derived keys. Encrypting private keys at rest does not protect them while unlocked or in use.

The design needs a concrete storage, backup, access-control, rotation, and revocation model. A human-memorable backup is not an adequate substitute for a uniformly random secret; the entropy and recovery mechanism must be specified and assessed. Hardware-backed storage may reduce extraction risk, but it does not by itself solve backup, device loss, authorization, or recovery.

### 2.3 Rotation has operational costs and conditional value

One RSA key pair per 60-second epoch means up to 525,600 generated pairs per identity per 365-day year. If each archived private-key entry occupies roughly 1–2 kB, the raw archive payload is roughly 0.5–1.1 GB per identity per year, before indexes, metadata, replication, and backups. These are illustrative estimates, not measured XSRO benchmarks; actual key encoding, platform performance, and archive format matter.

Frequent asymmetric key generation also increases CPU, energy, storage, synchronization, and backup demands. The proposal does not demonstrate that this cost buys a meaningful security property over a slower-changing recipient key plus independently designed DEK protection and retention controls.

## 3. Correctness and protocol gaps

### 3.1 Epoch and key identification

An envelope must identify the exact recipient key used to wrap its DEK. The sender's local clock is not sufficient: the epoch label should be derived from the authenticated manifest/key record actually selected, and the envelope should carry a stable key identifier. If a recipient misses an epoch, it cannot recreate a randomized RSA key pair from its epoch number. The protocol must define what senders do with stale manifests, how skew is tolerated, and how missing keys are recovered.

### 3.2 Public-key distribution and revocation

Signing a manifest does not establish that the signing key belongs to the intended recipient. The proposal mentions out-of-band fingerprint verification but does not define identity-key rotation, compromised-key revocation, manifest validity, stale-manifest handling, or transparency. Requiring frequent manifest refresh also conflicts with disconnected operation and the serverless claim; allowing indefinite caching weakens the practical effect of rotation.

These are protocol requirements. They cannot be solved by choosing a stronger encryption primitive.

### 3.3 Envelope authentication and versioning

The format needs an unambiguous canonical encoding, protocol version, suite/algorithm identifiers, recipient key ID, and explicit length and encoding rules. Bind relevant envelope metadata—including version, recipient key ID, epoch, and wrapped DEK—to the AEAD operation as associated data, or provide an equivalent authenticated construction. Otherwise, components can be substituted or interpreted inconsistently across versions even when the message ciphertext itself has a valid tag.

Specify the AES-GCM nonce size and uniqueness rules for each key. If files are chunked, define per-chunk nonce derivation, ordering, final-chunk handling, and authenticated file metadata; do not assume a single-message envelope automatically defines safe streaming encryption.

### 3.4 Sender authenticity and replay

Encryption to a recipient's public key does not authenticate the sender. If sender identity matters, define a separate authentication mechanism and how it is bound to the envelope. AES-GCM also does not reject a previously valid envelope on its own; applications that need replay prevention must define message identifiers or sequence numbers and receiver-side state, including persistence and duplicate handling.

### 3.5 Archive integrity, availability, and retention

Authenticated encryption can detect modification of an archive entry, but it cannot prevent deletion, rollback to an older archive set, or loss of the device holding the only copy. Replication and backup improve availability but expand the number of places that need protection. Define retention and deletion policies, archive-set integrity/rollback protection, and how a user restores keys without restoring a compromised secret.

### 3.6 Epoch derivation does not solve key lifecycle

The original proposal leaves the epoch's byte encoding, domain separation, and clock rollback behavior unspecified. Different encodings of the same integer can derive different keys; clock rollback or a restored device snapshot can also repeat an epoch and key. Specify a canonical fixed-width encoding and purpose-specific context, and define recovery from clock changes. These measures improve interoperability and prevent accidental cross-purpose key reuse, but they do not make a static Refresh Secret forward-secret.

The random HKDF salt is public diversification input, not a second secret and not entropy that strengthens a weak Refresh Secret. HKDF is a key derivation function, not a password-hardening function. A secret intended for this role must be generated with sufficient random entropy and protected as key material.

### 3.7 Rotation does not revoke already distributed keys

An attacker who copies a public manifest can retain it indefinitely. A sender using a stale key can create ciphertext the recipient may still decrypt, but only if the matching old private key remains available. Revocation therefore requires distribution and sender behavior, not just generating a new pair. The design has no defined policy for accepting or rejecting old key IDs, nor for recovering messages encrypted to keys that were intentionally destroyed.

### 3.8 Static recipient encryption does not protect stored ciphertext after key compromise

If a sender encrypts data to a long-lived recipient public key, an attacker who records ciphertext and later obtains the corresponding private key can decrypt the recordings. A short key-validity interval does not change this if old private keys are retained or recoverable. This matters when confidentiality must survive future endpoint compromise or cryptographic advances; the required confidentiality lifetime and migration plan must be stated.

### 3.9 No sender trust, availability, or resource bounds are defined

A public-key fingerprint identifies key bytes but does not prove whose key they are. A valid signature likewise only authenticates a manifest relative to a signing key that the sender already trusts. The proposal does not specify how that trust is established or recovered after identity-key compromise.

The envelope and archive designs also have no maximum sizes, streaming rules, archive-set versioning, or persistent replay state. A network service built directly on an unbounded in-memory prototype could be exposed to resource exhaustion; a process-local replay set is cleared on restart and cannot coordinate multiple devices. These operational properties need explicit limits and durable state before deployment.

## 4. Recommended design direction

1. **Write a threat model first.** Identify attacker capabilities, device compromise assumptions, required retention, recovery actors, and confidentiality lifetime. State separately whether each data class needs historical recovery, forward secrecy, sender authentication, or post-compromise recovery.
2. **Remove per-minute RSA generation unless a measured requirement justifies it.** Use a reviewed key-establishment/envelope protocol and rotate keys at a rate supported by the threat model and distribution system. Do not claim that rotation alone provides forward secrecy.
3. **Separate message encryption from backup encryption.** Use fresh random DEKs for messages. Design any re-wrapping, archival, and recovery path as a distinct, explicitly authorized subsystem with its own keys and retention rules. A deterministic epoch KDF rooted in one permanent secret should be treated as a single-root compromise domain.
4. **Choose recovery or erasure deliberately.** For data requiring forward secrecy, use a reviewed ratcheting protocol and erase obsolete keys; recovery of erased content is intentionally unavailable. For recoverable archives, document that compromise of the recovery root may expose retained history and protect it accordingly.
5. **Specify and test the wire format before interoperability work.** Include canonical encoding, authenticated metadata, key IDs, algorithm negotiation rules, nonce constraints, replay behavior, errors, and version migration. Add test vectors for independent implementations.
6. **Get independent cryptographic review before production use.** Prototype tests establish functional behavior, not security. Do not describe XSRO as secure or production-ready without a reviewed specification, implementation audit, and operational recovery testing.

## 5. Open research questions

- What attacker can access the recipient device, process memory, active keys, backups, or the Refresh Secret?
- Is the primary goal recoverable encrypted storage, asynchronous messaging, or both?
- What is the acceptable loss window and recovery time after device loss or missed epochs?
- How are identity keys authenticated, rotated, revoked, and transparently published?
- Who may restore historical keys, and how is that authorization audited?
- What retention and cryptographic-deletion policy applies to each data class?
- What measured threat justifies a 60-second asymmetric cryptoperiod?
- What are the required confidentiality lifetime and post-quantum migration needs?

## 6. References for follow-up

These standards and specifications are starting points for a protocol design; citing them does not imply XSRO conforms to them.

- Krawczyk and Eronen, [RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)](https://www.rfc-editor.org/rfc/rfc5869)
- Barnes et al., [RFC 9180: Hybrid Public Key Encryption (HPKE)](https://www.rfc-editor.org/rfc/rfc9180)
- NIST, [SP 800-57 Part 1 Rev. 5: Recommendation for Key Management](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- NIST, [SP 800-38D: Recommendation for Block Cipher Modes of Operation: GCM and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final)
- Signal, [The Double Ratchet Algorithm](https://signal.org/docs/specifications/doubleratchet/)
- Node.js, [Crypto API](https://nodejs.org/api/crypto.html) and [Test runner](https://nodejs.org/api/test.html)

## 7. TypeScript reference prototype

`src/xsro.ts` is an executable experiment, not an implementation of the original per-minute protocol. Current (v3) envelopes use RFC 9180 HPKE base mode (`src/hpke.ts`): a hybrid X25519 + ML-KEM-1024 KEM with the QSF SHA3-256 combiner, HKDF-SHA-384 key schedule (validated byte-exact against RFC 9180 Appendix A.1 vectors), and AES-256-GCM seal. Sender authentication is hybrid Ed25519 + ML-DSA-87 against a caller-pinned sender key. It binds the recipient key ID, sender key ID, and the HPKE encapsulation into AEAD associated data and the signature input, caps messages at 16 MiB, and requires a replay-store implementation. Historical recipient private keys can be archived under a separately supplied random 32-byte archive root key; HKDF-SHA-256 derives a distinct archive key from that root, a fresh per-entry salt, and a purpose/key-ID context. Legacy v1 (RSA-OAEP-SHA-256 wrapping + Ed25519) and v2 envelopes and archives remain decryptable/restorable only, for crypto-agility during migration. Documented deviations from the hybrid-KEM drafts: the X25519+ML-KEM-1024 pairing is unregistered (local KEM id 0x0043), and component keys are generated independently rather than from one expanded seed.

Run with Node.js 22.6 or newer:

```sh
npm install
npm test
npm run typecheck
```

The tests cover message and archive round trips, key rotation with historical recovery, modified ciphertext and KEM encapsulation rejection, sender signature and wrong-key rejection, strict envelope parsing, message-size limits, replay-store behavior, legacy v1/v2 compatibility, low-order X25519 point rejection, PEM bundle strictness, and RFC 9180 Appendix A.1 HPKE test vectors.

The prototype deliberately does **not** solve sender-key bootstrap or manifest distribution, secure storage or backup of the archive root key, durable replay protection, key revocation, streaming/large-file handling, or forward secrecy. Post-quantum migration is addressed by the v2 hybrid combiner (X25519 + ML-KEM-1024, Ed25519 + ML-DSA-87); the Nov 2026 lattice-confidence results are the reason for hybrid rather than pure replacements, and long-lived deployments still need component-level algorithm agility. Its example `InMemoryReplayStore` is process-local, loses state on restart, and is unbounded; real deployments must provide durable, atomic replay storage. Private keys are exported as PEM and handled in process memory; zeroing temporary buffers cannot reliably erase runtime copies or strings. These are known limits, not claims of security.

## Conclusion

XSRO is a useful research question about key lifecycle and historical recovery, but the present design does not establish that 60-second RSA rotation improves security enough to justify its costs. The persistent Refresh Secret and retained archives define the real compromise boundary. A credible next version should narrow its goals, formalize that boundary, specify distribution and recovery, and use an established protocol construction rather than treating time-based derivation as a security property by itself.
