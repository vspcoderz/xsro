# XSRO Design Review

**Review scope:** Findings below assess the original design proposal in `RESEARCH.md`, not a production deployment. A TypeScript reference prototype now exists, but it has not received an independent security audit.

## Findings

### High: the Refresh Secret can unlock every retained epoch

**Evidence:** The proposal derives each epoch's archive-encryption key from a permanent Refresh Secret and an epoch counter, then retains the encrypted private keys.

**Impact:** If an attacker obtains that secret and the archive ciphertexts, the attacker can derive archive keys for past epochs and attempt to recover all retained private keys. The design does not provide forward secrecy through rotation. Loss of the secret can also make the entire archive unrecoverable.

**Recommendation:** Treat the Refresh Secret as a high-impact root of trust. Define protected storage, backups, rotation, revocation, and recovery authorization. State clearly that historical recovery means retained history remains exposed to compromise of this root.

### High: key distribution and missed-epoch behavior are unspecified

**Evidence:** Senders are expected to obtain time-dependent public-key manifests, but the design does not define freshness, stale-manifest behavior, key identifiers, clock-skew policy, or recovery when the recipient is offline.

**Impact:** A sender may encrypt to a key the recipient cannot identify or restore. Requiring frequent manifest retrieval undermines disconnected/serverless operation; indefinite caching undermines effective rotation.

**Recommendation:** Bind each envelope to the exact authenticated key ID selected from a manifest. Define manifest lifetime, revocation, stale-key policy, offline behavior, and recovery before implementation.

### High: historical recovery and forward secrecy are conflated

**Evidence:** The design retains old private keys for historical decryption while listing forward secrecy as a security concern.

**Impact:** Retaining recoverable keys means old ciphertext remains recoverable through the archive path. Key erasure, a requirement for forward secrecy, conflicts with guaranteed recovery of the same key material.

**Recommendation:** Make recovery and forward secrecy separate, per-data-class decisions. Use a reviewed ratcheting protocol with erasure where forward secrecy is required; accept that erased messages cannot be restored.

### Medium: frequent RSA generation is costly without demonstrated benefit

**Evidence:** At a 60-second period, the design can create 525,600 RSA key pairs per identity per 365-day year and proposes archiving each expired private key.

**Impact:** Key generation, archive storage, backup, and synchronization costs scale with epoch count. The proposal does not show why this schedule materially improves security over a slower-changing recipient key plus separately protected DEKs and archives.

**Recommendation:** Remove per-minute asymmetric key generation unless benchmarks and the threat model justify it. The rough archive estimate in `RESEARCH.md` is illustrative, not a measured result.

### Medium: envelope semantics are not fully authenticated or specified

**Evidence:** The envelope lists a version, epoch, IV, wrapped key, and ciphertext, but does not define canonical encoding, suite identifiers, key IDs, associated data, nonce rules, or replay handling.

**Impact:** Different implementations may parse or bind fields differently. A valid AEAD ciphertext alone does not provide sender authentication or reject replayed messages.

**Recommendation:** Define a canonical, versioned format; bind relevant metadata to AEAD as associated data; define nonce uniqueness and chunking; and add explicit sender-authentication and replay policies where required.

**Prototype status:** The current example signs envelopes with Ed25519, checks against a caller-supplied sender key, binds core metadata as AEAD associated data, and requires a replay-store interface. Sender-key trust and durable replay storage remain application responsibilities.

### Medium: active-key compromise and device compromise are not distinguished

**Evidence:** The proposal protects archived private keys but does not specify how the active private key or Refresh Secret are isolated while in use.

**Impact:** Archive encryption does not protect keys from a process or device compromise that can read them in memory. The claimed benefit of per-epoch isolation depends on the attacker not also obtaining the root secret or archives.

**Recommendation:** Document the compromise assumptions and use platform key protection where available. Do not claim isolation beyond what the storage and execution environment enforces.

### Medium: epoch representation and clock rollback can break key lookup

**Evidence:** The proposal defines an epoch as a division of Unix time but does not define its byte encoding or behavior after clock rollback, snapshot restore, or device time correction.

**Impact:** Implementations can derive different archive keys for the same nominal epoch, or accidentally reuse an epoch/key after rollback. A recipient cannot recreate a missed random RSA key pair from its epoch number.

**Recommendation:** Define canonical epoch encoding, key IDs, clock correction behavior, and explicit missed-epoch recovery. Never assume a time counter can regenerate randomly generated asymmetric keys.

### Medium: a public-key fingerprint does not authenticate the recipient

**Evidence:** The proposal relies on authenticated manifests and independently verified fingerprints but does not define how initial trust is established or recovered after signing-key compromise.

**Impact:** If the public key or manifest-signing key is substituted before verification, senders can encrypt to an attacker-controlled key. A valid signature only proves that a manifest was signed by a key; it does not prove that the key belongs to the intended identity.

**Recommendation:** Specify identity bootstrap, key rotation, revocation, and stale-manifest behavior. Treat key transparency or another trust-distribution method as part of the protocol.

### Medium: rollback, deletion, and replay defenses need durable state

**Evidence:** The proposal mentions replay and historical archives but does not specify sequence state, archive-set versioning, rollback detection, or replicated backup behavior.

**Impact:** Valid messages can be replayed, and an attacker or storage failure can delete or roll back archives even when individual archive entries use authenticated encryption. Replication improves availability but creates additional copies of sensitive material.

**Recommendation:** Define durable replay state, archive-set integrity and rollback protection, retention, replication, and recovery authorization. A process-local in-memory set is not sufficient for a multi-device deployment.

### Medium: epoch key derivation is not an entropy or password-hardening mechanism

**Evidence:** The proposal uses HMAC and HKDF with a permanent Refresh Secret and public epoch/salt inputs.

**Impact:** Public salts diversify derived keys but do not add secret entropy. HKDF does not turn a weak or human-chosen secret into a strong key. Ambiguous epoch encodings can also create interoperability failures.

**Recommendation:** Generate the root secret from a cryptographically secure random source, define canonical fixed-width epoch encoding and context separation, and document that compromise of the root still compromises all derivable epochs.

### Medium: captured ciphertext remains exposed to later recipient-key compromise

**Evidence:** Senders encrypt DEKs to recipient public keys and historical private keys are retained or recoverable.

**Impact:** An attacker who records ciphertext and later obtains the corresponding private key can decrypt those recordings. Time-bounded manifests do not prevent this if old keys remain recoverable.

**Recommendation:** State the confidentiality lifetime and endpoint-compromise assumptions. If forward secrecy is required, use a reviewed protocol with key evolution and erasure, accepting that erased messages cannot be restored.

## Prototype hardening pass

A review of the TypeScript prototype (`src/xsro.ts`) found five fixable issues. All are fixed and covered by regression tests:

- **Replay claims ran after the RSA unwrap.** A captured, validly signed envelope replayed against a store that rejected it still paid for a full RSA private operation. Measured 15.66 ms per rejected replay before the change and 2.22 ms after. The claim now runs after signature and recipient-key verification but before `privateDecrypt`.
- **Key IDs were under-validated.** Envelope key IDs were only bounded to 32 bytes, and the archive `keyId` was not validated as base64url at all. Both are now required to be canonical 32-byte base64url values and are rejected before any HKDF work.
- **Archive salt, nonce, and tag were unbounded before decoding.** `parsePrivateKeyArchive` used a non-validating string check, so a 20 MB field cost ~157 ms and ~18 MB heap before rejection. All three now use bounded decoders and reject oversized input in ~0.3 ms with no measurable allocation.
- **AAD and signature inputs used `JSON.stringify`.** Replaced with a deterministic length-prefixed encoding and per-purpose domain strings (`XSRO/v1/envelope/aad`, `XSRO/v1/envelope/sig`, `XSRO/v1/archive/aad`).
- **`plaintext` was not type-checked.** `encryptMessage` now rejects non-`Uint8Array` input at the boundary.

- **A durable replay example was added.** `DirectoryReplayStore` uses `O_CREAT | O_EXCL` for atomic, restart-surviving claims on a local filesystem. It is a single-host example, not a multi-device replay solution.

These changes harden the implementation but do not change the protocol's fundamental limits: no forward secrecy, no sender-identity bootstrap, no shared-database replay coordination, no message freshness, and no independent audit.

## Post-quantum v3 (HPKE)

Envelope v2 replaced RSA-OAEP wrapping with a hybrid X25519 + ML-KEM-1024 KEM (HKDF-SHA-384 combiner → AES-256-GCM) and hybrid Ed25519 + ML-DSA-87 signatures. Envelope v3 re-expresses the same hybrid scheme as RFC 9180 HPKE base mode (`src/hpke.ts`): QSF combiner `SHA3-256(ss_PQ‖ss_T‖ct_T‖ek_T‖label)` per draft-irtf-cfrg-concrete-hybrid-kems / draft-ietf-hpke-pq, HKDF-SHA-384 key schedule, AES-256-GCM seal. The HPKE core reproduces RFC 9180 Appendix A.1 vectors exactly (DHKEM decap, key schedule, seq-0 ciphertext). Documented deviations: the X25519+ML-KEM-1024 pairing uses unassigned KEM id 0x0043 (registered Category-5 hybrid is MLKEM1024-P384), and component keys are generated independently instead of via seed expansion (no seeded ML-KEM keygen in Node). Rationale unchanged: NIST IR 8547 (final, Oct 2026) deprecates RSA/ECC after 2030 and disallows it after 2035 at every key size, and the Nov 2026 lattice results argue for hybrid combiners rather than pure replacements. V1/v2 envelopes remain decryptable only; the v2 HKDF `info` 1024-byte cap workaround is moot under HPKE's manual expand. Remaining limits unchanged: no forward secrecy, no sender-identity bootstrap, no durable multi-device replay, no message freshness, no independent audit.

## Overall assessment

The proposal uses a familiar hybrid-encryption pattern, but its security case is incomplete. Its principal risk is key lifecycle and recovery: the permanent Refresh Secret governs all retained archives, while time-based RSA rotation creates substantial operational cost and depends on a manifest-distribution system that is not specified. The prototype addresses some message-integrity and sender-authentication gaps, and the hardening pass closed the replay-ordering, key-ID validation, and encoding issues above, but it does not solve key bootstrap, secure storage, durable replay, recovery, or forward secrecy. Do not use this design for production data until the threat model, wire format, recovery model, and independent review are complete.

## References

See the follow-up standards listed in [`RESEARCH.md`](RESEARCH.md), especially RFC 5869 for HKDF, RFC 9180 for HPKE, NIST SP 800-57 for key management, and NIST SP 800-38D for GCM.
