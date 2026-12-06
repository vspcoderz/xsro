# PLAN: XSRO prototype hardening pass

## Goal

Review the XSRO v1 envelope/archive format, prove real flaws with the TypeScript
implementation, fix the fixable ones without changing the underlying primitives,
and keep the test suite green.

## Findings (verified against `src/xsro.ts`)

1. **Replay claim runs after the expensive RSA unwrap.** `decryptMessage` claims
   the message ID only after `privateDecrypt` + AES-GCM. A captured, validly
   signed envelope replayed with a store that rejects it still costs a full RSA
   private operation. Measured: **15.66 ms/call** for the rejected path.
2. **Key IDs are under-validated.** `recipientKeyId` / `senderKeyId` are only
   bounded to 32 bytes, not required to be exactly 32. Archive `keyId` is not
   validated as base64url at all; it flows into HKDF and AAD before failing.
3. **AAD/signature encoding is `JSON.stringify`.** Not a wire-format contract
   across languages and has no domain separation.
4. **`plaintext` is not type-checked.** A non-`Uint8Array` fails late inside
   `cipher.update` instead of at the API boundary.

## Approach

- Move the replay `claim` to after signature verification + recipient-key match,
  before `privateDecrypt`. Signature already authenticates the message ID.
- Replace JSON AAD/signature/archive inputs with a deterministic,
  length-prefixed binary encoding, each with its own domain string.
- Require exact 32-byte canonical base64url key IDs in envelopes and archives.
- Validate `plaintext instanceof Uint8Array`.
- Add adversarial tests for every fix; keep existing behavior tests passing.
- Update `README.md` and `REVIEW.md` with what changed and what still does not
  hold (no PQ, no forward secrecy, no message expiry, durable replay is still
  the caller's job).

## Files touched

- `src/xsro.ts`
- `src/xsro.test.ts`
- `README.md`
- `REVIEW.md`

## Verification

- `npm test` (all tests, including new adversarial cases)
- `npm run typecheck`
- Re-run the replay benchmark: expect the rejected-replay path to drop well
  below the 15.66 ms baseline.

## Status

done — all fixes landed, 33/33 tests pass, typecheck clean, rejected-replay
cost 15.66 ms → 2.22 ms; oversized archive fields now reject in ~0.3 ms; a
single-host durable `DirectoryReplayStore` is included.

---

# PLAN: documentation + live playground (phase 2)

## Goal

Make the repo legible and demoable: a polished README, a full DETAILS spec, an
expanded RESEARCH doc, and a live browser playground hosted from the portfolio at
`https://vspcoder.is-a.dev/xsro`.

## Changes

- Playground lives in the portfolio repo:
  `src/app/xsro/page.tsx`, `src/components/xsro-playground.tsx`,
  `src/lib/xsro-web.ts`. It mirrors the Node wire format with Web Crypto.
- `README.md`: quickstart, API, wire format, security model, live demo, testing.
- `DETAILS.md`: byte-level format, canonical encoding, state machines, failure
  taxonomy, interop rules.
- `RESEARCH.md`: design space and comparisons (HPKE, JWE, age, MLS), forward
  secrecy, post-quantum migration, threat model, references.
- `package.json`: `coverage` and `check` scripts, metadata.

## Verification

- `npm test`, `npm run typecheck`, `npm run coverage`
- Playground lint/typecheck/build in the portfolio repo
- Node/Web Crypto interop: encrypt in one, decrypt in the other

---

# PLAN: post-quantum hybrid v2 (replace RSA)

## Goal

Envelope v2 replaces RSA-OAEP key wrapping with a hybrid KEM
(**X25519 + ML-KEM-1024**, FIPS 203 Category 5) and migrates sender
signatures to hybrid **Ed25519 + ML-DSA-87** (FIPS 204). HKDF-SHA-384
combines both shared secrets, bound to envelope metadata; AES-256-GCM
unchanged. V1 (RSA-OAEP + Ed25519) envelopes and archives stay
decryptable for crypto-agility; all new encryption is v2. Key material
stays PEM strings — now two-block bundles (X25519‖ML-KEM-1024 recipient,
Ed25519‖ML-DSA-87 sender), parsed strictly (exact block count + key
types, no silent truncation). No new dependencies: Node 26 / OpenSSL 4.1
ships ML-KEM/ML-DSA natively.

## Why hybrid, why max parameters

- NIST IR 8547 (final, Oct 2026): RSA/ECC deprecated after 2030,
  disallowed after 2035 at every key size. Bigger RSA buys no time.
- Nov 2026 Anthropic lattice results lowered long-term confidence in
  structured lattices (impractical, galactic complexity). Consensus
  response (CIRG/Fraunhofer/NIST): hybrid combiner + crypto-agility.
  Hybrid X25519+ML-KEM-1024 stays secure if either primitive falls.
- ML-KEM-1024 (Category 5) and ML-DSA-87 are the top parameter sets —
  "most secure" as asked.

## Combiner (the security core)

```
ss1 = ML-KEM-1024 encapsulate(recipient ML-KEM pk)   -> ct (1568 B), ss1 (32 B)
ss2 = X25519 DH(ephemeral sk, recipient X25519 pk)   -> ss2 (32 B)
DEK = HKDF-SHA-384(ikm = ss1||ss2, salt = 0^48,
                   info = canonical("XSRO/v2/kem",
                         [version, suite, recipientKeyId, senderKeyId,
                          messageId, mlKemCiphertext, x25519Ephemeral]), 32)
AES-256-GCM(DEK, nonce, plaintext, AAD = canonical("XSRO/v2/envelope/aad", [...]))
sign Ed25519 + ML-DSA-87 over canonical("XSRO/v2/envelope/sig", [..., nonce, cts, tag])
```

Fixed-length secret concatenation + HKDF with metadata-bound info =
standard hybrid combiner (TLS-style). Decrypt mirrors: decapsulate
(implicit rejection → wrong DEK → AEAD failure, no oracle), DH (Node
throws on low-order points → invalid envelope), same HKDF. Replay claim
stays after signature verification, before decapsulation.

## Files touched

- `src/xsro.ts` — v2 envelope/keys/archive, v1 decrypt retained
- `src/xsro.test.ts` — adapt to v2 fields; hand-built v1 envelope/archive compat tests
- `README.md`, `REVIEW.md`, `RESEARCH.md` — update claims + limitations

## Verification

- `npm test` + `npm run typecheck`, all green
- V1 hand-built envelope/archive decrypt tests prove back-compat

## Status

done — envelope v2 (X25519+ML-KEM-1024 hybrid KEM, Ed25519+ML-DSA-87 hybrid
signatures) landed; v1 RSA decrypt/archive-restore retained; 39/39 tests
pass, typecheck clean. During the build, Node's 1024-byte HKDF info cap
forced the KEM context to be SHA-384-hashed before use.

---

# BACKLOG: hardening XSRO beyond v2 (not yet scheduled)

Constraint carried over: Node built-ins only, no third-party crypto.

## Tier 1 — cheap, high value

1. **HPKE alignment (RFC 9180) + published test vectors.** DONE — see the
   HPKE v3 plan below. Biggest adoption
   blocker is the custom envelope. Re-express v2 in HPKE hybrid-DHKEM form
   (hand-rolled over Node primitives) and ship vectors so other languages
   can interop. Also tracks incoming SP 800-56C hybrid-combiner guidance.
2. **Benchmarks in README.** Measured keygen/encapsulate/decapsulate/DH
   latencies + envelope sizes vs RSA-3072 baseline. Credibility for claims.
3. **Replay-store pruning.** `DirectoryReplayStore` grows one file per claim
   forever. Add TTL/size-bounded pruning (pairs with a message-lifetime
   policy).
4. **Signed archive manifest.** Per-entry AEAD can't stop rollback/deletion
   of the whole archive set. Sign a manifest (count + hashes + monotonic
   version) with a separate archive-signing key; verify on restore.

## Tier 2 — real features

5. **Streaming encryption.** 16 MiB whole-buffer cap today. Chunked AEAD
   (per-chunk nonces, final-chunk flag, chunk-count in AAD) for files.
6. **Forward-secret mode.** One-time recipient prekeys, erased after use,
   not archivable — for data classes where recovery must NOT exist
   (RESEARCH.md already recommends per-class choice).
7. **Key directory + revocation.** Signed manifest format for publishing
   recipient/sender keys with validity windows and revocation; replaces
   today's "caller pins keys somehow" gap.
8. **Threshold archive root.** Shamir k-of-n split of the archive root so
   one compromised share ≠ full history. (Root compromise is currently the
   documented single point of failure.)

## Tier 3 — research-grade

9. **Multi-recipient envelopes.** Needs key-committing AEAD (AES-GCM is
   not; invisible-salamander). Check Node/OpenSSL AES-GCM-SIV availability
   first — built-ins only.
10. **FN-DSA (FIPS 206) when final.** ML-DSA-87 signatures are ~4.6 KB;
    Falcon shrinks that ~4x. Suite negotiation makes this a swap, not a
    rewrite.
11. **Independent cryptographic review.** Tests prove behavior, not
    security. Required before any production claim.

---

# PLAN: HPKE-aligned envelope v3 (backlog Tier 1.1)

## Goal

Re-express the hybrid encryption as RFC 9180 HPKE (base mode) with the
QSF hybrid-KEM combiner from draft-ietf-hpke-pq / draft-irtf-cfrg-
concrete-hybrid-kems, so the construction is spec-anchored and validated
against official RFC 9180 test vectors. New encryptions become envelope
v3; v1/v2 remain decryptable. No new dependencies (Node built-ins only).

## Construction

- KEM: X25519 + ML-KEM-1024, QSF combiner
  `ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-X25519")`,
  `ct = ct_PQ || ct_T` (1600 B). Unregistered HPKE KEM id 0x0043
  (registered Cat-5 option is MLKEM1024-P384 0x0051).
- HPKE key schedule exactly RFC 9180 §5.1 (LabeledExtract/LabeledExpand,
  manual HMAC HKDF — Node hkdfSync has no standalone Expand and caps info
  at 1024 B), KDF HKDF-SHA-384 (0x0002), AEAD AES-256-GCM (0x0002),
  base mode only. Sender auth stays hybrid Ed25519+ML-DSA-87 signatures.
- Documented deviations: (1) combo not IANA-registered; (2) component
  keypairs generated independently (Node has no seeded ML-KEM keygen for
  the draft's seed expansion / DeriveKeyPair). Encap/Decap combiner and
  wire format otherwise follow the concrete draft.

## Files touched

- `src/hpke.ts` (new) — HPKE key schedule, DHKEM test helper, hybrid KEM seal/open
- `src/xsro.ts` — envelope v3 (encapsulation field, no nonce/tag fields), dispatch
- `src/xsro.test.ts` — v3 field updates; `src/hpke.test.ts` (new) — RFC 9180 A.1 vector
- `README.md`, `REVIEW.md`, `RESEARCH.md`

## Verification

- RFC 9180 Appendix A.1 vector (DHKEM X25519): decap, key schedule, and
  seq-0 ciphertext all reproduce exactly
- `npm test` + `npm run typecheck` green; v1/v2 compat tests unchanged

## Status

done — envelope v3 (RFC 9180 HPKE base mode, QSF hybrid combiner) landed in
`src/hpke.ts` + `src/xsro.ts`; 43/43 tests pass (incl. RFC 9180 A.1 vectors),
typecheck clean, zero dependencies. Real-practice proof:
`examples/file-vault-demo.ts` (encrypt/decrypt/replay/tamper/rotate/archive
lifecycle + RSA benchmark: hybrid keygen ~1.7 ms vs RSA-3072 ~891 ms).
Note: mid-build a subagent restructured the repo into a Rust/Tauri app;
restored from `/tmp/xsro-legacy-ts-backup` per owner instruction (this repo
is the encryption library, not a P2P chat app).
