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
