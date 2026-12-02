# XSRO Design Review

This is a well-documented draft, and the limitations section is unusually honest. But the design has a structural problem at its core: **the time-based rotation mechanism adds cost and complexity without adding security**, because the actual root of trust is the Refresh Secret. Below are the flaws, ordered roughly by severity.

---

## 1. Fundamental design flaws

### F1 — The rotation is decorative in both of its roles

There are only two reasons to rotate keys, and XSRO's mechanism fails both:

**As storage rotation (limiting blast radius of key theft):** You don't need per-epoch RSA keypairs for this. `HKDF(RefreshSecret, epoch)` as a wrapping KEK over a *single* long-lived private key (or over retained DEKs) achieves identical protection. Asymmetric rotation here is redundant with the HKDF layer you already have.

**As sender-facing rotation (limiting the window if an epoch key leaks):** This only works if (a) senders fetch fresh manifests promptly and (b) old private keys are *deleted*. XSRO retains every private key forever in archives. So even if an attacker steals epoch keys E₀…Eₙ, they decrypt all traffic from those epochs anyway via the archives. The exposure window never actually shrinks — retention defeats rotation.

Net result: an attacker who steals the Refresh Secret decrypts *everything, forever*; an attacker who steals only the active private key gets one epoch. That's the entire security delta, and it's the same delta you'd get from a plain passphrase-encrypted keystore.

### F2 — The Refresh Secret lives in RAM every 60 seconds

The containment property (per-epoch compromise) only holds if an attacker can get the active private key *without* the Refresh Secret. But the Refresh Secret is processed every epoch boundary (HMAC → HKDF → AES-GCM archive operation), so it is in process memory every minute, forever. Any heap scrape, core dump, infostealer, or code-execution bug on the recipient device grabs it along with everything else.

The only way to make the containment real is a counter-constrained secure element that outputs `HMAC(secret, current_epoch)` but refuses past counters. The design doesn't mention HSMs/SEs anywhere — and if you had one, you'd simply encrypt all keys under it and skip the epoch machinery entirely.

### F3 — The stated goal is self-contradictory

"Forward secrecy" and "permanent historical recovery of all data" are mutually exclusive by definition. FS requires key erasure; XSRO's core feature is *never erasing anything*. The document admits rotating RSA keys doesn't give FS, but doesn't confront that the research question ("historical recovery + secure") resolves to "secure *only as long as the Refresh Secret is never compromised, ever*." That should be the headline claim, not a footnote in §11 — it defines the whole threat model.

### F4 — RSA-3072 keygen every 60 seconds is operationally hostile

- ~525,600 keypairs/year/identity. RSA-3072 keygen runs ~100ms–1s+ on desktop hardware and *seconds* on low-power devices; that's 2–15 minutes of pure keygen CPU per identity per day, with power draw incompatible with the IoT claim in §10E.
- Archive growth: ~1.7–2 KB per encrypted entry → **~1 GB/year/identity** of private keys that must be retained, synced, backed up, and eventually destroyed. Multiply by users.
- Frequent keygen multiplies sensitivity to RNG failures (shared-prime factorization risks) and creates boot/wake latency spikes.
- It also contradicts every cryptoperiod guideline (NIST SP 800-57 recommends far longer asymmetric cryptoperiods precisely because rotation of retained keys buys nothing).

The document acknowledges this in §14.9, but it's not an "optimization question" — it's the difference between the design being viable and not.

### F5 — Offline devices and clock skew cause silent data loss, and the epoch-labeling rule is unspecified

RSA keygen is randomized, so a device that misses epochs *cannot* retroactively generate those keys. Now consider: recipient offline for 10 minutes, sender's clock ahead. Sender encrypts using the last published manifest but which epoch goes in the envelope — the sender's local clock epoch, or the epoch of the manifest key actually used? If the former, the recipient looks up an epoch it has no key for → undecryptable message. The spec must mandate "envelope epoch = epoch of the key used," and define skew tolerance, or every clock drift becomes a data-loss event. §14.4 gestures at this but the failure mode is worse than "sync questions" — it's a correctness bug in the normal path.

### F6 — The manifest distribution paradox

Decentralized, no servers — but senders must obtain an authenticated manifest *whose value depends on fetch cadence*. If senders cache manifests (any real implementation will), keys are effectively long-lived and rotation accomplishes nothing. If they must fetch every 60 seconds, you've reinvented a key-distribution service and abandoned "serverless." The design defers the actual hard problem (key authentication/distribution) to "fingerprint exchange" (TOFU), which is where every decentralized messaging system has historically failed. Also unspecified: manifest validity windows, identity-key rotation, and what happens on identity-key compromise (attacker signs malicious manifests → full impersonation; no transparency or revocation mechanism).

---

## 2. Protocol specification gaps

- **Unauthenticated metadata.** The spec never says the AES-GCM AAD must cover `version || epoch || wrappedKey`. Without it, the epoch tag and IV are tamperable — a DoS/fingerprinting lever even if not a confidentiality break.
- **No algorithm identifiers or key IDs in the envelope.** No cipher-suite versioning, no recipient key fingerprint. This is how downgrade and cross-version confusion bugs happen. §14.9's "evaluate faster key-establishment alternatives" also implies primitives will change — the format needs agility now.
- **No replay policy.** AES-GCM provides no replay protection; the envelope has no sequence number or message ID. "Replay attacks" appears in the threat list but the design has no mechanism addressing it, and duplicates are indistinguishable from new messages (amplification/DoS).
- **No sender authentication.** Anyone with the public key can send; storage-flooding DoS is unmitigated, and encrypted-but-anonymous envelopes limit usefulness for messaging and APIs.
- **Large-file chunking is undefined.** One random AES key per file with random 96-bit GCM IVs per chunk is fine to ~2³² chunks (NIST SP 800-38D bound) but a chunked format needs an explicit per-chunk nonce policy — use a streamable AEAD construction (e.g., Tink streaming AEAD) rather than improvising.
- **Underspecified encodings.** Epoch counter byte encoding (endianness, width), OAEP hash/MGF1 choices, IV length, HKDF parameter mapping — all unstated. These are exactly where independent implementations diverge.
- **Harvest-now-decrypt-later.** RSA-3072 + permanent ciphertext retention is maximally exposed to a future CRQC. If archived data is meant to stay confidential for years, wrap DEKs with a PQ KEM (ML-KEM / FIPS 203, ideally via HPKE, RFC 9180) instead of or alongside RSA.
- **Time metadata leakage.** The epoch is public by design; it leaks send time to ±60s and enables traffic analysis — relevant for the messaging use case, never mentioned.

---

## 3. Key-management gaps (the questions in §14 have hard answers)

- **Refresh Secret loss = permanent, total loss. No theft = permanent, total compromise.** That's the worst tail behavior of any KMS design. It needs explicit answers: Shamir/social recovery for backup, and — critically — an offline brute-force analysis. Archives give attackers a fast offline oracle (HMAC → HKDF → GCM verify), so any temptation to make the secret human-backupable drops entropy below feasible-brute-force levels.
- **No Refresh Secret rotation story.** Rotating it means re-encrypting every archive ever; not rotating means the 2024 secret still guards 2034 data.
- **Archive integrity vs. deletion.** GCM protects entry contents, not existence. Ransomware/attacker deletes archives → data gone. That requires replication, which conflicts with "no servers."
- **Retention conflicts with compliance.** Keeping a decade of private keys is a liability under GDPR/PCI-style regimes; crypto-shredding (destroy per-file KEKs to destroy data) is incompatible with "archive everything recoverably."
- **The active private key's storage protection is unspecified** — presumably plaintext at rest while archives are encrypted, an inconsistency an attacker will simply exploit instead of touching the archives.

---

## 4. What the redesign should look like

The insight worth salvaging: **separate sender-facing keys from storage-facing keys.**

1. **One static recipient KEM keypair** (X25519 or ML-KEM, via HPKE/RFC 9180). Senders wrap per-message DEKs to it. No per-epoch manifests, no per-minute keygen, manifests are cacheable forever.
2. **Recipient-side, per-epoch storage KEKs:** after decryption, re-wrap retained DEKs under `HKDF(RefreshSecret, epoch, salt)` KEKs. This gives you everything the RSA rotation was trying to give you — time-organized storage keys, per-epoch containment *if* the refresh secret lives in counter-constrained secure hardware, full historical recovery — at ~zero marginal cost.
3. **If forward secrecy matters for a data class, use a ratchet (Signal-style key erasure) for that class** and accept that erased data is unrecoverable. "Recoverable" and "forward-secret" must be per-data-class choices, not one global mechanism.
4. Authenticate metadata as AAD, version the envelope format, define chunk nonces, and put the manifest/identity authentication problem (key transparency) in scope rather than out of it.

This answers the research question honestly: yes, the primitives combine — but the combination that works is the one *without* per-epoch asymmetric keys, and its security rests entirely on Refresh Secret custody, which is exactly the property an encrypted keystore already has.

---

## 5. Credit where due

- Correct hybrid-encryption shape (random DEK + key wrap + AEAD), RSA-PSS for signing and RSA-OAEP for encryption as *separate* keys, HKDF with per-entry random salts, and explicit acknowledgment that rotation ≠ forward secrecy. The limitations and roadmap sections are more honest than most protocol proposals. The main correction is structural, not cryptographic: the primitives are fine; the time-rotation layer around them is the part doing no work.
