
# XSRO
## eXtended Secure Rotating Objects
### Cryptographic Protocol Research & Technical Proposal
Version: 0.1.0
Status: Experimental / Proof of Concept
Implementation: TypeScript + JavaScript
Architecture: Decentralized / Serverless

---

# 1. INTRODUCTION

XSRO is an experimental cryptographic architecture designed around
time-based cryptographic key rotation, asymmetric encryption,
and historical key recovery.

The central concept is to introduce a TOTP-like refresh mechanism
into a public-key encryption architecture.

Instead of relying on one permanent encryption key, XSRO uses
time-based epochs to organize encryption keys and their lifecycle.

Each epoch represents a defined period during which a particular
encryption key is active.

The initial proposed epoch duration is 60 seconds.

XSRO aims to provide:

- Automatic cryptographic key rotation.
- Public-key-based encryption.
- Private-key-based decryption.
- Time-dependent refresh key generation.
- Encrypted historical key archives.
- Historical data recovery.
- Decentralized operation without mandatory servers.
- Support for messaging, file encryption, APIs, and device communication.

IMPORTANT:
XSRO is currently a proposed architecture combining established
cryptographic primitives. It is not a validated new encryption algorithm.

---

# 2. CORE IDEA

Traditional asymmetric encryption commonly uses a public/private
key pair.

XSRO introduces an additional time-dependent refresh mechanism.

The proposed system contains three primary components:

1. Public Key
2. Private Key
3. Refresh Secret

The Refresh Secret is a permanent, high-entropy secret.

It generates different refresh values depending on the current
time epoch.

Unlike conventional TOTP, which produces a short numeric code,
XSRO generates a full-length cryptographic value.

This value is used to derive encryption keys protecting archived
private-key material.

---

# 3. KEY ARCHITECTURE

## A. Public Key

The public key can be distributed to authorized senders.

Its purpose is to encrypt data-encryption keys for the recipient.

It does not need to be secret.

## B. Private Key

The private key is used to recover encrypted data-encryption keys.

Each encryption epoch can have its own asymmetric key pair.

Historical private keys are retained in encrypted archive form.

## C. Refresh Secret

The Refresh Secret is a permanent 256-bit secret.

It is used with HMAC-SHA-256 to generate time-dependent
refresh values.

The Refresh Secret must remain confidential.

It must never be published alongside public encryption keys.

## D. Refresh Key

The Refresh Key is generated using:

RefreshKey = HMAC-SHA256(RefreshSecret, EpochCounter)

The initial epoch duration is 60 seconds.

Each epoch produces a different refresh value.

The refresh value is used as input to HKDF to derive an
archive-encryption key.

---

# 4. TIME-BASED EPOCH SYSTEM

XSRO divides time into fixed intervals.

Initial configuration:

PERIOD = 60 seconds

Epoch calculation:

Epoch = floor(UnixTimestamp / PERIOD)

Example:

Epoch 1000 -> Refresh Key A
Epoch 1001 -> Refresh Key B
Epoch 1002 -> Refresh Key C
Epoch 1003 -> Refresh Key D

Each epoch has an associated encryption key pair.

The system identifies encrypted data using its corresponding
epoch identifier.

The epoch identifier is metadata, not a secret.

IMPORTANT:
The epoch duration is configurable and must be evaluated against
the application's threat model.

---

# 5. ENCRYPTION ARCHITECTURE

XSRO uses hybrid encryption.

Instead of encrypting large files directly using RSA,
it generates a random symmetric data-encryption key.

Proposed encryption process:

1. Sender obtains the recipient's authenticated public-key manifest.
2. Sender verifies the manifest signature.
3. Sender generates a random 256-bit AES data key.
4. Sender encrypts the message using AES-256-GCM.
5. Sender encrypts the AES data key using the recipient's RSA public key.
6. Sender stores the ciphertext, encrypted data key, IV, and epoch.
7. Recipient retrieves the corresponding archived private key.
8. Recipient decrypts the encrypted data key.
9. Recipient decrypts the original message.

Encryption structure:

ENVELOPE = {
    version,
    epoch,
    iv,
    wrappedKey,
    ciphertext
}

The ciphertext is protected using authenticated encryption.

---

# 6. REFRESH KEY GENERATION

The refresh mechanism is inspired by TOTP.

However, XSRO does not use a six-digit OTP.

It uses a full-length HMAC output.

Proposed algorithm:

Epoch = floor(UnixTime / 60)

RefreshKey = HMAC-SHA256(
    RefreshSecret,
    Epoch
)

The output is 256 bits.

The refresh key is then passed through HKDF-SHA-256.

ArchiveKey = HKDF-SHA256(
    RefreshKey,
    RandomSalt,
    "XSRO-ARCHIVE-V1"
)

The derived ArchiveKey protects the archived private key.

A unique random salt is generated for each archive entry.

---

# 7. PRIVATE KEY ARCHIVING

Historical private keys must remain recoverable.

When an epoch expires:

1. Stop using its public key for new encryption.
2. Preserve its corresponding private key.
3. Derive the appropriate epoch Refresh Key.
4. Derive an archive-encryption key using HKDF.
5. Encrypt the private key using AES-256-GCM.
6. Store the encrypted private key with its epoch metadata.

Archive structure:

ARCHIVE = {
    epoch,
    salt,
    iv,
    encryptedPrivateKey
}

Historical recovery:

1. Retrieve the requested archive.
2. Read its epoch identifier.
3. Regenerate the corresponding Refresh Key.
4. Derive the archive-encryption key.
5. Decrypt the archived private key.
6. Use the recovered private key to decrypt historical data.

The archive must preserve the information required to recover
the historical key.

The Refresh Secret must also remain securely backed up.

---

# 8. DECENTRALIZED ARCHITECTURE

XSRO is initially designed without mandatory servers.

The recipient manages:

- Permanent identity signing key.
- Refresh Secret.
- Active encryption key.
- Historical private-key archives.

The sender receives:

- Recipient identity public key.
- Authenticated encryption public-key manifest.

The sender does not need the recipient's Refresh Secret.

The recipient's identity signing key authenticates each
epoch-specific public-key manifest.

A recipient identity public key must be authenticated independently,
for example through a trusted fingerprint exchange.

Without this step, an attacker could substitute a malicious
public key.

---

# 9. CRYPTOGRAPHIC PRIMITIVES

Initial prototype configuration:

Identity signing:
RSA-PSS 3072-bit

Epoch encryption:
RSA-OAEP 3072-bit

Refresh generation:
HMAC-SHA-256

Key derivation:
HKDF-SHA-256

Message encryption:
AES-256-GCM

Archive encryption:
AES-256-GCM

Random generation:
Cryptographically secure random generator

These are established cryptographic primitives.

XSRO combines them into an experimental key-management architecture.

---

# 10. SUPPORTED APPLICATIONS

## A. Secure Messaging

Messages are encrypted using epoch-specific recipient keys.

Historical messages can remain decryptable using archived keys.

## B. Secure File Storage

Files can be encrypted using randomly generated AES keys.

Their encrypted data keys are associated with specific epochs.

## C. API Communication

Applications can exchange encrypted payloads using
authenticated public-key manifests.

## D. Enterprise Communication

Organizations can experiment with automatic encryption-key
rotation and historical recovery.

## E. IoT Devices

Connected devices can use epoch-based key management.

Implementation must account for clock synchronization,
limited storage, and device recovery.

## F. Backup Encryption

Historical encryption keys can be retained in protected archives
to recover older encrypted backups.

---

# 11. SECURITY OBJECTIVES

XSRO should eventually be evaluated against the following threats:

1. Unauthorized access to encrypted data.
2. Theft of historical private-key archives.
3. Public-key substitution attacks.
4. Replay attacks.
5. Refresh Secret compromise.
6. Device compromise.
7. Clock manipulation.
8. Archive modification.
9. Key synchronization failures.
10. Loss of historical recovery material.

The design must also consider forward secrecy.

IMPORTANT:
Rotating RSA keys does not automatically provide forward secrecy.

If an attacker obtains the Refresh Secret and all archived
private keys, historical data may become accessible.

A separate forward-secure key-evolution design would be needed
to address this threat.

---

# 12. CURRENT PROTOTYPE

The first TypeScript prototype implements:

- RSA identity generation.
- RSA epoch key generation.
- HMAC refresh generation.
- HKDF archive key derivation.
- AES-256-GCM archive encryption.
- RSA-OAEP data-key wrapping.
- AES-256-GCM message encryption.
- RSA-PSS manifest signatures.
- Historical private-key recovery.

The current prototype operates in one process.

Its archives and secrets are stored in memory.

It is intended for functional experimentation only.

It does not yet implement independent sender and recipient
storage, secure persistent storage, or a complete distributed
key exchange.

---

# 13. DEVELOPMENT ROADMAP

PHASE 1 - FUNCTIONAL PROTOTYPE

- Implement refresh generation.
- Implement 60-second epochs.
- Implement message encryption.
- Implement message decryption.
- Implement historical key recovery.

PHASE 2 - MULTI-DEVICE TESTING

- Separate sender and recipient.
- Export public-key manifests.
- Persist encrypted archives.
- Test independent decryption.
- Test clock differences.

PHASE 3 - SECURITY TESTING

- Test archive tampering.
- Test incorrect refresh secrets.
- Test incorrect epochs.
- Test replay attacks.
- Test public-key substitution.
- Test compromised-key scenarios.

PHASE 4 - PERFORMANCE

- Benchmark RSA key generation.
- Benchmark encryption and decryption.
- Benchmark archive recovery.
- Test large-file encryption.
- Evaluate faster key-establishment alternatives.

PHASE 5 - PROTOCOL SPECIFICATION

- Define message formats.
- Define key lifecycle.
- Define archive lifecycle.
- Define recovery policies.
- Define threat model.
- Obtain independent cryptographic review.

PHASE 6 - PRODUCTION EVALUATION

- Secure persistent key storage.
- Backup and recovery mechanisms.
- Cross-platform implementation.
- Versioned protocol specification.
- Independent security audit.

---

# 14. KNOWN LIMITATIONS

XSRO is not yet production-ready.

Important unresolved questions:

1. How should Refresh Secrets be backed up?
2. How should devices synchronize historical archives?
3. How should a lost device recover its keys?
4. What happens when a device misses multiple epochs?
5. How should compromised keys be revoked?
6. How should public-key manifests be distributed?
7. How should historical archives eventually be destroyed?
8. How should forward secrecy be achieved?
9. Should RSA key generation occur every 60 seconds,
   or should epochs rotate only symmetric keys?
10. What is the appropriate cryptoperiod for each application?

A particularly important optimization is to avoid generating
new 3072-bit RSA key pairs every minute without a demonstrated
need. A more efficient architecture could use established
key-establishment mechanisms and rotate symmetric keys.

---

# 15. PROJECT GOAL

The goal of XSRO is to investigate whether a decentralized,
time-aware key-management architecture can provide useful
automatic key rotation while maintaining controlled access
to historical encrypted data.

The primary research question:

"Can time-dependent refresh-key derivation, asymmetric
encryption, and encrypted historical key archives be combined
into a practical, secure, decentralized encryption architecture?"

XSRO is an experimental cryptographic protocol proposal.

Its security, performance, and practical advantages must be
demonstrated through testing and independent analysis.

---

END OF XSRO RESEARCH DOCUMENT
 find flaws in this design
