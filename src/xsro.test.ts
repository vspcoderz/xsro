import assert from "node:assert/strict";
import {
  constants,
  createCipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  hkdfSync,
  publicEncrypt,
  randomBytes,
  sign,
} from "node:crypto";
import test from "node:test";
import {
  archivePrivateKey,
  decryptMessage,
  encryptMessage,
  generateRecipientKeyPair,
  generateSenderSigningKeyPair,
  InMemoryReplayStore,
  InvalidEnvelopeError,
  restorePrivateKey,
} from "./xsro.ts";

const recipient = generateRecipientKeyPair();
const sender = generateSenderSigningKeyPair();
const archiveRootKey = randomBytes(32);

function mutateBase64Url(value: string): string {
  const first = value[0] === "A" ? "B" : "A";
  return `${first}${value.slice(1)}`;
}

function pemBlocksOf(pem: string): string[] {
  return pem.match(/-----BEGIN [A-Z ]+-----[\s\S]*?-----END [A-Z ]+-----/g) ?? [];
}

// Local copy of the canonical encoding, used only to hand-build legacy v1
// envelopes/archives (and one forged v2 envelope) in tests.
function encodeCanonicalLocal(domain: string, fields: (string | number)[]): Buffer {
  const parts: Buffer[] = [];
  const push = (bytes: Buffer): void => {
    const length = Buffer.allocUnsafe(4);
    length.writeUInt32BE(bytes.length, 0);
    parts.push(length, bytes);
  };
  push(Buffer.from(domain, "utf8"));
  const count = Buffer.allocUnsafe(4);
  count.writeUInt32BE(fields.length, 0);
  parts.push(count);
  for (const field of fields) {
    if (typeof field === "number") {
      parts.push(Buffer.from([1]));
      push(Buffer.from(String(field), "utf8"));
    } else {
      parts.push(Buffer.from([0]));
      push(Buffer.from(field, "utf8"));
    }
  }
  return Buffer.concat(parts);
}

function v1PublicKeyId(publicKeyPem: string): string {
  const der = createPublicKey(publicKeyPem).export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("base64url");
}

function buildV1Fixture(plaintext: Buffer) {
  const recipient = generateKeyPairSync("rsa", {
    modulusLength: 3072,
    publicExponent: 0x10001,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const sender = generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const dek = randomBytes(32);
  const nonce = randomBytes(12);
  const wrappedKey = publicEncrypt(
    {
      key: recipient.publicKey,
      padding: constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    dek,
  ).toString("base64url");
  const envelope = {
    version: 1,
    suite: "RSA-OAEP-SHA256+A256GCM",
    recipientKeyId: v1PublicKeyId(recipient.publicKey),
    senderKeyId: v1PublicKeyId(sender.publicKey),
    messageId: randomBytes(16).toString("base64url"),
    nonce: nonce.toString("base64url"),
    wrappedKey,
    ciphertext: "",
    tag: "",
    signature: "",
  };
  const cipher = createCipheriv("aes-256-gcm", dek, nonce, { authTagLength: 16 });
  cipher.setAAD(
    encodeCanonicalLocal("XSRO/v1/envelope/aad", [
      envelope.version,
      envelope.suite,
      envelope.recipientKeyId,
      envelope.senderKeyId,
      envelope.messageId,
      envelope.wrappedKey,
    ]),
  );
  envelope.ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]).toString(
    "base64url",
  );
  envelope.tag = cipher.getAuthTag().toString("base64url");
  envelope.signature = sign(
    null,
    encodeCanonicalLocal("XSRO/v1/envelope/sig", [
      envelope.version,
      envelope.suite,
      envelope.recipientKeyId,
      envelope.senderKeyId,
      envelope.messageId,
      envelope.nonce,
      envelope.wrappedKey,
      envelope.ciphertext,
      envelope.tag,
    ]),
    sender.privateKey,
  ).toString("base64url");
  return {
    envelope,
    recipientPublicKeyPem: recipient.publicKey,
    recipientPrivateKeyPem: recipient.privateKey,
    senderPublicKeyPem: sender.publicKey,
  };
}

function buildV1Archive(privateKeyPem: string, rootKey: Buffer, keyId: string) {
  const salt = randomBytes(32);
  const nonce = randomBytes(12);
  const archiveKey = Buffer.from(
    hkdfSync(
      "sha256",
      rootKey,
      salt,
      Buffer.from(`xsro/private-key-archive/v1/${keyId}`, "utf8"),
      32,
    ),
  );
  const archive = {
    version: 1,
    suite: "HKDF-SHA256+A256GCM",
    keyId,
    salt: salt.toString("base64url"),
    nonce: nonce.toString("base64url"),
    ciphertext: "",
    tag: "",
  };
  const cipher = createCipheriv("aes-256-gcm", archiveKey, nonce, { authTagLength: 16 });
  cipher.setAAD(
    encodeCanonicalLocal("XSRO/v1/archive/aad", [
      archive.version,
      archive.suite,
      archive.keyId,
      archive.salt,
    ]),
  );
  archive.ciphertext = Buffer.concat([
    cipher.update(Buffer.from(privateKeyPem, "utf8")),
    cipher.final(),
  ]).toString("base64url");
  archive.tag = cipher.getAuthTag().toString("base64url");
  return archive;
}

test("hybrid envelope round-trips bytes", () => {
  const plaintext = Buffer.from("XSRO experimental payload \u{1f512}", "utf8");
  const envelope = encryptMessage(recipient.publicKeyPem, plaintext, sender.privateKeyPem);

  assert.deepEqual(
    decryptMessage(envelope, recipient.privateKeyPem, sender.publicKeyPem, new InMemoryReplayStore()),
    plaintext,
  );
});

test("hybrid envelope supports an empty plaintext", () => {
  const envelope = encryptMessage(recipient.publicKeyPem, Buffer.alloc(0), sender.privateKeyPem);

  assert.deepEqual(
    decryptMessage(
      envelope,
      recipient.privateKeyPem,
      sender.publicKeyPem,
      new InMemoryReplayStore(),
    ),
    Buffer.alloc(0),
  );
});

test("message size is bounded", () => {
  assert.throws(
    () =>
      encryptMessage(
        recipient.publicKeyPem,
        Buffer.alloc(16 * 1024 * 1024 + 1),
        sender.privateKeyPem,
      ),
    RangeError,
  );
});

test("encryptions are randomized per message", () => {
  const first = encryptMessage(recipient.publicKeyPem, Buffer.from("same"), sender.privateKeyPem);
  const second = encryptMessage(recipient.publicKeyPem, Buffer.from("same"), sender.privateKeyPem);

  assert.notEqual(first.messageId, second.messageId);
  assert.notEqual(first.encapsulation, second.encapsulation);
  assert.notEqual(first.ciphertext, second.ciphertext);
});

test("archives are randomized per entry", () => {
  const first = archivePrivateKey(recipient.privateKeyPem, archiveRootKey, recipient.keyId);
  const second = archivePrivateKey(recipient.privateKeyPem, archiveRootKey, recipient.keyId);

  assert.notEqual(first.salt, second.salt);
  assert.notEqual(first.nonce, second.nonce);
  assert.notEqual(first.ciphertext, second.ciphertext);
});

test("generated recipient and sender keys match the documented algorithms", () => {
  const [recipientX25519, recipientMlKem] = pemBlocksOf(recipient.publicKeyPem).map((pem) =>
    createPublicKey(pem),
  );
  const [senderEd25519, senderMlDsa] = pemBlocksOf(sender.publicKeyPem).map((pem) =>
    createPublicKey(pem),
  );

  assert.equal(recipientX25519.asymmetricKeyType, "x25519");
  assert.equal(recipientMlKem.asymmetricKeyType, "ml-kem-1024");
  assert.equal(senderEd25519.asymmetricKeyType, "ed25519");
  assert.equal(senderMlDsa.asymmetricKeyType, "ml-dsa-87");
});

test("recipient encryption rejects non-bundle public keys", () => {
  const { publicKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });

  assert.throws(
    () => encryptMessage(publicKey, Buffer.from("wrong suite"), sender.privateKeyPem),
    /X25519 \+ ML-KEM-1024 PEM bundle/,
  );
});

test("envelope rejects modified ciphertext and KEM encapsulations", () => {
  const envelope = encryptMessage(
    recipient.publicKeyPem,
    Buffer.from("authenticated"),
    sender.privateKeyPem,
  );
  const tamperedCiphertext = {
    ...envelope,
    ciphertext: mutateBase64Url(envelope.ciphertext),
  };
  const tamperedEncapsulation = {
    ...envelope,
    encapsulation: mutateBase64Url(envelope.encapsulation),
  };

  for (const tampered of [tamperedCiphertext, tamperedEncapsulation]) {
    assert.throws(
      () =>
        decryptMessage(
          tampered,
          recipient.privateKeyPem,
          sender.publicKeyPem,
          new InMemoryReplayStore(),
        ),
      InvalidEnvelopeError,
    );
  }
  assert.throws(() =>
    decryptMessage(
      { ...envelope, recipientKeyId: mutateBase64Url(envelope.recipientKeyId) },
      recipient.privateKeyPem,
      sender.publicKeyPem,
      new InMemoryReplayStore(),
    ),
  );
});

test("envelope cannot be decrypted by another recipient", () => {
  const otherRecipient = generateRecipientKeyPair();
  const envelope = encryptMessage(
    recipient.publicKeyPem,
    Buffer.from("recipient-bound"),
    sender.privateKeyPem,
  );

  assert.throws(
    () =>
      decryptMessage(
        envelope,
        otherRecipient.privateKeyPem,
        sender.publicKeyPem,
        new InMemoryReplayStore(),
      ),
    InvalidEnvelopeError,
  );
});

test("envelope requires the pinned sender signing key", () => {
  const envelope = encryptMessage(recipient.publicKeyPem, Buffer.from("signed"), sender.privateKeyPem);
  const otherSender = generateSenderSigningKeyPair();

  assert.throws(
    () =>
      decryptMessage(
        envelope,
        recipient.privateKeyPem,
        otherSender.publicKeyPem,
        new InMemoryReplayStore(),
      ),
    InvalidEnvelopeError,
  );
});

test("signature covers every security-relevant envelope field", () => {
  const envelope = encryptMessage(
    recipient.publicKeyPem,
    Buffer.from("signed fields"),
    sender.privateKeyPem,
  );
  const tamperedEnvelopes = [
    { ...envelope, senderKeyId: mutateBase64Url(envelope.senderKeyId) },
    { ...envelope, messageId: mutateBase64Url(envelope.messageId) },
    { ...envelope, encapsulation: mutateBase64Url(envelope.encapsulation) },
    { ...envelope, ciphertext: mutateBase64Url(envelope.ciphertext) },
    { ...envelope, signature: mutateBase64Url(envelope.signature) },
    { ...envelope, signaturePq: mutateBase64Url(envelope.signaturePq) },
  ];

  for (const tampered of tamperedEnvelopes) {
    assert.throws(
      () =>
        decryptMessage(
          tampered,
          recipient.privateKeyPem,
          sender.publicKeyPem,
          new InMemoryReplayStore(),
        ),
      InvalidEnvelopeError,
    );
  }
});

test("envelope parser rejects unknown and non-canonical fields", () => {
  const envelope = encryptMessage(
    recipient.publicKeyPem,
    Buffer.from("strict format"),
    sender.privateKeyPem,
  );

  assert.throws(() =>
    decryptMessage(
      { ...envelope, ignored: true },
      recipient.privateKeyPem,
      sender.publicKeyPem,
      new InMemoryReplayStore(),
    ),
  );
  assert.throws(() =>
    decryptMessage(
      { ...envelope, encapsulation: `${envelope.encapsulation}=` },
      recipient.privateKeyPem,
      sender.publicKeyPem,
      new InMemoryReplayStore(),
    ),
  );
  assert.throws(() =>
    decryptMessage(
      { ...envelope, senderKeyId: "A".repeat(1_000_000) },
      recipient.privateKeyPem,
      sender.publicKeyPem,
      new InMemoryReplayStore(),
    ),
  );
});

test("replay store claims message IDs only after successful authentication", () => {
  const replayStore = new InMemoryReplayStore();
  const envelope = encryptMessage(recipient.publicKeyPem, Buffer.from("once"), sender.privateKeyPem);
  const invalid = { ...envelope, ciphertext: mutateBase64Url(envelope.ciphertext) };

  assert.throws(() =>
    decryptMessage(invalid, recipient.privateKeyPem, sender.publicKeyPem, replayStore),
  );
  assert.equal(replayStore.has(envelope.messageId), false);
  assert.deepEqual(
    decryptMessage(envelope, recipient.privateKeyPem, sender.publicKeyPem, replayStore),
    Buffer.from("once"),
  );
  assert.throws(
    () =>
      decryptMessage(envelope, recipient.privateKeyPem, sender.publicKeyPem, replayStore),
    InvalidEnvelopeError,
  );
});

test("a fresh in-memory replay store does not remember earlier claims", () => {
  const envelope = encryptMessage(recipient.publicKeyPem, Buffer.from("restart"), sender.privateKeyPem);
  const firstProcessStore = new InMemoryReplayStore();
  const secondProcessStore = new InMemoryReplayStore();

  assert.deepEqual(
    decryptMessage(envelope, recipient.privateKeyPem, sender.publicKeyPem, firstProcessStore),
    Buffer.from("restart"),
  );
  assert.deepEqual(
    decryptMessage(envelope, recipient.privateKeyPem, sender.publicKeyPem, secondProcessStore),
    Buffer.from("restart"),
  );
});

test("replay-store failures are surfaced to the caller", () => {
  const envelope = encryptMessage(recipient.publicKeyPem, Buffer.from("store failure"), sender.privateKeyPem);
  const replayStore = {
    claim() {
      throw new Error("replay database unavailable");
    },
  };

  assert.throws(
    () =>
      decryptMessage(envelope, recipient.privateKeyPem, sender.publicKeyPem, replayStore),
    /replay database unavailable/,
  );
});

test("archived key restores historical decryption after key rotation (no forward secrecy)", () => {
  const oldRecipient = generateRecipientKeyPair();
  const secondOldRecipient = generateRecipientKeyPair();
  const oldEnvelope = encryptMessage(
    oldRecipient.publicKeyPem,
    Buffer.from("historical"),
    sender.privateKeyPem,
  );
  const secondOldEnvelope = encryptMessage(
    secondOldRecipient.publicKeyPem,
    Buffer.from("also recoverable"),
    sender.privateKeyPem,
  );
  const archive = archivePrivateKey(
    oldRecipient.privateKeyPem,
    archiveRootKey,
    oldRecipient.keyId,
  );
  const secondArchive = archivePrivateKey(
    secondOldRecipient.privateKeyPem,
    archiveRootKey,
    secondOldRecipient.keyId,
  );
  const rotatedRecipient = generateRecipientKeyPair();
  const restoredPrivateKey = restorePrivateKey(archive, archiveRootKey);
  const restoredSecondPrivateKey = restorePrivateKey(secondArchive, archiveRootKey);

  assert.notEqual(rotatedRecipient.keyId, oldRecipient.keyId);
  assert.deepEqual(
    decryptMessage(
      oldEnvelope,
      restoredPrivateKey,
      sender.publicKeyPem,
      new InMemoryReplayStore(),
    ),
    Buffer.from("historical"),
  );
  assert.deepEqual(
    decryptMessage(
      secondOldEnvelope,
      restoredSecondPrivateKey,
      sender.publicKeyPem,
      new InMemoryReplayStore(),
    ),
    Buffer.from("also recoverable"),
  );
});

test("archive rejects tampering, wrong root key, and mismatched key id", () => {
  const archive = archivePrivateKey(recipient.privateKeyPem, archiveRootKey, recipient.keyId);
  const tampered = { ...archive, ciphertext: mutateBase64Url(archive.ciphertext) };
  const changedSalt = { ...archive, salt: mutateBase64Url(archive.salt) };

  assert.throws(() => restorePrivateKey(tampered, archiveRootKey), InvalidEnvelopeError);
  assert.throws(() => restorePrivateKey(changedSalt, archiveRootKey), InvalidEnvelopeError);
  assert.throws(() => restorePrivateKey(archive, randomBytes(32)), InvalidEnvelopeError);
  assert.throws(() =>
    archivePrivateKey(recipient.privateKeyPem, archiveRootKey, "wrong-key-id"),
  );
});

test("archive root key must be exactly 32 bytes", () => {
  assert.throws(() =>
    archivePrivateKey(recipient.privateKeyPem, randomBytes(31), recipient.keyId),
  );
});

test("envelope parser enforces exact key-id lengths", () => {
  const envelope = encryptMessage(
    recipient.publicKeyPem,
    Buffer.from("key id lengths"),
    sender.privateKeyPem,
  );
  const shortKeyId = Buffer.alloc(31).toString("base64url");

  assert.throws(
    () =>
      decryptMessage(
        { ...envelope, recipientKeyId: shortKeyId },
        recipient.privateKeyPem,
        sender.publicKeyPem,
        new InMemoryReplayStore(),
      ),
    /Invalid envelope field length/,
  );
  assert.throws(
    () =>
      decryptMessage(
        { ...envelope, senderKeyId: shortKeyId },
        recipient.privateKeyPem,
        sender.publicKeyPem,
        new InMemoryReplayStore(),
      ),
    /Invalid envelope field length/,
  );
});

test("envelope parser rejects unsupported version and suite", () => {
  const envelope = encryptMessage(
    recipient.publicKeyPem,
    Buffer.from("versioned"),
    sender.privateKeyPem,
  );

  assert.throws(
    () =>
      decryptMessage(
        { ...envelope, version: 4 },
        recipient.privateKeyPem,
        sender.publicKeyPem,
        new InMemoryReplayStore(),
      ),
    /Unsupported envelope version or suite/,
  );
  assert.throws(
    () =>
      decryptMessage(
        { ...envelope, version: 1 },
        recipient.privateKeyPem,
        sender.publicKeyPem,
        new InMemoryReplayStore(),
      ),
    /Unsupported envelope version or suite/,
  );
  assert.throws(
    () =>
      decryptMessage(
        { ...envelope, suite: "RSA-OAEP-SHA256+A128GCM" },
        recipient.privateKeyPem,
        sender.publicKeyPem,
        new InMemoryReplayStore(),
      ),
    /Unsupported envelope version or suite/,
  );
});

test("encryptMessage rejects non-byte plaintext at the API boundary", () => {
  assert.throws(
    () =>
      encryptMessage(
        recipient.publicKeyPem,
        "not bytes" as unknown as Uint8Array,
        sender.privateKeyPem,
      ),
    TypeError,
  );
});

test("archive key ids must be canonical 32-byte base64url values", () => {
  const archive = archivePrivateKey(recipient.privateKeyPem, archiveRootKey, recipient.keyId);

  assert.throws(
    () => restorePrivateKey({ ...archive, keyId: "not base64url !!!" }, archiveRootKey),
    TypeError,
  );
  assert.throws(
    () =>
      restorePrivateKey(
        { ...archive, keyId: Buffer.alloc(31).toString("base64url") },
        archiveRootKey,
      ),
    TypeError,
  );
  assert.throws(
    () => restorePrivateKey({ ...archive, keyId: "A".repeat(1_000_000) }, archiveRootKey),
    RangeError,
  );
  assert.throws(
    () => archivePrivateKey(recipient.privateKeyPem, archiveRootKey, "short"),
    TypeError,
  );
});

test("archive key id is authenticated, not just parsed", () => {
  const archive = archivePrivateKey(recipient.privateKeyPem, archiveRootKey, recipient.keyId);
  const otherKeyId = generateRecipientKeyPair().keyId;

  assert.throws(
    () => restorePrivateKey({ ...archive, keyId: otherKeyId }, archiveRootKey),
    InvalidEnvelopeError,
  );
});

test("archive parser bounds salt, nonce, and tag before decoding", () => {
  const archive = archivePrivateKey(recipient.privateKeyPem, archiveRootKey, recipient.keyId);
  const oversized = "A".repeat(8 * 1024 * 1024);

  for (const field of ["salt", "nonce", "tag"] as const) {
    const start = process.hrtime.bigint();
    assert.throws(
      () => restorePrivateKey({ ...archive, [field]: oversized }, archiveRootKey),
      RangeError,
    );
    const elapsed = Number(process.hrtime.bigint() - start) / 1e6;
    assert.ok(elapsed < 50, `${field} oversized input took ${elapsed}ms`);
  }
});

test("single-character mutations of every envelope field are rejected", () => {
  const envelope = encryptMessage(
    recipient.publicKeyPem,
    Buffer.from("mutation sweep"),
    sender.privateKeyPem,
  );

  for (const key of Object.keys(envelope) as (keyof typeof envelope)[]) {
    const value = envelope[key];
    if (typeof value !== "string") {
      continue;
    }
    const mutations = new Set([mutateBase64Url(value), `${value}A`, value.slice(0, -1)]);
    mutations.delete(value);
    for (const mutated of mutations) {
      assert.throws(
        () =>
          decryptMessage(
            { ...envelope, [key]: mutated },
            recipient.privateKeyPem,
            sender.publicKeyPem,
            new InMemoryReplayStore(),
          ),
        `${key} mutation was accepted: ${mutated}`,
      );
    }
  }
});

test("replayed envelopes are rejected before key establishment", () => {
  const envelope = encryptMessage(
    recipient.publicKeyPem,
    Buffer.from("replay cost"),
    sender.privateKeyPem,
  );
  const permissive = { claim: () => true };
  const rejecting = { claim: () => false };

  // Warm up both paths so JIT does not skew the comparison.
  for (let index = 0; index < 10; index++) {
    decryptMessage(envelope, recipient.privateKeyPem, sender.publicKeyPem, permissive);
  }
  for (let index = 0; index < 10; index++) {
    assert.throws(() =>
      decryptMessage(envelope, recipient.privateKeyPem, sender.publicKeyPem, rejecting),
    );
  }

  // Best-of batches: the rejected path is a strict subset of the full-decrypt
  // work (identical parsing + signature verification, then the claim stops
  // it before ML-KEM decapsulation and X25519 DH), so its best batch must win.
  const bestOf = (store: { claim: () => boolean }, shouldSucceed: boolean): number => {
    let best = Number.POSITIVE_INFINITY;
    for (let round = 0; round < 5; round++) {
      const start = process.hrtime.bigint();
      for (let index = 0; index < 50; index++) {
        if (shouldSucceed) {
          decryptMessage(envelope, recipient.privateKeyPem, sender.publicKeyPem, store);
        } else {
          assert.throws(() =>
            decryptMessage(envelope, recipient.privateKeyPem, sender.publicKeyPem, store),
          );
        }
      }
      best = Math.min(best, Number(process.hrtime.bigint() - start));
    }
    return best;
  };

  const full = bestOf(permissive, true);
  const rejected = bestOf(rejecting, false);

  assert.ok(
    rejected < full,
    `rejected replay took ${rejected}ns vs full decrypt ${full}ns`,
  );
});

test("key bundle type guards are enforced on both sides", () => {
  const { publicKey: rsa2048Public, privateKey: rsa2048Private } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const envelope = encryptMessage(
    recipient.publicKeyPem,
    Buffer.from("guards"),
    sender.privateKeyPem,
  );

  // Recipient public key must be the X25519 + ML-KEM-1024 bundle.
  assert.throws(
    () => encryptMessage(sender.publicKeyPem, Buffer.from("x"), sender.privateKeyPem),
    /X25519 \+ ML-KEM-1024 PEM bundle/,
  );
  // Sender private key must be the Ed25519 + ML-DSA-87 bundle.
  assert.throws(
    () => encryptMessage(recipient.publicKeyPem, Buffer.from("x"), rsa2048Private),
    /Ed25519 \+ ML-DSA-87 PEM bundle/,
  );
  // Recipient private key must be the X25519 + ML-KEM-1024 bundle.
  assert.throws(
    () =>
      decryptMessage(
        envelope,
        rsa2048Private,
        sender.publicKeyPem,
        new InMemoryReplayStore(),
      ),
    /X25519 \+ ML-KEM-1024 PEM bundle/,
  );
  assert.throws(
    () =>
      decryptMessage(
        envelope,
        sender.privateKeyPem,
        sender.publicKeyPem,
        new InMemoryReplayStore(),
      ),
    /X25519 \+ ML-KEM-1024 PEM bundle/,
  );
  // Pinned sender key must be the Ed25519 + ML-DSA-87 bundle.
  assert.throws(
    () =>
      decryptMessage(
        envelope,
        recipient.privateKeyPem,
        rsa2048Public,
        new InMemoryReplayStore(),
      ),
    /Ed25519 \+ ML-DSA-87 PEM bundle/,
  );
});

test("archivePrivateKey rejects mismatched and non-recipient keys", () => {
  const otherRecipient = generateRecipientKeyPair();

  assert.throws(
    () => archivePrivateKey(recipient.privateKeyPem, archiveRootKey, otherRecipient.keyId),
    /Private key does not match keyId/,
  );
  assert.throws(
    () => archivePrivateKey(sender.privateKeyPem, archiveRootKey, recipient.keyId),
    /X25519 \+ ML-KEM-1024 PEM bundle/,
  );
});

test("envelope and archive parsers reject wrong field types and versions", () => {
  const envelope = encryptMessage(
    recipient.publicKeyPem,
    Buffer.from("typed fields"),
    sender.privateKeyPem,
  );
  const archive = archivePrivateKey(recipient.privateKeyPem, archiveRootKey, recipient.keyId);

  assert.throws(
    () =>
      decryptMessage(
        { ...envelope, encapsulation: 123 },
        recipient.privateKeyPem,
        sender.publicKeyPem,
        new InMemoryReplayStore(),
      ),
    /Invalid encapsulation/,
  );
  assert.throws(
    () => restorePrivateKey({ ...archive, version: 3 }, archiveRootKey),
    /Unsupported archive version or suite/,
  );
  assert.throws(
    () => restorePrivateKey({ ...archive, suite: "other" }, archiveRootKey),
    /Unsupported archive version or suite/,
  );
  assert.throws(
    () => restorePrivateKey({ ...archive, salt: 123 }, archiveRootKey),
    /Invalid salt/,
  );
});

test("v1 RSA envelopes still decrypt (legacy compatibility)", () => {
  const { envelope, recipientPrivateKeyPem, senderPublicKeyPem } = buildV1Fixture(
    Buffer.from("legacy payload"),
  );

  assert.deepEqual(
    decryptMessage(
      envelope,
      recipientPrivateKeyPem,
      senderPublicKeyPem,
      new InMemoryReplayStore(),
    ),
    Buffer.from("legacy payload"),
  );
});

test("v1 archives still restore (legacy compatibility)", () => {
  const { envelope, recipientPublicKeyPem, recipientPrivateKeyPem, senderPublicKeyPem } =
    buildV1Fixture(Buffer.from("legacy archived"));
  const archive = buildV1Archive(
    recipientPrivateKeyPem,
    archiveRootKey,
    v1PublicKeyId(recipientPublicKeyPem),
  );

  const restoredPrivateKey = restorePrivateKey(archive, archiveRootKey);
  assert.equal(restoredPrivateKey, recipientPrivateKeyPem);
  assert.deepEqual(
    decryptMessage(
      envelope,
      restoredPrivateKey,
      senderPublicKeyPem,
      new InMemoryReplayStore(),
    ),
    Buffer.from("legacy archived"),
  );
});

test("v3 envelope with a low-order X25519 ephemeral point is rejected", () => {
  const envelope = encryptMessage(
    recipient.publicKeyPem,
    Buffer.from("small order"),
    sender.privateKeyPem,
  );
  // Zero the X25519 ephemeral point at the tail of the encapsulation
  // (ct_PQ || ct_T) and re-sign so that verification passes and decrypt
  // reaches HPKE decapsulation, where the X25519 DH must refuse the point.
  const forgedEnc = Buffer.from(envelope.encapsulation, "base64url");
  forgedEnc.fill(0, forgedEnc.length - 32);
  const forged = { ...envelope, encapsulation: forgedEnc.toString("base64url") };
  const signatureInput = encodeCanonicalLocal("XSRO/v3/envelope/sig", [
    forged.version,
    forged.suite,
    forged.recipientKeyId,
    forged.senderKeyId,
    forged.messageId,
    forged.encapsulation,
    forged.ciphertext,
  ]);
  const [ed25519PrivateKey, mlDsaPrivateKey] = pemBlocksOf(sender.privateKeyPem).map((pem) =>
    createPrivateKey(pem),
  );
  forged.signature = sign(null, signatureInput, ed25519PrivateKey).toString("base64url");
  forged.signaturePq = sign(null, signatureInput, mlDsaPrivateKey).toString("base64url");

  assert.throws(
    () =>
      decryptMessage(
        forged,
        recipient.privateKeyPem,
        sender.publicKeyPem,
        new InMemoryReplayStore(),
      ),
    InvalidEnvelopeError,
  );
});

test("PEM bundles are parsed strictly (count and block order)", () => {
  const recipientBlocks = pemBlocksOf(recipient.publicKeyPem);
  assert.equal(recipientBlocks.length, 2);

  // A single block is not a bundle.
  assert.throws(
    () => encryptMessage(recipientBlocks[0], Buffer.from("x"), sender.privateKeyPem),
    TypeError,
  );
  // Swapped block order puts ML-KEM where X25519 belongs.
  const swapped = `${recipientBlocks[1]}\n${recipientBlocks[0]}\n`;
  assert.throws(
    () => encryptMessage(swapped, Buffer.from("x"), sender.privateKeyPem),
    TypeError,
  );
  // A single-block pinned sender key does not satisfy a v2 envelope.
  const envelope = encryptMessage(
    recipient.publicKeyPem,
    Buffer.from("x"),
    sender.privateKeyPem,
  );
  assert.throws(
    () =>
      decryptMessage(
        envelope,
        recipient.privateKeyPem,
        pemBlocksOf(sender.publicKeyPem)[0],
        new InMemoryReplayStore(),
      ),
    TypeError,
  );
});
