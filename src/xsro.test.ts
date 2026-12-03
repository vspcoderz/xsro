import assert from "node:assert/strict";
import { createPublicKey, generateKeyPairSync, randomBytes } from "node:crypto";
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
  assert.notEqual(first.nonce, second.nonce);
  assert.notEqual(first.wrappedKey, second.wrappedKey);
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
  const rsa = createPublicKey(recipient.publicKeyPem);
  const ed25519 = createPublicKey(sender.publicKeyPem);

  assert.equal(rsa.asymmetricKeyType, "rsa");
  assert.equal(rsa.asymmetricKeyDetails?.modulusLength, 3072);
  assert.equal(ed25519.asymmetricKeyType, "ed25519");
});

test("recipient encryption rejects RSA keys outside the fixed suite size", () => {
  const { publicKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });

  assert.throws(
    () => encryptMessage(publicKey, Buffer.from("wrong suite"), sender.privateKeyPem),
    /exactly 3072 bits/,
  );
});

test("envelope rejects modified ciphertext and wrapped key", () => {
  const envelope = encryptMessage(
    recipient.publicKeyPem,
    Buffer.from("authenticated"),
    sender.privateKeyPem,
  );
  const tamperedCiphertext = {
    ...envelope,
    ciphertext: mutateBase64Url(envelope.ciphertext),
  };
  const tamperedWrappedKey = {
    ...envelope,
    wrappedKey: mutateBase64Url(envelope.wrappedKey),
  };

  assert.throws(
    () =>
      decryptMessage(
        tamperedCiphertext,
        recipient.privateKeyPem,
        sender.publicKeyPem,
        new InMemoryReplayStore(),
      ),
    InvalidEnvelopeError,
  );
  assert.throws(
    () =>
      decryptMessage(
        tamperedWrappedKey,
        recipient.privateKeyPem,
        sender.publicKeyPem,
        new InMemoryReplayStore(),
      ),
    InvalidEnvelopeError,
  );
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
    { ...envelope, nonce: mutateBase64Url(envelope.nonce) },
    { ...envelope, ciphertext: mutateBase64Url(envelope.ciphertext) },
    { ...envelope, tag: mutateBase64Url(envelope.tag) },
    { ...envelope, signature: mutateBase64Url(envelope.signature) },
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
      { ...envelope, nonce: `${envelope.nonce}=` },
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
        { ...envelope, version: 2 },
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

test("replayed envelopes are rejected before the expensive key unwrap", () => {
  const envelope = encryptMessage(
    recipient.publicKeyPem,
    Buffer.from("replay cost"),
    sender.privateKeyPem,
  );
  const permissive = { claim: () => true };
  const rejecting = { claim: () => false };
  const iterations = 40;

  // Warm up both paths so JIT does not skew the comparison.
  for (let index = 0; index < 10; index++) {
    decryptMessage(envelope, recipient.privateKeyPem, sender.publicKeyPem, permissive);
  }
  for (let index = 0; index < 10; index++) {
    assert.throws(() =>
      decryptMessage(envelope, recipient.privateKeyPem, sender.publicKeyPem, rejecting),
    );
  }

  const time = (store: { claim: () => boolean }, shouldSucceed: boolean): number => {
    const start = process.hrtime.bigint();
    for (let index = 0; index < iterations; index++) {
      if (shouldSucceed) {
        decryptMessage(envelope, recipient.privateKeyPem, sender.publicKeyPem, store);
      } else {
        assert.throws(() =>
          decryptMessage(envelope, recipient.privateKeyPem, sender.publicKeyPem, store),
        );
      }
    }
    return Number(process.hrtime.bigint() - start);
  };

  const full = time(permissive, true);
  const rejected = time(rejecting, false);

  // A replay must not cost a full RSA private operation. The margin is loose
  // to stay stable on noisy CI machines, but the old ordering failed it badly.
  assert.ok(
    rejected * 2 < full,
    `rejected replay took ${rejected}ns vs full decrypt ${full}ns`,
  );
});

test("key type and size guards are enforced on both sides", () => {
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

  // Recipient public key must be RSA-3072.
  assert.throws(
    () => encryptMessage(sender.publicKeyPem, Buffer.from("x"), sender.privateKeyPem),
    /RSA public key must be exactly 3072 bits/,
  );
  // Sender private key must be Ed25519.
  assert.throws(
    () => encryptMessage(recipient.publicKeyPem, Buffer.from("x"), rsa2048Private),
    /Sender key must be Ed25519/,
  );
  // Recipient private key must be RSA-3072.
  assert.throws(
    () =>
      decryptMessage(
        envelope,
        rsa2048Private,
        sender.publicKeyPem,
        new InMemoryReplayStore(),
      ),
    /RSA private key must be exactly 3072 bits/,
  );
  assert.throws(
    () =>
      decryptMessage(
        envelope,
        sender.privateKeyPem,
        sender.publicKeyPem,
        new InMemoryReplayStore(),
      ),
    /RSA private key must be exactly 3072 bits/,
  );
  // Pinned sender key must be Ed25519.
  assert.throws(
    () =>
      decryptMessage(
        envelope,
        recipient.privateKeyPem,
        rsa2048Public,
        new InMemoryReplayStore(),
      ),
    /Sender key must be Ed25519/,
  );
});

test("archivePrivateKey rejects mismatched and non-RSA keys", () => {
  const otherRecipient = generateRecipientKeyPair();

  assert.throws(
    () => archivePrivateKey(recipient.privateKeyPem, archiveRootKey, otherRecipient.keyId),
    /Private key does not match keyId/,
  );
  assert.throws(
    () => archivePrivateKey(sender.privateKeyPem, archiveRootKey, recipient.keyId),
    /RSA private key must be exactly 3072 bits/,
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
        { ...envelope, nonce: 123 },
        recipient.privateKeyPem,
        sender.publicKeyPem,
        new InMemoryReplayStore(),
      ),
    /Invalid nonce/,
  );
  assert.throws(
    () => restorePrivateKey({ ...archive, version: 2 }, archiveRootKey),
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
