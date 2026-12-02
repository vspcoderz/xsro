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
