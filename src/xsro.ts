import {
  constants,
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  hkdfSync,
  privateDecrypt,
  publicEncrypt,
  randomBytes,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";

const ENVELOPE_VERSION = 1;
const ENVELOPE_SUITE = "RSA-OAEP-SHA256+A256GCM";
const ARCHIVE_VERSION = 1;
const ARCHIVE_SUITE = "HKDF-SHA256+A256GCM";
const AES_KEY_BYTES = 32;
const GCM_NONCE_BYTES = 12;
const GCM_TAG_BYTES = 16;
const RSA_MIN_BITS = 3072;
const MAX_MESSAGE_BYTES = 16 * 1024 * 1024;
const MAX_ARCHIVE_BYTES = 64 * 1024;
const KEY_ID_BYTES = 32;
const ENVELOPE_AAD_DOMAIN = "XSRO/v1/envelope/aad";
const ENVELOPE_SIG_DOMAIN = "XSRO/v1/envelope/sig";
const ARCHIVE_AAD_DOMAIN = "XSRO/v1/archive/aad";
const FIELD_TYPE_STRING = 0;
const FIELD_TYPE_NUMBER = 1;

export interface RecipientKeyPair {
  publicKeyPem: string;
  privateKeyPem: string;
  keyId: string;
}

export interface SenderSigningKeyPair {
  publicKeyPem: string;
  privateKeyPem: string;
  keyId: string;
}

export interface Envelope {
  version: number;
  suite: string;
  recipientKeyId: string;
  senderKeyId: string;
  messageId: string;
  nonce: string;
  wrappedKey: string;
  ciphertext: string;
  tag: string;
  signature: string;
}

export interface PrivateKeyArchive {
  version: number;
  suite: string;
  keyId: string;
  salt: string;
  nonce: string;
  ciphertext: string;
  tag: string;
}

export class InvalidEnvelopeError extends Error {
  constructor() {
    super("Envelope authentication failed");
    this.name = "InvalidEnvelopeError";
  }
}

export interface ReplayStore {
  claim(messageId: string): boolean;
}

export class InMemoryReplayStore implements ReplayStore {
  readonly #seen = new Set<string>();

  has(messageId: string): boolean {
    return this.#seen.has(messageId);
  }

  claim(messageId: string): boolean {
    if (this.#seen.has(messageId)) {
      return false;
    }
    this.#seen.add(messageId);
    return true;
  }
}

export function generateRecipientKeyPair(): RecipientKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: RSA_MIN_BITS,
    publicExponent: 0x10001,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });

  const keyId = publicKeyId(createPublicKey(publicKey));
  return { publicKeyPem: publicKey, privateKeyPem: privateKey, keyId };
}

export function generateSenderSigningKeyPair(): SenderSigningKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });

  const keyId = publicKeyId(createPublicKey(publicKey));
  return { publicKeyPem: publicKey, privateKeyPem: privateKey, keyId };
}

export function encryptMessage(
  publicKeyPem: string,
  plaintext: Uint8Array,
  senderPrivateKeyPem: string,
): Envelope {
  if (!(plaintext instanceof Uint8Array)) {
    throw new TypeError("plaintext must be a Uint8Array");
  }
  if (plaintext.byteLength > MAX_MESSAGE_BYTES) {
    throw new RangeError(`Messages must not exceed ${MAX_MESSAGE_BYTES} bytes`);
  }
  const publicKey = parseRsaPublicKey(publicKeyPem);
  const senderPrivateKey = parseEd25519PrivateKey(senderPrivateKeyPem);
  const senderPublicKey = createPublicKey(senderPrivateKey);
  const keyId = publicKeyId(publicKey);
  const dek = randomBytes(AES_KEY_BYTES);
  try {
    const nonce = randomBytes(GCM_NONCE_BYTES);
    const messageId = randomBytes(16).toString("base64url");
    const wrappedKey = publicEncrypt(
      {
        key: publicKey,
        padding: constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256",
      },
      dek,
    );

    const envelope: Envelope = {
      version: ENVELOPE_VERSION,
      suite: ENVELOPE_SUITE,
      recipientKeyId: keyId,
      senderKeyId: publicKeyId(senderPublicKey),
      messageId,
      nonce: nonce.toString("base64url"),
      wrappedKey: wrappedKey.toString("base64url"),
      ciphertext: "",
      tag: "",
      signature: "",
    };

    const cipher = createCipheriv("aes-256-gcm", dek, nonce, {
      authTagLength: GCM_TAG_BYTES,
    });
    cipher.setAAD(envelopeAad(envelope));
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    envelope.ciphertext = encrypted.toString("base64url");
    envelope.tag = cipher.getAuthTag().toString("base64url");
    envelope.signature = sign(null, envelopeSignatureInput(envelope), senderPrivateKey)
      .toString("base64url");
    return envelope;
  } finally {
    dek.fill(0);
  }
}

export function decryptMessage(
  input: unknown,
  privateKeyPem: string,
  expectedSenderPublicKeyPem: string,
  replayStore: ReplayStore,
): Buffer {
  const envelope = parseEnvelope(input);
  const senderPublicKey = parseEd25519PublicKey(expectedSenderPublicKeyPem);
  if (
    publicKeyId(senderPublicKey) !== envelope.senderKeyId ||
    !verify(
      null,
      envelopeSignatureInput(envelope),
      senderPublicKey,
      decodeBase64Url(envelope.signature),
    )
  ) {
    throw new InvalidEnvelopeError();
  }

  const privateKey = parseRsaPrivateKey(privateKeyPem);
  const publicKey = createPublicKey(privateKey);
  if (publicKeyId(publicKey) !== envelope.recipientKeyId) {
    throw new InvalidEnvelopeError();
  }

  // The signature above authenticates the message ID. Claim it before the
  // expensive RSA private operation so a captured envelope cannot be replayed
  // to force unbounded private-key work. A malformed envelope from an
  // authenticated sender may burn its own ID; that is preferable to a DoS.
  if (!replayStore.claim(envelope.messageId)) {
    throw new InvalidEnvelopeError();
  }

  let dek: Buffer;
  try {
    dek = privateDecrypt(
      {
        key: privateKey,
        padding: constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256",
      },
      decodeBase64Url(envelope.wrappedKey),
    );
  } catch {
    throw new InvalidEnvelopeError();
  }

  try {
    if (dek.length !== AES_KEY_BYTES) {
      throw new InvalidEnvelopeError();
    }
    const decipher = createDecipheriv(
      "aes-256-gcm",
      dek,
      decodeBase64Url(envelope.nonce),
      { authTagLength: GCM_TAG_BYTES },
    );
    decipher.setAAD(envelopeAad(envelope));
    decipher.setAuthTag(decodeBase64Url(envelope.tag));
    return Buffer.concat([
      decipher.update(decodeBase64Url(envelope.ciphertext)),
      decipher.final(),
    ]);
  } catch (error) {
    if (error instanceof InvalidEnvelopeError) {
      throw error;
    }
    throw new InvalidEnvelopeError();
  } finally {
    dek.fill(0);
  }
}

export function archivePrivateKey(
  privateKeyPem: string,
  archiveRootKey: Uint8Array,
  keyId: string,
): PrivateKeyArchive {
  assertArchiveRootKey(archiveRootKey);
  assertKeyId(keyId);
  const privateKey = parseRsaPrivateKey(privateKeyPem);
  if (publicKeyId(createPublicKey(privateKey)) !== keyId) {
    throw new TypeError("Private key does not match keyId");
  }

  const salt = randomBytes(32);
  const nonce = randomBytes(GCM_NONCE_BYTES);
  const archiveKey = deriveArchiveKey(archiveRootKey, salt, keyId);
  const plaintext = Buffer.from(privateKeyPem, "utf8");
  const archive: PrivateKeyArchive = {
    version: ARCHIVE_VERSION,
    suite: ARCHIVE_SUITE,
    keyId,
    salt: salt.toString("base64url"),
    nonce: nonce.toString("base64url"),
    ciphertext: "",
    tag: "",
  };

  try {
    const cipher = createCipheriv("aes-256-gcm", archiveKey, nonce, {
      authTagLength: GCM_TAG_BYTES,
    });
    cipher.setAAD(archiveAad(archive));
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    archive.ciphertext = encrypted.toString("base64url");
    archive.tag = cipher.getAuthTag().toString("base64url");
    return archive;
  } finally {
    archiveKey.fill(0);
    plaintext.fill(0);
  }
}

export function restorePrivateKey(
  input: unknown,
  archiveRootKey: Uint8Array,
): string {
  assertArchiveRootKey(archiveRootKey);
  const archive = parsePrivateKeyArchive(input);
  const salt = decodeBase64Url(archive.salt);
  const nonce = decodeBase64Url(archive.nonce);
  const archiveKey = deriveArchiveKey(archiveRootKey, salt, archive.keyId);

  try {
    const decipher = createDecipheriv("aes-256-gcm", archiveKey, nonce, {
      authTagLength: GCM_TAG_BYTES,
    });
    decipher.setAAD(archiveAad(archive));
    decipher.setAuthTag(decodeBase64Url(archive.tag));
    const plaintext = Buffer.concat([
      decipher.update(decodeBase64Url(archive.ciphertext)),
      decipher.final(),
    ]);
    try {
      const privateKeyPem = plaintext.toString("utf8");
      const privateKey = parseRsaPrivateKey(privateKeyPem);
      if (publicKeyId(createPublicKey(privateKey)) !== archive.keyId) {
        throw new InvalidEnvelopeError();
      }
      return privateKeyPem;
    } finally {
      plaintext.fill(0);
    }
  } catch (error) {
    if (error instanceof InvalidEnvelopeError) {
      throw error;
    }
    throw new InvalidEnvelopeError();
  } finally {
    archiveKey.fill(0);
  }
}

function deriveArchiveKey(rootKey: Uint8Array, salt: Uint8Array, keyId: string): Buffer {
  return Buffer.from(
    hkdfSync(
      "sha256",
      rootKey,
      salt,
      Buffer.from(`xsro/private-key-archive/v1/${keyId}`, "utf8"),
      AES_KEY_BYTES,
    ),
  );
}

function publicKeyId(key: KeyObject): string {
  const der = key.export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("base64url");
}

function parseRsaPublicKey(pem: string): KeyObject {
  const key = createPublicKey(pem);
  if (key.asymmetricKeyType !== "rsa" || key.asymmetricKeyDetails?.modulusLength !== RSA_MIN_BITS) {
    throw new TypeError(`RSA public key must be exactly ${RSA_MIN_BITS} bits`);
  }
  return key;
}

function parseRsaPrivateKey(pem: string): KeyObject {
  const key = createPrivateKey(pem);
  if (key.asymmetricKeyType !== "rsa" || key.asymmetricKeyDetails?.modulusLength !== RSA_MIN_BITS) {
    throw new TypeError(`RSA private key must be exactly ${RSA_MIN_BITS} bits`);
  }
  return key;
}

function parseEd25519PublicKey(pem: string): KeyObject {
  const key = createPublicKey(pem);
  if (key.asymmetricKeyType !== "ed25519") {
    throw new TypeError("Sender key must be Ed25519");
  }
  return key;
}

function parseEd25519PrivateKey(pem: string): KeyObject {
  const key = createPrivateKey(pem);
  if (key.asymmetricKeyType !== "ed25519") {
    throw new TypeError("Sender key must be Ed25519");
  }
  return key;
}

function assertArchiveRootKey(key: Uint8Array): void {
  if (key.byteLength !== AES_KEY_BYTES) {
    throw new TypeError(`Archive root key must be ${AES_KEY_BYTES} bytes`);
  }
}

function envelopeAad(envelope: Envelope): Buffer {
  return encodeCanonical(ENVELOPE_AAD_DOMAIN, [
    envelope.version,
    envelope.suite,
    envelope.recipientKeyId,
    envelope.senderKeyId,
    envelope.messageId,
    envelope.wrappedKey,
  ]);
}

function envelopeSignatureInput(envelope: Envelope): Buffer {
  return encodeCanonical(ENVELOPE_SIG_DOMAIN, [
    envelope.version,
    envelope.suite,
    envelope.recipientKeyId,
    envelope.senderKeyId,
    envelope.messageId,
    envelope.nonce,
    envelope.wrappedKey,
    envelope.ciphertext,
    envelope.tag,
  ]);
}

function archiveAad(archive: PrivateKeyArchive): Buffer {
  return encodeCanonical(ARCHIVE_AAD_DOMAIN, [
    archive.version,
    archive.suite,
    archive.keyId,
    archive.salt,
  ]);
}

// Deterministic, length-prefixed encoding with a domain string. JSON is not a
// wire-format contract: field boundaries and number/string types must not be
// left to another language's serializer.
function encodeCanonical(domain: string, fields: readonly (string | number)[]): Buffer {
  const parts: Buffer[] = [];
  appendLengthPrefixed(parts, Buffer.from(domain, "utf8"));
  const count = Buffer.allocUnsafe(4);
  count.writeUInt32BE(fields.length, 0);
  parts.push(count);
  for (const field of fields) {
    if (typeof field === "number") {
      if (!Number.isSafeInteger(field) || field < 0) {
        throw new TypeError("Invalid numeric field");
      }
      parts.push(Buffer.from([FIELD_TYPE_NUMBER]));
      appendLengthPrefixed(parts, Buffer.from(String(field), "utf8"));
    } else {
      parts.push(Buffer.from([FIELD_TYPE_STRING]));
      appendLengthPrefixed(parts, Buffer.from(field, "utf8"));
    }
  }
  return Buffer.concat(parts);
}

function appendLengthPrefixed(parts: Buffer[], bytes: Buffer): void {
  const length = Buffer.allocUnsafe(4);
  length.writeUInt32BE(bytes.length, 0);
  parts.push(length, bytes);
}

function assertKeyId(keyId: string): void {
  const decoded = decodeBase64Url(keyId, KEY_ID_BYTES);
  if (decoded.length !== KEY_ID_BYTES) {
    throw new TypeError(`keyId must be a ${KEY_ID_BYTES}-byte base64url value`);
  }
}

function decodeBase64Url(value: string, maxBytes = Number.MAX_SAFE_INTEGER): Buffer {
  if (value.length > Math.ceil(maxBytes * 4 / 3)) {
    throw new RangeError("Encoded value exceeds the allowed size");
  }
  if (!/^[A-Za-z0-9_-]*$/.test(value)) {
    throw new TypeError("Invalid base64url value");
  }
  const decoded = Buffer.from(value, "base64url");
  if (decoded.length > maxBytes) {
    throw new RangeError("Decoded value exceeds the allowed size");
  }
  if (decoded.toString("base64url") !== value) {
    throw new TypeError("Non-canonical base64url value");
  }
  return decoded;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasExactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  return actual.length === expected.length && actual.every((key, index) => key === expected[index]);
}

function requiredBase64UrlString(
  value: unknown,
  name: string,
  maxBytes: number,
): string {
  if (typeof value !== "string") {
    throw new TypeError(`Invalid ${name}`);
  }
  decodeBase64Url(value, maxBytes);
  return value;
}

function parseEnvelope(input: unknown): Envelope {
  const keys = [
    "version",
    "suite",
    "recipientKeyId",
    "senderKeyId",
    "messageId",
    "nonce",
    "wrappedKey",
    "ciphertext",
    "tag",
    "signature",
  ] as const;
  if (!isRecord(input) || !hasExactKeys(input, keys)) {
    throw new TypeError("Invalid envelope shape");
  }
  if (input.version !== ENVELOPE_VERSION || input.suite !== ENVELOPE_SUITE) {
    throw new TypeError("Unsupported envelope version or suite");
  }
  const envelope: Envelope = {
    version: ENVELOPE_VERSION,
    suite: ENVELOPE_SUITE,
    recipientKeyId: requiredBase64UrlString(input.recipientKeyId, "recipientKeyId", KEY_ID_BYTES),
    senderKeyId: requiredBase64UrlString(input.senderKeyId, "senderKeyId", KEY_ID_BYTES),
    messageId: requiredBase64UrlString(input.messageId, "messageId", 16),
    nonce: requiredBase64UrlString(input.nonce, "nonce", GCM_NONCE_BYTES),
    wrappedKey: requiredBase64UrlString(input.wrappedKey, "wrappedKey", RSA_MIN_BITS / 8),
    ciphertext: requiredBase64UrlString(
      input.ciphertext,
      "ciphertext",
      MAX_MESSAGE_BYTES,
    ),
    tag: requiredBase64UrlString(input.tag, "tag", GCM_TAG_BYTES),
    signature: requiredBase64UrlString(input.signature, "signature", 64),
  };
  if (
    decodeBase64Url(envelope.recipientKeyId).length !== KEY_ID_BYTES ||
    decodeBase64Url(envelope.senderKeyId).length !== KEY_ID_BYTES ||
    decodeBase64Url(envelope.nonce).length !== GCM_NONCE_BYTES ||
    decodeBase64Url(envelope.wrappedKey).length !== RSA_MIN_BITS / 8 ||
    decodeBase64Url(envelope.tag).length !== GCM_TAG_BYTES ||
    decodeBase64Url(envelope.messageId).length !== 16 ||
    decodeBase64Url(envelope.signature).length !== 64
  ) {
    throw new TypeError("Invalid envelope field length");
  }
  return envelope;
}

function parsePrivateKeyArchive(input: unknown): PrivateKeyArchive {
  const keys = ["version", "suite", "keyId", "salt", "nonce", "ciphertext", "tag"] as const;
  if (!isRecord(input) || !hasExactKeys(input, keys)) {
    throw new TypeError("Invalid archive shape");
  }
  if (input.version !== ARCHIVE_VERSION || input.suite !== ARCHIVE_SUITE) {
    throw new TypeError("Unsupported archive version or suite");
  }
  const archive: PrivateKeyArchive = {
    version: ARCHIVE_VERSION,
    suite: ARCHIVE_SUITE,
    keyId: requiredBase64UrlString(input.keyId, "keyId", KEY_ID_BYTES),
    salt: requiredBase64UrlString(input.salt, "salt", 32),
    nonce: requiredBase64UrlString(input.nonce, "nonce", GCM_NONCE_BYTES),
    ciphertext: requiredBase64UrlString(
      input.ciphertext,
      "ciphertext",
      MAX_ARCHIVE_BYTES,
    ),
    tag: requiredBase64UrlString(input.tag, "tag", GCM_TAG_BYTES),
  };
  if (
    decodeBase64Url(archive.keyId).length !== KEY_ID_BYTES ||
    decodeBase64Url(archive.salt).length !== 32 ||
    decodeBase64Url(archive.nonce).length !== GCM_NONCE_BYTES ||
    decodeBase64Url(archive.tag).length !== GCM_TAG_BYTES
  ) {
    throw new TypeError("Invalid archive field length");
  }
  return archive;
}
