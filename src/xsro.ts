import {
  constants,
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  privateDecrypt,
  randomBytes,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";
import {
  HYBRID1024_ENC_BYTES,
  hpkeOpen,
  hpkeSeal,
  hpkeSetupReceiver,
  hpkeSetupSender,
  mlKemDecapsulate,
  type HpkeContext,
} from "./hpke.ts";

const ENVELOPE_VERSION_V1 = 1;
const ENVELOPE_SUITE_V1 = "RSA-OAEP-SHA256+A256GCM";
const ENVELOPE_VERSION_V2 = 2;
const ENVELOPE_SUITE_V2 = "X25519+MLKEM1024+HKDF-SHA384+A256GCM";
const ENVELOPE_VERSION_V3 = 3;
const ENVELOPE_SUITE_V3 = "HPKE-X25519MLKEM1024-SHA384-AES256GCM+Ed25519+MLDSA87";
const ARCHIVE_VERSION_V1 = 1;
const ARCHIVE_VERSION_V2 = 2;
const ARCHIVE_SUITE = "HKDF-SHA256+A256GCM";
const AES_KEY_BYTES = 32;
const GCM_NONCE_BYTES = 12;
const GCM_TAG_BYTES = 16;
const RSA_MIN_BITS = 3072;
const MLKEM1024_CIPHERTEXT_BYTES = 1568;
const X25519_PUBLIC_KEY_BYTES = 32;
const ED25519_SIGNATURE_BYTES = 64;
const MLDSA87_SIGNATURE_BYTES = 4627;
const MAX_MESSAGE_BYTES = 16 * 1024 * 1024;
const MAX_ARCHIVE_BYTES = 64 * 1024;
const KEY_ID_BYTES = 32;
// HKDF-SHA-384 with no salt uses HashLen zero bytes as the extract salt.
const KEM_HKDF_SALT = Buffer.alloc(48);
const ENVELOPE_AAD_DOMAIN_V1 = "XSRO/v1/envelope/aad";
const ENVELOPE_SIG_DOMAIN_V1 = "XSRO/v1/envelope/sig";
const KEM_CONTEXT_DOMAIN_V2 = "XSRO/v2/kem";
const ENVELOPE_AAD_DOMAIN_V2 = "XSRO/v2/envelope/aad";
const ENVELOPE_SIG_DOMAIN_V2 = "XSRO/v2/envelope/sig";
const HPKE_INFO_DOMAIN_V3 = "XSRO/v3/hpke-info";
const ENVELOPE_AAD_DOMAIN_V3 = "XSRO/v3/envelope/aad";
const ENVELOPE_SIG_DOMAIN_V3 = "XSRO/v3/envelope/sig";
const ARCHIVE_AAD_DOMAIN_V1 = "XSRO/v1/archive/aad";
const ARCHIVE_AAD_DOMAIN_V2 = "XSRO/v2/archive/aad";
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

export interface EnvelopeV1 {
  version: 1;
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

export interface EnvelopeV2 {
  version: 2;
  suite: string;
  recipientKeyId: string;
  senderKeyId: string;
  messageId: string;
  nonce: string;
  mlKemCiphertext: string;
  x25519Ephemeral: string;
  ciphertext: string;
  tag: string;
  signature: string;
  signaturePq: string;
}

export interface EnvelopeV3 {
  version: 3;
  suite: string;
  recipientKeyId: string;
  senderKeyId: string;
  messageId: string;
  encapsulation: string;
  ciphertext: string;
  signature: string;
  signaturePq: string;
}

export type Envelope = EnvelopeV1 | EnvelopeV2 | EnvelopeV3;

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

// @types/node 22 does not include the post-quantum key types in the
// generateKeyPairSync union, so PQ key generation goes through one cast.
function generatePemKeyPair(type: string): { publicKey: string; privateKey: string } {
  const generate = generateKeyPairSync as unknown as (
    keyType: string,
    options: {
      publicKeyEncoding: { type: string; format: string };
      privateKeyEncoding: { type: string; format: string };
    },
  ) => { publicKey: string; privateKey: string };
  return generate(type, {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

function bundlePems(...pems: string[]): string {
  return `${pems.map((pem) => pem.trim()).join("\n")}\n`;
}

function pemBlocks(pem: string): string[] {
  const pattern = /-----BEGIN [A-Z ]+-----[\s\S]*?-----END [A-Z ]+-----/g;
  const blocks = pem.match(pattern) ?? [];
  // Anything outside PEM blocks is smuggled content, not key material.
  if (pem.replace(pattern, "").trim() !== "") {
    throw new TypeError("Invalid PEM key material");
  }
  return blocks;
}

export function generateRecipientKeyPair(): RecipientKeyPair {
  const x25519 = generatePemKeyPair("x25519");
  const mlKem = generatePemKeyPair("ml-kem-1024");

  const keyId = bundlePublicKeyId(
    createPublicKey(x25519.publicKey),
    createPublicKey(mlKem.publicKey),
  );
  return {
    publicKeyPem: bundlePems(x25519.publicKey, mlKem.publicKey),
    privateKeyPem: bundlePems(x25519.privateKey, mlKem.privateKey),
    keyId,
  };
}

export function generateSenderSigningKeyPair(): SenderSigningKeyPair {
  const ed25519 = generatePemKeyPair("ed25519");
  const mlDsa = generatePemKeyPair("ml-dsa-87");

  const keyId = bundlePublicKeyId(
    createPublicKey(ed25519.publicKey),
    createPublicKey(mlDsa.publicKey),
  );
  return {
    publicKeyPem: bundlePems(ed25519.publicKey, mlDsa.publicKey),
    privateKeyPem: bundlePems(ed25519.privateKey, mlDsa.privateKey),
    keyId,
  };
}

export function encryptMessage(
  publicKeyPem: string,
  plaintext: Uint8Array,
  senderPrivateKeyPem: string,
): EnvelopeV3 {
  if (!(plaintext instanceof Uint8Array)) {
    throw new TypeError("plaintext must be a Uint8Array");
  }
  if (plaintext.byteLength > MAX_MESSAGE_BYTES) {
    throw new RangeError(`Messages must not exceed ${MAX_MESSAGE_BYTES} bytes`);
  }
  const [x25519PublicKey, mlKemPublicKey] = parseRecipientPublicBundle(publicKeyPem);
  const [ed25519PrivateKey, mlDsaPrivateKey] = parseSenderPrivateBundle(senderPrivateKeyPem);
  const recipientKeyId = bundlePublicKeyId(x25519PublicKey, mlKemPublicKey);
  const senderKeyId = bundlePublicKeyId(
    createPublicKey(ed25519PrivateKey),
    createPublicKey(mlDsaPrivateKey),
  );
  const messageId = randomBytes(16).toString("base64url");

  const header: Pick<
    EnvelopeV3,
    "version" | "suite" | "recipientKeyId" | "senderKeyId" | "messageId"
  > = {
    version: ENVELOPE_VERSION_V3,
    suite: ENVELOPE_SUITE_V3,
    recipientKeyId,
    senderKeyId,
    messageId,
  };
  const context = hpkeSetupSender(
    { x25519: x25519PublicKey, mlKem: mlKemPublicKey },
    hpkeInfoV3(header),
  );
  try {
    const envelope: EnvelopeV3 = {
      ...header,
      encapsulation: context.enc.toString("base64url"),
      ciphertext: "",
      signature: "",
      signaturePq: "",
    };
    envelope.ciphertext = hpkeSeal(
      context,
      envelopeAadV3(envelope),
      plaintext,
    ).toString("base64url");
    const signatureInput = envelopeSignatureInputV3(envelope);
    envelope.signature = sign(null, signatureInput, ed25519PrivateKey).toString("base64url");
    envelope.signaturePq = sign(null, signatureInput, mlDsaPrivateKey).toString("base64url");
    return envelope;
  } finally {
    context.key.fill(0);
    context.baseNonce.fill(0);
  }
}

export function decryptMessage(
  input: unknown,
  privateKeyPem: string,
  expectedSenderPublicKeyPem: string,
  replayStore: ReplayStore,
): Buffer {
  const envelope = parseEnvelope(input);
  if (envelope.version === 1) {
    return decryptV1(envelope, privateKeyPem, expectedSenderPublicKeyPem, replayStore);
  }
  if (envelope.version === 2) {
    return decryptV2(envelope, privateKeyPem, expectedSenderPublicKeyPem, replayStore);
  }
  return decryptV3(envelope, privateKeyPem, expectedSenderPublicKeyPem, replayStore);
}

function decryptV1(
  envelope: EnvelopeV1,
  privateKeyPem: string,
  expectedSenderPublicKeyPem: string,
  replayStore: ReplayStore,
): Buffer {
  const senderPublicKey = parseEd25519PublicKey(expectedSenderPublicKeyPem);
  if (
    publicKeyId(senderPublicKey) !== envelope.senderKeyId ||
    !verify(
      null,
      envelopeSignatureInputV1(envelope),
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
    decipher.setAAD(envelopeAadV1(envelope));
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

function decryptV2(
  envelope: EnvelopeV2,
  privateKeyPem: string,
  expectedSenderPublicKeyPem: string,
  replayStore: ReplayStore,
): Buffer {
  const [ed25519PublicKey, mlDsaPublicKey] =
    parseSenderPublicBundle(expectedSenderPublicKeyPem);

  // Both hybrid signatures must verify. A throw from verify (e.g. a
  // malformed signature encoding) is an authentication failure, not a 500.
  let authenticated = false;
  if (bundlePublicKeyId(ed25519PublicKey, mlDsaPublicKey) === envelope.senderKeyId) {
    try {
      const signatureInput = envelopeSignatureInputV2(envelope);
      authenticated =
        verify(
          null,
          signatureInput,
          ed25519PublicKey,
          decodeBase64Url(envelope.signature),
        ) &&
        verify(
          null,
          signatureInput,
          mlDsaPublicKey,
          decodeBase64Url(envelope.signaturePq),
        );
    } catch {
      authenticated = false;
    }
  }
  if (!authenticated) {
    throw new InvalidEnvelopeError();
  }

  const [x25519PrivateKey, mlKemPrivateKey] = parseRecipientPrivateBundle(privateKeyPem);
  if (
    bundlePublicKeyId(createPublicKey(x25519PrivateKey), createPublicKey(mlKemPrivateKey)) !==
    envelope.recipientKeyId
  ) {
    throw new InvalidEnvelopeError();
  }

  // The signatures above authenticate the message ID. Claim it before key
  // establishment so a captured envelope cannot be replayed to force
  // repeated decapsulation/DH work. Same burn-the-ID trade-off as v1.
  if (!replayStore.claim(envelope.messageId)) {
    throw new InvalidEnvelopeError();
  }

  let mlKemSecret: Buffer = Buffer.alloc(0);
  let x25519Secret: Buffer = Buffer.alloc(0);
  try {
    // ML-KEM decapsulation never fails on a tampered ciphertext of the right
    // length (implicit rejection): it yields a wrong secret, which yields a
    // wrong DEK, which fails AEAD below. No distinguishable error oracle.
    mlKemSecret = mlKemDecapsulate(mlKemPrivateKey, decodeBase64Url(envelope.mlKemCiphertext));
    const ephemeralPublicKey = createPublicKey({
      key: { kty: "OKP", crv: "X25519", x: envelope.x25519Ephemeral },
      format: "jwk",
    });
    // Node/OpenSSL throws on low-order X25519 points here.
    x25519Secret = diffieHellman({ privateKey: x25519PrivateKey, publicKey: ephemeralPublicKey });
  } catch {
    throw new InvalidEnvelopeError();
  }

  let dek: Buffer;
  try {
    dek = combineSecrets(mlKemSecret, x25519Secret, envelope);
  } finally {
    mlKemSecret.fill(0);
    x25519Secret.fill(0);
  }

  try {
    const decipher = createDecipheriv(
      "aes-256-gcm",
      dek,
      decodeBase64Url(envelope.nonce),
      { authTagLength: GCM_TAG_BYTES },
    );
    decipher.setAAD(envelopeAadV2(envelope));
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

function decryptV3(
  envelope: EnvelopeV3,
  privateKeyPem: string,
  expectedSenderPublicKeyPem: string,
  replayStore: ReplayStore,
): Buffer {
  const [ed25519PublicKey, mlDsaPublicKey] =
    parseSenderPublicBundle(expectedSenderPublicKeyPem);

  let authenticated = false;
  if (bundlePublicKeyId(ed25519PublicKey, mlDsaPublicKey) === envelope.senderKeyId) {
    try {
      const signatureInput = envelopeSignatureInputV3(envelope);
      authenticated =
        verify(
          null,
          signatureInput,
          ed25519PublicKey,
          decodeBase64Url(envelope.signature),
        ) &&
        verify(
          null,
          signatureInput,
          mlDsaPublicKey,
          decodeBase64Url(envelope.signaturePq),
        );
    } catch {
      authenticated = false;
    }
  }
  if (!authenticated) {
    throw new InvalidEnvelopeError();
  }

  const [x25519PrivateKey, mlKemPrivateKey] = parseRecipientPrivateBundle(privateKeyPem);
  if (
    bundlePublicKeyId(createPublicKey(x25519PrivateKey), createPublicKey(mlKemPrivateKey)) !==
    envelope.recipientKeyId
  ) {
    throw new InvalidEnvelopeError();
  }

  // Same claim-before-expensive-work ordering as v2: the signatures
  // authenticate the message ID, so claim it before HPKE decapsulation.
  if (!replayStore.claim(envelope.messageId)) {
    throw new InvalidEnvelopeError();
  }

  let context: HpkeContext;
  try {
    context = hpkeSetupReceiver(
      { x25519: x25519PrivateKey, mlKem: mlKemPrivateKey },
      decodeBase64Url(envelope.encapsulation),
      hpkeInfoV3(envelope),
    );
  } catch {
    throw new InvalidEnvelopeError();
  }

  try {
    return hpkeOpen(context, envelopeAadV3(envelope), decodeBase64Url(envelope.ciphertext));
  } catch {
    throw new InvalidEnvelopeError();
  } finally {
    context.key.fill(0);
    context.baseNonce.fill(0);
  }
}

// Hybrid combiner: HKDF-SHA-384 over the two fixed-length (32-byte) shared
// secrets, with the envelope metadata bound in the info string. Secure if
// either component stays secure, which is the TLS-style hybrid rationale.
function combineSecrets(
  mlKemSecret: Uint8Array,
  x25519Secret: Uint8Array,
  envelope: Pick<
    EnvelopeV2,
    "version" | "suite" | "recipientKeyId" | "senderKeyId" | "messageId" | "mlKemCiphertext" | "x25519Ephemeral"
  >,
): Buffer {
  return Buffer.from(
    hkdfSync(
      "sha384",
      Buffer.concat([mlKemSecret, x25519Secret]),
      KEM_HKDF_SALT,
      kemContextV2(envelope),
      AES_KEY_BYTES,
    ),
  ) as Buffer;
}

// @types/node 22's KeyType union predates the PQ key types, so compare
// through string here instead of against string-literal types.
function keyTypeIs(key: KeyObject, type: string): boolean {
  return key.asymmetricKeyType === type;
}

export function archivePrivateKey(
  privateKeyPem: string,
  archiveRootKey: Uint8Array,
  keyId: string,
): PrivateKeyArchive {
  assertArchiveRootKey(archiveRootKey);
  assertKeyId(keyId);
  const [x25519PrivateKey, mlKemPrivateKey] = parseRecipientPrivateBundle(privateKeyPem);
  if (
    bundlePublicKeyId(createPublicKey(x25519PrivateKey), createPublicKey(mlKemPrivateKey)) !==
    keyId
  ) {
    throw new TypeError("Private key does not match keyId");
  }

  const salt = randomBytes(32);
  const nonce = randomBytes(GCM_NONCE_BYTES);
  const archiveKey = deriveArchiveKey(archiveRootKey, salt, keyId, ARCHIVE_VERSION_V2);
  const plaintext = Buffer.from(privateKeyPem, "utf8");
  const archive: PrivateKeyArchive = {
    version: ARCHIVE_VERSION_V2,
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
  const archiveKey = deriveArchiveKey(archiveRootKey, salt, archive.keyId, archive.version);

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
      if (archive.version === ARCHIVE_VERSION_V1) {
        const privateKey = parseRsaPrivateKey(privateKeyPem);
        if (publicKeyId(createPublicKey(privateKey)) !== archive.keyId) {
          throw new InvalidEnvelopeError();
        }
      } else {
        const [x25519PrivateKey, mlKemPrivateKey] =
          parseRecipientPrivateBundle(privateKeyPem);
        if (
          bundlePublicKeyId(
            createPublicKey(x25519PrivateKey),
            createPublicKey(mlKemPrivateKey),
          ) !== archive.keyId
        ) {
          throw new InvalidEnvelopeError();
        }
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

function deriveArchiveKey(
  rootKey: Uint8Array,
  salt: Uint8Array,
  keyId: string,
  version: number,
): Buffer {
  return Buffer.from(
    hkdfSync(
      "sha256",
      rootKey,
      salt,
      Buffer.from(`xsro/private-key-archive/v${version}/${keyId}`, "utf8"),
      AES_KEY_BYTES,
    ),
  );
}

function publicKeyId(key: KeyObject): string {
  const der = key.export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("base64url");
}

function bundlePublicKeyId(first: KeyObject, second: KeyObject): string {
  const hash = createHash("sha256");
  hash.update(first.export({ type: "spki", format: "der" }));
  hash.update(second.export({ type: "spki", format: "der" }));
  return hash.digest("base64url");
}

function parseRsaPrivateKey(pem: string): KeyObject {
  const blocks = pemBlocks(pem);
  if (blocks.length !== 1) {
    throw new TypeError(`RSA private key must be exactly ${RSA_MIN_BITS} bits`);
  }
  const key = createPrivateKey(blocks[0]);
  if (key.asymmetricKeyType !== "rsa" || key.asymmetricKeyDetails?.modulusLength !== RSA_MIN_BITS) {
    throw new TypeError(`RSA private key must be exactly ${RSA_MIN_BITS} bits`);
  }
  return key;
}

function parseEd25519PublicKey(pem: string): KeyObject {
  const blocks = pemBlocks(pem);
  if (blocks.length !== 1) {
    throw new TypeError("Sender key must be Ed25519");
  }
  const key = createPublicKey(blocks[0]);
  if (key.asymmetricKeyType !== "ed25519") {
    throw new TypeError("Sender key must be Ed25519");
  }
  return key;
}

function parseEd25519PrivateKey(pem: string): KeyObject {
  const blocks = pemBlocks(pem);
  if (blocks.length !== 1) {
    throw new TypeError("Sender key must be Ed25519");
  }
  const key = createPrivateKey(blocks[0]);
  if (key.asymmetricKeyType !== "ed25519") {
    throw new TypeError("Sender key must be Ed25519");
  }
  return key;
}

function parseRecipientPublicBundle(pem: string): [KeyObject, KeyObject] {
  const blocks = pemBlocks(pem);
  if (blocks.length !== 2) {
    throw new TypeError("Recipient key must be an X25519 + ML-KEM-1024 PEM bundle");
  }
  const [x25519PublicKey, mlKemPublicKey] = blocks.map((block) => createPublicKey(block));
  if (
    !keyTypeIs(x25519PublicKey, "x25519") ||
    !keyTypeIs(mlKemPublicKey, "ml-kem-1024")
  ) {
    throw new TypeError("Recipient key must be an X25519 + ML-KEM-1024 PEM bundle");
  }
  return [x25519PublicKey, mlKemPublicKey];
}

function parseRecipientPrivateBundle(pem: string): [KeyObject, KeyObject] {
  const blocks = pemBlocks(pem);
  if (blocks.length !== 2) {
    throw new TypeError("Recipient key must be an X25519 + ML-KEM-1024 PEM bundle");
  }
  const [x25519PrivateKey, mlKemPrivateKey] = blocks.map((block) => createPrivateKey(block));
  if (
    !keyTypeIs(x25519PrivateKey, "x25519") ||
    !keyTypeIs(mlKemPrivateKey, "ml-kem-1024")
  ) {
    throw new TypeError("Recipient key must be an X25519 + ML-KEM-1024 PEM bundle");
  }
  return [x25519PrivateKey, mlKemPrivateKey];
}

function parseSenderPublicBundle(pem: string): [KeyObject, KeyObject] {
  const blocks = pemBlocks(pem);
  if (blocks.length !== 2) {
    throw new TypeError("Sender key must be an Ed25519 + ML-DSA-87 PEM bundle");
  }
  const [ed25519PublicKey, mlDsaPublicKey] = blocks.map((block) => createPublicKey(block));
  if (
    !keyTypeIs(ed25519PublicKey, "ed25519") ||
    !keyTypeIs(mlDsaPublicKey, "ml-dsa-87")
  ) {
    throw new TypeError("Sender key must be an Ed25519 + ML-DSA-87 PEM bundle");
  }
  return [ed25519PublicKey, mlDsaPublicKey];
}

function parseSenderPrivateBundle(pem: string): [KeyObject, KeyObject] {
  const blocks = pemBlocks(pem);
  if (blocks.length !== 2) {
    throw new TypeError("Sender key must be an Ed25519 + ML-DSA-87 PEM bundle");
  }
  const [ed25519PrivateKey, mlDsaPrivateKey] = blocks.map((block) => createPrivateKey(block));
  if (
    !keyTypeIs(ed25519PrivateKey, "ed25519") ||
    !keyTypeIs(mlDsaPrivateKey, "ml-dsa-87")
  ) {
    throw new TypeError("Sender key must be an Ed25519 + ML-DSA-87 PEM bundle");
  }
  return [ed25519PrivateKey, mlDsaPrivateKey];
}

function assertArchiveRootKey(key: Uint8Array): void {
  if (key.byteLength !== AES_KEY_BYTES) {
    throw new TypeError(`Archive root key must be ${AES_KEY_BYTES} bytes`);
  }
}

function kemContextV2(
  envelope: Pick<
    EnvelopeV2,
    "version" | "suite" | "recipientKeyId" | "senderKeyId" | "messageId" | "mlKemCiphertext" | "x25519Ephemeral"
  >,
): Buffer {
  // SHA-384 digest of the canonical context. Node caps HKDF info at 1024
  // bytes and the inlined ML-KEM ciphertext alone exceeds that; the hash
  // keeps the full binding (collision resistance does the work) in 48 bytes.
  return createHash("sha384")
    .update(
      encodeCanonical(KEM_CONTEXT_DOMAIN_V2, [
        envelope.version,
        envelope.suite,
        envelope.recipientKeyId,
        envelope.senderKeyId,
        envelope.messageId,
        envelope.mlKemCiphertext,
        envelope.x25519Ephemeral,
      ]),
    )
    .digest();
}

function envelopeAadV1(envelope: EnvelopeV1): Buffer {
  return encodeCanonical(ENVELOPE_AAD_DOMAIN_V1, [
    envelope.version,
    envelope.suite,
    envelope.recipientKeyId,
    envelope.senderKeyId,
    envelope.messageId,
    envelope.wrappedKey,
  ]);
}

function envelopeSignatureInputV1(envelope: EnvelopeV1): Buffer {
  return encodeCanonical(ENVELOPE_SIG_DOMAIN_V1, [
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

function envelopeAadV2(envelope: EnvelopeV2): Buffer {
  return encodeCanonical(ENVELOPE_AAD_DOMAIN_V2, [
    envelope.version,
    envelope.suite,
    envelope.recipientKeyId,
    envelope.senderKeyId,
    envelope.messageId,
    envelope.mlKemCiphertext,
    envelope.x25519Ephemeral,
  ]);
}

function envelopeSignatureInputV2(envelope: EnvelopeV2): Buffer {
  return encodeCanonical(ENVELOPE_SIG_DOMAIN_V2, [
    envelope.version,
    envelope.suite,
    envelope.recipientKeyId,
    envelope.senderKeyId,
    envelope.messageId,
    envelope.nonce,
    envelope.mlKemCiphertext,
    envelope.x25519Ephemeral,
    envelope.ciphertext,
    envelope.tag,
  ]);
}

function hpkeInfoV3(
  envelope: Pick<
    EnvelopeV3,
    "version" | "suite" | "recipientKeyId" | "senderKeyId" | "messageId"
  >,
): Buffer {
  return encodeCanonical(HPKE_INFO_DOMAIN_V3, [
    envelope.version,
    envelope.suite,
    envelope.recipientKeyId,
    envelope.senderKeyId,
    envelope.messageId,
  ]);
}

function envelopeAadV3(envelope: EnvelopeV3): Buffer {
  return encodeCanonical(ENVELOPE_AAD_DOMAIN_V3, [
    envelope.version,
    envelope.suite,
    envelope.recipientKeyId,
    envelope.senderKeyId,
    envelope.messageId,
    envelope.encapsulation,
  ]);
}

function envelopeSignatureInputV3(envelope: EnvelopeV3): Buffer {
  return encodeCanonical(ENVELOPE_SIG_DOMAIN_V3, [
    envelope.version,
    envelope.suite,
    envelope.recipientKeyId,
    envelope.senderKeyId,
    envelope.messageId,
    envelope.encapsulation,
    envelope.ciphertext,
  ]);
}

function archiveAad(archive: PrivateKeyArchive): Buffer {
  const domain =
    archive.version === ARCHIVE_VERSION_V1 ? ARCHIVE_AAD_DOMAIN_V1 : ARCHIVE_AAD_DOMAIN_V2;
  return encodeCanonical(domain, [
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
  if (!isRecord(input)) {
    throw new TypeError("Invalid envelope shape");
  }
  if (input.version === ENVELOPE_VERSION_V1 && input.suite === ENVELOPE_SUITE_V1) {
    return parseEnvelopeV1(input);
  }
  if (input.version === ENVELOPE_VERSION_V2 && input.suite === ENVELOPE_SUITE_V2) {
    return parseEnvelopeV2(input);
  }
  if (input.version === ENVELOPE_VERSION_V3 && input.suite === ENVELOPE_SUITE_V3) {
    return parseEnvelopeV3(input);
  }
  throw new TypeError("Unsupported envelope version or suite");
}

function parseEnvelopeV1(input: Record<string, unknown>): EnvelopeV1 {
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
  if (!hasExactKeys(input, keys)) {
    throw new TypeError("Invalid envelope shape");
  }
  const envelope: EnvelopeV1 = {
    version: ENVELOPE_VERSION_V1,
    suite: ENVELOPE_SUITE_V1,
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
    signature: requiredBase64UrlString(input.signature, "signature", ED25519_SIGNATURE_BYTES),
  };
  if (
    decodeBase64Url(envelope.recipientKeyId).length !== KEY_ID_BYTES ||
    decodeBase64Url(envelope.senderKeyId).length !== KEY_ID_BYTES ||
    decodeBase64Url(envelope.nonce).length !== GCM_NONCE_BYTES ||
    decodeBase64Url(envelope.wrappedKey).length !== RSA_MIN_BITS / 8 ||
    decodeBase64Url(envelope.tag).length !== GCM_TAG_BYTES ||
    decodeBase64Url(envelope.messageId).length !== 16 ||
    decodeBase64Url(envelope.signature).length !== ED25519_SIGNATURE_BYTES
  ) {
    throw new TypeError("Invalid envelope field length");
  }
  return envelope;
}

function parseEnvelopeV2(input: Record<string, unknown>): EnvelopeV2 {
  const keys = [
    "version",
    "suite",
    "recipientKeyId",
    "senderKeyId",
    "messageId",
    "nonce",
    "mlKemCiphertext",
    "x25519Ephemeral",
    "ciphertext",
    "tag",
    "signature",
    "signaturePq",
  ] as const;
  if (!hasExactKeys(input, keys)) {
    throw new TypeError("Invalid envelope shape");
  }
  const envelope: EnvelopeV2 = {
    version: ENVELOPE_VERSION_V2,
    suite: ENVELOPE_SUITE_V2,
    recipientKeyId: requiredBase64UrlString(input.recipientKeyId, "recipientKeyId", KEY_ID_BYTES),
    senderKeyId: requiredBase64UrlString(input.senderKeyId, "senderKeyId", KEY_ID_BYTES),
    messageId: requiredBase64UrlString(input.messageId, "messageId", 16),
    nonce: requiredBase64UrlString(input.nonce, "nonce", GCM_NONCE_BYTES),
    mlKemCiphertext: requiredBase64UrlString(
      input.mlKemCiphertext,
      "mlKemCiphertext",
      MLKEM1024_CIPHERTEXT_BYTES,
    ),
    x25519Ephemeral: requiredBase64UrlString(
      input.x25519Ephemeral,
      "x25519Ephemeral",
      X25519_PUBLIC_KEY_BYTES,
    ),
    ciphertext: requiredBase64UrlString(
      input.ciphertext,
      "ciphertext",
      MAX_MESSAGE_BYTES,
    ),
    tag: requiredBase64UrlString(input.tag, "tag", GCM_TAG_BYTES),
    signature: requiredBase64UrlString(input.signature, "signature", ED25519_SIGNATURE_BYTES),
    signaturePq: requiredBase64UrlString(
      input.signaturePq,
      "signaturePq",
      MLDSA87_SIGNATURE_BYTES,
    ),
  };
  if (
    decodeBase64Url(envelope.recipientKeyId).length !== KEY_ID_BYTES ||
    decodeBase64Url(envelope.senderKeyId).length !== KEY_ID_BYTES ||
    decodeBase64Url(envelope.nonce).length !== GCM_NONCE_BYTES ||
    decodeBase64Url(envelope.mlKemCiphertext).length !== MLKEM1024_CIPHERTEXT_BYTES ||
    decodeBase64Url(envelope.x25519Ephemeral).length !== X25519_PUBLIC_KEY_BYTES ||
    decodeBase64Url(envelope.tag).length !== GCM_TAG_BYTES ||
    decodeBase64Url(envelope.messageId).length !== 16 ||
    decodeBase64Url(envelope.signature).length !== ED25519_SIGNATURE_BYTES ||
    decodeBase64Url(envelope.signaturePq).length !== MLDSA87_SIGNATURE_BYTES
  ) {
    throw new TypeError("Invalid envelope field length");
  }
  return envelope;
}

function parseEnvelopeV3(input: Record<string, unknown>): EnvelopeV3 {
  const keys = [
    "version",
    "suite",
    "recipientKeyId",
    "senderKeyId",
    "messageId",
    "encapsulation",
    "ciphertext",
    "signature",
    "signaturePq",
  ] as const;
  if (!hasExactKeys(input, keys)) {
    throw new TypeError("Invalid envelope shape");
  }
  const envelope: EnvelopeV3 = {
    version: ENVELOPE_VERSION_V3,
    suite: ENVELOPE_SUITE_V3,
    recipientKeyId: requiredBase64UrlString(input.recipientKeyId, "recipientKeyId", KEY_ID_BYTES),
    senderKeyId: requiredBase64UrlString(input.senderKeyId, "senderKeyId", KEY_ID_BYTES),
    messageId: requiredBase64UrlString(input.messageId, "messageId", 16),
    encapsulation: requiredBase64UrlString(
      input.encapsulation,
      "encapsulation",
      HYBRID1024_ENC_BYTES,
    ),
    // HPKE ciphertext includes the 16-byte AEAD tag.
    ciphertext: requiredBase64UrlString(
      input.ciphertext,
      "ciphertext",
      MAX_MESSAGE_BYTES + GCM_TAG_BYTES,
    ),
    signature: requiredBase64UrlString(input.signature, "signature", ED25519_SIGNATURE_BYTES),
    signaturePq: requiredBase64UrlString(
      input.signaturePq,
      "signaturePq",
      MLDSA87_SIGNATURE_BYTES,
    ),
  };
  if (
    decodeBase64Url(envelope.recipientKeyId).length !== KEY_ID_BYTES ||
    decodeBase64Url(envelope.senderKeyId).length !== KEY_ID_BYTES ||
    decodeBase64Url(envelope.encapsulation).length !== HYBRID1024_ENC_BYTES ||
    decodeBase64Url(envelope.messageId).length !== 16 ||
    decodeBase64Url(envelope.signature).length !== ED25519_SIGNATURE_BYTES ||
    decodeBase64Url(envelope.signaturePq).length !== MLDSA87_SIGNATURE_BYTES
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
  const supported =
    (input.version === ARCHIVE_VERSION_V1 || input.version === ARCHIVE_VERSION_V2) &&
    input.suite === ARCHIVE_SUITE;
  if (!supported) {
    throw new TypeError("Unsupported archive version or suite");
  }
  const version =
    input.version === ARCHIVE_VERSION_V1 ? ARCHIVE_VERSION_V1 : ARCHIVE_VERSION_V2;
  const archive: PrivateKeyArchive = {
    version,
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
