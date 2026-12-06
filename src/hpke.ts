import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  type KeyObject,
} from "node:crypto";
import * as nodeCrypto from "node:crypto";

// Node 26 / OpenSSL 4.1 ship ML-KEM natively, but @types/node 22 does not
// declare encapsulate/decapsulate yet. Thin structural wrappers keep the
// runtime calls typed without forking the type definitions.
const { encapsulate, decapsulate } = nodeCrypto as unknown as {
  encapsulate(publicKey: KeyObject): { ciphertext: Buffer; sharedKey: Buffer };
  decapsulate(privateKey: KeyObject, ciphertext: Uint8Array): Buffer;
};

export function mlKemEncapsulate(publicKey: KeyObject): {
  ciphertext: Buffer;
  sharedKey: Buffer;
} {
  return encapsulate(publicKey);
}

export function mlKemDecapsulate(privateKey: KeyObject, ciphertext: Uint8Array): Buffer {
  return decapsulate(privateKey, ciphertext);
}

// ---------------------------------------------------------------------------
// RFC 9180 HPKE (base mode only), with a hybrid KEM.
//
// KEM: X25519 + ML-KEM-1024 combined with the QSF construction from
// draft-irtf-cfrg-concrete-hybrid-kems (as profiled by draft-ietf-hpke-pq):
//   ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || Label)
//   ct = ct_PQ || ct_T
// The combination is not IANA-registered under this algorithm pairing
// (registered Category-5 hybrid: MLKEM1024-P384, 0x0051), so it uses the
// unassigned code point 0x0043 and is documented as a local profile.
// Component keys are generated independently: Node exposes no seeded
// ML-KEM key generation for the drafts' seed-expansion DeriveKeyPair.
// Encap/Decap inputs and outputs follow the concrete draft given any
// valid component key pairs.
//
// @types/node 22 predates these declarations, so string comparisons for
// asymmetricKeyType are avoided at this layer; callers validate key types.
const KEM_ID_HYBRID1024 = 0x0043;
const KDF_ID_HKDF_SHA384 = 0x0002;
const AEAD_ID_AES_256_GCM = 0x0002;
const HASH_SHA384 = "sha384";
const KEY_BYTES = 32;
const NONCE_BYTES = 12;
const GCM_TAG_BYTES = 16;
const MLKEM1024_CT_BYTES = 1568;
const X25519_BYTES = 32;
export const HYBRID1024_ENC_BYTES = MLKEM1024_CT_BYTES + X25519_BYTES;
const COMBINER_LABEL = Buffer.from("MLKEM1024-X25519", "utf8");
const EMPTY = Buffer.alloc(0);

export interface HpkeSuite {
  kemId: number;
  kdfId: number;
  aeadId: number;
  hash: string;
  keyLen: number;
  nonceLen: number;
}

const PRODUCTION_SUITE: HpkeSuite = {
  kemId: KEM_ID_HYBRID1024,
  kdfId: KDF_ID_HKDF_SHA384,
  aeadId: AEAD_ID_AES_256_GCM,
  hash: HASH_SHA384,
  keyLen: KEY_BYTES,
  nonceLen: NONCE_BYTES,
};

export interface HybridPublicKeys {
  x25519: KeyObject;
  mlKem: KeyObject;
}

export interface HybridPrivateKeys {
  x25519: KeyObject;
  mlKem: KeyObject;
}

export interface HpkeContext {
  key: Buffer;
  baseNonce: Buffer;
}

function u16be(value: number): Buffer {
  const bytes = Buffer.allocUnsafe(2);
  bytes.writeUInt16BE(value, 0);
  return bytes;
}

// Manual HKDF (RFC 5869). Node's hkdfSync has no standalone Expand and
// rejects info longer than 1024 bytes; HPKE labeled expansions need Expand
// with an existing PRK, so both steps are spelled out with HMAC.
function hkdfExtract(salt: Buffer, ikm: Buffer, hash: string): Buffer {
  return createHmac(hash, salt).update(ikm).digest();
}

function hkdfExpand(prk: Buffer, info: Buffer, length: number, hash: string): Buffer {
  const blocks: Buffer[] = [];
  let previous = EMPTY;
  let produced = 0;
  for (let counter = 1; produced < length; counter += 1) {
    previous = createHmac(hash, prk)
      .update(Buffer.concat([previous, info, Buffer.from([counter])]))
      .digest();
    blocks.push(previous);
    produced += previous.length;
  }
  return Buffer.concat(blocks).subarray(0, length) as Buffer;
}

function hpkeSuiteId(suite: HpkeSuite): Buffer {
  return Buffer.concat([
    Buffer.from("HPKE"),
    u16be(suite.kemId),
    u16be(suite.kdfId),
    u16be(suite.aeadId),
  ]);
}

function labeledExtract(
  salt: Buffer,
  label: string,
  ikm: Buffer,
  suiteId: Buffer,
  hash: string,
): Buffer {
  const labeledIkm = Buffer.concat([
    Buffer.from("HPKE-v1"),
    suiteId,
    Buffer.from(label, "utf8"),
    ikm,
  ]);
  return hkdfExtract(salt, labeledIkm, hash);
}

function labeledExpand(
  prk: Buffer,
  label: string,
  info: Buffer,
  length: number,
  suiteId: Buffer,
  hash: string,
): Buffer {
  const lengthPrefix = Buffer.allocUnsafe(2);
  lengthPrefix.writeUInt16BE(length, 0);
  const labeledInfo = Buffer.concat([
    lengthPrefix,
    Buffer.from("HPKE-v1"),
    suiteId,
    Buffer.from(label, "utf8"),
    info,
  ]);
  return hkdfExpand(prk, labeledInfo, length, hash);
}

// RFC 9180 Section 5.1 KeySchedule, base mode (no PSK). Exported with a
// `secret` return so tests can reproduce the RFC 9180 Appendix A vectors;
// production callers zero `secret` immediately after use.
export function hpkeKeySchedule(
  sharedSecret: Uint8Array,
  info: Uint8Array,
  suite: HpkeSuite,
): { secret: Buffer; key: Buffer; baseNonce: Buffer } {
  const suiteId = hpkeSuiteId(suite);
  const pskIdHash = labeledExtract(EMPTY, "psk_id_hash", EMPTY, suiteId, suite.hash);
  const infoHash = labeledExtract(EMPTY, "info_hash", Buffer.from(info), suiteId, suite.hash);
  const keyScheduleContext = Buffer.concat([Buffer.from([0x00]), pskIdHash, infoHash]);
  const secret = labeledExtract(Buffer.from(sharedSecret), "secret", EMPTY, suiteId, suite.hash);
  const key = labeledExpand(secret, "key", keyScheduleContext, suite.keyLen, suiteId, suite.hash);
  const baseNonce = labeledExpand(
    secret,
    "base_nonce",
    keyScheduleContext,
    suite.nonceLen,
    suiteId,
    suite.hash,
  );
  return { secret, key, baseNonce };
}

// RFC 9180 Section 4.1 DHKEM(X25519, HKDF-SHA256) Decap on raw keys.
// Exported only so tests can validate the labeled-KDF plumbing against
// the official Appendix A vectors; envelopes do not use DHKEM.
export function dhkemX25519Decap(
  skRaw: Uint8Array,
  pkRaw: Uint8Array,
  enc: Uint8Array,
): Buffer {
  // RFC 9180 Section 4.1: KEM suite_id is "KEM" || kem_id (no kdf_id).
  const kemSuiteId = Buffer.concat([Buffer.from("KEM"), u16be(0x0020)]);
  const privateKey = createPrivateKey({
    key: {
      kty: "OKP",
      crv: "X25519",
      d: Buffer.from(skRaw).toString("base64url"),
      x: Buffer.from(pkRaw).toString("base64url"),
    },
    format: "jwk",
  });
  const ephemeralPublicKey = createPublicKey({
    key: { kty: "OKP", crv: "X25519", x: Buffer.from(enc).toString("base64url") },
    format: "jwk",
  });
  const dh = diffieHellman({ privateKey, publicKey: ephemeralPublicKey });
  try {
    const kemContext = Buffer.concat([Buffer.from(enc), Buffer.from(pkRaw)]);
    const eaePrk = labeledExtract(EMPTY, "eae_prk", dh, kemSuiteId, "sha256");
    return labeledExpand(eaePrk, "shared_secret", kemContext, 32, kemSuiteId, "sha256");
  } finally {
    dh.fill(0);
  }
}

function x25519PublicRaw(key: KeyObject): Buffer {
  const jwk = key.export({ format: "jwk" });
  if (jwk.x === undefined) {
    throw new TypeError("X25519 public key export failed");
  }
  return Buffer.from(jwk.x, "base64url");
}

function combineHybrid(
  ssPq: Uint8Array,
  ssT: Uint8Array,
  ctT: Uint8Array,
  ekT: Uint8Array,
): Buffer {
  return createHash("sha3-256")
    .update(Buffer.concat([Buffer.from(ssPq), Buffer.from(ssT), Buffer.from(ctT), Buffer.from(ekT), COMBINER_LABEL]))
    .digest();
}

function contextFromSharedSecret(sharedSecret: Buffer, info: Uint8Array): HpkeContext {
  const { secret, key, baseNonce } = hpkeKeySchedule(sharedSecret, info, PRODUCTION_SUITE);
  secret.fill(0);
  return { key, baseNonce };
}

// RFC 9180 SetupBaseS/SetupBaseR for the hybrid KEM. The enc output is
// ct_PQ || ct_T (ML-KEM ciphertext || X25519 ephemeral public key).
export function hpkeSetupSender(
  publicKeys: HybridPublicKeys,
  info: Uint8Array,
): { enc: Buffer } & HpkeContext {
  const { ciphertext: ctPq, sharedKey: ssPq } = mlKemEncapsulate(publicKeys.mlKem);
  const ephemeral = generateKeyPairSync("x25519");
  let ssT = Buffer.alloc(0);
  try {
    const ctT = x25519PublicRaw(ephemeral.publicKey);
    ssT = diffieHellman({ privateKey: ephemeral.privateKey, publicKey: publicKeys.x25519 });
    const ekT = x25519PublicRaw(publicKeys.x25519);
    const sharedSecret = combineHybrid(ssPq, ssT, ctT, ekT);
    try {
      const context = contextFromSharedSecret(sharedSecret, info);
      return { enc: Buffer.concat([ctPq, ctT]), ...context };
    } finally {
      sharedSecret.fill(0);
    }
  } finally {
    ssPq.fill(0);
    ssT.fill(0);
  }
}

export function hpkeSetupReceiver(
  privateKeys: HybridPrivateKeys,
  enc: Uint8Array,
  info: Uint8Array,
): HpkeContext {
  if (enc.length !== HYBRID1024_ENC_BYTES) {
    throw new Error("Invalid hybrid encapsulation length");
  }
  const ctPq = enc.subarray(0, MLKEM1024_CT_BYTES);
  const ctT = enc.subarray(MLKEM1024_CT_BYTES);
  let ssPq: Buffer = Buffer.alloc(0);
  let ssT: Buffer = Buffer.alloc(0);
  try {
    // ML-KEM decapsulation has implicit rejection: a tampered ct_PQ yields
    // a wrong secret, which fails later at AEAD open. No error oracle.
    ssPq = mlKemDecapsulate(privateKeys.mlKem, ctPq);
    const ephemeralPublicKey = createPublicKey({
      key: { kty: "OKP", crv: "X25519", x: Buffer.from(ctT).toString("base64url") },
      format: "jwk",
    });
    // Node/OpenSSL throws on low-order X25519 points here.
    ssT = diffieHellman({ privateKey: privateKeys.x25519, publicKey: ephemeralPublicKey });
    const ekT = x25519PublicRaw(createPublicKey(privateKeys.x25519));
    const sharedSecret = combineHybrid(ssPq, ssT, ctT, ekT);
    try {
      return contextFromSharedSecret(sharedSecret, info);
    } finally {
      sharedSecret.fill(0);
    }
  } finally {
    ssPq.fill(0);
    ssT.fill(0);
  }
}

// Single-shot Seal/Open with sequence number 0 (nonce = base_nonce).
// Ciphertext output is AEAD ciphertext || 16-byte tag, per RFC 9180.
export function hpkeSeal(
  context: HpkeContext,
  aad: Uint8Array,
  plaintext: Uint8Array,
): Buffer {
  const cipher = createCipheriv("aes-256-gcm", context.key, context.baseNonce, {
    authTagLength: GCM_TAG_BYTES,
  });
  cipher.setAAD(Buffer.from(aad));
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

export function hpkeOpen(
  context: HpkeContext,
  aad: Uint8Array,
  ciphertext: Uint8Array,
): Buffer {
  if (ciphertext.length < GCM_TAG_BYTES) {
    throw new Error("HPKE ciphertext too short");
  }
  const decipher = createDecipheriv("aes-256-gcm", context.key, context.baseNonce, {
    authTagLength: GCM_TAG_BYTES,
  });
  decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(Buffer.from(ciphertext.subarray(ciphertext.length - GCM_TAG_BYTES)));
  return Buffer.concat([
    decipher.update(Buffer.from(ciphertext.subarray(0, ciphertext.length - GCM_TAG_BYTES))),
    decipher.final(),
  ]);
}
