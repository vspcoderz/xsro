import assert from "node:assert/strict";
import { createCipheriv, createPrivateKey, createPublicKey } from "node:crypto";
import test from "node:test";
import {
  dhkemX25519Decap,
  hpkeKeySchedule,
  hpkeOpen,
  hpkeSeal,
  hpkeSetupReceiver,
  hpkeSetupSender,
  type HpkeSuite,
} from "./hpke.ts";
import { generateRecipientKeyPair } from "./xsro.ts";

const hex = (value: string): Buffer => Buffer.from(value, "hex");

// RFC 9180 Appendix A.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM,
// base mode. Values transcribed from the RFC text.
const VECTOR = {
  skRm: "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
  pkRm: "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
  enc: "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
  sharedSecret: "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc",
  info: "4f6465206f6e2061204772656369616e2055726e",
  secret: "12fff91991e93b48de37e7daddb52981084bd8aa64289c3788471d9a9712f397",
  key: "4531685d41d65f03dc48f6b8302c05b0",
  baseNonce: "56d890e5accaaf011cff4b7d",
  pt: "4265617574792069732074727574682c20747275746820626561757479",
  aad: "436f756e742d30",
  ct: "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a9"
    + "6d8770ac83d07bea87e13c512a",
} as const;

const VECTOR_SUITE: HpkeSuite = {
  kemId: 0x0020,
  kdfId: 0x0001,
  aeadId: 0x0001,
  hash: "sha256",
  keyLen: 16,
  nonceLen: 12,
};

test("RFC 9180 A.1: DHKEM decap reproduces shared_secret", () => {
  const sharedSecret = dhkemX25519Decap(hex(VECTOR.skRm), hex(VECTOR.pkRm), hex(VECTOR.enc));
  assert.equal(sharedSecret.toString("hex"), VECTOR.sharedSecret);
});

test("RFC 9180 A.1: key schedule reproduces secret, key, and base_nonce", () => {
  const { secret, key, baseNonce } = hpkeKeySchedule(
    hex(VECTOR.sharedSecret),
    hex(VECTOR.info),
    VECTOR_SUITE,
  );
  assert.equal(secret.toString("hex"), VECTOR.secret);
  assert.equal(key.toString("hex"), VECTOR.key);
  assert.equal(baseNonce.toString("hex"), VECTOR.baseNonce);
});

test("RFC 9180 A.1: seq-0 seal reproduces ciphertext", () => {
  const { key, baseNonce } = hpkeKeySchedule(
    hex(VECTOR.sharedSecret),
    hex(VECTOR.info),
    VECTOR_SUITE,
  );
  const cipher = createCipheriv("aes-128-gcm", key, baseNonce);
  cipher.setAAD(hex(VECTOR.aad));
  const ciphertext = Buffer.concat([
    cipher.update(hex(VECTOR.pt)),
    cipher.final(),
    cipher.getAuthTag(),
  ]);
  assert.equal(ciphertext.toString("hex"), VECTOR.ct);
});

function pemBlocksOf(pem: string): string[] {
  return pem.match(/-----BEGIN [A-Z ]+-----[\s\S]*?-----END [A-Z ]+-----/g) ?? [];
}

test("hybrid HPKE setup/seal/open round-trips and rejects tampering", () => {
  const recipient = generateRecipientKeyPair();
  const [x25519PublicKey, mlKemPublicKey] = pemBlocksOf(recipient.publicKeyPem).map((pem) =>
    createPublicKey(pem),
  );
  const [x25519PrivateKey, mlKemPrivateKey] = pemBlocksOf(recipient.privateKeyPem).map((pem) =>
    createPrivateKey(pem),
  );
  assert.equal(String(x25519PublicKey.asymmetricKeyType), "x25519");
  assert.equal(String(mlKemPublicKey.asymmetricKeyType), "ml-kem-1024");

  const info = Buffer.from("xsro hpke test info");
  const aad = Buffer.from("xsro hpke test aad");
  const plaintext = Buffer.from("hybrid payload");

  const senderContext = hpkeSetupSender(
    { x25519: x25519PublicKey, mlKem: mlKemPublicKey },
    info,
  );
  const ciphertext = hpkeSeal(senderContext, aad, plaintext);
  senderContext.key.fill(0);

  const receiverContext = hpkeSetupReceiver(
    { x25519: x25519PrivateKey, mlKem: mlKemPrivateKey },
    senderContext.enc,
    info,
  );
  assert.deepEqual(hpkeOpen(receiverContext, aad, ciphertext), plaintext);
  assert.throws(() => hpkeOpen(receiverContext, Buffer.from("wrong aad"), ciphertext));

  const tamperedEnc = Buffer.from(senderContext.enc);
  tamperedEnc[0] ^= 1;
  assert.throws(() =>
    hpkeOpen(
      hpkeSetupReceiver(
        { x25519: x25519PrivateKey, mlKem: mlKemPrivateKey },
        tamperedEnc,
        info,
      ),
      aad,
      ciphertext,
    ),
  );
  receiverContext.key.fill(0);
});
