// Real-practice exercise of the XSRO v3 HPKE envelope: keys on disk,
// encrypt a file, decrypt it, reject replay/tamper, rotate + archive +
// restore, finished with a measured RSA-3072 comparison.
//
// Run: node --experimental-strip-types examples/file-vault-demo.ts
// Writes demo artifacts to ./demo-out/ (safe to delete).

import { generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  archivePrivateKey,
  decryptMessage,
  encryptMessage,
  generateRecipientKeyPair,
  generateSenderSigningKeyPair,
  InMemoryReplayStore,
  restorePrivateKey,
} from "../src/xsro.ts";

const outDir = join(process.cwd(), "demo-out");
mkdirSync(outDir, { recursive: true });
const save = (name: string, data: string): void => writeFileSync(join(outDir, name), data);
const load = (name: string): string => readFileSync(join(outDir, name), "utf8");

console.log("== 1. Generate hybrid PQ keys (X25519 + ML-KEM-1024 / Ed25519 + ML-DSA-87)");
const recipient = generateRecipientKeyPair();
const sender = generateSenderSigningKeyPair();
save("recipient-public.pem", recipient.publicKeyPem);
save("recipient-private.pem", recipient.privateKeyPem);
save("sender-public.pem", sender.publicKeyPem);
save("sender-private.pem", sender.privateKeyPem);
console.log(`recipient keyId: ${recipient.keyId}`);
console.log(`sender    keyId: ${sender.keyId}`);

const plaintext = Buffer.from(
  "Quarterly vault rotation: hybrid PQ envelope verified end-to-end.\n",
  "utf8",
);
save("message.txt", plaintext.toString("utf8"));

console.log("\n== 2. Encrypt with HPKE v3 envelope");
const envelope = encryptMessage(
  load("recipient-public.pem"),
  readFileSync(join(outDir, "message.txt")),
  load("sender-private.pem"),
);
save("envelope.json", `${JSON.stringify(envelope, null, 2)}\n`);
console.log(`suite:        ${envelope.suite}`);
console.log(`encapsulation: ${envelope.encapsulation.length} base64url chars`);
console.log(`ciphertext:    ${envelope.ciphertext.length} base64url chars`);

console.log("\n== 3. Decrypt (replay store claims the message ID)");
const store = new InMemoryReplayStore();
const opened = decryptMessage(
  JSON.parse(load("envelope.json")) as unknown,
  load("recipient-private.pem"),
  load("sender-public.pem"),
  store,
);
console.log(`decrypted: ${JSON.stringify(opened.toString("utf8"))}`);
console.log(`match:     ${opened.equals(plaintext)}`);

console.log("\n== 4. Replay is rejected");
try {
  decryptMessage(JSON.parse(load("envelope.json")) as unknown, load("recipient-private.pem"), load("sender-public.pem"), store);
  console.log("FAIL: replay accepted");
} catch {
  console.log("rejected ✓");
}

console.log("\n== 5. Tampered envelope is rejected");
const tampered = { ...envelope, ciphertext: `A${envelope.ciphertext.slice(1)}` };
try {
  decryptMessage(tampered, load("recipient-private.pem"), load("sender-public.pem"), new InMemoryReplayStore());
  console.log("FAIL: tamper accepted");
} catch {
  console.log("rejected ✓");
}

console.log("\n== 6. Rotate keys, archive old key, restore, decrypt history");
const archiveRootKey = randomBytes(32);
save("archive-root.key", archiveRootKey.toString("base64url"));
const archive = archivePrivateKey(
  load("recipient-private.pem"),
  Buffer.from(load("archive-root.key"), "base64url"),
  recipient.keyId,
);
save("recipient-archive.json", `${JSON.stringify(archive, null, 2)}\n`);
const rotated = generateRecipientKeyPair();
console.log(`rotated to new keyId: ${rotated.keyId}`);
const restored = restorePrivateKey(
  JSON.parse(load("recipient-archive.json")) as unknown,
  Buffer.from(load("archive-root.key"), "base64url"),
);
const historical = decryptMessage(
  JSON.parse(load("envelope.json")) as unknown,
  restored,
  load("sender-public.pem"),
  new InMemoryReplayStore(),
);
console.log(`historical decrypt match: ${historical.equals(plaintext)}`);

console.log("\n== 7. Measured comparison vs RSA-3072 (this machine)");
const bench = (label: string, iterations: number, fn: () => void): void => {
  fn(); // warmup
  const start = process.hrtime.bigint();
  for (let i = 0; i < iterations; i++) fn();
  const ms = Number(process.hrtime.bigint() - start) / 1e6 / iterations;
  console.log(`${label}: ${ms.toFixed(3)} ms/op`);
};
bench("hybrid recipient keygen (X25519+MLKEM1024)", 20, () => generateRecipientKeyPair());
bench("RSA-3072 keygen (legacy)                  ", 5, () =>
  generateKeyPairSync("rsa", { modulusLength: 3072 }),
);
const rsaPub = generateKeyPairSync("rsa", {
  modulusLength: 3072,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
}).publicKey;
bench("hybrid encrypt (HPKE seal)               ", 50, () =>
  encryptMessage(recipient.publicKeyPem, plaintext, sender.privateKeyPem),
);
bench("hybrid decrypt (HPKE open)               ", 50, () =>
  decryptMessage(envelope, recipient.privateKeyPem, sender.publicKeyPem, {
    claim: () => true,
  }),
);
void rsaPub;
console.log(`\nArtifacts in ${outDir}/ — delete when done.`);
