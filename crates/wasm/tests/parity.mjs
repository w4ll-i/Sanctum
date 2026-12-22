// Native/WASM parity and end-to-end test of the JavaScript API.
//
//   wasm-pack build crates/wasm --target nodejs --features test-vectors
//   node crates/wasm/tests/parity.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

// Keeps a handle on the WASM memory, which the package does not export.
let wasmMemory;
const { Instance } = WebAssembly;
WebAssembly.Instance = function (...args) {
  const instance = new Instance(...args);
  wasmMemory = instance.exports.memory;
  return instance;
};

const require = createRequire(import.meta.url);
const sanctum = require("../pkg/sanctum_wasm.js");
const vectors = JSON.parse(
  readFileSync(new URL("../../../tests/vectors/core-vectors.json", import.meta.url), "utf8"),
);
const { Vault } = sanctum;
const { deterministic: det, generated: gen } = vectors;

/** `fn` throws an Error with this `code`, whose message does not hold `secret`. */
function throwsCode(fn, code, secret) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof Error, `not an Error: ${error}`);
    assert.equal(error.code, code, error.message);
    if (secret !== undefined) assert.ok(!error.message.includes(secret), error.message);
    return true;
  });
}

const flipped = (base64) => (base64[0] === "A" ? "B" : "A") + base64.slice(1);

// --- vectors ----------------------------------------------------------------

const { argon2id, hkdf32, seal, device, signature, hibp } = det;
assert.equal(
  sanctum.testVectorArgon2id(argon2id.password, argon2id.salt_hex, JSON.stringify(argon2id.kdf)),
  argon2id.master_key_hex,
);
assert.equal(sanctum.testVectorHkdf32(hkdf32.ikm_hex, hkdf32.info), hkdf32.key_hex);
assert.equal(
  sanctum.testVectorSeal(seal.key_hex, seal.nonce_hex, seal.plaintext, seal.aad),
  seal.envelope_hex,
);
assert.deepEqual(JSON.parse(sanctum.testVectorDevice(device.seed_hex)), {
  public: device.public,
  fingerprint_text: device.fingerprint_text,
});
assert.deepEqual(JSON.parse(sanctum.hibpPrefixSuffix(hibp.password)), {
  prefix: hibp.prefix,
  suffix: hibp.suffix,
});

// Signature: same bytes, the native one verifies, any alteration does not.
assert.deepEqual(
  JSON.parse(sanctum.testVectorSign(device.seed_hex, signature.message)),
  signature.signature,
);
const publicJson = JSON.stringify(device.public);
const verify = (message, sig) =>
  sanctum.testVectorVerify(publicJson, message, JSON.stringify(sig));
verify(signature.message, signature.signature);
for (const half of ["ed25519", "mldsa65"]) {
  const altered = { ...signature.signature, [half]: flipped(signature.signature[half]) };
  throwsCode(() => verify(signature.message, altered), "InvalidSignature");
}
throwsCode(() => verify(`${signature.message}.`, signature.signature), "InvalidSignature");

// A native hybrid ciphertext decapsulates to the native shared key.
const { kem } = gen;
const decapsulate = (ct, context) =>
  sanctum.testVectorDecapsulate(device.seed_hex, JSON.stringify(ct), context);
assert.equal(decapsulate(kem.ciphertext, kem.context), kem.shared_key_hex);
assert.notEqual(decapsulate(kem.ciphertext, `${kem.context}.`), kem.shared_key_hex);

// A native bundle and item open through the public API.
const { vault: native } = gen;
const opened = Vault.unlock(native.password, JSON.stringify(native.bundle));
assert.deepEqual(
  JSON.parse(opened.decryptItem(JSON.stringify(native.encrypted_item))),
  native.item,
);
assert.deepEqual(JSON.parse(opened.bundle()), native.bundle);
opened.free();

// --- public API -------------------------------------------------------------

const kdf = JSON.stringify({ m_kib: 65536, t: 3, p: 1 });
const password = "parity-password-\u{e9}-7f3a91c2d8e4";
const vault = Vault.create(password, kdf);
const bundle = vault.bundle();
const hlc = JSON.stringify({ wall_ms: 1_700_000_000_000, counter: 0, device: "A".repeat(22) });
const later = JSON.stringify({ wall_ms: 1_700_000_000_001, counter: 0, device: "A".repeat(22) });

const encrypted = vault.encryptItem(JSON.stringify(native.item), hlc);
assert.equal(JSON.parse(encrypted).prev_hlc, null);
assert.equal(JSON.parse(vault.encryptItem(JSON.stringify(native.item), hlc, null)).prev_hlc, null);
const second = vault.encryptItem(JSON.stringify(native.item), later, hlc);
assert.deepEqual(JSON.parse(second).prev_hlc, JSON.parse(hlc));
assert.deepEqual(JSON.parse(vault.decryptItem(second)), native.item);

const again = Vault.unlock(password, bundle);
assert.deepEqual(JSON.parse(again.decryptItem(encrypted)), native.item);

// The password is not left in WASM memory once the calls have returned.
const inMemory = (needle) => Buffer.from(wasmMemory.buffer).includes(needle);
assert.equal(inMemory("7f3a91c2d8e4"), false, "password left in WASM memory");
assert.equal(inMemory("parity-password-"), false, "password left in WASM memory");
// The search does find a string that nothing wipes (a test export's argument).
const unwiped = "-".repeat(64) + "positive-control-9c1b";
sanctum.testVectorHkdf32("00", unwiped);
assert.equal(inMemory("positive-control-9c1b"), true);

throwsCode(() => Vault.unlock("not the password", bundle), "WrongPassword", "not the password");
throwsCode(() => Vault.create("pw", JSON.stringify({ m_kib: 8, t: 1, p: 1 })), "WeakKdfParams");
throwsCode(() => vault.decryptItem(encrypted.replace('"deleted":false', '"deleted":true')), "Decrypt");

// Size and shape checks. Error messages never quote the input.
const marker = "s3cret-marker";
for (const bad of [
  "",
  "null",
  "[]",
  "{",
  `{"id":"${marker}"}`,
  `{"m_kib":"${marker}"}`,
  "[".repeat(100_000),
  `{"a":`.repeat(100_000),
  " ".repeat(40 * 1024 * 1024),
  null,
  42,
]) {
  for (const call of [
    () => Vault.create("pw", bad),
    () => Vault.unlock("pw", bad),
    () => vault.encryptItem(bad, hlc),
    () => vault.encryptItem(JSON.stringify(native.item), bad),
    () => vault.decryptItem(bad),
    () => sanctum.generatePassword(bad),
    () => sanctum.generatePassphrase(bad),
  ]) {
    throwsCode(call, "Malformed", marker);
  }
  if (bad !== null) {
    throwsCode(() => vault.encryptItem(JSON.stringify(native.item), hlc, bad), "Malformed", marker);
  }
}
throwsCode(() => Vault.create("x".repeat(70_000), kdf), "Malformed");
throwsCode(() => Vault.create(42, kdf), "Malformed");

// Lock: every later call fails, `lock` itself can be repeated.
vault.lock();
vault.lock();
for (const call of [
  () => vault.bundle(),
  () => vault.encryptItem(JSON.stringify(native.item), hlc),
  () => vault.decryptItem(encrypted),
]) {
  throwsCode(call, "Locked");
}
vault.free();
assert.throws(() => vault.bundle(), Error);
assert.deepEqual(JSON.parse(again.decryptItem(encrypted)), native.item);
again.free();

// Generators and score.
const passwordOptions = {
  length: 24,
  lower: true,
  upper: true,
  digits: true,
  symbols: true,
  avoid_ambiguous: false,
};
const generated = sanctum.generatePassword(JSON.stringify(passwordOptions));
assert.equal(generated.length, 24);
assert.equal(sanctum.scorePassword(generated) >= 3, true);
assert.equal(sanctum.scorePassword(""), 0);
throwsCode(
  () => sanctum.generatePassword(JSON.stringify({ ...passwordOptions, length: 1 })),
  "Malformed",
);
throwsCode(
  () => sanctum.generatePassword(JSON.stringify({ ...passwordOptions, extra: 1 })),
  "Malformed",
);
const phrase = sanctum.generatePassphrase(
  JSON.stringify({ words: 4, separator: " ", capitalize: false, include_number: false }),
);
assert.equal(phrase.split(" ").length, 4);

// HIBP.
assert.equal(sanctum.hibpCount(`${hibp.suffix}:42\r\n`, hibp.suffix), 42);
assert.equal(sanctum.hibpCount(`${"0".repeat(35)}:1\n`, hibp.suffix), 0);
throwsCode(() => sanctum.hibpCount("<html></html>", hibp.suffix), "Malformed");

// Imports.
const csv = Buffer.from("name,url,username,password\nSite,https://example.com,bob,made-up\n");
const imported = JSON.parse(sanctum.importData("chrome-csv", csv, 1_700_000_000_000));
assert.equal(imported.items.length, 1);
assert.equal(imported.items[0].kind.password, "made-up");
assert.equal(imported.items[0].created_ms, 1_700_000_000_000);
assert.ok(Array.isArray(imported.warnings));
throwsCode(() => sanctum.importData("nope", csv, 0), "Malformed");
throwsCode(() => sanctum.importData("chrome-csv", "not bytes", 0), "Malformed");
for (const now of [-1, 1.5, NaN, Infinity, 2 ** 60]) {
  throwsCode(() => sanctum.importData("chrome-csv", csv, now), "Malformed");
}
throwsCode(
  () => sanctum.importData("bitwarden-json", Buffer.from(`{"items":"${marker}"}`), 0),
  "Import",
  marker,
);
throwsCode(
  () => sanctum.importData("chrome-csv", new Uint8Array(64 * 1024 * 1024 + 1), 0),
  "Malformed",
);
throwsCode(() => sanctum.importSanctumV1(Buffer.from("{}"), "pw", 0), "Import");

// Pairing offers.
for (const uri of ["", "garbage", "sanctum://pair?d=!!!", "x".repeat(10_000), null]) {
  throwsCode(() => sanctum.parseOffer(uri), "Malformed");
}
const offer = {
  v: 2,
  addr: "test.invalid:1",
  inviter_fp: "A".repeat(43),
  token: "A".repeat(22),
  account_id: native.bundle.account_id,
  expires_ms: 1_700_000_000_000,
};
const uri = `sanctum://pair?d=${Buffer.from(JSON.stringify(offer)).toString("base64url")}`;
assert.deepEqual(JSON.parse(sanctum.parseOffer(uri)), offer);

console.log("all vectors match");
