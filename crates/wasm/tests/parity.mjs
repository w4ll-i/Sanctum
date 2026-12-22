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
const PACKAGE = require.resolve("../pkg/sanctum_wasm.js");
/** A new instance of the package, with its own memory. */
function load() {
  delete require.cache[PACKAGE];
  const api = require(PACKAGE);
  const memory = wasmMemory;
  return { api, holds: (needle) => Buffer.from(memory.buffer).includes(needle) };
}
const { api: sanctum, holds: inMemory } = load();
const vectors = JSON.parse(
  readFileSync(new URL("../../../tests/vectors/core-vectors.json", import.meta.url), "utf8"),
);

// Records what is read from the vector file: every entry has to be used.
const used = new Set();
const track = (value, path) =>
  value === null || typeof value !== "object"
    ? value
    : new Proxy(value, {
        get(target, key) {
          if (typeof key !== "string" || !Object.hasOwn(target, key)) return target[key];
          used.add(`${path}.${key}`);
          return track(target[key], `${path}.${key}`);
        },
      });
const leaves = (value, path) =>
  value !== null && typeof value === "object" && Object.keys(value).length > 0
    ? Object.entries(value).flatMap(([key, child]) => leaves(child, `${path}.${key}`))
    : [path];
/** A plain copy, for deep comparisons; reads, so marks as used, all of `value`. */
const plain = (value) => JSON.parse(JSON.stringify(value));

const { Vault } = sanctum;
const { comment, deterministic: det, generated: gen } = track(vectors, "");
assert.match(comment, /TEST DATA ONLY/);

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

const { argon2id, argon2id_p4, hkdf32, seal, device, signature, hibp } = det;
for (const argon2 of [argon2id, argon2id_p4]) {
  assert.equal(
    sanctum.testVectorArgon2id(argon2.password, argon2.salt_hex, JSON.stringify(argon2.kdf)),
    argon2.master_key_hex,
  );
}
assert.equal(argon2id_p4.kdf.p, 4);
assert.equal(sanctum.testVectorHkdf32(hkdf32.ikm_hex, hkdf32.info), hkdf32.key_hex);
assert.equal(
  sanctum.testVectorSeal(seal.key_hex, seal.nonce_hex, seal.plaintext, seal.aad),
  seal.envelope_hex,
);
assert.deepEqual(JSON.parse(sanctum.testVectorDevice(device.seed_hex)), {
  public: plain(device.public),
  fingerprint_text: device.fingerprint_text,
});
assert.deepEqual(JSON.parse(sanctum.hibpPrefixSuffix(hibp.password)), {
  prefix: hibp.prefix,
  suffix: hibp.suffix,
});

// Signature: same bytes, the native one verifies, any alteration does not.
assert.deepEqual(
  JSON.parse(sanctum.testVectorSign(device.seed_hex, signature.message)),
  plain(signature.signature),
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
  plain(native.item),
);
assert.deepEqual(JSON.parse(opened.bundle()), plain(native.bundle));
// Its lineage is authenticated.
assert.equal(native.encrypted_item.merged.length, 2);
for (const lineage of [
  { merged: [] },
  { merged: plain(native.encrypted_item.merged).slice(1) },
  { prev_hlc: null },
]) {
  const altered = JSON.stringify({ ...plain(native.encrypted_item), ...lineage });
  throwsCode(() => opened.decryptItem(altered), "Decrypt");
}
opened.free();

// The bundle names its account key, and says how many bundles came before it.
const nativeBundle = plain(native.bundle);
const hexOf = (base64) => Buffer.from(base64, "base64url").toString("hex");
assert.equal(
  sanctum.testVectorHkdf32(native.keys.account_key_hex, "sanctum/v2/account-key-id").slice(0, 32),
  hexOf(nativeBundle.account_key_id),
);
assert.equal(nativeBundle.generation, 1);
// Both are authenticated by the password wrap.
for (const altered of [
  { generation: 2 },
  { generation: Number.MAX_SAFE_INTEGER },
  { account_key_id: flipped(nativeBundle.account_key_id) },
]) {
  throwsCode(
    () => Vault.unlock(native.password, JSON.stringify({ ...nativeBundle, ...altered })),
    "WrongPassword",
  );
}
const age = (known, received) => sanctum.compareBundles(JSON.stringify(known), JSON.stringify(received));
const nextBundle = { ...nativeBundle, generation: 2 };
assert.equal(age(nativeBundle, nativeBundle), "same");
assert.equal(age(nativeBundle, nextBundle), "newer");
assert.equal(age(nextBundle, nativeBundle), "older");
assert.equal(age(nativeBundle, { ...nativeBundle, wrapped_account_key: "AAAA" }), "fork");
// Out of range, 2^53 included.
for (const generation of [0, -1, 1.5, 2 ** 53, null, "1"]) {
  const bad = { ...nativeBundle, generation };
  throwsCode(() => age(nativeBundle, bad), "Malformed");
  throwsCode(() => Vault.unlock(native.password, JSON.stringify(bad)), "Malformed");
}
throwsCode(
  () => age(nativeBundle, { ...nativeBundle, account_id: "00000000-0000-4000-8000-000000000000" }),
  "Malformed",
);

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
assert.deepEqual(JSON.parse(second).merged, []);
assert.deepEqual(JSON.parse(vault.decryptItem(second)), plain(native.item));

// Resolving a conflict: `mergedJson` is optional, and checked by the core.
const at = (ms) => ({ wall_ms: 1_700_000_000_000 + ms, counter: 0, device: "A".repeat(22) });
const itemJson = JSON.stringify(native.item);
const resolve = (merged) => vault.encryptItem(itemJson, JSON.stringify(at(30)), JSON.stringify(at(25)), merged);
const resolving = resolve(JSON.stringify([at(1), at(2)]));
assert.deepEqual(JSON.parse(resolving).merged, [at(1), at(2)]);
assert.deepEqual(JSON.parse(vault.decryptItem(resolving)), plain(native.item));
for (const none of [undefined, null, "[]"]) {
  assert.deepEqual(JSON.parse(resolve(none)).merged, []);
}
// The longest list the core accepts fits, even with the largest timestamps.
const widest = Array.from({ length: 20 }, (_, n) =>
  `{"wall_ms":18446744073709551614,"counter":${4294967200 + n},"device":"${"A".repeat(22)}"}`,
);
const last = `{"wall_ms":18446744073709551615,"counter":0,"device":"${"A".repeat(22)}"}`;
vault.decryptItem(vault.encryptItem(itemJson, last, null, `[${widest}]`));
for (const invalid of [
  [at(2), at(1)],
  [at(1), at(1)],
  [at(25)],
  [at(30)],
  Array.from({ length: 21 }, (_, n) => at(n)),
]) {
  throwsCode(() => resolve(JSON.stringify(invalid)), "Malformed");
}

const again = Vault.unlock(password, bundle);
assert.deepEqual(JSON.parse(again.decryptItem(encrypted)), plain(native.item));

// The password is not left in WASM memory once the calls have returned.
assert.equal(inMemory("7f3a91c2d8e4"), false, "password left in WASM memory");
assert.equal(inMemory("parity-password-"), false, "password left in WASM memory");
// The search does find a string that nothing wipes (a test export's argument).
const unwiped = "-".repeat(64) + "positive-control-9c1b";
sanctum.testVectorHkdf32("00", unwiped);
assert.equal(inMemory("positive-control-9c1b"), true);

throwsCode(() => Vault.unlock("not the password", bundle), "WrongPassword", "not the password");
throwsCode(() => Vault.create("pw", JSON.stringify({ m_kib: 8, t: 1, p: 1 })), "WeakKdfParams");
throwsCode(() => vault.decryptItem(encrypted.replace('"deleted":false', '"deleted":true')), "Decrypt");

// The largest item goes through both ways, and one byte more does not.
{
  const sized = (size) => {
    const empty = Buffer.byteLength(JSON.stringify({ ...native.item, notes: "" }));
    return JSON.stringify({ ...native.item, notes: "x".repeat(size - empty) });
  };
  const limit = 16 * 1024 * 1024;
  const largest = sized(limit);
  assert.equal(Buffer.byteLength(largest), limit);
  assert.deepEqual(JSON.parse(vault.decryptItem(vault.encryptItem(largest, hlc))), JSON.parse(largest));
  throwsCode(() => vault.encryptItem(sized(limit + 1), hlc), "Malformed");
}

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
  if (bad !== null && bad !== "[]") {
    throwsCode(() => vault.encryptItem(itemJson, hlc, null, bad), "Malformed", marker);
  }
  if (bad !== null) {
    throwsCode(() => vault.encryptItem(JSON.stringify(native.item), hlc, bad), "Malformed", marker);
  }
}
throwsCode(() => Vault.create("x".repeat(70_000), kdf), "Malformed");
throwsCode(() => Vault.create(42, kdf), "Malformed");

// A misspelled or unknown field is refused, not silently dropped.
const item = plain(native.item);
for (const bad of [
  { ...item, folderId: null },
  { ...item, kind: { ...item.kind, totpp: "x" } },
  { ...item, kind: { type: "secure_note", totp: "x" } },
]) {
  throwsCode(() => vault.encryptItem(JSON.stringify(bad), hlc), "Malformed");
}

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
assert.deepEqual(JSON.parse(again.decryptItem(encrypted)), plain(native.item));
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

// `now_ms` must be a number: nothing is coerced.
for (const now of [null, undefined, "0", "", 0n, {}, [], true, new Number(0)]) {
  throwsCode(() => sanctum.importData("chrome-csv", csv, now), "Malformed");
  throwsCode(() => sanctum.importSanctumV1(csv, "pw", now), "Malformed");
}

// A `Uint8Array` that lies about its length is refused, and nothing breaks.
const lying = (real, claimed) =>
  Object.defineProperty(new Uint8Array(real), "length", { get: () => claimed });
class Short extends Uint8Array {
  get length() {
    return 1;
  }
}
for (const data of [
  lying(csv, 1),
  lying(csv, csv.length + 1000),
  lying(csv, -1),
  lying(csv, "many"),
  new Short(csv),
  Object.create(Uint8Array.prototype),
]) {
  throwsCode(() => sanctum.importData("chrome-csv", data, 0), "Malformed");
  throwsCode(() => sanctum.importSanctumV1(data, "pw", 0), "Malformed");
}
// An honest subclass or a view into a larger buffer is read as it is.
const padded = new Uint8Array(csv.length + 8);
padded.set(csv, 4);
for (const data of [new Uint8Array(csv), padded.subarray(4, 4 + csv.length)]) {
  assert.equal(JSON.parse(sanctum.importData("chrome-csv", data, 0)).items.length, 1);
}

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

// --- no key left behind ------------------------------------------------------

{
  const target = load(); // Only the public API runs here, so only it can leave keys.
  const helper = load(); // Computes, in another memory, what to search for.
  const bytes = (hex) => Buffer.from(hex, "hex");
  const names = ["account", "auth", "master", "wrap"];
  const absent = (keys, after) => {
    for (const [name, hex] of Object.entries(keys)) {
      assert.equal(target.holds(bytes(hex)), false, `${name} key left in memory after ${after}`);
    }
  };
  /** The search finds the keys that are live, so it works. */
  const present = (keys) => {
    for (const [name, hex] of Object.entries(keys)) {
      assert.equal(target.holds(bytes(hex)), true, `the search misses the live ${name} key`);
    }
  };

  const keys = Object.fromEntries(names.map((n) => [n, native.keys[`${n}_key_hex`]]));
  const itemKey = { item: native.keys.item_key_hex };
  const live = { account: keys.account, auth: keys.auth };
  const bundleJson = JSON.stringify(native.bundle);
  const unlock = () => target.api.Vault.unlock(native.password, bundleJson);
  absent({ ...keys, ...itemKey }, "loading");

  let open = unlock();
  present(live);
  open.lock();
  absent(keys, "unlock and lock");

  open = unlock();
  present(live);
  open.free();
  absent(keys, "unlock and free");

  // Fails after the whole derivation: right password, damaged wrap.
  const damaged = plain(native.bundle);
  damaged.wrapped_account_key =
    damaged.wrapped_account_key.slice(0, -4) + flipped(damaged.wrapped_account_key.slice(-4));
  throwsCode(
    () => target.api.Vault.unlock(native.password, JSON.stringify(damaged)),
    "WrongPassword",
  );
  absent(keys, "a failed unlock");

  open = unlock();
  const decrypted = open.decryptItem(JSON.stringify(native.encrypted_item));
  const sealed = JSON.parse(open.encryptItem(decrypted, hlc));
  throwsCode(
    () => open.decryptItem(JSON.stringify({ ...plain(native.encrypted_item), deleted: true })),
    "Decrypt",
  );
  present(live);
  open.lock();
  const aad = (prefix, uuid, ...rest) =>
    Buffer.concat([Buffer.from(prefix), bytes(uuid.replaceAll("-", "")), ...rest]).toString("hex");
  const u64 = (n) => {
    const buffer = Buffer.alloc(8);
    buffer.writeBigUInt64BE(BigInt(n));
    return buffer;
  };
  const unseal = (key, envelope, context) =>
    helper.api.testVectorOpen(key, Buffer.from(envelope, "base64url").toString("hex"), context);
  const freshItemKey = unseal(
    keys.account,
    sealed.wrapped_item_key,
    aad("sanctum/v2/itemkey", sealed.id),
  );
  absent({ ...keys, ...itemKey, "new item": freshItemKey }, "item use and lock");

  // A new account, whose keys only exist once it has been created.
  const created = target.api.Vault.create(password, kdf);
  const made = JSON.parse(created.bundle());
  const master = helper.api.testVectorArgon2id(
    password,
    Buffer.from(made.salt, "base64url").toString("hex"),
    kdf,
  );
  const wrap = helper.api.testVectorHkdf32(master, "sanctum/v2/wrap");
  const fresh = {
    master,
    wrap,
    auth: helper.api.testVectorHkdf32(master, "sanctum/v2/auth"),
    account: unseal(
      wrap,
      made.wrapped_account_key,
      aad(
        "sanctum/v2/account",
        made.account_id,
        Buffer.from(made.account_key_id, "base64url"),
        u64(made.generation),
      ),
    ),
  };
  present({ account: fresh.account, auth: fresh.auth });
  created.lock();
  absent(fresh, "create and lock");
}

const unused = leaves(vectors, "").filter((path) => !used.has(path));
assert.deepEqual(unused, [], "entries of the vector file that nothing checked");

console.log("all vectors match");
