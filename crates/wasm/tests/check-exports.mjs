// Checks that the default build (no `test-vectors`) exports the public API and
// nothing else.
//
//   wasm-pack build crates/wasm --target nodejs --out-dir pkg-default
//   node crates/wasm/tests/check-exports.mjs
//
// A new export has to be added here on purpose: none may hand a key to
// JavaScript.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

const FUNCTIONS = [
  "Vault",
  "compareBundles",
  "generatePassphrase",
  "generatePassword",
  "hibpCount",
  "hibpPrefixSuffix",
  "importData",
  "importSanctumV1",
  "parseOffer",
  "scorePassword",
];
const VAULT_STATIC = ["create", "unlock"];
// `__destroy_into_raw` is wasm-bindgen glue.
const VAULT_METHODS = ["__destroy_into_raw", "bundle", "constructor", "decryptItem", "encryptItem", "free", "lock"];
/** Names that would betray a test-only export. */
const TEST_ONLY = /test[_-]?vector|seal_?with_?nonce|decapsulate/i;

const file = (name) => new URL(`../pkg-default/${name}`, import.meta.url);
const sanctum = createRequire(import.meta.url)("../pkg-default/sanctum_wasm.js");

const sorted = (names) => [...names].sort();
assert.deepEqual(sorted(Object.keys(sanctum)), sorted(FUNCTIONS));
assert.deepEqual(
  sorted(Object.getOwnPropertyNames(sanctum.Vault.prototype)),
  sorted(VAULT_METHODS),
);
assert.deepEqual(
  sorted(Object.getOwnPropertyNames(sanctum.Vault).filter((n) => typeof sanctum.Vault[n] === "function")),
  sorted([...VAULT_STATIC, ...(Object.hasOwn(sanctum.Vault, "__wrap") ? ["__wrap"] : [])]),
);

for (const name of ["sanctum_wasm.js", "sanctum_wasm.d.ts", "sanctum_wasm_bg.wasm.d.ts"]) {
  assert.doesNotMatch(readFileSync(file(name), "utf8"), TEST_ONLY, name);
}
const module = new WebAssembly.Module(readFileSync(file("sanctum_wasm_bg.wasm")));
for (const { name } of WebAssembly.Module.exports(module)) {
  assert.doesNotMatch(name, TEST_ONLY, "wasm export");
}

console.log("default build exports the public API only");
