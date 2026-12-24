import { describe, expect, it } from "vitest";
import { COUNTED, SINGLE, importWarning } from "./importWarnings";

const files = import.meta.glob(["../../../crates/core/src/import/*.rs", "../../../crates/app/src/transfer.rs"], { query: "?raw", import: "default", eager: true }) as Record<string, string>;
// Joins the strings written on several lines.
const rust = Object.values(files).join("\n").replace(/\r/g, "").replace(/\\\n\s*/g, "");
const plain = (text: string) => text.replace(/\{[^}]*\}/g, "{}").replace(/ \(count: \{\}\)$/, "");

describe("import warnings in French", () => {
  it("covers every warning of the Rust code, and nothing else", () => {
    expect(Object.keys(files).length).toBeGreaterThan(5);
    const strings = new Set([...rust.matchAll(/"((?:[^"\\\n]|\\.)*)"/g)].map((m) => plain(m[1]!)));
    const known = { ...COUNTED, ...SINGLE };
    expect(Object.keys(known).filter((key) => !strings.has(key))).toEqual([]);
    const used = [...rust.matchAll(/(?:\.warn|\.tally|warnings\s*\.push)\(\s*(?:format!\(\s*)?"((?:[^"\\]|\\.)*)"/g)].map((m) => plain(m[1]!));
    expect(used.length).toBeGreaterThan(25);
    expect(used.filter((text) => text !== "{}" && !(text in known))).toEqual([]);
  });

  it("keeps the numbers and the names", () => {
    expect(importWarning('column "re\\"prompt" not imported (count: 3)', "fr")).toBe('colonne « re\\"prompt » non importée (3)');
    expect(importWarning('entry 4: field "$& {}" is encrypted in this file and was not imported', "fr")).toBe("entrée 4 : le champ « $& {} » est chiffré dans ce fichier et n'a pas été importé");
    expect(importWarning("items over 16 MiB not imported (count: 2)", "fr")).toBe("éléments de plus de 16 Mio non importés (2)");
  });

  it("leaves English and unknown texts alone", () => {
    expect(importWarning("no items found", "en")).toBe("no items found");
    expect(importWarning("something new (count: 1)", "fr")).toBe("something new (count: 1)");
  });
});
