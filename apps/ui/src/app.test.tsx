import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { createDemoApi } from "./api/demo";
import type { Api, Summary } from "./api/types";
import { folderTree, flatten, descendants, matches } from "./folders";

beforeEach(() => {
  // jsdom has no modal dialogs.
  HTMLDialogElement.prototype.showModal = function () { this.setAttribute("open", ""); };
  HTMLDialogElement.prototype.close = function () { this.removeAttribute("open"); };
});
afterEach(cleanup);

const user = userEvent.setup();
async function start(opts: Parameters<typeof createDemoApi>[0] = {}, patch: Partial<Api> = {}) {
  const api = { ...createDemoApi(opts), ...patch };
  await api.set_settings({ ...(await api.get_settings()), language: "en" });
  render(<App api={api} />);
  return api;
}
async function unlocked(patch: Partial<Api> = {}) {
  const api = await start({}, patch);
  await user.type(await screen.findByLabelText("Master password"), "demo{Enter}");
  await screen.findByRole("option", { name: /GitHub/ });
  return api;
}
const openItem = async (name: RegExp) => { await user.click(screen.getByRole("option", { name })); return screen.findByRole("article"); };

describe("gate", () => {
  it("creates a vault, then offers a recovery key", async () => {
    await start({ state: "new" });
    const button = await screen.findByRole("button", { name: "Create vault" });
    await user.type(screen.getByLabelText("Master password"), "short");
    expect(button).toHaveProperty("disabled", true);
    await user.type(screen.getByLabelText("Master password"), " but now long");
    await user.type(screen.getByLabelText("Type it again"), "something else");
    await user.click(button);
    expect(screen.getByRole("alert").textContent).toContain("different");
    await user.clear(screen.getByLabelText("Type it again"));
    await user.type(screen.getByLabelText("Type it again"), "short but now long{Enter}");
    await user.click(await screen.findByRole("button", { name: "Create a recovery key" }));
    expect(await screen.findByText(/7KQ2-M9XD/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "I wrote it down" }));
    expect(await screen.findByText("Your vault is empty")).toBeTruthy();
  });

  it("says when the password is wrong and stays usable", async () => {
    await start();
    await user.type(await screen.findByLabelText("Master password"), "nope{Enter}");
    expect((await screen.findByRole("alert")).textContent).toBe("Wrong password.");
    await user.clear(screen.getByLabelText("Master password"));
    await user.type(screen.getByLabelText("Master password"), "demo{Enter}");
    expect(await screen.findByRole("option", { name: /GitHub/ })).toBeTruthy();
  });
});

describe("vault", () => {
  it("leaves nothing on screen when Rust locks the vault, even while editing", async () => {
    const api = await unlocked();
    await openItem(/GitHub/);
    await user.click(screen.getByRole("button", { name: "Edit" }));
    expect(screen.getByDisplayValue("w4ll-i")).toBeTruthy();
    await api.lock();
    await screen.findByRole("heading", { name: "Unlock Sanctum" });
    expect(document.body.innerHTML).not.toMatch(/GitHub|w4ll-i|vX9/);
  });

  it("locks at once, even with unsaved changes or a dialog open", async () => {
    await unlocked();
    await openItem(/GitHub/);
    await user.click(screen.getByRole("button", { name: "Edit" }));
    await user.type(screen.getByLabelText("Username"), "x");
    await user.click(screen.getByRole("button", { name: "Generate" }));
    await user.keyboard("{Control>}l{/Control}");
    expect(await screen.findByRole("heading", { name: "Unlock Sanctum" })).toBeTruthy();
  });

  it("survives an icon name that is a property of every object", async () => {
    const api = createDemoApi();
    await unlocked({ list: async () => (await api.unlock("demo"), (await api.list()).map((i) => ({ ...i, icon: { builtin: "constructor" } }))) });
    expect(screen.getAllByRole("option").length).toBeGreaterThan(5);
  });

  it("lets no field be remembered by the browser", async () => {
    await unlocked();
    for (const [button, menu] of [["New item", "Card"], ["New item", "Identity"], ["New item", "Login"]] as const) {
      await user.click(screen.getByRole("button", { name: button }));
      await user.click(screen.getByRole("menuitem", { name: menu }));
      await user.click(screen.getByRole("button", { name: "Add a field" }));
      const open = [...document.querySelectorAll("input:not([type=checkbox]):not([type=file]), textarea")].filter((e) => e.getAttribute("autocomplete") !== "off");
      expect(open.map((e) => e.outerHTML)).toEqual([]);
      await user.click(screen.getByRole("button", { name: "Cancel" }));
      await user.click(screen.getByRole("button", { name: "Discard" }));
    }
  });

  it("shows a password only on request, and does not reveal its length", async () => {
    await unlocked();
    const page = await openItem(/Router/);
    expect(page.textContent).not.toContain("admin123");
    expect(page.querySelector(".masked")!.textContent).toHaveLength(10);
    await user.click(within(page).getByRole("button", { name: "Show Password" }));
    expect(page.textContent).toContain("admin123");
    await openItem(/NAS/);
    expect(document.body.textContent).not.toContain("admin123");
  });

  it("copies through Rust", async () => {
    const copy_text = vi.fn(async () => {});
    await unlocked({ copy_text });
    const page = await openItem(/Router/);
    await user.click(within(page).getByRole("button", { name: "Copy Password" }));
    expect(copy_text).toHaveBeenCalledWith("admin123");
    expect(await screen.findByText(/cleared in 30 s/)).toBeTruthy();
  });

  it("edits a password and keeps the previous one", async () => {
    await unlocked();
    await openItem(/Router/);
    await user.click(screen.getByRole("button", { name: "Edit" }));
    const field = screen.getByLabelText("Password");
    await user.clear(field);
    await user.type(field, "a-better-one");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("1 previous password")).toBeTruthy();
  });

  it("asks before losing unsaved changes", async () => {
    await unlocked();
    await openItem(/Router/);
    await user.click(screen.getByRole("button", { name: "Edit" }));
    await user.type(screen.getByLabelText("Username"), "x");
    await user.click(screen.getByRole("option", { name: /GitHub/ }));
    await user.click(await screen.findByRole("button", { name: "Keep editing" }));
    expect(screen.getByDisplayValue("adminx")).toBeTruthy();
    await user.click(screen.getByRole("option", { name: /GitHub/ }));
    await user.click(await screen.findByRole("button", { name: "Discard" }));
    expect(await screen.findByRole("heading", { name: "GitHub", level: 1 })).toBeTruthy();
  });

  it("keeps the form open when saving fails", async () => {
    await unlocked({ save_item: async () => { throw new Error("disk"); } });
    await openItem(/Router/);
    await user.click(screen.getByRole("button", { name: "Edit" }));
    await user.type(screen.getByLabelText("Username"), "x");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.getByDisplayValue("adminx")).toBeTruthy();
  });

  it("adds an item in the open folder", async () => {
    const api = await unlocked();
    await user.click(screen.getByRole("button", { name: "Bank" }));
    await user.click(screen.getByRole("button", { name: "New item" }));
    await user.click(screen.getByRole("menuitem", { name: "Login" }));
    await user.type(screen.getByLabelText("Name"), "My bank");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByRole("heading", { name: "My bank", level: 1 });
    const list = await api.list();
    expect(list.find((i) => i.name === "My bank")!.folder_id).toBe(list.find((i) => i.name === "Bank")!.id);
  });

  it("moves to the trash and back", async () => {
    await unlocked();
    await openItem(/Router/);
    await user.click(screen.getByRole("button", { name: "Move to trash" }));
    await waitFor(() => expect(screen.queryByRole("option", { name: /Router/ })).toBeNull());
    await user.click(screen.getByRole("button", { name: "Undo" }));
    expect(await screen.findByRole("option", { name: /Router/ })).toBeTruthy();
  });

  it("finds without accents or case, across words", async () => {
    await unlocked();
    await user.type(screen.getByLabelText("Search"), "ROOT prox");
    expect(screen.getAllByRole("option")).toHaveLength(1);
  });

  it("previews an import before adding anything, and cancels cleanly", async () => {
    const import_cancel = vi.fn(async () => {});
    const api = await unlocked({ import_cancel });
    await user.click(screen.getByRole("button", { name: "Settings" }));
    await user.click(screen.getByRole("button", { name: "Import" }));
    await user.click(screen.getByRole("button", { name: "Choose a file…" }));
    expect(await screen.findByText("1 item found")).toBeTruthy();
    expect((await api.list()).some((i) => i.name === "Imported site")).toBe(false);
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(import_cancel).toHaveBeenCalled();
  });

  it("asks for the master password and a separate one to export", async () => {
    const export_vault = vi.fn(async () => ({ items: 8, skipped: 2 }));
    await unlocked({ export_vault });
    await user.click(screen.getByRole("button", { name: "Settings" }));
    await user.click(screen.getByRole("button", { name: "Back up" }));
    const save = screen.getByRole("button", { name: "Save backup…" });
    await user.type(screen.getByLabelText("Password of the backup"), "twelve letters");
    await user.type(screen.getByLabelText("Type it again"), "twelve letters");
    expect(save).toHaveProperty("disabled", true);
    await user.type(screen.getByLabelText("Master password"), "demo");
    await user.click(save);
    expect(export_vault).toHaveBeenCalledWith("encrypted", "demo", "twelve letters");
    expect((await screen.findByRole("alert")).textContent).toContain("2 damaged items");
  });
});

describe("folders", () => {
  const f = (id: string, folder_id: string | null): Summary =>
    ({ id, name: id, folder_id, type: "folder", subtitle: "", favorite: false, icon: null, uri: null, has_totp: false, updated_ms: 0, conflict: false });
  it("shows every folder once, even with a missing parent or a loop", () => {
    const tree = folderTree([f("a", null), f("b", "a"), f("lost", "gone"), f("x", "y"), f("y", "x"), f("self", "self")]);
    expect(flatten(tree).map((n) => n.folder.id).sort()).toEqual(["a", "b", "lost", "self", "x", "y"]);
    expect([...descendants("a", tree)]).toEqual(["a", "b"]);
  });
  it("does not nest a hostile file without limit", () => {
    const tree = folderTree(Array.from({ length: 5000 }, (_, n) => f(`n${n}`, n ? `n${n - 1}` : null)));
    const all = flatten(tree);
    expect(all).toHaveLength(5000);
    expect(Math.max(...all.map((n) => n.depth))).toBeLessThanOrEqual(64);
  });
  it("matches accents", () => expect(matches({ ...f("Café crème", null) }, "creme cafe")).toBe(true));
});
