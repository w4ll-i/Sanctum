import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { ApiError, type Api, type ErrorCode } from "./types";

async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(command, args);
  } catch (e) {
    const err = e as { code?: ErrorCode; message?: string };
    throw new ApiError(err?.code ?? "internal", err?.message ?? "unexpected error");
  }
}

function on<T>(event: string, handler: (payload: T) => void): () => void {
  const stop = listen<T>(event, (e) => handler(e.payload));
  return () => void stop.then((f) => f());
}

export const api: Api = {
  status: () => call("status"),
  create_vault: (password) => call("create_vault", { password }),
  unlock: (password) => call("unlock", { password }),
  lock: () => call("lock"),
  change_password: (password, new_password) => call("change_password", { password, new_password }),
  create_recovery_key: (password) => call("create_recovery_key", { password }),
  has_recovery_key: () => call("has_recovery_key"),
  recover: (recovery_code, new_password) => call("recover", { recovery_code, new_password }),
  list: () => call("list"),
  get_item: (id) => call("get_item", { id }),
  save_item: (item) => call("save_item", { item }),
  set_favorite: (id, favorite) => call("set_favorite", { id, favorite }),
  move_items: (ids, folder_id) => call("move_items", { ids, folder_id }),
  delete_item: (id) => call("delete_item", { id }),
  list_trash: () => call("list_trash"),
  restore_item: (id) => call("restore_item", { id }),
  empty_trash: () => call("empty_trash"),
  totp_code: (id) => call("totp_code", { id }),
  generate_password: (options) => call("generate_password", { options }),
  generate_passphrase: (options) => call("generate_passphrase", { options }),
  score_password: (password) => call("score_password", { password }),
  health: () => call("health"),
  check_breaches: () => call("check_breaches"),
  import_open: (format, password) => call("import_open", { format, password }),
  import_commit: () => call("import_commit"),
  import_cancel: () => call("import_cancel"),
  export_vault: (mode, password, export_password) => call("export_vault", { mode, password, export_password }),
  copy_text: (text) => call("copy_text", { text }),
  get_settings: () => call("get_settings"),
  set_settings: (settings) => call("set_settings", { settings }),
  activity: () => call("activity"),
  open_uri: (uri) => call("open_uri", { uri }),
  unsaved: (unsaved) => call("unsaved", { unsaved }),
  quit: () => call("quit"),
  on_quit_requested: (handler) => on("quit-requested", handler),
  on_locked: (handler) => on("locked", handler),
  on_breach_progress: (handler) => on("breach-progress", handler),
};
