import { createContext, useContext } from "react";
import { ApiError, type Api, type Settings } from "./api/types";
import type { Strings } from "./i18n";

export interface Ctx {
  api: Api;
  settings: Settings;
  updateSettings(patch: Partial<Settings>): Promise<void>;
  toast(text: string, action?: { label: string; run: () => void }): void;
  copy(text: string, what: string): Promise<void>;
  /** Shows what went wrong. A locked vault needs no message: the unlock screen appears. */
  fail(e: unknown): void;
}
export const AppContext = createContext<Ctx>(null as unknown as Ctx);
export const useApp = () => useContext(AppContext);

export function errorText(e: unknown, t: Strings): string {
  return t.errors[e instanceof ApiError ? e.code : "internal"];
}
