import type { Api } from "./types";

// The demo (sample data, nothing saved) exists only in `--mode demo` and in
// tests: the branch is removed from the application's build.
export async function loadApi(): Promise<Api> {
  if (import.meta.env.MODE === "demo") return (await import("./demo")).createDemoApi();
  return (await import("./tauri")).api;
}
