import type { Summary } from "./api/types";

export interface FolderNode { folder: Summary; depth: number; children: FolderNode[] }

/** Deepest level shown nested, so that a hostile file cannot exhaust the stack. */
export const MAX_DEPTH = 64;

/** The folder tree, sorted by name. A folder whose parent is missing, in a loop, or too deep is shown at the root. */
export function folderTree(folders: Summary[], locale?: string): FolderNode[] {
  const byId = new Map(folders.map((f) => [f.id, f]));
  const parentOf = (f: Summary): string | null => {
    const seen = new Set([f.id]);
    for (let p = f.folder_id; p; p = byId.get(p)?.folder_id ?? null) {
      if (seen.has(p)) return null;
      seen.add(p);
      if (seen.size > MAX_DEPTH) return null;
    }
    return f.folder_id && byId.has(f.folder_id) ? f.folder_id : null;
  };
  const kids = new Map<string | null, Summary[]>();
  for (const f of folders) {
    const p = parentOf(f);
    const list = kids.get(p);
    if (list) list.push(f); else kids.set(p, [f]);
  }
  const build = (parent: string | null, depth: number): FolderNode[] =>
    (kids.get(parent) ?? []).sort((a, b) => a.name.localeCompare(b.name, locale))
      .map((folder) => ({ folder, depth, children: build(folder.id, depth + 1) }));
  return build(null, 0);
}
export const flatten = (nodes: FolderNode[]): FolderNode[] => nodes.flatMap((n) => [n, ...flatten(n.children)]);

/** The folder and everything below it. */
export function descendants(id: string, nodes: FolderNode[]): Set<string> {
  const node = flatten(nodes).find((n) => n.folder.id === id);
  return new Set(node ? flatten([node]).map((n) => n.folder.id) : [id]);
}

const fold = (s: string) => s.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
/** Every word of the query must appear in the name, the subtitle or the address. Accents and case are ignored. */
export function matches(item: Summary, query: string): boolean {
  const text = fold(`${item.name} ${item.subtitle} ${item.uri ?? ""}`);
  return fold(query).split(/\s+/).every((w) => text.includes(w));
}
