import type { TableView, TableViewPatch } from "../src/api/client";

export function createTableViewFixture() {
  const views = new Map<string, TableView>();

  return (pathname: string, method: string, readPatch: () => TableViewPatch) => {
    if (!/^\/api\/v1\/table-views\/[A-Za-z0-9_][A-Za-z0-9_.-]{0,159}$/.test(pathname)) return;

    const current = views.get(pathname) ?? {};
    if (method === "GET") return { item: current };
    if (method !== "POST") return;

    const patch = readPatch();
    if ("reset" in patch) {
      views.delete(pathname);
      return { item: {} };
    }

    const item = { ...current, ...patch };
    if (patch.columns) item.columns = { ...current.columns, ...patch.columns };
    views.set(pathname, item);
    return { item };
  };
}
