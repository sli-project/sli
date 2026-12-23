import { expect, it } from "vitest";
import { sortWinningLinks, type LinkRow } from "./GpoPolicyTables";

it("places the winning GPO link on top using Windows precedence", () => {
  const rows: LinkRow[] = [
    { id: "disabled", scope_name: "OU", path: "example.test → OU", enabled: false, enforced: true, order: 1 },
    { id: "blocked", scope_name: "OU", path: "example.test → Parent → OU", inherited: true, inheritance_blocked: true, enforced: false, order: 1 },
    { id: "parent-inh", scope_name: "OU", path: "example.test → Parent", inherited: true, enabled: true, enforced: false, order: 1 },
    { id: "direct-2", scope_name: "OU", path: "example.test → Parent → OU", inherited: false, enabled: true, enforced: false, order: 2 },
    { id: "direct-1", scope_name: "OU", path: "example.test → Parent → OU", inherited: false, enabled: true, enforced: false, order: 1 },
    { id: "enforced-ou", scope_name: "OU", path: "example.test → Parent", inherited: true, enabled: true, enforced: true, order: 1 },
    { id: "enforced-dom", scope_name: "OU", path: "example.test", inherited: true, enabled: true, enforced: true, order: 2 },
  ];
  expect(sortWinningLinks(rows).map((r) => r.id)).toEqual([
    "enforced-dom",
    "enforced-ou",
    "direct-1",
    "direct-2",
    "parent-inh",
    "disabled",
    "blocked",
  ]);
});
