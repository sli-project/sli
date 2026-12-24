import { expect, it } from "vitest";
import { sortWinningLinks, type LinkRow } from "./GpoPolicyTables";

it("places the winning GPO link on top using server-format anchor-to-target paths", () => {
  // Server GpoEffectiveAccess.cs writes paths from link anchor down to the target OU:
  // domain link -> "example.test → Parent → OU" (3 segments, outermost)
  // parent OU link -> "Parent → OU" (2 segments, closer)
  // direct link -> "OU" (1 segment, closest)
  const rows: LinkRow[] = [
    { id: "disabled", scope_name: "OU", path: "OU", enabled: false, enforced: true, order: 1 },
    { id: "blocked", scope_name: "OU", path: "example.test → Parent → OU", inherited: true, inheritance_blocked: true, enforced: false, order: 1 },
    { id: "domain-inh", scope_name: "OU", path: "example.test → Parent → OU", inherited: true, enabled: true, enforced: false, order: 1 },
    { id: "parent-inh", scope_name: "OU", path: "Parent → OU", inherited: true, enabled: true, enforced: false, order: 1 },
    { id: "direct-2", scope_name: "OU", path: "OU", inherited: false, enabled: true, enforced: false, order: 2 },
    { id: "direct-1", scope_name: "OU", path: "OU", inherited: false, enabled: true, enforced: false, order: 1 },
    { id: "enforced-parent", scope_name: "OU", path: "Parent → OU", inherited: true, enabled: true, enforced: true, order: 1 },
    { id: "enforced-dom", scope_name: "OU", path: "example.test → Parent → OU", inherited: true, enabled: true, enforced: true, order: 2 },
  ];
  expect(sortWinningLinks(rows).map((r) => r.id)).toEqual([
    "enforced-dom",
    "enforced-parent",
    "direct-1",
    "direct-2",
    "parent-inh",
    "domain-inh",
    "disabled",
    "blocked",
  ]);
});
