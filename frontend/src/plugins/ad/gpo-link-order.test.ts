import { expect, it } from "vitest";
import { computeGroupLinkOrders, sortWinningLinks, type LinkRow } from "./GpoPolicyTables";

it("places the winning GPO link on top using server-format anchor-to-target paths", () => {
  // Server GpoEffectiveAccess.cs writes paths from link anchor down to the target OU:
  // domain link -> "example.test → Parent → OU" (3 segments, outermost)
  // parent OU link -> "Parent → OU" (2 segments, closer)
  // direct link -> "OU" (1 segment, closest)
  const rows: LinkRow[] = [
    { id: "disabled", scope_name: "OU", path: "OU", enabled: false, enforced: true, order: 1 },
    { id: "blocked", scope_name: "OU", path: "example.test → Parent → OU", inherited: true, inheritance_blocked: true, enforced: false, order: 1 },
    { id: "all-disabled-enf", scope_name: "OU", path: "example.test → Parent → OU", inherited: true, enabled: true, enforced: true, gpo_status: "AllSettingsDisabled", order: 1 },
    { id: "domain-inh", scope_name: "OU", path: "example.test → Parent → OU", inherited: true, enabled: true, enforced: false, order: 1 },
    { id: "parent-inh", scope_name: "OU", path: "Parent → OU", inherited: true, enabled: true, enforced: false, gpo_status: "ComputerSettingsDisabled", order: 1 },
    { id: "direct-2", scope_name: "OU", path: "OU", inherited: false, enabled: true, enforced: false, gpo_status: "UserSettingsDisabled", order: 2 },
    { id: "direct-1", scope_name: "OU", path: "OU", inherited: false, enabled: true, enforced: false, order: 1 },
    { id: "enforced-parent", scope_name: "OU", path: "Parent → OU", inherited: true, enabled: true, enforced: true, order: 1 },
    { id: "enforced-dom", scope_name: "OU", path: "example.test → Parent → OU", inherited: true, enabled: true, enforced: true, order: 2 },
  ];
  expect(sortWinningLinks(rows).map((r) => r.id)).toEqual([
    "enforced-dom",
    "enforced-parent",
    "direct-2",
    "direct-1",
    "parent-inh",
    "domain-inh",
    "disabled",
    "blocked",
    "all-disabled-enf",
  ]);
});

it("places higher order first for enforced links of the same parent", () => {
  const rows: LinkRow[] = [
    { id: "enforced-1", scope_name: "OU", path: "Parent → OU", inherited: true, enabled: true, enforced: true, order: 1 },
    { id: "enforced-2", scope_name: "OU", path: "Parent → OU", inherited: true, enabled: true, enforced: true, order: 2 },
  ];
  expect(sortWinningLinks(rows).map((r) => r.id)).toEqual(["enforced-2", "enforced-1"]);
});

it("places a link without order after a link with order 1", () => {
  const rows: LinkRow[] = [
    { id: "no-order", scope_name: "OU", path: "OU", inherited: false, enabled: true, enforced: false },
    { id: "order-1", scope_name: "OU", path: "OU", inherited: false, enabled: true, enforced: false, order: 1 },
  ];
  expect(sortWinningLinks(rows).map((r) => r.id)).toEqual(["order-1", "no-order"]);
});

it("assigns sequential winning order per OU group and returns null for inactive, truncated, or unknown groups", () => {
  const rows: LinkRow[] = [
    { id: "all-disabled", scope_name: "OU", path: "OU", inherited: false, enabled: true, enforced: true, gpo_status: "AllSettingsDisabled", order: 1 },
    { id: "disabled", scope_name: "OU", path: "OU", inherited: false, enabled: false, order: 2 },
    { id: "comp-only", scope_name: "OU", path: "OU", inherited: false, enabled: true, gpo_status: "UserSettingsDisabled", order: 1 },
    { id: "direct-2", scope_name: "OU", path: "OU", inherited: false, enabled: true, order: 2 },
    { id: "user-only", scope_name: "OU", path: "Parent → OU", inherited: true, enabled: true, gpo_status: "ComputerSettingsDisabled", order: 1 },
    { id: "no-status", scope_name: "OU", path: "example.test → Parent → OU", inherited: true, enabled: true, order: 1 },
  ];
  const ranks = computeGroupLinkOrders(rows, false);
  expect(Object.fromEntries(ranks)).toEqual({
    "direct-2": 1,
    "comp-only": 2,
    "user-only": 3,
    "no-status": 4,
    "all-disabled": null,
    disabled: null,
  });

  // Truncated group -> all null
  const truncatedRanks = computeGroupLinkOrders(rows, true);
  expect([...truncatedRanks.values()].every((v) => v === null)).toBe(true);

  // Any row with outcome === "unknown" -> all null
  const unknownRanks = computeGroupLinkOrders([...rows, { id: "unk", scope_name: "OU", path: "OU", outcome: "unknown" }], false);
  expect([...unknownRanks.values()].every((v) => v === null)).toBe(true);
});

it("matches Windows winning order for domain 1..6 and Domain Controllers 1..2 gPLink samples", () => {
  const domainRows: LinkRow[] = ["Updates", "Firewall", "Lock", "Audit", "Password", "Default"].map((name, index) => ({
    id: name, gpo_name: name, scope_name: "example.test", scope_type: "domain", path: "example.test",
    inherited: false, enabled: true, enforced: false, order: index + 1,
  }));
  expect(sortWinningLinks(domainRows).map((r) => r.id)).toEqual(["Default", "Password", "Audit", "Lock", "Firewall", "Updates"]);
  expect(Object.fromEntries(computeGroupLinkOrders(domainRows, false))).toEqual({
    Default: 1, Password: 2, Audit: 3, Lock: 4, Firewall: 5, Updates: 6,
  });

  const dcRows: LinkRow[] = ["DefaultControllers", "ControllerAudit"].map((name, index) => ({
    id: name, gpo_name: name, scope_name: "Domain Controllers", scope_type: "ou", path: "Domain Controllers",
    inherited: false, enabled: true, enforced: false, order: index + 1,
  }));
  expect(sortWinningLinks(dcRows).map((r) => r.id)).toEqual(["ControllerAudit", "DefaultControllers"]);
  expect(Object.fromEntries(computeGroupLinkOrders(dcRows, false))).toEqual({
    ControllerAudit: 1, DefaultControllers: 2,
  });
});
