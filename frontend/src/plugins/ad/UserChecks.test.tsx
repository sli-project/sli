// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { localeRuntime, setLocale } from "../../i18n";
import { ru } from "../../i18n/ru";
import { en } from "../../i18n/en";
import type { ReportColumnDto } from "../../api/report-v2-types";
import { DataTable } from "../../design-system";
import { userTableColumns } from "./UserChecks";

beforeEach(() => { vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined); setLocale("ru"); });
afterEach(() => { cleanup(); setLocale("ru"); vi.restoreAllMocks(); });

it("keeps identical nonempty user workspace keys in Russian and English", () => {
  const keys = (catalog: Record<string, string>) => Object.keys(catalog).filter((key) => key.startsWith("reports.ad.users.") || key.startsWith("reports.v2.ad.users.v2.params.account_state.")).sort();
  expect(keys(ru)).toEqual(keys(en));
  for (const key of keys(en)) expect(en[key as keyof typeof en]).not.toMatch(/[А-Яа-яЁё]/);
});

it("links to the account and opens its privilege paths from the corresponding cells", () => {
  const columns: ReportColumnDto[] = [
    { key: "name", path: "display_name", label: "Account", kind: "text", link: "/app/entities/{entity_id}" },
    { key: "state", path: "enabled", label: "Enabled", kind: "boolean" },
    { key: "ou", path: "ou", label: "OU", kind: "text" },
    { key: "privilege_basis", path: "privilege_basis", label: "Privileges", kind: "list" },
  ];
  const select = vi.fn();
  const row = { id: 1, entity_id: 7, sam: "synthetic-account", display_name: "Synthetic Account", nested_privilege_groups: ["Synthetic Admins"] };
  render(<DataTable caption="Accounts" columns={userTableColumns(columns, select)} rows={[row]} rowKey={(item) => String(item.id)}/>);
  const account = screen.getByRole("link", { name: "synthetic-account" });
  expect(new URL(account.getAttribute("href")!, window.location.origin).pathname).toBe("/app/entities/7");
  fireEvent.click(screen.getByRole("button", { name: "Synthetic Admins" }));
  expect(select).toHaveBeenLastCalledWith(row, "rights");
});
