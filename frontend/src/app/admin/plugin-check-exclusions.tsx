import { useEffect, useState } from "react";
import { useQueries, useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import { Button, useOverlays } from "../../design-system";
import { SearchMultiSelect, type SearchOption } from "../../design-system/SearchMultiSelect";
import { t } from "../../i18n";
import { selectedDomain } from "../domain-navigation";

type Account = string | { sid: string };
const sidOf = (account: Account) => typeof account === "string" ? account : account.sid;
const visibleLimit = 20;

async function directoryAccounts(q: string, domain: string | null, signal: AbortSignal): Promise<SearchOption[]> {
  const params = new URLSearchParams({ tab: "all", q, limit: "50" });
  if (domain) params.set("domain", domain);
  const result = await api.reportV2Data("ad.users.v2", params, signal);
  return result.items.flatMap(row => {
    if (typeof row.sid !== "string" || !/^S-1-5-21-(?:\d+-){3}\d+$/.test(row.sid)) return [];
    const name = String(row.account_display_name || row.display_name || "").slice(0, 256);
    const login = typeof row.sam === "string" ? row.sam.slice(0, 256) : "";
    const label = name && login && name !== login ? `${name} (${login})` : name || login;
    return label ? [{ value: row.sid, label }] : [];
  });
}

export function PluginCheckExclusions({ label, value, disabled, fileAudit, maxItems, onChange }: {
  label: string; value: Account[]; disabled: boolean; fileAudit: boolean; maxItems: number;
  onChange: (value: Account[]) => void;
}) {
  const { openModal, closeModal } = useOverlays();
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState("");
  const [needle, setNeedle] = useState("");
  const [picked, setPicked] = useState<Record<string, string>>({});
  const selected = value.map(sidOf);
  const visible = selected.slice(0, visibleLimit);
  const domain = selectedDomain(location.search);
  useEffect(() => {
    const timer = setTimeout(() => setNeedle(search.trim().slice(0, 128)), 200);
    return () => clearTimeout(timer);
  }, [search]);

  const directory = useQuery({
    queryKey: ["plugin-check-directory", domain, needle], enabled: open && !disabled && needle.length >= 2,
    queryFn: ({ signal }) => directoryAccounts(needle, domain, signal), retry: false,
  });
  const saved = useQueries({ queries: visible.map(sid => ({
    queryKey: ["plugin-check-directory", null, sid], enabled: !fileAudit && !picked[sid], retry: false, staleTime: 60_000,
    queryFn: ({ signal }: { signal: AbortSignal }) => directoryAccounts(sid, null, signal),
  })) });
  const file = useQuery({
    queryKey: ["file-audit", "accounts", open ? needle : "", visible],
    enabled: fileAudit && (visible.length > 0 || (open && !disabled && needle.length >= 2)),
    queryFn: () => api.fileAuditAccounts(open ? needle : "", visible), retry: false, staleTime: 60_000,
  });
  const labels = new Map(Object.entries(picked));
  for (const query of saved) for (const account of query.data ?? []) labels.set(account.value, account.label);
  for (const account of file.data?.items ?? []) labels.set(account.sid, account.name);
  for (const account of directory.data ?? []) labels.set(account.value, account.label);
  const failed = file.isError || saved.some(query => query.isError) || (open && directory.isError && !fileAudit);

  return <div className="sli-ds-form__exclusions">
    <div className="sli-ds-form__actions">
      <span>{label}</span>
      {visible.map(sid => {
        const name = labels.get(sid) ?? t("file-audit.settings.unknownAccount");
        return <Button className="sli-ds-chip" key={sid} disabled={disabled}
          aria-label={t("filters.remove", { label: name })} onClick={() => {
            openModal({
              title: t("studio.def.remove"),
              body: <p>{t("platformSettings.service_exceptions.confirm", { name })}</p>,
              footer: <>
                <Button onClick={closeModal}>{t("agents.cancel")}</Button>
                <Button variant="primary" data-danger onClick={() => { closeModal(); onChange(value.filter(account => sidOf(account) !== sid)); }}>{t("studio.def.remove")}</Button>
              </>,
            });
          }}>{name}<span aria-hidden="true">×</span></Button>;
      })}
      {selected.length > visibleLimit ? <span>{t("pluginPage.checks.more", { count: selected.length - visibleLimit })}</span> : null}
      <Button aria-expanded={open && !disabled} disabled={disabled || selected.length >= maxItems}
        onClick={() => { setOpen(!open); setSearch(""); setNeedle(""); }}>{t("pluginPage.checks.addAccount")}</Button>
      {selected.length >= maxItems ? <span className="sli-ds-muted">{t("pluginPage.checks.limitReached", { max: maxItems })}</span> : null}
    </div>
    {open && !disabled && selected.length < maxItems ? <SearchMultiSelect label={t("pluginPage.checks.searchAccounts")}
      values={selected} showSelections={false}
      emptyMessage={needle.length < 2 ? t("pluginPage.checks.typeToSearch") : (directory.isFetching || file.isFetching) ? t("state.loading") : t("filters.no_matches")}
      options={[...labels].map(([value, label]) => ({ value, label }))}
      onSearchChange={setSearch} onChange={next => {
        const sid = next.at(-1);
        if (!sid || selected.includes(sid)) return;
        setPicked(current => ({ ...current, [sid]: labels.get(sid)! }));
        onChange([...value, sid]);
        setOpen(false);
        setSearch("");
        setNeedle("");
      }}/> : null}
    {failed ? <p role="alert">{t("platformSettings.service_exceptions.loadFailed")}</p> : null}
  </div>;
}
