import { smtpFailure } from "./channel-test";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useLayoutEffect, useRef, useState, type CSSProperties } from "react";
import { Button, DataTable, SeverityBadge, StateView, useOverlays, type TableColumn } from "../../design-system";
import { Switch } from "../../design-system/Switch";
import { getLocale, t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { useTimeZone } from "../../shared/time-zone";
import { RulePanel } from "./notifications-rule-panel";
import { catalogLabel, recipientLabel, requestRules, ruleError, ruleName, saveRule, type Catalog, type Directory, type Options, type Rule } from "./notifications-rule-model";

function repeats(options: Options, directory: Directory) {
  const { reminder_hours, escalation } = options;
  return [t("notify.once"), reminder_hours && t("notify.reminder", { n: reminder_hours }),
    escalation && `${t("notify.escalation", { n: escalation.minutes })} → ${recipientLabel(directory, escalation)}`]
    .filter(Boolean).join(" · ");
}

function ruleSmtpFailure(item: Rule) {
  return item.fired_at && item.problem_title && item.smtp_failure_code && item.smtp_failure_at
    ? <div><strong>{t("reports.v2.notifications.deliveries.columns.channel.labels.smtp")} · {smtpFailure(item.smtp_failure_code)}</strong></div>
    : null;
}

function conditions(o: Options) {
  const kinds = [...o.categories.map(key => catalogLabel(key, true)), ...o.kinds.map(key => catalogLabel(key)),
    ...o.subtypes.map(key => catalogLabel(key))];
  return <>
    {o.object_kind === "system_status" && <>{t("notify.failures")} · </>}
    <SeverityBadge severity={o.minimum_severity} label={`≥ ${t(`shell.severity.${o.minimum_severity}`)}`}/>
    {" · "}{kinds.join(", ") || t("notify.allKinds").toLocaleLowerCase()}
    {" · "}{o.domains.join(", ") || t("notify.allDomains").toLocaleLowerCase()}
    {o.objects.length > 0 && " · " + o.objects.join(", ")}
  </>;
}

function useNarrowContainer(limit: number) {
  const ref = useRef<HTMLDivElement>(null);
  const [narrow, setNarrow] = useState(false);
  useLayoutEffect(() => {
    const element = ref.current;
    if (!element || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(([entry]) => setNarrow(entry.contentRect.width < limit));
    observer.observe(element);
    return () => observer.disconnect();
  }, [limit]);
  return [ref, narrow] as const;
}

export function NotificationRules({ onRefresh, onTemplates, ...directory }: Directory & { onTemplates?: (kind: string) => void; onRefresh: () => Promise<void> }) {
  const { timeZone } = useTimeZone();
  const overlays = useOverlays();
  const [page, overlay] = useNarrowContainer(1000);
  const [table, compact] = useNarrowContainer(780);
  const [editing, setEditing] = useState<Rule | "new" | null>(null);
  const [search, setSearch] = useState("");
  const list = useQuery({
    queryKey: ["notification-rules", getLocale()],
    queryFn: ({ signal }) => requestRules<Catalog & { items: Rule[] }>("", undefined, signal),
    retry: false, refetchInterval: 30_000,
  });
  const refresh = async () => { await Promise.all([list.refetch(), onRefresh()]); };
  const toggle = useMutation({
    mutationFn: (item: Rule) => saveRule(item, { ...item.options, enabled: !item.options.enabled }),
    onSuccess: refresh,
  });
  const change = (item: Rule) => {
    if (!item.options.enabled) return toggle.mutate(item);
    overlays.openModal({
      title: t("notify.confirmDisable", { name: ruleName(item) }), body: null,
      footer: <>
        <Button onClick={overlays.closeModal}>{t("notify.cancel")}</Button>
        <Button variant="primary" data-danger="true" onClick={() => { overlays.closeModal(); toggle.mutate(item); }}>{t("notify.confirm")}</Button>
      </>,
    });
  };
  const canEdit = directory.data.can_configure;
  const selected = editing === "new" ? null : editing;
  const columns: TableColumn<Rule>[] = [
    { key: "on", label: t("notify.on"), width: "52px", render: item => <span onClick={event => event.stopPropagation()}>
      <Switch label={`${t("notify.enabled")} · ${ruleName(item)}`} checked={item.options.enabled}
        disabled={!canEdit || toggle.isPending || selected?.id === item.id} onChange={() => change(item)}/>
    </span> },
    { key: "rule", label: t("notify.rule"), minWidth: "130px", render: item =>
      <><strong>{ruleName(item)}</strong>{compact && ruleSmtpFailure(item)}</> },
    { key: "conditions", label: t("notify.conditions"), render: ({ options }) => conditions(options) },
    { key: "who", label: t("notify.who"), minWidth: "120px", render: ({ options }) =>
      options.recipients.map((recipient, index) => <div key={index} className={index ? "sli-ds-muted" : undefined}>
        {recipientLabel(directory, recipient)}</div>) },
    { key: "when", label: t("notify.timing"), minWidth: "96px", render: ({ options }) => <>
      {options.schedule === "always" ? t("notify.always") : t("notify.working") + ", " +
        (options.outside === "digest" ? t("notify.night", { time: options.digest_time }) : t("notify.criticalOnly"))}
      {compact && <div className="sli-ds-muted">{repeats(options, directory)}</div>}
    </> },
  ];
  if (!compact) columns.push(
    { key: "repeats", label: t("notify.repeats"), render: ({ options }) => repeats(options, directory) },
    { key: "last", label: t("notify.lastFired"), minWidth: "150px", render: item => item.fired_at && item.problem_title
      ? <>{ruleSmtpFailure(item)}
        {`${formatDateTime(item.fired_at, timeZone, { withYear: false })} · ${item.problem_title}`}</> : "—" },
  );
  for (const column of columns) {
    if (column.key === "on" || !column.render) continue;
    const renderCell = column.render;
    column.render = item => <div className={item.options.enabled ? undefined : "sli-ds-muted"}>{renderCell(item)}</div>;
  }
  const rules = list.data?.items ?? [];
  const rows = rules.filter(item => ruleName(item).toLocaleLowerCase().includes(search.trim().toLocaleLowerCase()));
  return <div ref={page} className="sli-ds-report__split" data-layout="inline" data-open={!!editing && !overlay || undefined}
    style={{ "--sli-drawer-width": "420px", gridTemplateColumns: editing && !overlay ? "minmax(0, 1fr) 400px" : undefined } as CSSProperties}>
    <div ref={table} style={{ minWidth: 0, "--sli-text-md": "var(--sli-text-sm)", fontSize: "var(--sli-text-sm)" } as CSSProperties}>
      {list.isPending ? <StateView state="loading"/> : list.isError ?
        <div role="alert">{ruleError(list.error, "notify.rulesFailed")} <Button onClick={() => void list.refetch()}>{t("state.retry")}</Button></div> : <>
        {(rules.length >= 20 || search) && <div className="sli-ds-field"><input type="search" aria-label={t("notify.name")}
          placeholder={t("filters.search")} value={search} onChange={event => setSearch(event.target.value)}/></div>}
        {rows.length ? <DataTable columns={columns} rows={rows} caption={t("notify.rules")} rowKey={item => item.id}
          onRowClick={item => { if (item.id !== selected?.id) setEditing(item); }} selectedKey={selected?.id} showEmptyColumns showFooter={false} wrapCells/>
          : <p role="status">{t(search ? "filters.no_matches" : "notify.emptyRules")}</p>}
        <div style={{ marginBlock: "var(--sli-space-2)" }}>
          <Button disabled={!canEdit || editing === "new"} onClick={() => setEditing("new")}>{t("notify.addRule")}</Button>
        </div>
        <div className="sli-ds-muted">{t("notify.unmatched")}</div>
        {toggle.isError && <div role="alert">{ruleError(toggle.error)}</div>}
      </>}
    </div>
    {editing && list.isSuccess && <RulePanel key={selected?.id ?? "new"} item={selected} directory={directory}
      catalog={list.data} onTemplates={onTemplates} inline={!overlay} onClose={() => setEditing(null)}
      onConflictRefresh={() => void refresh()} onSave={async () => { setEditing(null); await refresh(); }}/>}
  </div>;
}
