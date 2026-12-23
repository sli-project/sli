import { useState, type ComponentProps, type MouseEvent } from "react";
import { Button, DataTable, DetailDrawer, FactList, SeverityBadge, type TableColumn } from "../../design-system";
import { plural, t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { formatNumber } from "../../shared/format";
import { hardwareChangeLabel, hardwareChangeValues, type HardwareChange } from "./hardware-model";
import { localHref, patchedSearch, resetEvents, shortPath, sourceText, STATION_SEVERITIES, type ActivityInterval, type ActivityTab,
  type StationActivity, type StationDevice, type StationLogon, type StationProgram, type StationSeverity } from "./model";

type ChangeSearch = (patch: Record<string, string | null>) => void;
export type ActivityPaging = Pick<ComponentProps<typeof DataTable>, "total" | "pagination" | "pageSize">;
type HardwareFact = ActivityInterval & { id: string; severity: StationSeverity; title: string; object: string; count: number; changes: HardwareChange[] };

export function notableHardware(changes: HardwareChange[]): HardwareFact[] {
  const grouped = new Map<string, HardwareFact>();
  for (const change of changes) {
    if (change.severity !== "medium" && change.severity !== "low") continue;
    const id = JSON.stringify([change.section, change.component_id, change.field, change.kind, change.severity]);
    const previous = grouped.get(id);
    if (!previous) grouped.set(id, { id, title: hardwareChangeLabel(change), severity: change.severity, first: change.time, last: change.time,
      count: 1, changes: [change], object: [change.component, change.field ? hardwareChangeValues(change) : null].filter(Boolean).join(" · ") });
    else {
      previous.count++;
      previous.changes.push(change);
      if (Date.parse(change.time) < Date.parse(previous.first)) previous.first = change.time;
      if (Date.parse(change.time) > Date.parse(previous.last)) previous.last = change.time;
    }
  }
  return [...grouped.values()];
}

export function followStationLink(event: MouseEvent<HTMLAnchorElement>, update: () => void) {
  if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  update();
}

const deviceClasses = {
  audioendpoint: "audio", media: "audio", bluetooth: "bluetooth", diskdrive: "storage", usbstor: "storage",
  keyboard: "keyboard", mouse: "mouse", hidclass: "input", net: "network", network: "network", monitor: "monitor", display: "display",
  usb: "usb", usbdevice: "usb", printer: "printer", printqueue: "printer", camera: "camera",
} as const;

export function deviceClassLabel(value: string | null) {
  const key = value?.toLowerCase();
  return key && Object.hasOwn(deviceClasses, key)
    ? t(`workstations.activity.device_${deviceClasses[key as keyof typeof deviceClasses]}`) : value ?? "—";
}
const logonTypes = ["2", "3", "4", "5", "7", "8", "9", "10", "11", "12", "13"] as const;
export function stationLogonTypeLabel(value: string | null) {
  const type = logonTypes.find(code => code === value);
  if (type === "8" || type === "10") return t(`workstations.workspace.logon_type_${type}`);
  return type ? t(`reports.v2.events.journal.logon_type.${type}`) : null;
}

export function EventResult({ value, reason }: { value: string | null; reason?: string | null }) {
  return value === "success" || value === "failure" ? <span className="sli-ds-result" data-result={value}>
    {value === "failure" && reason ? t("workstations.workspace.failure_reason", { reason })
      : t(`reports.v2.events.journal.result.${value}`)}</span> : <>—</>;
}
const labelledCount = (count: number, kind: "observations" | "failed") => {
  const form = plural(count, { one: "one", few: "few", many: "many", other: "many" }) as "one" | "few" | "many";
  return t(`workstations.activity.${kind}_${form}`, { count: formatNumber(count) });
};

export function ActivityTable({ tab, activity, hardware = [], search, timeZone, stationName, update, paging }: {
  tab: ActivityTab; activity: StationActivity | null | undefined; hardware?: HardwareFact[]; search: URLSearchParams;
  timeZone: string; stationName: string; update: ChangeSearch; paging?: ActivityPaging;
}) {
  const [expanded, setExpanded] = useState<string | null>(null);
  const [selectedProgram, setSelectedProgram] = useState<string | null>(null);
  const caption = t(`workstations.activity.${tab}`);
  const emptyContent = t(`workstations.activity.${tab}_empty`);
  const time = (value: string) => formatDateTime(value, timeZone, { seconds: true });
  const interval: TableColumn<ActivityInterval>[] = [
    { key: "first", label: t("workstations.activity.first"), render: row => time(row.first), minWidth: "10rem" },
    { key: "last", label: t("workstations.activity.last"), render: row => time(row.last), minWidth: "10rem" },
  ];
  const common = { caption, compact: true, density: "compact" as const, localPagination: !paging, emptyContent, ...paging };
  switch (tab) {
    case "important": {
      const facts = (activity?.notable ?? []).map(row => {
        const executable = row.fact === "writable_program" || row.fact === "new_program" || row.fact === "appdata_programs";
        const paths = (row.programs ?? (executable && row.object ? [row.object] : [])).flatMap(value => sourceText(value) ?? []);
        const grouped = row.fact === "new_program" && paths.length > 1;
        const title = grouped ? t("workstations.activity.new_programs", { count: formatNumber(row.count) }) : t(`workstations.activity.fact_${row.fact}`);
        return { ...row, id: row.key ?? JSON.stringify([row.fact, row.object, row.first, row.last]), title,
          name: !grouped && executable && paths.length ? `${shortPath(paths[0])}${paths.length > 1 ? ` +${formatNumber(paths.length - 1)}` : ""}` : sourceText(row.object),
          action: row.fact, paths, changes: [] as HardwareChange[] };
      });
      const rows = [...facts, ...hardware.map(row => ({ ...row, name: row.object, action: "hardware" as const, paths: [] as string[] }))].sort((a, b) => STATION_SEVERITIES.indexOf(a.severity) - STATION_SEVERITIES.indexOf(b.severity)
        || Date.parse(b.last) - Date.parse(a.last));
      const selected = rows.find(row => row.id === expanded);
      const logon = (row: (typeof rows)[number]) => "logon" in row ? row.logon : null;
      const logonSource = (row: (typeof rows)[number]) => logon(row)?.source_local
        ? t("workstations.workspace.source_local") : sourceText(logon(row)?.source);
      const selectedLogon = selected ? logon(selected) : null;
      const action = selected?.action === "service_installed"
        ? selected.name && t("workstations.activity.action_service_installed", { service: selected.name, time: time(selected.last) })
        : selected && selected.action !== "local_account_enabled" && selected.action !== "local_account_disabled"
          && selected.action !== "local_account_deleted" && selected.action !== "local_account_renamed"
          && t(`workstations.activity.action_${selected.action}`);
      const toggle = (id: string) => setExpanded(current => current === id ? null : id);
      const expand = (id: string, label: string) => <Button variant="ghost" aria-expanded={expanded === id}
        onClick={event => { event.stopPropagation(); toggle(id); }}>{label}</Button>;
      const logonColumns: TableColumn<(typeof rows)[number]>[] = rows.some(row => logon(row)) ? [
        { key: "account", label: t("workstations.workspace.account"), width: "16%",
          render: row => logon(row) && row.name ? expand(row.id, row.name) : "—" },
        { key: "source", label: t("workstations.workspace.source"), value: row => logonSource(row) ?? "—" },
        { key: "logon_type", label: t("workstations.workspace.logon_type"), width: "11%",
          value: row => stationLogonTypeLabel(logon(row)?.logon_type ?? null) ?? "—" },
        { key: "result", label: t("workstations.workspace.result"), width: "16%", render: row =>
          <EventResult value={logon(row)?.result ?? null} reason={sourceText(logon(row)?.failure_reason)}/> },
      ] : [];
      return <div className={selected ? "sli-ds-report__side" : undefined} data-size={selected ? "standard" : undefined}>
        <div className="sli-ds-report__list"><DataTable {...common} rows={rows} rowKey={row => row.id}
          selectedKey={expanded} onRowClick={row => toggle(row.id)} columns={[
        { key: "importance", label: t("workstations.activity.importance"), width: logonColumns.length ? "8%" : "11%",
          render: row => <SeverityBadge severity={row.severity}/> },
        { key: "fact", label: t("workstations.activity.fact"), width: logonColumns.length ? "16%" : undefined,
          render: row => row.name ? row.title : expand(row.id, row.title) },
        ...(rows.some(row => !logon(row)) ? [{ key: "object", label: t("workstations.activity.object"),
          render: (row: (typeof rows)[number]) => !logon(row) && row.name ? expand(row.id, row.name) : null }] : []),
        ...logonColumns,
        ...interval,
        { key: "count", label: t("workstations.workspace.observations"), width: "10%", align: "end",
          render: row => labelledCount(row.count, "observations") },
      ]}/></div>
        {selected ? <DetailDrawer open inline inlineDialog title={selected.title} subtitle={selected.name}
          onClose={() => setExpanded(null)}>
          <FactList facts={[
            ...("initiator" in selected && selected.initiator ? [{ label: t("workstations.workspace.initiator"), value: selected.initiator }] : []),
            ...(selectedLogon ? [
              { label: t("workstations.workspace.source"), value: logonSource(selected) ?? "—" },
              { label: t("workstations.workspace.logon_type"), value: stationLogonTypeLabel(selectedLogon.logon_type ?? null) ?? "—" },
              { label: t("workstations.workspace.result"), value: <EventResult value={selectedLogon.result} reason={sourceText(selectedLogon.failure_reason)}/> },
            ] : []),
            ...(selected.paths.length ? [{ label: t("workstations.activity.paths"), value:
              <ul>{[...new Set(selected.paths)].map(path => <li key={path} className="sli-workstations__path">{path}</li>)}</ul> }] : []),
            ...(selected.changes.length ? [{ label: t("workstations.hardware.history"), value:
              <ul>{selected.changes.map(change => <li key={change.id}>{time(change.time)} · {hardwareChangeValues(change)}</li>)}</ul> }] : []),
            ...(action ? [{ label: t("workstations.activity.action"), value: action }] : []),
          ]}/>
        </DetailDrawer> : null}</div>;
    }
    case "programs": {
      const programs = activity?.programs ?? [];
      const selected = programs.find(row => row.name === selectedProgram);
      const paths = selected?.paths?.length ? selected.paths : selected ? [selected.path] : [];
      const patch = { ...resetEvents, station_tab: "events", view: "all",
        program: selected ? paths.length > 1 ? selected.name : selected.path : null, failed_logons: null };
      const programImportance: TableColumn<StationProgram>[] = activity?.programs.some(row => row.severity) ? [
        { key: "importance", label: t("workstations.activity.importance"), width: "8rem",
          render: row => row.severity ? <SeverityBadge severity={row.severity}/> : null },
      ] : [];
      return <div className={selected ? "sli-ds-report__side" : undefined} data-size={selected ? "standard" : undefined}>
        <div className="sli-ds-report__list"><DataTable<StationProgram> {...common} preferenceKey="workstations.station-programs" rows={programs} rowKey={row => row.name}
          onRowClick={row => setSelectedProgram(row.name)} selectedKey={selectedProgram} columns={[
        ...programImportance,
        { key: "name", label: t("workstations.activity.program"), width: "16rem", render: row =>
          <Button variant="ghost" onClick={() => setSelectedProgram(row.name)}>{sourceText(row.name)}</Button> },
        { key: "path", label: t("workstations.workspace.process_path"), value: row => shortPath(sourceText(row.path) ?? ""),
          width: "24%", hiddenByDefault: true },
        ...interval.map(column => ({ ...column, width: "12rem" })),
        { key: "starts", label: t("workstations.activity.starts"), kind: "number", width: "7rem", value: row => row.count },
        { key: "users", label: t("workstations.activity.users"), wrap: true, value: row => sourceText(row.users.join(", ")) },
      ]}/></div>
        {selected ? <DetailDrawer open inline inlineDialog title={sourceText(selected.name) ?? t("workstations.activity.program")} onClose={() => setSelectedProgram(null)}
          footer={<a className="sli-ds-button" href={localHref(patchedSearch(search, patch))}
            onClick={event => followStationLink(event, () => update(patch))}>{t("workstations.workspace.events")}</a>}>
          <FactList facts={[
            { label: t("workstations.activity.first"), value: time(selected.first) },
            { label: t("workstations.activity.last"), value: time(selected.last) },
            { label: t("workstations.activity.computers"), value: stationName },
            { label: t("workstations.activity.starts"), value: formatNumber(selected.count) },
            { label: t("workstations.activity.paths"), value: <ul>{paths.map(path =>
              <li key={path} className="sli-workstations__path">{sourceText(path)}</li>)}</ul> },
          ]}/>
        </DetailDrawer> : null}</div>;
    }
    case "logons":
      return <DataTable<StationLogon> {...common} rows={activity?.logons ?? []} rowKey={row => JSON.stringify([row.account, row.type])} columns={[
        { key: "account", label: t("workstations.workspace.account"), value: row => {
          const name = sourceText(row.account);
          return name && !/^S-1-(?:\d+-)*\d+$/i.test(name.trim()) ? name : "—";
        } },
        { key: "type", label: t("workstations.workspace.logon_type"), value: row => {
          const type = logonTypes.find(code => code === row.type);
          return type ? t(`reports.v2.events.journal.logon_type.${type}`) : t("workstations.activity.unknown_type");
        } },
        { key: "first", label: t("workstations.activity.first"), render: row => row.first ? time(row.first) : "—" },
        { key: "last", label: t("workstations.activity.last"), render: row => time(row.last) },
        { key: "count", label: t("workstations.workspace.observations"), kind: "number", value: row => row.count },
        { key: "failures", label: t("workstations.activity.failures"), kind: "number", render: row => {
          if (!row.failure_key) return row.failures ? labelledCount(row.failures, "failed") : null;
          const patch = { ...resetEvents, station_tab: "events", view: "authentication", program: null, failed_logons: row.failure_key };
          return <a className="sli-ds-table__link" href={localHref(patchedSearch(search, patch))}
            onClick={event => followStationLink(event, () => update(patch))}>{labelledCount(row.failures, "failed")}</a>;
        } },
        { key: "source", label: t("workstations.activity.logon_source"), value: row => sourceText(row.sources?.join(", ")) },
      ]}/>;
    case "devices": {
      const devices = activity?.devices ?? [];
      const importance: TableColumn<StationDevice>[] = devices.some(row => row.severity) ? [
        { key: "importance", label: t("workstations.activity.importance"),
          render: row => row.severity ? <SeverityBadge severity={row.severity}/> : null },
      ] : [];
      return <DataTable<StationDevice> {...common} rows={devices} rowKey={row => JSON.stringify([row.class, row.name, row.first, row.last])} columns={[
        ...importance,
        { key: "class", label: t("workstations.workspace.device_class"), value: row => deviceClassLabel(row.class) },
        { key: "name", label: t("workstations.workspace.device_name"), value: row => {
          const name = sourceText(row.name) ?? t("workstations.activity.unknown_device");
          return row.device_count && row.device_count > 1 ? `${name} ×${formatNumber(row.device_count)}` : name;
        } },
        ...interval,
        { key: "count", label: t("workstations.workspace.observations"), kind: "number", value: row => row.count },
      ]}/>;
    }
  }
}
