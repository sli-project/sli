import { useState, type MouseEvent } from "react";
import { Button, DataTable, DetailDrawer, FactList, SeverityBadge, type TableColumn } from "../../design-system";
import { plural, t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { formatNumber } from "../../shared/format";
import { hardwareChangeLabel, hardwareChangeValues, type HardwareChange } from "./hardware-model";
import { localHref, patchedSearch, resetEvents, shortPath, sourceText, STATION_SEVERITIES, type ActivityInterval, type ActivityTab,
  type StationActivity, type StationDevice, type StationLogon, type StationProgram, type StationSeverity } from "./model";

type ChangeSearch = (patch: Record<string, string | null>) => void;
type HardwareFact = ActivityInterval & { id: string; severity: StationSeverity; title: string; object: string; count: number };

export function notableHardware(changes: HardwareChange[]): HardwareFact[] {
  const grouped = new Map<string, HardwareFact>();
  for (const change of changes) {
    if (change.severity !== "medium" && change.severity !== "low") continue;
    const id = JSON.stringify([change.section, change.component_id, change.field, change.kind, change.severity]);
    const previous = grouped.get(id);
    if (!previous) grouped.set(id, { id, title: hardwareChangeLabel(change), severity: change.severity, first: change.time, last: change.time,
      count: 1, object: [change.component, change.field ? hardwareChangeValues(change) : null].filter(Boolean).join(" · ") });
    else {
      previous.count++;
      if (Date.parse(change.time) < Date.parse(previous.first)) previous.first = change.time;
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
  keyboard: "keyboard", mouse: "mouse", hidclass: "input", net: "network", monitor: "monitor", display: "display",
  usb: "usb", usbdevice: "usb", printer: "printer", camera: "camera",
} as const;

export function deviceClassLabel(value: string | null) {
  const key = value?.toLowerCase();
  return key && Object.hasOwn(deviceClasses, key)
    ? t(`workstations.activity.device_${deviceClasses[key as keyof typeof deviceClasses]}`) : value ?? "—";
}
const logonTypes = ["2", "3", "4", "5", "7", "8", "9", "10", "11", "12", "13"] as const;
const labelledCount = (count: number, kind: "observations" | "failed") => {
  const form = plural(count, { one: "one", few: "few", many: "many", other: "many" }) as "one" | "few" | "many";
  return t(`workstations.activity.${kind}_${form}`, { count: formatNumber(count) });
};

export function ActivityTable({ tab, activity, hardware = [], search, timeZone, stationName, update }: {
  tab: ActivityTab; activity: StationActivity | null | undefined; hardware?: HardwareFact[]; search: URLSearchParams;
  timeZone: string; stationName: string; update: ChangeSearch;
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
  const common = { caption, compact: true, density: "compact" as const, localPagination: true, emptyContent };
  switch (tab) {
    case "important": {
      const facts = (activity?.notable ?? []).map(row => {
        const path = row.fact === "writable_program" || row.fact === "new_program";
        const paths = (row.programs ?? (path && row.object ? [row.object] : [])).flatMap(value => sourceText(value) ?? []);
        return { ...row, id: JSON.stringify([row.fact, row.object, row.first, row.last]), title: t(`workstations.activity.fact_${row.fact}`),
          name: sourceText(row.object), action: row.fact, paths };
      });
      const rows = [...facts, ...hardware.map(row => ({ ...row, name: row.object, action: "hardware" as const, paths: [] as string[] }))].sort((a, b) => STATION_SEVERITIES.indexOf(a.severity) - STATION_SEVERITIES.indexOf(b.severity)
        || Date.parse(b.last) - Date.parse(a.last));
      return <DataTable {...common} rows={rows} rowKey={row => row.id} expandedContent={row => row.id === expanded
        ? <ul>{[...new Set(row.paths)].map(path => <li key={path} className="sli-workstations__path">{path}</li>)}</ul> : null} columns={[
        { key: "importance", label: t("workstations.activity.importance"), width: "11%", render: row => <SeverityBadge severity={row.severity}/> },
        { key: "fact", label: t("workstations.activity.fact"), value: row => row.title },
        { key: "object", label: t("workstations.activity.object"), render: row => row.paths.length
          ? <Button variant="ghost" aria-expanded={expanded === row.id} onClick={() => setExpanded(expanded === row.id ? null : row.id)}>
            {shortPath(row.paths[0])}{row.paths.length > 1 ? ` +${formatNumber(row.paths.length - 1)}` : ""}</Button>
          : row.name },
        { key: "action", label: t("workstations.activity.action"), width: "24%", value: row => t(`workstations.activity.action_${row.action}`) },
        ...interval,
        { key: "count", label: t("workstations.workspace.observations"), width: "10%", align: "end",
          render: row => labelledCount(row.count, "observations") },
      ]}/>;
    }
    case "programs": {
      const programs = activity?.programs ?? [];
      const selected = programs.find(row => row.path === selectedProgram);
      const patch = { ...resetEvents, station_tab: "events", view: "all", program: selected?.path ?? null, failed_logons: null };
      const programImportance: TableColumn<StationProgram>[] = activity?.programs.some(row => row.severity) ? [
        { key: "importance", label: t("workstations.activity.importance"), width: "11%",
          render: row => row.severity ? <SeverityBadge severity={row.severity}/> : null },
      ] : [];
      return <><DataTable<StationProgram> {...common} rows={programs} rowKey={row => row.path} onRowClick={row => setSelectedProgram(row.path)} columns={[
        ...programImportance,
        { key: "name", label: t("workstations.activity.program"), width: "23%", render: row =>
          <Button variant="ghost" onClick={() => setSelectedProgram(row.path)}>{sourceText(row.name)}</Button> },
        { key: "path", label: t("workstations.workspace.process_path"), value: row => shortPath(sourceText(row.path) ?? ""),
          width: "24%", hiddenByDefault: true },
        ...interval,
        { key: "starts", label: t("workstations.activity.starts"), kind: "number", width: "9%", value: row => row.count },
        { key: "users", label: t("workstations.activity.users"), value: row => sourceText(row.users.join(", ")) },
      ]}/>
        {selected ? <DetailDrawer open title={sourceText(selected.name) ?? t("workstations.activity.program")} onClose={() => setSelectedProgram(null)}
          footer={<a className="sli-ds-button" href={localHref(patchedSearch(search, patch))}
            onClick={event => followStationLink(event, () => update(patch))}>{t("workstations.workspace.events")}</a>}>
          <FactList facts={[
            { label: t("workstations.activity.first"), value: time(selected.first) },
            { label: t("workstations.activity.last"), value: time(selected.last) },
            { label: t("workstations.activity.computers"), value: stationName },
            { label: t("workstations.activity.starts"), value: formatNumber(selected.count) },
            { label: t("workstations.workspace.process_path"), value: <span className="sli-workstations__path">{sourceText(selected.path)}</span> },
          ]}/>
        </DetailDrawer> : null}</>;
    }
    case "logons":
      return <DataTable<StationLogon> {...common} rows={activity?.logons ?? []} rowKey={row => JSON.stringify([row.account, row.type])} columns={[
        { key: "account", label: t("workstations.workspace.account"), value: row => sourceText(row.account) },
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
