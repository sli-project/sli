import { useId } from "react";
import { DataTable, FactList, type TableColumn } from "../../design-system";
import { t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { formatNumber } from "../../shared/format";
import type { ActivityPaging } from "./StationActivity";
import { hardwareChangeValues, hardwareField, hardwareSection, hardwareValue, type HardwareChange, type HardwareField,
  type HardwareRow, type HardwareSection, type StationHardware as Inventory } from "./hardware-model";

function HardwareTable({ section, rows, fields, extra = [] }: { section: HardwareSection; rows: HardwareRow[] | null;
  fields: HardwareField[]; extra?: TableColumn<HardwareRow>[] }) {
  const heading = useId();
  if (!rows?.length) return null;
  const value = (row: HardwareRow, field: HardwareField) => field === "mount" && !row.mount && row.partition
    ? t("workstations.hardware.partition", { number: formatNumber(row.partition) }) : hardwareValue(row[field], field, section);
  const columns: TableColumn<HardwareRow>[] = fields.filter(field => rows.some(row => value(row, field) !== "—"))
    .map(field => ({ key: field, label: hardwareField(field, section), render: row => {
      const entry = value(row, field);
      return entry === "—" ? null : entry;
    } }));
  const visible = [...columns, ...extra];
  if (!visible.length) return null;
  return <div><h3 id={heading} className="sli-ds-section-title">{hardwareSection(section)}</h3>
    <DataTable labelledBy={heading} rows={rows} rowKey={row => row.id} columns={visible}
      compact density="compact" stickyHeader={false} showFooter={false}/></div>;
}

export function StationHardware({ hardware, timeZone, paging }: {
  hardware: Inventory | null | undefined; timeZone: string; paging?: ActivityPaging;
}) {
  const historyHeading = useId();
  if (!hardware) return <p role="status" className="sli-workstations__local-state">{t("workstations.hardware.not_received")}</p>;
  const i = hardware.inventory;
  const fact = (section: HardwareSection, field: HardwareField) => ({ label: hardwareField(field, section),
    value: hardwareValue(i[section]?.[0]?.[field], field, section) });
  const tables: [HardwareSection, HardwareField[]][] = [
    ["disk", ["model", "size", "type", "interface", "serial"]],
    ["video", ["model"]],
    ["network", ["name", "mac", "speed"]],
    ["monitor", ["model", "serial"]],
  ];
  const diskModels = new Map(i.disk?.map(disk => [disk.id, disk.model]));
  const facts = [
    fact("computer", "manufacturer"), fact("computer", "model"), fact("computer", "serial"),
    fact("bios", "version"), fact("bios", "date"), fact("security", "secure_boot"), fact("security", "tpm_version"), fact("security", "tpm_enabled"),
    { ...fact("memory", "size"), label: t("workstations.hardware.memory_total") },
  ].filter(item => item.value !== "—");
  const emptyHistory = t("workstations.hardware.history_empty", { time: formatDateTime(hardware.observed_at, timeZone, { seconds: true }) });
  const hasComputer = Boolean(facts.length || i.processor?.length || i.memory_module?.length);
  const hasComponents = tables.some(([section]) => i[section]?.length) || Boolean(i.volume?.length);
  return <div className="sli-workstations__collection" data-hardware={hasComputer && hasComponents || undefined}>
    {hasComputer ? <section>
      <h2>{hardwareSection("computer")}</h2>
      {facts.length > 0 ? <FactList facts={facts}/> : null}
      <HardwareTable section="processor" rows={i.processor} fields={["model", "cores", "threads"]}/>
      <HardwareTable section="memory_module" rows={i.memory_module} fields={["slot", "size", "speed", "manufacturer"]}/>
    </section> : null}
    {hasComponents ? <section>
      <h2>{t("workstations.hardware.components")}</h2>
      {tables.map(([section, fields]) => <HardwareTable key={section} section={section} rows={i[section]} fields={fields}/>)}
      <HardwareTable section="volume" rows={i.volume} fields={["mount", "bitlocker"]}
        extra={i.volume?.some(row => row.disk_id && diskModels.get(row.disk_id)) ? [
          { key: "disk", label: t("workstations.hardware.volume_disk"), value: row => row.disk_id ? hardwareValue(diskModels.get(row.disk_id), "model", "disk") : "" },
        ] : []}/>
    </section> : null}
    {(paging?.total ?? hardware.changes.length) > 0 ? <section><h2 id={historyHeading}>{t("workstations.hardware.history")}</h2><DataTable<HardwareChange>
      labelledBy={historyHeading} rows={hardware.changes} rowKey={row => row.id}
      compact density="compact" localPagination={!paging} {...paging} columns={[
        { key: "time", label: t("workstations.hardware.time"), minWidth: "10rem", value: row => formatDateTime(row.time, timeZone, { seconds: true }) },
        { key: "kind", label: t("workstations.hardware.change"), value: row => t(`workstations.hardware.${row.kind}`) },
        { key: "component", label: t("workstations.hardware.component"), value: row => [hardwareSection(row.section), row.component,
          row.field && row.field !== "version" ? hardwareField(row.field, row.section) : null].filter(Boolean).join(" · ") },
        { key: "values", label: t("workstations.hardware.before_after"), value: hardwareChangeValues },
      ]}/></section> : <p role="status" className="sli-workstations__local-state">{emptyHistory}</p>}
  </div>;
}
