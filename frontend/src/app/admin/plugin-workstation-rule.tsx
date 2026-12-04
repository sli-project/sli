import { useId, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import type { SettingsSchema } from "../../api/plugin-settings-types";
import { Button, DetailDrawer } from "../../design-system";
import { Checkbox } from "../../design-system/Checkbox";
import { Select } from "../../design-system/Select";
import { t, type MessageKey } from "../../i18n";
import { EMPTY_VALUE } from "../../shared/format";
import { initialSetting, scheduleLabel, schemaTypes, validSetting, workstationLogonPolicy } from "./plugin-settings-model";
import { weekdays, type WorkingTime } from "./working-time";

const text = (key: string | undefined, fallback: string) => key ? t(key as MessageKey) : fallback;
const serialized = (value: unknown) => JSON.stringify(value);

export function WorkstationRule({ node, value, disabled, onChange }: {
  node: SettingsSchema; value: unknown; disabled: boolean; onChange: (value: unknown) => void;
}) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const label = t("plugins.sli.workstations.rules.C07.name");
  const policy = workstationLogonPolicy(value);
  const schedule = policy?.policies.length === 1
    ? policy.policies[0] as Pick<WorkingTime, "weekdays" | "start" | "end"> : undefined;
  const editor = { ...node, required: ["policies"], properties: { policies: node.properties!.policies } };
  return <>
    {label} <Button variant="ghost" aria-label={t("pluginPage.checks.signInHours")} disabled={disabled} onClick={() => setOpen(true)}>
      {schedule?.weekdays?.length && schedule.start && schedule.end ? scheduleLabel(schedule) : t("pluginPage.checks.signInHours")}
    </Button>
    {open && !disabled ? <DetailDrawer open title={label} onClose={() => setOpen(false)}>
      <div className="sli-ds-form">
        <ValueEditor node={editor} value={value} label={label} id={id} onChange={next => {
          const edited = next && typeof next === "object" ? next : { policies: [] };
          onChange({ ...policy, ...edited, version: policy?.version ?? 0 });
        }}/>
        <Button onClick={() => setOpen(false)}>{t("pluginPage.checks.done")}</Button>
      </div>
    </DetailDrawer> : null}
  </>;
}

function WorkstationScopeField({ id, field, value, onChange }: {
  id: string; field: "station_id" | "domain_id"; value: unknown; onChange: (value: unknown) => void;
}) {
  const station = field === "station_id";
  const [search, setSearch] = useState("");
  const needle = search.trim();
  const stations = useQuery({ queryKey: ["report-v2", "workstation-names", needle], enabled: station, retry: false,
    queryFn: ({ signal }) => api.reportV2Data("workstations.overview",
      new URLSearchParams({ limit: "200", period: "24h", ...(needle ? { search: needle } : {}) }), signal) });
  const domains = useQuery({ queryKey: ["workspace-domains"], queryFn: api.domains, enabled: !station, retry: false });
  const domainOptions = domains.data?.items.filter(item => !item.is_archived)
    .map(item => ({ value: item.id, label: item.display_name })) ?? [];
  const stationOptions = stations.data?.items.flatMap(item => {
    const name = item.display_name || item.host_name;
    return typeof item.station_id === "string" && typeof name === "string" && name.trim()
      ? [{ value: item.station_id, label: name }] : [];
  }) ?? [];
  const options = station ? stationOptions : domainOptions;
  const selected = value ? String(value) : "";
  const label = t(`pluginPage.field.${field}`);
  const query = station ? stations : domains;
  return <>
    {station && (stations.data?.has_more || search) ? <>
      <label htmlFor={`${id}-search`}>{t("pluginPage.searchStations")}</label>
      <input id={`${id}-search`} type="search" value={search} maxLength={128} onChange={event => setSearch(event.target.value)}/>
    </> : null}
    <label htmlFor={id}>{label}</label>
    <Select label={label} id={id} value={selected} onChange={next => onChange(station ? next : Number(next))}
      options={[
        { value: "", label: EMPTY_VALUE },
        ...(selected && !options.some(option => String(option.value) === selected)
          ? [{ value: selected, label: t("pluginPage.savedScope"), disabled: true }] : []),
        ...options,
      ]}/>
    {query.isError ? <p role="alert">
      {t(station ? "pluginPage.stationsFailed" : "pluginPage.domainsFailed")} <Button onClick={() => void query.refetch()}>{t("state.retry")}</Button>
    </p> : null}
  </>;
}

/** Forms for nested schema values, without making users edit JSON. */
function ValueEditor({ node, value, onChange, label, id, describedBy, field }: {
  node: SettingsSchema; value: unknown; onChange: (value: unknown) => void; label: string; id: string; describedBy?: string; field?: string;
}) {
  if (field === "station_id" || field === "domain_id") return <WorkstationScopeField id={id} field={field} value={value} onChange={onChange}/>;
  if (field === "weekdays") {
    const selected = Array.isArray(value) ? value as number[] : [];
    return <fieldset><legend>{label}</legend><div className="sli-ds-form__weekdays">
      {weekdays.map((day, index) => <Checkbox key={day} checked={selected.includes(index)}
        onChange={event => onChange(event.target.checked ? [...selected, index].sort() : selected.filter(value => value !== index))}>
        {t(`platformSettings.day.${day}`)}
      </Checkbox>)}
    </div></fieldset>;
  }
  const types = schemaTypes(node);
  if (node.oneOf) {
    const record = (value ?? {}) as Record<string, unknown>;
    const branch = node.oneOf.find((item) => Object.entries(item.properties ?? {}).every(([key, child]) => !child.enum || child.enum.includes(record[key]))) ?? node.oneOf[0];
    return <>
      <label htmlFor={`${id}-kind`}>{t("pluginPage.scope")}</label>
      <Select label={t("pluginPage.scope")} id={`${id}-kind`} value={node.oneOf.indexOf(branch)} onChange={selectedValue => {
        const next = initialSetting(node.oneOf![Number(selectedValue)]) as Record<string, unknown>;
        onChange(Object.hasOwn(next, "domain_id") ? { ...next, domain_id: 0 } : next);
      }}
        options={node.oneOf.map((item, index) => ({ value: index, label: text(`pluginPage.field.${String(item.properties?.kind?.enum?.[0])}`, String(index + 1)) }))}/>
      <ValueEditor node={{ ...branch, properties: Object.fromEntries(Object.entries(branch.properties ?? {}).filter(([key]) => key !== "kind")) }} value={value}
        onChange={onChange} label={label} id={id}/>
    </>;
  }
  if (types.includes("object")) {
    const record = (value ?? {}) as Record<string, unknown>;
    return <fieldset><legend>{label}</legend>
      {value === null ? <Button onClick={() => onChange(initialSetting({ ...node, default: undefined }))}>{t("pluginPage.configure")}</Button> : <>
        {Object.entries(node.properties ?? {}).map(([key, child]) => <div className="sli-ds-field" key={key}>
          <ValueEditor node={child} value={record[key] ?? initialSetting(child)} id={`${id}-${key}`} field={key} label={text(child["x-label"], text(`pluginPage.field.${key}`, key))}
            onChange={(next) => onChange({ ...record, [key]: next })}/>
        </div>)}
        {types.includes("null") ? <Button onClick={() => onChange(null)}>{t("pluginPage.clear")}</Button> : null}
      </>}
    </fieldset>;
  }
  if (types.includes("array")) {
    const entries = Array.isArray(value) ? value : [];
    // AD exceptions can carry server attribution. Preserve it unless this field is edited.
    if (node.items && schemaTypes(node.items).includes("string")) {
      const lines = entries.map((entry: unknown) => typeof entry === "object" && entry !== null ? (entry as { sid?: string }).sid ?? "" : String(entry)).join("\n");
      return <><label htmlFor={id}>{label}</label><textarea id={id} value={lines} aria-describedby={describedBy} rows={4}
        onChange={(event) => onChange(event.target.value.split(/\r?\n/).filter(Boolean))}/></>;
    }
    return <fieldset><legend>{label}</legend>{entries.map((entry, index) => <div className="sli-ds-field" key={index}>
      <ValueEditor node={node.items!} value={entry} label={`${label} ${index + 1}`} id={`${id}-${index}`} onChange={(next) => onChange(entries.map((item, position) => position === index ? next : item))}/>
      <Button onClick={() => onChange(entries.filter((_, position) => position !== index))}>{t("pluginPage.removeItem", { index: index + 1 })}</Button>
    </div>)}<Button disabled={!node.items || entries.length >= (node.maxItems ?? 1000)} onClick={() => onChange([...entries, initialSetting(node.items!)])}>{t("pluginPage.addItem")}</Button></fieldset>;
  }
  if (node.enum) return <><label htmlFor={id}>{label}</label><Select label={label} id={id} value={serialized(value)} aria-describedby={describedBy} onChange={(selectedValue) => onChange(JSON.parse(selectedValue))}
    options={node.enum.map((entry) => ({ value: serialized(entry), label: String(entry) }))}/></>;
  if (types.includes("boolean")) return <Checkbox id={id} checked={value === true} onChange={(event) => onChange(event.target.checked)}>{label}</Checkbox>;
  const numeric = types.includes("integer") || types.includes("number");
  return <><label htmlFor={id}>{label}</label><input id={id} type={node["x-secret"] ? "password" : numeric ? "number" : "text"}
    autoComplete={node["x-secret"] ? "new-password" : "off"} aria-describedby={describedBy} aria-invalid={!validSetting(value, node)}
    value={value == null ? "" : String(value)} min={node.minimum} max={node.maximum} step={types.includes("integer") ? 1 : "any"}
    onChange={(event) => onChange(numeric ? event.target.value === "" ? "" : Number(event.target.value) : event.target.value === "" && types.includes("null") && !node["x-secret"] ? null : event.target.value)}/></>;
}

