import { Checkbox } from "../../design-system/Checkbox";
import { Select } from "../../design-system/Select";
import { useEffect, useId, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { PluginSettings, SettingsSchema } from "../../api/plugin-settings-types";
import { Button, StateView } from "../../design-system";
import { SearchMultiSelect } from "../../design-system/SearchMultiSelect";
import { t, type MessageKey } from "../../i18n";
import { EMPTY_VALUE } from "../../shared/format";
import { formatDateTime } from "../../shared/date-time";
import { useEffectiveAccess, useTimeZone } from "../App";
import { readWorkingTime, weekdays, workingTimeHref, workingTimeKey } from "./working-time";
import { initialSetting, schemaTypes, validSetting, workstationLogonPolicy, workstationLogonPolicyKey } from "./plugin-settings-model";

const text = (key: string | undefined, fallback: string) => key ? t(key as MessageKey) : fallback;
const serialized = (value: unknown) => JSON.stringify(value);

function ServiceAccountsField({ id, value, onChange }: { id: string; value: string; onChange: (value: string) => void }) {
  const client = useQueryClient();
  const [search, setSearch] = useState("");
  const selected = value.split(/\r?\n/).filter(Boolean);
  const accounts = useQuery({ queryKey: ["settings-accounts", search], queryFn: () => api.reportV2Data("ad.users.v2", new URLSearchParams({ tab: "all", q: search, limit: "50" })) });
  const names = useQuery({
    queryKey: ["settings-account-names", selected],
    queryFn: async () => {
      const result: Record<string, string> = {};
      // Resolve only the saved selections; never download the whole directory.
      for (const sid of selected) {
        const data = await client.fetchQuery({ queryKey: ["settings-account", sid], staleTime: 60_000,
          queryFn: () => api.reportV2Data("ad.users.v2", new URLSearchParams({ tab: "all", q: sid, limit: "50" })) });
        const row = data.items.find((item) => item.sid === sid);
        if (row) result[sid] = String(row.sam || row.display_name || "—");
      }
      return result;
    },
  });
  return <div className="sli-ds-form__accounts">
    <input id={id} type="search" value={search} maxLength={256} aria-describedby={`${id}-help`} onChange={(event) => setSearch(event.target.value)} autoComplete="off"/>
    {search && accounts.data?.items.some((item) => typeof item.sid === "string" && !selected.includes(item.sid)) ? <Select label={t("platformSettings.service_exceptions.choose")} value="" onChange={(selectedValue) => { if (selectedValue) { onChange([...selected, selectedValue].join("\n")); setSearch(""); } }}
      options={[{ value: "", label: "—" }, ...(accounts.data.items.filter((item) => typeof item.sid === "string" && !selected.includes(item.sid)).map((item) => ({ value: String(item.sid), label: String(item.sam || item.display_name || "—") })) ?? [])]}/> : null}
    {selected.map((sid) => {
      const row = accounts.data?.items.find((item) => item.sid === sid);
      const name = names.data?.[sid] || (row ? String(row.sam || row.display_name || "—") : "—");
      return <div className="sli-ds-form__account" key={sid}><span>{name}</span><button type="button" className="sli-ds-button" disabled={name === "—"} aria-label={t("platformSettings.service_exceptions.remove", { name })} onClick={() => {
        if (window.confirm(t("platformSettings.service_exceptions.confirm", { name }))) onChange(selected.filter((item) => item !== sid).join("\n"));
      }}>×</button></div>;
    })}
    {accounts.isError || names.isError ? <p role="alert">{t("platformSettings.service_exceptions.loadFailed")}</p> : null}
  </div>;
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

function ReportDomainField({ id, label, help, value, onChange }: {
  id: string; label: string; help: string; value: unknown; onChange: (value: string) => void;
}) {
  const domains = useQuery({ queryKey: ["setup-domains"], queryFn: api.setupDomains, retry: false });
  const options = domains.data?.items.filter(domain => !domain.is_archived).map(domain => ({ value: domain.fqdn, label: domain.fqdn })) ?? [];
  const first = options[0]?.value;
  const selected = options.find(option => option.value === value)?.value ?? first;
  return <>
    {options.length > 1 ? <>
      <label htmlFor={id}>{label}</label>
      <Select label={label} id={id} value={selected} aria-describedby={help ? `${id}-help` : undefined} onChange={onChange} options={options}/>
      {help ? <small id={`${id}-help`} className="sli-ds-muted">{help}</small> : null}
    </> : <>
      <small className="sli-ds-muted">{label}</small>
      {first ? <span className="sli-ds-mono">{first}</span> : domains.isSuccess ? <span>{t("pluginPage.noActiveDomains")}</span> : null}
    </>}
    {domains.isError ? <p role="alert">{t("pluginPage.domainsFailed")} <Button onClick={() => void domains.refetch()}>{t("state.retry")}</Button></p> : null}
  </>;
}

function FileAuditAccounts({ values, onChange, disabled }: {
  values: string[]; onChange: (value: string[]) => void; disabled: boolean;
}) {
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [labels, setLabels] = useState<Record<string, string>>({});
  useEffect(() => {
    const timer = window.setTimeout(() => setQuery(search.trim().slice(0, 128)), 250);
    return () => window.clearTimeout(timer);
  }, [search]);
  const accounts = useQuery({
    queryKey: ["file-audit", "accounts", query, values], enabled: query.length >= 2 || values.length > 0,
    queryFn: () => api.fileAuditAccounts(query, values), staleTime: 60_000, retry: false,
  });
  const options = new Map(values.map(value => [value, labels[value] ?? t("file-audit.settings.unknownAccount")]));
  for (const account of accounts.data?.items ?? []) options.set(account.sid, account.name);
  return <>
    <SearchMultiSelect label={t("plugins.sli.file-audit.settings.excluded_accounts.label")} disabled={disabled}
      values={values} options={[...options].map(([value, label]) => ({ value, label }))}
      onSearchChange={setSearch} onChange={next => {
        if (next.length > 100) return;
        setLabels(Object.fromEntries(next.flatMap(sid => options.has(sid) ? [[sid, options.get(sid)!]] : [])));
        onChange(next);
      }}/>
    {!values.length ? <span>{t("file-audit.settings.noExcludedAccounts")}</span> : null}
    <small className="sli-ds-muted">{t("plugins.sli.file-audit.settings.excluded_accounts.help")}</small>
    {accounts.isError ? <p role="alert">{t("file-audit.settings.accountsFailed")} <Button onClick={() => void accounts.refetch()}>{t("state.retry")}</Button></p> : null}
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

export function PluginSettingsForm({ data, canEdit, only, omit, focusSetting }: {
  data: PluginSettings; canEdit: boolean; only?: string; omit?: string; focusSetting?: string;
}) {
  const client = useQueryClient();
  const prefix = useId();
  const { timeZone } = useTimeZone();
  const access = useEffectiveAccess();
  const retentionKey = "ad.snapshot_history_days";
  const storageOwnsRetention = data.plugin_id === "sli.ad" && Object.hasOwn(data.schema.properties ?? {}, retentionKey);
  const canOpenStorage = access?.platform_owner || access?.capabilities.includes("operations.view");
  const properties = Object.entries(data.schema.properties ?? {}).filter(([key]) =>
    (!only || key === only) && key !== omit && (!storageOwnsRetention || key !== retentionKey));
  // Never copy current secret values or defaults into form state or the DOM.
  const [values, setValues] = useState<Record<string, unknown>>(() => Object.fromEntries(properties.map(([key, node]) => [key, node["x-secret"] ? "" : data.values[key] ?? node.default ?? null])));
  useEffect(() => {
    if (!focusSetting) return;
    const field = document.getElementById(`${prefix}-${focusSetting}`);
    if (!field) return;
    const advanced = field.closest("details");
    if (advanced) advanced.open = true;
    field.scrollIntoView?.({ block: "nearest" });
    field.focus({ preventScroll: true });
  }, [focusSetting, prefix]);
  const [baseline, setBaseline] = useState(values);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const changed = properties.filter(([key, node]) => node["x-secret"] ? values[key] !== "" : serialized(values[key]) !== serialized(baseline[key]));
  const edit = (key: string, value: unknown) => { setValues((current) => ({ ...current, [key]: value })); setError(""); setMessage(""); };
  const fields = (advanced: boolean) => properties.filter(([, node]) => (node["x-group"] === "advanced") === advanced).map(([key, node]) => {
    const label = text(node["x-label"], key);
    const id = `${prefix}-${key}`;
    if (key === "reports.domain_fqdn") return <div className="sli-ds-field" key={key}><ReportDomainField
      id={id} label={label} help={text(node["x-help"], "")} value={values[key]} onChange={value => edit(key, value)}/></div>;
    if (key === "file_audit.excluded_accounts") return <div className="sli-ds-field" key={key}><FileAuditAccounts
      values={Array.isArray(values[key]) ? values[key] as string[] : []} disabled={!canEdit || busy} onChange={value => edit(key, value)}/></div>;
    const editor = key === workstationLogonPolicyKey ? {
      ...node, required: ["policies"], properties: { policies: node.properties!.policies },
    } : node;
    const exceptions = key === "ad.service_account_exceptions" ? values[key] as Array<string | { sid: string }> : undefined;
    const accounts = new Map(exceptions?.map(entry => [typeof entry === "string" ? entry : entry.sid, entry]));
    return <div className="sli-ds-field" key={key}>
      {exceptions ? <>
          <label htmlFor={id}>{label}</label>
          <ServiceAccountsField id={id} value={[...accounts.keys()].join("\n")}
            onChange={next => edit(key, next ? next.split("\n").map(sid => accounts.get(sid) ?? sid) : [])}/>
        </> : <ValueEditor node={editor} id={id} label={label} describedBy={node["x-help"] && !only ? `${id}-help` : undefined}
          value={values[key]} onChange={value => edit(key, value)}/>}
      {node["x-help"] && !only ? <small id={`${id}-help`} className="sli-ds-muted">{text(node["x-help"], "")}</small> : null}
      {node["x-secret"] ? <p>{t("pluginPage.secretReplacement")}</p> : <>
        {Object.hasOwn(node, "default") ? <div className="sli-ds-form__actions">
          <small className="sli-ds-muted">{t("pluginPage.default", { value: node.default == null ? EMPTY_VALUE : Array.isArray(node.default) && !node.default.length ? t("pluginPage.emptyList") : String(node.default) })}</small>
          {serialized(values[key]) !== serialized(node.default) ? <Button variant="ghost" onClick={() => edit(key, node.default)}>{t("pluginPage.reset")}</Button> : null}
        </div> : null}
      </>}
    </div>;
  });
  const columns = data.plugin_id === "sli.ad" ? "2" : undefined;
  return <form className="sli-ds-form" noValidate onSubmit={async (event) => {
    event.preventDefault();
    if (!canEdit || busy || !changed.length) return;
    const pending = { ...values };
    const policyKey = workstationLogonPolicyKey;
    if (changed.some(([key]) => key === policyKey)) {
      const original = workstationLogonPolicy(baseline[policyKey]);
      const latest = workstationLogonPolicy(data.values[policyKey]);
      // A switch can update the revision while a settings draft is open. Reuse
      // its revision only when the saved hours still match the draft's baseline.
      const current = serialized(original?.policies) === serialized(latest?.policies) ? latest : original;
      pending[policyKey] = {
        ...current, version: (current?.version ?? 0) + 1,
        policies: (values[policyKey] as { policies?: unknown[] } | null)?.policies ?? [],
      };
    }
    const invalid = changed.find(([key, node]) => !validSetting(pending[key], node));
    if (invalid) { setError(t("pluginPage.invalid", { label: text(invalid[1]["x-label"], invalid[0]) })); return; }
    setBusy(true); setError(""); setMessage("");
    let saved = 0;
    let currentKey = "";
    try {
      // The API writes one key at a time. Retain confirmed writes if a later key fails.
      for (const [key, node] of changed) {
        currentKey = text(node["x-label"], key);
        const result = await api.savePluginSetting(data.plugin_id, key, pending[key]);
        const confirmed = node["x-secret"] ? "" : result.value;
        setValues((current) => ({ ...current, [key]: confirmed }));
        setBaseline((current) => ({ ...current, [key]: confirmed }));
        client.setQueryData<PluginSettings>(["plugin-settings", data.plugin_id], (current) => current ? { ...current, values: { ...current.values, [key]: node["x-secret"] ? null : confirmed } } : current);
        if (key === "ad.password_max_age_days")
          void client.invalidateQueries({ queryKey: ["report-v2", "data", "ad.infrastructure"] });
        if (["ad.password_max_age_days", "ad.inactivity_days", "ad.service_account_exceptions"].includes(key))
          void client.invalidateQueries({ queryKey: ["report-v2", "data", "ad.users.v2"] });
        saved++;
      }
      setMessage(t("pluginPage.savedAt", { time: formatDateTime(new Date().toISOString(), timeZone, { timeOnly: true }) }));
    } catch (failure) {
      const reason = failure instanceof ApiResponseError && failure.status === 403 ? t("pluginPage.readOnly")
        : failure instanceof ApiResponseError && failure.code === "invalid_plugin_setting_value" ? t("pluginPage.invalid", { label: currentKey }) : t("pluginPage.saveFailed", { label: currentKey });
      setError(reason);
      if (saved) setMessage(t("pluginPage.partialSave", { count: saved }));
    } finally { setBusy(false); }
  }}>
    {properties.length > 0 ? <fieldset className="sli-ds-form sli-ds-form__fields" disabled={!canEdit || busy}>
      <div className="sli-ds-form__grid" data-columns={columns}>{fields(false)}</div>
      {properties.some(([, node]) => node["x-group"] === "advanced") ? <details className="sli-ds-filters__additional">
        <summary>{t("pluginPage.advanced")}</summary><div className="sli-ds-form__grid" data-columns={columns}>{fields(true)}</div>
      </details> : null}
      <div><Button type="submit" disabled={!changed.length}>{t(busy ? "plugins.saving" : "platformSettings.save")}</Button></div>
    </fieldset> : null}
    {storageOwnsRetention && canOpenStorage ? <a href="/app/operations#history-retention">{t("operations.history.storageLink")}</a> : null}
    {error ? <p role="alert">{error}</p> : null}{message ? <p role="status">{message}</p> : null}
  </form>;
}

export function FileAuditWorkingHours() {
  const settings = useQuery({ queryKey: ["platform-settings"], queryFn: api.platformSettings, retry: false });
  if (settings.isLoading) return <StateView state="loading" compact/>;
  if (settings.isError) return <p role="alert">{t("pluginPage.hoursFailed")} <Button onClick={() => void settings.refetch()}>{t("state.retry")}</Button></p>;
  const schedule = readWorkingTime(settings.data?.items.find(item => item.key === workingTimeKey)?.value);
  return <div className="sli-ds-field">
    <a href={workingTimeHref}>
      {t(schedule ? "settings.workingTime.title" : "pluginPage.setHours")}
    </a>
    {schedule ? <span>{schedule.weekdays.map(day => t(`platformSettings.day.${weekdays[day]}`)).join(", ")} · {schedule.start}–{schedule.end} · {schedule.timezone}</span> : <span>{t("file-audit.activity.no_schedule")}</span>}
  </div>;
}
