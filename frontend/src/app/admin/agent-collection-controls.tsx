import { useId, useState, type FormEvent } from "react";
import type { AgentItem } from "../../api/client";
import { AgentCollectionLogs, AgentEventPicker } from "./agent-collection-logs";
import { Button, FactList } from "../../design-system";
import { Checkbox } from "../../design-system/Checkbox";
import { t, type MessageKey } from "../../i18n";
import { formatDateTime, isValidTimeZone } from "../../shared/date-time";
import { EMPTY_VALUE, formatNumber } from "../../shared/format";
import { agentModuleName, authenticationPolicyChannel, currentDcChannels, dcPolicyChannels, liveOnlyDcChannels,
  managedDcChannels, smbAuditChannel } from "./agent-actions";

type AgentModule = Exclude<AgentItem["assigned_modules"][number], string>;
type Config = Record<string, unknown>;
type Draft = Record<string, string>;
const families = ["logons", "processes", "usb", "local_admins", "protection"] as const;
const sessionEvents = [4778, 4779];
const integrityGroups = {
  boot_configuration: [4826],
  code_integrity: [5038],
  device_installation: [6423, 6424],
} as const;
const integrityIds = Object.values(integrityGroups).flatMap(group => [...group]);
const editableModules = ["sli.windows.ad-dc", "sli.windows.ad-dc-history", "sli.workstations", "sli.ad-snapshot", "sli.gpo-snapshot"];
const limits = [
  { key: "interval_seconds", label: "agents.interval", initial: 60, min: 1, max: 86400 },
  { key: "batch_size", label: "agents.batch", initial: 32, min: 1, max: 128 },
  { key: "rate_limit_per_minute", label: "agents.rate", initial: 120, min: 1, max: 10000 },
  { key: "spool_max_bytes", label: "agents.spool", initial: 67108864, min: 65536, max: 1073741824 },
] as const;
const object = (value: unknown): Config => value && typeof value === "object" && !Array.isArray(value) ? value as Config : {};
const list = (value: unknown, separator = ", ") => Array.isArray(value) ? value.join(separator) : "";
const paths = (value: string) => value.split("\n").map((part) => part.trim()).filter(Boolean);
const flag = (value: boolean) => value ? "true" : "false";
const moduleKey = (module: AgentModule, key: string) => module.module_id + "." + key;
const isSnapshot = (module: AgentModule) => module.module_id === "sli.ad-snapshot" || module.module_id === "sli.gpo-snapshot";

function ids(value: string, max = 65535) {
  const parts = value.trim() ? value.split(",").map((part) => part.trim()) : [];
  if (parts.some((part) => !/^\d+$/.test(part) || Number(part) > max)) throw new Error("invalid");
  return [...new Set(parts.map(Number))];
}

function explicitSelection(value: string | undefined) {
  const text = value?.trim();
  if (!text) return undefined;
  if (text === "[]") return [];
  try { return ids(text); } catch { return undefined; }
}

function moduleDraft(module: AgentModule) {
  const config = module.config;
  const draft: Draft = { enabled: flag(module.enabled) };
  if (module.module_id === "sli.windows.ad-dc") {
    const channels = object(config.channels);
    const configured = new Set<string>(dcPolicyChannels(channels));
    for (const channel of managedDcChannels) draft[channel] = flag(configured.has(channel) && channels[channel] !== false);
    draft.all = flag(config.initial_read_hours === "all");
    draft.hours = String(config.initial_read_hours === "all" ? 24 : config.initial_read_hours ?? 24);
    draft.allow = Array.isArray(config.allow_event_ids) && config.allow_event_ids.length === 0 ? "[]" : list(config.allow_event_ids);
  } else if (module.module_id === "sli.workstations") {
    const enabled = object(config.families);
    draft.sessionIds = Array.isArray(config.allow_event_ids)
      ? list(config.allow_event_ids.filter((id): id is number => typeof id === "number" && sessionEvents.includes(id))) : "";
    draft.integrityIds = Array.isArray(config.allow_event_ids) ? list(config.allow_event_ids.filter(
      (id): id is typeof integrityIds[number] => typeof id === "number" && integrityIds.some(code => code === id))) : "";
    const filters = object(config.family_filters);
    for (const family of families) {
      const filter = object(filters[family]);
      draft[family] = flag(enabled[family] !== false);
      draft[family + ".allow"] = list(filter.allow_event_ids);
      draft[family + ".deny"] = list(filter.deny_event_ids);
    }
    const processes = object(filters.processes);
    draft.allowPaths = list(processes.allow_process_paths, "\n");
    draft.denyPaths = list(processes.deny_process_paths, "\n");
    draft.rates = Object.entries(object(config.rate_limits)).map(([id, n]) => id + "=" + n).join(", ");
    draft.window = String(config.rate_window_seconds ?? 60);
  } else if (isSnapshot(module)) {
    const schedule = object(config.schedule);
    draft.timezone = String(schedule.timezone ?? "Asia/Novosibirsk");
    draft.hours = list(schedule.hours ?? [6, 18]);
  }
  return draft;
}

function moduleChanges(module: AgentModule, draft: Draft) {
  const initial = moduleDraft(module);
  const value = (name: string) => draft[moduleKey(module, name)];
  const changed = (name: string) => value(name) !== initial[name];
  if (!Object.keys(initial).some(changed)) return null;

  const config = { ...module.config };
  if (module.module_id === "sli.workstations" && !module.enabled && value("enabled") === "true" &&
      !Object.keys(initial).some((key) => key !== "enabled" && changed(key))) {
    return { module_id: module.module_id, enabled: true, config: {} };
  }
  if (module.module_id === "sli.windows.ad-dc") {
    const dcChannels = dcPolicyChannels(config.channels);
    if (managedDcChannels.some(changed)) {
      const configured = new Set<string>(dcChannels);
      const expanded = currentDcChannels.some((channel) => !configured.has(channel) && value(channel) === "true");
      const extended = value("DFS Replication") === "true" ? currentDcChannels : dcPolicyChannels(undefined);
      const selected = expanded ? extended : dcChannels;
      config.channels = { ...object(config.channels), ...Object.fromEntries(selected.map((channel) => [channel, value(channel) === "true"])) };
    }
    if (changed("all") || changed("hours")) config.initial_read_hours = value("all") === "true" ? "all" : Number(value("hours"));
    if (changed("allow")) {
      const allow = value("allow").trim();
      config.allow_event_ids = allow === "[]" ? [] : allow ? ids(allow) : null;
    }
  } else if (module.module_id === "sli.workstations") {
    if (families.some(changed)) config.families = { ...object(config.families),
      ...Object.fromEntries(families.map((family) => [family, value(family) === "true"])) };
    const filters = { ...object(config.family_filters) };
    for (const family of families) {
      const allow = family + ".allow";
      const deny = family + ".deny";
      const process = family === "processes";
      if (changed(allow) || changed(deny) || process && (changed("allowPaths") || changed("denyPaths"))) {
        filters[family] = { ...object(filters[family]),
          ...(changed(allow) ? { allow_event_ids: value(allow).trim() ? ids(value(allow)) : null } : {}),
          ...(changed(deny) ? { deny_event_ids: ids(value(deny)) } : {}),
          ...(process && changed("allowPaths") ? { allow_process_paths: paths(value("allowPaths")) } : {}),
          ...(process && changed("denyPaths") ? { deny_process_paths: paths(value("denyPaths")) } : {}),
        };
      }
    }
    if (Object.keys(filters).length) config.family_filters = filters;
    if (changed("sessionIds") && Array.isArray(config.allow_event_ids)) {
      config.allow_event_ids = [...config.allow_event_ids.filter(id => !sessionEvents.includes(id)), ...ids(value("sessionIds"))];
    }
    if (changed("integrityIds") && Array.isArray(config.allow_event_ids)) {
      config.allow_event_ids = [...config.allow_event_ids.filter(id => !integrityIds.some(code => code === id)), ...ids(value("integrityIds"))];
    }
    if (changed("rates")) {
      const rates: Record<string, number> = {};
      for (const part of value("rates").trim() ? value("rates").split(",") : []) {
        const match = /^(\d+)\s*=\s*(\d+)$/.exec(part.trim());
        if (!match || Number(match[1]) > 65535 || Number(match[2]) > 1000000) throw new Error("invalid");
        rates[String(Number(match[1]))] = Number(match[2]);
      }
      config.rate_limits = rates;
    }
    if (changed("window")) config.rate_window_seconds = Number(value("window"));
  } else if (isSnapshot(module) && (changed("timezone") || changed("hours"))) {
    const timezone = value("timezone").trim();
    const hours = value("hours").split(",").map((hour) => hour.trim());
    if (!isValidTimeZone(timezone) || hours.some((hour) => !/^\d+$/.test(hour) || Number(hour) > 23))
      throw new Error("invalidSchedule");
    config.schedule = { timezone, hours: [...new Set(hours.map(Number))].sort((a, b) => a - b) };
  }
  return { module_id: module.module_id, enabled: value("enabled") === "true", config };
}

function collectionDraft(agent: AgentItem, modules: AgentModule[]): Draft {
  return {
    ...Object.fromEntries(limits.map(({ key, initial }) => [key, String(agent.collection_policy?.[key] ?? initial)])),
    ...Object.fromEntries(modules.flatMap((module) => Object.entries(moduleDraft(module))
      .map(([key, value]) => [moduleKey(module, key), value]))),
    domain: "",
  };
}

export function AgentCollectionControls({ agent, busy, save, openPasswordDomain = false, timeZone }: {
  agent: AgentItem; busy: boolean; save: (body: Record<string, unknown>) => Promise<unknown>; openPasswordDomain?: boolean; timeZone: string;
}) {
  const modules = agent.assigned_modules.filter((module): module is AgentModule => typeof module !== "string" && editableModules.includes(module.module_id));
  const dc = modules.find((module) => module.module_id === "sli.windows.ad-dc");
  const allowHelpId = useId();
  const workstation = modules.find((module) => module.module_id === "sli.workstations");
  const reported = [...new Set(agent.eventlog_diagnostics?.items
    .filter((item) => item.policy_revision === agent.applied_policy_revision).map((item) => item.channel.trim().slice(0, 128)).filter(Boolean) ?? [])];
  const canBind = Boolean(dc?.enabled && agent.password_detection_domain?.status === "unconfigured"
    && agent.password_detection_domain.domain_id === null && agent.password_detection_domain.domain_fqdn === null);
  const initial = collectionDraft(agent, modules);
  const [editing, setEditing] = useState(() => openPasswordDomain ? { revision: agent.policy_revision, draft: initial } : undefined);
  const [error, setError] = useState<MessageKey>();
  const [saved, setSaved] = useState<Date>();
  const draft = editing?.draft ?? initial;
  const channels = object(dc?.config.channels);
  // PrintService is an extension in AdDcConfig.PolicyChannels, outside the editable channel set.
  const baseChannels = Object.fromEntries(Object.entries(channels).filter(([name]) => name !== "Microsoft-Windows-PrintService/Admin"));
  const configured = dc?.enabled ? [...new Set([...dcPolicyChannels(baseChannels), ...Object.keys(channels)])] : [];
  const requested = dc?.enabled ? configured.filter(channel => channels[channel] !== false) : reported;
  const initialDepth = dc?.config.initial_read_hours;
  const allowedIds = dc?.config.allow_event_ids;
  const independentLogs = dc ? [
    ...(draft[moduleKey(dc, authenticationPolicyChannel)] === "true" ? [t("agents.collectionLogs.authentication.name")] : []),
    ...(draft[moduleKey(dc, smbAuditChannel)] === "true" ? [t("agents.collectionLogs.smb.name")] : []),
  ] : [];
  const selection = dc && editing ? explicitSelection(draft[moduleKey(dc, "allow")]) : undefined;
  const possibleLoss = selection && (!Array.isArray(allowedIds) || allowedIds.some(id => !selection.includes(id)));
  const blockedIds = dc && draft[moduleKey(dc, "enabled")] === "true"
    ? (agent.dc_unavailable_event_ids ?? []).filter(id => draft[moduleKey(dc, "allow")].split(",").some(part => Number(part.trim()) === id))
    : [];
  const interval = limits[0];
  const disabled = busy || agent.status !== "active";
  const stale = !!editing && editing.revision !== agent.policy_revision;
  const dirty = Object.keys(draft).some((key) => (key !== "domain" || canBind) && draft[key] !== initial[key]);
  const set = (key: string, value: string) => setEditing((current) => current && ({ ...current, draft: { ...current.draft, [key]: value } }));
  const cancel = () => { setEditing(undefined); setError(undefined); };
  const text = (key: string, label: MessageKey, options: { multiline?: boolean; min?: number; max?: number; required?: boolean; placeholder?: string } = {}) =>
    <label className="sli-ds-field">{t(label)}
      {options.multiline ? <textarea value={draft[key]} onChange={(event) => set(key, event.target.value)}/>
        : <input type={options.min === undefined ? "text" : "number"} min={options.min} max={options.max} required={options.required} placeholder={options.placeholder}
          value={draft[key]} onChange={(event) => set(key, event.target.value)}/>}
    </label>;
  const check = (key: string, label: string, locked = false) => <Checkbox disabled={locked} checked={draft[key] === "true"}
    onChange={(event) => set(key, flag(event.target.checked))}>{label}</Checkbox>;

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editing || disabled || stale || !dirty || blockedIds.length || !event.currentTarget.checkValidity()) return;
    let changes;
    try {
      const changedLimits = limits.filter(({ key }) => draft[key] !== initial[key]);
      const assignment = modules.map((module) => moduleChanges(module, draft)).filter((module) => module !== null);
      const order = (module: (typeof assignment)[number]) => module.enabled
        ? module.module_id === "sli.windows.ad-dc-history" ? 3 : 2
        : module.module_id === "sli.windows.ad-dc-history" ? 0 : 1;
      assignment.sort((left, right) => order(left) - order(right));
      changes = {
        ...(changedLimits.length ? { limits: Object.fromEntries(changedLimits.map(({ key }) => [key, Number(draft[key])])) } : {}),
        ...(assignment.length ? { modules: assignment } : {}),
        ...(canBind && dc && draft[moduleKey(dc, "enabled")] === "true" && draft.domain.trim()
          ? { password_detection_domain: { fqdn: draft.domain.trim(), expected_domain_id: null } } : {}),
      };
      setError(undefined);
    } catch (failure) {
      setError(failure instanceof Error && failure.message === "invalidSchedule" ? "agents.invalidSchedule" : "agents.invalidPolicy");
      return;
    }
    if (!Object.keys(changes).length) return;
    try {
      await save({ agent_id: agent.id, expected_revision: editing.revision, collection_editor: changes });
      cancel();
      setSaved(new Date());
    } catch {
      // The card displays the server's validation or revision error.
    }
  }

  return <>
    {agent.dc_collection_suspended && <p role="alert">{t("agents.dcCollectionSuspended")}</p>}
    {!editing && dc?.enabled ? <AgentCollectionLogs key={JSON.stringify([agent.id, agent.policy_revision])}
      configured={configured} enabled={requested} reported={reported} ids={allowedIds}
      unavailable={agent.dc_unavailable_event_ids ?? []}/> : null}
    {!editing ? <FactList facts={[
      { label: t("agents.channels"), value: requested.join(", ") || t(dc?.enabled ? "agents.noChannels"
        : (dc || workstation) && !dc?.enabled && !workstation?.enabled ? "agents.off" : "reports.ad.state.not_collected") },
      { label: t(interval.label), value: agent.collection_policy?.interval_seconds == null ? EMPTY_VALUE : formatNumber(agent.collection_policy.interval_seconds) },
      ...(dc?.enabled ? [{ label: t("agents.initialReadHours"), value: initialDepth === "all" ? t("agents.initialReadAll")
        : typeof initialDepth === "number" ? formatNumber(initialDepth) : EMPTY_VALUE }] : []),
    ]}/> : null}
    {editing ? <form className="sli-ds-form" onSubmit={(event) => void submit(event)}>
      <fieldset className="sli-ds-form sli-ds-form__fields" aria-label={t("agents.collection")} disabled={disabled || stale}>
        {text(interval.key, interval.label, { min: interval.min, max: interval.max, required: true })}
        {dc && draft[moduleKey(dc, "enabled")] === "true" ? <>
          <fieldset className="sli-ds-form__fields">
            <legend>{t("agents.channels")}</legend>
            <small>{t("agents.dcCheckMsi")}</small>
            {currentDcChannels.map((channel) => <div key={channel}>{check(moduleKey(dc, channel), channel,
              channel === "DFS Replication" && !agent.dc_dfs_supported)}</div>)}
            {liveOnlyDcChannels.filter(channel => object(dc.config.channels)[channel] === true).map(channel =>
              <div key={channel}>{check(moduleKey(dc, channel), channel)}</div>)}
          </fieldset>
          <div className="sli-ds-field">
            <label htmlFor={allowHelpId + "-field"}>{t("agents.allowIds")}</label>
            <input id={allowHelpId + "-field"} value={draft[moduleKey(dc, "allow")]}
              onChange={(event) => set(moduleKey(dc, "allow"), event.target.value)}
              placeholder="4624, 4104" aria-describedby={allowHelpId}/>
            {blockedIds.length > 0 && <p role="alert">{t("agents.dcUnsupportedIds", { ids: blockedIds.join(", ") })}</p>}
            <small id={allowHelpId} aria-live="polite">
              {t("agents.dcAllowedIdsHelp")}
              {independentLogs.length > 0 && " " + t("agents.dcIndependentLogs", { logs: independentLogs.join(", ") })}
            </small>
          </div>
          {selection && <AgentEventPicker
            channels={[...managedDcChannels.filter(channel => draft[moduleKey(dc, channel)] === "true"),
              ...(channels["Microsoft-Windows-PrintService/Admin"] === true ? ["Microsoft-Windows-PrintService/Admin"] : [])]}
            selected={selection} unavailable={agent.dc_unavailable_event_ids ?? []}
            change={next => {
              const key = moduleKey(dc, "allow");
              // Restoring the original set must not create a revision just to reorder IDs.
              const restored = Array.isArray(allowedIds) && new Set(allowedIds).size === next.length
                && allowedIds.every(id => next.includes(id));
              set(key, restored ? initial[key] : next.length ? list(next) : "[]");
            }}/>}
          {possibleLoss && <p role="status">{t("agents.collectionLogs.unverifiedImpact")}</p>}
          {check(moduleKey(dc, "all"), t("agents.initialReadAll"))}
          {draft[moduleKey(dc, "all")] !== "true"
            ? text(moduleKey(dc, "hours"), "agents.initialReadHours", { min: 0, max: 876000, required: true }) : null}
        </> : null}
        <details className="sli-ds-filters__additional" open={openPasswordDomain || undefined}
          onInvalid={(event) => { event.currentTarget.open = true; }}>
          <summary>{t("agents.collectionAdvanced")}</summary>
          <div className="sli-ds-form__grid" data-columns="2">
            {limits.slice(1).map(({ key, label, min, max }) => <div key={key}>{text(key, label, { min, max, required: true })}</div>)}
          </div>
          {modules.map((module) => {
            const field = (name: string) => moduleKey(module, name);
            const enabled = draft[field("enabled")] === "true";
            return <fieldset className="sli-ds-form sli-ds-form__fields" key={module.module_id}>
              <legend className="sli-ds-section-title">{agentModuleName(module.module_id)}</legend>
              {check(field("enabled"), t("agents.collectionEnabled"))}
              {module.module_id === "sli.windows.ad-dc" && enabled ? <>
                {canBind ? <label className="sli-ds-field">{t("agents.passwordDomain.fqdn")}
                  <input maxLength={253} value={draft.domain} onChange={(event) => set("domain", event.target.value)}/>
                </label> : agent.password_detection_domain?.domain_fqdn ? <FactList facts={[
                  { label: t("agents.passwordDomain.fqdn"), value: agent.password_detection_domain.domain_fqdn },
                ]}/> : null}
              </> : null}
              {module.module_id === "sli.workstations" && enabled ? <>
                {agent.workstation_sessions_v1 && module.enabled && Array.isArray(module.config.allow_event_ids) ? <fieldset className="sli-ds-form__fields">
                  <legend>{t("agents.auditPlan.session_connections")}</legend>
                  <small>{t("agents.auditWhy.group.session_connections")}</small>
                  {sessionEvents.map(id => {
                    const current = ids(draft[field("sessionIds")]);
                    const selected = current.includes(id);
                    return <div key={id}><Checkbox checked={selected} disabled={!selected && draft[field("logons")] !== "true"}
                      onChange={event => {
                        const next = current.filter(code => code !== id);
                        if (event.target.checked) next.push(id);
                        set(field("sessionIds"), next.join(", "));
                      }}>{t(id === 4778 ? "workstations.workspace.event_4778" : "workstations.workspace.event_4779")} · {id}</Checkbox></div>;
                  })}
                </fieldset> : null}
                {agent.host_integrity_audit_v1 && module.enabled && Array.isArray(module.config.allow_event_ids) ? <fieldset className="sli-ds-form__fields">
                  <legend>{t("agents.hostIntegrity.heading")}</legend>
                  <small>{t("agents.hostIntegrity.collection")}</small>
                  {Object.entries(integrityGroups).map(([group, codes]) => {
                    const current = ids(draft[field("integrityIds")]);
                    const selected = codes.every(code => current.includes(code));
                    return <div key={group}><Checkbox checked={selected} disabled={!selected && draft[field("protection")] !== "true"}
                      onChange={event => {
                        const next = current.filter(id => !codes.some(code => code === id));
                        if (event.target.checked) next.push(...codes);
                        set(field("integrityIds"), next.join(", "));
                      }}>{t("agents.auditPlan." + group as MessageKey)} · {codes.join(", ")}</Checkbox></div>;
                  })}
                </fieldset> : null}
                {families.map((family) => <div key={family}>{check(field(family), t("agents.family." + family as MessageKey))}</div>)}
                {families.map((family) => <fieldset className="sli-ds-form__fields" key={family}>
                  <legend>{t("agents.family." + family as MessageKey)}</legend>
                  {text(field(family + ".allow"), "agents.allowIds", { placeholder: "4624, 4625" })}
                  {text(field(family + ".deny"), "agents.denyIds", { placeholder: "4624, 4625" })}
                  {family === "processes" ? <>
                    {text(field("allowPaths"), "agents.allowPaths", { multiline: true })}
                    {text(field("denyPaths"), "agents.denyPaths", { multiline: true })}
                  </> : null}
                </fieldset>)}
                {text(field("rates"), "agents.eventRates", { placeholder: "4624=10" })}
                {text(field("window"), "agents.rateWindow", { min: 1, max: 86400, required: true })}
              </> : null}
              {isSnapshot(module) ? <>
                {text(field("timezone"), "agents.scheduleTimezone", { required: true })}
                {text(field("hours"), "agents.scheduleHours", { required: true })}
              </> : null}
            </fieldset>;
          })}
        </details>
      </fieldset>
      {error ? <p role="alert">{t(error)}</p> : null}
      {stale ? <p role="alert">{t("agents.collectionChanged")}</p> : null}
      <div className="sli-ds-form__actions">
        <Button type="submit" variant="primary" disabled={disabled || stale || !dirty || blockedIds.length > 0}>{t("agents.saveAudit")}</Button>
        <Button disabled={busy} onClick={cancel}>{t("agents.cancel")}</Button>
      </div>
    </form> : <div className="sli-ds-form__actions">
      <Button disabled={disabled} onClick={() => { setSaved(undefined); setEditing({ revision: agent.policy_revision, draft: initial }); }}>{t("agents.editCollection")}</Button>
      {saved ? <span role="status">{t("agents.auditSavedAt", { time: formatDateTime(saved.toISOString(), timeZone, { timeOnly: true }) })}</span> : null}
    </div>}
  </>;
}
