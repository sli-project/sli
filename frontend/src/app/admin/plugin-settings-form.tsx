import { useEffect, useId, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { PluginSettings, ProblemSelector, SettingsSchema } from "../../api/plugin-settings-types";
import { Button, useOverlays } from "../../design-system";
import { Switch } from "../../design-system/Switch";
import { t, type MessageKey } from "../../i18n";
import { browserTimeZone, formatDateTime } from "../../shared/date-time";
import { formatNumber } from "../../shared/format";
import { useTimeZone } from "../App";
import { defaultWorkspacePeriod, workspacePeriodSearch } from "../workspace-period";
import { selectedDomain } from "../domain-navigation";
import { PluginCheckExclusions } from "./plugin-check-exclusions";
import { adExceptionsKey, checkSentences, fileExceptionsKey, scheduleLabel, validSetting,
  workstationLogonPolicy, workstationLogonPolicyKey } from "./plugin-settings-model";
import { WorkstationRule } from "./plugin-workstation-rule";
import { effectiveWorkingTime, workingTimeHref, workingTimeKey } from "./working-time";

const serialized = (value: unknown) => JSON.stringify(value);
const fieldLabel = (node: SettingsSchema, fallback: string) => node["x-label"] ? t(node["x-label"] as MessageKey) : fallback;

export function PluginSettingsForm({ data, enabled, canEdit, active, focusSetting }: {
  data: PluginSettings; enabled: boolean; canEdit: boolean; active: boolean; focusSetting?: string;
}) {
  const client = useQueryClient();
  const { openModal, closeModal } = useOverlays();
  const { timeZone } = useTimeZone();
  const prefix = useId();
  const [draft, setDraft] = useState<Record<string, unknown>>({});
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const properties = data.schema.properties ?? {};
  const ad = data.plugin_id === "sli.ad";
  const fileAudit = data.plugin_id === "sli.file-audit";
  const workstation = data.plugin_id === "sli.workstations";
  const rules = data.rules ?? [];
  const zone = timeZone === "browser" ? browserTimeZone() : timeZone;
  const exceptionKey = fileAudit ? fileExceptionsKey : adExceptionsKey;
  const exception = properties[exceptionKey];
  const exceptionLabel = t(fileAudit ? "pluginPage.checks.fileExclusions" : "pluginPage.checks.adExclusions");
  const saved = (key: string) => properties[key]?.["x-secret"] ? "" : data.values[key] ?? properties[key]?.default ?? null;
  const current = (key: string) => Object.hasOwn(draft, key) ? draft[key] : saved(key);
  const disabled = !enabled || !canEdit || busy;
  const changed = Object.keys(properties).filter(key => Object.hasOwn(draft, key));
  const policy = workstationLogonPolicy(current(workstationLogonPolicyKey));
  const configured = !!policy?.policies.length;
  const exceptions = current(exceptionKey);

  useEffect(() => {
    if (!active || !focusSetting) return;
    const field = document.getElementById(`${prefix}-${focusSetting}`);
    field?.scrollIntoView?.({ block: "nearest" });
    field?.focus({ preventScroll: true });
  }, [active, focusSetting, prefix]);

  function edit(key: string, value: unknown) {
    setDraft(previous => {
      const next = { ...previous };
      if (serialized(value) === serialized(saved(key))) delete next[key];
      else next[key] = value;
      return next;
    });
    setError("");
    setMessage("");
  }

  function labelFor(key: string) {
    return key === exceptionKey ? exceptionLabel : fieldLabel(properties[key], t("pluginPage.tab.checks"));
  }

  function numberField(key: string) {
    const node = properties[key];
    const value = current(key);
    return <span key={key} className="sli-ds-field sli-ds-form__inline-number">
      <input id={`${prefix}-${key}`} type="number" aria-label={labelFor(key)} aria-invalid={!validSetting(value, node)}
        value={typeof value === "number" ? value : ""} min={node.minimum} max={node.maximum}
        onChange={event => edit(key, event.target.value === "" ? "" : event.target.valueAsNumber)}/>
    </span>;
  }

  function resetFields(keys: string[]) {
    return keys.filter(key => typeof properties[key]?.default === "number" && current(key) !== properties[key].default)
      .map(key => <Button key={key} variant="ghost"
        title={labelFor(key)} onClick={() => edit(key, properties[key].default)}>
        {t("pluginPage.checks.reset", { value: String(properties[key].default) })}
      </Button>);
  }

  async function persistSetting(key: string, value: unknown): Promise<{ ok: true; savedText: string } | { ok: false; error: string }> {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const result = await api.savePluginSetting(data.plugin_id, key, value);
      const queryKey = ["plugin-settings", data.plugin_id];
      await client.cancelQueries({ queryKey, exact: true });
      client.setQueryData<PluginSettings>(queryKey, previous => previous ? {
        ...previous, values: { ...previous.values, [key]: properties[key]["x-secret"] ? null : result.value },
      } : previous);
      setDraft(previous => {
        const next = { ...previous };
        delete next[key];
        return next;
      });
      if (key === "ad.password_max_age_days")
        void client.invalidateQueries({ queryKey: ["report-v2", "data", "ad.infrastructure"] });
      if (["ad.password_max_age_days", "ad.inactivity_days", adExceptionsKey].includes(key))
        void client.invalidateQueries({ queryKey: ["report-v2", "data", "ad.users.v2"] });
      const savedText = t("pluginPage.savedAt", { time: formatDateTime(new Date().toISOString(), timeZone, { timeOnly: true }) });
      setMessage(savedText);
      return { ok: true, savedText };
    } catch (failure) {
      const errKey = failure instanceof ApiResponseError && failure.status === 403 ? "pluginPage.checks.saveDenied"
        : failure instanceof ApiResponseError && failure.code === "invalid_plugin_setting_value" ? "pluginPage.invalid" : "pluginPage.saveFailed";
      const errText = t(errKey, { label: labelFor(key) });
      setError(errText);
      return { ok: false, error: errText };
    } finally {
      setBusy(false);
    }
  }

  return <form className="sli-ds-form" noValidate onSubmit={async event => {
    event.preventDefault();
    if (disabled || !changed.length) return;
    const pending = { ...draft };
    if (Object.hasOwn(pending, workstationLogonPolicyKey) && policy) {
      pending[workstationLogonPolicyKey] = { ...policy, version: policy.version + 1 };
    }
    const invalid = changed.find(key => !validSetting(pending[key], properties[key]));
    if (invalid) {
      setError(t("pluginPage.invalid", { label: labelFor(invalid) }));
      return;
    }
    for (const key of changed) {
      const result = await persistSetting(key, pending[key]);
      if (!result.ok) break;
    }
  }}>
    {!enabled ? <p role="status">{t("pluginPage.checks.moduleOff")}</p> : null}
    <fieldset className="sli-ds-form sli-ds-form__fields" disabled={disabled} data-module-disabled={!enabled || undefined}>
      {rules.length ? <div role="list" aria-label={t("pluginPage.tab.checks")} className="sli-ds-form__checks">
        {rules.map(rule => {
          const name = t(rule.name as MessageKey);
          const sentence = checkSentences[rule.rule_id];
          const scoped = workstation && rule.settings.includes(workstationLogonPolicyKey) && !!properties[workstationLogonPolicyKey];
          const ruleEnabled = enabled && (!scoped || (policy?.enabled ?? configured));
          const ruleFields = Object.values(sentence?.fields ?? {})
            .filter(key => rule.settings.includes(key) && properties[key] && !properties[key]["x-secret"]);
          return <div key={rule.rule_id} role="listitem" className="sli-ds-form__check"
              aria-label={rule.rule_id === "live_spray" || rule.rule_id === "live_brute" ? name : undefined}>
              <div>
                {scoped ? <WorkstationRule value={current(workstationLogonPolicyKey)}
                  disabled={disabled} readOnly={!enabled || !canEdit} onSave={next => persistSetting(workstationLogonPolicyKey, next)}/>
                  : sentence && ruleFields.length === Object.keys(sentence.fields).length
                    ? t(sentence.sentence).split(/\{(\w+)\}/).map((part, index) => index % 2 ? numberField(sentence.fields[part]) : part)
                    : name}
                {rule.core_settings.includes(workingTimeKey) || scoped
                  ? <WorkingHours active={active} exceptionCount={scoped ? (policy?.policies.length ?? 0) : 0}/> : null}
              </div>
              <div className="sli-ds-form__resets">{resetFields(ruleFields)}</div>
              <span>{active && enabled && rule.problem && (ad || fileAudit || workstation)
                ? <OpenProblems selector={rule.problem} timeZone={zone}/> : null}</span>
              {scoped ? <Switch label={name} checked={ruleEnabled} disabled={disabled}
                onChange={next => {
                  const applyToggle = () => {
                    const updated = { ...(policy ?? { version: 0, policies: [] }) };
                    if (next && configured && workstationLogonPolicy(saved(workstationLogonPolicyKey))?.enabled === undefined) delete updated.enabled;
                    else updated.enabled = next;
                    edit(workstationLogonPolicyKey, updated);
                  };
                  if (next) {
                    applyToggle();
                    return;
                  }
                  openModal({
                    title: t("plugins.disable"),
                    body: <p>{t("pluginPage.confirmDisable", { name })}</p>,
                    footer: <>
                      <Button onClick={closeModal}>{t("agents.cancel")}</Button>
                      <Button variant="primary" data-danger onClick={() => { closeModal(); applyToggle(); }}>{t("plugins.disable")}</Button>
                    </>,
                  });
                }}/> : <span/>}
            </div>;
        })}
      </div> : null}
      {exception && (ad || fileAudit) ? <PluginCheckExclusions label={exceptionLabel} disabled={disabled} fileAudit={fileAudit}
        maxItems={exception.maxItems ?? 1000} value={Array.isArray(exceptions) ? exceptions : []}
        onChange={value => edit(exceptionKey, value)}/> : null}
      {Object.entries(properties).filter(([, node]) => node["x-secret"]).map(([key, node]) => <label className="sli-ds-field" key={key}>
        {fieldLabel(node, t("pluginPage.tab.checks"))}
        <input type="password" autoComplete="new-password" value={String(current(key))} onChange={event => edit(key, event.target.value)}/>
      </label>)}
    </fieldset>
    {canEdit && enabled && changed.length ? <div className="sli-ds-form__save-bar">
      {error ? <div role="alert">{error}</div> : null}
      <div className="sli-ds-form__actions">
        <span>{t("pluginPage.checks.changed", { count: changed.length })}</span>
        <Button disabled={busy} onClick={() => { setDraft({}); setError(""); }}>{t("pluginPage.checks.cancel")}</Button>
        <Button type="submit" variant="primary" disabled={busy}>{t(busy ? "plugins.saving" : "platformSettings.save")}</Button>
      </div>
    </div> : null}
    {message ? <p role="status">{message}</p> : null}
  </form>;
}

function OpenProblems({ selector, timeZone }: { selector: ProblemSelector; timeZone: string }) {
  const domain = selectedDomain(location.search);
  const filters = { queue_view: "open", rule_code: selector.rule_code, tz: timeZone,
    ...(selector.file_check ? { file_check: selector.file_check } : {}), ...(domain ? { domain } : {}) };
  const query = useQuery({
    queryKey: ["report-v2", "check-open-problems", filters], retry: false, staleTime: 30_000,
    refetchInterval: 30_000, refetchOnWindowFocus: "always",
    queryFn: async ({ signal }) => {
      const bounds = workspacePeriodSearch("/report/security.problems", defaultWorkspacePeriod, timeZone,
        new Date(Math.floor(Date.now() / 1000) * 1000));
      if (!bounds?.time_from || !bounds.time_to) return null;
      const windowFilters = { ...filters, time_from: bounds.time_from, time_to: bounds.time_to };
      const data = await api.reportV2Data("security.problems", new URLSearchParams({ ...windowFilters, limit: "1" }), signal);
      const route = new URLSearchParams({ ...windowFilters, period: "custom", ...(domain ? {} : { scope: "all" }) });
      return { data, route };
    },
  });
  if (query.isError || !query.data) return null;
  const { data, route } = query.data;
  if ((data.state !== "ok" && data.state !== "empty") || typeof data.filtered_count !== "number") return null;
  const label = t("pluginPage.checks.openProblems", { count: formatNumber(data.filtered_count) });
  return data.filtered_count === 0 ? <span className="sli-ds-muted">{label}</span>
    : <a href={`/app/report/security.problems?${route}`}>{label}</a>;
}

function WorkingHours({ active, exceptionCount = 0 }: { active: boolean; exceptionCount?: number }) {
  const settings = useQuery({ queryKey: ["platform-settings"], queryFn: api.platformSettings, enabled: active, retry: false });
  if (settings.isError) return <span className="sli-ds-form__context">{t("pluginPage.hoursFailed")}</span>;
  if (!settings.data) return null;
  const schedule = effectiveWorkingTime(settings.data.items);
  return <a className="sli-ds-form__context" href={workingTimeHref}>{schedule
    ? exceptionCount > 0
      ? t("stationHours.summaryWithExceptions", { schedule: scheduleLabel(schedule), count: formatNumber(exceptionCount) })
      : t("pluginPage.checks.workingTime", { schedule: scheduleLabel(schedule) })
    : t("pluginPage.checks.noWorkingTime")}</a>;
}
