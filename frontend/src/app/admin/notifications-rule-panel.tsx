import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { api, ApiResponseError } from "../../api/client";
import type { NotificationKind, NotificationSeverity } from "../../api/notification-types";
import { Button, DetailDrawer, Select, useOverlays } from "../../design-system";
import { Checkbox } from "../../design-system/Checkbox";
import { pluralKey, t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { useTimeZone } from "../../shared/time-zone";
import { catalogLabel, channelLabel, choices, deleteRule, recipientLabel, requestRules, ruleConditions, ruleError, ruleName, saveRule,
  type Catalog, type Directory, type Options, type Preview, type Recipient, type Rule } from "./notifications-rule-model";

const gap = "var(--sli-space-2)";
const stack: CSSProperties = { display: "grid", gap, minWidth: 0, fontSize: "var(--sli-text-sm)" };
const line: CSSProperties = { display: "flex", alignItems: "center", gap, minWidth: 0, flexWrap: "wrap" };
const heading: CSSProperties = { margin: 0, color: "var(--sli-text-muted)", fontSize: "var(--sli-text-sm)" };
const levels: NotificationSeverity[] = ["low", "medium", "high", "critical"];

function Field({ label, children }: { label: string; children: ReactNode }) {
  return <div style={{ ...stack, gridTemplateColumns: "110px minmax(0, 1fr)", alignItems: "center" }}>
    <span className="sli-ds-muted">{label}</span>
    <div className="sli-ds-field" style={{ minWidth: 0, gridTemplateColumns: "minmax(0,1fr)" }}>{children}</div>
  </div>;
}

function KindPicker({ catalog, options, edit, disabled }: {
  catalog: Catalog; options: Options; edit: (patch: Partial<Options>) => void; disabled: boolean;
}) {
  const [search, setSearch] = useState("");
  const [open, setOpen] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const system = options.object_kind === "system_status";
  const groups = new Map<string, string[]>();
  if (system) groups.set("", catalog.subtypes);
  else for (const { kind, category } of catalog.catalog) {
    if (!groups.has(category)) groups.set(category, []);
    groups.get(category)!.push(kind);
  }
  const selected = system ? options.subtypes : options.kinds;
  const toggle = (key: string, category: boolean) => {
    const field = category ? "categories" : system ? "subtypes" : "kinds";
    const current = options[field];
    edit({ [field]: current.includes(key) ? current.filter(value => value !== key) : [...current, key] });
  };
  const tags = [...options.categories, ...selected];
  const query = search.trim().toLocaleLowerCase();
  const matches = [...groups].map(([category, kinds]) => ({
    category, kinds: kinds.filter(kind => [catalogLabel(kind), category && catalogLabel(category, true)]
      .some(label => label.toLocaleLowerCase().includes(query))),
  })).filter(group => group.kinds.length);
  const close = () => { setOpen(false); setSearch(""); };
  return <div onBlur={event => { if (!event.currentTarget.contains(event.relatedTarget)) close(); }}
    onKeyDown={event => {
      if (event.key === "Escape" && open) { event.stopPropagation(); input.current?.focus(); close(); }
    }}>
    <div style={{ ...line, border: "1px solid var(--sli-border-strong)", borderRadius: "var(--sli-radius-md)", paddingInline: "var(--sli-space-1)" }}>
      {(tags.length ? tags : [""]).map(key => {
        const category = options.categories.includes(key);
        const label = key ? catalogLabel(key, category) : t("notify.allKinds");
        return <Button key={key} className="sli-ds-chip" aria-pressed disabled={disabled}
          aria-label={key ? t("filters.remove", { label }) : label}
          style={{ minWidth: 0, maxWidth: "100%", minHeight: "var(--sli-space-5)" }}
          onClick={() => { if (key) toggle(key, category); input.current?.focus(); setOpen(true); }}>
          <span style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }} title={label}>{label}</span> ×
        </Button>;
      })}
      <input ref={input} type="search" aria-label={t("notify.kinds")} placeholder={t("notify.findKind")} disabled={disabled}
        style={{ minWidth: 0, width: "100%", flex: "1 1 80px", border: 0, padding: 0 }}
        value={search} onFocus={() => setOpen(true)} onClick={() => setOpen(true)}
        onChange={event => { setSearch(event.target.value); setOpen(true); }}/>
    </div>
    {open && <div role="group" aria-label={t("notify.kinds")} style={{ ...stack, maxHeight: "14rem", overflowY: "auto" }}>
      {matches.length === 0 && t("filters.no_matches")}
      {matches.map(({ category, kinds }) => <div key={category}>
        {category && <Checkbox disabled={disabled} checked={options.categories.includes(category)} onChange={() => toggle(category, true)}>
          <strong>{catalogLabel(category, true)}</strong>
        </Checkbox>}
        <div style={{ paddingInlineStart: category ? gap : 0 }}>
          {kinds.map(kind => <div key={kind}><Checkbox disabled={disabled || options.categories.includes(category)}
            checked={selected.includes(kind) || options.categories.includes(category)} onChange={() => toggle(kind, false)}>
            <span style={{ whiteSpace: "normal" }}>{catalogLabel(kind)}</span>
          </Checkbox></div>)}
        </div>
      </div>)}
    </div>}
  </div>;
}

function initialRule(directory: Directory): Options {
  const configured = directory.data.channels.filter(c => c.state === "configured");
  const channel = configured.find(c => choices(directory, c.kind).length)?.kind ?? configured[0]?.kind ?? "smtp";
  const list = choices(directory, channel);
  return {
    name: "", enabled: true, object_kind: "semantic_finding", minimum_severity: "low",
    categories: [], kinds: [], subtypes: [], domains: [], objects: [],
    recipients: [{ channel, recipient_user_id: list.length === 1 ? list[0].value : 0 }], schedule: "always", outside: "digest",
    digest_time: "09:00", reminder_hours: null, escalation: null,
  };
}

function destinationKey({ channel, recipient_user_id }: Recipient) {
  return channel === "webhook" || channel === "syslog" ? channel : channel + "/" + recipient_user_id;
}

function PreviewResult({ result }: { result: Preview }) {
  const { timeZone } = useTimeZone();
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => { ref.current?.scrollIntoView?.({ block: "nearest" }); }, [result]);
  return <div ref={ref} role="status" style={{ ...stack, padding: "var(--sli-space-3)", background: "var(--sli-surface-2)",
    border: "1px solid var(--sli-border)", borderRadius: "var(--sli-radius-md)", overflowWrap: "anywhere" }}>
    <strong>{pluralKey("notify.messages", result.count)}{result.count > 0 ? ":" : ""}</strong>
    {result.items.map((row, i) => <div key={i}>
      {formatDateTime(row.time, timeZone, { withYear: false })}
      <span className="sli-ds-muted"> · {[row.problem_title, row.object].filter(Boolean).join(" · ")}</span>
    </div>)}
  </div>;
}

export function RulePanel({ item, directory, catalog, inline, onClose, onSave, onConflictRefresh, onTemplates }: {
  onTemplates?: (kind: string) => void;
  onConflictRefresh?: () => void;
  item: Rule | null; directory: Directory; catalog: Catalog; inline: boolean; onClose: () => void; onSave: () => Promise<void>;
}) {
  const overlays = useOverlays();
  const recipientTouched = useRef(false);
  const [draft, setDraft] = useState(() => item ? { ...item.options, name: ruleName(item) } : initialRule(directory));
  const [objects, setObjects] = useState(() => draft.objects.join("; "));
  const { recipients, escalation, reminder_hours } = draft;
  const soleChannel = recipients.length === 1 ? recipients[0].channel : null;
  const soleCurrentChoices = soleChannel ? choices(directory, soleChannel) : [];
  const soleCandidate = !item && recipients.length === 1 && recipients[0].recipient_user_id === 0
    ? soleCurrentChoices.length === 1
      ? { channel: soleChannel!, recipient_user_id: soleCurrentChoices[0].value }
      : soleCurrentChoices.length === 0
        ? directory.data.channels
          .filter(c => c.state === "configured")
          .map(c => ({ channel: c.kind, list: choices(directory, c.kind) }))
          .find(entry => entry.list.length === 1)
          ? (() => {
            const match = directory.data.channels
              .filter(c => c.state === "configured")
              .map(c => ({ channel: c.kind, list: choices(directory, c.kind) }))
              .find(entry => entry.list.length === 1)!;
            return { channel: match.channel, recipient_user_id: match.list[0].value };
          })()
          : null
        : null
    : null;
  const soleCandidateChannel = soleCandidate?.channel ?? null;
  const soleCandidateUserId = soleCandidate?.recipient_user_id ?? 0;
  useEffect(() => {
    if (item || recipientTouched.current || !soleCandidateChannel || soleCandidateUserId <= 0) return;
    setDraft(previous => {
      if (previous.recipients.length !== 1 || previous.recipients[0].recipient_user_id !== 0) return previous;
      return { ...previous, recipients: [{ channel: soleCandidateChannel, recipient_user_id: soleCandidateUserId }] };
    });
  }, [item, soleCandidateChannel, soleCandidateUserId]);
  const domains = useQuery({ queryKey: ["notification-domains"], queryFn: api.domains, retry: false });
  const available = domains.data?.items.filter(d => !d.is_archived).map(d => d.display_name) ?? [];
  const options = { ...draft, name: item && draft.name === ruleName(item) ? item.options.name : draft.name.trim(),
    objects: objects === item?.options.objects.join("; ") ? item.options.objects : objects.split(";").map(s => s.trim()).filter(Boolean) };
  const save = useMutation({ mutationFn: () => saveRule(item, options), onSuccess: onSave, onError: error => {
    if (error instanceof ApiResponseError && error.status === 409) onConflictRefresh?.();
  } });
  const remove = useMutation({ mutationFn: () => deleteRule(item!), onSuccess: onSave, onError: error => {
    if (error instanceof ApiResponseError && error.status === 409) onConflictRefresh?.();
  } });
  const preview = useMutation({ mutationFn: () => requestRules<Preview>("/preview", options) });
  const busy = save.isPending || preview.isPending || remove.isPending;
  const disabled = !directory.data.can_configure || busy;
  const edit = (patch: Partial<Options>) => {
    setDraft(previous => ({ ...previous, ...patch }));
    preview.reset();
    save.reset();
    remove.reset();
  };
  const confirmRemove = () => {
    if (!item) return;
    overlays.openModal({
      title: t("notify.confirmDelete", { name: ruleName(item) }),
      body: <div style={stack}>
        <div><span className="sli-ds-muted">{t("notify.conditions")}: </span>{ruleConditions(item.options)}</div>
        <div><span className="sli-ds-muted">{t("notify.who")}: </span>{item.options.recipients.map(r => recipientLabel(directory, r)).join(", ") || "—"}</div>
      </div>,
      footer: <>
        <Button onClick={overlays.closeModal}>{t("notify.cancel")}</Button>
        <Button variant="primary" data-danger="true" onClick={() => { overlays.closeModal(); remove.mutate(); }}>{t("notify.deleteRule")}</Button>
      </>,
    });
  };
  const channels = directory.data.channels.map(({ kind, state }) => ({
    value: kind, disabled: state !== "configured",
    label: state === "configured" ? channelLabel(kind) : t("notify.channelDisconnected", { channel: channelLabel(kind) }),
  }));
  const destinations = channels.filter(c => !c.disabled).flatMap(c => choices(directory, c.value).map(row =>
    ({ channel: c.value, recipient_user_id: row.value })));
  const all = escalation ? [...recipients, escalation] : recipients;
  const duplicate = all.some((r, i) => r.recipient_user_id && all.slice(0, i).some(other => destinationKey(other) === destinationKey(r)));
  const validRecipient = (r: Recipient) => r.recipient_user_id > 0 && (
    destinations.some(d => d.channel === r.channel && d.recipient_user_id === r.recipient_user_id)
    || item?.options.recipients.some(d => d.channel === r.channel && d.recipient_user_id === r.recipient_user_id)
    || item?.options.escalation?.channel === r.channel && item.options.escalation.recipient_user_id === r.recipient_user_id
  );
  const missingRecipient = !recipients.length || recipients.some(r => !validRecipient(r));
  const missingEscalation = Boolean(escalation && !validRecipient(escalation));
  const badReminderHours = reminder_hours != null && !(Number.isInteger(reminder_hours) && reminder_hours >= 1 && reminder_hours <= 8760);
  const badEscalationMinutes = Boolean(escalation && !(Number.isInteger(escalation.minutes) && escalation.minutes >= 1 && escalation.minutes <= 525600));
  const valid = !!options.name && !missingRecipient && !missingEscalation && !duplicate && !badReminderHours && !badEscalationMinutes;
  const dirty = !item || JSON.stringify(options) !== JSON.stringify(item.options);
  const update = (index: number, recipient: Recipient) => edit({ recipients: recipients.map((row, i) => i === index ? recipient : row) });
  const escalationChoices = destinations.filter(r => !recipients.some(other => destinationKey(other) === destinationKey(r)));
  if (escalation?.recipient_user_id && !escalationChoices.some(r => destinationKey(r) === destinationKey(escalation))) {
    escalationChoices.push(escalation);
  }
  return <DetailDrawer open inline={inline} inlineDialog title={item ? ruleName(item) : t("notify.addRule")} closeIcon="×"
    onClose={() => { if (!save.isPending && !remove.isPending) onClose(); }} footer={<>
      <Button variant="primary" style={{ whiteSpace: "nowrap" }} disabled={disabled || !valid || !dirty}
        onClick={() => save.mutate()}>{t("notify.save")}</Button>
      <Button style={{ whiteSpace: "nowrap" }} disabled={disabled || !valid} onClick={() => preview.mutate()}>{t("notify.preview")}</Button>
      {item && directory.data.can_configure && <Button data-danger="true" style={{ whiteSpace: "nowrap", marginInlineStart: "auto" }} disabled={disabled}
        onClick={confirmRemove}>{t("notify.deleteRule")}</Button>}
    </>}>
    <Field label={t("notify.name")}>
      <input aria-label={t("notify.name")} value={draft.name} maxLength={128}
        disabled={disabled} onChange={event => edit({ name: event.target.value })}/>
      {!options.name && <span className="sli-ds-muted">{t("notify.nameRequired")}</span>}
    </Field>
    <section style={stack}>
      <h3 style={heading}>{t("notify.trigger")}</h3>
      <Field label={t("notify.type")}>
        <div role="group" aria-label={t("notify.type")} style={{ display: "flex" }}>
          {(["semantic_finding", "system_status"] as const).map(kind =>
            <Button key={kind} disabled={disabled} aria-pressed={draft.object_kind === kind}
              style={{ whiteSpace: "nowrap", paddingInline: gap, background: draft.object_kind === kind ? "var(--sli-accent-soft)" : undefined,
                color: draft.object_kind === kind ? "var(--sli-accent)" : undefined }}
              onClick={() => { if (kind !== draft.object_kind) edit({ object_kind: kind, categories: [], kinds: [], subtypes: [] }); }}>
              {t(kind === "semantic_finding" ? "notify.security" : "notify.failures")}
            </Button>)}
        </div>
      </Field>
      <Field label={t("notify.severityFrom")}>
        <Select label={t("notify.severityFrom")} disabled={disabled} value={draft.minimum_severity}
          options={levels.map(value => ({ value, label: t(`shell.severity.${value}`) }))}
          onChange={value => edit({ minimum_severity: value as NotificationSeverity })}/>
      </Field>
      <Field label={t("notify.kinds")}>
        <KindPicker key={draft.object_kind} catalog={catalog} options={draft} edit={edit} disabled={disabled}/>
      </Field>
      <Field label={t("notify.domains")}>
        <Select multiple label={t("notify.domains")} disabled={disabled || domains.isPending}
          options={[{ value: "", label: t("notify.allDomains") }, ...[...new Set([...available, ...draft.domains])].map(value => ({ value, label: value }))]}
          value={draft.domains.length ? draft.domains : [""]}
          onChange={values => edit({ domains: draft.domains.length && values.includes("") ? [] : values.filter(Boolean) })}/>
        {domains.isError && <div role="alert">{t("notify.domainError")} <Button onClick={() => void domains.refetch()}>{t("state.retry")}</Button></div>}
      </Field>
      <Field label={t("notify.objects")}><input aria-label={t("notify.objects")} placeholder="—" disabled={disabled} value={objects}
        onChange={event => { setObjects(event.target.value); edit({}); }}/></Field>
    </section>
    <section style={stack}>
      <h3 style={heading}>{t("notify.who")}</h3>
      {recipients.map((r, index) => {
        const users = choices(directory, r.channel);
        if (r.recipient_user_id && !users.some(u => u.value === r.recipient_user_id)) users.push({ value: r.recipient_user_id, label: "—" });
        return <div key={index} style={{ ...stack, gridTemplateColumns: "minmax(0,1fr) minmax(0,1.3fr) auto" }}>
          <Select label={t("notify.channel")} options={channels} value={r.channel} disabled={disabled}
            onChange={channel => {
              if (channel !== r.channel) {
                recipientTouched.current = true;
                const nextUsers = choices(directory, channel as NotificationKind);
                update(index, { channel: channel as NotificationKind, recipient_user_id: nextUsers.length === 1 ? nextUsers[0].value : 0 });
              }
            }}/>
          <Select label={t("notify.destination")} value={r.recipient_user_id} disabled={disabled}
            options={[{ value: 0, label: "—" }, ...users]} onChange={value => {
              recipientTouched.current = true;
              update(index, { ...r, recipient_user_id: Number(value) });
            }}/>
          <Button variant="ghost" aria-label={t("filters.remove", { label: recipientLabel(directory, r) })} disabled={disabled}
            onClick={() => { recipientTouched.current = true; edit({ recipients: recipients.filter((_, i) => i !== index) }); }}>×</Button>
        </div>;
      })}
      {duplicate && <span role="alert">{t("notify.duplicate")}</span>}
      {missingRecipient && <span className="sli-ds-muted">{t("notify.recipientRequired")}</span>}
      <div><Button disabled={disabled || recipients.length >= 64}
        onClick={() => { recipientTouched.current = true; edit({ recipients: [...recipients, ...initialRule(directory).recipients] }); }}>{t("notify.addRecipient")}</Button></div>
    </section>
    <section style={stack}>
      <h3 style={heading}>{t("notify.time")}</h3>
      <Field label={t("notify.send")}>
        <Select label={t("notify.send")} value={draft.schedule} disabled={disabled}
          options={[{ value: "always", label: t("notify.always") }, { value: "working_hours", label: t("notify.working") }]}
          onChange={value => edit({ schedule: value as Options["schedule"] })}/>
      </Field>
      <Field label={t("notify.outside")}>
        <Select label={t("notify.outside")} disabled={disabled || draft.schedule === "always"} value={draft.outside}
          options={[{ value: "digest", label: t("notify.digest", { time: draft.digest_time }) }, { value: "critical_only", label: t("notify.criticalOnly") }]}
          onChange={value => edit({ outside: value as Options["outside"] })}/>
      </Field>
    </section>
    <section style={stack}>
      <h3 style={heading}>{t("notify.repeats")}</h3>
      <Checkbox checked disabled>{t("notify.single")}</Checkbox>
      <div style={line}>
        <Checkbox checked={reminder_hours != null} disabled={disabled}
          onChange={event => edit({ reminder_hours: event.target.checked ? 4 : null })}>{t("notify.remind")}</Checkbox>
        <div className="sli-ds-field" style={{ minWidth: 0, flex: "0 0 64px" }}>
          <input type="number" aria-label={t("notify.remind")} min={1} max={8760} value={reminder_hours ?? 4}
            disabled={disabled || reminder_hours == null} onChange={event => edit({ reminder_hours: Number(event.target.value) })}/>
        </div>{t("notify.hours")}
      </div>
      {badReminderHours && <span className="sli-ds-muted">{t("notify.invalidHours")}</span>}
      <div style={line}>
        <Checkbox checked={!!escalation} disabled={disabled} onChange={event => edit({
          escalation: event.target.checked ? { channel: "smtp", recipient_user_id: 0, minutes: 30 } : null,
        })}>{t("notify.escalate")}</Checkbox>
        <div className="sli-ds-field" style={{ minWidth: 0, flex: "0 0 64px" }}>
          <input type="number" aria-label={t("notify.escalate")} min={1} max={525600} value={escalation?.minutes ?? 30}
            disabled={disabled || !escalation} onChange={event => escalation && edit({ escalation: { ...escalation, minutes: Number(event.target.value) } })}/>
        </div>{t("notify.minutes")} →
        <div style={{ flex: "1 1 112px", minWidth: 0 }}>
          <Select label={t("notify.escalate")} disabled={disabled || !escalation} value={escalation?.recipient_user_id ? destinationKey(escalation) : ""}
            options={[{ value: "", label: "—" }, ...escalationChoices.map(r => ({ value: destinationKey(r), label: recipientLabel(directory, r) }))]}
            onChange={value => {
              const recipient = escalationChoices.find(r => destinationKey(r) === value);
              if (escalation) edit({ escalation: { ...escalation, ...(recipient ?? { recipient_user_id: 0 }) } });
            }}/>
        </div>
      </div>
    </section>
    {missingEscalation && <span className="sli-ds-muted">{t("notify.escalationRequired")}</span>}
    {badEscalationMinutes && <span className="sli-ds-muted">{t("notify.invalidMinutes")}</span>}
    <section style={stack}><h3 style={heading}>{t("notify.template")}</h3>{t("notify.defaultTemplate")}
      {onTemplates && <Button disabled={busy} onClick={() => onTemplates(draft.kinds[0] ?? draft.subtypes[0] ?? "default")}>
        {t("notify.templates")}
      </Button>}
    </section>
    {preview.data && <PreviewResult result={preview.data}/>}
    {preview.isError && <div role="alert">{ruleError(preview.error, "notify.previewFailed")}</div>}
    {save.isError && <div role="alert">{ruleError(save.error)}</div>}
    {remove.isError && <div role="alert">{ruleError(remove.error, "notify.ruleDeleteFailed")}</div>}
  </DetailDrawer>;
}
