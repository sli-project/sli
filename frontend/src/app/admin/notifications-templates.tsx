import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { ApiResponseError } from "../../api/client";
import { Button, StateView } from "../../design-system";
import { getLocale, t } from "../../i18n";
import { en } from "../../i18n/en";
import { ru } from "../../i18n/ru";
import { formatDateTime } from "../../shared/date-time";
import { useTimeZone } from "../../shared/time-zone";
import { catalogLabel, requestRules, ruleError, type Catalog, type Template } from "./notifications-rule-model";

type Templates = Catalog & { defaults: Record<Template["language"], string>; items: Template[] };
type Preview = { preview: { text: string; time: string; link: string } | null };
const macros = {
  en: ["severity", "problem", "object", "initiator", "source_ip", "dc", "time", "count", "duration", "fix", "link"],
  ru: ["важность", "проблема", "объект", "инициатор", "источник_ip", "контроллер", "время", "повторов", "длительность", "что_сделать", "ссылка"],
};
const gap = "var(--sli-space-3)";
const panel = { minWidth: 0, border: "1px solid var(--sli-border)", borderRadius: "var(--sli-radius-lg)", background: "var(--sli-surface-1)" };
const row = { display: "flex", flexWrap: "wrap", alignItems: "center", gap: "var(--sli-space-2)" } as const;
const label = (kind: string) => kind === "default" ? t("notify.templateDefault") : catalogLabel(kind);

export function NotificationTemplates({ initialKind, canEdit }: { initialKind: string; canEdit: boolean }) {
  const list = useQuery({
    queryKey: ["notification-templates", getLocale()], retry: false, gcTime: 0,
    queryFn: ({ signal }) => requestRules<Templates>("/templates", undefined, signal),
  });
  if (list.isPending) return <StateView state="loading"/>;
  if (list.isError) return <div role="alert">{ruleError(list.error, "notify.templatesFailed")}
    <Button onClick={() => void list.refetch()}>{t("state.retry")}</Button></div>;
  return <Editor data={list.data} initialKind={initialKind} canEdit={canEdit}/>;
}

function Editor({ data, initialKind, canEdit }: { data: Templates; initialKind: string; canEdit: boolean }) {
  const { timeZone } = useTimeZone();
  const [kind, setKind] = useState(initialKind);
  const [language, setLanguage] = useState<Template["language"]>(getLocale());
  const [saved, setSaved] = useState(data.items);
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const input = useRef<HTMLTextAreaElement>(null);
  const nav = useRef<HTMLElement>(null);
  const key = kind + "/" + language;
  const lookup = (id: string) => saved.find(x => x.kind === id && x.language === language)?.body;
  const original = lookup(kind) ?? lookup("default") ?? data.defaults[language];
  const body = drafts[key] ?? original;
  const valid = !!body.trim() && body.length <= 4096;
  const save = useMutation({
    mutationFn: () => requestRules<Template>("/templates", { kind, language, body }),
    onSuccess: item => setSaved(items => [item, ...items.filter(x => x.kind !== item.kind || x.language !== item.language)]),
  });
  const disabled = !canEdit || save.isPending;
  const edit = (text: string) => {
    save.reset();
    setDrafts(previous => ({ ...previous, [key]: text }));
  };
  const insert = (macro: string) => {
    const field = input.current!;
    const { selectionStart: start, selectionEnd: end } = field;
    const next = body.slice(0, start) + macro + body.slice(end);
    if (next.length > 4096) return;
    edit(next);
    field.focus();
    requestAnimationFrame(() => field.setSelectionRange(start + macro.length, start + macro.length));
  };
  useLayoutEffect(() => { nav.current?.querySelector("[aria-current=true]")?.scrollIntoView?.({ block: "nearest" }); }, [kind]);
  const kinds = ["default", ...[...data.subtypes, ...data.catalog.map(item => item.kind)]
    .sort((a, b) => label(a).localeCompare(label(b), getLocale()))];
  return <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 26%) minmax(0, 1fr)", alignItems: "start", gap }}>
    <nav ref={nav} aria-label={t("notify.kinds")} style={{ ...panel, maxHeight: "70vh", overflowY: "auto" }}>
      {kinds.map(id => <Button key={id} disabled={save.isPending}
        aria-current={kind === id || undefined} onClick={() => { setKind(id); save.reset(); }}
        style={{ width: "100%", justifyContent: "start", textAlign: "left", height: "auto", whiteSpace: "normal",
          padding: "var(--sli-space-2) var(--sli-space-3)", border: 0, borderBottom: "1px solid var(--sli-row-separator)",
          borderRadius: 0, background: kind === id ? "var(--sli-accent-soft)" : undefined,
          color: kind === id ? "var(--sli-accent)" : undefined, fontWeight: kind === id ? 600 : undefined }}>
        {label(id)}
      </Button>)}
    </nav>
    <section style={{ ...panel, display: "grid", gridTemplateColumns: "minmax(0, 1fr)", padding: "var(--sli-space-4)", gap }}>
      <div style={{ ...row, justifyContent: "space-between" }}>
        <h2 style={{ margin: 0, fontSize: "var(--sli-text-lg)" }}>{label(kind)}</h2>
        <div role="group" aria-label={t("notify.templateLanguage")}>
          {(["ru", "en"] as const).map(id => <Button key={id} aria-pressed={language === id}
            variant={language === id ? "primary" : undefined} disabled={save.isPending}
            onClick={() => { setLanguage(id); save.reset(); }}>{id.toUpperCase()}</Button>)}
        </div>
      </div>
      <textarea ref={input} aria-label={t("notify.template")} value={body} disabled={disabled} rows={6} maxLength={4096}
        onChange={event => edit(event.target.value)} className="sli-ds-pre" style={{ resize: "vertical", minHeight: "9rem",
          color: "var(--sli-text)", background: "var(--sli-bg)", fontSize: "var(--sli-text-sm)", lineHeight: 1.55 }}/>
      <div style={row}>{macros[language].map(name => <Button className="sli-ds-chip sli-ds-mono" key={name}
        disabled={disabled} onClick={() => insert("{" + name + "}")}>{"{" + name + "}"}</Button>)}</div>
      <div style={row}>
        <Button variant="primary" disabled={disabled || !valid || original === body} onClick={() => save.mutate()}>{t("notify.save")}</Button>
        <Button disabled={disabled || body === data.defaults[language]} onClick={() => edit(data.defaults[language])}>{t("notify.originalMessage")}</Button>
        {save.isSuccess && <span role="status">{t("notify.savedAt", { time: formatDateTime(new Date(save.submittedAt).toISOString(), timeZone, { timeOnly: true }) })}</span>}
        {save.isError && <span role="alert">{save.error instanceof ApiResponseError || save.error instanceof TypeError ?
          ruleError(save.error, "notify.templateFailed") : save.error.message}</span>}
      </div>
      {!valid ? <span role="alert">{t("notify.invalidTemplate")}</span> :
        canEdit && <Bubble key={key} kind={kind} language={language} body={body}/>}
    </section>
  </div>;
}

function Bubble({ kind, language, body }: Template) {
  const { timeZone } = useTimeZone();
  const [value, setValue] = useState(body);
  useEffect(() => {
    const timer = setTimeout(() => setValue(body), 300);
    return () => clearTimeout(timer);
  }, [body]);
  const preview = useQuery({
    queryKey: ["notification-preview", kind, language, value], gcTime: 0, retry: false,
    queryFn: ({ signal }) => requestRules<Preview>("/templates/preview", { kind, language, body: value }, signal),
  });
  if (value !== body || preview.isPending) return <StateView state="loading"/>;
  if (preview.isError) return <div role="alert">{preview.error instanceof ApiResponseError || preview.error instanceof TypeError ?
    ruleError(preview.error, "notify.templatePreviewFailed") : preview.error.message}
    <Button onClick={() => void preview.refetch()}>{t("state.retry")}</Button></div>;
  const message = preview.data.preview;
  if (!message) return <div role="status">{t("notify.noPreview")}</div>;
  const labels = language === "en" ? en : ru;
  const problem = message.link.startsWith("/app/report/security.problems?");
  const [first, ...lines] = message.text.split("\n");
  return <section style={{ display: "grid", gap: "var(--sli-space-2)", minWidth: 0 }}>
    <h3 className="sli-ds-muted" style={{ margin: 0, fontSize: "var(--sli-text-sm)" }}>{t("notify.templatePreview", {
      time: formatDateTime(message.time, timeZone, { withYear: false }),
    })}</h3>
    <div style={{ colorScheme: "dark", background: "var(--sli-bg)", padding: gap, borderRadius: "var(--sli-radius-lg)", minWidth: 0 }}>
      <div style={{ background: "var(--sli-surface-3)", color: "var(--sli-text)", maxWidth: "420px", padding: gap,
        borderRadius: "var(--sli-radius-lg) var(--sli-radius-lg) var(--sli-radius-lg) var(--sli-radius-xs)", overflowWrap: "anywhere" }}>
        <div style={{ whiteSpace: "pre-wrap" }}><strong>{first}</strong>{lines.length ? "\n" + lines.join("\n") : null}</div>
        <div className="sli-ds-muted" style={{ textAlign: "right", fontSize: "var(--sli-text-xs)" }}>
          {formatDateTime(message.time, timeZone, { timeOnly: true })}</div>
        <div lang={language} style={{ display: "grid", gridTemplateColumns: problem ? "repeat(2, minmax(0, 1fr))" : "1fr",
          gap: "var(--sli-space-1)", marginTop: "var(--sli-space-2)" }}>
          {problem && (["notify.templateTake", "notify.templateDefer", "notify.templateNormal"] as const).map(key =>
            <Button key={key} disabled style={{ background: "var(--sli-accent-soft)" }}>{labels[key]}</Button>)}
          <a className="sli-ds-button" style={{ display: "flex", background: "var(--sli-accent-soft)" }}
            href={message.link} target="_blank" rel="noreferrer">{labels["notify.templateOpen"]}</a>
        </div>
      </div>
    </div>
  </section>;
}
