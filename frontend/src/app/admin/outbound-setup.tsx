import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, ApiResponseError } from "../../api/client";
import type { NotificationChannel, NotificationSeverity, NotificationSubscription, OutboundKind, OutboundStatus } from "../../api/notification-types";
import { Button, DetailDrawer, StateView, useOverlays } from "../../design-system";
import { Checkbox } from "../../design-system/Checkbox";
import { Select } from "../../design-system/Select";
import { t } from "../../i18n";
import { ChannelTest, useNotificationTime } from "./channel-test";

type Props = {
  item: NotificationChannel; kind: OutboundKind; subscriptions: NotificationSubscription[];
  onClose: () => void; onRefresh: () => Promise<void>;
};

export function OutboundPanel(props: Props) {
  const { kind, item, onClose } = props;
  const title = t(`reports.v2.notifications.channels.columns.kind.labels.${kind}`);
  const [saved, setSaved] = useState("");
  const query = useQuery({ queryKey: ["outbound", kind, item.revision], retry: false, refetchOnWindowFocus: false,
    queryFn: () => api.outboundStatus(kind, item.revision) });
  if (!query.data || query.isError) return <DetailDrawer open title={title} onClose={onClose}>
    {query.isError ? <div role="alert">{t("notify.outbound.failed", { channel: title })}
      <Button onClick={() => void query.refetch()}>{t("state.retry")}</Button></div> : <StateView state="loading"/>}
  </DetailDrawer>;
  return <Form key={item.revision} {...props} title={title} initial={query.data} saved={saved} onSaved={setSaved}/>;
}

function Form({ kind, item, title, initial, subscriptions, saved, onSaved, onClose, onRefresh }: Props & {
  title: string; initial: OutboundStatus; saved: string; onSaved: (time: string) => void;
}) {
  const overlays = useOverlays();
  const time = useNotificationTime();
  const syslog = kind === "syslog";
  const address = "host" in initial ? initial.host : initial.url;
  const initialPort = "port" in initial ? String(initial.port) : "";
  const [endpoint, setEndpoint] = useState(address);
  const [port, setPort] = useState(initialPort);
  const [tls, setTls] = useState(item.tls_mode === "udp" ? "udp" as const : "tls" as const);
  const [secret, setSecret] = useState("");
  const [clear, setClear] = useState(false);
  const [enabled, setEnabled] = useState(item.enabled);
  const [minimum, setMinimum] = useState(item.minimum_severity ?? "low");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState("");
  const dirty = endpoint !== address || port !== initialPort || tls !== item.tls_mode || secret !== "" || clear ||
    enabled !== item.enabled || minimum !== (item.minimum_severity ?? "low");
  const validPort = Number.isInteger(Number(port)) && Number(port) > 0 && Number(port) <= 65535;
  const validUrl = /^https:\/\/[^\s#]+$/i.test(endpoint) && URL.canParse(endpoint) &&
    !new URL(endpoint).username && !new URL(endpoint).password;
  const valid = syslog ? !!endpoint.trim() && validPort : validUrl;
  async function save() {
    if (busy || !dirty || !valid) return;
    setFailure(""); setBusy(true); setSecret("");
    const common = { enabled, revision: item.revision, minimum_severity: minimum };
    try {
      await api.outboundSave(kind, syslog ? { ...common, host: endpoint.trim(), port: Number(port), tls_mode: tls }
        : { ...common, url: endpoint, secret, clear_secret: clear });
      onSaved(new Date().toISOString());
      await onRefresh();
    } catch (error) {
      setFailure(error instanceof ApiResponseError && error.status === 409 ? t("notify.conflict")
        : t("notify.outbound.saveFailed", { channel: title }));
    } finally { setBusy(false); }
  }
  const confirm = () => {
    if ((item.enabled && !enabled) || clear) overlays.openModal({
      title: t("notify.confirmDisable", { name: clear ? title + " HMAC-SHA256" : title }), body: null,
      footer: <><Button onClick={overlays.closeModal}>{t("notify.cancel")}</Button>
        <Button variant="primary" data-danger="true" onClick={() => { overlays.closeModal(); void save(); }}>{t("notify.confirm")}</Button></>,
    });
    else void save();
  };
  return <DetailDrawer open title={title} onClose={() => { if (!busy) onClose(); }} footer={<>
    <Button disabled={busy} onClick={onClose}>{t("notify.cancel")}</Button>
    <Button variant="primary" disabled={busy || !dirty || !valid} onClick={confirm}>{t("notify.save")}</Button>
  </>}>
    <div className="sli-ds-field"><label htmlFor="outbound-endpoint">{syslog ? t("notify.outbound.host") : t("notify.outbound.url")}</label>
      <input id="outbound-endpoint" type={syslog ? "text" : "url"} disabled={busy} autoComplete="off"
        value={endpoint} maxLength={syslog ? 253 : 2048} onChange={event => setEndpoint(event.target.value)}/>
      {!syslog && endpoint && !validUrl && <span className="sli-ds-field__error" role="alert">{t("notify.outbound.https")}</span>}
    </div>
    {syslog ? <>
      <div className="sli-ds-field"><label htmlFor="outbound-mode">{t("notify.outbound.transport")}</label>
        <Select id="outbound-mode" label={t("notify.outbound.transport")} disabled={busy} value={tls}
          onChange={value => {
            if (port === (tls === "tls" ? "6514" : "514")) setPort(value === "tls" ? "6514" : "514");
            setTls(value === "tls" ? "tls" : "udp");
          }} options={[{ value: "tls", label: "TCP / TLS" }, { value: "udp", label: "UDP" }]}/></div>
      <div className="sli-ds-field" data-width="compact"><label htmlFor="outbound-port">{t("notify.smtp.port")}</label>
        <input id="outbound-port" type="number" disabled={busy} min={1} max={65535} value={port} onChange={event => setPort(event.target.value)}/>
        {!validPort && <span role="alert" className="sli-ds-field__error">{t("notify.smtp.invalidPort")}</span>}</div>
    </> : <>
      <div className="sli-ds-field"><label htmlFor="outbound-secret">{t("notify.outbound.secret")}</label>
        <input id="outbound-secret" type="password" disabled={busy || clear} autoComplete="new-password" maxLength={1024}
          value={secret} onChange={event => setSecret(event.target.value)}/></div>
      {"secret_set" in initial && initial.secret_set && <Checkbox checked={clear} disabled={busy}
        onChange={event => { setSecret(""); setClear(event.target.checked); }}>{t("notify.outbound.clear")}</Checkbox>}
    </>}
    <div className="sli-ds-field"><label htmlFor="outbound-minimum">{t("notify.severityFrom")}</label>
      <Select id="outbound-minimum" label={t("notify.severityFrom")} disabled={busy} value={minimum}
        onChange={value => setMinimum(value as NotificationSeverity)}
        options={(["low", "medium", "high", "critical"] as const).map(value => ({ value, label: t(`shell.severity.${value}`) }))}/></div>
    <Checkbox checked={enabled} disabled={busy} onChange={event => setEnabled(event.target.checked)}>{t("notify.enabled")}</Checkbox>
    {failure ? <div role="alert">{failure}</div> : saved && !dirty && <span role="status">{t("notify.savedAt", { time: time(saved) })}</span>}
    <ChannelTest channel={kind} subscriptions={subscriptions} enabled={!busy && !dirty && item.enabled} onRefresh={onRefresh}/>
  </DetailDrawer>;
}
