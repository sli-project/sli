import { useState } from "react";
import { api } from "../../api/client";
import { Button, Checkbox } from "../../design-system";
import { t, type MessageKey } from "../../i18n";
import { formatNumber } from "../../shared/format";
import { useDateFormatters } from "../../design-system/useDateFormatters";

type SpnStatus = {
  agent_id: string; source_instance_id: string; expected_revision: number; spn_revision: number; enabled: boolean;
  state: string; received_at?: string; policy_state?: string; journal_state?: string;
  days?: { day: string; count: number }[];
};

const states: Record<string, MessageKey> = {
  offline: "file-audit.spn.offline", blocked: "file-audit.spn.blocked", upgrade: "file-audit.spn.upgrade",
  changed: "file-audit.spn.changed", off: "file-audit.spn.off", waiting: "file-audit.spn.waiting",
  stale: "file-audit.spn.stale", observed: "file-audit.spn.observed",
};
const journal: Record<string, MessageKey> = {
  ok: "file-audit.spn.ok", denied: "file-audit.spn.denied", unavailable: "file-audit.spn.unavailable",
  gap: "file-audit.spn.gap", partial: "file-audit.spn.partial",
};

export function ServerSpnAudit({ status, source, server, refresh }: {
  status: unknown; source: string; server?: string; refresh: () => void;
}) {
  const { formatCell } = useDateFormatters();
  const [selection, setSelection] = useState<{ target: string; value: boolean }>();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const item = status as SpnStatus | undefined;
  if (!item || !server || !item.agent_id || item.source_instance_id !== source || !Object.hasOwn(states, item.state)
      || !Number.isSafeInteger(item.expected_revision) || !Number.isSafeInteger(item.spn_revision)) return null;
  const { agent_id, source_instance_id, expected_revision, spn_revision, enabled } = item;
  const target = JSON.stringify([agent_id, source_instance_id, expected_revision, spn_revision]);
  const checked = selection?.target === target ? selection.value : enabled;
  async function save() {
    if (busy || checked === enabled) return;
    setBusy(true);
    setFailed(false);
    try {
      const result = await api.agentAction("file-audit", { agent_id, source_instance_id, expected_revision,
        action: "file_server_spn", spn_revision, enabled: checked }) as { spn_revision?: number; enabled?: boolean };
      if (result?.spn_revision !== spn_revision + 1 || result.enabled !== checked) throw new Error();
    } catch { setFailed(true); }
    finally { setBusy(false); setSelection(undefined); refresh(); }
  }
  return <details>
    <summary>{t("file-audit.spn.title", { server })} · {t(states[item.state])}</summary>
    <p>{t("file-audit.spn.scope")}</p>
    {item.state === "observed" && <>
      <p>{t(item.policy_state === "enabled" ? "file-audit.spn.policyOn" :
        item.policy_state === "disabled" ? "file-audit.spn.policyOff" : "file-audit.spn.policyUnknown")}</p>
      <p>{t(item.journal_state && Object.hasOwn(journal, item.journal_state)
        ? journal[item.journal_state] : "file-audit.spn.unavailable")}</p>
    </>}
    {item.received_at && <p>{t("file-audit.spn.received")} · {formatCell(item.received_at, "datetime")}</p>}
    {item.days?.length ? <ul>{item.days.map(row =>
      <li key={row.day}>{row.day} UTC · {formatNumber(row.count)}</li>)}</ul>
      : item.state === "observed" && item.journal_state === "ok" && <p>{t("file-audit.spn.noData")}</p>}
    {(enabled || item.state === "off") && <>
      <Checkbox checked={checked} disabled={busy} onChange={event =>
        setSelection({ target, value: event.target.checked })}>{t("file-audit.spn.select")}</Checkbox>
      {checked !== enabled && <Button disabled={busy} onClick={save}>
        {t(checked ? "file-audit.spn.enable" : "file-audit.spn.disable")}</Button>}
    </>}
    {failed && <p role="alert">{t("file-audit.spn.retry")}</p>}
  </details>;
}
