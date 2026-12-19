import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Dialog, Heading, Modal, ModalOverlay } from "react-aria-components";
import { api, type AgentInstallPackageSettings } from "../../api/client";
import { Button, DataTable, StateView } from "../../design-system";
import { DateInput } from "../../design-system/PeriodPicker";
import { plural, t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";

type RegistrationKey = Awaited<ReturnType<typeof api.agentConsoleTokens>>["items"][number];

export function AgentRegistrationKeys({ sessionKey, timeZone, activeTotal }: { sessionKey: string; timeZone: string; activeTotal?: number }) {
  const tokens = useQuery({ queryKey: ["agent-console-tokens", sessionKey], queryFn: api.agentConsoleTokens,
    refetchInterval: 15_000, meta: { persist: false } });
  const [confirmation, setConfirmation] = useState<RegistrationKey>();
  const revoke = useMutation({ mutationFn: ({ id, packaged }: RegistrationKey) => packaged ? api.revokeAgentInstallPackage(id) : api.revokeAgentConsoleToken(id),
    onSuccess: () => {
      setConfirmation(undefined);
      return tokens.refetch();
    } });
  const date = (value: string) => formatDateTime(value, timeZone);
  const name = (key: RegistrationKey) => t(key.packaged ? "agents.console.packageKey" : "agents.console.registrationKey");
  const close = () => { if (!revoke.isPending) setConfirmation(undefined); };
  return <>
    {tokens.isLoading ? <StateView state="loading"/> : tokens.isError ? <div>
      <span role="alert">{t("agents.console.listError")}</span>{" "}
      <Button onClick={() => void tokens.refetch()}>{t("state.retry")}</Button>
    </div> : tokens.data?.items.length ? <DataTable caption={t("agents.console.keys")}
      footerControls={activeTotal != null && <span>{t("agents.console.activeTotal", { count: activeTotal })}</span>} rows={tokens.data.items} rowKey={(key) => key.id}
      columns={[
        { key: "date", label: t("agents.console.keyDate"), render: (key) => date(key.created_at) },
        { key: "name", label: t("agents.console.keyName"), render: name },
        { key: "connected", label: t("agents.console.keyComputers"), render: ({ connected: count }) =>
          plural(count, { one: t("agents.console.computers.one", { count }), few: t("agents.console.computers.few", { count }),
            many: t("agents.console.computers.many", { count }) }) },
        { key: "action", label: t("systemStatus.action"), render: (key) =>
          <Button disabled={revoke.isPending} onClick={() => { revoke.reset(); setConfirmation(key); }}>{t("agents.console.revoke")}</Button> },
      ]}/> : <p>{t("agents.console.noKeys")}</p>}
    {confirmation && <ModalOverlay className="sli-ds-modal" isOpen isDismissable={!revoke.isPending}
      onOpenChange={(open) => { if (!open) close(); }}>
      <Modal className="sli-ds-modal__panel"><Dialog aria-label={t("agents.console.revoke")}>
        <div className="sli-ds-modal__head"><Heading slot="title">{t("agents.console.revoke")}</Heading></div>
        <div className="sli-ds-modal__body">
          <p>{t("agents.console.confirmRevoke", { name: name(confirmation), date: date(confirmation.created_at) })}</p>
          {revoke.isError && <p role="alert">{t("agents.console.revokeError")}</p>}
        </div>
        <div className="sli-ds-modal__footer">
          <Button disabled={revoke.isPending} onClick={close}>{t("agents.cancel")}</Button>
          <Button variant="primary" disabled={revoke.isPending} onClick={() => revoke.mutate(confirmation)}>{t("agents.console.revoke")}</Button>
        </div>
      </Dialog></Modal>
    </ModalOverlay>}
  </>;
}

export function AgentRegistrationLimits({ sessionKey, timeZone }: { sessionKey: string; timeZone: string }) {
  const client = useQueryClient();
  const queryKey = ["agent-install-package-limits", sessionKey];
  const settings = useQuery({ queryKey, queryFn: api.agentInstallPackage, meta: { persist: false }, gcTime: 0 });
  const [limitDraft, setLimit] = useState<string>();
  const [expiryDraft, setExpiry] = useState<string>();
  const [savedAt, setSavedAt] = useState<string>();
  const savedLimit = settings.data?.host_limit?.toString() ?? "";
  const savedExpiry = settings.data?.expires_at?.slice(0, 10) ?? "";
  const limit = limitDraft ?? savedLimit;
  const expiry = expiryDraft ?? savedExpiry;
  const changed = limit !== savedLimit || expiry !== savedExpiry;
  const save = useMutation({ mutationFn: api.configureAgentInstallPackage, onSuccess: (result) => {
    client.setQueryData(queryKey, result);
    setLimit(undefined);
    setExpiry(undefined);
    setSavedAt(new Date().toISOString());
  } });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!changed || save.isPending || !event.currentTarget.checkValidity()) return;
    const input: AgentInstallPackageSettings = {};
    if (limit !== savedLimit) input.host_limit = limit ? Number(limit) : null;
    if (expiry !== savedExpiry) input.expires_at = expiry ? expiry + "T23:59:59.999Z" : null;
    save.mutate(input);
  }

  if (settings.isLoading) return <StateView state="loading"/>;
  if (settings.isError) return <div>
    <span role="alert">{t("agents.console.limitsLoadError")}</span>{" "}
    <Button onClick={() => void settings.refetch()}>{t("state.retry")}</Button>
  </div>;
  return <form className="sli-ds-form" onSubmit={submit}>
    <fieldset className="sli-ds-form__fields" disabled={save.isPending}>
      <div className="sli-ds-field">
        <label htmlFor="agent-console-limit">{t("agents.console.hostLimit")}</label>
        <input id="agent-console-limit" type="number" min={1} max={2147483647} value={limit}
          onChange={(event) => { setLimit(event.target.value); setSavedAt(undefined); save.reset(); }}/>
      </div>
      <div className="sli-ds-field">
        <label htmlFor="agent-console-expiry">{t("agents.console.expiry")}</label>
        <DateInput id="agent-console-expiry" label={t("agents.console.expiry")} precision="date" value={expiry}
          onChange={(value) => { setExpiry(value); setSavedAt(undefined); save.reset(); }}/>
      </div>
    </fieldset>
    <div className="sli-ds-form__actions">
      <Button variant="primary" type="submit" disabled={!changed || save.isPending}>{t("agents.saveAudit")}</Button>
      {savedAt && <span role="status">{t("agents.auditSavedAt", { time: formatDateTime(savedAt, timeZone, { timeOnly: true }) })}</span>}
    </div>
    {save.isError && <p role="alert">{t("agents.console.limitsSaveError")}</p>}
  </form>;
}
