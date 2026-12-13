import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Dialog, Heading, Modal, ModalOverlay } from "react-aria-components";
import { api, ApiResponseError, type AgentInstallPackage } from "../../api/client";
import { Button } from "../../design-system";
import { t } from "../../i18n";
import { agentHostName } from "./agent-actions";

export function AgentConsoleEnrollment({ onClose }: { onClose: () => void }) {
  const [ready, setReady] = useState<AgentInstallPackage>();
  const [serverUrl, setServerUrl] = useState("");
  const [editing, setEditing] = useState(false);
  const [addressStatus, setAddressStatus] = useState<"loading" | "loaded" | "failed">("loading");
  const [attempt, setAttempt] = useState(0);
  const [addressError, setAddressError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [copyState, setCopyState] = useState<"copied" | "failed">();
  const [downloadedAt, setDownloadedAt] = useState<number>();
  const mounted = useRef(false);
  const changed = serverUrl.trim() !== (ready?.server_url ?? "");
  const checksum = changed ? undefined : ready?.sha256;

  const waiting = useQuery({
    queryKey: ["agent-enrollment-wait", downloadedAt],
    queryFn: () => api.agents(),
    enabled: downloadedAt !== undefined,
    refetchInterval: 5_000,
    refetchIntervalInBackground: true,
    refetchOnWindowFocus: false,
    retry: false,
    gcTime: 0,
    meta: { persist: false },
  });
  // Enrollment records the agent's first contact at creation. A later heartbeat
  // from an existing registration does not indicate a new computer.
  const connected = waiting.data?.items.filter((agent) => agent.status === "active" && agent.last_seen &&
    agent.created_at && Date.parse(agent.created_at) > (downloadedAt ?? Infinity)) ?? [];

  useEffect(() => {
    mounted.current = true;
    let active = true;
    api.agentInstallPackage().then((packageInfo) => {
      if (!active) return;
      setReady(packageInfo);
      // The API checks the certificate and that the requested name resolves to this server.
      const preferred = packageInfo.preferred_server_url;
      const initialUrl = preferred && preferred.replace(/\/$/, "") === window.location.origin
        ? preferred : packageInfo.server_url ?? "";
      setServerUrl(initialUrl);
      setEditing(!initialUrl.trim());
      setAddressStatus("loaded");
      if (!packageInfo.package_url) setError(t("agents.console.packageError"));
    }, () => {
      if (active) setAddressStatus("failed");
    });
    return () => { active = false; mounted.current = false; };
  }, [attempt]);

  async function download() {
    if (busy || !serverUrl.trim() || addressStatus !== "loaded") return;
    let packageInfo = ready;
    if (changed) {
      setBusy(true);
      setError(undefined);
      setAddressError(undefined);
      try {
        packageInfo = await api.configureAgentInstallPackage({ server_url: serverUrl.trim() });
        if (!mounted.current) return;
        setReady(packageInfo);
        setServerUrl(packageInfo.server_url ?? "");
      } catch (failure) {
        if (!mounted.current) return;
        if (failure instanceof ApiResponseError && failure.code === "invalid_agent_console_server_url") {
          const names = failure.payload?.allowed_hosts;
          const hosts = Array.isArray(names) ? names.filter((name): name is string => typeof name === "string") : [];
          setAddressError(hosts.length ? t("agents.console.serverUrlInvalid", { hosts: hosts.join(", ") }) : t("agents.console.serverUrlNoHosts"));
          setEditing(true);
        } else {
          setError(t(failure instanceof ApiResponseError && failure.code === "agent_console_package_unavailable"
            ? "agents.console.packageError" : "agents.console.saveError"));
        }
        return;
      } finally {
        if (mounted.current) setBusy(false);
      }
    }
    if (!packageInfo?.package_url) return;
    const link = document.createElement("a");
    link.href = packageInfo.package_url;
    const startedAt = Date.now();
    link.click();
    setEditing(false);
    setDownloadedAt(startedAt);
  }

  async function copyChecksum() {
    if (!checksum) return;
    try {
      await navigator.clipboard.writeText(checksum);
      setCopyState("copied");
    } catch {
      setCopyState("failed");
    }
  }

  return <ModalOverlay className="sli-ds-modal" isOpen isDismissable onOpenChange={(open) => { if (!open) onClose(); }}>
    <Modal className="sli-ds-modal__panel"><Dialog aria-label={t("agents.addComputer")}>
      <form onSubmit={(event) => { event.preventDefault(); void download(); }}>
        <div className="sli-ds-modal__head"><Heading slot="title">{t("agents.addComputer")}</Heading></div>
        <div className="sli-ds-modal__body">
          <ol>
            <li>{t("agents.console.step.download")}</li>
            <li>{t("agents.console.step.run")}</li>
            <li>{t("agents.console.step.list")}</li>
          </ol>
          <div><Button variant="primary" type="submit"
            disabled={busy || addressStatus !== "loaded" || !serverUrl.trim() || (!changed && !ready?.package_url)}>{t("agents.console.download")}</Button></div>
          {addressStatus === "loaded" && serverUrl && <div className="sli-ds-form__actions">
            <span>{t("agents.console.connectTo")} <b>{serverUrl}</b></span>
            <Button variant="ghost" aria-controls={editing ? "agent-console-server-url" : undefined}
              aria-expanded={editing} disabled={busy} onClick={() => setEditing(!editing)}>{t("agents.editCollection")}</Button>
          </div>}
          {(editing || (addressStatus === "loaded" && !serverUrl.trim())) && <div className="sli-ds-field">
            <label htmlFor="agent-console-server-url">{t("agents.console.serverUrl")}</label>
            <input id="agent-console-server-url" type="text" inputMode="url" autoComplete="off" spellCheck={false} maxLength={1024}
              value={serverUrl} disabled={busy} aria-invalid={!!addressError}
              aria-describedby={addressError ? "agent-console-address-error" : undefined}
              onChange={(event) => { setServerUrl(event.target.value); setAddressError(undefined); setCopyState(undefined); }}/>
            {addressError && <span className="sli-ds-field__error" id="agent-console-address-error" role="alert">{addressError}</span>}
          </div>}
          {checksum && <div className="sli-ds-form__actions">
            <span>{t("agents.console.checksum")} <code>{checksum.slice(0, 12)}…{checksum.slice(-12)}</code></span>
            <Button variant="ghost" onClick={() => void copyChecksum()}>{t("agents.copy")}</Button>
            {copyState === "copied" && <span role="status">{t("agents.copied")}</span>}
            {copyState === "failed" && <span role="alert">{t("agents.console.copyError")}</span>}
          </div>}
          {downloadedAt !== undefined && <div aria-live="polite">
            {connected.length ? connected.map((agent) => <div key={agent.id}>
              <a href={`/app/agents/${encodeURIComponent(agent.id)}`} target="_blank" rel="noopener">
                {t("agents.console.connected", { name: agentHostName(agent) })}
              </a>
            </div>) : <span>{t("agents.console.waiting")}</span>}
            {waiting.isError && <span role="alert">{t("agents.loadError")}</span>}
          </div>}
          {addressStatus === "failed" && <div>
            <span role="alert">{t("agents.console.serverUrlLoadError")}</span>{" "}
            <Button onClick={() => {
              setAddressStatus("loading");
              setAttempt((value) => value + 1);
            }}>{t("state.retry")}</Button>
          </div>}
          {error && <span role="alert">{error}</span>}
        </div>
        <div className="sli-ds-modal__footer"><Button onClick={onClose}>{t("agents.dismiss")}</Button></div>
      </form>
    </Dialog></Modal>
  </ModalOverlay>;
}
