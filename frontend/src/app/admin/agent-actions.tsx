import { Checkbox } from "../../design-system/Checkbox";
import { useId, useRef, useState } from "react";
import { Button, Dialog, Header, Heading, Menu, MenuItem, MenuSection, MenuTrigger, Modal, ModalOverlay, Popover, Separator } from "react-aria-components";
import type { AgentItem } from "../../api/client";
import { t, type MessageKey } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import "./agent-actions.css";

type ActionKind = "modules" | "policy" | "disable" | "revoke" | "rights-probe" | "remove";
type Confirmation = { title: string; message: MessageKey; kind: ActionKind; body: Record<string, unknown>; certificate?: string; auditEnable?: boolean };

const legacyDcChannels = ["Security", "System", "Directory Service"] as const;
const defaultDcChannels = [...legacyDcChannels, "Microsoft-Windows-PowerShell/Operational",
  "Microsoft-Windows-TaskScheduler/Operational", "DNS Server"] as const;

export const currentDcChannels = [...defaultDcChannels, "DFS Replication"] as const;
export const optionalDcChannels = ["Microsoft-Windows-LAPS/Operational", "Microsoft-Windows-DNSServer/Audit"] as const;
export const extendedDcChannels = [...currentDcChannels, ...optionalDcChannels] as const;
export const ntlmChannel = "Microsoft-Windows-NTLM/Operational";
export const authenticationPolicyChannel = "Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController";
export const smbAuditChannel = "Microsoft-Windows-SMBServer/Audit";
export const dcFirewallChannel = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall";
const firewallLiveIds = new Set([4954, 4957, 4958, 5027, 5028, 5157, 2004, 2005, 2006, 2008, 2009, 2010, 2032, 2033, 2084, 2097]);
const dcChannelExtensions = [ntlmChannel, authenticationPolicyChannel, smbAuditChannel, dcFirewallChannel] as const;
export const liveOnlyDcChannels = [...optionalDcChannels, ...dcChannelExtensions] as const;
export const managedDcChannels = [...currentDcChannels, ...liveOnlyDcChannels] as const;
export function dcPolicyChannels(configured: unknown) {
  if (!configured || typeof configured !== "object") return coreDcChannels(configured);
  const extensions = dcChannelExtensions.filter(name => Object.hasOwn(configured, name));
  const base = Object.fromEntries(Object.entries(configured).filter(([name]) => !extensions.some(extension => extension === name)));
  return [...coreDcChannels(base), ...extensions];
}
function coreDcChannels(configured: unknown) {
  if (configured && typeof configured === "object" && optionalDcChannels.some(name => Object.hasOwn(configured, name))) return extendedDcChannels;
  if (configured && typeof configured === "object" && Object.hasOwn(configured, "DFS Replication")) return currentDcChannels;
  if (configured && typeof configured === "object" && Object.keys(configured).length === legacyDcChannels.length
      && legacyDcChannels.every((channel) => Object.hasOwn(configured, channel))) return legacyDcChannels;
  return defaultDcChannels;
}

export const agentHostName = (agent: AgentItem) => [agent.host_name, agent.hostname]
  .map((name) => name?.trim())
  .find((name) => name && !/^(?:[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/i.test(name)
    && !["localhost", "unknown"].includes(name.toLowerCase())) || t("agents.unknownHost");
export const agentModuleName = (module: string) => module === "sli.workstations" ? t("agents.moduleWorkstations") : module === "sli.windows.ad-dc" ? t("agents.moduleDc")
  : module === "sli.windows.ad-dc-history" ? t("agents.moduleDcHistory")
  : module === "sli.ad-snapshot" ? t("agents.moduleAdSnapshot") : module === "sli.gpo-snapshot" ? t("agents.moduleGpoSnapshot") : module;
export const agentHasDcAudit = (agent: AgentItem) => (agent.machine_role == null || agent.machine_role === "domain_controller") && agent.assigned_modules.some((module) =>
  typeof module === "string" ? module === "sli.windows.ad-dc" : module.module_id === "sli.windows.ad-dc" && module.enabled);

export function AgentActions({ agent, busy, change, openAudit, canRemove = false, timeZone = "browser" }: {
  agent: AgentItem; busy: boolean; canRemove?: boolean; timeZone?: string; openAudit?: () => void;
  change: (kind: ActionKind, body: Record<string, unknown>) => void;
}) {
  const [confirmation, setConfirmation] = useState<Confirmation | null>(null);
  const [commandLine, setCommandLine] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const descriptionId = useId();
  const host = agentHostName(agent);
  const active = agent.status === "active";
  const collecting = (agent.collection_policy?.state ?? "active") === "active";
  const workstation = agent.assigned_modules.find((module) => typeof module === "string" ? module === "sli.workstations" : module.module_id === "sli.workstations");
  const dc = agent.assigned_modules.find((module) => typeof module === "string" ? module === "sli.windows.ad-dc" : module.module_id === "sli.windows.ad-dc");
  // Optional logs are live-only. Never send their flags or checkpoints to the history module.
  const live = typeof dc === "object" ? dcPolicyChannels(dc.config.channels) : [];
  const history = typeof dc === "object" && live.some(name => !currentDcChannels.some(standard => standard === name))
    ? Object.fromEntries(live.filter(name => currentDcChannels.some(standard => standard === name))
      .map(channel => [channel, (dc.config.channels as Record<string, unknown>)[channel] === true]))
    : undefined;
  const canAssignWorkstations = !workstation && !agentHasDcAudit(agent);
  const canAssignDc = !dc && !(typeof workstation === "string" || workstation?.enabled);
  const certificates = agent.certificates.filter((cert) => !cert.revoked_at);
  const closeConfirmation = () => {
    setConfirmation(null);
    requestAnimationFrame(() => trigger.current?.focus());
  };
  const confirmPolicy = (state: "active" | "paused" | "drain") => setConfirmation({
    title: t(state === "active" ? "agents.resume" : state === "drain" ? "agents.drain" : "agents.pause"),
    message: state === "active" ? "agents.confirmResume" : state === "drain" ? "agents.confirmDrain" : "agents.confirmPause",
    kind: "policy", body: { agent_id: agent.id, expected_revision: agent.policy_revision, collection_policy: { state } },
  });
  return <>
    <MenuTrigger>
      <Button ref={trigger} className="sli-ds-button" aria-label={t("agents.actionsFor", { host })}>{t("agents.actions")}</Button>
      <Popover className="agent-actions-popover" placement="bottom end">
        <Menu className="agent-actions-menu" aria-label={t("agents.actionsFor", { host })}>
          <MenuSection>
            <Header>{t("agents.collection")}</Header>
            <MenuItem id="collection" isDisabled={!active || busy} onAction={() => confirmPolicy(collecting ? "paused" : "active")}>{t(collecting ? "agents.pause" : "agents.resume")}</MenuItem>
            {collecting ? <MenuItem id="drain" isDisabled={!active || busy} onAction={() => confirmPolicy("drain")}>{t("agents.drain")}</MenuItem> : null}
            <MenuItem id="probe" isDisabled={!active || busy || Boolean(agent.rights_probe.pending)} onAction={() => change("rights-probe", { agent_id: agent.id })}>{t("agents.checkAccess")}</MenuItem>
            {typeof dc === "object" && dc.enabled ? <MenuItem id="backfill-dc" isDisabled={!active || busy || agent.dc_collection_suspended === true || (history !== undefined && !Object.values(history).some(Boolean))} onAction={() => {
              const generation = crypto.randomUUID();
              const allowed = dc.config.allow_event_ids;
              change("modules", { agent_id: agent.id, module_id: "sli.windows.ad-dc-history", enabled: true, expected_revision: agent.policy_revision,
                config: { ...dc.config, ...(history ? { channels: history } : {}), initial_read_hours: "all", batch_size: 4, history_before_utc: new Date().toISOString(),
                  ...(Array.isArray(allowed) ? { allow_event_ids: allowed.filter(id => !firewallLiveIds.has(id)) } : {}),
                  channel_generations: Object.fromEntries(dcPolicyChannels(history ?? dc.config.channels).map((channel) => [channel, generation])) } });
            }}>{t(history ? "agents.backfillDcStandard" : "agents.backfillDc")}</MenuItem> : null}
            {openAudit ? <MenuItem id="windows-audit" onAction={openAudit}>{t("agents.windowsAudit")}</MenuItem>
              : !agentHasDcAudit(agent) ? <MenuItem id="windows-audit" isDisabled={!active || busy} onAction={() => {
              const enable = !agent.collection_policy?.manage_windows_audit;
              setCommandLine(Boolean(agent.collection_policy?.audit_process_command_line));
              setConfirmation({ title: t(enable ? "agents.auditEnable" : "agents.auditDisable"),
                message: enable ? "agents.auditConfirmEnable" : "agents.auditConfirmDisable", kind: "policy", auditEnable: enable,
                body: { agent_id: agent.id, expected_revision: agent.policy_revision,
                  collection_policy: { manage_windows_audit: enable } } });
            }}>{t(agent.collection_policy?.manage_windows_audit ? "agents.auditDisable" : "agents.auditEnable")}</MenuItem> : null}
          </MenuSection>
          {canAssignWorkstations || canAssignDc ? <MenuSection>
            <Header>{t("agents.modules")}</Header>
            {canAssignWorkstations ? <MenuItem id="assign-workstations" isDisabled={!active || busy} onAction={() => change("modules", { agent_id: agent.id, module_id: "sli.workstations", enabled: true, config: {}, expected_revision: agent.policy_revision })}>{t("agents.assignWorkstations")}</MenuItem> : null}
            {canAssignDc ? <MenuItem id="assign-dc" isDisabled={!active || busy} onAction={() => change("modules", { agent_id: agent.id, module_id: "sli.windows.ad-dc", enabled: true, config: { source_name: agent.host_id, connect_address: "localhost" }, expected_revision: agent.policy_revision })}>{t("agents.assignDc")}</MenuItem> : null}
          </MenuSection> : null}
          <Separator/>
          <MenuSection>
            <Header>{t("agents.destructiveActions")}</Header>
            {certificates.map((cert) => {
              const date = formatDateTime(cert.not_after, timeZone);
              const certificate = agent.certificates.length > 1 ? t("agents.certificateNumber", {
                number: agent.certificates.indexOf(cert) + 1, date,
              }) : t("agents.certificateExpires", { date });
              return <MenuItem key={cert.serial} id={`revoke:${cert.serial}`} className="agent-actions-danger" isDisabled={busy}
                onAction={() => setConfirmation({ title: t("agents.revoke"), message: "agents.confirmRevoke", kind: "revoke",
                  body: { agent_id: agent.id, serial: cert.serial }, certificate })}>
                {t("agents.revoke")} · {certificate}
              </MenuItem>;
            })}
            <MenuItem id="disable" className="agent-actions-danger" isDisabled={!active || busy} onAction={() => setConfirmation({ title: t("agents.disable"), message: "agents.confirmDisable", kind: "disable", body: { agent_id: agent.id } })}>{t("agents.disable")}</MenuItem>
            {canRemove ? <MenuItem id="remove" className="agent-actions-danger" isDisabled={busy || Boolean(agent.removal)} onAction={() => setConfirmation({ title: t("agents.remove"), message: "agents.confirmRemove", kind: "remove", body: { operation_id: crypto.randomUUID(), agent_ids: [agent.id] } })}>{t("agents.remove")}</MenuItem> : null}
          </MenuSection>
        </Menu>
      </Popover>
    </MenuTrigger>
    <ModalOverlay className="sli-ds-modal" isOpen={Boolean(confirmation)} isDismissable onOpenChange={(open) => { if (!open) closeConfirmation(); }}>
      <Modal className="sli-ds-modal__panel">
        <Dialog className="agent-confirmation" aria-describedby={descriptionId}>
          {confirmation ? <>
            <Heading slot="title" level={2}>{t("agents.confirmTitle", { action: confirmation.title, host })}</Heading>
            {confirmation.certificate ? <p>{confirmation.certificate}</p> : null}
            <p id={descriptionId}>{t(confirmation.message)}</p>
            {confirmation.auditEnable ? <Checkbox checked={commandLine} disabled={busy} onChange={(event) => setCommandLine(event.target.checked)}>{t("agents.auditCommandLineConsent")}</Checkbox> : null}
            <div className="agent-confirmation-actions">
              <Button className="sli-ds-button" autoFocus onPress={closeConfirmation}>{t("agents.cancel")}</Button>
              <Button className="sli-ds-button" data-danger={confirmation.kind === "disable" || confirmation.kind === "revoke" || confirmation.kind === "remove" || undefined} isDisabled={busy} onPress={() => {
                if (busy) return;
                const body = confirmation.auditEnable === undefined ? confirmation.body : { ...confirmation.body,
                  collection_policy: { manage_windows_audit: confirmation.auditEnable,
                    audit_process_command_line: confirmation.auditEnable && commandLine } };
                change(confirmation.kind, body);
                closeConfirmation();
              }}>{confirmation.title}</Button>
            </div>
          </> : null}
        </Dialog>
      </Modal>
    </ModalOverlay>
  </>;
}
