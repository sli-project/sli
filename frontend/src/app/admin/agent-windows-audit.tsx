import { Checkbox } from "../../design-system/Checkbox";
import { useState } from "react";
import { Button, Dialog, Heading, Modal, ModalOverlay } from "react-aria-components";
import type { AgentItem, AgentWindowsAudit } from "../../api/client";
import { isApplyingCollectionPolicy } from "./agent-state";
import { Button as ControlButton, DataTable, type TableColumn } from "../../design-system";
import { t, type MessageKey } from "../../i18n";
import { isValidTimeZone, zonedParts } from "../../shared/date-time";
import { agentHasDcAudit } from "./agent-actions";
import { auditPlanLabel } from "./agent-audit-plan";
import { AuditPurpose } from "./agent-audit-explanations";

export function auditGroupPolicyStatus(report?: AgentItem["windows_audit"]) {
  if (report?.management_state !== "blocked") return null;
  const families = Object.values(report.families ?? {});
  const rows = families.flatMap((family) => family?.required ?? []).filter((row) => row.state === "managed_by_gpo");
  if (!rows.length && !families.some((family) => family?.state === "managed_by_gpo")) return null;
  const names = [...new Set(rows.flatMap((row) => row.policy_name ? [row.policy_name] : []))];
  return names.length ? t("agents.auditBlockedByNamedPolicy", { name: names.join(", ") }) : t("agents.auditBlockedByPolicy");
}

const subcategoryKeys: Record<string, MessageKey> = {
  logon: "agents.auditSubcategory.logon", logoff: "agents.auditSubcategory.logoff",
  process_creation: "agents.auditSubcategory.process_creation",
  security_group_management: "agents.auditSubcategory.security_group_management",
  security_system_extension: "agents.auditSubcategory.security_system_extension",
  other_object_access: "agents.auditSubcategory.other_object_access",
  audit_policy_change: "agents.auditSubcategory.audit_policy_change", pnp_activity: "agents.auditSubcategory.pnp_activity",
  kerberos_authentication_service: "agents.auditSubcategory.kerberos_authentication_service",
  kerberos_service_ticket_operations: "agents.auditSubcategory.kerberos_service_ticket_operations",
  credential_validation: "agents.auditSubcategory.credential_validation",
  user_account_management: "agents.auditSubcategory.user_account_management",
  computer_account_management: "agents.auditSubcategory.computer_account_management",
  directory_service_changes: "agents.auditSubcategory.directory_service_changes",
  directory_service_access: "agents.auditSubcategory.directory_service_access",
  other_account_management: "agents.auditSubcategory.other_account_management",
  authentication_policy_change: "agents.auditSubcategory.authentication_policy_change",
  authorization_policy_change: "agents.auditSubcategory.authorization_policy_change",
  domain_root_sacl: "agents.auditSubcategory.domain_root_sacl",
};
type AuditRow = NonNullable<AgentWindowsAudit["families"]["domain_controller"]>["required"][number];
const detectionKeys: Record<number, MessageKey> = {
  1: "security.problems.presentation.qw.password-brute-force.title",
  2: "security.problems.presentation.qw.password-spray.title",
  3: "security.problems.presentation.qw.password-success.title",
  4: "security.problems.presentation.kerberoasting_title",
  5: "security.problems.presentation.asrep_title",
  6: "security.problems.presentation.privilege_title",
  8: "security.problems.presentation.t109.audit-disabled.title",
  10: "agents.auditDetection10",
};
function auditPurposes(row: AuditRow) {
  return [...(row.detections ?? []).flatMap((number) => detectionKeys[number] ? [t(detectionKeys[number])] : []),
    row.domain_changes || row.subcategory === "domain_root_sacl" ? t("agents.auditAdChange") : ""].filter(Boolean);
}
function auditMaskLabel(success: boolean | null, failure: boolean | null) {
  return t(success === null || failure === null ? "agents.auditMask.unknown" : success && failure ? "agents.auditMask.both"
    : success ? "agents.auditMask.success" : failure ? "agents.auditMask.failure" : "agents.auditMask.none");
}

function auditMatch(row: AuditRow) {
  if (row.subcategory === "domain_root_sacl") {
    if (row.state === "ok") return true;
    if (row.state === "missing" || row.state === "restored") return false;
  }
  return row.actual_success == null || row.actual_failure == null ? null
    : (!row.success || row.actual_success) && (!row.failure || row.actual_failure);
}

export function AgentWindowsAuditStatus({ agent, change, busy = false, timeZone = "browser", savedAt, diagnosticsOnly = false }: {
  agent: AgentItem; change?: (kind: "policy", body: Record<string, unknown>) => void; busy?: boolean; timeZone?: string; savedAt?: string;
  diagnosticsOnly?: boolean;
}) {
  const [confirmRestore, setConfirmRestore] = useState(false);
  const [confirmDomain, setConfirmDomain] = useState(false);
  const [copyState, setCopyState] = useState<"copied" | "error">();
  const [expandedRow, setExpandedRow] = useState<string | null>(null);
  const [showMatches, setShowMatches] = useState(false);
  const report = agent.windows_audit?.policy_revision === agent.policy_revision ? agent.windows_audit as AgentWindowsAudit : null;
  const dc = agentHasDcAudit(agent);
  const planned = dc && (agent.windows_audit?.dc_audit_support === "v1" || agent.collection_policy?.dc_audit_groups !== undefined);
  const managed = agent.collection_policy?.manage_windows_audit === true;
  const [auditEnabled, setAuditEnabled] = useState(managed);
  const families = Object.entries(report?.families ?? {})
    .filter(([key]) => key !== "domain_controller" || dc).map(([, family]) => family);
  const auditCurrent = !planned || agent.audit_plan_ready === true;
  const rows = [...new Map(families.flatMap((family) => family?.required ?? []).map((row) => [row.guid, row])).values()]
    .map((row): AuditRow => auditCurrent ? row : {
      ...row, state: "unknown", actual_success: null, actual_failure: null, policy_name: null, enabled_at: null,
    });
  const mismatches = rows.filter((row) => auditMatch(row) === false);
  const unknown = rows.filter((row) => auditMatch(row) === null);
  const matches = rows.filter((row) => auditMatch(row) === true);
  const policyNames = [...new Set(families.flatMap((family) => family?.required ?? [])
    .filter((row) => row.state === "managed_by_gpo" && row.policy_name).map((row) => row.policy_name))];
  const policyManaged = auditCurrent && (rows.some((row) => row.state === "managed_by_gpo")
    || families.some((family) => family?.state === "managed_by_gpo"));
  const hasDomainRoot = rows.some((row) => row.subcategory === "domain_root_sacl");
  const hasDomainConsent = agent.collection_policy?.manage_domain_root_sacl === true;
  const send = (enable: boolean, domainConsent = false) => change?.("policy", { agent_id: agent.id, expected_revision: agent.policy_revision,
    collection_policy: { manage_windows_audit: enable,
      ...(domainConsent || dc || hasDomainConsent ? { manage_domain_root_sacl: domainConsent } : {}),
      ...(!domainConsent && (dc || !enable) ? { audit_process_command_line: false } : {}) } });
  const subcategoryKey = (row: AuditRow) => Object.hasOwn(subcategoryKeys, row.subcategory) ? subcategoryKeys[row.subcategory] : undefined;
  const name = (row: AuditRow) => {
    const key = subcategoryKey(row);
    return key ? t(key) : planned ? auditPlanLabel(row.subcategory) : t("agents.auditUnknownSubcategory");
  };
  const auditTime = (value: string) => {
    if (!Number.isFinite(Date.parse(value)) || !(timeZone === "browser" || isValidTimeZone(timeZone))) return "—";
    const parts = zonedParts(new Date(value), timeZone);
    return `${parts.hour}:${parts.minute}`;
  };
  const columns: TableColumn<AuditRow>[] = [
    { key: "subcategory", label: t("agents.auditWhat"), width: planned ? "25%" : "50%", wrap: planned, render: (row) => {
      if (planned || !auditPurposes(row).length) return name(row);
      const expanded = expandedRow === row.guid;
      return <ControlButton variant="ghost" aria-expanded={expanded} onClick={() => {
        setExpandedRow(expanded ? null : row.guid);
      }}><span aria-hidden="true">{expanded ? "▾" : "▸"}</span>{name(row)}</ControlButton>;
    } },
    ...(planned ? [{ key: "purpose", label: t("agents.auditWhy.column"), width: "38%", wrap: true,
      render: (row: AuditRow) => <AuditPurpose check={{ name: row.subcategory, detections: row.detections, domain_changes: row.domain_changes }}/> }] : []),
    { key: "actual", label: t("agents.auditNow"), wrap: planned, render: (row) => {
      const match = auditMatch(row);
      const current = row.subcategory === "domain_root_sacl"
        ? t(row.state === "ok" ? "agents.auditRoot.ok" : row.state === "restored" ? "agents.auditRoot.restored"
          : row.state === "missing" ? "agents.auditRoot.missing" : "table.noValue")
        : match === null ? t("table.noValue") : auditMaskLabel(row.actual_success, row.actual_failure);
      return <>{match !== null ? <><span role="img" aria-label={t(match ? "agents.auditMatch" : "agents.auditMismatch")}>{match ? "✓" : "✕"}</span>{" "}</> : null}
        {current}
        {planned && row.state === "managed_by_gpo" ? <div>{auditPlanLabel(row.state)}{row.policy_name ? ` · ${row.policy_name}` : ""}</div> : null}
        {row.enabled_at ? <> · {t("agents.auditEnabledAt", { time: auditTime(row.enabled_at) })}</> : null}</>;
    } },
    { key: "required", label: t("agents.auditNeeded"), render: (row) => row.subcategory === "domain_root_sacl"
      ? t("agents.auditRoot.ok") : auditMaskLabel(row.success, row.failure) },
  ];
  const expandedContent = (row: AuditRow) => {
    if (expandedRow !== row.guid) return null;
    const purposes = auditPurposes(row);
    return purposes.length ? <ul>{[...new Set(purposes)].map((purpose) => <li key={purpose}>{purpose}</li>)}</ul> : null;
  };
  const guidPattern = /^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$/i;
  const subcategoryTarget = (row: AuditRow) => {
    const trimmed = row.guid?.trim();
    if (trimmed && guidPattern.test(trimmed)) return `{${trimmed.replace(/^\{|\}$/g, "")}}`;
    return `"${name(row)}"`;
  };
  const commands = mismatches.filter((row) => row.state !== "managed_by_gpo" && row.subcategory !== "domain_root_sacl" && subcategoryKey(row))
    .map((row) => `auditpol /set /subcategory:${subcategoryTarget(row)}${row.success ? " /success:enable" : ""}${row.failure ? " /failure:enable" : ""}`);
  const disabled = busy || agent.status !== "active" || !change;
  return <>
    {!diagnosticsOnly && (planned ? managed && <section className="sli-agent-audit-restore" aria-label={t("agents.auditPlan.restoreTitle")}>
      <h4>{t("agents.auditPlan.restoreTitle")}</h4>
      <p>{t("agents.auditPlan.restoreKeepsCollection")}</p>
      <ControlButton disabled={disabled} onClick={() => setConfirmRestore(true)}>{t("agents.auditPlan.disableManagement")}</ControlButton>
    </section>
    : dc ? <form className="sli-ds-header__actions" onSubmit={(event) => {
      event.preventDefault();
      if (disabled || auditEnabled === managed) return;
      if (auditEnabled) send(true); else setConfirmRestore(true);
    }}>
      <Checkbox checked={auditEnabled} disabled={disabled} onChange={(event) => setAuditEnabled(event.target.checked)}>{t("agents.manageWindowsAudit")}</Checkbox>
      <button className="sli-ds-button" type="submit" disabled={disabled || auditEnabled === managed}>{t("agents.saveAudit")}</button>
      {hasDomainRoot && managed && !hasDomainConsent ? <button className="sli-ds-button" type="button" disabled={disabled}
        onClick={() => setConfirmDomain(true)}>{t("agents.auditSubcategory.domain_root_sacl")}</button> : null}
    </form> : <div className="sli-ds-header__actions">
      <ControlButton disabled={disabled} onClick={() => hasDomainConsent ? setConfirmDomain(true) : send(true)}>{t("agents.auditEnableComputer")}</ControlButton>
      <ControlButton disabled={disabled} onClick={() => setConfirmRestore(true)}>{t("agents.auditRestoreSettings")}</ControlButton>
    </div>)}
    {dc && savedAt && !busy ? <p role="status">{t("agents.auditSavedAt", { time: auditTime(savedAt) })}</p> : null}
    {isApplyingCollectionPolicy(agent) ? <p role="status">{t("agents.collectionApplying")}</p> : null}
    {policyManaged ? <p>{policyNames.length ? t("agents.auditPolicyNamed", { name: policyNames.join(", ") }) : t("agents.auditPolicyOwner")}</p> : null}
    {rows.length && !auditCurrent ? <p>{t("agents.auditWhy.staleRows")}</p> : null}
    {rows.length ? <DataTable columns={columns} rows={[...mismatches, ...unknown, ...matches]} rowKey={(row) => row.guid}
      caption={t("agents.windowsAudit")} showFooter={false} stickyHeader={false} showEmptyColumns expandedContent={expandedContent}
      rowGroup={(row) => auditMatch(row) === true ? { key: "matches", collapsed: !showMatches,
        heading: <ControlButton variant="ghost" aria-expanded={showMatches} onClick={() => setShowMatches(!showMatches)}>
          <span aria-hidden="true">{showMatches ? "▾" : "▸"}</span>{t("agents.auditMatches", { count: matches.length })}
        </ControlButton> } : undefined}/> : null}
    {!diagnosticsOnly && !planned && commands.length ? <details className="sli-ds-filters__additional">
      <summary>{t("agents.auditCommands")}</summary>
      <pre>{commands.join("\n")}</pre>
      <div className="sli-ds-form__actions">
        <ControlButton onClick={async () => {
          try { await navigator.clipboard.writeText(commands.join("\n")); setCopyState("copied"); }
          catch { setCopyState("error"); }
        }}>{t("agents.auditCopyCommands")}</ControlButton>
        {copyState === "copied" ? <span role="status">{t("agents.copied")}</span> : null}
      </div>
      {copyState === "error" ? <p role="alert">{t("agents.auditCopyError")}</p> : null}
    </details> : null}
    {report?.management_state === "restored" ? <p role="status">{t("agents.auditManagement.restored")}</p> : null}
    {report?.powershell_logging ? <section>
      <p>{t("agents.auditPowerShellChannel")}: {t(report.powershell_logging.channel_enabled === true ? "agents.on" : report.powershell_logging.channel_enabled === false ? "agents.off" : "agents.auditMask.unknown")}</p>
      <p>{t("agents.auditPowerShellScriptBlock")}: {t(report.powershell_logging.script_block_logging_enabled === true ? "agents.on" : report.powershell_logging.script_block_logging_enabled === false ? "agents.off" : "agents.auditMask.unknown")}</p>
      {report.powershell_logging.channel_enabled !== true || report.powershell_logging.script_block_logging_enabled !== true ? <p>{t("agents.auditPowerShellAction")}</p> : null}
    </section> : null}
    <ModalOverlay className="sli-ds-modal" isOpen={confirmRestore} isDismissable onOpenChange={setConfirmRestore}>
      <Modal className="sli-ds-modal__panel"><Dialog>
        <Heading slot="title">{t(hasDomainConsent ? "agents.auditRootRestoreTarget" : "agents.auditRestoreTarget", { name: agent.host_name || agent.hostname || "—" })}</Heading>
        {planned ? <p>{t("agents.auditPlan.restoreKeepsCollection")}</p> : null}
        <Button className="sli-ds-button" onPress={() => setConfirmRestore(false)}>{t("agents.cancel")}</Button>
        <Button className="sli-ds-button" isDisabled={disabled} onPress={() => { send(false); setConfirmRestore(false); }}>{t("agents.auditRestore")}</Button>
      </Dialog></Modal>
    </ModalOverlay>
    <ModalOverlay className="sli-ds-modal" isOpen={confirmDomain} isDismissable onOpenChange={setConfirmDomain}>
      <Modal className="sli-ds-modal__panel"><Dialog>
        <Heading slot="title">{t("agents.auditRootApplyTarget", { name: agent.host_name || agent.hostname || "—" })}</Heading>
        <Button className="sli-ds-button" onPress={() => setConfirmDomain(false)}>{t("agents.cancel")}</Button>
        <Button className="sli-ds-button" isDisabled={disabled} onPress={() => { send(true, true); setConfirmDomain(false); }}>{t("agents.auditApply")}</Button>
      </Dialog></Modal>
    </ModalOverlay>
  </>;
}
