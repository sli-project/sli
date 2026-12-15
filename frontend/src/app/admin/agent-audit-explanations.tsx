import { t, type MessageKey } from "../../i18n";
import { ru } from "../../i18n/ru";
import { authenticationPolicyChannel, dcFirewallChannel, smbAuditChannel } from "./agent-actions";

const numberedDetections: Record<number, MessageKey> = {
  1: "security.problems.presentation.qw.password-brute-force.title",
  2: "security.problems.presentation.qw.password-spray.title",
  3: "security.problems.presentation.qw.password-success.title",
  4: "security.problems.presentation.kerberoasting_title",
  5: "security.problems.presentation.asrep_title",
  6: "security.problems.presentation.privilege_title",
  8: "security.problems.presentation.t109.audit-disabled.title",
  10: "agents.auditDetection10",
};

const rule = (name: string) => `security.problems.presentation.t109.${name}.title` as MessageKey;
const ransomware = rule("ransom-precursor");
const agentTamper = rule("agent-tamper");
const dsrm = rule("dc-dsrm-password");
const taskUpdated = rule("dc-task-updated");
const auditPolicy = numberedDetections[8];
const objectAudit = rule("dc-sacl-changed");
const auditLoss = rule("dc-audit-loss");
const trustChanges = [rule("dc-forest-entry-added"), rule("dc-forest-entry-removed"), rule("dc-forest-entry-changed")];

const taskRules: Record<string, MessageKey[]> = {
  logons: [1, 2, 3, 4, 5].map(id => numberedDetections[id]),
  accounts: [numberedDetections[6], dsrm],
  directory_changes: [objectAudit],
  adws_connections: ["security.problems.presentation.t109.dc-adws-client.rule"],
  certificate_templates_sacl: ["agents.auditDomainChanges"],
  dpapi_backup_key_sacl: [rule("dc-dpapi-backup-key")],
  policy_changes: [auditPolicy, rule("dc-log-cleared"), auditLoss, rule("dc-time-changed"), ...trustChanges],
  scheduled_tasks: [numberedDetections[10], taskUpdated],
  processes: [ransomware, agentTamper],
  powershell: [ransomware, agentTamper],
};

const checkRules: Record<string, MessageKey[]> = {
  certificate_templates_sacl: ["agents.auditDomainChanges"],
  dpapi_backup_key_sacl: [rule("dc-dpapi-backup-key")],
  directory_service_access: [rule("dc-dpapi-backup-key")],
  other_account_management: [dsrm],
  other_object_access: [taskUpdated],
  audit_policy_change: [auditPolicy, objectAudit, rule("dc-user-audit-changed")],
  authentication_policy_change: trustChanges,
  authorization_policy_change: [rule("dc-right-assigned"), rule("dc-right-removed")],
  security_state_change: [rule("dc-time-changed")],
  system_integrity: [auditLoss],
  process_creation: [ransomware, agentTamper],
  security_system_extension: [agentTamper],
  powershell_script_block: [ransomware, agentTamper],
  "Microsoft-Windows-PowerShell/Operational": [ransomware, agentTamper],
  System: [rule("dc-log-cleared"), agentTamper],
};

const sourceExplanation: Record<string, string> = {
  Security: "security_log",
  System: "system_log",
  "Directory Service": "directory_service_log",
  "Microsoft-Windows-PowerShell/Operational": "powershell_log",
  "Microsoft-Windows-TaskScheduler/Operational": "scheduler_log",
  "DNS Server": "dns_log",
  "DFS Replication": "dfsr_log",
  "Microsoft-Windows-LAPS/Operational": "laps_log",
  "Microsoft-Windows-NTLM/Operational": "ntlm_log",
  [authenticationPolicyChannel]: "authentication_policy_log",
  [smbAuditChannel]: "smb_server_audit_log",
  [dcFirewallChannel]: "firewall_event_log",
  "Microsoft-Windows-DNSServer/Audit": "dns_audit_log",
};

export function auditDetectionName(number: number) {
  const label = numberedDetections[number];
  return label ? `${number}. ${t(label)}` : "—";
}

export type AuditFindingInput = { name: string; detections?: number[] | null; domain_changes?: boolean };

export function auditFindingKeys({ name, detections, domain_changes }: AuditFindingInput) {
  return [...new Set<MessageKey>([
    ...(detections ?? []).flatMap(number => numberedDetections[number] ? [numberedDetections[number]] : []),
    ...(checkRules[name] ?? []),
    ...(domain_changes ? ["agents.auditDomainChanges" as const] : []),
  ])];
}

export function AuditPurpose({ check, group, showNoFinding = true }: { check?: AuditFindingInput; group?: string; showNoFinding?: boolean }) {
  const name = check ? sourceExplanation[check.name] ?? check.name : group ?? "";
  const key = `agents.auditWhy.${check ? "check" : "group"}.${name}` as MessageKey;
  const title = t(Object.hasOwn(ru, key) ? key : "agents.auditWhy.observation");
  const findings = check ? auditFindingKeys(check) : taskRules[name] ?? [];
  return <div className="sli-agent-audit-purpose">
    <p>{title}</p>
    {findings.length ? <p>{t("agents.auditWhy.findings", { findings: findings.map(item => t(item)).join(" · ") })}</p>
      : showNoFinding ? <p>{t("agents.auditWhy.noStandaloneFinding")}</p> : null}
  </div>;
}
