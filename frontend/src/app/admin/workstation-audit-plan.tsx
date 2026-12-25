import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { AppControlStatus, OutlookNtlmStatus, SmbClientStatus, useAppControlAudit } from "./app-control-status";
import { DEFENDER_EVENTS, DefenderDetails, useDefenderAudit } from "./defender-status";
import { FirewallAuditWorkstationDetails, useFirewallAuditPlan } from "./firewall-audit-plan";
import { WorkstationSigmaStatus } from "./workstation-sigma-status";
import { useWorkstationSysmonAudit, WorkstationSysmonStatus } from "./workstation-sysmon-status";
import { api, ApiResponseError, type AgentItem, type AgentWindowsAudit } from "../../api/client";
import type { AppControlLog, WorkstationAuditInput, WorkstationAuditPlan } from "../../api/agent-audit-types";
import { Button } from "../../design-system";
import { t, type MessageKey } from "../../i18n";
import { isStalePlanError } from "./agent-audit-plan";
import {
  actualMaskText, auditMaskText, AuditTableView, formatAuditRowStatus,
  type AuditConfirmDialog, type AuditSettingDetail, type AuditTableRow,
} from "./audit-settings-table";

export type WorkstationAuditRowSpec = {
  key: string;
  titleKey: MessageKey;
  detectKey: MessageKey;
  groups: readonly string[];
  hasCommandLine?: boolean;
};

export const WORKSTATION_AUDIT_ROWS: readonly WorkstationAuditRowSpec[] = [
  {
    key: "logons_sessions",
    titleKey: "agents.auditTable.ws.logons_sessions.title",
    detectKey: "agents.auditTable.ws.logons_sessions.detect",
    groups: ["logons", "session_connections"],
  },
  {
    key: "local_accounts",
    titleKey: "agents.auditTable.ws.local_accounts.title",
    detectKey: "agents.auditTable.ws.local_accounts.detect",
    groups: ["local_admins", "local_accounts"],
  },
  {
    key: "services_tasks",
    titleKey: "agents.auditTable.ws.services_tasks.title",
    detectKey: "agents.auditTable.ws.services_tasks.detect",
    groups: ["service_installation", "scheduled_tasks"],
  },
  {
    key: "processes",
    titleKey: "agents.auditTable.ws.processes.title",
    detectKey: "agents.auditTable.ws.processes.detect",
    groups: ["processes"],
    hasCommandLine: true,
  },
  {
    key: "usb_devices",
    titleKey: "agents.auditTable.ws.usb_devices.title",
    detectKey: "agents.auditTable.ws.usb_devices.detect",
    groups: ["usb", "device_installation"],
  },
  {
    key: "code_integrity",
    titleKey: "agents.auditTable.ws.code_integrity.title",
    detectKey: "agents.auditTable.ws.code_integrity.detect",
    groups: ["code_integrity"],
  },
];

const reasons: Record<string, MessageKey> = {
  module_disabled: "agents.workstationAudit.moduleDisabled",
  scope_unavailable: "agents.workstationAudit.scopeUnavailable",
  collection_paused: "agents.workstationAudit.collectionPaused",
  role_unconfirmed: "agents.workstationAudit.roleUnconfirmed",
  role_required: "agents.workstationAudit.roleUnconfirmed",
  not_admitted: "agents.workstationAudit.notAdmitted",
  excluded_by_profile: "agents.workstationAudit.excludedByProfile",
  agent_check_pending: "agents.auditPlan.checkPending",
  agent_upgrade: "agents.auditPlan.upgrade",
  groups_unavailable: "agents.auditPlan.stale",
};

type WorkstationCheck = WorkstationAuditPlan["groups"][number]["checks"][number];

type FallbackCheck = {
  actual_success: boolean | null;
  actual_failure: boolean | null;
  state: WorkstationCheck["state"];
  policy_name: string | null;
  enabled_at?: string | null;
};

type MergedCheck = {
  name: string;
  success: boolean;
  failure: boolean;
  actual_success: boolean | null;
  actual_failure: boolean | null;
  state: WorkstationCheck["state"];
  gpoManaged: boolean;
  policyName: string | null;
  sliManaged: boolean;
  enabledAt: string | null;
};

type RetryTarget =
  | { kind: "row"; rowKey: string; next: boolean }
  | { kind: "enableAll" }
  | { kind: "restore" }
  | { kind: "commandLine"; next: boolean };

type RowError = {
  action: "enabling" | "disabling";
  message: string;
  retry?: RetryTarget;
};

type PendingState = {
  action: "enabling" | "disabling";
  savedRevision?: number;
};

type ConfirmKind = "commandLine" | "restore";

function reasonLabel(reason: string) {
  return t(reasons[reason] ?? "agents.auditPlan.error");
}

function workstationErrorMessage(failure: unknown) {
  const code = failure instanceof ApiResponseError ? failure.code : undefined;
  if (code === "agent_policy_revision_conflict" || code === "agent_audit_plan_changed") {
    return t("agents.auditPlan.stale");
  }
  return reasonLabel(code?.replace(/^agent_workstation_audit_/, "") ?? "");
}

function checkLabel(name: string) {
  return t(`agents.auditSubcategory.${name}` as MessageKey);
}

function buildFallbackChecks(report?: AgentWindowsAudit) {
  const map = new Map<string, FallbackCheck>();
  if (!report?.families) return map;
  const gpoMap = (report as { workstation_audit_gpos?: Record<string, string> }).workstation_audit_gpos;
  for (const [familyKey, family] of Object.entries(report.families)) {
    if (familyKey === "domain_controller" || !family) continue;
    for (const req of family.required ?? []) {
      const policyName = req.policy_name ?? (gpoMap && req.guid ? gpoMap[req.guid] : null) ?? null;
      const state: FallbackCheck["state"] =
        policyName || req.state === "managed_by_gpo" || family.state === "managed_by_gpo" ? "managed_by_gpo"
        : req.actual_success === null || req.actual_failure === null ? "unknown"
        : ((!req.success || req.actual_success) && (!req.failure || req.actual_failure)) ? "ok" : "missing";
      map.set(req.subcategory, {
        actual_success: req.actual_success,
        actual_failure: req.actual_failure,
        state,
        policy_name: policyName,
        enabled_at: req.enabled_at,
      });
    }
  }
  return map;
}

export function WorkstationAuditPlanControls({
  agent,
  onSaved,
  timeZone,
  sessionKey,
  canManage = true,
  busy = false,
}: {
  sessionKey?: string;
  agent: AgentItem;
  onSaved: () => Promise<unknown>;
  timeZone: string;
  canManage?: boolean;
  busy?: boolean;
}) {
  const inspectInput: WorkstationAuditInput = {
    agent_id: agent.id,
    expected_revision: agent.policy_revision,
    groups: [],
    command_line: null,
    restore: false,
  };
  const current = useQuery({
    queryKey: ["agent-workstation-audit", sessionKey, agent.id, agent.policy_revision],
    queryFn: () => api.previewWorkstationAuditPlan(inspectInput),
    retry: false,
    refetchOnWindowFocus: false,
    refetchInterval: query => ["agent_check_pending", "role_unconfirmed"].includes(query.state.data?.blocking_reason ?? "") ? 15_000 : false,
  });

  const [lastLoaded, setLastLoaded] = useState<{ agentId: string; plan: WorkstationAuditPlan }>();
  const [lastObserved, setLastObserved] = useState<{ agentId: string; plan: WorkstationAuditPlan }>();
  const [expandedRow, setExpandedRow] = useState<string | null>(null);
  const [pendingRows, setPendingRows] = useState<Record<string, PendingState>>({});
  const [rowErrors, setRowErrors] = useState<Record<string, RowError>>({});
  const [globalError, setGlobalError] = useState<{ message: string; retry?: RetryTarget }>();
  const [removalSupportByRevision, setRemovalSupportByRevision] = useState<{ revision: number; supported: boolean }>();
  const [confirmKind, setConfirmKind] = useState<ConfirmKind | null>(null);
  const [bulkPending, setBulkPending] = useState(false);
  const agentKey = JSON.stringify([sessionKey, agent.id, agent.policy_revision]);
  const [appControlState, setAppControlState] = useState<{ identity: string; log: AppControlLog; touched: boolean }>({
    identity: agentKey,
    log: "integrity",
    touched: false,
  });
  const appControlLog: AppControlLog = appControlState.identity === agentKey ? appControlState.log : "integrity";
  const appControlTouched = appControlState.identity === agentKey && appControlState.touched;

  if (current.data && (lastLoaded?.agentId !== agent.id || lastLoaded.plan !== current.data)) {
    setLastLoaded({ agentId: agent.id, plan: current.data });
  }
  if (current.data?.observed_at && (lastObserved?.agentId !== agent.id || lastObserved.plan !== current.data)) {
    setLastObserved({ agentId: agent.id, plan: current.data });
  }

  const livePlan = current.data;
  const basePlan = livePlan ?? (lastLoaded?.agentId === agent.id ? lastLoaded.plan : undefined);
  const savedObservedPlan = lastObserved?.agentId === agent.id ? lastObserved.plan : undefined;
  const prevReport = agent.windows_audit && "policy_revision" in agent.windows_audit
    ? agent.windows_audit as AgentWindowsAudit : undefined;

  const isCurrent = Boolean(livePlan && !livePlan.blocking_reason && livePlan.observed_at);
  const checkedAt = livePlan?.observed_at ?? savedObservedPlan?.observed_at ?? prevReport?.checked_at ?? prevReport?.reported_at ?? null;
  const hasReport = Boolean(checkedAt);

  const previewSupportsRemoval = removalSupportByRevision?.revision === agent.policy_revision
    ? removalSupportByRevision.supported : undefined;
  const supportsGroupRemoval = livePlan?.supports_group_removal === true && previewSupportsRemoval !== false;

  const globalDisabled = agent.status !== "active" || !canManage || busy || bulkPending;
  const controlsDisabled = globalDisabled || !isCurrent;

  const defender = useDefenderAudit({
    sessionKey,
    agentId: agent.id,
    revision: agent.policy_revision,
    disabled: controlsDisabled,
    onError: () => setExpandedRow("defender"),
  });
  const appControl = useAppControlAudit({
    sessionKey,
    agentId: agent.id,
    revision: agent.policy_revision,
    log: appControlLog,
  });
  const outlookNtlm = useAppControlAudit({
    sessionKey,
    agentId: agent.id,
    revision: agent.policy_revision,
    log: "outlook_ntlm",
  });
  const smbClient = useAppControlAudit({
    sessionKey,
    agentId: agent.id,
    revision: agent.policy_revision,
    log: "smb_client",
  });
  const sysmon = useWorkstationSysmonAudit({
    sessionKey,
    agentId: agent.id,
    revision: agent.policy_revision,
  });
  const firewall = useFirewallAuditPlan({
    agent,
    sessionKey,
    busy: globalDisabled,
    canManage,
    enabled: !agent.dc_role_confirmation,
    onSaved,
  });

  const isPendingActive = (state?: PendingState) => {
    if (!state) return false;
    if (state.savedRevision === undefined) return true;
    return !(isCurrent && agent.policy_revision >= state.savedRevision && agent.applied_policy_revision >= state.savedRevision);
  };

  const planGroupMap = new Map<string, WorkstationAuditPlan["groups"][number]>();
  for (const item of basePlan?.groups ?? []) planGroupMap.set(item.group, item);

  const savedCheckMap = new Map<string, WorkstationCheck>();
  for (const item of savedObservedPlan?.groups ?? []) {
    for (const check of item.checks) savedCheckMap.set(`${item.group}:${check.name}`, check);
  }
  const prevReqMap = buildFallbackChecks(prevReport);

  const activeGroups = new Set(basePlan?.active_groups ?? []);
  const effectiveCommandLineEnabled = livePlan?.command_line_enabled
    ?? savedObservedPlan?.command_line_enabled
    ?? prevReport?.command_line_enabled
    ?? null;

  type ComputedWsRow = {
    spec: WorkstationAuditRowSpec;
    title: string;
    detect: string;
    offeredGroups: string[];
    enableableGroups: string[];
    removableGroups: string[];
    settings: AuditSettingDetail[];
    eventIds: number[];
    isEnabled: boolean;
    isGpoControlled: boolean;
    statusText: string;
    statusTone: AuditTableRow["statusTone"];
    checked: boolean;
    switchDisabled: boolean;
    blockReason?: string;
    failureReason?: string;
    canRetry: boolean;
  };

  const computedRows: ComputedWsRow[] = WORKSTATION_AUDIT_ROWS.flatMap(spec => {
    const offeredGroups = spec.groups.filter(group => planGroupMap.has(group));
    if (!offeredGroups.length) return [];

    const enableableGroups = offeredGroups.filter(group => planGroupMap.get(group)!.unavailable === null);
    const removableGroups = offeredGroups.filter(group => activeGroups.has(group));
    const unavailableReasons = offeredGroups
      .map(group => planGroupMap.get(group)!.unavailable)
      .filter((item): item is string => Boolean(item));
    const blockReason = !enableableGroups.length && unavailableReasons.length
      ? reasonLabel(unavailableReasons[0]) : undefined;

    const relevantGroups = enableableGroups.length > 0 || removableGroups.length > 0
      ? offeredGroups.filter(group => planGroupMap.get(group)!.unavailable === null || activeGroups.has(group))
      : offeredGroups;

    const merged = new Map<string, MergedCheck>();
    for (const group of relevantGroups) {
      const groupInfo = planGroupMap.get(group)!;
      const sliManaged = activeGroups.has(group);
      for (const rawCheck of groupInfo.checks) {
        let actual_success = rawCheck.actual_success;
        let actual_failure = rawCheck.actual_failure;
        let state = rawCheck.state;
        let policy_name = rawCheck.policy_name;
        const prevFallback = prevReqMap.get(rawCheck.name);

        if (!isCurrent && state === "unknown" && actual_success === null && actual_failure === null) {
          const saved = savedCheckMap.get(`${group}:${rawCheck.name}`);
          if (saved && (saved.state !== "unknown" || saved.actual_success !== null || saved.actual_failure !== null)) {
            actual_success = saved.actual_success;
            actual_failure = saved.actual_failure;
            state = saved.state;
            policy_name = saved.policy_name;
          } else if (prevFallback) {
            actual_success = prevFallback.actual_success;
            actual_failure = prevFallback.actual_failure;
            state = prevFallback.state;
            policy_name = prevFallback.policy_name;
          }
        }

        const existing = merged.get(rawCheck.name);
        if (existing) {
          existing.success = existing.success || rawCheck.success;
          existing.failure = existing.failure || rawCheck.failure;
          existing.actual_success = existing.actual_success ?? actual_success;
          existing.actual_failure = existing.actual_failure ?? actual_failure;
          existing.gpoManaged = existing.gpoManaged || state === "managed_by_gpo";
          existing.policyName = existing.policyName ?? policy_name;
          existing.sliManaged = existing.sliManaged || sliManaged;
          existing.enabledAt = existing.enabledAt ?? prevFallback?.enabled_at ?? null;
          if (existing.state === "unknown" && state !== "unknown") existing.state = state;
          else if (state === "managed_by_gpo") existing.state = "managed_by_gpo";
          else if (state === "missing" && existing.state === "ok") existing.state = "missing";
        } else {
          merged.set(rawCheck.name, {
            name: rawCheck.name,
            success: rawCheck.success,
            failure: rawCheck.failure,
            actual_success,
            actual_failure,
            state,
            gpoManaged: state === "managed_by_gpo",
            policyName: policy_name,
            sliManaged,
            enabledAt: prevFallback?.enabled_at ?? null,
          });
        }
      }
    }

    const settingItems = [...merged.values()].map(item => {
      const mask = (((item.success ? 1 : 0) | (item.failure ? 2 : 0)) || 3) as 1 | 2 | 3;
      let inForce: boolean | null = null;
      let currentText = "—";
      if (hasReport) {
        if (item.actual_success !== null && item.actual_failure !== null) {
          inForce = (!item.success || item.actual_success) && (!item.failure || item.actual_failure);
          currentText = actualMaskText(item.actual_success, item.actual_failure);
        } else if (item.state === "ok") {
          inForce = true;
          currentText = auditMaskText(mask);
        } else if (item.state === "missing") {
          inForce = false;
          currentText = t("agents.auditTable.val.none");
        }
      }
      const ownerText = !hasReport || (inForce === null && !item.gpoManaged)
        ? "—"
        : item.gpoManaged
          ? (item.policyName?.trim() || t("agents.auditTable.owner.gpo"))
          : (item.enabledAt || (item.sliManaged && inForce === true)) ? "SLI" : "Windows";

      return {
        detail: {
          key: item.name,
          label: checkLabel(item.name),
          requiredText: auditMaskText(mask),
          currentText,
          ownerText,
        } satisfies AuditSettingDetail,
        inForce,
        gpoManaged: hasReport && item.gpoManaged,
        policyName: hasReport ? item.policyName : null,
      };
    });

    const total = settingItems.length;
    const inForceCount = settingItems.filter(item => item.inForce === true).length;
    const disabledCount = settingItems.filter(item => item.inForce === false).length;
    const gpoItems = settingItems.filter(item => item.gpoManaged);
    const policyNames = [...new Set(gpoItems.map(item => item.policyName).filter((name): name is string => Boolean(name)))];
    const isGpoControlled = gpoItems.length > 0;
    const isEnabled = total > 0 && inForceCount === total;

    const pending = isPendingActive(pendingRows[spec.key]) ? pendingRows[spec.key] : undefined;
    const rowError = rowErrors[spec.key];
    const { statusText, statusTone } = formatAuditRowStatus({
      pendingAction: pending?.action,
      errorAction: rowError?.action,
      total,
      inForceCount,
      disabledCount,
      isGpoControlled,
      policyNames,
    });

    const canTurnOn = enableableGroups.length > 0 && !isGpoControlled;
    const canTurnOff = removableGroups.length > 0 && supportsGroupRemoval && !isGpoControlled;
    const switchDisabled = controlsDisabled || Boolean(pending) || isGpoControlled
      || (isEnabled ? !canTurnOff : !canTurnOn);

    const eventIds = relevantGroups.flatMap(group => planGroupMap.get(group)!.event_ids);

    return [{
      spec,
      title: t(spec.titleKey),
      detect: t(spec.detectKey),
      offeredGroups,
      enableableGroups,
      removableGroups,
      settings: settingItems.map(item => item.detail),
      eventIds,
      isEnabled,
      isGpoControlled,
      statusText,
      statusTone,
      checked: isEnabled,
      switchDisabled,
      blockReason,
      failureReason: rowError?.message,
      canRetry: Boolean(rowError?.retry),
    }];
  });

  const enabledRowCount = computedRows.filter(row => row.isEnabled).length;
  const totalRowCount = computedRows.length;
  const enableAllRows = computedRows.filter(row => !row.isEnabled && !row.isGpoControlled && row.enableableGroups.length > 0);
  const enableAllGroups = enableAllRows.flatMap(row => row.enableableGroups);
  const allComplete = hasReport && totalRowCount > 0 && enabledRowCount === totalRowCount;
  const hasActiveGroups = activeGroups.size > 0;

  async function executePlan(
    rowKeys: string[],
    action: "enabling" | "disabling",
    input: WorkstationAuditInput,
    retry: RetryTarget,
    isBulk = false,
  ) {
    if (isBulk) setBulkPending(true);
    setGlobalError(undefined);
    setRowErrors(prev => {
      const next = { ...prev };
      for (const key of rowKeys) delete next[key];
      return next;
    });
    setPendingRows(prev => {
      const next = { ...prev };
      for (const key of rowKeys) next[key] = { action };
      return next;
    });
    try {
      const plan = await api.previewWorkstationAuditPlan(input);
      if (plan.supports_group_removal !== undefined) {
        setRemovalSupportByRevision({ revision: agent.policy_revision, supported: plan.supports_group_removal });
      }
      if (action === "disabling" && input.remove_groups?.length && plan.supports_group_removal === false) {
        const message = t("agents.auditPlan.upgrade");
        setPendingRows(prev => {
          const next = { ...prev };
          for (const key of rowKeys) delete next[key];
          return next;
        });
        setRowErrors(prev => {
          const next = { ...prev };
          for (const key of rowKeys) next[key] = { action, message };
          return next;
        });
        if (rowKeys.length === 1) setExpandedRow(rowKeys[0]);
        return;
      }
      if (!plan.can_apply) {
        const message = plan.blocking_reason ? reasonLabel(plan.blocking_reason)
          : plan.unavailable_groups.length ? t("agents.auditPlan.stale")
          : t("agents.auditPlan.error");
        setPendingRows(prev => {
          const next = { ...prev };
          for (const key of rowKeys) delete next[key];
          return next;
        });
        if (isBulk) {
          setGlobalError({ message, retry });
        } else {
          setRowErrors(prev => {
            const next = { ...prev };
            for (const key of rowKeys) next[key] = { action, message, retry };
            return next;
          });
          if (rowKeys.length === 1) setExpandedRow(rowKeys[0]);
        }
        return;
      }
      const result = await api.applyWorkstationAuditPlan({ ...input, plan_sha256: plan.plan_sha256 });
      setPendingRows(prev => {
        const next = { ...prev };
        for (const key of rowKeys) next[key] = { action, savedRevision: result.policy_revision };
        return next;
      });
      await onSaved();
    } catch (failure) {
      const stale = isStalePlanError(failure);
      const message = workstationErrorMessage(failure);
      setPendingRows(prev => {
        const next = { ...prev };
        for (const key of rowKeys) delete next[key];
        return next;
      });
      if (isBulk) {
        setGlobalError({ message, retry });
      } else {
        setRowErrors(prev => {
          const next = { ...prev };
          for (const key of rowKeys) next[key] = { action, message, retry };
          return next;
        });
        if (rowKeys.length === 1) setExpandedRow(rowKeys[0]);
      }
      if (stale) void onSaved();
    } finally {
      if (isBulk) setBulkPending(false);
    }
  }

  function toggleRow(row: ComputedWsRow, next: boolean) {
    if (row.switchDisabled) return;
    if (next) {
      if (!row.enableableGroups.length) return;
      const input: WorkstationAuditInput = {
        agent_id: agent.id,
        expected_revision: agent.policy_revision,
        groups: row.enableableGroups,
        command_line: null,
        restore: false,
      };
      void executePlan([row.spec.key], "enabling", input, { kind: "row", rowKey: row.spec.key, next: true });
    } else {
      if (!row.removableGroups.length) return;
      const input: WorkstationAuditInput = {
        agent_id: agent.id,
        expected_revision: agent.policy_revision,
        groups: [],
        command_line: null,
        restore: false,
        remove_groups: row.removableGroups,
      };
      void executePlan([row.spec.key], "disabling", input, { kind: "row", rowKey: row.spec.key, next: false });
    }
  }

  function enableAll() {
    if (controlsDisabled || !enableAllGroups.length) return;
    const input: WorkstationAuditInput = {
      agent_id: agent.id,
      expected_revision: agent.policy_revision,
      groups: enableAllGroups,
      command_line: null,
      restore: false,
    };
    void executePlan(enableAllRows.map(row => row.spec.key), "enabling", input, { kind: "enableAll" }, true);
  }

  function runRestore() {
    if (controlsDisabled || !hasActiveGroups) return;
    const affectedKeys = computedRows.filter(row => row.removableGroups.length > 0).map(row => row.spec.key);
    const input: WorkstationAuditInput = {
      agent_id: agent.id,
      expected_revision: agent.policy_revision,
      groups: [],
      command_line: null,
      restore: true,
    };
    void executePlan(affectedKeys, "disabling", input, { kind: "restore" }, true);
  }

  function runCommandLineChange(next: boolean) {
    if (controlsDisabled) return;
    const input: WorkstationAuditInput = {
      agent_id: agent.id,
      expected_revision: agent.policy_revision,
      groups: ["processes"],
      command_line: next,
      restore: false,
    };
    void executePlan(["processes"], next ? "enabling" : "disabling", input, { kind: "commandLine", next });
  }

  function runRetry(target: RetryTarget) {
    if (target.kind === "enableAll") {
      enableAll();
      return;
    }
    if (target.kind === "restore") {
      runRestore();
      return;
    }
    if (target.kind === "commandLine") {
      runCommandLineChange(target.next);
      return;
    }
    const latestRow = computedRows.find(item => item.spec.key === target.rowKey);
    if (latestRow) toggleRow(latestRow, target.next);
  }

  const processesUnavailable = planGroupMap.get("processes")?.unavailable !== null;
  const commandLineChecked = hasReport && effectiveCommandLineEnabled === true;
  const commandLineDisabled = controlsDisabled
    || isPendingActive(pendingRows.processes)
    || processesUnavailable
    || (commandLineChecked && livePlan?.command_line !== true);

  const tableRows: AuditTableRow[] = [
    ...computedRows.map(row => {
      const retryAction = rowErrors[row.spec.key]?.retry;
      return {
        key: row.spec.key,
        title: row.title,
        detect: row.detect,
        statusText: row.statusText,
        statusTone: row.statusTone,
        checked: row.checked,
        switchDisabled: row.switchDisabled,
        settings: row.settings,
        eventIds: row.eventIds,
        issueText: row.failureReason ?? row.blockReason,
        issueTone: row.failureReason ? "alert" as const : "status" as const,
        canRetry: row.canRetry,
        onToggle: (next: boolean) => toggleRow(row, next),
        onRetry: retryAction ? () => runRetry(retryAction) : undefined,
        optional: row.spec.hasCommandLine ? {
          title: t("agents.auditTable.optional.commandLine.title"),
          warning: t("agents.auditTable.optional.commandLine.warning"),
          checked: commandLineChecked,
          disabled: commandLineDisabled,
          onToggle: (next: boolean) => {
            if (next) setConfirmKind("commandLine");
            else runCommandLineChange(false);
          },
        } : undefined,
        extraDetails: row.spec.hasCommandLine ? <WorkstationSigmaStatus
          sessionKey={sessionKey}
          agentId={agent.id}
          revision={agent.policy_revision}
          timeZone={timeZone}
          canManage={canManage}
          disabled={controlsDisabled}
        /> : undefined,
      };
    }),
    ...(!defender.hidden ? [{
      key: "defender",
      title: t("agents.auditTable.ws.defender.title"),
      detect: t("agents.auditTable.ws.defender.detect"),
      statusText: defender.statusText,
      statusTone: defender.statusTone,
      hasSwitch: true,
      checked: defender.checked,
      switchDisabled: controlsDisabled || defender.busy || !defender.canToggle,
      settings: [],
      eventIds: [],
      onToggle: (next: boolean) => { void defender.requestToggle(next); },
      renderDetails: () => <DefenderDetails state={defender} timeZone={timeZone}/>,
    }] : []),
    ...(!(!appControlTouched && appControl.hidden) ? [{
      key: "app_control",
      title: t("agents.auditTable.ws.app_control.title"),
      detect: t("agents.auditTable.ws.app_control.detect"),
      statusText: appControl.statusText,
      statusTone: appControl.statusTone,
      hasSwitch: false,
      checked: false,
      switchDisabled: true,
      settings: [],
      eventIds: [],
      onToggle: () => {},
      renderDetails: () => <AppControlStatus
        sessionKey={sessionKey}
        agentId={agent.id}
        revision={agent.policy_revision}
        timeZone={timeZone}
        canManage={canManage}
        disabled={globalDisabled}
        log={appControlLog}
        onLogChange={next => setAppControlState({ identity: agentKey, log: next, touched: true })}
        audit={appControl}
      />,
    }] : []),
    ...(!outlookNtlm.hidden ? [{
      key: "outlook_ntlm",
      title: t("agents.auditTable.ws.outlook_ntlm.title"),
      detect: t("agents.auditTable.ws.outlook_ntlm.detect"),
      statusText: outlookNtlm.statusText,
      statusTone: outlookNtlm.statusTone,
      hasSwitch: false,
      checked: false,
      switchDisabled: true,
      settings: [],
      eventIds: [],
      onToggle: () => {},
      renderDetails: () => <OutlookNtlmStatus
        sessionKey={sessionKey}
        agentId={agent.id}
        revision={agent.policy_revision}
        timeZone={timeZone}
        canManage={canManage}
        disabled={globalDisabled}
        audit={outlookNtlm}
      />,
    }] : []),
    ...(!smbClient.hidden ? [{
      key: "smb_client",
      title: t("agents.auditTable.ws.smb_client.title"),
      detect: t("agents.auditTable.ws.smb_client.detect"),
      statusText: smbClient.statusText,
      statusTone: smbClient.statusTone,
      hasSwitch: false,
      checked: false,
      switchDisabled: true,
      settings: [],
      eventIds: [],
      onToggle: () => {},
      renderDetails: () => <SmbClientStatus
        sessionKey={sessionKey}
        agentId={agent.id}
        revision={agent.policy_revision}
        timeZone={timeZone}
        canManage={canManage}
        disabled={globalDisabled}
        audit={smbClient}
      />,
    }] : []),
    ...(!sysmon.hidden ? [{
      key: "sysmon",
      title: t("agents.auditTable.ws.sysmon.title"),
      detect: t("agents.auditTable.ws.sysmon.detect"),
      statusText: sysmon.statusText,
      statusTone: sysmon.statusTone,
      hasSwitch: false,
      checked: false,
      switchDisabled: true,
      settings: [],
      eventIds: [],
      onToggle: () => {},
      renderDetails: () => <WorkstationSysmonStatus
        sessionKey={sessionKey}
        agentId={agent.id}
        revision={agent.policy_revision}
        timeZone={timeZone}
        canManage={canManage}
        disabled={globalDisabled}
        audit={sysmon}
      />,
    }] : []),
    ...(!firewall.hidden ? [{
      key: "firewall",
      title: t("agents.auditTable.row.firewall.title"),
      detect: t("agents.auditTable.row.firewall.detect"),
      statusText: firewall.statusText,
      statusTone: firewall.statusTone,
      hasSwitch: false,
      checked: false,
      switchDisabled: true,
      settings: [],
      eventIds: [],
      onToggle: () => {},
      renderDetails: () => <FirewallAuditWorkstationDetails agent={agent} timeZone={timeZone} state={firewall}/>,
    }] : []),
  ];

  const defenderVisible = !defender.hidden;
  const enabledSummaryCount = enabledRowCount + (defenderVisible && defender.checked ? 1 : 0);
  const totalSummaryCount = totalRowCount + (defenderVisible ? 1 : 0);

  const confirmDialog: AuditConfirmDialog | null = confirmKind === "commandLine" ? {
    title: t("agents.auditTable.optional.commandLine.title"),
    description: t("agents.auditTable.optional.commandLine.warning"),
    confirmLabel: t("agents.auditApply"),
    confirmDisabled: controlsDisabled,
    onClose: () => setConfirmKind(null),
    onConfirm: () => {
      setConfirmKind(null);
      runCommandLineChange(true);
    },
  } : confirmKind === "restore" ? {
    title: t("agents.auditPlan.restoreTitle"),
    description: t("agents.auditPlan.restoreKeepsCollection"),
    confirmLabel: t("agents.auditRestore"),
    confirmDisabled: controlsDisabled,
    onClose: () => setConfirmKind(null),
    onConfirm: () => {
      setConfirmKind(null);
      runRestore();
    },
  } : defender.confirm ? {
    title: t(defender.confirm.enabled ? "agents.defender.start" : "agents.defender.stop"),
    description: defender.confirm.enabled
      ? `Microsoft-Windows-Windows Defender/Operational · ${DEFENDER_EVENTS.join(", ")}`
      : t("agents.defender.clear"),
    extra: defender.confirm.enabled ? undefined
      : <p>{`Microsoft-Windows-Windows Defender/Operational · ${DEFENDER_EVENTS.join(", ")}`}</p>,
    confirmLabel: t("agents.defender.confirm"),
    confirmDisabled: controlsDisabled || defender.busy,
    onClose: () => defender.cancelConfirm(),
    onConfirm: () => { void defender.confirmToggle(); },
  } : null;

  const effectiveGlobalError = globalError ? {
    message: globalError.message,
    onRetry: globalError.retry ? () => { if (globalError.retry) runRetry(globalError.retry); } : undefined,
    retryDisabled: controlsDisabled,
  } : current.isError && !basePlan ? {
    message: t("agents.auditPlan.error"),
    onRetry: () => { void current.refetch(); },
    retryDisabled: false,
  } : undefined;

  return <AuditTableView
    rows={tableRows}
    expandedRow={expandedRow}
    onToggleExpand={key => setExpandedRow(prev => prev === key ? null : key)}
    hasReport={hasReport}
    enabledCount={enabledSummaryCount}
    totalCount={totalSummaryCount}
    showEnableAll={!allComplete}
    enableAllDisabled={controlsDisabled || !enableAllGroups.length}
    onEnableAll={enableAll}
    toolbarActions={hasActiveGroups ? <Button disabled={controlsDisabled} onClick={() => setConfirmKind("restore")}>
      {t("agents.auditRestore")}
    </Button> : null}
    checkedAt={checkedAt}
    timeZone={timeZone}
    retryDisabled={controlsDisabled}
    globalError={effectiveGlobalError}
    confirmDialog={confirmDialog}
  />;
}
