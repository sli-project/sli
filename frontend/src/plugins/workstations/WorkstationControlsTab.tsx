import { Fragment, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Radio, RadioGroup } from "react-aria-components";
import { api } from "../../api/client";
import { WorkstationAuditPlanControls } from "../../app/admin/workstation-audit-plan";
import { Badge, Button, Icon, Select, SeverityBadge } from "../../design-system";
import { Switch } from "../../design-system/Switch";
import { useDateFormatters } from "../../design-system/useDateFormatters";
import { getLocale, t, type MessageKey } from "../../i18n";
import { formatNumber } from "../../shared/format";
import { deleteUnwantedException, updateUnwantedCategory } from "./controls-api";
import { compareAgentVersions, latestFleetAgentVersion } from "./controls-helpers";
import type {
  ControlsSubTab,
  FolderAuditEvent,
  FolderAuditTarget,
  SeverityLevel,
  StationDrawerTab,
  UnwantedCategory,
  WorkstationControlsDto,
} from "./controls-types";

export interface WorkstationControlsTabProps {
  controls: WorkstationControlsDto | null;
  canMutate: boolean;
  sessionKey: string;
  timeZone: string;
  subTab: ControlsSubTab;
  onSubTabChange: (sub: ControlsSubTab) => void;
  onOpenFolderModal: (stationId?: string) => void;
  onOpenRevokeFolderModal: (target: FolderAuditTarget) => void;
  onOpenSwRuleModal: (categoryId?: string) => void;
  onOpenStationDrawer: (stationId: string, tab?: StationDrawerTab) => void;
  onMutated: () => Promise<unknown>;
  onNotify: (msg: string) => void;
}

const SEVERITY_CYCLE: SeverityLevel[] = ["critical", "high", "medium", "low"];

export function WorkstationControlsTab({
  controls,
  canMutate,
  sessionKey,
  timeZone,
  subTab,
  onSubTabChange,
  onOpenFolderModal,
  onOpenRevokeFolderModal,
  onOpenSwRuleModal,
  onOpenStationDrawer,
  onMutated,
  onNotify,
}: WorkstationControlsTabProps) {
  const locale = getLocale();
  const { formatDateTime } = useDateFormatters();
  const queryClient = useQueryClient();
  const [expandedFolderId, setExpandedFolderId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [selectedAgentId, setSelectedAgentId] = useState<string>("");

  const agentsQuery = useQuery({
    queryKey: ["ws-controls-agents", sessionKey],
    queryFn: () => api.agents(),
    enabled: canMutate && subTab === "channels",
    retry: false,
    refetchOnWindowFocus: false,
    staleTime: 60_000,
  });

  const workstationAgents = useMemo(
    () =>
      (agentsQuery.data?.items ?? []).filter(
        (a) => a.status === "active" && (a.machine_role === "workstation" || a.assigned_modules.some((m) => (typeof m === "string" ? m : m.module_id) === "sli.workstations")),
      ),
    [agentsQuery.data],
  );

  const activeAgent = useMemo(() => {
    if (!workstationAgents.length) return undefined;
    return workstationAgents.find((a) => a.id === selectedAgentId) ?? workstationAgents[0];
  }, [workstationAgents, selectedAgentId]);

  const stations = controls?.fleet_posture ?? [];
  const categories = controls?.unwanted_categories ?? [];
  const folders = controls?.folder_audits.targets ?? [];
  const folderEvents = controls?.folder_audits.events ?? [];

  const eventsByTarget = useMemo(() => {
    const map = new Map<string, typeof folderEvents>();
    for (const ev of folderEvents) {
      const list = map.get(ev.target_id) ?? [];
      list.push(ev);
      map.set(ev.target_id, list);
    }
    return map;
  }, [folderEvents]);

  const latestAgentVer = useMemo(() => latestFleetAgentVersion(stations), [stations]);

  const channelSummary = useMemo(() => {
    const total = stations.length;
    const gpoConflicts = stations.filter((s) => s.gpo_conflict).length;
    const defenderCovered = stations.filter((s) => s.df !== "unknown").length;
    const hwCovered = stations.filter((s) => s.bl !== "unknown" || s.sb !== "unknown").length;
    const appControlCovered = stations.filter((s) => s.ac !== "unknown").length;
    const auditApplied = stations.filter((s) => s.audit_status === "applied" || s.audit_status === "ok").length;
    const remoteCovered = stations.filter((s) => s.online).length;
    const sysmonCovered = (controls?.promoted_signals ?? []).some((s) => s.signal_key.includes("sysmon") && s.count > 0)
      ? auditApplied
      : 0;
    return [
      {
        id: "core",
        name:
          locale === "en"
            ? "Security & 4688 CmdLine (4688, 4624/4625, 4732, 7045)"
            : "Security и 4688 CmdLine (4688, 4624/4625, 4732, 7045)",
        channel: "Security + System",
        load: "medium" as const,
        covered: auditApplied,
        total,
        gpoBlocked: gpoConflicts,
        enabled: total > 0,
      },
      {
        id: "defender",
        name:
          locale === "en"
            ? "Microsoft Defender & Tamper Protection"
            : "Microsoft Defender и Tamper Protection",
        channel: "Defender/Operational + WMI",
        load: "low" as const,
        covered: defenderCovered,
        total,
        gpoBlocked: 0,
        enabled: defenderCovered > 0,
      },
      {
        id: "hwsw",
        name:
          locale === "en"
            ? "Hardware, BitLocker & SW Inventory"
            : "Инвентаризация железа, BitLocker и ПО",
        channel: "Agent inventory",
        load: "low" as const,
        covered: hwCovered,
        total,
        gpoBlocked: 0,
        enabled: hwCovered > 0,
      },
      {
        id: "folders",
        name:
          locale === "en"
            ? "Workstation Folder Audit SACL (4663 / 4660 / 4670)"
            : "Аудит папок на станциях SACL (4663 / 4660 / 4670)",
        channel: "Security (Object Access)",
        load: "medium" as const,
        covered: new Set(folders.map((f) => f.station_key)).size,
        total,
        gpoBlocked: 0,
        enabled: folders.length > 0,
      },
      {
        id: "remote",
        name:
          locale === "en"
            ? "Remote Sessions (RDP / WinRM / SMB)"
            : "Удалённые сеансы (RDP / WinRM / SMB)",
        channel: "Security + TerminalServices",
        load: "low" as const,
        covered: remoteCovered,
        total,
        gpoBlocked: 0,
        enabled: remoteCovered > 0,
      },
      {
        id: "usb",
        name:
          locale === "en"
            ? "USB & PnP Blocks (6416 / 6423 / 6424)"
            : "USB и блокировки PnP (6416 / 6423 / 6424)",
        channel: "Security + Kernel-PnP",
        load: "low" as const,
        covered: auditApplied,
        total,
        gpoBlocked: 0,
        enabled: auditApplied > 0,
      },
      {
        id: "appcontrol",
        name: locale === "en" ? "AppLocker & App Control / WDAC" : "AppLocker и App Control / WDAC",
        channel: "AppLocker + CodeIntegrity",
        load: "low" as const,
        covered: appControlCovered,
        total,
        gpoBlocked: 0,
        enabled: appControlCovered > 0,
      },
      {
        id: "sysmon",
        name: locale === "en" ? "Sysmon & Sigma Rules" : "Sysmon и правила Sigma",
        channel: "Microsoft-Windows-Sysmon/Operational",
        load: "high" as const,
        covered: sysmonCovered,
        total,
        gpoBlocked: 0,
        enabled: sysmonCovered > 0,
      },
    ];
  }, [stations, folders, controls, locale]);

  const handleToggleCategory = async (cat: UnwantedCategory) => {
    if (!canMutate || busyId) return;
    setBusyId(cat.category_id);
    try {
      await updateUnwantedCategory(cat.category_id, { enabled: !cat.enabled });
      await onMutated();
      onNotify(
        t("workstations.flagship.controls.category_updated", {
          name: locale === "en" ? cat.display_name_en : cat.display_name_ru,
        }),
      );
    } catch {
      onNotify(t("workstations.flagship.software.mutation_error"));
    } finally {
      setBusyId(null);
    }
  };

  const handleCycleSeverity = async (cat: UnwantedCategory) => {
    if (!canMutate || busyId) return;
    const next = SEVERITY_CYCLE[(SEVERITY_CYCLE.indexOf(cat.severity) + 1) % SEVERITY_CYCLE.length];
    setBusyId(cat.category_id);
    try {
      await updateUnwantedCategory(cat.category_id, { severity: next });
      await onMutated();
      onNotify(
        t("workstations.flagship.controls.category_updated", {
          name: locale === "en" ? cat.display_name_en : cat.display_name_ru,
        }),
      );
    } catch {
      onNotify(t("workstations.flagship.software.mutation_error"));
    } finally {
      setBusyId(null);
    }
  };

  const handleDeleteException = async (exceptionId: string) => {
    if (!canMutate || busyId) return;
    setBusyId(exceptionId);
    try {
      await deleteUnwantedException(exceptionId);
      await onMutated();
      onNotify(t("workstations.flagship.software.exempt_removed"));
    } catch {
      onNotify(t("workstations.flagship.software.mutation_error"));
    } finally {
      setBusyId(null);
    }
  };

  const folderStatusTone = (status: string) => {
    if (status === "active") return "success";
    if (status === "error") return "danger";
    if (status === "pending") return "accent";
    return "neutral";
  };

  const folderStatusLabel = (status: string) => {
    if (["pending", "active", "error", "revoked"].includes(status)) {
      return t(`workstations.flagship.controls.status_${status}` as MessageKey);
    }
    return status;
  };

  const auditPolicyLabel = (auditStatus: string, gpoConflict: boolean) => {
    if (gpoConflict) return t("workstations.flagship.fleet.gpo_conflict");
    if (auditStatus === "applied" || auditStatus === "ok") return t("workstations.flagship.controls.audit_applied");
    if (auditStatus === "not_reported") return t("workstations.flagship.controls.audit_not_reported");
    if (auditStatus === "conflict" || auditStatus === "blocked") return t("workstations.flagship.controls.audit_conflict");
    if (auditStatus === "pending") return t("workstations.flagship.controls.audit_pending");
    return t("workstations.flagship.controls.audit_not_reported");
  };

  const categoryActionModeLabel = (mode: string) => {
    const norm = mode.toLowerCase();
    if (norm === "forbidden" || norm === "prohibited" || norm === "block") {
      return t("workstations.flagship.controls.mode_forbidden");
    }
    return t("workstations.flagship.controls.mode_monitoring");
  };

  const folderEventActionInfo = (ev: FolderAuditEvent): { label: string; tone: "neutral" | "warning" | "danger" | "accent" } => {
    const raw = (ev.action || "").toLowerCase();
    if (raw === "denied" || ev.outcome === "failure" || ev.outcome === "denied") {
      return { label: t("workstations.flagship.controls.action_denied"), tone: "danger" };
    }
    if (raw === "permissions" || ev.event_kind === 4670) {
      return { label: t("workstations.flagship.controls.action_permissions"), tone: "warning" };
    }
    if (raw === "delete" || ev.event_kind === 4660 || ev.access_mask === "0x10000") {
      return { label: t("workstations.flagship.controls.action_delete"), tone: "danger" };
    }
    if (raw === "write" || ev.access_mask === "0x2" || ev.access_mask === "0x4" || ev.access_mask === "0x6") {
      return { label: t("workstations.flagship.controls.action_write"), tone: "warning" };
    }
    return { label: t("workstations.flagship.controls.action_read"), tone: "accent" };
  };

  const folderEventOutcomeLabel = (outcome: string | null | undefined) => {
    if (!outcome) return "—";
    const norm = outcome.toLowerCase();
    if (norm === "success") return t("workstations.flagship.controls.outcome_success");
    if (norm === "failure" || norm === "denied") return t("workstations.flagship.controls.outcome_denied");
    return outcome;
  };

  const handleRecheckPolicies = async () => {
    if (busyId) return;
    setBusyId("__recheck__");
    try {
      await queryClient.invalidateQueries({ queryKey: ["ws-controls-agents"] });
      await onMutated();
      onNotify(t("workstations.flagship.controls.policy_rechecked"));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="sli-ds-table sli-ws-panel-wrap">
      <div className="sli-ws-toolbar">
        <RadioGroup
          className="sli-ds-segments"
          orientation="horizontal"
          aria-label={t("workstations.flagship.tab.controls")}
          value={subTab}
          onChange={(val) => {
            if (val === "channels" || val === "folders" || val === "unwanted" || val === "agents") {
              setExpandedFolderId(null);
              onSubTabChange(val);
            }
          }}
        >
          <Radio className="sli-ds-segment" value="channels">
            {t("workstations.flagship.controls.sub_channels")}
          </Radio>
          <Radio className="sli-ds-segment" value="folders">
            {t("workstations.flagship.controls.sub_folders", { count: formatNumber(folders.length) })}
          </Radio>
          <Radio className="sli-ds-segment" value="unwanted">
            {t("workstations.flagship.controls.sub_unwanted", { count: formatNumber(categories.length) })}
          </Radio>
          <Radio className="sli-ds-segment" value="agents">
            {t("workstations.flagship.controls.sub_agents", { count: formatNumber(stations.length) })}
          </Radio>
        </RadioGroup>

        <div className="sli-ws-toolbar__end">
          {!canMutate ? (
            <Badge tone="neutral">{t("workstations.flagship.controls.readonly_note")}</Badge>
          ) : null}
          {canMutate && subTab === "folders" ? (
            <Button variant="primary" onClick={() => onOpenFolderModal()}>
              {t("workstations.flagship.controls.add_folder_btn")}
            </Button>
          ) : null}
          {canMutate && subTab === "unwanted" ? (
            <Button variant="primary" onClick={() => onOpenSwRuleModal()}>
              {t("workstations.flagship.software.add_rule")}
            </Button>
          ) : null}
          {subTab === "agents" ? (
            <Button disabled={busyId === "__recheck__"} onClick={() => void handleRecheckPolicies()}>
              {t("workstations.flagship.controls.recheck_policy")}
            </Button>
          ) : null}
        </div>
      </div>

      {subTab === "channels" ? (
        <div className="sli-ws-controls-channels">
          <div className="sli-ds-table__scroll">
            <table>
              <thead>
                <tr>
                  <th>{t("workstations.flagship.controls.col_channel")}</th>
                  <th>{t("workstations.workspace.channel")}</th>
                  <th>{t("workstations.flagship.controls.col_coverage")}</th>
                  <th>{t("workstations.flagship.controls.col_load")}</th>
                  <th>{t("workstations.flagship.controls.col_gpo_conflict")}</th>
                  <th>{t("workstations.flagship.controls.col_state")}</th>
                  <th data-align="end">{t("workstations.flagship.controls.col_actions")}</th>
                </tr>
              </thead>
              <tbody>
                {channelSummary.map((ch) => {
                  const pct = ch.total > 0 ? Math.round((ch.covered / ch.total) * 100) : 0;
                  return (
                    <tr key={ch.id} className="sli-ws-data-row">
                      <td>
                        <strong>{ch.name}</strong>
                      </td>
                      <td className="sli-ws-mono sli-ws-muted">{ch.channel}</td>
                      <td style={{ minWidth: "150px" }}>
                        <div className="sli-ws-inline-wrap">
                          <span className="sli-ds-bar-track" style={{ maxWidth: "90px" }}>
                            <span className="sli-ds-bar-fill" style={{ width: `${pct}%` }} />
                          </span>
                          <span className="sli-ws-mono">
                            {formatNumber(ch.covered)}/{formatNumber(ch.total)}
                          </span>
                        </div>
                      </td>
                      <td className="sli-ws-nowrap">
                        <Badge tone={ch.load === "high" ? "warning" : ch.load === "medium" ? "accent" : "neutral"}>
                          {t(`workstations.flagship.controls.load_${ch.load}` as MessageKey)}
                        </Badge>
                      </td>
                      <td>
                        {ch.gpoBlocked > 0 ? (
                          <Badge tone="warning">
                            {t("workstations.flagship.controls.gpo_pcs", { count: formatNumber(ch.gpoBlocked) })}
                          </Badge>
                        ) : (
                          <span className="sli-ws-mono sli-ws-muted">0</span>
                        )}
                      </td>
                      <td className="sli-ws-nowrap">
                        <Badge tone={ch.enabled ? "success" : "neutral"}>
                          {ch.enabled
                            ? t("workstations.workspace.filter_collection_enabled")
                            : t("workstations.workspace.filter_collection_unbound")}
                        </Badge>
                      </td>
                      <td data-align="end" className="sli-ws-nowrap">
                        {ch.id === "folders" ? (
                          canMutate ? (
                            <Button onClick={() => onOpenFolderModal()}>
                              {t("workstations.flagship.controls.quick_folder_btn")}
                            </Button>
                          ) : (
                            <Button onClick={() => onSubTabChange("folders")}>
                              {t("workstations.flagship.controls.channel_configure")}
                            </Button>
                          )
                        ) : (
                          <Button
                            onClick={() => {
                              if (canMutate) {
                                document.getElementById("ws-agent-audit-plan")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
                              } else {
                                onSubTabChange("agents");
                              }
                            }}
                          >
                            {t("workstations.flagship.controls.channel_configure")}
                          </Button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {canMutate ? (
            <div id="ws-agent-audit-plan" className="sli-ws-audit-plan-box">
              <div className="sli-ws-audit-plan-box__head">
                <strong>{t("workstations.flagship.controls.agent_plan_title")}</strong>
                {workstationAgents.length > 0 ? (
                  <Select
                    label={t("workstations.flagship.controls.select_agent_plan")}
                    value={activeAgent?.id ?? ""}
                    onChange={setSelectedAgentId}
                    options={workstationAgents.map((a) => ({
                      value: a.id,
                      label: a.host_name || a.hostname || a.host_id || a.id,
                    }))}
                  />
                ) : null}
              </div>
              {activeAgent ? (
                <WorkstationAuditPlanControls
                  key={`ws-plan-${sessionKey}-${activeAgent.id}-${activeAgent.policy_revision}`}
                  sessionKey={sessionKey}
                  agent={activeAgent}
                  timeZone={timeZone}
                  onSaved={async () => {
                    await queryClient.invalidateQueries({ queryKey: ["ws-controls-agents"] });
                    await onMutated();
                  }}
                />
              ) : (
                <p className="sli-workstations__local-state">
                  {t("workstations.flagship.controls.agent_plan_empty")}
                </p>
              )}
            </div>
          ) : null}
        </div>
      ) : null}

      {subTab === "folders" ? (
        <div className="sli-ds-table__scroll">
          <table>
            <thead>
              <tr>
                <th style={{ width: "36px" }} />
                <th>{t("workstations.flagship.threats.col_station")}</th>
                <th>{t("workstations.flagship.controls.col_folder_path")}</th>
                <th>{t("workstations.flagship.controls.col_folder_ops")}</th>
                <th>{t("workstations.flagship.controls.col_folder_status")}</th>
                <th data-align="end">{t("workstations.flagship.controls.col_folder_events")}</th>
                <th data-align="end">{t("workstations.flagship.controls.col_actions")}</th>
              </tr>
            </thead>
            <tbody>
              {folders.length === 0 ? (
                <tr>
                  <td colSpan={7} className="sli-ws-empty-cell">
                    {t("workstations.flagship.controls.folders_empty")}
                  </td>
                </tr>
              ) : (
                folders.map((target) => {
                  const exp = expandedFolderId === target.target_id;
                  const evs = eventsByTarget.get(target.target_id) ?? [];
                  return (
                    <Fragment key={target.target_id}>
                      <tr
                        className="sli-ws-data-row"
                        data-clickable="true"
                        onClick={() => setExpandedFolderId(exp ? null : target.target_id)}
                      >
                        <td onClick={(e) => e.stopPropagation()}>
                          <button
                            type="button"
                            className="sli-ds-table__disclosure"
                            aria-expanded={exp}
                            aria-label={target.local_path}
                            onClick={() => setExpandedFolderId(exp ? null : target.target_id)}
                          >
                            <Icon name="chevron-right" />
                          </button>
                        </td>
                        <td onClick={(e) => e.stopPropagation()}>
                          <button
                            type="button"
                            className="sli-ds-table__link"
                            onClick={() => onOpenStationDrawer(target.station_key, "overview")}
                          >
                            <strong>{target.station_name || target.station_key}</strong>
                          </button>
                        </td>
                        <td>
                          <div className="sli-ws-mono">
                            <strong>{target.local_path}</strong>
                          </div>
                          <div className="sli-ws-muted sli-ws-text-xs">
                            {target.recursive
                              ? t("workstations.flagship.controls.recursive_yes")
                              : t("workstations.flagship.controls.recursive_no")}
                          </div>
                        </td>
                        <td>
                          <div className="sli-ws-inline-wrap">
                            {target.audit_read ? <Badge>{t("workstations.flagship.controls.op_read")}</Badge> : null}
                            {target.audit_write_delete ? (
                              <Badge>{t("workstations.flagship.controls.op_write_delete")}</Badge>
                            ) : null}
                            {target.audit_permissions ? (
                              <Badge>{t("workstations.flagship.controls.op_permissions")}</Badge>
                            ) : null}
                            {target.audit_denials ? (
                              <Badge>{t("workstations.flagship.controls.op_denials")}</Badge>
                            ) : null}
                          </div>
                        </td>
                        <td>
                          <Badge tone={folderStatusTone(target.status)}>{folderStatusLabel(target.status)}</Badge>
                        </td>
                        <td data-align="end" className="sli-ws-mono">
                          {formatNumber(target.recent_event_count)}
                        </td>
                        <td data-align="end" onClick={(e) => e.stopPropagation()}>
                          {canMutate ? (
                            <Button onClick={() => onOpenRevokeFolderModal(target)}>
                              {t("workstations.flagship.controls.revoke_btn")}
                            </Button>
                          ) : (
                            <span className="sli-ws-muted">—</span>
                          )}
                        </td>
                      </tr>
                      {exp ? (
                        <tr className="sli-ws-subrow">
                          <td colSpan={7}>
                            <div className="sli-ws-section-label">
                              {t("workstations.flagship.controls.folder_events_title", { path: target.local_path })}
                            </div>
                            {evs.length === 0 ? (
                              <p className="sli-workstations__local-state">
                                {t("workstations.flagship.controls.folder_events_empty")}
                              </p>
                            ) : (
                              <table className="sli-ws-nested-table">
                                <thead>
                                  <tr>
                                    <th>{t("workstations.flagship.hwusb.col_time")}</th>
                                    <th>{t("workstations.flagship.hwusb.col_station")}</th>
                                    <th>{t("workstations.flagship.controls.col_action")}</th>
                                    <th>{t("workstations.workspace.account")}</th>
                                    <th>{t("workstations.activity.program")}</th>
                                    <th>{t("workstations.workspace.source_file")}</th>
                                    <th>{t("workstations.workspace.event_code")}</th>
                                    <th>{t("workstations.workspace.result")}</th>
                                  </tr>
                                </thead>
                                <tbody>
                                  {evs.map((ev) => {
                                    const actionInfo = folderEventActionInfo(ev);
                                    return (
                                      <tr key={ev.event_id}>
                                        <td className="sli-ws-mono sli-ws-muted sli-ws-nowrap">
                                          {ev.observed_at_utc ? formatDateTime(ev.observed_at_utc) : "—"}
                                        </td>
                                        <td className="sli-ws-nowrap">{ev.station_name || ev.station_id}</td>
                                        <td className="sli-ws-nowrap">
                                          <Badge tone={actionInfo.tone}>{actionInfo.label}</Badge>
                                        </td>
                                        <td>{ev.actor || "—"}</td>
                                        <td className="sli-ws-mono">{ev.process_name || "—"}</td>
                                        <td className="sli-ws-mono">{ev.file_path || ev.path}</td>
                                        <td className="sli-ws-mono">{ev.event_kind}</td>
                                        <td className="sli-ws-nowrap">{folderEventOutcomeLabel(ev.outcome)}</td>
                                      </tr>
                                    );
                                  })}
                                </tbody>
                              </table>
                            )}
                          </td>
                        </tr>
                      ) : null}
                    </Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      ) : null}

      {subTab === "unwanted" ? (
        <div className="sli-ds-table__scroll">
          <table>
            <thead>
              <tr>
                <th>{t("workstations.flagship.controls.col_enabled")}</th>
                <th>{t("workstations.flagship.controls.col_category")}</th>
                <th>{t("workstations.flagship.controls.col_severity")}</th>
                <th>{t("workstations.flagship.controls.col_patterns")}</th>
                <th>{t("workstations.flagship.controls.col_exceptions")}</th>
                <th data-align="end">{t("workstations.flagship.controls.col_hits")}</th>
                <th data-align="end">{t("workstations.flagship.controls.col_actions")}</th>
              </tr>
            </thead>
            <tbody>
              {categories.map((cat) => {
                const name = locale === "en" ? cat.display_name_en : cat.display_name_ru;
                return (
                  <tr key={cat.category_id} className="sli-ws-data-row">
                    <td>
                      <Switch
                        label={name}
                        checked={cat.enabled}
                        disabled={!canMutate || busyId === cat.category_id}
                        onChange={() => void handleToggleCategory(cat)}
                      />
                    </td>
                    <td>
                      <strong>{name}</strong>
                      <div className="sli-ws-muted sli-ws-text-xs">{categoryActionModeLabel(cat.action_mode)}</div>
                    </td>
                    <td>
                      {canMutate ? (
                        <button
                          type="button"
                          className="sli-ws-sev-btn"
                          disabled={busyId === cat.category_id}
                          onClick={() => void handleCycleSeverity(cat)}
                        >
                          <SeverityBadge severity={cat.severity} />
                        </button>
                      ) : (
                        <SeverityBadge severity={cat.severity} />
                      )}
                    </td>
                    <td>
                      <div className="sli-ws-inline-wrap">
                        {cat.patterns.map((pat) => (
                          <Badge key={pat}>{pat}</Badge>
                        ))}
                      </div>
                    </td>
                    <td>
                      {cat.exceptions.length === 0 ? (
                        <span className="sli-ws-muted">{t("workstations.flagship.controls.no_exceptions")}</span>
                      ) : (
                        <div className="sli-ws-exception-list">
                          {cat.exceptions.map((ex) => (
                            <div key={ex.exception_id} className="sli-ws-exception-item">
                              <span className="sli-ws-mono">
                                <strong>{ex.station_key}</strong>: {ex.pattern}
                              </span>
                              {canMutate ? (
                                <button
                                  type="button"
                                  className="sli-ds-button sli-ws-mini-btn"
                                  disabled={busyId === ex.exception_id}
                                  onClick={() => void handleDeleteException(ex.exception_id)}
                                >
                                  ×
                                </button>
                              ) : null}
                            </div>
                          ))}
                        </div>
                      )}
                    </td>
                    <td data-align="end" className="sli-ws-mono">
                      <strong>{formatNumber(cat.hit_count)}</strong>
                    </td>
                    <td data-align="end">
                      {canMutate ? (
                        <Button onClick={() => onOpenSwRuleModal(cat.category_id)}>
                          {t("workstations.flagship.controls.add_pattern_btn")}
                        </Button>
                      ) : (
                        <span className="sli-ws-muted">—</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : null}

      {subTab === "agents" ? (
        <div className="sli-ds-table__scroll">
          <table>
            <thead>
              <tr>
                <th>{t("workstations.flagship.threats.col_station")}</th>
                <th>{t("workstations.flagship.controls.col_agent_ver")}</th>
                <th>{t("workstations.flagship.controls.col_link")}</th>
                <th>{t("workstations.flagship.controls.col_audit_policy")}</th>
                <th data-align="end">{t("workstations.flagship.controls.col_queue")}</th>
                <th data-align="end">{t("workstations.flagship.controls.col_folders_cnt")}</th>
                <th data-align="end">{t("workstations.flagship.controls.col_actions")}</th>
              </tr>
            </thead>
            <tbody>
              {stations.map((st) => {
                const isOutdated =
                  Boolean(st.agent_version && latestAgentVer) &&
                  compareAgentVersions(st.agent_version, latestAgentVer) < 0;
                const policyTone = st.gpo_conflict
                  ? "warning"
                  : st.audit_status === "applied" || st.audit_status === "ok"
                    ? "success"
                    : st.audit_status === "conflict" || st.audit_status === "blocked"
                      ? "warning"
                      : "neutral";
                return (
                  <tr key={st.station_id} className="sli-ws-data-row">
                    <td>
                      <button
                        type="button"
                        className="sli-ds-table__link"
                        onClick={() => onOpenStationDrawer(st.station_id, "overview")}
                      >
                        <strong>{st.display_name || st.host_name || st.station_id}</strong>
                      </button>
                      {st.domain_name ? (
                        <div className="sli-ws-muted sli-ws-text-xs">{st.domain_name}</div>
                      ) : null}
                    </td>
                    <td className="sli-ws-mono sli-ws-nowrap">
                      <div className="sli-ws-inline-wrap">
                        <span>{st.agent_version || "—"}</span>
                        {isOutdated ? (
                          <Badge tone="warning">{t("workstations.flagship.controls.agent_outdated")}</Badge>
                        ) : null}
                      </div>
                    </td>
                    <td className="sli-ws-nowrap" style={{ minWidth: "9rem" }}>
                      <div className="sli-ws-inline-status">
                        <span className={`sli-ws-dot ${st.online ? "sli-ws-dot--ok" : "sli-ws-dot--off"}`} />
                        <span>
                          {st.online
                            ? t("workstations.flagship.controls.online")
                            : t("workstations.flagship.controls.offline")}
                        </span>
                      </div>
                      {st.last_seen_utc ? (
                        <div className="sli-ws-mono sli-ws-muted sli-ws-text-xs">
                          {formatDateTime(st.last_seen_utc)}
                        </div>
                      ) : null}
                    </td>
                    <td className="sli-ws-nowrap">
                      <Badge tone={policyTone}>{auditPolicyLabel(st.audit_status, st.gpo_conflict)}</Badge>
                    </td>
                    <td data-align="end" className="sli-ws-mono">
                      {st.queue_mb.toFixed(1)}
                    </td>
                    <td data-align="end" className="sli-ws-mono">
                      {formatNumber(st.audited_folders_count)}
                    </td>
                    <td data-align="end" className="sli-ws-nowrap">
                      {canMutate ? (
                        <Button onClick={() => onOpenFolderModal(st.station_id)}>
                          {t("workstations.flagship.controls.quick_folder_btn")}
                        </Button>
                      ) : (
                        <span className="sli-ws-muted">—</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : null}
    </div>
  );
}
