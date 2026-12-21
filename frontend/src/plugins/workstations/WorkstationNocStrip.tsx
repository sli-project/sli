import { useState } from "react";
import { Button, CardSkeleton, FlagshipCard, SegmentedHealthBar } from "../../design-system";
import { t } from "../../i18n";
import { formatNumber } from "../../shared/format";
import { computeStationSeverity, countVisibleHwUsbEvents, isPrivRiskStation, signalCategoryOf } from "./controls-helpers";
import type {
  ControlsPeriod,
  ControlsSubTab,
  MainTabId,
  PostureKey,
  SignalCategory,
  ThreatMode,
  WorkstationControlsDto,
} from "./controls-types";

export interface WorkstationNocStripProps {
  narrow: boolean;
  preferenceKey: string;
  controls: WorkstationControlsDto | null;
  loading: boolean;
  period: ControlsPeriod;
  postureFilter: PostureKey | null;
  signalCatFilter: SignalCategory | null;
  privRiskOnly: boolean;
  onTogglePosture: (key: PostureKey) => void;
  onToggleSignalCategory: (cat: SignalCategory) => void;
  onTogglePrivRisk: () => void;
  onJumpToRemoteSessions: () => void;
  onJumpToSoftware: () => void;
  onJumpToFolders: (sub: ControlsSubTab) => void;
}

export function WorkstationNocStrip({
  narrow,
  preferenceKey,
  controls,
  loading,
  period,
  postureFilter,
  signalCatFilter,
  privRiskOnly,
  onTogglePosture,
  onToggleSignalCategory,
  onTogglePrivRisk,
  onJumpToRemoteSessions,
  onJumpToSoftware,
  onJumpToFolders,
}: WorkstationNocStripProps) {
  const [expanded, setExpanded] = useState(() => {
    try { return localStorage.getItem(preferenceKey) === "true"; }
    catch { return false; }
  });
  function toggleSummary() {
    setExpanded(!expanded);
    try { localStorage.setItem(preferenceKey, String(!expanded)); }
    catch { /* Keep the in-memory choice when storage is unavailable. */ }
  }

  if (loading && !controls) {
    return (
      <section className="sli-ws-noc sli-ds-flagship-grid-3" aria-label={t("workstations.flagship.noc_aria")}>
        <CardSkeleton />
        <CardSkeleton />
        <CardSkeleton />
      </section>
    );
  }
  if (!controls) return null;

  const { posture_summary: summary, fleet_posture: stations, promoted_signals: signals, remote_sessions: sessions, fleet_software: softwareHits, folder_audits: folders } = controls;
  const ratio = (ok: number, known: number) => known ? `${formatNumber(ok)}/${formatNumber(known)}` : "—";

  const postureRows: Array<{ key: PostureKey; label: string; ok: number; known: number; criticalTone?: boolean; mutedTone?: boolean }> = [
    { key: "bitlocker", label: t("workstations.flagship.noc.bitlocker"), ok: summary.bitlocker_ok, known: summary.total_stations - summary.bitlocker_unknown, criticalTone: true },
    { key: "defender", label: t("workstations.flagship.noc.defender"), ok: summary.defender_ok, known: summary.total_stations - summary.defender_unknown, criticalTone: true },
    { key: "secureboot", label: t("workstations.flagship.noc.secureboot"), ok: summary.secure_boot_ok, known: summary.total_stations - summary.secure_boot_unknown },
    { key: "firewall", label: t("workstations.flagship.noc.firewall"), ok: summary.firewall_ok, known: summary.total_stations - summary.firewall_unknown },
    { key: "appcontrol", label: t("workstations.flagship.noc.appcontrol"), ok: summary.app_control_ok, known: summary.total_stations - summary.app_control_unknown, mutedTone: true },
  ];

  const sigCounts: Record<SignalCategory, number> = {
    defender: 0, exec: 0, network: 0, device: countVisibleHwUsbEvents(controls),
  };
  for (const sig of signals) {
    const category = signalCategoryOf(sig.signal_key);
    if (category !== "device") sigCounts[category] += sig.count;
  }

  const signalRows: Array<{ key: SignalCategory; sym: string; label: string; count: number; tone?: "danger" | "warning" }> = [
    { key: "defender", sym: "■", label: t("workstations.flagship.noc.sig_defender"), count: sigCounts.defender, tone: "danger" },
    { key: "exec", sym: "◆", label: t("workstations.flagship.noc.sig_exec"), count: sigCounts.exec, tone: "warning" },
    { key: "network", sym: "▲", label: t("workstations.flagship.noc.sig_network"), count: sigCounts.network, tone: "warning" },
    { key: "device", sym: "●", label: t("workstations.flagship.noc.sig_device"), count: sigCounts.device },
  ];
  const maxSignal = Math.max(1, ...signalRows.map((item) => item.count));
  const totalSignals = summary.promoted_signals_count;

  const toggle = narrow && (
    <Button variant="ghost" aria-expanded={expanded} onClick={toggleSummary}>
      {expanded ? t("workstations.flagship.noc.hide") : t("workstations.flagship.noc.show")}
    </Button>
  );
  if (narrow && !expanded) {
    return (
      <section className="sli-ws-summary" aria-label={t("workstations.flagship.noc_aria")}>
        <div className="sli-ws-summary__counts">
          <span>{t("workstations.flagship.noc.protection", {
            bitlocker: ratio(summary.bitlocker_ok, summary.total_stations - summary.bitlocker_unknown),
            defender: ratio(summary.defender_ok, summary.total_stations - summary.defender_unknown),
          })}</span>
          <span>{t("workstations.flagship.noc.signals")} <strong>{formatNumber(totalSignals)}</strong></span>
          <span>{t("workstations.flagship.noc.software")} <strong>{formatNumber(summary.unwanted_software_hits)}</strong></span>
          <span>{t("workstations.flagship.noc.folders")} <strong>{formatNumber(folders.targets.length)}</strong></span>
        </div>
        {toggle}
      </section>
    );
  }

  let okCount = 0;
  let warnCount = 0;
  let critCount = 0;
  let privRiskCount = 0;
  for (const st of stations) {
    const sev = computeStationSeverity(st, signals, softwareHits);
    if (sev === "critical") critCount += 1;
    else if (sev === "high" || sev === "medium") warnCount += 1;
    else okCount += 1;
    if (isPrivRiskStation(st, signals, softwareHits)) privRiskCount += 1;
  }

  const activeRemoteCount = sessions.filter((s) => s.active).length;
  const periodLabel = t(`workstations.flagship.noc.period_${period}`);

  return (
    <section className="sli-ws-noc sli-ds-flagship-grid-3" aria-label={t("workstations.flagship.noc_aria")}>
      {toggle}
      <FlagshipCard
        title={t("workstations.flagship.noc.posture_title")}
        count={t("workstations.flagship.noc.posture_count", { count: formatNumber(summary.total_stations) })}
      >
        <div className="sli-ds-matrix">
          {postureRows.map((row) => {
            const gaps = row.known - row.ok;
            const pct = row.known > 0 ? Math.round((row.ok / row.known) * 100) : 0;
            const fillTone = gaps > 0 && !row.mutedTone ? (row.criticalTone ? "danger" : "warning") : undefined;
            const numTone = gaps === 0 ? "muted" : row.mutedTone ? "muted" : row.criticalTone ? "danger" : "warning";
            return (
              <button
                key={row.key}
                type="button"
                className="sli-ds-matrix__row"
                aria-pressed={postureFilter === row.key}
                onClick={() => onTogglePosture(row.key)}
              >
                <span className="sli-ds-matrix__label">{row.label}</span>
                <span className="sli-ds-bar-track">
                  <span className="sli-ds-bar-fill" data-tone={fillTone} style={{ width: `${pct}%` }} />
                </span>
                <span className="sli-ds-matrix__num" data-tone={numTone}>
                  {ratio(row.ok, row.known)}
                  {gaps > 0 ? ` (${formatNumber(gaps)})` : ""}
                </span>
              </button>
            );
          })}
        </div>
      </FlagshipCard>

      <FlagshipCard
        title={t("workstations.flagship.noc.signals_title")}
        count={formatNumber(totalSignals)}
      >
        <div className="sli-ds-matrix">
          {signalRows.map((row) => {
            const pct = row.count > 0 ? Math.max(6, Math.round((row.count / maxSignal) * 100)) : 0;
            return (
              <button
                key={row.key}
                type="button"
                className="sli-ds-matrix__row"
                aria-pressed={signalCatFilter === row.key}
                onClick={() => onToggleSignalCategory(row.key)}
              >
                <span className="sli-ds-matrix__label">
                  <span className="sli-ws-sym" data-tone={row.tone} aria-hidden="true">{row.sym}</span>{" "}
                  {row.label}
                </span>
                <span className="sli-ds-bar-track">
                  <span className="sli-ds-bar-fill" data-tone={row.count > 0 ? row.tone : undefined} style={{ width: `${pct}%` }} />
                </span>
                <span className="sli-ds-matrix__num" data-tone={row.count > 0 ? row.tone : "muted"}>
                  {formatNumber(row.count)}
                </span>
              </button>
            );
          })}
          <button
            type="button"
            className="sli-ws-pivot-row"
            onClick={onJumpToRemoteSessions}
          >
            <span className="sli-ws-pivot-row__label">{t("workstations.flagship.noc.remote_pivot")}</span>
            <span className="sli-ds-badge" data-tone={activeRemoteCount > 0 ? "danger" : undefined}>
              {t("workstations.flagship.noc.remote_badge", {
                active: formatNumber(activeRemoteCount),
                total: formatNumber(sessions.length),
              })}
            </span>
          </button>
        </div>
      </FlagshipCard>

      <FlagshipCard
        title={t("workstations.flagship.noc.health_title")}
        count={periodLabel}
      >
        <div className="sli-ws-health-wrap">
          <SegmentedHealthBar fail={critCount} warn={warnCount} ok={okCount} />
          <div className="sli-ws-health-legend">
            <span>
              <span className="sli-ws-dot sli-ws-dot--ok" aria-hidden="true" />
              {t("workstations.flagship.noc.health_ok")}{" "}
              <strong className="sli-ws-mono">{formatNumber(okCount)}</strong>
            </span>
            <span>
              <span className="sli-ws-dot sli-ws-dot--warn" aria-hidden="true" />
              {t("workstations.flagship.noc.health_warn")}{" "}
              <strong className="sli-ws-mono">{formatNumber(warnCount)}</strong>
            </span>
            <span>
              <span className="sli-ws-dot sli-ws-dot--crit" aria-hidden="true" />
              {t("workstations.flagship.noc.health_crit")}{" "}
              <strong className="sli-ws-mono">{formatNumber(critCount)}</strong>
            </span>
          </div>
        </div>
        <div className="sli-ws-pivots">
          <button
            type="button"
            className="sli-ws-pivot-row"
            aria-pressed={privRiskOnly}
            onClick={onTogglePrivRisk}
          >
            <span className="sli-ws-pivot-row__label">{t("workstations.flagship.noc.priv_risk")}</span>
            <span className="sli-ds-badge" data-tone={privRiskCount > 0 ? "danger" : undefined}>
              {formatNumber(privRiskCount)}
            </span>
          </button>
          <button type="button" className="sli-ws-pivot-row" onClick={onJumpToSoftware}>
            <span className="sli-ws-pivot-row__label">{t("workstations.flagship.noc.unwanted_sw")}</span>
            <span className="sli-ds-badge" data-tone={summary.unwanted_software_hits > 0 ? "warning" : undefined}>
              {formatNumber(summary.unwanted_software_hits)}
            </span>
          </button>
          <button type="button" className="sli-ws-pivot-row" onClick={() => onJumpToFolders("folders")}>
            <span className="sli-ws-pivot-row__label">{t("workstations.flagship.noc.audited_folders")}</span>
            <span className="sli-ds-badge" data-tone={folders.events.length > 0 ? "accent" : undefined}>
              {t("workstations.flagship.noc.folders_badge", {
                folders: formatNumber(folders.targets.length),
                events: formatNumber(folders.events.length),
              })}
            </span>
          </button>
        </div>
      </FlagshipCard>
    </section>
  );
}

export type { MainTabId, ThreatMode };
