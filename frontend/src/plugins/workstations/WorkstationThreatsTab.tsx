import { Fragment, useMemo, useState } from "react";
import { Radio, RadioGroup } from "react-aria-components";
import { Badge, Button, Icon, SeverityBadge } from "../../design-system";
import { useDateFormatters } from "../../design-system/useDateFormatters";
import { getLocale, t } from "../../i18n";
import { formatNumber } from "../../shared/format";
import {
  copyTextToClipboard,
  formatDurationSeconds,
  remoteSessionPowerShell,
  remoteSessionSeverity,
  severityRank,
  signalCategoryOf,
} from "./controls-helpers";
import type {
  FleetPostureRow,
  PromotedSignal,
  SignalCategory,
  StationDrawerTab,
  ThreatMode,
  WorkstationControlsDto,
} from "./controls-types";

export interface WorkstationThreatsTabProps {
  controls: WorkstationControlsDto | null;
  mode: ThreatMode;
  onModeChange: (mode: ThreatMode) => void;
  signalCatFilter: SignalCategory | null;
  onSignalCatChange: (cat: SignalCategory | null) => void;
  remoteFilter: "all" | "active" | "risk";
  onRemoteFilterChange: (next: "all" | "active" | "risk") => void;
  searchQuery: string;
  onOpenStationDrawer: (stationId: string, tab?: StationDrawerTab) => void;
  onNotify: (msg: string) => void;
}

export function WorkstationThreatsTab({
  controls,
  mode,
  onModeChange,
  signalCatFilter,
  onSignalCatChange,
  remoteFilter,
  onRemoteFilterChange,
  searchQuery,
  onOpenStationDrawer,
  onNotify,
}: WorkstationThreatsTabProps) {
  const locale = getLocale();
  const { formatDateTime } = useDateFormatters();
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [localSearch, setLocalSearch] = useState("");

  const q = (localSearch || searchQuery).trim().toLowerCase();
  const postureMap = useMemo(() => {
    const map = new Map<string, FleetPostureRow>();
    for (const row of controls?.fleet_posture ?? []) map.set(row.station_id, row);
    return map;
  }, [controls]);

  const signals = useMemo(() => {
    const raw = controls?.promoted_signals ?? [];
    return raw
      .filter((sig) => {
        if (signalCatFilter && signalCategoryOf(sig.signal_key) !== signalCatFilter) return false;
        if (q) {
          const title = locale === "en" ? sig.title_en : sig.title_ru;
          const hay = [
            title,
            sig.signal_key,
            sig.event_ids.join(" "),
            ...sig.sample_events.map((s) =>
              [
                s.station_name,
                s.station_id,
                s.target,
                s.process_name,
                s.executable_path,
                s.command_line,
                s.actor,
                s.sha256,
                s.signer,
              ]
                .filter(Boolean)
                .join(" "),
            ),
          ]
            .join(" ")
            .toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      })
      .sort((a, b) => (b.count > 0 ? 1 : 0) - (a.count > 0 ? 1 : 0) || severityRank(b.severity) - severityRank(a.severity) || b.count - a.count);
  }, [controls, signalCatFilter, q, locale]);

  const sessions = useMemo(() => {
    const raw = controls?.remote_sessions ?? [];
    return raw
      .map((s, idx) => ({
        session: s,
        key: `${s.station_id}:${s.kind}:${s.event_id}:${s.observed_at_utc ?? idx}`,
        posture: postureMap.get(s.station_id),
        sev: remoteSessionSeverity(s, postureMap.get(s.station_id)),
      }))
      .filter(({ session: s, sev }) => {
        if (remoteFilter === "active" && !s.active) return false;
        if (remoteFilter === "risk" && severityRank(sev) < 2) return false;
        if (q) {
          const hay = [
            s.station_id,
            s.station_name,
            s.user,
            s.kind,
            s.source_ip,
            s.source_host,
            s.session_id,
            s.detail,
            s.process_name,
            s.share_name,
          ]
            .filter(Boolean)
            .join(" ")
            .toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      })
      .sort((a, b) => severityRank(b.sev) - severityRank(a.sev));
  }, [controls, postureMap, remoteFilter, q]);

  const allSessions = controls?.remote_sessions ?? [];
  const activeSessionsCount = allSessions.filter((s) => s.active).length;
  const riskSessionsCount = allSessions.filter(
    (s) => severityRank(remoteSessionSeverity(s, postureMap.get(s.station_id))) >= 2,
  ).length;
  const activeSignalsTotal = (controls?.promoted_signals ?? []).reduce((sum, s) => sum + s.count, 0);

  const handleCopy = async (cmd: string, message?: string) => {
    await copyTextToClipboard(cmd);
    onNotify(message ?? t("workstations.flagship.fleet.ps_copied"));
  };

  const renderSignalsTable = (rows: PromotedSignal[]) => (
    <div className="sli-ds-table__scroll">
      <table>
        <thead>
          <tr>
            <th style={{ width: "36px" }} />
            <th>{t("workstations.flagship.threats.col_severity")}</th>
            <th>{t("workstations.flagship.threats.col_signal")}</th>
            <th>{t("workstations.flagship.threats.col_events")}</th>
            <th data-align="end">{t("workstations.flagship.threats.col_count")}</th>
            <th data-align="end">{t("workstations.flagship.threats.col_stations")}</th>
            <th>{t("workstations.flagship.threats.col_latest")}</th>
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr>
              <td colSpan={7} className="sli-ws-empty-cell">
                {t("workstations.flagship.threats.signals_empty")}
              </td>
            </tr>
          ) : (
            rows.map((sig) => {
              const exp = expandedId === sig.signal_key;
              const title = locale === "en" ? sig.title_en : sig.title_ru;
              return (
                <Fragment key={sig.signal_key}>
                  <tr
                    className="sli-ws-data-row"
                    data-clickable="true"
                    onClick={() => setExpandedId(exp ? null : sig.signal_key)}
                  >
                    <td onClick={(e) => e.stopPropagation()}>
                      <button
                        type="button"
                        className="sli-ds-table__disclosure"
                        aria-expanded={exp}
                        aria-label={title}
                        onClick={() => setExpandedId(exp ? null : sig.signal_key)}
                      >
                        <Icon name="chevron-right" />
                      </button>
                    </td>
                    <td>
                      <SeverityBadge severity={sig.severity} />
                    </td>
                    <td>
                      <strong>{title}</strong>
                    </td>
                    <td className="sli-ws-mono">{sig.event_ids.join(", ")}</td>
                    <td data-align="end" className="sli-ws-mono">
                      <strong>{formatNumber(sig.count)}</strong>
                    </td>
                    <td data-align="end" className="sli-ws-mono">
                      {formatNumber(sig.stations_affected)}
                    </td>
                    <td className="sli-ws-mono sli-ws-muted">
                      {sig.latest_at_utc ? formatDateTime(sig.latest_at_utc) : "—"}
                    </td>
                  </tr>
                  {exp ? (
                    <tr className="sli-ws-subrow">
                      <td colSpan={7}>
                        {sig.sample_events.length > 0 ? (
                          <div className="sli-ws-subrow__section">
                            <div className="sli-ws-section-label">{t("workstations.flagship.threats.sample_events")}</div>
                            <div className="sli-ws-sample-list">
                              {sig.sample_events.map((ev) => {
                                const resolvedActor =
                                  ev.actor && ev.actor !== "S-1-0-0"
                                    ? ev.actor
                                    : !ev.process_name && !ev.target && ev.actor
                                      ? ev.actor
                                      : null;
                                const primaryLabel = ev.process_name || ev.target || ev.executable_path || "—";
                                return (
                                  <div key={`${sig.signal_key}-${ev.event_id}`} className="sli-ws-sample-item">
                                    <div className="sli-ws-sample-item__top">
                                      <button
                                        type="button"
                                        className="sli-ds-table__link"
                                        onClick={() => onOpenStationDrawer(ev.station_id, "threats")}
                                      >
                                        {ev.station_name || ev.station_id}
                                      </button>
                                      <span className="sli-ws-mono sli-ws-muted">#{ev.event_kind}</span>
                                      <strong className="sli-ws-mono">{primaryLabel}</strong>
                                      {resolvedActor ? (
                                        <span className="sli-ws-mono">{resolvedActor}</span>
                                      ) : null}
                                      {ev.signer ? (
                                        <Badge tone={ev.signer.toLowerCase() === "unsigned" ? "warning" : "neutral"}>
                                          {t("workstations.flagship.threats.signer_label")}: {ev.signer}
                                        </Badge>
                                      ) : null}
                                      <span className="sli-ws-mono sli-ws-muted">
                                        {ev.observed_at_utc ? formatDateTime(ev.observed_at_utc) : "—"}
                                      </span>
                                    </div>
                                    {ev.executable_path && ev.executable_path !== primaryLabel ? (
                                      <div className="sli-ws-mono sli-ws-muted sli-ws-text-xs">
                                        {ev.executable_path}
                                      </div>
                                    ) : null}
                                    {ev.command_line ? (
                                      <code className="sli-ws-sample-cmd">{ev.command_line}</code>
                                    ) : null}
                                    {ev.sha256 ? (
                                      <div className="sli-ws-sample-meta">
                                        <span className="sli-ws-mono sli-ws-muted">SHA-256: {ev.sha256}</span>
                                        <Button
                                          className="sli-ws-mini-btn"
                                          onClick={() =>
                                            void handleCopy(
                                              ev.sha256!,
                                              t("workstations.flagship.threats.sha256_copied"),
                                            )
                                          }
                                        >
                                          {t("workstations.flagship.threats.copy_sha256")}
                                        </Button>
                                      </div>
                                    ) : null}
                                  </div>
                                );
                              })}
                            </div>
                          </div>
                        ) : null}
                        <div className="sli-ws-action-box">
                          <code className="sli-ws-action-box__cmd">{sig.powershell_command}</code>
                          <Button onClick={() => void handleCopy(sig.powershell_command)}>
                            {t("workstations.flagship.fleet.copy_ps")}
                          </Button>
                        </div>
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
  );

  const renderRemoteTable = () => (
    <div className="sli-ds-table__scroll">
      <table>
        <thead>
          <tr>
            <th style={{ width: "36px" }} />
            <th>{t("workstations.flagship.threats.col_severity")}</th>
            <th>{t("workstations.flagship.threats.col_state_protocol")}</th>
            <th>{t("workstations.flagship.threats.col_station")}</th>
            <th>{t("workstations.flagship.threats.col_user")}</th>
            <th>{t("workstations.flagship.threats.col_source_ip")}</th>
            <th>{t("workstations.flagship.threats.col_time")}</th>
            <th>{t("workstations.flagship.threats.col_detail")}</th>
          </tr>
        </thead>
        <tbody>
          {sessions.length === 0 ? (
            <tr>
              <td colSpan={8} className="sli-ws-empty-cell">
                {t("workstations.flagship.threats.remote_empty")}
              </td>
            </tr>
          ) : (
            sessions.map(({ session: s, key, posture, sev }) => {
              const exp = expandedId === key;
              const ps = remoteSessionPowerShell(s);
              return (
                <Fragment key={key}>
                  <tr
                    className="sli-ws-data-row"
                    data-clickable="true"
                    onClick={() => setExpandedId(exp ? null : key)}
                  >
                    <td onClick={(e) => e.stopPropagation()}>
                      <button
                        type="button"
                        className="sli-ds-table__disclosure"
                        aria-expanded={exp}
                        aria-label={s.detail}
                        onClick={() => setExpandedId(exp ? null : key)}
                      >
                        <Icon name="chevron-right" />
                      </button>
                    </td>
                    <td>
                      {sev === "ok" ? (
                        <Badge tone="success">{t("workstations.flagship.noc.health_ok")}</Badge>
                      ) : (
                        <SeverityBadge severity={sev} />
                      )}
                    </td>
                    <td>
                      <div className="sli-ws-inline-status">
                        <span
                          className={`sli-ws-dot ${
                            s.kind === "rdp_failed" || s.event_id === 4625
                              ? "sli-ws-dot--crit"
                              : s.active
                                ? "sli-ws-dot--ok"
                                : "sli-ws-dot--off"
                          }`}
                        />
                        {s.kind === "rdp_failed" || s.event_id === 4625 ? (
                          <Badge tone="danger">{t("workstations.flagship.threats.status_rdp_failed")}</Badge>
                        ) : (
                          <>
                            <strong>{s.kind.toUpperCase()}</strong>
                            <span className="sli-ws-mono sli-ws-muted">({s.event_id})</span>
                          </>
                        )}
                      </div>
                      <div className="sli-ws-muted sli-ws-text-xs">
                        {s.kind === "rdp_failed" || s.event_id === 4625
                          ? null
                          : s.event_id === 4634
                            ? t("workstations.flagship.threats.status_closed")
                            : s.active
                              ? t("workstations.flagship.threats.status_active")
                              : t("workstations.flagship.threats.status_recent")}
                        {s.session_id
                          ? `${s.kind === "rdp_failed" || s.event_id === 4625 ? "" : " · "}${t("workstations.flagship.threats.session_id", { id: s.session_id })}`
                          : ""}
                      </div>
                    </td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <button
                        type="button"
                        className="sli-ds-table__link"
                        onClick={() => onOpenStationDrawer(s.station_id, "remote")}
                      >
                        <strong>{s.station_name || s.station_id}</strong>
                      </button>
                    </td>
                    <td>
                      <div className="sli-ws-inline-wrap">
                        <strong>{s.user || "—"}</strong>
                        {posture?.ad_privileged_user ? (
                          <Badge tone="danger">{t("workstations.flagship.fleet.ad_priv")}</Badge>
                        ) : null}
                      </div>
                    </td>
                    <td className="sli-ws-mono">
                      <div>{s.source_ip || "—"}</div>
                      {s.source_host ? (
                        <div className="sli-ws-muted sli-ws-text-xs">{s.source_host}</div>
                      ) : null}
                    </td>
                    <td className="sli-ws-mono sli-ws-muted">
                      <div>{s.observed_at_utc ? formatDateTime(s.observed_at_utc) : "—"}</div>
                      {s.duration_sec != null ? (
                        <div className="sli-ws-text-xs">
                          {t("workstations.flagship.threats.duration_label")}:{" "}
                          {formatDurationSeconds(s.duration_sec, locale === "en" ? "en" : "ru")}
                        </div>
                      ) : null}
                    </td>
                    <td>
                      <div>{s.detail}</div>
                      {s.process_name || s.share_name ? (
                        <div className="sli-ws-mono sli-ws-muted sli-ws-text-xs">
                          {s.process_name || s.share_name}
                        </div>
                      ) : null}
                    </td>
                  </tr>
                  {exp ? (
                    <tr className="sli-ws-subrow">
                      <td colSpan={8}>
                        <div className="sli-ws-action-box">
                          <div>
                            <div className="sli-ws-muted sli-ws-text-xs">
                              {t("workstations.flagship.threats.ps_label")}
                            </div>
                            <code className="sli-ws-action-box__cmd">{ps}</code>
                          </div>
                          <div className="sli-ws-inline-wrap">
                            <Button onClick={() => void handleCopy(ps)}>
                              {t("workstations.flagship.fleet.copy_ps")}
                            </Button>
                            <Button
                              variant="primary"
                              onClick={() => onOpenStationDrawer(s.station_id, "remote")}
                            >
                              {t("workstations.flagship.fleet.open_card")}
                            </Button>
                          </div>
                        </div>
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
  );

  return (
    <div className="sli-ds-table sli-ws-panel-wrap">
      <div className="sli-ws-toolbar">
        <RadioGroup
          className="sli-ds-segments"
          orientation="horizontal"
          aria-label={t("workstations.flagship.tab.threats")}
          value={mode}
          onChange={(value) => {
            setExpandedId(null);
            onModeChange(value === "remote" ? "remote" : "signals");
          }}
        >
          <Radio className="sli-ds-segment" value="signals">
            {t("workstations.flagship.threats.mode_signals", { count: formatNumber(activeSignalsTotal) })}
          </Radio>
          <Radio className="sli-ds-segment" value="remote">
            {t("workstations.flagship.threats.mode_remote", {
              active: formatNumber(activeSessionsCount),
              total: formatNumber(allSessions.length),
            })}
          </Radio>
        </RadioGroup>

        {mode === "signals" ? (
          <div className="sli-ws-pill-group" role="group" aria-label={t("workstations.flagship.threats.col_signal")}>
            {(
              [
                [null, t("workstations.flagship.threats.cat_all")],
                ["defender", t("workstations.flagship.threats.cat_defender")],
                ["exec", t("workstations.flagship.threats.cat_exec")],
                ["network", t("workstations.flagship.threats.cat_network")],
                ["device", t("workstations.flagship.threats.cat_device")],
              ] as const
            ).map(([cat, label]) => (
              <button
                key={cat ?? "all"}
                type="button"
                className="sli-ds-chip"
                aria-pressed={signalCatFilter === cat}
                onClick={() => onSignalCatChange(cat)}
              >
                {label}
              </button>
            ))}
          </div>
        ) : (
          <div className="sli-ws-pill-group" role="group" aria-label={t("workstations.flagship.threats.col_state_protocol")}>
            {(
              [
                ["all", t("workstations.flagship.threats.remote_all", { count: formatNumber(allSessions.length) })],
                ["active", t("workstations.flagship.threats.remote_active", { count: formatNumber(activeSessionsCount) })],
                ["risk", t("workstations.flagship.threats.remote_risk", { count: formatNumber(riskSessionsCount) })],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                className="sli-ds-chip"
                aria-pressed={remoteFilter === key}
                onClick={() => onRemoteFilterChange(key)}
              >
                {label}
              </button>
            ))}
          </div>
        )}

        <input
          type="search"
          className="sli-ws-search-input"
          value={localSearch}
          onChange={(e) => setLocalSearch(e.target.value)}
          placeholder={t("workstations.flagship.threats.search_placeholder")}
          aria-label={t("workstations.flagship.threats.search_placeholder")}
        />
      </div>

      {mode === "signals" ? renderSignalsTable(signals) : renderRemoteTable()}
    </div>
  );
}
