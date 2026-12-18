import { useMemo, useState } from "react";
import { Badge, Button, DetailDrawer, SeverityBadge } from "../../design-system";
import { useDateFormatters } from "../../design-system/useDateFormatters";
import { getLocale, t } from "../../i18n";
import { formatNumber } from "../../shared/format";
import { createUnwantedException } from "./controls-api";
import {
  computeStationSeverity,
  copyTextToClipboard,
  formatDurationSeconds,
  remoteSessionPowerShell,
  remoteSessionSeverity,
  stationDisplayName,
  stationRemediationPowerShell,
} from "./controls-helpers";
import type {
  FleetPostureRow,
  FolderAuditTarget,
  StationDrawerTab,
  WorkstationControlsDto,
} from "./controls-types";
import type { Station } from "./model";

export interface StationControlDrawerProps {
  open: boolean;
  stationId: string | null;
  activeTab: StationDrawerTab;
  onTabChange: (tab: StationDrawerTab) => void;
  postureRow?: FleetPostureRow;
  fleetStation?: Station;
  controls: WorkstationControlsDto | null;
  canMutate: boolean;
  onClose: () => void;
  onOpenFolderModal: (stationId: string) => void;
  onOpenRevokeFolderModal: (target: FolderAuditTarget) => void;
  onOpenFullWorkspace: (stationId: string) => void;
  onMutated: () => Promise<unknown>;
  onNotify: (msg: string) => void;
}

export function StationControlDrawer({
  open,
  stationId,
  activeTab,
  onTabChange,
  postureRow,
  fleetStation,
  controls,
  canMutate,
  onClose,
  onOpenFolderModal,
  onOpenRevokeFolderModal,
  onOpenFullWorkspace,
  onMutated,
  onNotify,
}: StationControlDrawerProps) {
  const locale = getLocale();
  const { formatDateTime } = useDateFormatters();
  const [wide, setWide] = useState(false);
  const [busySwKey, setBusySwKey] = useState<string | null>(null);

  const displayName =
    (postureRow ? stationDisplayName(postureRow) : null) ??
    fleetStation?.display_name ??
    fleetStation?.host_name ??
    stationId ??
    "";

  const stationSignals = useMemo(() => {
    if (!stationId || !controls) return [];
    return controls.promoted_signals.filter((sig) =>
      sig.sample_events.some((sample) => sample.station_id === stationId),
    );
  }, [controls, stationId]);

  const stationSessions = useMemo(() => {
    if (!stationId || !controls) return [];
    return controls.remote_sessions.filter((s) => s.station_id === stationId);
  }, [controls, stationId]);

  const stationSoftware = useMemo(() => {
    if (!stationId || !controls) return [];
    return controls.fleet_software.filter((s) => s.station_id === stationId);
  }, [controls, stationId]);

  const stationFolders = useMemo(() => {
    if (!stationId || !controls) return [];
    return controls.folder_audits.targets.filter((f) => f.station_key === stationId);
  }, [controls, stationId]);

  const stationHwChanges = useMemo(() => {
    if (!stationId || !controls) return [];
    return controls.hardware_usb.hardware_changes.filter((c) => c.station_id === stationId);
  }, [controls, stationId]);

  const stationUsbEvents = useMemo(() => {
    if (!stationId || !controls) return [];
    return controls.hardware_usb.usb_events.filter((u) => u.station_id === stationId);
  }, [controls, stationId]);

  if (!open || !stationId) return null;

  const severity = postureRow
    ? computeStationSeverity(postureRow, controls?.promoted_signals ?? [], controls?.fleet_software ?? [])
    : "ok";

  const subtitleParts = [
    postureRow?.domain_name || fleetStation?.domain_name,
    postureRow?.operating_system || fleetStation?.operating_system,
    postureRow?.agent_version || fleetStation?.agent_version
      ? `${t("workstations.overview.agent")} ${postureRow?.agent_version || fleetStation?.agent_version}`
      : null,
    postureRow?.last_seen_utc
      ? formatDateTime(postureRow.last_seen_utc)
      : fleetStation?.last_seen
        ? formatDateTime(fleetStation.last_seen)
        : null,
  ].filter(Boolean);

  const innerTabs: Array<{ id: StationDrawerTab; label: string }> = [
    { id: "overview", label: t("workstations.flagship.drawer.tab_overview") },
    { id: "threats", label: t("workstations.flagship.drawer.tab_threats", { count: formatNumber(stationSignals.length) }) },
    { id: "remote", label: t("workstations.flagship.drawer.tab_remote", { count: formatNumber(stationSessions.length) }) },
    { id: "software", label: t("workstations.flagship.drawer.tab_software", { count: formatNumber(stationSoftware.length) }) },
    {
      id: "hardware",
      label: t("workstations.flagship.drawer.tab_hardware", {
        count: formatNumber(stationHwChanges.length + stationUsbEvents.length),
      }),
    },
  ];

  const defenderFlagTiles: Array<{ key: string; label: string; value: boolean | null }> = postureRow
    ? [
        { key: "av", label: t("workstations.flagship.drawer.flag_av"), value: postureRow.defender_flags.antivirus_enabled },
        { key: "rtp", label: t("workstations.flagship.drawer.flag_rtp"), value: postureRow.defender_flags.real_time_protection_enabled },
        { key: "bm", label: t("workstations.flagship.drawer.flag_bm"), value: postureRow.defender_flags.behavior_monitor_enabled },
        { key: "ioav", label: t("workstations.flagship.drawer.flag_ioav"), value: postureRow.defender_flags.ioav_protection_enabled },
        { key: "nis", label: t("workstations.flagship.drawer.flag_nis"), value: postureRow.defender_flags.nis_enabled },
        { key: "tamper", label: t("workstations.flagship.drawer.flag_tamper"), value: postureRow.defender_flags.tamper_protected },
      ]
    : [];

  const copyCommand = async (cmd: string) => {
    await copyTextToClipboard(cmd);
    onNotify(t("workstations.flagship.fleet.ps_copied"));
  };

  const localizedControlState = (value: string | null | undefined): string => {
    const norm = (value ?? "unknown").toLowerCase();
    if (norm === "ok" || norm === "on") return t("workstations.flagship.drawer.state_on");
    if (norm === "off") return t("workstations.flagship.drawer.state_off");
    if (norm === "conflict") return t("workstations.flagship.drawer.state_conflict");
    if (norm === "partial") return t("workstations.flagship.drawer.state_partial");
    return t("workstations.flagship.drawer.state_unknown");
  };

  const hasHwSpec = Boolean(
    postureRow &&
      (postureRow.hw_spec?.cpu ||
        postureRow.hw_spec?.ram_gb != null ||
        postureRow.hw_spec?.bios ||
        (postureRow.hw_spec?.mac_addresses && postureRow.hw_spec.mac_addresses.length > 0) ||
        postureRow.ou_dn ||
        postureRow.ip_address),
  );

  return (
    <DetailDrawer
      open={open}
      size={wide ? "wide" : undefined}
      title={
        <span className="sli-ws-inline-wrap">
          <span>{displayName}</span>
          {severity !== "ok" ? <SeverityBadge severity={severity} /> : null}
          {postureRow?.ad_privileged_user ? (
            <Badge tone="danger">{t("workstations.flagship.fleet.ad_priv")}</Badge>
          ) : null}
        </span>
      }
      subtitle={subtitleParts.join(" · ")}
      headerActions={
        <Button onClick={() => setWide((current) => !current)}>
          {wide ? t("workstations.flagship.drawer.compact") : t("workstations.flagship.drawer.wide")}
        </Button>
      }
      onClose={onClose}
      footer={
        <div className="sli-ws-drawer-foot">
          <span className="sli-ws-muted sli-ws-text-xs">{t("workstations.flagship.drawer.footer_note")}</span>
          <div className="sli-ws-inline-wrap">
            <Button onClick={() => onOpenFullWorkspace(stationId)}>
              {t("workstations.flagship.drawer.open_full_station")}
            </Button>
            <Button variant="primary" onClick={onClose}>
              {t("drawer.close")}
            </Button>
          </div>
        </div>
      }
    >
      <div className="sli-ds-tabs sli-ws-drawer-tabs" role="tablist" aria-label={displayName}>
        {innerTabs.map((tab) => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            className="sli-ds-chip"
            aria-selected={activeTab === tab.id}
            onClick={() => onTabChange(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {activeTab === "overview" ? (
        <div className="sli-ws-drawer-sections">
          {postureRow ? (
            <>
              <div>
                <div className="sli-ws-section-head">
                  <span className="sli-ws-section-label">{t("workstations.flagship.drawer.defender_title")}</span>
                  {postureRow.defender_engine_version ? (
                    <span className="sli-ws-mono sli-ws-muted sli-ws-text-xs">
                      {t("workstations.flagship.drawer.defender_engine", {
                        version: postureRow.defender_engine_version,
                      })}
                    </span>
                  ) : null}
                </div>
                <div className="sli-ws-flags-grid">
                  {defenderFlagTiles.map((tile) => (
                    <div
                      key={tile.key}
                      className="sli-ws-flag-tile"
                      data-state={tile.value === false ? "fail" : tile.value === true ? "ok" : "unknown"}
                    >
                      <span>{tile.label}</span>
                      <strong>
                        {tile.value === true
                          ? t("workstations.flagship.drawer.flag_on")
                          : tile.value === false
                            ? t("workstations.flagship.drawer.flag_off")
                            : t("workstations.flagship.drawer.flag_unknown")}
                      </strong>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <div className="sli-ws-section-label">{t("workstations.flagship.drawer.platform_title")}</div>
                <div className="sli-ws-kv-grid">
                  <div className="sli-ws-kv" data-alert={postureRow.secure_boot === false || undefined}>
                    <span className="sli-ws-kv__label">{t("workstations.flagship.drawer.sb_tpm")}</span>
                    <span className="sli-ws-kv__val">
                      Secure Boot:{" "}
                      {postureRow.secure_boot === true
                        ? t("workstations.flagship.drawer.flag_on")
                        : postureRow.secure_boot === false
                          ? t("workstations.flagship.drawer.flag_off")
                          : "—"}{" "}
                      · TPM {postureRow.tpm_version || (postureRow.tpm_enabled ? t("workstations.flagship.drawer.flag_on") : "—")}
                    </span>
                  </div>
                  <div className="sli-ws-kv" data-alert={postureRow.fw === "off" || postureRow.fw === "conflict" || undefined}>
                    <span className="sli-ws-kv__label">{t("workstations.flagship.drawer.fw_ac")}</span>
                    <span className="sli-ws-kv__val">
                      FW: {localizedControlState(postureRow.fw)} · AC: {localizedControlState(postureRow.ac)}
                    </span>
                  </div>
                  {postureRow.bitlocker_volumes.map((vol, idx) => (
                    <div
                      key={`${vol.mount ?? idx}`}
                      className="sli-ws-kv"
                      data-alert={vol.bitlocker === "off" || undefined}
                    >
                      <span className="sli-ws-kv__label">
                        {t("workstations.flagship.drawer.volume_label", { mount: vol.mount || "—" })}
                        {vol.system ? ` · ${t("workstations.flagship.drawer.volume_system")}` : ""}
                      </span>
                      <span className="sli-ws-kv__val">{localizedControlState(vol.bitlocker)}</span>
                    </div>
                  ))}
                </div>
              </div>
            </>
          ) : null}

          <div>
            <div className="sli-ws-section-head">
              <span className="sli-ws-section-label">
                {t("workstations.flagship.drawer.folders_title", { count: formatNumber(stationFolders.length) })}
              </span>
              {canMutate ? (
                <Button onClick={() => onOpenFolderModal(stationId)}>
                  {t("workstations.flagship.controls.add_folder_btn")}
                </Button>
              ) : null}
            </div>
            {stationFolders.length === 0 ? (
              <div className="sli-ws-kv">
                <span className="sli-ws-muted">{t("workstations.flagship.drawer.folders_empty")}</span>
              </div>
            ) : (
              <div className="sli-ws-drawer-list">
                {stationFolders.map((folder) => (
                  <div key={folder.target_id} className="sli-ws-flag-tile">
                    <div>
                      <div className="sli-ws-mono">
                        <strong>{folder.local_path}</strong>
                      </div>
                      <div className="sli-ws-muted sli-ws-text-xs">
                        {formatNumber(folder.recent_event_count)} {t("workstations.flagship.controls.col_folder_events")} ·{" "}
                        {folder.recursive
                          ? t("workstations.flagship.controls.recursive_yes")
                          : t("workstations.flagship.controls.recursive_no")}
                      </div>
                    </div>
                    {canMutate ? (
                      <Button onClick={() => onOpenRevokeFolderModal(folder)}>
                        {t("workstations.flagship.controls.revoke_btn")}
                      </Button>
                    ) : null}
                  </div>
                ))}
              </div>
            )}
          </div>

          {postureRow ? (
            <div>
              <div className="sli-ws-section-label">{t("workstations.flagship.drawer.remediation_title")}</div>
              <div className="sli-ws-action-box">
                <code className="sli-ws-action-box__cmd">{stationRemediationPowerShell(postureRow)}</code>
                <Button onClick={() => void copyCommand(stationRemediationPowerShell(postureRow))}>
                  {t("workstations.flagship.fleet.copy_ps")}
                </Button>
              </div>
            </div>
          ) : null}
        </div>
      ) : null}

      {activeTab === "threats" ? (
        <div className="sli-ws-drawer-sections">
          {stationSignals.length === 0 ? (
            <p className="sli-workstations__local-state">
              {t("workstations.flagship.drawer.threats_empty", { station: displayName })}
            </p>
          ) : (
            stationSignals.map((sig) => (
              <div key={sig.signal_key} className="sli-ds-card">
                <div className="sli-ds-card__head">
                  <span className="sli-ds-card__title">
                    <SeverityBadge severity={sig.severity} />{" "}
                    {locale === "en" ? sig.title_en : sig.title_ru}
                  </span>
                  <span className="sli-ds-card__count">{sig.event_ids.join(", ")}</span>
                </div>
                <div className="sli-ds-card__body">
                  <div className="sli-ws-sample-list">
                    {sig.sample_events
                      .filter((ev) => ev.station_id === stationId)
                      .map((ev) => (
                        <div key={ev.event_id} className="sli-ws-sample-item">
                          <span className="sli-ws-mono">#{ev.event_kind}</span>
                          <span className="sli-ws-mono">{ev.target || "—"}</span>
                          <span className="sli-ws-mono sli-ws-muted">
                            {ev.observed_at_utc ? formatDateTime(ev.observed_at_utc) : "—"}
                          </span>
                        </div>
                      ))}
                  </div>
                  <div className="sli-ws-action-box">
                    <code className="sli-ws-action-box__cmd">{sig.powershell_command}</code>
                    <Button onClick={() => void copyCommand(sig.powershell_command)}>
                      {t("workstations.flagship.fleet.copy_ps")}
                    </Button>
                  </div>
                </div>
              </div>
            ))
          )}
        </div>
      ) : null}

      {activeTab === "remote" ? (
        <div className="sli-ws-drawer-sections">
          {postureRow ? (
            <div className="sli-ws-kv-grid">
              <div
                className="sli-ws-kv"
                data-alert={(postureRow.local_admin_events ?? 0) > 0 || undefined}
              >
                <span className="sli-ws-kv__label">{t("workstations.flagship.drawer.local_admins_tile")}</span>
                <span className="sli-ws-kv__val sli-ws-mono">
                  <strong>{formatNumber(postureRow.local_admin_events ?? 0)}</strong>
                </span>
              </div>
              <div
                className="sli-ws-kv"
                data-alert={(postureRow.network_signal_events ?? 0) > 0 || undefined}
              >
                <span className="sli-ws-kv__label">{t("workstations.flagship.drawer.network_signals_tile")}</span>
                <span className="sli-ws-kv__val sli-ws-mono">
                  <strong>{formatNumber(postureRow.network_signal_events ?? 0)}</strong>
                </span>
              </div>
            </div>
          ) : null}

          {postureRow?.ad_privileged_user ? (
            <div className="sli-ws-kv" data-alert="true">
              <span className="sli-ws-kv__label">{t("workstations.flagship.drawer.priv_user_title")}</span>
              <span className="sli-ws-kv__val">
                <strong>{postureRow.ad_privileged_user.display_name}</strong>{" "}
                <span className="sli-ws-mono">({postureRow.ad_privileged_user.sam_account_name})</span> ·{" "}
                {postureRow.ad_privileged_user.groups.join(", ")}
              </span>
            </div>
          ) : null}

          {stationSessions.length === 0 ? (
            <p className="sli-workstations__local-state">
              {t("workstations.flagship.drawer.remote_empty", { station: displayName })}
            </p>
          ) : (
            stationSessions.map((sess, idx) => {
              const sev = remoteSessionSeverity(sess, postureRow);
              const ps = remoteSessionPowerShell(sess);
              return (
                <div key={`${sess.kind}-${sess.event_id}-${idx}`} className="sli-ds-card">
                  <div className="sli-ds-card__head">
                    <span className="sli-ds-card__title">
                      {sev !== "ok" ? <SeverityBadge severity={sev} /> : null}{" "}
                      {sess.kind === "rdp_failed" || sess.event_id === 4625
                        ? t("workstations.flagship.threats.status_rdp_failed")
                        : `${sess.kind.toUpperCase()} (${sess.event_id})`}
                    </span>
                    <span className="sli-ds-card__count">
                      {sess.observed_at_utc ? formatDateTime(sess.observed_at_utc) : "—"}
                    </span>
                  </div>
                  <div className="sli-ds-card__body">
                    <div className="sli-ws-kv-grid">
                      <div className="sli-ws-kv">
                        <span className="sli-ws-kv__label">{t("workstations.flagship.threats.col_user")}</span>
                        <span className="sli-ws-kv__val">{sess.user || "—"}</span>
                      </div>
                      <div className="sli-ws-kv">
                        <span className="sli-ws-kv__label">{t("workstations.flagship.threats.col_source_ip")}</span>
                        <span className="sli-ws-kv__val sli-ws-mono">
                          {sess.source_ip || "—"}
                          {sess.source_host ? ` (${sess.source_host})` : ""}
                        </span>
                      </div>
                      {sess.session_id || sess.duration_sec != null ? (
                        <div className="sli-ws-kv">
                          <span className="sli-ws-kv__label">{t("workstations.flagship.threats.duration_label")}</span>
                          <span className="sli-ws-kv__val sli-ws-mono">
                            {[
                              sess.session_id ? t("workstations.flagship.threats.session_id", { id: sess.session_id }) : null,
                              sess.duration_sec != null
                                ? formatDurationSeconds(sess.duration_sec, locale === "en" ? "en" : "ru")
                                : null,
                            ]
                              .filter(Boolean)
                              .join(" · ")}
                          </span>
                        </div>
                      ) : null}
                    </div>
                    <div className="sli-ws-action-box">
                      <code className="sli-ws-action-box__cmd">{ps}</code>
                      <Button onClick={() => void copyCommand(ps)}>{t("workstations.flagship.fleet.copy_ps")}</Button>
                    </div>
                  </div>
                </div>
              );
            })
          )}
        </div>
      ) : null}

      {activeTab === "software" ? (
        <div className="sli-ws-drawer-sections">
          {stationSoftware.length === 0 ? (
            <p className="sli-workstations__local-state">
              {t("workstations.flagship.drawer.software_empty", { station: displayName })}
            </p>
          ) : (
            <div className="sli-ds-table">
              <table>
                <thead>
                  <tr>
                    <th>{t("workstations.flagship.software.col_app")}</th>
                    <th>{t("workstations.flagship.software.col_version")}</th>
                    <th>{t("workstations.flagship.software.col_control")}</th>
                  </tr>
                </thead>
                <tbody>
                  {stationSoftware.map((hit, idx) => {
                    const swKey = `${hit.category_id}:${hit.entry_id}:${idx}`;
                    const catName = locale === "en" ? hit.category_name_en : hit.category_name_ru;
                    return (
                      <tr key={swKey}>
                        <td>
                          <strong>{hit.name || hit.matched_pattern}</strong>
                          <div className="sli-ws-muted sli-ws-text-xs">{catName}</div>
                        </td>
                        <td className="sli-ws-mono">{hit.version || hit.matched_pattern}</td>
                        <td>
                          {hit.excepted ? (
                            <Badge tone="accent">
                              {t("workstations.flagship.software.exempt_badge", { station: displayName })}
                            </Badge>
                          ) : canMutate ? (
                            <Button
                              disabled={busySwKey === swKey}
                              onClick={async () => {
                                setBusySwKey(swKey);
                                try {
                                  await createUnwantedException({
                                    station_key: hit.station_id,
                                    category_id: hit.category_id,
                                    pattern: hit.matched_pattern || hit.name || hit.entry_id,
                                    reason: "Approved from station card",
                                  });
                                  await onMutated();
                                  onNotify(
                                    t("workstations.flagship.software.exempt_created", { station: displayName }),
                                  );
                                } catch {
                                  onNotify(t("workstations.flagship.software.mutation_error"));
                                } finally {
                                  setBusySwKey(null);
                                }
                              }}
                            >
                              {t("workstations.flagship.software.exempt_btn")}
                            </Button>
                          ) : (
                            <SeverityBadge severity={hit.severity} />
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}

      {activeTab === "hardware" ? (
        <div className="sli-ws-drawer-sections">
          {hasHwSpec && postureRow ? (
            <div>
              <div className="sli-ws-section-label">{t("workstations.flagship.drawer.hw_spec_title")}</div>
              <div className="sli-ws-kv-grid">
                {postureRow.hw_spec?.cpu ? (
                  <div className="sli-ws-kv">
                    <span className="sli-ws-kv__label">{t("workstations.flagship.drawer.hw_cpu")}</span>
                    <span className="sli-ws-kv__val">{postureRow.hw_spec.cpu}</span>
                  </div>
                ) : null}
                {postureRow.hw_spec?.ram_gb != null ? (
                  <div className="sli-ws-kv">
                    <span className="sli-ws-kv__label">{t("workstations.flagship.drawer.hw_ram")}</span>
                    <span className="sli-ws-kv__val sli-ws-mono">{formatNumber(postureRow.hw_spec.ram_gb)} GB</span>
                  </div>
                ) : null}
                {postureRow.hw_spec?.bios ? (
                  <div className="sli-ws-kv">
                    <span className="sli-ws-kv__label">{t("workstations.flagship.drawer.hw_bios")}</span>
                    <span className="sli-ws-kv__val sli-ws-mono">{postureRow.hw_spec.bios}</span>
                  </div>
                ) : null}
                {postureRow.ip_address ? (
                  <div className="sli-ws-kv">
                    <span className="sli-ws-kv__label">{t("workstations.flagship.drawer.hw_ip")}</span>
                    <span className="sli-ws-kv__val sli-ws-mono">{postureRow.ip_address}</span>
                  </div>
                ) : null}
                {postureRow.hw_spec?.mac_addresses && postureRow.hw_spec.mac_addresses.length > 0 ? (
                  <div className="sli-ws-kv">
                    <span className="sli-ws-kv__label">{t("workstations.flagship.drawer.hw_mac")}</span>
                    <span className="sli-ws-kv__val sli-ws-mono">{postureRow.hw_spec.mac_addresses.join(", ")}</span>
                  </div>
                ) : null}
                {postureRow.ou_dn ? (
                  <div className="sli-ws-kv">
                    <span className="sli-ws-kv__label">{t("workstations.flagship.drawer.hw_ou")}</span>
                    <span className="sli-ws-kv__val sli-ws-mono">{postureRow.ou_dn}</span>
                  </div>
                ) : null}
              </div>
            </div>
          ) : null}

          {stationHwChanges.length === 0 && stationUsbEvents.length === 0 ? (
            !hasHwSpec ? (
              <p className="sli-workstations__local-state">
                {t("workstations.flagship.drawer.hardware_empty", { station: displayName })}
              </p>
            ) : null
          ) : (
            <div className="sli-ws-drawer-list">
              {stationHwChanges.map((ch) => (
                <div key={ch.id} className="sli-ws-kv">
                  <span className="sli-ws-kv__label sli-ws-mono">
                    {ch.observed_at_utc ? formatDateTime(ch.observed_at_utc) : "—"} · {String(ch.section ?? "hw")}
                  </span>
                  <span className="sli-ws-kv__val">
                    <strong>{String(ch.component ?? ch.kind ?? "")}</strong>
                  </span>
                </div>
              ))}
              {stationUsbEvents.map((usb) => (
                <div key={usb.event_id} className="sli-ws-kv">
                  <span className="sli-ws-kv__label sli-ws-mono">
                    {usb.observed_at_utc ? formatDateTime(usb.observed_at_utc) : "—"} · #{usb.event_kind}
                  </span>
                  <span className="sli-ws-kv__val">
                    <strong>{usb.device_description || usb.device_id || "USB"}</strong>
                    {usb.class_name ? ` · ${usb.class_name}` : ""}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      ) : null}
    </DetailDrawer>
  );
}
