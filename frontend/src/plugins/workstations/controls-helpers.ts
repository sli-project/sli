import { t } from "../../i18n";
import type {
  ControlsPeriod,
  FleetPostureRow,
  FleetSoftwareHit,
  PostureKey,
  PostureSeverity,
  PromotedSignal,
  RemoteSessionRow,
  SeverityLevel,
  SignalCategory,
  WorkstationControlsDto,
} from "./controls-types";

export function firewallDetails(row: FleetPostureRow): string {
  const state = (value: boolean | null | undefined) => value === true
    ? t("workstations.flagship.drawer.state_on")
    : value === false ? t("workstations.flagship.drawer.state_off") : t("workstations.flagship.drawer.state_unknown");
  const parts: string[] = [];
  if (row.firewall_profiles) {
    for (const [name, bit, label] of [
      ["domain", 1, t("workstations.flagship.firewall.domain")],
      ["private", 2, t("workstations.flagship.firewall.private")],
      ["public", 4, t("workstations.flagship.firewall.public")],
    ] as const) {
      const active = (row.firewall_active_profiles ?? 0) & bit;
      const marker = active ? " (" + t("workstations.flagship.threats.status_active") + ")" : "";
      parts.push(label + marker + " " + state(row.firewall_profiles[name]));
    }
  }
  if (row.firewall_profiles || row.firewall_service_running != null)
    parts.push(t("workstations.flagship.firewall.service") + " " + state(row.firewall_service_running));
  return parts.join(" · ");
}

const SEVERITY_RANK: Record<PostureSeverity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  ok: 0,
};

export function severityRank(sev: string | null | undefined): number {
  if (!sev) return 0;
  return SEVERITY_RANK[sev as PostureSeverity] ?? 0;
}

export function controlsPeriodFromPreset(preset: string | undefined): ControlsPeriod {
  if (preset === "24h" || preset === "7d" || preset === "30d") return preset;
  return "24h";
}

export function signalCategoryOf(signalKey: string): SignalCategory {
  switch (signalKey) {
    case "defender_tampered":
    case "boot_config_changed":
    case "code_integrity_failure":
      return "defender";
    case "outlook_ntlm_auth":
    case "smb_client_rejected":
      return "network";
    case "pnp_device_blocked":
      return "device";
    default:
      return "exec";
  }
}

export function postureGlyphTone(key: PostureKey, row: FleetPostureRow): "ok" | "warn" | "fail" | "off" {
  switch (key) {
    case "bitlocker":
      return row.bl === "ok" ? "ok" : row.bl === "off" ? "fail" : "off";
    case "defender":
      return row.df === "ok" ? "ok" : row.df === "degraded" ? "fail" : "off";
    case "secureboot":
      return row.sb === "ok" ? "ok" : row.sb === "off" ? "fail" : "off";
    case "firewall":
      return row.fw === "ok" ? "ok" : row.fw === "conflict" ? "warn" : row.fw === "off" ? "fail" : "off";
    case "appcontrol":
      return row.ac === "ok" ? "ok" : row.ac === "partial" ? "warn" : "off";
  }
}

export function isPostureGap(key: PostureKey, row: FleetPostureRow): boolean {
  switch (key) {
    case "bitlocker":
      return row.bl !== "ok";
    case "defender":
      return row.df !== "ok";
    case "secureboot":
      return row.sb !== "ok";
    case "firewall":
      return row.fw === "off" || row.fw === "conflict";
    case "appcontrol":
      return row.ac !== "ok";
  }
}

export function computeStationSeverity(
  row: FleetPostureRow,
  signals: PromotedSignal[],
  softwareHits: FleetSoftwareHit[],
): PostureSeverity {
  let rank = 0;
  if (row.df === "degraded") rank = Math.max(rank, 4);
  if (row.bl === "off" || row.sb === "off") rank = Math.max(rank, 3);
  if (row.fw === "off" || row.fw === "conflict" || row.gpo_conflict) rank = Math.max(rank, 2);
  if (!row.online) rank = Math.max(rank, 1);

  for (const sig of signals) {
    if (sig.count > 0 && sig.sample_events.some((sample) => sample.station_id === row.station_id)) {
      rank = Math.max(rank, severityRank(sig.severity));
    }
  }
  for (const hit of softwareHits) {
    if (!hit.excepted && hit.station_id === row.station_id) {
      rank = Math.max(rank, severityRank(hit.severity));
    }
  }
  return (["ok", "low", "medium", "high", "critical"] as const)[rank] ?? "ok";
}

export function isPrivRiskStation(
  row: FleetPostureRow,
  signals: PromotedSignal[],
  softwareHits: FleetSoftwareHit[],
): boolean {
  if (!row.ad_privileged_user) return false;
  if (row.bl === "off" || row.df === "degraded" || row.sb === "off" || row.fw === "off" || row.fw === "conflict" || row.gpo_conflict) {
    return true;
  }
  return severityRank(computeStationSeverity(row, signals, softwareHits)) >= 3;
}

export function stationDisplayName(row: { display_name?: string | null; host_name?: string | null; station_id: string }): string {
  return row.display_name || row.host_name || row.station_id;
}

export function sessionLabel(session: RemoteSessionRow): string {
  switch (session.kind) {
    case "rdp_failed": return t("workstations.flagship.threats.status_rdp_failed");
    case "network_failed": return t("workstations.flagship.threats.network_failed");
    case "network": return t("workstations.flagship.threats.network");
    case "rdp_reconnect": return t("workstations.flagship.threats.rdp_reconnect");
    case "rdp_disconnect": return t("workstations.flagship.threats.rdp_disconnect");
    case "smb": return t("workstations.flagship.threats.smb");
    case "winrm": return t("workstations.flagship.threats.winrm");
    case "rmm": return t("workstations.flagship.threats.rmm");
    default: return t("workstations.flagship.threats.rdp");
  }
}

export function remoteSessionSeverity(session: RemoteSessionRow, postureRow?: FleetPostureRow): SeverityLevel | "ok" {
  if (session.kind === "rmm") return "critical";
  if (session.active && postureRow?.ad_privileged_user && (postureRow.df === "degraded" || postureRow.bl === "off")) {
    return "critical";
  }
  if (session.kind === "rdp_failed" || session.event_id === 4625) {
    return postureRow?.ad_privileged_user ? "critical" : "high";
  }
  if (session.kind === "winrm" || (session.active && postureRow?.ad_privileged_user)) return "high";
  if (session.kind === "rdp_disconnect" || session.kind === "smb") return "medium";
  return "ok";
}

export function countBitLockerGapVolumes(controls: WorkstationControlsDto | null | undefined): number {
  if (!controls) return 0;
  let total = 0;
  for (const st of controls.fleet_posture) {
    if (st.bl !== "off") continue;
    for (const vol of st.bitlocker_volumes) {
      if (vol.bitlocker === "off") total += 1;
    }
  }
  return total;
}

export function countVisibleHwUsbEvents(controls: WorkstationControlsDto | null | undefined, includeVirtual = false): number {
  if (!controls) return 0;
  const hwCount = controls.hardware_usb.hardware_changes.length;
  const blCount = countBitLockerGapVolumes(controls);
  const usbCount = controls.hardware_usb.usb_events.filter((u) => includeVirtual || u.is_virtual !== true).length;
  return hwCount + blCount + usbCount;
}

export function compareAgentVersions(a: string | null | undefined, b: string | null | undefined): number {
  if (!a && !b) return 0;
  if (!a) return -1;
  if (!b) return 1;
  const pa = a.split(/[^0-9]+/).filter(Boolean).map((n) => Number.parseInt(n, 10));
  const pb = b.split(/[^0-9]+/).filter(Boolean).map((n) => Number.parseInt(n, 10));
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i += 1) {
    const na = pa[i] ?? 0;
    const nb = pb[i] ?? 0;
    if (na !== nb) return na < nb ? -1 : 1;
  }
  return a.localeCompare(b);
}

export function latestFleetAgentVersion(posture: FleetPostureRow[]): string | null {
  let latest: string | null = null;
  for (const row of posture) {
    if (!row.agent_version) continue;
    if (!latest || compareAgentVersions(row.agent_version, latest) > 0) {
      latest = row.agent_version;
    }
  }
  return latest;
}

export function hasAgentIssue(
  station: { agent_key?: string | null; collection_state?: string | null },
  posture?: FleetPostureRow,
): boolean {
  if (!station.agent_key) return true;
  if (station.collection_state && station.collection_state !== "enabled") return true;
  return posture ? hasPostureIssue(posture) : false;
}

function hasPostureIssue(posture: FleetPostureRow): boolean {
  return (
    !posture.online ||
    posture.gpo_conflict ||
    posture.audit_status === "blocked" ||
    posture.audit_status === "error" ||
    posture.audit_status === "conflict" ||
    posture.audit_status === "not_reported" ||
    posture.queue_mb > 10
  );
}

export function neutralizeCsvCell(value: unknown): string {
  const raw = value == null ? "" : String(value);
  const safe = /^[\t\r\n]|^\s*[=+\-@]/.test(raw) ? `'${raw}` : raw;
  if (/[",\r\n;]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function formatDurationSeconds(durationSec: number | null | undefined, locale: "en" | "ru"): string {
  if (durationSec == null || !Number.isFinite(durationSec) || durationSec < 0) return "—";
  const total = Math.round(durationSec);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (locale === "en") {
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m ${s}s`;
    return `${s}s`;
  }
  if (h > 0) return `${h} ч ${m} мин`;
  if (m > 0) return `${m} мин ${s} с`;
  return `${s} с`;
}

export function remoteSessionPowerShell(session: RemoteSessionRow): string {
  const host = session.station_name || session.station_id;
  if (session.kind === "rmm") {
    const proc = session.process_name?.split(/[\\/]/).pop()?.replace(/\.exe$/i, "") || "rustdesk";
    return `Invoke-Command -ComputerName ${host} { Get-Process -Name '${proc}*' -ErrorAction SilentlyContinue | Select-Object Id, Name, Path }`;
  }
  if (session.kind === "winrm") {
    return `Invoke-Command -ComputerName ${host} { Get-WSManInstance -ResourceURI shell -Enumerate | Select-Object ShellId, Owner, ClientIP }`;
  }
  if (session.kind === "smb") {
    return `Get-SmbSession -CimSession ${host} | Select-Object ClientComputerName, ClientUserName, NumOpens`;
  }
  return `qwinsta /server:${host}`;
}

export function stationRemediationPowerShell(row: FleetPostureRow): string {
  const host = stationDisplayName(row);
  if (row.df === "degraded") {
    return `Invoke-Command -ComputerName ${host} { Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IsTamperProtected }`;
  }
  if (row.bl === "off") {
    return `Invoke-Command -ComputerName ${host} { Get-BitLockerVolume | Select-Object MountPoint, VolumeStatus, ProtectionStatus }`;
  }
  if (row.fw === "off" || row.fw === "conflict") {
    return `Invoke-Command -ComputerName ${host} { Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name, Enabled }`;
  }
  return `Invoke-Command -ComputerName ${host} { Get-ComputerInfo | Select-Object CsName, OsName, OsVersion }`;
}

export function softwareInspectionPowerShell(hit: FleetSoftwareHit): string {
  const host = hit.station_name || hit.station_id;
  if (hit.location) {
    const escaped = hit.location.replace(/'/g, "''");
    return `Invoke-Command -ComputerName ${host} { Get-Item -LiteralPath '${escaped}' -ErrorAction SilentlyContinue | Select-Object FullName, VersionInfo }`;
  }
  const name = (hit.name || hit.matched_pattern).replace(/'/g, "''");
  return `Invoke-Command -ComputerName ${host} { Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' | Where-Object DisplayName -like '*${name}*' }`;
}

export async function copyTextToClipboard(text: string): Promise<boolean> {
  try {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch { /* fallback below */ }
  return false;
}


export function collectionPlan(controls: WorkstationControlsDto | null, locale: string) {
  const stations = controls?.fleet_posture ?? [];
  const folders = controls?.folder_audits.targets ?? [];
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
      name: t("workstations.flagship.controls.core_events"),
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
      channel: t("workstations.flagship.controls.agent_inventory"),
      load: "low" as const,
      covered: hwCovered,
      total,
      gpoBlocked: 0,
      enabled: hwCovered > 0,
    },
    {
      id: "folders",
      name: t("workstations.flagship.controls.folder_events"),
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
      name: t("workstations.flagship.controls.device_events"),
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
}

export function controlAttentionCount(controls: WorkstationControlsDto | null, locale: string) {
  if (!controls?.fleet_posture.length) return 0;
  const incomplete = collectionPlan(controls, locale).filter(
    row => !row.enabled || row.covered < row.total || row.gpoBlocked > 0,
  );
  const latest = latestFleetAgentVersion(controls.fleet_posture);
  const affected = controls.fleet_posture.filter(station =>
    hasPostureIssue(station) ||
    (station.agent_version && latest && compareAgentVersions(station.agent_version, latest) < 0),
  );
  return incomplete.length + affected.length;
}
