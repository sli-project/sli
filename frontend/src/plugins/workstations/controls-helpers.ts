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
} from "./controls-types";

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
      return row.fw !== "ok";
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

export function remoteSessionSeverity(session: RemoteSessionRow, postureRow?: FleetPostureRow): SeverityLevel | "ok" {
  if (session.kind === "rmm") return "critical";
  if (session.active && postureRow?.ad_privileged_user && (postureRow.df === "degraded" || postureRow.bl === "off")) {
    return "critical";
  }
  if (session.kind === "winrm" || (session.active && postureRow?.ad_privileged_user)) return "high";
  if (session.kind === "rdp_disconnect" || session.kind === "smb") return "medium";
  return "ok";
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
    return `Invoke-Command -ComputerName ${host} { Get-NetFirewallProfile | Select-Object Name, Enabled }`;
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
