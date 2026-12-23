export type ControlsPeriod = "24h" | "7d" | "30d";
export type SeverityLevel = "critical" | "high" | "medium" | "low";
export type PostureSeverity = SeverityLevel | "ok";

export type MainTabId = "fleet" | "threats" | "software" | "hwusb" | "controls";
export type ThreatMode = "signals" | "remote";
export type SignalCategory = "defender" | "exec" | "network" | "device";
export type ControlsSubTab = "channels" | "folders" | "unwanted" | "agents";
export type StationDrawerTab = "overview" | "threats" | "remote" | "software" | "hardware";
export type PostureKey = "bitlocker" | "defender" | "secureboot" | "firewall" | "appcontrol";

export interface PostureSummary {
  period: ControlsPeriod;
  from_utc: string;
  to_utc: string;
  total_stations: number;
  online_stations: number;
  offline_stations: number;
  bitlocker_ok: number;
  bitlocker_off: number;
  bitlocker_unknown: number;
  defender_ok: number;
  defender_degraded: number;
  defender_unknown: number;
  secure_boot_ok: number;
  secure_boot_off: number;
  secure_boot_unknown: number;
  firewall_ok: number;
  firewall_conflict: number;
  firewall_off: number;
  firewall_unknown: number;
  app_control_ok: number;
  app_control_partial: number;
  app_control_off: number;
  app_control_unknown: number;
  ad_privileged_stations: number;
  gpo_conflict_stations: number;
  remote_sessions_active: number;
  audited_folders_count: number;
  unwanted_software_hits: number;
  promoted_signals_count: number;
}

export interface DefenderFlags {
  antivirus_enabled: boolean | null;
  real_time_protection_enabled: boolean | null;
  behavior_monitor_enabled: boolean | null;
  ioav_protection_enabled: boolean | null;
  nis_enabled: boolean | null;
  tamper_protected: boolean | null;
}

export interface BitLockerVolume {
  mount: string | null;
  bitlocker: string | null;
  system: boolean;
}

export interface AdPrivilegedUser {
  sid: string;
  display_name: string;
  sam_account_name: string;
  groups: string[];
}

export interface HwSpecSummary {
  cpu?: string | null;
  ram_gb?: number | null;
  bios?: string | null;
  mac_addresses?: string[];
}

export interface FleetPostureRow {
  station_id: string;
  agent_id: string | null;
  display_name: string | null;
  host_name: string | null;
  domain_id: number | null;
  domain_name: string | null;
  server_id: number | null;
  source_instance_id: string | null;
  operating_system: string | null;
  collection_state: string | null;
  last_seen_utc: string | null;
  online: boolean;
  bl: "ok" | "off" | "unknown";
  df: "ok" | "degraded" | "unknown";
  sb: "ok" | "off" | "unknown";
  fw: "ok" | "conflict" | "off" | "unknown";
  firewall_profiles?: Record<"domain" | "private" | "public", boolean | null> | null;
  firewall_service_running?: boolean | null;
  firewall_active_profiles?: number | null;
  ac: "ok" | "partial" | "off" | "unknown";
  defender_flags: DefenderFlags;
  defender_engine_version: string | null;
  defender_observed_at_utc: string | null;
  bitlocker_volumes: BitLockerVolume[];
  secure_boot: boolean | null;
  tpm_enabled: boolean | null;
  tpm_version: string | null;
  ad_privileged_user: AdPrivilegedUser | null;
  remote_sessions_active: number;
  audited_folders_count: number;
  unwanted_software_count: number;
  agent_version: string | null;
  audit_status: string;
  gpo_conflict: boolean;
  queue_mb: number;
  ip_address?: string | null;
  last_user?: string | null;
  folder_audit_count?: number;
  unwanted_sw_count?: number;
  ou_dn?: string | null;
  hw_spec?: HwSpecSummary | null;
  local_admin_events?: number;
  network_signal_events?: number;
}

export type WorkstationPostureRow = FleetPostureRow;

export interface RemoteSessionRow {
  station_id: string;
  station_name: string | null;
  kind: "rdp" | "winrm" | "smb" | "rmm" | "rdp_failed" | string;
  event_id: number;
  user: string | null;
  source_ip: string | null;
  detail: string;
  process_name: string | null;
  share_name: string | null;
  observed_at_utc: string | null;
  active: boolean;
  source_host?: string | null;
  session_id?: string | null;
  duration_sec?: number | null;
}

export interface FleetSoftwareHit {
  station_id: string;
  station_name: string | null;
  scope: string;
  entry_id: string;
  name: string | null;
  version: string | null;
  publisher: string | null;
  location: string | null;
  category_id: string;
  category_name_en: string;
  category_name_ru: string;
  severity: SeverityLevel;
  matched_pattern: string;
  excepted: boolean;
  exception_id: string | null;
  source_type: string;
  observed_at_utc?: string | null;
}

export interface UnwantedException {
  exception_id: string;
  station_key: string;
  category_id: string;
  pattern: string;
  reason: string;
  created_at_utc: string | null;
  created_by: string | null;
}

export interface UnwantedCategory {
  category_id: string;
  display_name_en: string;
  display_name_ru: string;
  severity: SeverityLevel;
  enabled: boolean;
  action_mode: string;
  patterns: string[];
  sort_order: number;
  updated_at_utc: string | null;
  updated_by: string | null;
  hit_count: number;
  station_count: number;
  exceptions: UnwantedException[];
}

export interface FolderAuditTarget {
  target_id: string;
  agent_id: string | null;
  station_key: string;
  station_name?: string | null;
  domain_id: number | null;
  local_path: string;
  recursive: boolean;
  audit_read: boolean;
  audit_write_delete: boolean;
  audit_permissions: boolean;
  audit_denials: boolean;
  status: string;
  status_detail: string | null;
  created_at_utc: string | null;
  created_by: string | null;
  updated_at_utc: string | null;
  recent_event_count: number;
}

export interface FolderAuditEvent {
  event_id: string;
  station_id: string;
  station_name: string | null;
  target_id: string;
  event_kind: number;
  path: string;
  file_path?: string | null;
  actor: string | null;
  access_mask: string | null;
  process_name?: string | null;
  action?: string | null;
  outcome?: string | null;
  observed_at_utc: string | null;
}

export type FolderAuditEventRow = FolderAuditEvent;

export interface HardwareChangeItem {
  id: string;
  station_id: string;
  station_name: string | null;
  observed_at_utc: string | null;
  section?: string;
  component?: string | null;
  kind?: string;
  field?: string | null;
  before?: unknown;
  after?: unknown;
  severity?: string;
  [key: string]: unknown;
}

export interface UsbEventItem {
  event_id: string;
  station_id: string;
  station_name: string | null;
  event_kind: number;
  device_id: string | null;
  device_description: string | null;
  class_name: string | null;
  class_id: string | null;
  location: string | null;
  observed_at_utc: string | null;
  is_virtual?: boolean;
}

export type UsbEventRow = UsbEventItem;

export interface PromotedSignalSample {
  event_id: string;
  station_id: string;
  station_name: string | null;
  event_kind: number;
  target: string | null;
  observed_at_utc: string | null;
  process_name?: string | null;
  executable_path?: string | null;
  command_line?: string | null;
  actor?: string | null;
  sha256?: string | null;
  signer?: string | null;
}

export interface PromotedSignal {
  signal_key: string;
  event_ids: number[];
  severity: SeverityLevel;
  title_en: string;
  title_ru: string;
  count: number;
  stations_affected: number;
  latest_at_utc: string | null;
  powershell_command: string;
  sample_events: PromotedSignalSample[];
}

export interface SoftwareInventoryRow {
  station_id: string;
  station_name?: string | null;
  entry_id: string;
  name?: string | null;
  version?: string | null;
  publisher?: string | null;
  scope?: string | null;
  location?: string | null;
  category_id?: string | null;
  category_name_en?: string | null;
  category_name_ru?: string | null;
  status?: string | null;
  verified?: boolean;
  observed_at_utc?: string | null;
}

export interface SoftwareChangeRow {
  change_id: string;
  station_id: string;
  station_name?: string | null;
  name?: string | null;
  kind?: string | null;
  old_version?: string | null;
  new_version?: string | null;
  publisher?: string | null;
  scope?: string | null;
  profile_name?: string | null;
  observed_at_utc?: string | null;
}

export interface WorkstationControlsDto {
  state: "ok" | "empty" | "unavailable" | "error";
  posture_summary: PostureSummary;
  fleet_posture: FleetPostureRow[];
  remote_sessions: RemoteSessionRow[];
  fleet_software: FleetSoftwareHit[];
  unwanted_categories: UnwantedCategory[];
  folder_audits: {
    targets: FolderAuditTarget[];
    events: FolderAuditEvent[];
  };
  hardware_usb: {
    hardware_changes: HardwareChangeItem[];
    usb_events: UsbEventItem[];
  };
  promoted_signals: PromotedSignal[];
  software_inventory?: SoftwareInventoryRow[];
  software_changes?: SoftwareChangeRow[];
}

export type WorkstationControlsResponse = WorkstationControlsDto;

export interface UpdateUnwantedCategoryInput {
  enabled?: boolean;
  severity?: SeverityLevel;
  patterns?: string[];
}

export interface CreateUnwantedExceptionInput {
  station_key: string;
  category_id: string;
  pattern: string;
  reason?: string;
}

export interface CreateFolderAuditInput {
  station_key: string;
  local_path: string;
  recursive: boolean;
  audit_read: boolean;
  audit_write_delete: boolean;
  audit_permissions: boolean;
  audit_denials: boolean;
}
