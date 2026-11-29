import { getLocale, t, type MessageKey } from "../../i18n";
import { formatNumber } from "../../shared/format";
import { auditMode, auditPath, auditSubcategory } from "./gpo-audit-setting";

export type Setting = { id: string; side: "computer" | "user"; setting_name?: string; category?: string;
  extension?: string; path?: string; value_display?: string; audit_mode?: string; source_xml_path?: string; source_status?: string };

type DisplayFormat = "flag" | "inverted" | "seconds" | "minute" | "day" | "characters" | "attempts" | "passwords";
type KnownSetting = [MessageKey, DisplayFormat, MessageKey?];

const registryPolicies: Record<string, KnownSetting> = {
  "system\\currentcontrolset\\control\\lsa\\nolmhash": ["reports.gpo.registry.no_lm_hash", "flag"],
  "system\\currentcontrolset\\control\\lsa\\scenoapplylegacyauditpolicy": ["reports.gpo.registry.use_audit_subcategories", "flag"],
  "software\\microsoft\\windows\\currentversion\\policies\\system\\inactivitytimeoutsecs": ["reports.gpo.registry.inactivity_timeout", "seconds", "reports.gpo.registry.inactivity_timeout_description"],
  "software\\policies\\microsoft\\windowsfirewall\\domainprofile\\enablefirewall": ["reports.gpo.registry.domain_firewall", "flag"],
  "software\\policies\\microsoft\\windows nt\\terminal services\\fdenytsconnections": ["reports.gpo.registry.remote_desktop", "inverted"],
  "software\\policies\\microsoft\\windows\\personalization\\nolockscreencamera": ["reports.gpo.registry.lock_screen_camera", "flag"],
  "software\\policies\\microsoft\\windows\\windowsupdate\\au\\noautorebootwithloggedonusers": ["reports.gpo.registry.suppress_restart", "flag"],
  "software\\policies\\microsoft\\windows\\powershell\\scriptblocklogging\\enablescriptblocklogging": ["reports.gpo.registry.script_block_logging", "flag", "reports.gpo.registry.script_block_logging_description"],
  "system\\currentcontrolset\\services\\lanmanserver\\parameters\\enablesecuritysignature": ["reports.gpo.registry.server_sign_if_agreed", "flag"],
  "system\\currentcontrolset\\services\\lanmanserver\\parameters\\requiresecuritysignature": ["reports.gpo.registry.server_sign_always", "flag"],
  "system\\currentcontrolset\\services\\lanmanworkstation\\parameters\\enablesecuritysignature": ["reports.gpo.registry.client_sign_if_agreed", "flag"],
  "system\\currentcontrolset\\services\\lanmanworkstation\\parameters\\requiresecuritysignature": ["reports.gpo.registry.client_sign_always", "flag"],
};

const accountPolicies: Record<string, KnownSetting> = {
  MinimumPasswordLength: ["reports.gpo.account.minimum_password_length", "characters"],
  MinimumPasswordAge: ["reports.gpo.account.minimum_password_age", "day"],
  MaximumPasswordAge: ["reports.gpo.account.maximum_password_age", "day"],
  PasswordHistorySize: ["reports.gpo.account.password_history", "passwords"],
  PasswordComplexity: ["reports.gpo.account.password_complexity", "flag"],
  LockoutBadCount: ["reports.gpo.account.account_lockout_threshold", "attempts"],
  LockoutDuration: ["reports.gpo.account.account_lockout_duration", "minute"],
  ResetLockoutCount: ["reports.gpo.account.reset_lockout_counter", "minute"],
};

const userRights: Record<string, MessageKey> = {
  SeServiceLogonRight: "reports.gpo.right.service_logon",
  SeDenyServiceLogonRight: "reports.gpo.right.deny_service_logon",
  SeInteractiveLogonRight: "reports.gpo.right.local_logon",
  SeDenyInteractiveLogonRight: "reports.gpo.right.deny_local_logon",
  SeRemoteInteractiveLogonRight: "reports.gpo.right.remote_logon",
  SeDenyRemoteInteractiveLogonRight: "reports.gpo.right.deny_remote_logon",
  SeNetworkLogonRight: "reports.gpo.right.network_logon",
  SeDenyNetworkLogonRight: "reports.gpo.right.deny_network_logon",
  SeBatchLogonRight: "reports.gpo.right.batch_logon",
  SeDenyBatchLogonRight: "reports.gpo.right.deny_batch_logon",
  SeBackupPrivilege: "reports.gpo.right.backup",
  SeRestorePrivilege: "reports.gpo.right.restore",
  SeDebugPrivilege: "reports.gpo.right.debug",
  SeAuditPrivilege: "reports.gpo.right.audit",
  SeAssignPrimaryTokenPrivilege: "reports.gpo.right.primary_token",
  SeChangeNotifyPrivilege: "reports.gpo.right.bypass_traverse",
  SeImpersonatePrivilege: "reports.gpo.right.impersonate",
  SeIncreaseQuotaPrivilege: "reports.gpo.right.adjust_quotas",
  SeLoadDriverPrivilege: "reports.gpo.right.load_driver",
  SeMachineAccountPrivilege: "reports.gpo.right.join_domain",
  SeRemoteShutdownPrivilege: "reports.gpo.right.remote_shutdown",
  SeSecurityPrivilege: "reports.gpo.right.manage_audit",
  SeShutdownPrivilege: "reports.gpo.right.shutdown",
  SeSystemtimePrivilege: "reports.gpo.right.system_time",
  SeTakeOwnershipPrivilege: "reports.gpo.right.take_ownership",
  SeIncreaseBasePriorityPrivilege: "reports.gpo.right.increase_priority",
  SeSystemEnvironmentPrivilege: "reports.gpo.right.firmware",
  SeProfileSingleProcessPrivilege: "reports.gpo.right.profile_process",
  SeSystemProfilePrivilege: "reports.gpo.right.profile_system",
  SeUndockPrivilege: "reports.gpo.right.undock",
  SeManageVolumePrivilege: "reports.gpo.right.manage_volume",
  SeCreatePagefilePrivilege: "reports.gpo.right.page_file",
  SeCreatePermanentPrivilege: "reports.gpo.right.permanent_objects",
  SeCreateSymbolicLinkPrivilege: "reports.gpo.right.symbolic_links",
  SeDelegateSessionUserImpersonatePrivilege: "reports.gpo.right.session_impersonation",
  SeSyncAgentPrivilege: "reports.gpo.right.sync_directory",
  SeTimeZonePrivilege: "reports.gpo.right.time_zone",
  SeRelabelPrivilege: "reports.gpo.right.relabel",
  SeLockMemoryPrivilege: "reports.gpo.right.lock_memory",
  SeIncreaseWorkingSetPrivilege: "reports.gpo.right.working_set",
  SeCreateTokenPrivilege: "reports.gpo.right.create_token",
  SeTrustedCredManAccessPrivilege: "reports.gpo.right.credential_manager",
  SeTcbPrivilege: "reports.gpo.right.operating_system",
  SeEnableDelegationPrivilege: "reports.gpo.right.enable_delegation",
  SeCreateGlobalPrivilege: "reports.gpo.right.global_objects",
  Members: "reports.gpo.right.members",
};

export const maskedValue = "значение скрыто";
const leaf = (row: Setting) => row.setting_name?.toLowerCase();
const audit = (row: Setting) => ["subcategoryguid", "subcategoryname"].includes(leaf(row) ?? "")
  || row.category === "AuditSetting" && ["auditsetting", "policytarget", "settingvalue", "inclusionsetting"].includes(leaf(row) ?? "");
const legacyRegistry = (row: Setting) => /(?:^|\/)RegistrySetting(?:\/|$)/i.test(row.path ?? "") || row.category === "RegistrySetting";
export const gpoSettingLabel = (value?: string) => value?.replace(/([a-z\d])([A-Z])/g, "$1 $2");
export const gpoSettingMetadata = (name?: string) => ["blocked", "admsetting", "extension"].includes(name?.toLowerCase() ?? "");

const account = (row: Setting) => row.category === "Account Policy" || row.category === "Account" || /(?:^|\/)Account\//i.test(row.path ?? "");

function formatValue(value?: string, format?: DisplayFormat): string | undefined {
  if (!value) return undefined;
  const flag = value.toLowerCase();
  if ((format === "flag" || format === "inverted") && /^(true|false|0|1)$/.test(flag)) {
    const enabled = (flag === "true" || flag === "1") !== (format === "inverted");
    return t(enabled ? "reports.gpo.configured_enabled" : "reports.gpo.configured_disabled");
  }
  if (!format || format === "flag" || format === "inverted" || !/^\d+$/.test(value)) return value;
  const quantity = Number(value);
  if (!Number.isSafeInteger(quantity)) return value;
  const units = (value: number, unit: "day" | "minute" | "second") =>
    formatNumber(value, { style: "unit", unit, unitDisplay: "short" });
  if (format === "seconds") {
    const minutes = Math.floor(quantity / 60);
    const seconds = quantity % 60;
    return minutes ? [units(minutes, "minute"), ...(seconds ? [units(seconds, "second")] : [])].join(" ") : units(seconds, "second");
  }
  if (format === "day" || format === "minute") return units(quantity, format);
  const form = new Intl.PluralRules(getLocale()).select(quantity);
  return t(`reports.gpo.unit.${format}.${form === "one" || form === "few" ? form : "other"}`, { value });
}

export function displaySetting(row: Setting) {
  const name = row.setting_name === maskedValue ? undefined : row.setting_name;
  let path = row.path === maskedValue ? undefined : row.path;
  const masked = row.value_display === maskedValue;
  if (row.category === "AuditSetting") return {
    ...row, category: t("reports.gpo.audit.category"), path: auditPath(row.side),
    setting_name: auditSubcategory(name), value_display: masked ? t("reports.gpo.masked_setting") : auditMode(row.value_display) ?? row.value_display,
    masked, description: undefined,
  };

  let category = gpoSettingLabel(row.category) || t("reports.gpo.settings");
  let settingName = gpoSettingLabel(name);
  let known: KnownSetting | undefined;
  const securityOption = /^security\s*options$/i.test(row.category ?? "");
  const keyName = /^(?:key\s*name|key\s*path)$/i.test(name ?? "");
  const registry = row.category === "Registry" || securityOption && keyName;
  if (registry) {
    if (securityOption && keyName && !masked) path = row.value_display;
    const key = path?.toLowerCase().replace(/^(?:hklm|hkey_local_machine|hkcu|hkey_current_user|machine|user)\\/, "");
    known = key && Object.hasOwn(registryPolicies, key) ? registryPolicies[key] : undefined;
    category = t("reports.gpo.registry");
    settingName = name && !keyName && !name.includes("\\") ? name : path?.split("\\").at(-1) || t("reports.gpo.registry_setting");
  } else if (row.category === "Account Policy") {
    known = name && Object.hasOwn(accountPolicies, name) ? accountPolicies[name] : undefined;
    category = t("reports.gpo.account_policy");
  } else if (row.category === "User Rights Assignment") {
    category = t("reports.gpo.user_rights");
    settingName = name && Object.hasOwn(userRights, name) ? t(userRights[name]) : settingName;
    path = t("reports.gpo.right.path", {
      side: t(row.side === "computer" ? "reports.gpo.audit.computer_configuration" : "reports.gpo.audit.user_configuration"),
    });
  } else if (securityOption) {
    category = t("reports.gpo.security_options");
    if (/^setting\s*(?:number|boolean|string)$/i.test(name ?? "")) settingName = t("reports.gpo.value");
  } else if (!name || /^(name|value|boolean|string|number|sid)$/i.test(name)) {
    settingName = path?.split("/").filter(Boolean).map(gpoSettingLabel).join(" / ") || category;
  }
  const format = known?.[1] ?? (name?.toLowerCase() === "boolean" ? "flag" : undefined);
  return { ...row, category, setting_name: known ? t(known[0]) : settingName || category, path,
    value_display: masked ? t(registry ? "reports.gpo.masked_registry" : "reports.gpo.masked_setting")
      : formatValue(securityOption && keyName ? undefined : row.value_display, format), masked,
    description: known?.[2] ? t(known[2]) : undefined };
}

export function displaySettings(settings: Setting[]) {
  const result: ReturnType<typeof displaySetting>[] = [];
  for (const side of ["computer", "user"] as const) {
    const records = settings.filter((row) => row.side === side);
    const audits = records.filter(audit);
    const guids = audits.filter((row) => leaf(row) === "subcategoryguid");
    const names = audits.filter((row) => leaf(row) === "subcategoryname");
    const modes = audits.filter((row) => ["settingvalue", "inclusionsetting"].includes(leaf(row) ?? ""));
    const named = new Set(guids.map((row) => auditSubcategory(row.value_display)));
    const subcategories = [...guids, ...names.filter((row) => !named.has(auditSubcategory(row.value_display)))];
    for (const row of subcategories) {
      const value = row.audit_mode ?? (subcategories.length === 1 && modes.length === 1 ? modes[0].value_display : undefined);
      result.push(displaySetting({ ...row, category: "AuditSetting", setting_name: row.value_display, value_display: value }));
    }

    const oldRegistry = records.filter(legacyRegistry);
    const keys = oldRegistry.filter((row) => leaf(row) === "keypath" || leaf(row) === "key");
    const valueNames = oldRegistry.filter((row) => leaf(row) === "valuename" || leaf(row) === "name" && /\/Value\/Name$/i.test(row.path ?? ""));
    const values = oldRegistry.filter((row) => ["value", "number", "string", "data"].includes(leaf(row) ?? ""));
    const policyNames = oldRegistry.filter((row) => leaf(row) === "name" && !/\/Value\/Name$/i.test(row.path ?? ""));
    for (const row of keys) {
      const single = keys.length === 1;
      const path = [row.value_display, single && valueNames.length === 1 ? valueNames[0].value_display : undefined].filter(Boolean).join("\\");
      const label = single && policyNames.length === 1 ? policyNames[0].value_display : undefined;
      const masked = path.includes(maskedValue) || label === maskedValue;
      result.push(displaySetting({ ...row, category: "Registry", path: masked ? undefined : path,
        setting_name: masked ? undefined : label, value_display: masked ? maskedValue : single && values.length === 1 ? values[0].value_display : undefined }));
    }
    const oldAccounts = records.filter((row) => account(row) && row.category !== "Account Policy");
    const accountNames = oldAccounts.filter((row) => leaf(row) === "name");
    const accountValues = oldAccounts.filter((row) => ["settingnumber", "settingboolean", "settingstring"].includes(leaf(row) ?? ""));
    for (const row of accountNames) {
      result.push(displaySetting({ ...row, category: "Account Policy", path: undefined, setting_name: row.value_display,
        value_display: row.value_display === maskedValue ? maskedValue
          : accountNames.length === 1 && accountValues.length === 1 ? accountValues[0].value_display : undefined }));
    }
    for (const row of records) {
      if (audit(row) || legacyRegistry(row) || gpoSettingMetadata(row.setting_name)) continue;
      if (account(row) && row.category !== "Account Policy") continue;
      result.push(displaySetting(row));
    }
  }
  return result;
}
