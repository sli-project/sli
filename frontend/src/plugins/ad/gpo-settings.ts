import { setting_presentation as settingPresentation } from "../../../../server-dotnet/src/Sli.Server/Gpo/declaration.json";
import { getLocale, t, type MessageKey } from "../../i18n";
import { formatLongUtcDate } from "../../shared/date-time";
import { formatNumber } from "../../shared/format";
import { auditMode, auditPath, auditSubcategory } from "./gpo-audit-setting";

export type Setting = { id: string; side: "computer" | "user"; setting_name?: string; category?: string;
  extension?: string; path?: string; value_display?: string; audit_mode?: string; source_xml_path?: string; source_status?: string };

type DisplayFormat = "flag" | "inverted" | "ldap_server" | "ldap_client" | "seconds" | "minute" | "hour" | "day" | "characters" | "attempts" | "passwords";
type KnownSetting = [MessageKey, DisplayFormat, MessageKey?];

const efsRecoveryPurposeOid = [1, 3, 6, 1, 4, 1, 311, 10, 3, 4, 1].join(".");

const { registry: registryPolicies, account: accountPolicies, security: securitySettings } =
  settingPresentation as unknown as Record<"registry" | "account" | "security", Record<string, KnownSetting>>;
const certificateSettings = settingPresentation.certificate as Record<string, MessageKey>;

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
  SeUnsolicitedInputPrivilege: "reports.gpo.right.unsolicited_input",
  Members: "reports.gpo.right.members",
};

const userRightsByLower = new Map<string, MessageKey>(
  Object.entries(userRights).map(([key, message]) => [key.toLowerCase(), message]),
);

export function lookupUserRight(name?: string): MessageKey | undefined {
  return name ? userRightsByLower.get(name.trim().toLowerCase()) : undefined;
}

const firewallPaths: Record<string, MessageKey> = {
  "domainprofile/enablefirewall/value": "reports.gpo.registry.domain_firewall",
  "privateprofile/enablefirewall/value": "reports.gpo.registry.private_firewall",
  "publicprofile/enablefirewall/value": "reports.gpo.registry.public_firewall",
  "domainprofile/enablefirewall": "reports.gpo.registry.domain_firewall",
  "privateprofile/enablefirewall": "reports.gpo.registry.private_firewall",
  "publicprofile/enablefirewall": "reports.gpo.registry.public_firewall",
};

export const maskedValue = "значение скрыто";
export const boundedGpoText = (value?: string | null) => typeof value === "string" ? value.slice(0, 2048) : undefined;
export const isSid = (value: string) => /^S-\d+(?:-\d+)+$/i.test(value);
export const isDn = (value: string) => /^(?:CN|OU|DC)=/i.test(value.trim());
export const isTemplateSetting = (row: Pick<Setting, "path">) => row.path === "Policy";
export const isBinarySetting = (row: Pick<Setting, "setting_name" | "path" | "category" | "value_display">) => {
  const { setting_name: name, value_display: value, category } = row;
  return !isTemplateSetting(row) && !!value && (/^(?:0x)?(?:[a-f\d]{2}[\s:-]*){16,}$/i.test(value.trim())
    || /^(?:data|rawdata|binary)$/i.test(name ?? "") && (/efs|certificate/i.test(category ?? "") || /^[a-z\d+/=\s]{32,}$/i.test(value)));
};
const settingKey = (name?: string) => (name ?? "").replace(/[\s_-]/g, "").toLowerCase();
const leaf = (row: Setting) => row.setting_name?.toLowerCase();
const audit = (row: Setting) => ["subcategoryguid", "subcategoryname"].includes(leaf(row) ?? "")
  || row.category === "AuditSetting" && ["auditsetting", "policytarget", "settingvalue", "inclusionsetting"].includes(leaf(row) ?? "");
const legacyRegistry = (row: Setting) => /(?:^|\/)RegistrySetting(?:\/|$)/i.test(row.path ?? "") || row.category === "RegistrySetting";
export const gpoSettingLabel = (value?: string) => value?.replace(/([a-z\d])([A-Z])/g, "$1 $2");
export const gpoSettingMetadata = (row: Pick<Setting, "path" | "setting_name">) =>
  !isTemplateSetting(row) && ["blocked", "admsetting", "extension"].includes(row.setting_name?.toLowerCase() ?? "");

const account = (row: Setting) => row.category === "Account Policy" || row.category === "Account" || /(?:^|\/)Account\//i.test(row.path ?? "");

function formatValue(value?: string, format?: DisplayFormat): string | undefined {
  if (!value) return undefined;
  const flag = value.trim().toLowerCase();
  if (format === "day" && /^(?:-1|never|unlimited)$/i.test(flag)) return t("reports.values.never");
  if (!format && /^(true|false)$/.test(flag))
    return t(flag === "true" ? "entities.profile.yes" : "entities.profile.no");
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(value) && Number.isFinite(Date.parse(value))) {
    if (value.startsWith("9999-12-31")) return t("reports.values.never");
    return formatLongUtcDate(new Date(value));
  }
  if (format === "ldap_server") {
    if (flag === "0" || flag === "1") return t("reports.gpo.ldap.none");
    if (flag === "2") return t("reports.gpo.ldap.require_signing");
    return value;
  }
  if (format === "ldap_client") {
    if (flag === "0") return t("reports.gpo.ldap.none");
    if (flag === "1") return t("reports.gpo.ldap.negotiate_signing");
    if (flag === "2") return t("reports.gpo.ldap.require_signing");
    return value;
  }
  if ((format === "flag" || format === "inverted") && /^(true|false|0|1)$/.test(flag)) {
    const enabled = (flag === "true" || flag === "1") !== (format === "inverted");
    return t(enabled ? "reports.gpo.configured_enabled" : "reports.gpo.configured_disabled");
  }
  if (!format || format === "flag" || format === "inverted" || !/^\d+$/.test(value)) return value;
  const quantity = Number(value);
  if (!Number.isSafeInteger(quantity)) return value;
  const units = (value: number, unit: "day" | "hour" | "minute" | "second") =>
    formatNumber(value, { style: "unit", unit, unitDisplay: "short" });
  if (quantity && (format === "seconds" || format === "minute" || format === "hour")) {
    const perDay = format === "seconds" ? 86400 : format === "minute" ? 1440 : 24;
    if (quantity % perDay === 0) return units(quantity / perDay, "day");
  }
  if (format === "seconds") {
    const minutes = Math.floor(quantity / 60);
    const seconds = quantity % 60;
    return minutes ? [units(minutes, "minute"), ...(seconds ? [units(seconds, "second")] : [])].join(" ") : units(seconds, "second");
  }
  if (format === "day" || format === "hour" || format === "minute") return units(quantity, format);
  const form = new Intl.PluralRules(getLocale()).select(quantity);
  return t(`reports.gpo.unit.${format}.${form === "one" || form === "few" ? form : "other"}`, { value });
}

export function templateValue(text: string) {
  return text.split("\n").map((line, index) => {
    const separator = line.lastIndexOf(": ");
    if (index > 0 && separator < 0) return line;
    const split = index === 0 ? 0 : separator + 2;
    const state = line.slice(split);
    const translated = state === "Enabled" ? t("reports.gpo.configured_enabled")
      : state === "Disabled" ? t("reports.gpo.configured_disabled")
      : state === "Not Configured" ? t("reports.gpo.audit.not_configured") : state;
    return line.slice(0, split) + translated;
  }).join("\n");
}

export function displaySetting(row: Setting) {
  const name = row.setting_name === maskedValue ? undefined : boundedGpoText(row.setting_name);
  let path = row.path === maskedValue ? undefined : boundedGpoText(row.path);
  const rawValue = boundedGpoText(row.value_display);
  const masked = rawValue === maskedValue || row.setting_name === maskedValue;
  if (isTemplateSetting(row)) return {
    ...row, category: row.category ?? "", setting_name: row.setting_name ?? "", path: undefined, source_xml_path: undefined, principals: [] as string[], description: undefined,
    value_display: rawValue && templateValue(rawValue), masked,
  };
  const value = isBinarySetting(row) || rawValue && (isSid(rawValue) || isDn(rawValue)) ? undefined : rawValue;
  if (row.category === "AuditSetting") return {
    ...row, category: t("reports.gpo.audit.category"), path: auditPath(row.side),
    setting_name: auditSubcategory(name), value_display: masked ? t("reports.gpo.masked_setting") : auditMode(value) ?? value,
    masked, description: undefined, principals: [],
  };

  let category = gpoSettingLabel(boundedGpoText(row.category)) || t("reports.gpo.settings");
  let settingName = gpoSettingLabel(name);
  const key = settingKey(name);
  let known = Object.hasOwn(securitySettings, key) ? securitySettings[key] : undefined;
  const certificateContext = settingKey(row.category) + settingKey(row.path);
  const certificate = Object.hasOwn(certificateSettings, key) ? certificateSettings[key]
    : key === "options" && /efs|certificat|publickey/i.test(certificateContext)
      ? "reports.gpo.security.certificate_options" : undefined;
  const encryption = /efs|encryptingfilesystem/i.test(settingKey(row.category) + settingKey(row.path));
  const kerberos = /kerberos/i.test(row.category ?? "") || /^(max(clockskew|renewage|serviceage|ticketage)|ticketvalidateclient)$/.test(key);
  const securityOption = /^security\s*options$/i.test(row.category ?? "");
  const keyName = /^(?:key\s*name|key\s*path)$/i.test(name ?? "");
  const normalizedXmlPath = path?.toLowerCase().replace(/^\/+|\/+$/g, "") ?? "";
  const firewallKey = Object.hasOwn(firewallPaths, normalizedXmlPath) ? firewallPaths[normalizedXmlPath] : undefined;
  const registry = row.category === "Registry" || securityOption && keyName;
  if (firewallKey) {
    category = t("reports.gpo.firewall_section");
    known = [firewallKey, "flag"];
    path = undefined;
  } else if (registry) {
    if (securityOption && keyName && !masked) path = value;
    const key = path?.toLowerCase().replace(/^(?:hklm|hkey_local_machine|hkcu|hkey_current_user|machine|user)\\/, "");
    known = key && Object.hasOwn(registryPolicies, key) ? registryPolicies[key] : undefined;
    category = t("reports.gpo.registry");
    settingName = name && !keyName && !name.includes("\\") ? name : path?.split("\\").at(-1) || t("reports.gpo.registry_setting");
  } else if (row.category === "Account Policy") {
    const accountName = name && (Object.hasOwn(accountPolicies, name) ? name
      : ["MinimumPasswordLength", "PasswordComplexity", "PasswordHistorySize", "MinimumPasswordAge", "MaximumPasswordAge", "ClearTextPassword"].find(candidate => candidate.toLowerCase() === name.toLowerCase()));
    known = accountName ? accountPolicies[accountName] : known;
    category = t(kerberos ? "reports.gpo.security.kerberos" : "reports.gpo.account_policy");
  } else if (row.category === "User Rights Assignment") {
    category = t("reports.gpo.user_rights");
    const rightKey = lookupUserRight(name);
    settingName = rightKey ? t(rightKey) : settingName;
    path = t("reports.gpo.right.path", {
      side: t(row.side === "computer" ? "reports.gpo.audit.computer_configuration" : "reports.gpo.audit.user_configuration"),
    });
  } else if (/^root\s*certificate\s*settings$/i.test(row.category ?? "")) {
    category = t("reports.gpo.root_certificate_settings");
  } else if (encryption) {
    category = t("reports.gpo.security.efs");
  } else if (kerberos) {
    category = t("reports.gpo.security.kerberos");
  } else if (securityOption) {
    category = t("reports.gpo.security_options");
    if (/^setting\s*(?:number|boolean|string)$/i.test(name ?? "")) settingName = t("reports.gpo.value");
  } else if (!name || /^(name|value|boolean|string|number|sid)$/i.test(name)) {
    settingName = path?.split("/").filter(Boolean).map(gpoSettingLabel).join(" / ") || category;
  }
  const format = known?.[1] ?? (name?.toLowerCase() === "boolean" ? "flag" : undefined);
  const principals = row.category === "User Rights Assignment" && rawValue && !masked
    ? [...new Set(rawValue.split(/\r?\n/).map((principal) => principal.trim()).filter(Boolean))] : [];
  const displayValue = key === "maximumpasswordage" && value === "0" ? t("reports.values.never")
    : key === "purpose" && value === efsRecoveryPurposeOid
    ? t("reports.gpo.security.efs") : key === "purpose" && /^\d+(?:\.\d+)+$/.test(value ?? "") ? undefined : value;
  return { ...row, category, setting_name: known ? t(known[0]) : certificate ? t(certificate) : settingName || category, path, principals,
    value_display: masked ? t(registry ? "reports.gpo.masked_registry" : "reports.gpo.masked_setting")
      : formatValue(securityOption && keyName ? undefined : displayValue, format), masked,
    description: known?.[2] ? t(known[2]) : undefined };
}

export function displaySettings(settings: Setting[]) {
  const result: Setting[] = [];
  for (const side of ["computer", "user"] as const) {
    const sideRows = settings.filter((row) => row.side === side);
    result.push(...sideRows.filter(isTemplateSetting));
    const records = sideRows.filter((row) => !isTemplateSetting(row));
    const audits = records.filter(audit);
    const guids = audits.filter((row) => leaf(row) === "subcategoryguid");
    const names = audits.filter((row) => leaf(row) === "subcategoryname");
    const modes = audits.filter((row) => ["settingvalue", "inclusionsetting"].includes(leaf(row) ?? ""));
    const named = new Set(guids.map((row) => auditSubcategory(row.value_display)));
    const subcategories = [...guids, ...names.filter((row) => !named.has(auditSubcategory(row.value_display)))];
    for (const row of subcategories) {
      const value = row.audit_mode ?? (subcategories.length === 1 && modes.length === 1 ? modes[0].value_display : undefined);
      result.push({ ...row, category: "AuditSetting", setting_name: row.value_display, value_display: value });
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
      result.push({ ...row, category: "Registry", path: masked ? undefined : path,
        setting_name: masked ? undefined : label, value_display: masked ? maskedValue : single && values.length === 1 ? values[0].value_display : undefined });
    }
    const oldAccounts = records.filter((row) => account(row) && row.category !== "Account Policy");
    const accountNames = oldAccounts.filter((row) => leaf(row) === "name");
    const accountValues = oldAccounts.filter((row) => ["settingnumber", "settingboolean", "settingstring"].includes(leaf(row) ?? ""));
    for (const row of accountNames) {
      result.push({ ...row, category: "Account Policy", path: undefined, setting_name: row.value_display,
        value_display: row.value_display === maskedValue ? maskedValue
          : accountNames.length === 1 && accountValues.length === 1 ? accountValues[0].value_display : undefined });
    }
    for (const row of records) {
      if (audit(row) || legacyRegistry(row) || gpoSettingMetadata(row)) continue;
      if (account(row) && row.category !== "Account Policy") continue;
      result.push(row);
    }
  }
  return projectedSettings(result);
}

export function projectedSettings(settings: Setting[]) {
  const securityOptions = new Map<string, Setting[]>();
  for (const row of settings) {
    if (isTemplateSetting(row) || !/^security\s*options$/i.test(row.category ?? "")) continue;
    const parent = (row.source_xml_path ?? row.path ?? "").replace(/\/[^/]+$/, "");
    const key = JSON.stringify([row.side, row.extension, parent]);
    const group = securityOptions.get(key) ?? [];
    group.push(row);
    securityOptions.set(key, group);
  }
  const replacements = new Map<Setting, Setting>();
  const fragments = new Set<Setting>();
  for (const rows of securityOptions.values()) {
    const names = rows.filter((row) => settingKey(row.setting_name) === "systemaccesspolicyname");
    const values = rows.filter((row) => /^setting(?:number|boolean|string)$/.test(settingKey(row.setting_name)));
    if (rows.some((row) => /^(?:keyname|keypath)$/.test(settingKey(row.setting_name)))) continue;
    for (const name of names) replacements.set(name, { ...name, setting_name: name.value_display,
      value_display: name.value_display === maskedValue ? maskedValue
        : names.length === 1 && values.length === 1 ? values[0].value_display : undefined });
    for (const value of values) fragments.add(value);
  }
  return visibleSettings(settings.filter((row) => !fragments.has(row) && !isBinarySetting(row))
    .map((row) => displaySetting(replacements.get(row) ?? row)));
}

function visibleSettings(rows: ReturnType<typeof displaySetting>[]) {
  const seen = new Set<string>();
  return rows.filter((row) => {
    if (row.masked) return false;
    const key = JSON.stringify([row.side, row.category, row.setting_name, row.path, row.value_display, row.principals]);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
