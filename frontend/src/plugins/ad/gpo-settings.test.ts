// @vitest-environment jsdom
import { afterEach, expect, it, vi } from "vitest";
import { localeRuntime, setLocale } from "../../i18n";
import { displaySetting, displaySettings, lookupUserRight, projectedSettings } from "./gpo-settings";

afterEach(() => { vi.restoreAllMocks(); });

it.each(["en", "ru"] as const)("formats GPO facts in %s without turning a certificate expiry into infinity", locale => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale(locale);
  const value = (setting_name: string, value_display: string) => displaySetting({
    id: "setting", side: "computer", category: "Account Policy", setting_name, value_display,
  }).value_display;
  expect(value("mAximumPasswordAge", "42")).toBe(value("MaximumPasswordAge", "42"));
  const reversible = displaySetting({ id: "flag", side: "computer", category: "Account Policy",
    setting_name: "cleartextpassword", value_display: "false" });
  expect(reversible.setting_name).toBe(locale === "en" ? "Store passwords using reversible encryption"
    : "Хранить пароли с обратимым шифрованием");
  expect(reversible.value_display).toBe(value("PasswordComplexity", "0"));
  expect(value("Option", "true")).toBe(locale === "en" ? "Yes" : "Да");
  expect(value("Option", "false")).toBe(locale === "en" ? "No" : "Нет");
  expect(value("MaximumPasswordAge", "0")?.toLowerCase()).toBe(locale === "en" ? "never" : "никогда");
  expect(value("MaximumPasswordAge", "42")).toMatch(/42.*(day|д)/);
  expect(value("ExpirationDate", "2126-09-15T02:08:01Z")).toMatch(/(September|сентября).*2126/);
});

it.each(["en", "ru"] as const)("preserves template names and translates only state values in %s", locale => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale(locale);
  const row = { id: "demo", side: "computer" as const, category: "Display", setting_name: "BitLocker", path: "Policy",
    source_xml_path: "Extension/Policy", value_display: "Enabled\nFlag: A: Disabled\nMode: Not Configured\nNote: Enabled later" };
  for (const project of [displaySettings, projectedSettings]) {
    const result = project([row, { ...row, id: "masked", value_display: "значение скрыто" }]);
    expect(result).toHaveLength(1);
    expect(result[0]).toMatchObject({ category: "Display", setting_name: "BitLocker", path: undefined, source_xml_path: undefined,
      value_display: locale === "ru" ? "Включено\nFlag: A: Отключено\nMode: Не задано\nNote: Enabled later"
        : "Enabled\nFlag: A: Disabled\nMode: Not configured\nNote: Enabled later" });
  }
});

it.each(["en", "ru"] as const)("translates user rights case-insensitively and formats firewall, LDAP, Netlogon, and root cert names in %s", locale => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale(locale);
  const rights = [
    "SeAssignPrimaryTokenPrivilege", "SeCreateTokenPrivilege", "SeTrustedCredManAccessPrivilege",
    "SeSystemtimePrivilege", "SeServiceLogonRight", "SeUnsolicitedInputPrivilege",
  ];
  for (const right of rights) {
    const exact = displaySetting({ id: right, side: "computer", category: "User Rights Assignment",
      setting_name: right, path: "UserRightsAssignment", value_display: "BUILTIN\\Administrators" });
    const upper = displaySetting({ id: right + "u", side: "computer", category: "User Rights Assignment",
      setting_name: right.toUpperCase(), path: "UserRightsAssignment", value_display: "BUILTIN\\Administrators" });
    const lower = displaySetting({ id: right + "l", side: "computer", category: "User Rights Assignment",
      setting_name: right.toLowerCase(), path: "UserRightsAssignment", value_display: "BUILTIN\\Administrators" });
    expect(lookupUserRight(right)).toBeTruthy();
    expect(exact.setting_name).toBe(upper.setting_name);
    expect(exact.setting_name).toBe(lower.setting_name);
    expect(exact.setting_name).not.toMatch(/^Se[A-Z]/);
  }
  const timeVariants = ["SeSystemTimePrivilege", "sesystemtimeprivilege", "SeSystemtimePrivilege"].map((name) =>
    displaySetting({ id: name, side: "computer", category: "User Rights Assignment",
      setting_name: name, path: "UserRightsAssignment", value_display: "NT AUTHORITY\\LOCAL SERVICE" }));
  expect(new Set(timeVariants.map((row) => row.setting_name)).size).toBe(1);

  const deduped = projectedSettings([
    { id: "r1", side: "computer", category: "User Rights Assignment", setting_name: "SeSystemTimePrivilege", path: "UserRightsAssignment", value_display: "NT AUTHORITY\\LOCAL SERVICE" },
    { id: "r2", side: "computer", category: "User Rights Assignment", setting_name: "SeSystemtimePrivilege", path: "UserRightsAssignment", value_display: "NT AUTHORITY\\LOCAL SERVICE" },
  ]);
  expect(deduped).toHaveLength(1);

  const fw = displaySetting({ id: "fw", side: "computer", category: "Enable Firewall",
    setting_name: "Value", path: "DomainProfile/EnableFirewall/Value", value_display: "1" });
  expect(fw.path).toBeUndefined();
  expect(fw.category).toBe(locale === "ru" ? "Брандмауэр Windows" : "Windows Firewall");
  expect(fw.setting_name).toBe(locale === "ru" ? "Брандмауэр Windows: профиль домена" : "Domain profile firewall");
  expect(fw.value_display).toBe(locale === "ru" ? "Включено" : "Enabled");

  const ldap = displaySetting({ id: "ldap", side: "computer", category: "Registry",
    path: "MACHINE\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity", value_display: "1" });
  expect(ldap.setting_name).toBe(locale === "ru" ? "Контроллер домена: требование цифровой подписи для LDAP-сервера"
    : "Domain controller: LDAP server signing requirements");
  expect(ldap.value_display).toBe(locale === "ru" ? "Не определено" : "None");

  const ldap2 = displaySetting({ id: "ldap2", side: "computer", category: "Registry",
    path: "MACHINE\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity", value_display: "2" });
  expect(ldap2.value_display).toBe(locale === "ru" ? "Требуется цифровая подпись" : "Require signing");

  const signSeal = displaySetting({ id: "rs", side: "computer", category: "Registry",
    path: "MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters\\RequireSignOrSeal", value_display: "1" });
  expect(signSeal.setting_name).toBe(locale === "ru"
    ? "Член домена: всегда требуется цифровая подпись или шифрование потока данных безопасного канала"
    : "Domain member: Digitally encrypt or sign secure channel data (always)");
  expect(signSeal.value_display).toBe(locale === "ru" ? "Включено" : "Enabled");

  const rootCert = displaySetting({ id: "rc", side: "computer", category: "Root Certificate Settings",
    setting_name: "Options", path: "RootCertificate", value_display: "0" });
  expect(rootCert.category).toBe(locale === "ru" ? "Параметры доверенных корневых сертификатов" : "Trusted Root Certificate Settings");

  const maskedNetlogon = displaySetting({ id: "mn", side: "computer", category: "Registry",
    path: "MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters\\DisablePasswordChange", value_display: "значение скрыто" });
  expect(maskedNetlogon.masked).toBe(true);
  const maskedRight = displaySetting({ id: "mr", side: "computer", category: "User Rights Assignment",
    setting_name: "значение скрыто", path: "UserRightsAssignment", value_display: "значение скрыто" });
  expect(maskedRight.masked).toBe(true);

  const partiallyMaskedRight = { id: "pmr", side: "computer" as const, category: "User Rights Assignment",
    setting_name: "значение скрыто", path: "UserRightsAssignment", value_display: "EXAMPLE\\Admins" };
  expect(displaySetting(partiallyMaskedRight).masked).toBe(true);
  expect(displaySettings([partiallyMaskedRight])).toHaveLength(0);

  const all46Rights = [
    "SeAssignPrimaryTokenPrivilege", "SeAuditPrivilege", "SeBackupPrivilege", "SeBatchLogonRight",
    "SeChangeNotifyPrivilege", "SeCreateGlobalPrivilege", "SeCreatePagefilePrivilege",
    "SeCreatePermanentPrivilege", "SeCreateSymbolicLinkPrivilege", "SeCreateTokenPrivilege",
    "SeDebugPrivilege", "SeDelegateSessionUserImpersonatePrivilege", "SeDenyBatchLogonRight",
    "SeDenyInteractiveLogonRight", "SeDenyNetworkLogonRight", "SeDenyRemoteInteractiveLogonRight",
    "SeDenyServiceLogonRight", "SeEnableDelegationPrivilege", "SeImpersonatePrivilege",
    "SeIncreaseBasePriorityPrivilege", "SeIncreaseQuotaPrivilege", "SeIncreaseWorkingSetPrivilege",
    "SeInteractiveLogonRight", "SeLoadDriverPrivilege", "SeLockMemoryPrivilege",
    "SeMachineAccountPrivilege", "SeManageVolumePrivilege", "SeNetworkLogonRight",
    "SeProfileSingleProcessPrivilege", "SeRelabelPrivilege", "SeRemoteInteractiveLogonRight",
    "SeRemoteShutdownPrivilege", "SeRestorePrivilege", "SeSecurityPrivilege",
    "SeServiceLogonRight", "SeShutdownPrivilege", "SeSyncAgentPrivilege",
    "SeSystemEnvironmentPrivilege", "SeSystemProfilePrivilege", "SeSystemtimePrivilege",
    "SeTakeOwnershipPrivilege", "SeTcbPrivilege", "SeTimeZonePrivilege",
    "SeTrustedCredManAccessPrivilege", "SeUndockPrivilege", "SeUnsolicitedInputPrivilege",
  ];
  expect(all46Rights).toHaveLength(46);
  for (const right of all46Rights) {
    expect(lookupUserRight(right)).toBeTruthy();
    const rendered = displaySetting({ id: right, side: "computer", category: "User Rights Assignment",
      setting_name: right, path: "UserRightsAssignment", value_display: "BUILTIN\\Administrators" });
    expect(rendered.setting_name).not.toMatch(/^Se[A-Z]/);
    expect(rendered.setting_name).not.toContain("reports.gpo.right.");
  }
});
