// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { localeRuntime, setLocale, t } from "../i18n";
import { objectTypeLabel, auditActionLabel, auditReasonLabel, reportSensitivityLabel, accessActionLabel } from "./report-labels";

beforeEach(() => { vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined); setLocale("ru"); });
afterEach(() => { setLocale("ru"); vi.restoreAllMocks(); });

it.each(["ru", "en"] as const)("localizes decoy management and audit in %s", (locale) => {
  setLocale(locale);
  expect(accessActionLabel("manage_decoy")).toBe(t("decoys.manage"));
  expect(auditActionLabel("decoy_label_update")).toBe(t("decoys.changed"));
});

it.each(["ru", "en"] as const)("localizes watch management and audit in %s", (locale) => {
  setLocale(locale);
  expect(accessActionLabel("manage_watch")).toBe(t("watch.manage"));
  expect(auditActionLabel("watch_entry_update")).toBe(t("watch.changed"));
  expect(objectTypeLabel("watch_entry")).toBe(t("watch.title"));
});

it.each(["initial_owner_claimed", "auth.initial_owner.claimed"])("names owner activation action %s in both languages", (action) => {
  setLocale("ru");
  expect(auditActionLabel(action)).toBe("Активация первого владельца");
  setLocale("en");
  expect(auditActionLabel(action)).toBe("Initial owner activation");
});

it("labels the initial password change in both languages", () => {
  expect(auditActionLabel("auth.initial_admin_password.changed")).toBe("Сменён начальный пароль администратора");
  setLocale("en");
  expect(auditActionLabel("auth.initial_admin_password.changed")).toBe("Initial administrator password changed");
});

it.each([
  ["user_created", "Создан пользователь", "User created"],
  ["user_password_reset", "Сброшен пароль пользователя", "User password reset"],
])("labels the journal action %s in both languages", (action, ru, en) => {
  expect(auditActionLabel(action)).toBe(ru);
  setLocale("en");
  expect(auditActionLabel(action)).toBe(en);
});

it.each([
  ["ad_group", "Группа Active Directory", "Active Directory group"],
  ["device", "Устройство", "Device"],
  ["device_identity", "Идентификатор устройства", "Device identity"],
])("names the known search type %s in both languages", (code, ru, en) => {
  setLocale("ru");
  expect(objectTypeLabel(code)).toBe(ru);
  setLocale("en");
  expect(objectTypeLabel(code)).toBe(en);
});

it("names audit actions and system grounds without rewriting user reasons", () => {
  expect(auditActionLabel("platform_setting_update")).toBe("Изменена настройка платформы");
  expect(auditActionLabel("vpn_session_evidence_grant_created")).toBe("Предоставлен доступ к сведениям о VPN-сеансе");
  expect(auditActionLabel("future_action")).toBe("Действие в SLI");
  expect(auditReasonLabel("Access allowed by assignment and capability policy")).toBe("Доступ разрешён назначением и политикой возможностей");
  expect(auditReasonLabel("Reason entered by the reviewer")).toBe("Reason entered by the reviewer");
  expect(reportSensitivityLabel("restricted")).toBe("ограниченный");
});

it.each(["en", "ru"] as const)("names journal actions from the access and account writers in %s", locale => {
  setLocale(locale);
  const fallback = auditActionLabel("future_action");
  for (const action of [
    "initial_owner_claimed",
    "auth.initial_owner.claimed",
    "auth.initial_admin_password.changed",
    "password_changed",
    "user_role_changed",
    "user_disabled",
    "user_enabled",
    "user_deleted",
    "user_updated",
    "user_created",
    "user_password_reset",
    "report_assignment_created",
    "package_assignment_created",
    "workstation_software_review_changed",
    "agent_collection_update",
    "report_key_capabilities_created",
    "report_api_key_issued",
    "report_preference_updated",
    "report_published",
    "report_draft_created",
    "report_version_promoted",
    "report_retired",
    "report_visibility_changed",
    "setup_domain_add",
    "setup_domain_update",
    "setup_dc_add",
    "setup_dc_update",
    "semantic_suppression_create",
    "semantic_suppression_revoke",
    "semantic_policy_admission",
    "platform_setting_update",
    "notification_channel_update",
    "notification_subscription_update",
    "notification_schedule_update",
    "notification_test_enqueue",
    "decoy_label_update",
    "watch_entry_update",
    "vpn_session_evidence_grant_created",
    "report_access_requested",
    "report_access_request_approved",
    "report_access_request_rejected",
  ]) {
    const label = auditActionLabel(action);
    expect(label, action).not.toBe(fallback);
    expect(label).not.toContain(action);
    expect(label).not.toContain("access.audit.");
    expect(label).toMatch(locale === "ru" ? /[А-Яа-я]/ : /[A-Za-z]/);
  }
});
