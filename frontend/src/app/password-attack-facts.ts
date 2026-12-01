import { t } from "../i18n";
import { EMPTY_VALUE, formatNumber } from "../shared/format";
import type { PasswordAttackFactsDto } from "../api/report-v2-types";

type SummaryOptions = { showAddressCount?: boolean; omitUnknown?: boolean; showSignInPresence?: boolean };

export function passwordAttackDetails(attack: PasswordAttackFactsDto, first?: string | null, last?: string | null,
  { showAddressCount = true, omitUnknown = false, showSignInPresence = false }: SummaryOptions = {}) {
  const elapsed = Date.parse(attack.last ?? last ?? "") - Date.parse(attack.first ?? first ?? "");
  const unit = (value: number, name: "hour" | "minute" | "second") =>
    formatNumber(value, { style: "unit", unit: name });
  const minutes = Math.floor(elapsed / 60_000);
  const duration = Number.isFinite(elapsed) && elapsed >= 0
    ? minutes === 0 ? unit(Math.floor(elapsed / 1000), "second")
      : [minutes >= 60 ? unit(Math.floor(minutes / 60), "hour") : "", unit(minutes % 60, "minute")].filter(Boolean).join(" ")
    : omitUnknown ? "" : EMPTY_VALUE;
  const successCount = attack.successful_sign_in_count;
  const successes = successCount != null ? formatNumber(successCount)
    : attack.successful_sign_in === true ? t("problems.queue.successObserved") : omitUnknown ? "" : EMPTY_VALUE;
  const observed = successCount == null ? attack.successful_sign_in : successCount > 0;
  const count = (key: "problems.queue.addressTotal" | "problems.queue.attemptTotal", value: number | null | undefined) =>
    value == null && omitUnknown ? "" : t(key, { count: value == null ? EMPTY_VALUE : formatNumber(value) });
  return {
    addressCount: showAddressCount ? count("problems.queue.addressTotal", attack.address_count) : "",
    attemptCount: count("problems.queue.attemptTotal", attack.event_count),
    duration,
    signIns: showSignInPresence
      ? observed == null ? "" : t(observed ? "problems.queue.signInsPresent" : "problems.queue.signInsAbsent")
      : successes ? t("problems.queue.successTotal", { count: successes }) : "",
  };
}

export function passwordAttackSummary(attack: PasswordAttackFactsDto, first?: string | null, last?: string | null, options?: SummaryOptions) {
  return Object.values(passwordAttackDetails(attack, first, last, options)).filter(Boolean).join(" · ");
}
