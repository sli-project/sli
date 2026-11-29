import { t } from "../i18n";
import { EMPTY_VALUE, formatNumber } from "../shared/format";
import type { PasswordAttackFactsDto } from "../api/report-v2-types";

export function passwordAttackSummary(attack: PasswordAttackFactsDto, first?: string | null, last?: string | null, showAddressCount = true) {
  const elapsed = Date.parse(attack.last ?? last ?? "") - Date.parse(attack.first ?? first ?? "");
  const unit = (value: number, name: "hour" | "minute" | "second") =>
    formatNumber(value, { style: "unit", unit: name });
  const minutes = Math.floor(elapsed / 60_000);
  const duration = Number.isFinite(elapsed) && elapsed >= 0
    ? minutes === 0 ? unit(Math.floor(elapsed / 1000), "second")
      : [minutes >= 60 ? unit(Math.floor(minutes / 60), "hour") : "", unit(minutes % 60, "minute")].filter(Boolean).join(" ")
    : EMPTY_VALUE;
  const successCount = attack.successful_sign_in_count;
  const successes = successCount != null ? formatNumber(successCount)
    : attack.successful_sign_in === true ? t("problems.queue.successObserved") : EMPTY_VALUE;
  return [
    showAddressCount ? t("problems.queue.addressTotal", { count: attack.address_count == null ? EMPTY_VALUE : formatNumber(attack.address_count) }) : "",
    t("problems.queue.attemptTotal", { count: attack.event_count == null ? EMPTY_VALUE : formatNumber(attack.event_count) }),
    duration,
    t("problems.queue.successTotal", { count: successes }),
  ].filter(Boolean).join(" · ");
}
