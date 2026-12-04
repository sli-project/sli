import { plural, t } from "../../i18n";
import { formatNumber } from "../../shared/format";

export function daysLabel(days: number) {
  const count = formatNumber(days, { maximumFractionDigits: 1 });
  return plural(days, {
    one: t("operations.days.one", { count }), few: t("operations.days.few", { count }),
    many: t("operations.days.many", { count }), other: t("operations.days.other", { count }),
  });
}

export function diskForecast(days: number | null | undefined, scale: number) {
  if (typeof days !== "number" || !Number.isFinite(days) || days < 0) return null;
  return Number((days * scale).toFixed(1));
}
