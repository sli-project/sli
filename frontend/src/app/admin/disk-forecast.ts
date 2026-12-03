import type { StorageOverview } from "../../api/client";
import { plural, t } from "../../i18n";
import { formatDate } from "../../shared/date-time";
import { formatNumber } from "../../shared/format";

export function daysLabel(days: number) {
  const count = formatNumber(days, { maximumFractionDigits: 1 });
  return plural(days, {
    one: t("operations.days.one", { count }), few: t("operations.days.few", { count }),
    many: t("operations.days.many", { count }), other: t("operations.days.other", { count }),
  });
}

export function diskForecast(storage: StorageOverview["storage"] | undefined, timeZone: string) {
  const days = storage?.postgres_volume_forecast_days;
  if (!storage?.postgres_volume || typeof days !== "number" || !Number.isFinite(days) || days < 0) return null;
  const duration = daysLabel(Number(days.toFixed(1)));
  const fullAt = storage.postgres_volume_full_at_utc;
  const urgent = days < 14 && !!fullAt && Number.isFinite(Date.parse(fullAt));
  return { urgent, label: urgent ? t("operations.disk.filling", { duration, date: formatDate(fullAt, timeZone) }) : duration };
}
