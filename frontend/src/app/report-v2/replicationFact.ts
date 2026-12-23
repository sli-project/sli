import { zonedParts } from "../../shared/date-time";
import { t } from "../../i18n";
import { EMPTY_VALUE } from "../../shared/format";

export function stamp(value: unknown, zone: string) {
  const at = typeof value === "string" ? value : null;
  if (!at || !Number.isFinite(Date.parse(at))) return EMPTY_VALUE;
  const { day, month, hour, minute } = zonedParts(new Date(at), zone);
  return `${day}.${month}, ${hour}:${minute}`;
}

export function replicationFact(fact: unknown, success: unknown, actual: string | null | undefined, zone: string) {
  switch (fact) {
    case "since": return t("reports.v2.ad.infrastructure.controls.replication.pair.fact.since", { time: stamp(success, zone) });
    case "success": return stamp(success, zone);
    case "never": return t("reports.v2.ad.infrastructure.controls.replication.pair.fact.never");
    case "offline": return t("reports.v2.ad.infrastructure.controls.replication.pair.fact.offline");
    case "empty": return t("reports.v2.ad.infrastructure.controls.replication.pair.fact.empty");
    default: return actual ?? EMPTY_VALUE;
  }
}
