import { useQuery } from "@tanstack/react-query";
import { api, type AgentCollectionHealth, type PluginState } from "../../api/client";
import { selectedDomain } from "../domain-navigation";
import { agentObservations, isSilentAgent } from "./agent-state";
import { plural, t, type MessageKey } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { EMPTY_VALUE, formatNumber } from "../../shared/format";

const moduleNames = {
  "sli.ad": "plugins.ad",
  "sli.gpo": "plugins.gpo",
  "sli.file-audit": "plugins.fileAudit",
  "sli.remote-access": "plugins.remoteAccess",
  "sli.workstations": "plugins.workstations",
  "sli.sigma": "plugins.sigma",
} satisfies Record<string, MessageKey>;

const collectionModules: Record<string, string[]> = {
  "sli.ad": ["sli.windows.ad-dc", "sli.windows.ad-dc-history", "sli.ad-snapshot"],
  "sli.gpo": ["sli.gpo-snapshot"],
  "sli.file-audit": ["sli.file-audit"],
  "sli.workstations": ["sli.workstations"],
};

export function pluginSilentAgents(item: PluginState, health: AgentCollectionHealth | null | undefined) {
  if (!item.enabled || !collectionModules[item.plugin_id]) return [];
  return [...agentObservations(health).values()].filter((agent) => isSilentAgent(agent)
    && agent.modules.some((module) => collectionModules[item.plugin_id].includes(module.module_id)
      && module.channels.some((channel) => channel.state !== "disabled" && channel.state !== "paused")));
}

type ResourceCounts = { servers: number; audited: number; shares: number };

export function useFileAuditResourceCounts(enabled: boolean, accessRevision: string | undefined, timeZone: string) {
  const domain = selectedDomain(window.location.search);
  const query = useQuery({
    queryKey: ["report-v2", "file-audit", "resource-counts", accessRevision, domain, timeZone],
    enabled, staleTime: 5_000, refetchInterval: 30_000, retry: false,
    queryFn: ({ signal }) => {
      const params = new URLSearchParams({ period: "24h", source_kind: "server", inventory_only: "true", limit: "1", tz: timeZone });
      if (domain) params.set("file_server_domain", domain);
      return api.reportV2Data("file-audit.audit-state", params, signal);
    },
  });
  if (!enabled || query.isError || query.data?.state === "denied" || query.data?.state === "error") return undefined;
  return query.data?.coverage.audit_resources as ResourceCounts | undefined;
}

export const moduleRows = (items: PluginState[]) => Object.keys(moduleNames)
  .flatMap((id) => items.filter((item) => item.plugin_id === id));
export const moduleName = (item: PluginState) => t(moduleNames[item.plugin_id as keyof typeof moduleNames]);
export function radiusUnavailable(item: PluginState, preview?: boolean) {
  return item.plugin_id === "sli.remote-access" && (preview === false || !item.enabled && (!item.installed || !item.configured));
}
export function pluginNextAction(status: PluginState["status"]) {
  const requirement = status?.check_agent_requirement;
  if (status?.reason === "outdated_agent" && requirement) {
    return t("file-audit.screen.update_agent", { version: requirement.agent_version, minimum: requirement.minimum_version });
  }
  return status?.next_action ? t(`plugins.next.${status.next_action}`) : undefined;
}
export function moduleStatusText(item: PluginState, timeZone: string, serverCount?: number, silentAgents: ReturnType<typeof pluginSilentAgents> = []) {
  const status = item.status;
  if (radiusUnavailable(item)) return t("pluginPage.radius.betaUnavailable");
  if (!status) return t("plugins.unavailable");
  if (status.state === "disabled") return t("plugins.status.disabled");
  if (item.plugin_id === "sli.file-audit" && (silentAgents.length || status.reason === "collection_delayed")) {
    const name = silentAgents.length === 1 ? silentAgents[0].name
      : !silentAgents.length ? status.error_object || (item.source_names?.length === 1 ? item.source_names[0] : null) : null;
    const lastData = !silentAgents.length ? moduleLastData(item) : silentAgents.length === 1
      ? silentAgents[0].modules.filter(module => module.module_id === "sli.file-audit")
        .flatMap(module => module.channels).map(channel => channel.last_import_at)
        .filter((stamp): stamp is string => !!stamp && Number.isFinite(Date.parse(stamp)))
        .sort((left, right) => Date.parse(right) - Date.parse(left))[0] : undefined;
    const hours = lastData ? Math.floor((Date.now() - Date.parse(lastData)) / 3_600_000) : 0;
    if (name) return hours > 0 ? t("plugins.status.checkAgentSince", { hours: formatNumber(hours, { style: "unit", unit: "hour", unitDisplay: "long" }), name })
      : t("plugins.status.checkAgent", { name });
    return silentAgents.length ? t("plugins.silentAgents", { count: silentAgents.length }) : t("plugins.status.deliveryDelayed");
  }
  const count = item.plugin_id === "sli.file-audit" ? serverCount : item.source_count;
  const noun = item.plugin_id === "sli.file-audit" ? "servers"
    : item.plugin_id === "sli.workstations" ? "computers" : "sources";
  const form = plural(count ?? 0, { one: "one", few: "few", many: "many", other: "many" }) as "one" | "few" | "many";
  const connected = count && count > 0 ? t(`plugins.connected.${noun}.${form}`, { count: formatNumber(count) }) : null;
  let detail: string | null;
  switch (status.state) {
    case "no_sources": detail = connected && item.plugin_id === "sli.file-audit"
      ? [connected, t("plugins.status.noFolders")].join(" · ") : status.reason === "no_collection" && item.plugin_id === "sli.workstations" ? connected : status.reason === "no_folders"
      ? [connected, t("plugins.status.noFolders")].filter(Boolean).join(" · ")
      : t("plugins.status.noSources");
      break;
    case "waiting": detail = [connected, t("plugins.status.waiting")].filter(Boolean).join(" · "); break;
    case "working": detail = connected; break;
    case "error":
      if (status.reason === "outdated_agent") {
        detail = status.error_object
          ? t("plugins.status.outdatedServer", { name: status.error_object })
          : [connected, t("plugins.status.outdatedAgent")].filter(Boolean).join(" · ");
      } else if (status.reason === "collection_delayed") {
        if (item.plugin_id === "sli.sigma") return t("plugins.enabled");
        detail = connected;
      } else {
        detail = status.reason === "status_unavailable" ? t("plugins.unavailable")
          : [t("plugins.status.failed"), status.error_object,
            status.error_at && formatDateTime(status.error_at, timeZone)].filter(Boolean).join(" · ");
      }
      break;
  }
  return [t("plugins.enabled"), detail, silentAgents.length ? t("plugins.silentAgents", { count: silentAgents.length }) : pluginNextAction(status)]
    .filter(Boolean).join(" · ");
}

export function moduleSources(item: PluginState) {
  const names = item.source_names ?? [];
  if (!names.length) {
    return item.source_count || (item.source_count === undefined && !["sli.remote-access", "sli.sigma"].includes(item.plugin_id))
      ? t("plugins.sourcesUnavailable") : EMPTY_VALUE;
  }
  const count = item.source_count ?? names.length;
  const shown = names.slice(0, 2);
  return count > 3
    ? t("plugins.moreSources", { names: shown.join(", "), count: formatNumber(count - shown.length) })
    : names.join(", ");
}

export function moduleLastData(item: PluginState) {
  const receipts = item.data_receipts;
  return [item.status?.last_data_at, receipts?.last_received_at, receipts?.last_imported_at,
    receipts?.last_snapshot_completed_at, item.last_data_at_utc]
    .filter((time): time is string => Boolean(time) && Number.isFinite(Date.parse(time!)))
    .sort((left, right) => Date.parse(right) - Date.parse(left))[0];
}
