import { Button } from "../../design-system";
import { getLocale, t } from "../../i18n";
import { formatNumber } from "../../shared/format";
import { controlAttentionCount, countVisibleHwUsbEvents } from "./controls-helpers";
import type {
  MainTabId,
  PostureKey,
  SeverityLevel,
  SignalCategory,
  UnwantedCategory,
  WorkstationControlsDto,
} from "./controls-types";

export interface WorkstationTabsBarProps {
  activeTab: MainTabId;
  onSelectTab: (tab: MainTabId) => void;
  fleetCount: number;
  controls: WorkstationControlsDto | null;
  postureFilter: PostureKey | null;
  signalCatFilter: SignalCategory | null;
  severityFilter: SeverityLevel | null;
  privRiskOnly: boolean;
  agentIssueOnly?: boolean;
  swCategoryFilter: string;
  categories: UnwantedCategory[];
  onClearPosture: () => void;
  onClearSignalCat: () => void;
  onClearSeverity: () => void;
  onClearPrivRisk: () => void;
  onClearAgentIssue?: () => void;
  onClearSwCategory: () => void;
  onResetAll: () => void;
}

export function WorkstationTabsBar({
  activeTab,
  onSelectTab,
  fleetCount,
  controls,
  postureFilter,
  signalCatFilter,
  severityFilter,
  privRiskOnly,
  agentIssueOnly,
  swCategoryFilter,
  categories,
  onClearPosture,
  onClearSignalCat,
  onClearSeverity,
  onClearPrivRisk,
  onClearAgentIssue,
  onClearSwCategory,
  onResetAll,
}: WorkstationTabsBarProps) {
  const locale = getLocale();
  const sigCount = controls?.posture_summary.promoted_signals_count ?? 0;
  const activeRemote = controls?.posture_summary.remote_sessions_active ?? 0;
  const unwantedCount = controls?.posture_summary.unwanted_software_hits ?? 0;
  const hwUsbCount = countVisibleHwUsbEvents(controls);
  const attention = controlAttentionCount(controls, locale);

  const tabs: Array<{ id: MainTabId; label: string; count: string; risk?: boolean }> = [
    { id: "fleet", label: t("workstations.flagship.tab.fleet"), count: formatNumber(fleetCount) },
    {
      id: "threats",
      label: t("workstations.flagship.tab.threats"),
      count: t("workstations.flagship.threats.counts", { signals: formatNumber(sigCount), active: formatNumber(activeRemote) }),
      risk: sigCount > 0 || activeRemote > 0,
    },
    {
      id: "software",
      label: t("workstations.flagship.tab.software"),
      count: formatNumber(unwantedCount),
      risk: unwantedCount > 0,
    },
    { id: "hwusb", label: t("workstations.flagship.tab.hwusb"), count: formatNumber(hwUsbCount) },
    { id: "controls", label: t("workstations.flagship.tab.controls"), count: attention || controls?.state === "empty" ? formatNumber(attention) : "" },
  ];

  const postureNames: Record<PostureKey, string> = {
    bitlocker: t("workstations.flagship.noc.bitlocker"),
    defender: t("workstations.flagship.noc.defender"),
    secureboot: t("workstations.flagship.noc.secureboot"),
    firewall: t("workstations.flagship.noc.firewall"),
    appcontrol: t("workstations.flagship.noc.appcontrol"),
  };

  const signalNames: Record<SignalCategory, string> = {
    defender: t("workstations.flagship.threats.cat_defender"),
    exec: t("workstations.flagship.threats.cat_exec"),
    network: t("workstations.flagship.threats.cat_network"),
    device: t("workstations.flagship.threats.cat_device"),
  };

  const chips: Array<{ key: string; label: string; onClear: () => void }> = [];
  if (postureFilter) {
    chips.push({
      key: "posture",
      label: t("workstations.flagship.chip.posture", { name: postureNames[postureFilter] }),
      onClear: onClearPosture,
    });
  }
  if (signalCatFilter) {
    chips.push({
      key: "signal",
      label: t("workstations.flagship.chip.signal_cat", { name: signalNames[signalCatFilter] }),
      onClear: onClearSignalCat,
    });
  }
  if (severityFilter) {
    chips.push({
      key: "severity",
      label: t("workstations.flagship.chip.severity", { name: t(`shell.severity.${severityFilter}`) }),
      onClear: onClearSeverity,
    });
  }
  if (privRiskOnly) {
    chips.push({
      key: "priv",
      label: t("workstations.flagship.chip.priv_risk"),
      onClear: onClearPrivRisk,
    });
  }
  if (agentIssueOnly && onClearAgentIssue) {
    chips.push({
      key: "agent_issue",
      label: t("workstations.flagship.chip.agent_issues"),
      onClear: onClearAgentIssue,
    });
  }
  if (swCategoryFilter !== "all") {
    const cat = categories.find((c) => c.category_id === swCategoryFilter);
    if (cat) {
      chips.push({
        key: "swcat",
        label: t("workstations.flagship.chip.sw_cat", {
          name: locale === "en" ? cat.display_name_en : cat.display_name_ru,
        }),
        onClear: onClearSwCategory,
      });
    }
  }

  return (
    <div className="sli-ws-tabs-bar">
      <div className="sli-ds-tabs sli-ws-main-tabs" role="tablist" aria-label={t("workstations.flagship.tabs_aria")}>
        {tabs.map((tab) => {
          const selected = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={selected}
              className="sli-ds-chip sli-ws-main-tab"
              onClick={() => onSelectTab(tab.id)}
            >
              <span>{tab.label}</span>
              {tab.count && <span className="sli-ws-tab-count" data-risk={tab.risk || undefined}>
                {tab.count}
              </span>}
            </button>
          );
        })}
      </div>

      {chips.length > 0 ? (
        <div className="sli-ws-filter-chips">
          {chips.map((chip) => (
            <span key={chip.key} className="sli-ws-active-chip">
              <span>{chip.label}</span>
              <button type="button" aria-label={t("workstations.flagship.remove_filter")} onClick={chip.onClear}>
                ×
              </button>
            </span>
          ))}
          <Button variant="ghost" onClick={onResetAll}>
            {t("workstations.flagship.reset_filters")}
          </Button>
        </div>
      ) : null}
    </div>
  );
}
