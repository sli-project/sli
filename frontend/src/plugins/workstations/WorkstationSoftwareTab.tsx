import { Fragment, useMemo, useState } from "react";
import { Radio, RadioGroup } from "react-aria-components";
import { Badge, Button, Icon, SeverityBadge } from "../../design-system";
import { useDateFormatters } from "../../design-system/useDateFormatters";
import { getLocale, t } from "../../i18n";
import { formatNumber } from "../../shared/format";
import { softwareProfileName } from "./software-model";
import { createUnwantedException, deleteUnwantedException } from "./controls-api";
import { copyTextToClipboard, softwareInspectionPowerShell } from "./controls-helpers";
import type {
  ControlsSubTab,
  FleetSoftwareHit,
  StationDrawerTab,
  WorkstationControlsDto,
} from "./controls-types";

type SoftwareMode = "unwanted" | "inventory" | "changes" | "processes" | "all";

export interface WorkstationSoftwareTabProps {
  controls: WorkstationControlsDto | null;
  canMutate: boolean;
  categoryFilter: string;
  onCategoryFilterChange: (categoryId: string) => void;
  searchQuery: string;
  onOpenAddRuleModal: (categoryId?: string) => void;
  onJumpToCategories: (sub: ControlsSubTab) => void;
  onOpenStationDrawer: (stationId: string, tab?: StationDrawerTab) => void;
  onMutated: () => Promise<unknown>;
  onNotify: (msg: string) => void;
}

export function WorkstationSoftwareTab({
  controls,
  canMutate,
  categoryFilter,
  onCategoryFilterChange,
  searchQuery,
  onOpenAddRuleModal,
  onJumpToCategories,
  onOpenStationDrawer,
  onMutated,
  onNotify,
}: WorkstationSoftwareTabProps) {
  const locale = getLocale();
  const { formatDateTime } = useDateFormatters();
  const [mode, setMode] = useState<SoftwareMode>("unwanted");
  const [expandedKey, setExpandedKey] = useState<string | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [localSearch, setLocalSearch] = useState("");

  const categories = controls?.unwanted_categories ?? [];
  const allHits = controls?.fleet_software ?? [];
  const inventoryItems = controls?.software_inventory ?? [];
  const changeItems = controls?.software_changes ?? [];
  const q = (localSearch || searchQuery).trim().toLowerCase();

  const unwantedCount = useMemo(() => allHits.filter((h) => !h.excepted).length, [allHits]);
  const processCount = useMemo(() => allHits.filter((h) => h.source_type === "process").length, [allHits]);

  const filteredInventory = useMemo(() => {
    return inventoryItems.filter((item) => {
      if (categoryFilter !== "all" && item.category_id !== categoryFilter) return false;
      if (q) {
        const hay = [
          item.station_id,
          item.station_name,
          item.name,
          item.publisher,
          item.version,
          item.scope,
          item.location,
          item.category_name_en,
          item.category_name_ru,
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [inventoryItems, categoryFilter, q]);

  const filteredChanges = useMemo(() => {
    return changeItems.filter((ch) => {
      if (q) {
        const hay = [
          ch.station_id,
          ch.station_name,
          ch.name,
          ch.publisher,
          ch.old_version,
          ch.new_version,
          ch.kind,
          ch.profile_name,
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [changeItems, q]);

  const rows = useMemo(() => {
    return allHits.filter((hit) => {
      if (mode === "unwanted" && hit.excepted) return false;
      if (mode === "processes" && hit.source_type !== "process") return false;
      if (categoryFilter !== "all" && hit.category_id !== categoryFilter) return false;
      if (q) {
        const hay = [
          hit.station_id,
          hit.station_name,
          hit.name,
          hit.publisher,
          hit.location,
          hit.matched_pattern,
          hit.category_name_en,
          hit.category_name_ru,
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [allHits, mode, categoryFilter, q]);

  const handleExempt = async (hit: FleetSoftwareHit, key: string) => {
    if (!canMutate || busyKey) return;
    setBusyKey(key);
    try {
      await createUnwantedException({
        station_key: hit.station_id,
        category_id: hit.category_id,
        pattern: hit.matched_pattern || hit.name || hit.entry_id,
        reason: "Approved by administrator",
      });
      await onMutated();
      onNotify(
        t("workstations.flagship.software.exempt_created", {
          station: hit.station_name || hit.station_id,
        }),
      );
    } catch {
      onNotify(t("workstations.flagship.software.mutation_error"));
    } finally {
      setBusyKey(null);
    }
  };

  const handleRemoveException = async (exceptionId: string, key: string) => {
    if (!canMutate || busyKey) return;
    setBusyKey(key);
    try {
      await deleteUnwantedException(exceptionId);
      await onMutated();
      onNotify(t("workstations.flagship.software.exempt_removed"));
    } catch {
      onNotify(t("workstations.flagship.software.mutation_error"));
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="sli-ds-table sli-ws-panel-wrap">
      <div className="sli-ws-toolbar">
        <RadioGroup
          className="sli-ds-segments"
          orientation="horizontal"
          aria-label={t("workstations.flagship.tab.software")}
          value={mode}
          onChange={(val) => {
            if (val === "unwanted" || val === "inventory" || val === "changes" || val === "processes" || val === "all") {
              setMode(val);
            }
          }}
        >
          <Radio className="sli-ds-segment" value="unwanted">
            {t("workstations.flagship.software.mode_unwanted", { count: formatNumber(unwantedCount) })}
          </Radio>
          <Radio className="sli-ds-segment" value="inventory">
            {t("workstations.flagship.software.mode_inventory", { count: formatNumber(inventoryItems.length) })}
          </Radio>
          <Radio className="sli-ds-segment" value="changes">
            {t("workstations.flagship.software.mode_sw_changes", { count: formatNumber(changeItems.length) })}
          </Radio>
          <Radio className="sli-ds-segment" value="processes">
            {t("workstations.flagship.software.mode_changes", { count: formatNumber(processCount) })}
          </Radio>
          <Radio className="sli-ds-segment" value="all">
            {t("workstations.flagship.software.mode_all", { count: formatNumber(allHits.length) })}
          </Radio>
        </RadioGroup>

        <input
          type="search"
          className="sli-ws-search-input"
          value={localSearch}
          onChange={(e) => setLocalSearch(e.target.value)}
          placeholder={t("workstations.flagship.threats.search_placeholder")}
          aria-label={t("workstations.flagship.threats.search_placeholder")}
        />

        <div className="sli-ws-toolbar__end">
          {canMutate ? (
            <Button onClick={() => onOpenAddRuleModal(categoryFilter === "all" ? undefined : categoryFilter)}>
              {t("workstations.flagship.software.add_rule")}
            </Button>
          ) : null}
          <Button variant="ghost" onClick={() => onJumpToCategories("unwanted")}>
            {t("workstations.flagship.software.configure_cats")}
          </Button>
        </div>
      </div>

      {mode === "unwanted" || mode === "processes" || mode === "all" ? (
        <div className="sli-ws-cat-pills" role="group" aria-label={t("workstations.flagship.controls.col_category")}>
          <button
            type="button"
            className="sli-ds-chip"
            aria-pressed={categoryFilter === "all"}
            onClick={() => onCategoryFilterChange("all")}
          >
            {t("workstations.flagship.software.cat_all")}
          </button>
          {categories.map((cat) => {
            const cnt = allHits.filter((h) => h.category_id === cat.category_id && !h.excepted).length;
            const label = locale === "en" ? cat.display_name_en : cat.display_name_ru;
            return (
              <button
                key={cat.category_id}
                type="button"
                className="sli-ds-chip"
                aria-pressed={categoryFilter === cat.category_id}
                onClick={() => onCategoryFilterChange(cat.category_id)}
              >
                <span>{label}</span>
                <span className="sli-ws-mono sli-ws-muted">{formatNumber(cnt)}</span>
              </button>
            );
          })}
        </div>
      ) : null}

      {mode === "inventory" ? (
        <div className="sli-ds-table__scroll">
          <table>
            <thead>
              <tr>
                <th>{t("workstations.flagship.software.col_app")}</th>
                <th>{t("workstations.flagship.software.col_station")}</th>
                <th>{t("workstations.flagship.software.col_publisher")}</th>
                <th>{t("workstations.flagship.software.col_version")}</th>
                <th>{t("workstations.flagship.software.col_status")}</th>
                <th>{t("workstations.flagship.hwusb.col_time")}</th>
              </tr>
            </thead>
            <tbody>
              {filteredInventory.length === 0 ? (
                <tr>
                  <td colSpan={6} className="sli-ws-empty-cell">
                    {t("workstations.flagship.software.inventory_empty")}
                  </td>
                </tr>
              ) : (
                filteredInventory.map((item, idx) => {
                  const catLabel =
                    locale === "en"
                      ? item.category_name_en || item.category_name_ru
                      : item.category_name_ru || item.category_name_en;
                  const isVerified = item.verified === true || item.status === "verified" || item.status === "approved";
                  return (
                    <tr key={`${item.station_id}:${item.entry_id}:${idx}`} className="sli-ws-data-row">
                      <td>
                        <strong>{item.name || item.entry_id}</strong>
                        {item.location ? (
                          <div className="sli-ws-mono sli-ws-muted sli-ws-text-xs">{item.location}</div>
                        ) : null}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="sli-ds-table__link sli-ws-nowrap"
                          onClick={() => onOpenStationDrawer(item.station_id, "software")}
                        >
                          <strong>{item.station_name || item.station_id}</strong>
                        </button>
                      </td>
                      <td>{item.publisher || "—"}</td>
                      <td className="sli-ws-mono">{item.version || "—"}</td>
                      <td>
                        {catLabel ? (
                          <Badge tone="warning">{catLabel}</Badge>
                        ) : (
                          <Badge tone={isVerified ? "success" : "neutral"}>
                            {t("workstations.flagship.software.verified_badge")}
                          </Badge>
                        )}
                      </td>
                      <td className="sli-ws-mono sli-ws-muted">
                        {item.observed_at_utc ? formatDateTime(item.observed_at_utc) : "—"}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      ) : mode === "changes" ? (
        <div className="sli-ds-table__scroll">
          <table>
            <thead>
              <tr>
                <th>{t("workstations.flagship.software.col_app")}</th>
                <th>{t("workstations.flagship.software.col_station")}</th>
                <th>{t("workstations.flagship.software.col_change")}</th>
                <th>{t("workstations.flagship.software.col_diff")}</th>
                <th>{t("workstations.flagship.software.col_publisher")}</th>
                <th>{t("workstations.flagship.hwusb.col_time")}</th>
              </tr>
            </thead>
            <tbody>
              {filteredChanges.length === 0 ? (
                <tr>
                  <td colSpan={6} className="sli-ws-empty-cell">
                    {t("workstations.flagship.software.changes_empty")}
                  </td>
                </tr>
              ) : (
                filteredChanges.map((ch) => {
                  const changeTone =
                    ch.kind === "appeared" ? "warning" : ch.kind === "not_found" ? "danger" : "accent";
                  const changeLabel =
                    ch.kind === "appeared"
                      ? t("workstations.flagship.software.change_appeared")
                      : ch.kind === "not_found"
                        ? t("workstations.flagship.software.change_not_found")
                        : t("workstations.flagship.software.change_version_changed");
                  return (
                    <tr key={ch.change_id} className="sli-ws-data-row">
                      <td>
                        <strong>{ch.name || "—"}</strong>
                        {ch.scope?.includes(":") ? (
                          <div className="sli-ws-muted sli-ws-text-xs">
                            {softwareProfileName(ch.profile_name) ?? "—"}
                          </div>
                        ) : null}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="sli-ds-table__link sli-ws-nowrap"
                          onClick={() => onOpenStationDrawer(ch.station_id, "software")}
                        >
                          <strong>{ch.station_name || ch.station_id}</strong>
                        </button>
                      </td>
                      <td>
                        <Badge tone={changeTone}>{changeLabel}</Badge>
                      </td>
                      <td className="sli-ws-mono">
                        {ch.old_version || "—"} → {ch.new_version || "—"}
                      </td>
                      <td>{ch.publisher || "—"}</td>
                      <td className="sli-ws-mono sli-ws-muted">
                        {ch.observed_at_utc ? formatDateTime(ch.observed_at_utc) : "—"}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="sli-ds-table__scroll">
          <table>
            <thead>
              <tr>
                <th style={{ width: "36px" }} />
                <th>{t("workstations.flagship.software.col_app")}</th>
                <th>{t("workstations.flagship.software.col_station")}</th>
                <th>{t("workstations.flagship.software.col_publisher")}</th>
                <th>{t("workstations.flagship.software.col_version")}</th>
                <th>{t("workstations.flagship.software.col_source")}</th>
                <th>{t("workstations.flagship.software.col_control")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.length === 0 ? (
                <tr>
                  <td colSpan={7} className="sli-ws-empty-cell">
                    {t("workstations.flagship.software.empty")}
                  </td>
                </tr>
              ) : (
                rows.map((hit, idx) => {
                  const key = `${hit.station_id}:${hit.category_id}:${hit.entry_id}:${idx}`;
                  const exp = expandedKey === key;
                  const catName = locale === "en" ? hit.category_name_en : hit.category_name_ru;
                  const ps = softwareInspectionPowerShell(hit);
                  return (
                    <Fragment key={key}>
                      <tr
                        className="sli-ws-data-row"
                        data-clickable="true"
                        onClick={() => setExpandedKey(exp ? null : key)}
                      >
                        <td onClick={(e) => e.stopPropagation()}>
                          <button
                            type="button"
                            className="sli-ds-table__disclosure"
                            aria-expanded={exp}
                            aria-label={hit.name || hit.matched_pattern}
                            onClick={() => setExpandedKey(exp ? null : key)}
                          >
                            <Icon name="chevron-right" />
                          </button>
                        </td>
                        <td>
                          <div className="sli-ws-inline-wrap">
                            <strong>{hit.name || hit.matched_pattern}</strong>
                            {!hit.excepted ? <SeverityBadge severity={hit.severity} /> : null}
                          </div>
                          <div className="sli-ws-muted sli-ws-text-xs">{catName}</div>
                        </td>
                        <td onClick={(e) => e.stopPropagation()}>
                          <button
                            type="button"
                            className="sli-ds-table__link sli-ws-nowrap"
                            onClick={() => onOpenStationDrawer(hit.station_id, "software")}
                          >
                            <strong>{hit.station_name || hit.station_id}</strong>
                          </button>
                        </td>
                        <td>{hit.publisher || "—"}</td>
                        <td>
                          <div className="sli-ws-mono">{hit.version || "—"}</div>
                          <div className="sli-ws-mono sli-ws-muted sli-ws-text-xs">{hit.matched_pattern}</div>
                        </td>
                        <td>
                          <Badge tone={hit.source_type === "process" ? "warning" : "neutral"}>
                            {hit.source_type === "process"
                              ? t("workstations.flagship.software.source_process")
                              : t("workstations.flagship.software.source_inventory")}
                          </Badge>
                        </td>
                        <td onClick={(e) => e.stopPropagation()}>
                          {hit.excepted ? (
                            <div className="sli-ws-inline-wrap">
                              <Badge tone="accent">
                                {t("workstations.flagship.software.exempt_badge", {
                                  station: hit.station_name || hit.station_id,
                                })}
                              </Badge>
                              {canMutate && hit.exception_id ? (
                                <Button
                                  disabled={busyKey === key}
                                  onClick={() => void handleRemoveException(hit.exception_id!, key)}
                                >
                                  {t("workstations.flagship.software.remove_exempt")}
                                </Button>
                              ) : null}
                            </div>
                          ) : canMutate ? (
                            <Button disabled={busyKey === key} onClick={() => void handleExempt(hit, key)}>
                              {t("workstations.flagship.software.exempt_btn")}
                            </Button>
                          ) : (
                            <span className="sli-ws-muted">—</span>
                          )}
                        </td>
                      </tr>
                      {exp ? (
                        <tr className="sli-ws-subrow">
                          <td colSpan={7}>
                            <div className="sli-ws-kv-grid">
                              <div className="sli-ws-kv">
                                <span className="sli-ws-kv__label">
                                  {t("workstations.flagship.software.path_label")}
                                </span>
                                <span className="sli-ws-kv__val sli-ws-mono">{hit.location || "—"}</span>
                              </div>
                              <div className="sli-ws-kv">
                                <span className="sli-ws-kv__label">
                                  {t("workstations.flagship.software.pattern_label")}
                                </span>
                                <span className="sli-ws-kv__val sli-ws-mono">{hit.matched_pattern}</span>
                              </div>
                            </div>
                            <div className="sli-ws-action-box">
                              <code className="sli-ws-action-box__cmd">{ps}</code>
                              <Button
                                onClick={() => {
                                  void copyTextToClipboard(ps);
                                  onNotify(t("workstations.flagship.fleet.ps_copied"));
                                }}
                              >
                                {t("workstations.flagship.fleet.copy_ps")}
                              </Button>
                            </div>
                          </td>
                        </tr>
                      ) : null}
                    </Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
