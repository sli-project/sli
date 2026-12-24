import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { ReportDefinitionDto } from "../../api/report-v2-types";
import { createDateTimeFormatter, formatDateTime } from "../../shared/date-time";
import { useEffectiveAccess, useTimeZone } from "../../app/App";
import { ReportDenied } from "../../app/report-v2/ReportDenied";
import { selectedDomain } from "../../app/domain-navigation";
import {
  Badge,
  Button,
  DataTable,
  FilterBar,
  Icon,
  ReportLayout,
  StateView,
  TabList,
  TabPanel,
  Tabs,
  type FilterField,
  type FilterValues,
  type ResultState,
  type TableColumn,
} from "../../design-system";
import { plural, t } from "../../i18n";
import { formatNumber } from "../../shared/format";
import { fetchWorkstationControls } from "./controls-api";
import {
  computeStationSeverity,
  controlsPeriodFromPreset,
  copyTextToClipboard,
  hasAgentIssue,
  isPostureGap,
  isPrivRiskStation,
  neutralizeCsvCell,
  postureGlyphTone,
  severityRank,
  signalCategoryOf,
  stationRemediationPowerShell,
  firewallDetails,
} from "./controls-helpers";
import type {
  ControlsSubTab,
  FleetPostureRow,
  FolderAuditTarget,
  MainTabId,
  PostureKey,
  SeverityLevel,
  SignalCategory,
  StationDrawerTab,
  ThreatMode,
} from "./controls-types";
import { hardwareValue } from "./hardware-model";
import {
  appliedFilters,
  closeStation,
  filterValues,
  fleetReturnHref,
  initialSearch,
  localHref,
  PAGE_SIZES,
  pageSize,
  paging,
  patchedSearch,
  requestParams,
  resetEvents,
  fleetOS,
  stationOS,
  stationRows,
  WORKSTATIONS_KEY,
  type Station,
} from "./model";
import { StationControlDrawer } from "./StationControlDrawer";
import { WorkstationControlsTab } from "./WorkstationControlsTab";
import { WorkstationHwUsbTab } from "./WorkstationHwUsbTab";
import { FolderAuditModal, RevokeFolderModal, SoftwareRuleModal } from "./WorkstationModals";
import { WorkstationNocStrip } from "./WorkstationNocStrip";
import { WorkstationSoftwareTab } from "./WorkstationSoftwareTab";
import { WorkstationTabsBar } from "./WorkstationTabsBar";
import { WorkstationThreatsTab } from "./WorkstationThreatsTab";
import { CollectionIndicator, WorkstationWorkspace } from "./WorkstationWorkspace";
import "./workstations.css";

export const periodField = (): FilterField => ({
  key: "period",
  label: t("workstations.workspace.event_period"),
  kind: "period",
  presets: ["24h", "7d", "30d", "custom"],
  precision: "datetime-local",
  step: "any",
});

const POSTURE_GLYPHS: Array<{ key: PostureKey; code: string; labelKey: string }> = [
  { key: "bitlocker", code: "BL", labelKey: "workstations.flagship.noc.bitlocker" },
  { key: "defender", code: "DF", labelKey: "workstations.flagship.noc.defender" },
  { key: "secureboot", code: "SB", labelKey: "workstations.flagship.noc.secureboot" },
  { key: "firewall", code: "FW", labelKey: "workstations.flagship.noc.firewall" },
  { key: "appcontrol", code: "AC", labelKey: "workstations.flagship.noc.appcontrol" },
];

function volumeStateLabel(state: string | null) {
  if (state === "on" || state === "off") return t(`workstations.hardware.${state}`);
  return state || "—";
}

export function WorkstationsReport({
  definition,
  initialSearch: providedSearch,
}: {
  definition: ReportDefinitionDto;
  initialSearch?: string;
}) {
  const [periodTarget, setPeriodTarget] = useState<HTMLDivElement | null>(null);
  const access = useEffectiveAccess();
  const canInstall = Boolean(access?.platform_owner || access?.capabilities.includes("access.manage"));
  const canMutate = Boolean(
    access?.platform_owner ||
      access?.subject?.coarse_role === "admin" ||
      access?.capabilities.includes("access.manage"),
  );
  const { timeZone } = useTimeZone();
  const formatLogon = useMemo(() => createDateTimeFormatter(timeZone, { withYear: false }), [timeZone]);
  const [report, setReport] = useState<HTMLDivElement | null>(null);
  const [width, setWidth] = useState(Infinity);
  useEffect(() => {
    if (!report || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(([entry]) => setWidth(entry.contentRect.width));
    observer.observe(report);
    return () => observer.disconnect();
  }, [report]);
  const queryClient = useQueryClient();
  const session = JSON.stringify([access?.subject.type, access?.subject.id, access?.evaluated_at_utc]);
  const preference = `sli.workstations.page-size:${access?.subject.type ?? "unknown"}:${access?.subject.id ?? "unknown"}`;
  const softwarePagePreference = `sli.workstations.software.page-size:${access?.subject.type ?? "unknown"}:${access?.subject.id ?? "unknown"}`;

  const [search, setSearch] = useState(() => {
    const value = initialSearch(providedSearch ?? window.location.search);
    let stored: string | null = null;
    try {
      stored = localStorage.getItem(preference);
    } catch {
      /* Optional preference. */
    }
    value.set("limit", String(pageSize(value.get("limit") ?? stored, definition.limits.max)));
    return value;
  });
  const [routeSearch, setRouteSearch] = useState(providedSearch);
  const [opened, setOpened] = useState<{ station: Station; session: string }>();

  // Flagship 5-tab & interactive cross-filtering state
  const [activeTab, setActiveTab] = useState<MainTabId>("fleet");
  const [threatMode, setThreatMode] = useState<ThreatMode>("signals");
  const [controlsSubTab, setControlsSubTab] = useState<ControlsSubTab>("channels");
  const [postureFilter, setPostureFilter] = useState<PostureKey | null>(null);
  const [signalCatFilter, setSignalCatFilter] = useState<SignalCategory | null>(null);
  const [severityFilter, setSeverityFilter] = useState<SeverityLevel | null>(null);
  const [privRiskOnly, setPrivRiskOnly] = useState(false);
  const [agentIssueOnly, setAgentIssueOnly] = useState(false);
  const [swCategoryFilter, setSwCategoryFilter] = useState("all");
  const [remoteFilter, setRemoteFilter] = useState<"all" | "active" | "risk">("all");
  const [expandedFleetId, setExpandedFleetId] = useState<string | null>(null);

  // Right slide-over drawer & modals
  const [drawerState, setDrawerState] = useState<{ stationId: string; tab: StationDrawerTab } | null>(null);
  const [folderModalStation, setFolderModalStation] = useState<string | undefined>(undefined);
  const [folderModalOpen, setFolderModalOpen] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<FolderAuditTarget | null>(null);
  const [swModalCategory, setSwModalCategory] = useState<string | undefined>(undefined);
  const [swModalOpen, setSwModalOpen] = useState(false);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  const toastTimerRef = useRef<number | null>(null);
  const notify = (msg: string) => {
    setToastMessage(msg);
    if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => setToastMessage(null), 3200);
  };
  useEffect(() => () => {
    if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
  }, []);

  const previousScope = useRef({ session, timeZone });
  const changedSession = previousScope.current.session !== session;
  const changedScope = changedSession || previousScope.current.timeZone !== timeZone;
  const activeSearch = changedScope
    ? patchedSearch(search, {
        ...resetEvents,
        cursor: null,
        ...(changedSession ? { ...closeStation, selected_station: null } : {}),
      })
    : search;
  const stationId = activeSearch.get("station");
  const list = useRef<HTMLDivElement>(null);
  const scroll = useRef(0);
  const lastStation = useRef<string | null>(stationId);

  const update = (patch: Record<string, string | null>, replace = false) => {
    const next = patchedSearch(activeSearch, patch);
    const href = `${localHref(next)}${window.location.hash}`;
    if (replace) window.history.replaceState(window.history.state, "", href);
    else window.history.pushState(window.history.state, "", href);
    setSearch(next);
  };

  useEffect(() => {
    const pop = () => setSearch(initialSearch(window.location.search));
    window.addEventListener("popstate", pop);
    return () => window.removeEventListener("popstate", pop);
  }, []);
  useEffect(() => {
    if (providedSearch !== routeSearch) {
      setRouteSearch(providedSearch);
      if (providedSearch !== undefined) setSearch(initialSearch(providedSearch));
    }
  }, [providedSearch, routeSearch]);
  useEffect(() => {
    if (changedScope) {
      previousScope.current = { session, timeZone };
      update(
        {
          ...resetEvents,
          cursor: null,
          ...(changedSession ? { ...closeStation, selected_station: null } : {}),
        },
        true,
      );
    }
  }, [session, timeZone]);
  useEffect(() => {
    const href = `${localHref(search)}${window.location.hash}`;
    if (href !== `${window.location.pathname}${window.location.search}${window.location.hash}`) {
      window.history.replaceState(window.history.state, "", href);
    }
  }, [search]);

  const allowed =
    definition.access?.allowed !== false &&
    access?.reports?.find((report) => report.report_key === WORKSTATIONS_KEY)?.allowed !== false;
  const params = requestParams(activeSearch, timeZone, definition);
  const query = useQuery({
    queryKey: [WORKSTATIONS_KEY, session, "fleet", params?.toString()],
    meta: { refetchOnReturn: false },
    queryFn: () => api.reportV2Data(WORKSTATIONS_KEY, params!),
    enabled: allowed && !stationId && Boolean(params),
    retry: false,
    refetchOnWindowFocus: false,
    staleTime: 30_000,
  });

  const values = useMemo(() => filterValues(activeSearch, timeZone), [activeSearch.toString(), timeZone]);
  const domainFilter = selectedDomain(activeSearch.toString());
  const controlsPeriod = controlsPeriodFromPreset((values.period as { preset?: string } | undefined)?.preset);
  const collection = String(values.collection ?? "all");
  const controlsQueryKey = [WORKSTATIONS_KEY, session, "controls", domainFilter ?? "", controlsPeriod, collection];

  const controlsQuery = useQuery({
    queryKey: controlsQueryKey,
    queryFn: ({ signal }) => fetchWorkstationControls(domainFilter, controlsPeriod, signal, collection),
    enabled: allowed && !stationId,
    retry: false,
    refetchOnWindowFocus: false,
    staleTime: 30_000,
  });

  const controls = controlsQuery.isError ? null : controlsQuery.data ?? null;

  const denied =
    !allowed ||
    (!query.isFetching &&
      (query.data?.access?.allowed === false ||
        query.data?.state === "denied" ||
        (query.error instanceof ApiResponseError && [401, 403].includes(query.error.status))));
  const result = !denied && !query.error && !query.isFetching ? query.data : undefined;
  let rows: Station[] = [],
    invalid = false;
  try {
    rows = result ? stationRows(result.items) : [];
  } catch {
    invalid = true;
  }
  const state: ResultState = denied
    ? "denied"
    : !params
      ? "empty"
      : query.isPending || query.isFetching
        ? "loading"
        : query.error || invalid || result?.state === "error"
          ? "error"
          : result?.state ?? "loading";

  useEffect(() => {
    if (lastStation.current && !stationId && list.current) {
      const viewport = list.current.querySelector<HTMLElement>(".sli-ds-table__scroll");
      if (viewport) viewport.scrollTop = scroll.current;
    }
    if (!stationId && state !== "loading") lastStation.current = null;
  }, [stationId, state]);

  const fleetValues = useMemo(
    () => ({ ...values, collection: values.collection === "all" ? "" : values.collection }),
    [values],
  );
  const apply = (draft: FilterValues) =>
    update({ ...appliedFilters(draft, activeSearch, timeZone), cursor: null, ...closeStation, selected_station: null }, true);
  const size = pageSize(activeSearch.get("limit"), definition.limits.max);
  const sizes = PAGE_SIZES.filter((value) => value <= definition.limits.max);
  const selectSize = (value: number) => {
    try {
      localStorage.setItem(preference, String(value));
    } catch {
      /* Optional preference. */
    }
    update({ limit: String(value), cursor: null, ...closeStation, selected_station: null });
  };

  const open = (row: Station) => {
    setOpened({ station: row, session });
    scroll.current = list.current?.querySelector<HTMLElement>(".sli-ds-table__scroll")?.scrollTop ?? 0;
    lastStation.current = row.station_id;
    const back = localHref(patchedSearch(activeSearch, { ...closeStation, selected_station: row.station_id }));
    update({
      station: row.station_id,
      selected_station: row.station_id,
      station_tab: "important",
      program: null,
      failed_logons: null,
      station_return: back,
      ...resetEvents,
    });
  };

  const openFullStationById = (targetStationId: string) => {
    setDrawerState(null);
    const matched = rows.find((r) => r.station_id === targetStationId);
    if (matched) {
      open(matched);
      return;
    }
    const back = localHref(patchedSearch(activeSearch, { ...closeStation, selected_station: targetStationId }));
    update({
      station: targetStationId,
      selected_station: targetStationId,
      station_tab: "important",
      program: null,
      failed_logons: null,
      station_return: back,
      ...resetEvents,
    });
  };

  const stationHref = (row: Station) =>
    localHref(
      patchedSearch(activeSearch, {
        station: row.station_id,
        selected_station: row.station_id,
        station_tab: "important",
        program: null,
        failed_logons: null,
        station_return: localHref(patchedSearch(activeSearch, { ...closeStation, selected_station: row.station_id })),
        ...resetEvents,
      }),
    );

  const openStation = (event: React.MouseEvent<HTMLAnchorElement>, row: Station) => {
    event.stopPropagation();
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    open(row);
  };

  const postureByStation = useMemo(() => {
    const map = new Map<string, FleetPostureRow>();
    for (const item of controls?.fleet_posture ?? []) {
      map.set(item.station_id, item);
    }
    return map;
  }, [controls]);

  const filteredFleetRows = useMemo(() => {
    const hasCrossFilter = Boolean(postureFilter || signalCatFilter || severityFilter || privRiskOnly || agentIssueOnly);
    if (!hasCrossFilter) return rows;

    const signalStationsByCat = new Set<string>();
    if (signalCatFilter && controls) {
      for (const sig of controls.promoted_signals) {
        if (sig.count > 0 && signalCategoryOf(sig.signal_key) === signalCatFilter) {
          for (const sample of sig.sample_events) signalStationsByCat.add(sample.station_id);
        }
      }
    }

    return rows.filter((row) => {
      const p = postureByStation.get(row.station_id);
      if (agentIssueOnly && !hasAgentIssue(row, p)) return false;
      if (!controls) return true;
      if (postureFilter && (!p || !isPostureGap(postureFilter, p))) return false;
      if (signalCatFilter && !signalStationsByCat.has(row.station_id)) return false;
      if (privRiskOnly && (!p || !isPrivRiskStation(p, controls.promoted_signals, controls.fleet_software))) {
        return false;
      }
      if (severityFilter) {
        if (!p) return false;
        const sev = computeStationSeverity(p, controls.promoted_signals, controls.fleet_software);
        if (severityRank(sev) < severityRank(severityFilter)) return false;
      }
      return true;
    });
  }, [rows, controls, postureByStation, postureFilter, signalCatFilter, severityFilter, privRiskOnly, agentIssueOnly]);

  const columns: TableColumn<Station>[] = [
    {
      key: "station",
      label: t("workstations.overview.station"),
      render: (row) => {
        const name = row.display_name ?? row.host_name ?? t("workstations.overview.unnamed");
        const subtitleId = `station-domain-${row.station_id}`;
        const p = postureByStation.get(row.station_id);
        const expanded = expandedFleetId === row.station_id;
        return (
          <span className="sli-workstations__station-cell">
            {p ? (
              <button
                type="button"
                className="sli-ds-table__disclosure"
                aria-expanded={expanded}
                aria-label={t("workstations.flagship.fleet.expand_row")}
                onClick={(event) => {
                  event.stopPropagation();
                  setExpandedFleetId((cur) => (cur === row.station_id ? null : row.station_id));
                }}
              >
                <Icon name="chevron-right" />
              </button>
            ) : null}
            {row.agent_key && <CollectionIndicator station={row} />}
            <a
              className="sli-ds-table__link sli-ws-nowrap"
              title={row.host_name ?? row.display_name ?? undefined}
              aria-label={name}
              aria-describedby={row.domain_name ? subtitleId : undefined}
              href={stationHref(row)}
              onClick={(event) => openStation(event, row)}
            >
              <span className="sli-workstations__cell">
                <span>{name}</span>
                {row.domain_name ? <small id={subtitleId}>{row.domain_name}</small> : null}
              </span>
            </a>
            {p?.ad_privileged_user ? (
              <Badge tone="danger">{t("workstations.flagship.fleet.ad_priv")}</Badge>
            ) : null}
            {p && p.remote_sessions_active > 0 ? (
              <Badge tone="warning">
                {t("workstations.flagship.fleet.remote_active", {
                  count: formatNumber(p.remote_sessions_active),
                })}
              </Badge>
            ) : null}
          </span>
        );
      },
    },
    {
      key: "os",
      label: t("workstations.overview.os"),
      hiddenByDefault: width < 800,
      render: (row) => (
        <span className="sli-ws-nowrap" title={[row.operating_system, row.operating_system_version].filter(Boolean).join(" ")}>
          {fleetOS(row.operating_system, row.operating_system_version)}
        </span>
      ),
    },
    {
      key: "model",
      label: t("workstations.hardware.model"),
      value: (row) => hardwareValue(row.model, "model", "computer"),
      hiddenByDefault: true,
    },
    {
      key: "last_logon_utc",
      label: t("workstations.overview.logon"),
      kind: "datetime",
      hiddenByDefault: width < 850,
      render: (row) => <span>{formatLogon(row.last_logon_utc).replace(",", "")}</span>,
    },
    {
      key: "posture",
      label: t("workstations.flagship.fleet.posture_col"),
      render: (row) => {
        const p = postureByStation.get(row.station_id);
        if (!p) return "—";
        return (
          <span className="sli-ws-posture-strip">
            {POSTURE_GLYPHS.map((g) => {
              const tone = postureGlyphTone(g.key, p);
              const stateText = g.key === "firewall" && p.fw === "unknown"
                ? t("workstations.flagship.drawer.state_unknown")
                : t(`workstations.flagship.fleet.posture_state_${tone}` as Parameters<typeof t>[0]);
              return (
                <span
                  key={g.key}
                  className="sli-ws-pg"
                  data-tone={tone}
                  title={`${t(g.labelKey as Parameters<typeof t>[0])}: ${stateText}`}
                >
                  {g.code}
                </span>
              );
            })}
          </span>
        );
      },
    },
    {
      key: "agent_version",
      label: t("workstations.overview.agent"),
      hiddenByDefault: width < 920,
      render: (row) => {
        const p = postureByStation.get(row.station_id);
        if (!row.agent_key) {
          return (
            <>
              {t("workstations.overview.agent_missing")}
              {canInstall ? (
                <>
                  {" "}
                  ·{" "}
                  <a
                    className="sli-ds-table__link"
                    href="/app/agents?register=1"
                    onClick={(event) => event.stopPropagation()}
                  >
                    {t("workstations.overview.install_agent")}
                  </a>
                </>
              ) : null}
            </>
          );
        }
        return (
          <span className="sli-ws-inline-wrap">
            {p ? <span className={`sli-ws-dot ${p.online ? "sli-ws-dot--ok" : "sli-ws-dot--off"}`} /> : null}
            <span>{row.agent_version ?? "—"}</span>
            {p?.gpo_conflict ? <Badge tone="warning">{t("workstations.flagship.fleet.gpo_conflict")}</Badge> : null}
          </span>
        );
      },
    },
    {
      key: "high_count",
      label: t("workstations.overview.high_count"),
      kind: "number",
      render: (row) =>
        row.high_count ? (
          <a className="sli-ds-table__link" href={stationHref(row)} onClick={(event) => openStation(event, row)}>
            {t(
              `workstations.activity.count_high_${plural(row.high_count, { one: "one", few: "few", other: "other" }) as "one" | "few" | "other"}`,
              { count: formatNumber(row.high_count) },
            )}
          </a>
        ) : row.high_count === 0 ? (
          formatNumber(0)
        ) : (
          "—"
        ),
    },
    {
      key: "hardware_changed",
      label: t("workstations.overview.hardware_changed"),
      hiddenByDefault: width < 1100,
      render: (row) => (
        <span>
          {row.hardware_changed === null
            ? "—"
            : t(row.hardware_changed ? "workstations.hardware.changed" : "workstations.overview.hardware_unchanged")}
        </span>
      ),
    },
    {
      key: "ip_user",
      label: t("workstations.flagship.fleet.col_ip_user"),
      hiddenByDefault: false,
      render: (row) => {
        const p = postureByStation.get(row.station_id);
        if (!p || (!p.ip_address && !p.last_user)) return "—";
        return (
          <span className="sli-workstations__cell">
            <span className="sli-ws-mono">{p.ip_address || "—"}</span>
            <small>{p.last_user || "—"}</small>
          </span>
        );
      },
    },
    {
      key: "folders_sw",
      label: t("workstations.flagship.fleet.col_folders_sw"),
      hiddenByDefault: width < 1200,
      render: (row) => {
        const p = postureByStation.get(row.station_id);
        if (!p) return "—";
        const foldersCnt = p.folder_audit_count ?? p.audited_folders_count;
        const swCnt = p.unwanted_sw_count ?? p.unwanted_software_count;
        return (
          <span className="sli-ws-inline-wrap sli-ws-mono">
            <span>{formatNumber(foldersCnt)}</span>
            <span className="sli-ws-muted">/</span>
            <span className={swCnt > 0 ? "sli-ws-sym" : undefined} data-tone={swCnt > 0 ? "warning" : undefined}>
              {formatNumber(swCnt)}
            </span>
          </span>
        );
      },
    },
  ];

  const postureCsvText = (key: PostureKey, posture?: FleetPostureRow) => {
    if (!posture) return "";
    const tone = postureGlyphTone(key, posture);
    return t(`workstations.flagship.fleet.posture_state_${tone}`);
  };

  const exportFleetCsv = () => {
    const header = [
      t("workstations.overview.station"),
      t("workstations.overview.domain"),
      t("workstations.overview.os"),
      "IP",
      t("workstations.flagship.threats.col_user"),
      t("reports.v2.ad.computers.v6.columns.last_logon_utc.label"),
      "BitLocker",
      "Defender",
      "Secure Boot",
      t("workstations.flagship.noc.firewall"),
      "AppLocker",
      t("workstations.overview.agent"),
      t("workstations.overview.high_count"),
      t("workstations.flagship.fleet.col_folders_sw"),
    ];
    const lines = [header.map(neutralizeCsvCell).join(";")];
    for (const row of filteredFleetRows) {
      const p = postureByStation.get(row.station_id);
      const os = stationOS(row.operating_system, row.operating_system_version);
      const foldersCnt = p ? p.folder_audit_count ?? p.audited_folders_count : "";
      const swCnt = p ? p.unwanted_sw_count ?? p.unwanted_software_count : "";
      const lastLogon = row.last_logon_utc ? formatDateTime(row.last_logon_utc, timeZone, { withYear: true, seconds: true }) : "";
      lines.push(
        [
          row.display_name ?? row.host_name ?? row.station_id,
          row.domain_name ?? "",
          [os.name, os.version].filter(Boolean).join(" "),
          p?.ip_address ?? "",
          p?.last_user ?? "",
          lastLogon,
          postureCsvText("bitlocker", p),
          postureCsvText("defender", p),
          postureCsvText("secureboot", p),
          postureCsvText("firewall", p),
          postureCsvText("appcontrol", p),
          row.agent_version ?? "",
          row.high_count ?? "",
          p ? `${foldersCnt} / ${swCnt}` : "",
        ]
          .map(neutralizeCsvCell)
          .join(";"),
      );
    }
    const csvContent = `\uFEFF${lines.join("\r\n")}`;
    try {
      if (typeof URL !== "undefined" && typeof URL.createObjectURL === "function") {
        const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = "workstations-fleet.csv";
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(url);
      }
    } catch { /* ignore headless download failures */ }
    notify(t("workstations.flagship.fleet.csv_exported", { count: formatNumber(filteredFleetRows.length) }));
  };

  const page = paging(result?.collections?.paging);
  const invalidateControls = () => queryClient.invalidateQueries({ queryKey: [WORKSTATIONS_KEY, session, "controls"] });
  const refresh = () => {
    const current = filterValues(activeSearch, timeZone);
    const patch = appliedFilters(current, activeSearch, timeZone);
    const next = patchedSearch(activeSearch, { ...patch, cursor: null });
    if (next.toString() === activeSearch.toString()) {
      void query.refetch();
      void controlsQuery.refetch();
    } else {
      update({ ...patch, cursor: null });
    }
  };

  if (stationId && allowed) {
    return (
      <WorkstationWorkspace
        key={`${session}:${stationId}`}
        definition={definition}
        stationId={stationId}
        initialStation={opened?.session === session && opened.station.station_id === stationId ? opened.station : undefined}
        search={activeSearch}
        session={session}
        timeZone={timeZone}
        canInstall={canInstall}
        softwarePagePreference={softwarePagePreference}
        update={update}
        onBack={() => {
          const href = fleetReturnHref(activeSearch);
          window.history.pushState(window.history.state, "", href);
          setSearch(new URL(href, window.location.origin).searchParams);
        }}
      />
    );
  }

  const emptyMessage = !params
    ? "workstations.workspace.invalid_period"
    : activeSearch.get("cursor")
      ? "workstations.workspace.fleet_empty_page"
      : params.has("search") || params.has("domain") || params.has("source_instance_id") || (values.collection && values.collection !== "all")
        ? "workstations.workspace.fleet_empty_filtered"
        : "workstations.workspace.fleet_empty";

  const openFolderModalFor = (targetStationId?: string) => {
    setFolderModalStation(targetStationId ?? controls?.fleet_posture[0]?.station_id);
    setFolderModalOpen(true);
  };

  const openSwModalFor = (categoryId?: string) => {
    setSwModalCategory(categoryId);
    setSwModalOpen(true);
  };

  const resetAllCrossFilters = () => {
    setPostureFilter(null);
    setSignalCatFilter(null);
    setSeverityFilter(null);
    setPrivRiskOnly(false);
    setAgentIssueOnly(false);
    setSwCategoryFilter("all");
  };

  const drawerPosture = drawerState ? postureByStation.get(drawerState.stationId) : undefined;
  const drawerFleetStation = drawerState ? rows.find((r) => r.station_id === drawerState.stationId) : undefined;

  return (
    <div ref={setReport} className="sli-workstations">
      <ReportLayout
        title={t("workstations.overview.title")}
        state={state === "empty" && params && result ? "ok" : state}
        metrics={
          !denied ? (
            <WorkstationNocStrip
              narrow={width < 1200}
              preferenceKey={`sli.workstations.summary:${access?.subject.type}:${access?.subject.id}`}
              controls={controls}
              loading={controlsQuery.isPending}
              period={controlsPeriod}
              postureFilter={postureFilter}
              signalCatFilter={signalCatFilter}
              privRiskOnly={privRiskOnly}
              onTogglePosture={(key) => {
                setPostureFilter((cur) => (cur === key ? null : key));
                setActiveTab("fleet");
              }}
              onToggleSignalCategory={(cat) => {
                setSignalCatFilter((cur) => (cur === cat ? null : cat));
                setThreatMode("signals");
                if (activeTab !== "fleet" && activeTab !== "threats") setActiveTab("threats");
              }}
              onTogglePrivRisk={() => {
                setPrivRiskOnly((cur) => !cur);
                setActiveTab("fleet");
              }}
              onJumpToRemoteSessions={() => {
                setActiveTab("threats");
                setThreatMode("remote");
                setRemoteFilter("all");
              }}
              onJumpToSoftware={() => setActiveTab("software")}
              onJumpToFolders={(sub) => {
                setActiveTab("controls");
                setControlsSubTab(sub);
              }}
            />
          ) : (
            <></>
          )
        }
        periodPicker={!denied ? <div ref={setPeriodTarget} /> : undefined}
        actions={
          !denied ? (
            <button type="button" className="sli-ds-button" disabled={query.isFetching} onClick={refresh}>
              {t("workstations.workspace.refresh")}
            </button>
          ) : null
        }
        filters={
          !denied ? (
            <FilterBar
              periodTarget={periodTarget}
              align="start"
              layout="inline"
              applyInline
              compact
              primaryKeys={["search", "collection", "period"]}
              fields={[
                {
                  key: "search",
                  label: t("workstations.workspace.search"),
                  kind: "text",
                  immediate: true,
                  placeholder: t("workstations.workspace.search_placeholder"),
                },
                {
                  key: "collection",
                  label: t("workstations.overview.collection_status"),
                  kind: "select",
                  options: [
                    { value: "", label: t("filters.any") },
                    { value: "enabled", label: t("workstations.workspace.filter_collection_enabled") },
                    { value: "disabled", label: t("workstations.workspace.filter_collection_disabled") },
                    { value: "unbound", label: t("workstations.workspace.filter_collection_unbound") },
                  ],
                },
                periodField(),
              ]}
              values={fleetValues}
              defaults={{ search: "", collection: "", period: { preset: "7d" } }}
              onApply={apply}
            />
          ) : null
        }
        stateView={
          state === "denied" ? (
            <ReportDenied reportKey={WORKSTATIONS_KEY} />
          ) : state === "partial" || state === "stale" || state === "processing" ? (
            <></>
          ) : state === "empty" || state === "not_collected" ? (
            <p className="sli-workstations__local-state" role="status">
              {t(emptyMessage)}
            </p>
          ) : (
            <StateView
              state={state}
              onRetry={() => (activeSearch.get("cursor") ? update({ cursor: null }) : void query.refetch())}
            />
          )
        }
      >
        {result && !invalid ? (
          <>
            {controls ? (
              <WorkstationTabsBar
                activeTab={activeTab}
                onSelectTab={(tab) => {
                  setExpandedFleetId(null);
                  setActiveTab(tab);
                }}
                fleetCount={filteredFleetRows.length}
                controls={controls}
                postureFilter={postureFilter}
                signalCatFilter={signalCatFilter}
                severityFilter={severityFilter}
                privRiskOnly={privRiskOnly}
                agentIssueOnly={agentIssueOnly}
                swCategoryFilter={swCategoryFilter}
                categories={controls.unwanted_categories}
                onClearPosture={() => setPostureFilter(null)}
                onClearSignalCat={() => setSignalCatFilter(null)}
                onClearSeverity={() => setSeverityFilter(null)}
                onClearPrivRisk={() => setPrivRiskOnly(false)}
                onClearAgentIssue={() => setAgentIssueOnly(false)}
                onClearSwCategory={() => setSwCategoryFilter("all")}
                onResetAll={resetAllCrossFilters}
              />
            ) : (
              <Tabs
                items={(["fleet", "threats", "software", "hwusb", "controls"] as const).map((key) => ({
                  key, label: t(`workstations.flagship.tab.${key}`),
                }))}
                active={activeTab}
                onChange={(key) => {
                  setExpandedFleetId(null);
                  setActiveTab(key as MainTabId);
                }}
              >
                <TabList label={t("workstations.flagship.tabs_aria")} />
                <TabPanel>
                  {controlsQuery.isFetching ? (
                    <StateView state="loading" skeleton="metrics" />
                  ) : (
                    <div className="sli-workstations__local-state" role="alert">
                      {t("workstations.flagship.controls_load_error")}{" "}
                      <Button onClick={() => void controlsQuery.refetch()}>{t("state.retry")}</Button>
                    </div>
                  )}
                </TabPanel>
              </Tabs>
            )}

            {activeTab === "fleet" ? (
              <div ref={list} className="sli-workstations__fleet">
                <DataTable
                  caption={t("workstations.overview.stations")}
                  preferenceKey={WORKSTATIONS_KEY}
                  columns={columns}
                  rows={filteredFleetRows}
                  rowKey={(row) => row.station_id}
                  compact
                  density="compact"
                  sort={{ field: "high_count", direction: "desc" }}
                  onRowClick={(row) => {
                    if (controls || postureByStation.has(row.station_id)) {
                      setDrawerState({ stationId: row.station_id, tab: "overview" });
                    } else {
                      open(row);
                    }
                  }}
                  selectedKey={activeSearch.get("selected_station") ?? drawerState?.stationId ?? null}
                  total={result.filtered_count}
                  pageSize={{ value: size, options: sizes, onChange: selectSize }}
                  emptyContent={<p>{t(emptyMessage)}</p>}
                  toolbar={
                    controls ? (
                      <div className="sli-ws-fleet-toolbar">
                        <div className="sli-ws-pill-group" role="group" aria-label={t("workstations.flagship.threats.col_severity")}>
                          {(
                            [
                              [null, t("workstations.flagship.fleet.sev_all", { count: formatNumber(rows.length) })],
                              ["critical", t("workstations.flagship.fleet.sev_critical")],
                              ["high", t("workstations.flagship.fleet.sev_high")],
                              ["medium", t("workstations.flagship.fleet.sev_medium")],
                            ] as const
                          ).map(([sev, label]) => (
                            <button
                              key={sev ?? "all"}
                              type="button"
                              className="sli-ds-chip"
                              aria-pressed={severityFilter === sev}
                              onClick={() => setSeverityFilter(sev)}
                            >
                              {label}
                            </button>
                          ))}
                          <button
                            type="button"
                            className="sli-ds-chip"
                            aria-pressed={agentIssueOnly}
                            onClick={() => setAgentIssueOnly((cur) => !cur)}
                          >
                            {t("workstations.flagship.fleet.agent_issues")}
                          </button>
                        </div>
                        <Button onClick={exportFleetCsv}>{t("workstations.flagship.fleet.export_csv")}</Button>
                        {canMutate ? (
                          <Button onClick={() => openFolderModalFor()}>{t("workstations.flagship.fleet.add_folder")}</Button>
                        ) : null}
                        <span className="sli-ws-muted sli-ws-text-xs sli-ws-fleet-legend">
                          {t("workstations.flagship.fleet.posture_legend")}
                        </span>
                      </div>
                    ) : undefined
                  }
                  expandedContent={(row) => {
                    const p = postureByStation.get(row.station_id);
                    if (!p || expandedFleetId !== row.station_id) return null;
                    const firewall = firewallDetails(p);
                    const ps = stationRemediationPowerShell(p);
                    const folderTargets = (controls?.folder_audits.targets ?? []).filter(
                      (f) => f.station_key === row.station_id,
                    );
                    return (
                      <div className="sli-ws-inline-expand">
                        <div className="sli-ws-kv-grid">
                          <div className="sli-ws-kv">
                            <span className="sli-ws-kv__label">{t("workstations.flagship.fleet.defender_kv")}</span>
                            <span className="sli-ws-kv__val sli-ws-mono">
                              RTP: {p.defender_flags.real_time_protection_enabled === true ? "ON" : p.defender_flags.real_time_protection_enabled === false ? "OFF" : "—"} · Tamper:{" "}
                              {p.defender_flags.tamper_protected === true ? "ON" : p.defender_flags.tamper_protected === false ? "OFF" : "—"}{" "}
                              {p.defender_engine_version ? `· ${p.defender_engine_version}` : ""}
                            </span>
                          </div>
                          {firewall && (
                            <div className="sli-ws-kv" data-alert={p.fw === "off" || undefined}>
                              <span className="sli-ws-kv__label">{t("workstations.flagship.noc.firewall")}</span>
                              <span className="sli-ws-kv__val">{firewall}</span>
                            </div>
                          )}
                          <div className="sli-ws-kv">
                            <span className="sli-ws-kv__label">{t("workstations.flagship.fleet.bitlocker_kv")}</span>
                            <span className="sli-ws-kv__val sli-ws-mono">
                              {p.bitlocker_volumes.length
                                ? p.bitlocker_volumes.map((v) => `${v.mount || "?"} ${volumeStateLabel(v.bitlocker)}`).join(" · ")
                                : "—"}
                            </span>
                          </div>
                          <div className="sli-ws-kv">
                            <span className="sli-ws-kv__label">
                              {t("workstations.flagship.fleet.folders_kv", {
                                count: formatNumber(folderTargets.length),
                              })}
                            </span>
                            <span className="sli-ws-kv__val sli-ws-mono">
                              {folderTargets.length
                                ? folderTargets.map((f) => f.local_path).join(", ")
                                : t("workstations.flagship.fleet.none_assigned")}
                            </span>
                          </div>
                          <div className="sli-ws-kv">
                            <span className="sli-ws-kv__label">{t("workstations.flagship.fleet.priv_kv")}</span>
                            <span className="sli-ws-kv__val">
                              {p.ad_privileged_user
                                ? `${p.ad_privileged_user.display_name} (${p.ad_privileged_user.groups.join(", ")})`
                                : "—"}
                            </span>
                          </div>
                        </div>
                        <div className="sli-ws-action-box">
                          <code className="sli-ws-action-box__cmd">{ps}</code>
                          <div className="sli-ws-inline-wrap">
                            <Button
                              onClick={() => {
                                void copyTextToClipboard(ps);
                                notify(t("workstations.flagship.fleet.ps_copied"));
                              }}
                            >
                              {t("workstations.flagship.fleet.copy_ps")}
                            </Button>
                            {canMutate ? (
                              <Button onClick={() => openFolderModalFor(row.station_id)}>
                                {t("workstations.flagship.fleet.add_folder")}
                              </Button>
                            ) : null}
                            <Button
                              variant="primary"
                              onClick={() => setDrawerState({ stationId: row.station_id, tab: "overview" })}
                            >
                              {t("workstations.flagship.fleet.open_card")}
                            </Button>
                          </div>
                        </div>
                      </div>
                    );
                  }}
                  pagination={{
                    start: page.start,
                    busy: query.isFetching,
                    onPrevious: page.hasPrevious
                      ? () => update({ cursor: page.previousCursor, selected_station: null })
                      : undefined,
                    onNext:
                      result.has_more && result.next_cursor
                        ? () => update({ cursor: result.next_cursor, selected_station: null })
                        : undefined,
                  }}
                />
              </div>
            ) : !controls ? null : activeTab === "threats" ? (
              <WorkstationThreatsTab
                controls={controls}
                mode={threatMode}
                onModeChange={setThreatMode}
                signalCatFilter={signalCatFilter}
                onSignalCatChange={setSignalCatFilter}
                remoteFilter={remoteFilter}
                onRemoteFilterChange={setRemoteFilter}
                searchQuery={values.search ? String(values.search) : ""}
                onOpenStationDrawer={(id, tab = "threats") => setDrawerState({ stationId: id, tab })}
                onNotify={notify}
              />
            ) : activeTab === "software" ? (
              <WorkstationSoftwareTab
                controls={controls}
                canMutate={canMutate}
                categoryFilter={swCategoryFilter}
                onCategoryFilterChange={setSwCategoryFilter}
                searchQuery={values.search ? String(values.search) : ""}
                onOpenAddRuleModal={openSwModalFor}
                onJumpToCategories={(sub) => {
                  setActiveTab("controls");
                  setControlsSubTab(sub);
                }}
                onOpenStationDrawer={(id, tab = "software") => setDrawerState({ stationId: id, tab })}
                onMutated={invalidateControls}
                onNotify={notify}
              />
            ) : activeTab === "hwusb" ? (
              <WorkstationHwUsbTab
                controls={controls}
                searchQuery={values.search ? String(values.search) : ""}
                onOpenStationDrawer={(id, tab = "hardware") => setDrawerState({ stationId: id, tab })}
              />
            ) : (
              <WorkstationControlsTab
                controls={controls}
                canMutate={canMutate}
                sessionKey={session}
                timeZone={timeZone}
                subTab={controlsSubTab}
                onSubTabChange={setControlsSubTab}
                onOpenFolderModal={openFolderModalFor}
                onOpenRevokeFolderModal={setRevokeTarget}
                onOpenSwRuleModal={openSwModalFor}
                onOpenStationDrawer={(id, tab = "overview") => setDrawerState({ stationId: id, tab })}
                onMutated={invalidateControls}
                onNotify={notify}
              />
            )}
          </>
        ) : null}
      </ReportLayout>

      <StationControlDrawer
        open={Boolean(drawerState)}
        stationId={drawerState?.stationId ?? null}
        activeTab={drawerState?.tab ?? "overview"}
        onTabChange={(tab) => setDrawerState((cur) => (cur ? { ...cur, tab } : null))}
        postureRow={drawerPosture}
        fleetStation={drawerFleetStation}
        controls={controls}
        canMutate={canMutate}
        onClose={() => setDrawerState(null)}
        onOpenFolderModal={openFolderModalFor}
        onOpenRevokeFolderModal={setRevokeTarget}
        onOpenFullWorkspace={openFullStationById}
        onMutated={invalidateControls}
        onNotify={notify}
      />

      <FolderAuditModal
        open={folderModalOpen}
        stations={controls?.fleet_posture ?? []}
        initialStationId={folderModalStation}
        onClose={() => setFolderModalOpen(false)}
        onCreated={async (path) => {
          await invalidateControls();
          setActiveTab("controls");
          setControlsSubTab("folders");
          notify(t("workstations.flagship.modal.folder_created", { path }));
        }}
      />

      <RevokeFolderModal
        target={revokeTarget}
        onClose={() => setRevokeTarget(null)}
        onRevoked={async () => {
          await invalidateControls();
          notify(t("workstations.flagship.modal.folder_revoked"));
        }}
      />

      <SoftwareRuleModal
        open={swModalOpen}
        categories={controls?.unwanted_categories ?? []}
        initialCategoryId={swModalCategory}
        onClose={() => setSwModalOpen(false)}
        onSaved={async (pat) => {
          await invalidateControls();
          notify(t("workstations.flagship.modal.sw_saved", { pattern: pat }));
        }}
      />

      {toastMessage ? (
        <div className="sli-ws-toast" role="status" aria-live="polite">
          {toastMessage}
        </div>
      ) : null}
    </div>
  );
}
