import { AccessRequestContext, AccessRequestStateView } from "./access-request-state";
import { createContext, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, Outlet, useLocation, useRouter } from "@tanstack/react-router";
import { api } from "../api/client";
import { Icon, IconSprite, OverlayProvider, StateView, useOverlays } from "../design-system";
import { t, type MessageKey } from "../i18n";
import { buildNavigation, isActivePath, journalSearchPath, previewModulePath } from "./navigation";
import { AdminRelatedLinks, adminNavigationPath } from "./admin/navigation-pages";
import { THEME_PREFERENCES, setTheme, storedTheme, type ThemePreference } from "./theme";
import { DomainSwitcher } from "./DomainSwitcher";
import { selectedDomain } from "./domain-navigation";
import { adStateSearch, SidebarCountsContext, type SidebarCounts } from "./sidebar-counts";
import { shellIcons } from "./ShellIcons";
import { agentAvailability, agentObservations, newestAgentTime, agentCounts, parseAgentTime } from "./admin/agent-state";
import { useHeaderAgentCollection } from "./admin/status-setup";
import { PageHeaderContext } from "../design-system/PageHeader";
import { HeaderSearch } from "./HeaderSearch";
import { ChangePasswordForm } from "./ChangePasswordForm";
import { PageFooter } from "./PageFooter";
import { diagnosticsQuery, installedReleaseVersion } from "./installed-release";
import { defaultWorkspacePeriod, readWorkspacePeriod, WorkspacePeriodContext, workspacePeriodSearch } from "./workspace-period";

import { DEFAULT_TIME_ZONE, TimeZoneContext } from "../shared/time-zone";
import { formatClockWithOffset, isValidTimeZone } from "../shared/date-time";
import { formatNumber } from "../shared/format";
export { DEFAULT_TIME_ZONE, useTimeZone } from "../shared/time-zone";

const storedTimeZone = () => localStorage.getItem("sli.timeZone") || "host";

type EffectiveAccessState = Awaited<ReturnType<typeof api.v4Access>> | undefined;
const EffectiveAccessContext = createContext<EffectiveAccessState>(undefined);
export const useEffectiveAccess = () => useContext(EffectiveAccessContext);

/*
  Состояние запроса прав отделено от самих прав намеренно.

  Раньше наружу отдавалось только `access.data`, а оно равно `undefined` и пока
  запрос идёт, и когда запрос упал. Каждая страница отчёта проверяет
  `access === undefined` и показывает «Загружаем разрешённые данные…», поэтому
  при отказе сервера прав экран грузился **бесконечно**: пользователь ждал
  данные, которых уже никогда не будет.

  Найдено 02.08.2026 на живой копии, когда отчётные запросы падали по таймауту
  базы: страница GPO висела на строке загрузки, хотя ответ был получен и был
  ошибкой. Это `B9` в чистом виде — состояние обязано быть объяснено.
*/
export type СостояниеПрав = "загружается" | "отказ" | "получены";
const AccessStatusContext = createContext<СостояниеПрав>("загружается");
export const useAccessStatus = () => useContext(AccessStatusContext);


function ShellContent() {
  const [badges, setBadges] = useState<SidebarCounts>({});
  const [collapsed, setCollapsed] = useState(false);
  const [showAgents, setShowAgents] = useState(false);
  const agentsRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!showAgents) return;
    const dismiss = (e: Event) => {
      if (e instanceof KeyboardEvent ? e.key === "Escape" : !agentsRef.current?.contains(e.target as Node)) setShowAgents(false);
    };
    document.addEventListener("pointerdown", dismiss);
    document.addEventListener("keydown", dismiss);
    return () => {
      document.removeEventListener("pointerdown", dismiss);
      document.removeEventListener("keydown", dismiss);
    };
  }, [showAgents]);
  const bootstrap = useQuery({ queryKey: ["bootstrap"], queryFn: api.bootstrap, staleTime: 60_000 });
  const access = useQuery({ queryKey: ["v4", "access", "shell"], queryFn: () => api.v4Access(), staleTime: 60_000, retry: false });
  const catalog = useQuery({ queryKey: ["report-v2", "catalog"], queryFn: api.reportsV2Catalog, staleTime: 30_000, retry: false });
  const queryClient = useQueryClient();
  const location = useLocation();
  const { history } = useRouter();
  const { openModal, toast } = useOverlays();
  const [timeZonePreference, setStoredTimeZone] = useState(storedTimeZone);
  const hostTimeZoneUnresolved = timeZonePreference === "host" && !bootstrap.data;
  const timeZone = timeZonePreference === "host" ? bootstrap.data?.server_time_zone ?? DEFAULT_TIME_ZONE : timeZonePreference;
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const sidebarRef = useRef<HTMLElement | null>(null);
  const mobileMenuButtonRef = useRef<HTMLButtonElement | null>(null);
  const profileMenuRef = useRef<HTMLDivElement | null>(null);
  const profileButtonRef = useRef<HTMLButtonElement | null>(null);
  const previousPathnameRef = useRef(location.pathname);
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);
  const [theme, setThemeState] = useState<ThemePreference>(storedTheme);
  const chooseTheme = (value: ThemePreference) => { setTheme(value); setThemeState(value); };
  const [committedSearch, setCommittedSearch] = useState(location.searchStr);
  useLayoutEffect(() => {
    // Home and report pages initialize their filters from the browser URL.
    history.flush();
    setCommittedSearch(location.searchStr);
  }, [history, location.searchStr]);
  const search = new URLSearchParams(committedSearch);
  const searchParams = new URLSearchParams(location.searchStr);
  const linkedPeriodZone = searchParams.get("period") === "custom" ? searchParams.get("tz") : null;
  const periodZone = linkedPeriodZone && isValidTimeZone(linkedPeriodZone) ? linkedPeriodZone
    : timeZone === "browser" || isValidTimeZone(timeZone) ? timeZone : "UTC";
  const [rememberedPeriod, rememberPeriod] = useState<ReturnType<typeof readWorkspacePeriod>>();
  const eventContext = isActivePath(journalSearchPath, location.pathname)
    && new URLSearchParams(location.searchStr).get("event_context") === "1";
  const routePeriod = eventContext ? undefined : readWorkspacePeriod(location.pathname, location.searchStr, periodZone);
  const period = routePeriod ?? rememberedPeriod
    ?? readWorkspacePeriod("/", sessionStorage.getItem("sli.workspacePeriod") ?? "", periodZone) ?? defaultWorkspacePeriod;
  const periodSearch = new URLSearchParams(workspacePeriodSearch("/", period, periodZone)).toString();
  useEffect(() => {
    if (hostTimeZoneUnresolved) return;
    sessionStorage.setItem("sli.workspacePeriod", periodSearch);
    const remembered = readWorkspacePeriod("/", periodSearch, periodZone);
    if (remembered) rememberPeriod(remembered);
  }, [hostTimeZoneUnresolved, periodSearch, periodZone]);
  const setPeriod = (next: typeof period) => {
    const fields = workspacePeriodSearch(location.pathname, next, periodZone);
    if (!fields) return;
    const params = new URLSearchParams(history.location.search);
    for (const key of ["period", "from", "to", "time_from", "time_to"]) params.delete(key);
    if (eventContext) params.delete("event_context");
    for (const [key, value] of Object.entries(fields)) params.set(key, value);
    history.replace(`${history.location.pathname}?${params}${history.location.hash}`, history.location.state);
  };
  const journalQuery = isActivePath(journalSearchPath, location.pathname) ? search.get("q") : null;
  const logout = useMutation({
    mutationFn: api.logout,
    onSuccess: () => {
      queryClient.clear();
      sessionStorage.clear();
      window.location.assign("/login");
    },
    onError: (error: Error) => toast(t("shell.profile.logoutFailed"), error.message),
  });
  const setTimeZone = (value: string) => { localStorage.setItem("sli.timeZone", value); setStoredTimeZone(value); };
  const capabilities = new Set(access.data?.capabilities ?? bootstrap.data?.capabilities ?? []);
  const canViewDiagnostics = access.data?.platform_owner === true || capabilities.has("operations.view");
  const diagnostics = useQuery({ ...diagnosticsQuery, enabled: canViewDiagnostics });
  const version = (canViewDiagnostics && !diagnostics.isError && installedReleaseVersion(diagnostics.data?.release_metadata))
    || installedReleaseVersion(bootstrap.data?.release_metadata);
  const checkPreviewPlugins = catalog.data?.navigation?.modules_preview === true && capabilities.has("operations.view");
  const plugins = useQuery({ queryKey: ["plugins"], queryFn: api.plugins, enabled: checkPreviewPlugins, staleTime: 5_000, retry: false });
  const session = (access.data?.subject.type ?? bootstrap.data?.principal?.type) === "session";
  const reports = access.data?.reports.filter((report) => report.allowed) ?? [];
  const navigation = useMemo(() => buildNavigation({
    reports: new Set(reports.map((report) => report.report_key)),
    capabilities,
  }, catalog.data?.navigation, checkPreviewPlugins ? plugins.data?.items ?? [] : undefined),
  [access.data, bootstrap.data, catalog.data, checkPreviewPlugins, plugins.data]);
  const adminSections = navigation.filter((section) => section.id === "operations" || section.id === "admin");
  const workSections = navigation.filter((section) => section.id !== "operations" && section.id !== "admin");
  const adminItems = adminSections.flatMap((section) => section.groups.flatMap((group) => group.items));
  const relatedPath = adminNavigationPath(location.pathname);
  const navigationPath = adminItems.some((item) => item.path === location.pathname) ? location.pathname
    : relatedPath === "/admin/status" ? adminItems.find((item) => item.id === "admin-status")?.path ?? relatedPath
    : ["/admin/language-time", "/admin/update", "/admin/activity"].includes(relatedPath) ? "/settings" : relatedPath;
  const inAdminZone = location.pathname.startsWith("/admin/") || adminItems.some((item) => isActivePath(item.path, navigationPath));
  const sidebarSections = inAdminZone ? adminSections : workSections;
  const isHome = location.pathname === "/";
  const homeSidebar = isHome && access.data && !access.isError && badges.search === searchParams.toString()
    && badges.access === access.data ? badges : null;
  const isReport = location.pathname.startsWith("/report/");
  const canViewAgents = Boolean(access.data && (access.data.platform_owner || capabilities.has("access.manage")));
  const agentHealth = useHeaderAgentCollection(access.isError ? undefined : access.data, /^\/admin\/status\/?$/.test(location.pathname));
  const counts = agentCounts(agentHealth);
  const agents = [...agentObservations(agentHealth).values()];
  const latest = newestAgentTime(agents.map(agent => agent.last_seen));
  const checkedAt = agentHealth?.checked_at_utc;
  const checkedMs = parseAgentTime(checkedAt);
  const latestMs = parseAgentTime(latest);
  const minutes = latestMs !== null && checkedMs !== null ? Math.floor((checkedMs - latestMs) / 60000) : null;
  const statusLink = adminItems.find(item => item.id === "admin-status");
  const workspaceAccess = access.data?.capabilities.includes("workspace.view") ? access.data : undefined;
  const domainControl = workspaceAccess && isReport ? (id?: string) => <DomainSwitcher access={workspaceAccess} domain={id}/> : undefined;
  const scopeKey = JSON.stringify([selectedDomain(committedSearch), search.get("scope")]);
  useEffect(() => {
    if (mobileMenuOpen) requestAnimationFrame(() => sidebarRef.current?.querySelector<HTMLElement>('a,button,[tabindex]:not([tabindex="-1"])')?.focus());
  }, [mobileMenuOpen]);
  useEffect(() => {
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && mobileMenuOpen) {
        event.preventDefault();
        setMobileMenuOpen(false);
        requestAnimationFrame(() => mobileMenuButtonRef.current?.focus());
      }
      if (event.key === "Tab" && mobileMenuOpen) {
        const focusable = Array.from(sidebarRef.current?.querySelectorAll<HTMLElement>('a[href],button:not([disabled]),[tabindex]:not([tabindex="-1"])') ?? []);
        if (!focusable.length) return;
        const first = focusable[0]; const last = focusable.at(-1)!;
        if (!sidebarRef.current?.contains(document.activeElement)) { event.preventDefault(); first.focus(); }
        else if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
        else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
      } else if (event.key === "Escape") {
        setProfileMenuOpen(false);
      }
    };
    document.addEventListener("keydown", handleKey);
    return () => document.removeEventListener("keydown", handleKey);
  }, [mobileMenuOpen]);
  useEffect(() => {
    if (!profileMenuOpen) return;
    const closeOnOutsideClick = (event: MouseEvent) => {
      if (!profileMenuRef.current?.contains(event.target as Node)) setProfileMenuOpen(false);
    };
    document.addEventListener("mousedown", closeOnOutsideClick);
    return () => document.removeEventListener("mousedown", closeOnOutsideClick);
  }, [profileMenuOpen]);
  useEffect(() => {
    setMobileMenuOpen(false);
    setProfileMenuOpen(false);
    setShowAgents(false);
    if (previousPathnameRef.current === location.pathname) return;
    previousPathnameRef.current = location.pathname;
    requestAnimationFrame(() => document.querySelector<HTMLElement>("[data-page-heading]")?.focus({ preventScroll: true }));
  }, [location.pathname]);
  let timeZoneState = null;
  if (hostTimeZoneUnresolved) {
    timeZoneState = bootstrap.isError && !access.error
      ? <StateView state="unavailable" message={t("shell.hostTimeZoneUnavailable")} onRetry={() => { void bootstrap.refetch(); }}/>
      : <AccessRequestStateView/>;
  }
  const username = access.data?.subject.username ?? bootstrap.data?.principal?.username ?? t("shell.user.default");
  const initials = username.split(/[ ._-]+/).filter(Boolean).slice(0, 2).map((part) => part[0]?.toUpperCase()).join("") || "?";
  return <WorkspacePeriodContext.Provider value={{ period, setPeriod }}><TimeZoneContext.Provider value={{ timeZone, timeZonePreference, setTimeZone }}><EffectiveAccessContext.Provider value={access.data}><AccessRequestContext.Provider value={{ error: access.error, isFetching: access.isFetching, retry: () => { void access.refetch(); } }}><AccessStatusContext.Provider value={access.isError ? "отказ" : access.data ? "получены" : "загружается"}>
    <a className="sli-ds-skip-link" href="#main">{t("shell.skip")}</a><IconSprite/>
    <div className="sli-ds-shell" data-sli-shell data-home={isHome} data-collapsed={collapsed} data-menu-open={mobileMenuOpen}>
      <aside className="sli-ds-shell__sidebar" aria-label={t("shell.sidebar.aria")} ref={sidebarRef}>
        <nav className="sli-ds-shell__nav" aria-label={t("shell.nav.aria")}>
          {inAdminZone ? <Link to="/" search={workspacePeriodSearch("/", period, periodZone)} className="sli-ds-shell__item" aria-label={t("shell.backToWork")} title={collapsed ? t("shell.backToWork") : undefined} data-route="back-to-work" onClick={() => setMobileMenuOpen(false)}>
            <Icon name="chevron-left"/><span>{t("shell.backToWork")}</span>
          </Link> : null}
          {sidebarSections.map((section) => <section className="sli-ds-shell__section" key={section.id} aria-label={section.title}>
            {section.groups.length !== 1 || section.groups[0].items.length !== 1 || section.groups[0].items[0].label !== section.title
              ? <div className="sli-ds-shell__section-title">{section.title}</div> : null}
            {section.groups.map((group) => <div key={group.id} role="group" aria-label={group.title || section.title}>
              {inAdminZone && group.title ? <div className="sli-ds-shell__group-title">{group.title}</div> : null}
              {group.items.map((item) => {
                const active = isActivePath(item.path, navigationPath);
                const destinationPeriod = eventContext && item.path === journalSearchPath ? defaultWorkspacePeriod : period;
                const sidebarMetric = item.id === "problems" || item.id === "security-events" || item.id === "ad-report" ? item.id : null;
                const metric = sidebarMetric ? homeSidebar?.counts?.[sidebarMetric] : undefined;
                const count = sidebarMetric === "ad-report" && metric === 0 ? undefined : metric;
                const metricLabel = sidebarMetric === "problems" && homeSidebar?.problemSearch?.collapse === "off" ? "problemsExpanded" : sidebarMetric;
                const adState = sidebarMetric === "ad-report" ? homeSidebar?.adFailuresState : undefined;
                const countHint = metricLabel && count !== undefined ? t(adState ? `shell.sidebar.count.ad-report.${adState}`
                  : `shell.sidebar.count.${metricLabel}`, { count: formatNumber(count) }) : undefined;
                const query = workspacePeriodSearch(item.path, destinationPeriod, periodZone);
                const scope = item.id === "problems" ? homeSidebar?.problemSearch
                  : sidebarMetric && count !== undefined && homeSidebar?.reportDomain ? { domain: homeSidebar.reportDomain } : undefined;
                const destination = sidebarMetric === "ad-report" && homeSidebar?.reportDomain
                  ? adStateSearch(homeSidebar.reportDomain, count)
                  : scope ? { ...query, ...(query?.period === "custom" ? { tz: periodZone } : {}), ...scope } : query;
                const descriptionId = `sidebar-count-${item.id}`;
                return <Link key={item.id} to={item.path} search={destination} data-route={item.path.replace(/^\//, "") || "workspace"}
                  title={collapsed ? item.label : undefined} aria-label={item.label} aria-describedby={countHint ? descriptionId : undefined}
                  className="sli-ds-shell__item" data-active={active || undefined} aria-current={active ? "page" : undefined}
                  onClick={() => setMobileMenuOpen(false)}>
                  {shellIcons[item.id] ?? <Icon name={item.icon}/>}<span>{item.label}</span>
                  {countHint && <><span className="sli-ds-nav-item__badge" aria-hidden="true" title={countHint}
                    data-critical={item.id === "ad-report" && count !== 0 || undefined} data-zero={count === 0 || undefined}>{formatNumber(count)}</span>
                    <span id={descriptionId} className="sli-ds-sr-only">{countHint}</span></>}
                </Link>;
              })}
            </div>)}
          </section>)}
          {!inAdminZone && adminItems[0] ? <div className="sli-ds-sidebar-bottom">
            {statusLink && <Link to={statusLink.path} aria-label={statusLink.label} title={collapsed ? statusLink.label : undefined}
              className="sli-ds-shell__item" onClick={() => setMobileMenuOpen(false)}>{shellIcons["admin-status"]}<span>{statusLink.label}</span>
              {canViewDiagnostics && diagnostics.data?.status === "ok" && <span className="sli-ds-dot-ok"/>}
            </Link>}
            <Link aria-label={t("shell.admin")} title={collapsed ? t("shell.admin") : undefined} to={adminItems[0].path} className="sli-ds-shell__item sli-ds-shell__admin" data-route="administration" onClick={() => setMobileMenuOpen(false)}>
              {shellIcons.admin}<span>{t("shell.admin")}</span>
            </Link>
          </div> : null}
        </nav>
      </aside>
      <div className="sli-ds-shell__scrim" aria-hidden="true" onClick={() => { setMobileMenuOpen(false); requestAnimationFrame(() => mobileMenuButtonRef.current?.focus()); }}/>
      <header className="sli-ds-shell__topbar">
        <button className="sli-ds-button sli-ds-shell__menu-button" data-variant="ghost" ref={mobileMenuButtonRef} type="button" aria-label={t("shell.menu.open")} aria-expanded={mobileMenuOpen} onClick={() => setMobileMenuOpen(true)}><Icon name="menu"/></button>
        <div className="sli-ds-brand-slot">
          <Link to="/" aria-label="SLI" search={workspacePeriodSearch("/", period, periodZone)} className="sli-ds-brand-link">
            <span className="sli-ds-brand-mark">{shellIcons.brand}</span>
            <span className="sli-ds-brand-text"><span className="sli-ds-brand-title">SLI</span>
              <span className="sli-ds-brand-sub">{t("shell.brand.caption")}</span></span>
          </Link>
          {!collapsed && <button className="sli-ds-icon-btn" aria-label={t("problems.trend.collapse")} onClick={() => setCollapsed(true)}><Icon name="chevron-left"/></button>}
        </div>
        {collapsed && <button className="sli-ds-icon-btn" data-expand aria-label={t("problems.trend.expand")} onClick={() => setCollapsed(false)}><Icon name="chevron-right"/></button>}
        <HeaderSearch key={location.pathname} currentSearch={committedSearch} journalQuery={journalQuery}
          onHome={isHome} reports={new Set(reports.map((report) => report.report_key))} canSearchObjects={capabilities.has("objects.view") || access.data?.resource_bound_capabilities?.includes("objects.view") === true}
          onNavigate={() => setMobileMenuOpen(false)}/>
        <div className="sli-ds-topbar-cluster">
          {canViewAgents && counts && <div className="sli-ds-agent-pill-wrap" ref={agentsRef}>
            <button className="sli-ds-agent-pill" aria-expanded={showAgents} data-silent={counts.silent ? "true" : undefined}
              aria-label={t("shell.agentsStatus", { current: counts.online, total: counts.total })} onClick={() => setShowAgents(!showAgents)}>
              <span className="sli-ds-dot-ok" data-online={counts.total > 0 && counts.online === counts.total}/>
              <span>{t("shell.adminNav.computers")} <strong>{counts.online}/{counts.total}</strong></span>
              <small>· {minutes == null || minutes < 0 ? "—" : t("problems.trend.minutes", { count: minutes || "<1" })}</small>
            </button>
            {showAgents && <div className="sli-ds-agent-popover">
              <div className="sli-ds-agent-popover__head">{t("problems.trend.agents")}
                <Link to="/agents" onClick={() => setShowAgents(false)}>{t("problems.trend.allAgents")}</Link>
              </div>
              {agents.map(agent => {
                const online = agentAvailability(agent).state === "online";
                return <div className="sli-ds-agent-popover__row" key={agent.id}>
                  <div><strong><span className="sli-ds-dot-ok" data-online={online}/>{agent.name}</strong>
                    <small>{agent.modules.some(m => m.module_id === "sli.windows.ad-dc") && t("problems.trend.controller") + " · "}
                      {agent.agent_version ? t("problems.trend.agent", { version: agent.agent_version }) : "—"}</small></div>
                  <div>{agent.last_seen && Number.isFinite(Date.parse(agent.last_seen)) ? formatClockWithOffset(new Date(agent.last_seen), periodZone, true).time : "—"}
                    <small data-online={online}>{t(online ? "agents.online" : "agents.offline")}</small></div>
                </div>;
              })}
            </div>}
          </div>}
          <button className="sli-ds-icon-btn" aria-label={t("problems.trend.theme")} onClick={() =>
            chooseTheme(theme === "light" || theme === "system" && window.matchMedia("(prefers-color-scheme: light)").matches ? "dark" : "light")}>{shellIcons.theme}</button>
        <div className="sli-ds-shell__profile" ref={profileMenuRef}>
          <button type="button" className="sli-ds-user-pill" aria-label={username} aria-haspopup="menu" aria-expanded={profileMenuOpen} ref={profileButtonRef} onClick={() => setProfileMenuOpen((open) => !open)}>
            <span aria-hidden="true" className="sli-ds-user-avatar">{initials}</span><span className="sli-ds-shell__label-title" title={username}>{username}</span>
          </button>
          {profileMenuOpen ? <div className="sli-ds-shell__menu" role="menu">
            <Link to="/settings" role="menuitem" className="sli-ds-button" data-variant="ghost" onClick={() => setProfileMenuOpen(false)}>{t("shell.adminNav.locale")}</Link>
            {session ? <button type="button" className="sli-ds-button" data-variant="ghost" role="menuitem" onClick={() => {
              profileButtonRef.current?.focus();
              setProfileMenuOpen(false);
              openModal({ title: t("shell.profile.changePassword"), body: <ChangePasswordForm timeZone={timeZone}/>, bodyOwnsForm: true, size: "compact" });
            }}>{t("shell.profile.changePassword")}</button> : null}
            <div className="sli-ds-shell__menu-title" role="presentation">{t("shell.profile.theme.title")}</div>
            {THEME_PREFERENCES.map((value) => <button key={value} type="button" className="sli-ds-button" data-variant="ghost" role="menuitemradio" aria-checked={theme === value} data-theme-option={value} onClick={() => chooseTheme(value)}><span className="sli-ds-shell__menu-mark" aria-hidden="true">{theme === value ? <Icon name="check"/> : null}</span>{t(`shell.profile.theme.${value}` as MessageKey)}</button>)}
            <div className="sli-ds-shell__menu-sep" role="separator"/>
            <button type="button" className="sli-ds-button" data-variant="ghost" role="menuitem" disabled={logout.isPending} onClick={() => logout.mutate()}><Icon name="logout"/>{logout.isPending ? t("shell.profile.loggingOut") : t("shell.profile.logout")}</button>
          </div> : null}
        </div>
        </div>
      </header>
      <main className="sli-ds-shell__main" id="main" tabIndex={-1}>
        <div className="sli-ds-shell__content" key={scopeKey}>
          <PageHeaderContext.Provider value={{ domain: domainControl }}>
            {timeZoneState ?? (location.pathname !== "/admin/plugins/sli.remote-access" && previewModulePath(location.pathname) && (catalog.isError || catalog.data?.navigation?.modules_preview !== true)
              ? <StateView state={catalog.isPending ? "loading" : "unavailable"} message={t("plugins.status.moduleUnavailable")}/> : <SidebarCountsContext.Provider value={setBadges}><Outlet/></SidebarCountsContext.Provider>)}
          </PageHeaderContext.Provider>
          {inAdminZone ? <AdminRelatedLinks pathname={location.pathname} access={{ capabilities, reports: new Set(reports.map((report) => report.report_key)) }}/> : null}
          <PageFooter version={version}/>
        </div>
      </main>
    </div>
  </AccessStatusContext.Provider></AccessRequestContext.Provider></EffectiveAccessContext.Provider></TimeZoneContext.Provider></WorkspacePeriodContext.Provider>;
}

export function AppShell() {
  return <OverlayProvider><ShellContent/></OverlayProvider>;
}

