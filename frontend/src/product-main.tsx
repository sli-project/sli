import React from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { shouldRetryQuery } from "./api/retry-policy";
import { createRootRoute, createRoute, createRouter, lazyRouteComponent, redirect, RouterProvider, useLocation } from "@tanstack/react-router";
import { AppShell } from "./app/App";
import { ScreenError } from "./app/ScreenError";
import { domainSearchMiddleware } from "./app/domain-navigation";
import { navigationBeforeLoad, objectSearchPath, parseShellSearch, stringifyShellSearch } from "./app/navigation";
import { ReportWorkspacePage } from "./app/report-workspace";
import { WorkstationsPage } from "./plugins/workstations/route";
import { ScenariosPage } from "./app/scenarios";
import { EventCardPage } from "./app/event-card";
import { ObjectsPage } from "./app/objects";
import { OperationsPage } from "./app/admin/operations";
import { SourceDetailPage } from "./app/admin/source";

import { AD_STATE_LEGACY_ROUTE } from "./app/report-labels";
import { ReportsCatalogPage } from "./app/reports-catalog";
import { ReportViewerPage } from "./app/report-viewer";
import { ReportRenderer } from "./app/report-v2/ReportRenderer";
import { ActionJournalPage } from "./app/admin/action-journal";
import { AccessCenterPage, AccessRequestsPage, AccessUserPage } from "./app/admin/access";
import { AgentsPage } from "./app/admin/agents";
import { AdminPage } from "./app/admin/admin";
import { ProjectReadinessPage } from "./app/admin/readiness";
import { ReportStudioPage } from "./app/admin/report-studio";
import { SettingsPage } from "./app/admin/settings";
import { adSettingsHref } from "./app/admin/ad-settings-link";
import { AccountRegistriesPage } from "./app/admin/decoys";
import { AdAccountsPage } from "./app/admin/ad-accounts";
import { NotificationsPage } from "./app/admin/notifications";
import { createAdminPlaceholderRoutes } from "./app/admin/navigation-pages";
import { PluginsRoute } from "./app/admin/plugins";
import { SetupPage } from "./app/admin/setup";
import { InvestigationCasePage } from "./app/case-page";
import { EntityCardPage, objectRouteRedirect } from "./app/entity-card";
import { InstalledPluginPage } from "./plugins/routes";
import { legacyLogonsHref, legacySecurityEventsHref } from "./app/report-v2/legacy";
import { cancelQueriesWhileAway } from "./app/page-restore";
import { InvestigationsRoutePage } from "./app/investigation-route";
import "./design-system/tokens.css";
import "./design-system/ds.css";
import "./design-system/flagship.css";

const rootRoute = createRootRoute({ component: AppShell, errorComponent: ScreenError, beforeLoad: ({ location }) => navigationBeforeLoad(location), search: { middlewares: [domainSearchMiddleware] } });
// Retired report generations keep their URLs as redirects to the successor report.
const retiredRedirect = (path: string, to: string) => createRoute({ getParentRoute: () => rootRoute, path, beforeLoad: () => { throw redirect({ to }); } });
function ReportV2RoutePage() {
  const { reportKey } = reportV2.useParams();
  const search: Record<string, unknown> = reportV2.useSearch();
  if (reportKey === "events.journal") {
    return <ReportWorkspacePage key={reportKey} reportKey={reportKey} journalSearch={stringifyShellSearch(search)}/>;
  }
  return <ReportWorkspacePage key={reportKey} reportKey={reportKey}/>;
}
function PluginRoutePage() { const { pluginId, _splat } = pluginUi.useParams(); return <InstalledPluginPage pluginId={pluginId} route={`/extensions/${pluginId}/${_splat ?? ""}`}/>; }
function ProblemsStartPage() {
  const { searchStr } = useLocation();
  return <ReportRenderer reportKey="security.problems" initialSearch={searchStr} startScreen/>;
}
const overview = createRoute({ getParentRoute: () => rootRoute, path: "/", component: ProblemsStartPage });
const legacyOverview = createRoute({ getParentRoute: () => rootRoute, path: "/security-overview" });
const events = retiredRedirect("/events", "/report/events.journal");
const eventDetail = createRoute({ getParentRoute: () => rootRoute, path: "/events/$eventId", component: EventCardPage });
const investigations = createRoute({ getParentRoute: () => rootRoute, path: "/investigations", component: InvestigationsRoutePage });
const cases = retiredRedirect("/cases", "/investigations");
const investigationCase = createRoute({ getParentRoute: () => rootRoute, path: "/investigations/$investigationId", component: InvestigationCasePage });
const scenarios = createRoute({ getParentRoute: () => rootRoute, path: "/scenarios", component: ScenariosPage });
const entities = createRoute({ getParentRoute: () => rootRoute, path: "/entities", beforeLoad: ({ location }) => navigationBeforeLoad(location) });
const entityDetail = createRoute({ getParentRoute: () => rootRoute, path: "/entities/$entityId", component: EntityCardPage });
const reports = createRoute({ getParentRoute: () => rootRoute, path: "/reports", component: ReportsCatalogPage });
const workstations = createRoute({ getParentRoute: () => rootRoute, path: "/workstations", component: WorkstationsPage });
const adReportLegacy = retiredRedirect(AD_STATE_LEGACY_ROUTE, "/report/ad.infrastructure");
const reportData = createRoute({ getParentRoute: () => rootRoute, path: "/reports/$reportKey", component: ReportViewerPage });
const problems = createRoute({ getParentRoute: () => rootRoute, path: "/problems" });
const adReport = retiredRedirect("/ad-report", "/report/ad.infrastructure");
const usersReport = retiredRedirect("/users-report", "/report/ad.users.v2");
const usersV2Report = retiredRedirect("/users-v2-report", "/report/ad.users.v2");
const computersReport = retiredRedirect("/computers-report", "/report/ad.computers.v6");
const computersV5Report = retiredRedirect("/computers-v5-report", "/report/ad.computers.v6");
const computersV6Report = retiredRedirect("/computers-v6-report", "/report/ad.computers.v6");
const whatWhereWhenReport = createRoute({ getParentRoute: () => rootRoute, path: "/what-where-when-report", beforeLoad: ({ location }) => { throw redirect({ href: legacyLogonsHref(location.searchStr) }); } });
const gpoReport = retiredRedirect("/gpo-report", "/report/ad.gpo.v2");
const gpoV2Report = retiredRedirect("/gpo-v2-report", "/report/ad.gpo.v2");
const privilegedReport = retiredRedirect("/privileged-report", "/reports");
const vpnReport = createRoute({ getParentRoute: () => rootRoute, path: "/vpn-report", beforeLoad: ({ location }) => navigationBeforeLoad(location) });
const vpnConnections = createRoute({ getParentRoute: () => rootRoute, path: "/vpn-connections", beforeLoad: ({ location }) => navigationBeforeLoad(location) });
const reportV2 = createRoute({ getParentRoute: () => rootRoute, path: "/report/$reportKey", beforeLoad: ({ location }) => navigationBeforeLoad(location), component: ReportV2RoutePage });
const pluginUi = createRoute({ getParentRoute: () => rootRoute, path: "/extensions/$pluginId/$", component: PluginRoutePage });
const securityEventsReport = createRoute({ getParentRoute: () => rootRoute, path: "/security-events-report", beforeLoad: ({ location }) => { throw redirect({ href: legacySecurityEventsHref(location.searchStr) }); } });
const search = createRoute({ getParentRoute: () => rootRoute, path: objectSearchPath, component: ObjectsPage });
const objects = createRoute({ getParentRoute: () => rootRoute, path: "/objects", beforeLoad: ({ location }) => navigationBeforeLoad(location) });
const objectDetail = createRoute({ getParentRoute: () => rootRoute, path: "/objects/$objectType/$objectId", beforeLoad: ({ params, location }) => { throw redirect(objectRouteRedirect(params.objectId, location.search as Record<string, unknown>)); } });
const actionJournal = createRoute({ getParentRoute: () => rootRoute, path: "/action-journal", component: ActionJournalPage });
const access = createRoute({ getParentRoute: () => rootRoute, path: "/access", component: AccessCenterPage });
const accessCenter = createRoute({ getParentRoute: () => rootRoute, path: "/access-center", beforeLoad: ({ location }) => navigationBeforeLoad(location) });
const accessUser = createRoute({ getParentRoute: () => rootRoute, path: "/access-user", component: AccessUserPage });
const accessRequests = createRoute({ getParentRoute: () => rootRoute, path: "/access-requests", component: AccessRequestsPage });
const reportStudio = createRoute({ getParentRoute: () => rootRoute, path: "/report-studio", component: ReportStudioPage });
const reportManagement = retiredRedirect("/report-management", "/report-studio");
const reportEditor = retiredRedirect("/report-editor", "/report-studio");
const reportBuilder = retiredRedirect("/report-builder", "/report-studio");
const operations = createRoute({ getParentRoute: () => rootRoute, path: "/operations", component: OperationsPage });
const sourceDetail = createRoute({ getParentRoute: () => rootRoute, path: "/operations/sources/$hostname", component: SourceDetailPage });
const projectReadiness = createRoute({ getParentRoute: () => rootRoute, path: "/project-readiness", component: ProjectReadinessPage });
const settings = createRoute({ getParentRoute: () => rootRoute, path: "/settings", component: SettingsPage });
const platformSettings = createRoute({ getParentRoute: () => rootRoute, path: "/platform-settings", beforeLoad: ({ location }) => {
  if (location.hash === "decoys") throw redirect({ to: "/admin/registries", search: location.search, hash: "decoys", replace: true });
  throw redirect({ href: adSettingsHref(), replace: true });
} });
const accountRegistries = createRoute({ getParentRoute: () => rootRoute, path: "/admin/registries", component: AccountRegistriesPage });
const adAccounts = createRoute({ getParentRoute: () => rootRoute, path: "/ad-accounts", component: AdAccountsPage });
const notifications = createRoute({ getParentRoute: () => rootRoute, path: "/notifications", component: NotificationsPage });
const plugins = createRoute({ getParentRoute: () => rootRoute, path: "/plugins", component: PluginsRoute });
const setup = createRoute({ getParentRoute: () => rootRoute, path: "/setup", component: SetupPage });
const agents = createRoute({ getParentRoute: () => rootRoute, path: "/agents", component: AgentsPage });
const agentCard = createRoute({ getParentRoute: () => agents, path: "$agentId" });
const admin = createRoute({ getParentRoute: () => rootRoute, path: "/admin", component: AdminPage });
const uiKit = createRoute({ getParentRoute: () => rootRoute, path: "/ui-kit", component: lazyRouteComponent(() => import("./app/UiKitPage"), "UiKitPage") });
const router = createRouter({ defaultErrorComponent: ScreenError, routeTree: rootRoute.addChildren([overview, legacyOverview, reports, workstations, adReportLegacy, reportData, problems, adReport, usersReport, usersV2Report, computersReport, computersV5Report, computersV6Report, whatWhereWhenReport, gpoReport, gpoV2Report, privilegedReport, vpnReport, vpnConnections, securityEventsReport, reportV2, pluginUi, search, objects, objectDetail, actionJournal, access, accessCenter, accessUser, accessRequests, reportStudio, reportManagement, reportEditor, reportBuilder, events, eventDetail, investigations, cases, investigationCase, scenarios, entities, entityDetail, operations, sourceDetail, projectReadiness, settings, platformSettings, accountRegistries, adAccounts, notifications, plugins, setup, agents.addChildren([agentCard]), admin, ...createAdminPlaceholderRoutes(rootRoute), uiKit]), basepath: "/app", parseSearch: parseShellSearch, stringifySearch: stringifyShellSearch });
declare module "@tanstack/react-router" { interface Register { router: typeof router } }
const queryClient = new QueryClient({ defaultOptions: { queries: { retry: shouldRetryQuery } } });
cancelQueriesWhileAway(queryClient);
createRoot(document.getElementById("root")!).render(<React.StrictMode><QueryClientProvider client={queryClient}><RouterProvider router={router} /></QueryClientProvider></React.StrictMode>);
