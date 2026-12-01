/** @vitest-environment jsdom */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { userEvent } from "@testing-library/user-event";
import type { HomePeriod } from "../api/home-period";
import { localeRuntime, setLocale, t } from "../i18n";
import { formatDateTime } from "../shared/date-time";
import { HomePage } from "./home";

vi.mock("./App", () => ({
  useTimeZone: () => ({ timeZone: "UTC" }),
  useEffectiveAccess: () => undefined,
  useAccessStatus: () => "получены",
}));
const route = vi.hoisted(() => ({ searchStr: "?domain=7", navigate: vi.fn() }));
vi.mock("@tanstack/react-router", () => ({ useLocation: () => route, useNavigate: () => route.navigate }));
const example = {
  domains: [{ id: 7, name: "example.test" }, { id: 8, name: "second.example.test" }],
  domain_id: 7, from: "2026-11-21T02:00:00Z", to: "2026-11-22T02:00:00Z", updated_at: "2026-11-22T02:00:05Z",
  active_operator_count: 2,
  since_previous_login: { from: "2026-11-19T02:00:00Z", to: "2026-11-22T02:00:05Z",
    new_count: 3, closed_count: 2, new_href: "/app/report/security.problems?domain=7&created_from=2026-11-19T02:00:00Z&created_to=2026-11-22T02:00:05Z",
    closed_href: "/app/report/security.problems?domain=7&queue_view=resolved&closed_from=2026-11-19T02:00:00Z&closed_to=2026-11-22T02:00:05Z" },
  problems: {
    open_count: 131, unassigned_count: 85, in_work_count: 46, page: null, href: "/app/report/security.problems?domain=7",
    items: [{
      id: 12, name: "DC01", fact: "Security log cleared on DC01", severity: "high", at: "2026-11-22T01:15:00Z",
      status: "active", assignee: "analyst-example", assignee_state: "assigned", occurrence_count: 3,
      source: null, href: "/app/report/security.problems?domain=7&id=12", object_href: "/app/entities/3",
      observations: [{ at: "2026-11-22T01:15:00Z", event_id: 1102, source: "DC01.example.test", href: "/app/events/37" }],
    }],
  },
  weak_spots: {
    failed: [],
    items: [
      { id: "ad:dns:1", name: "DC01.example.test", label: "DNS", expected: "Passed", actual: "Failed", at: "2026-11-22T02:00:00Z",
        report: "ad.infrastructure", href: "/app/report/ad.infrastructure?domain=7&qualification=failed&row_id=1%3Adns" },
      { id: "ad:dns:2", name: "DC02.example.test", label: "DNS", expected: "Passed", actual: "Failed", at: "2026-11-22T02:00:00Z",
        report: "ad.infrastructure", href: "/app/report/ad.infrastructure?domain=7&qualification=failed&row_id=2%3Adns" },
    ],
  },
  changes: {
    href: "/app/report/security.events.chains?domain=7",
    items: [{ at: "2026-11-22T01:25:00Z", name: "service-example", event_id: 4720, initiator: "admin-example", value: null, href: "/app/events/38" },
      { at: "2026-11-22T08:45:00Z", before_at: "2026-11-22T08:00:00Z", kind: "password", field: "password_min_length", name: "Password Policy", before: "14", after: "16" }],
  },
} satisfies HomePeriod;

beforeEach(() => {
  sessionStorage.clear();
  route.searchStr = "?domain=7";
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("en");
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

function show(respond: (url: string) => HomePeriod | Response | Promise<HomePeriod> = () => example) {
  const request = vi.fn(async (url: string) => {
    const result = await respond(url);
    return result instanceof Response ? result : Response.json(result);
  });
  vi.stubGlobal("fetch", request);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><HomePage/></QueryClientProvider>);
  return request;
}

it("shows the open queue, observation links and only failed checks", async () => {
  const request = show();
  const problems = await screen.findByRole("table", { name: t("home.problems") });
  expect(screen.getByRole("button", { name: "Open 131" })).toBeTruthy();
  expect(within(problems).getByText("High").textContent).toContain("◆");
  expect(within(problems).getByText("analyst-example")).toBeTruthy();
  expect(within(problems).getByText(formatDateTime(example.problems.items[0].at, "UTC", { withYear: false, seconds: true }))).toBeTruthy();
  expect(within(problems).getByRole("link", { name: example.problems.items[0].fact }).getAttribute("href")).toContain("id=12");
  fireEvent.keyDown(within(problems).getByText(example.problems.items[0].fact).closest("tr")!, { key: "Enter" });
  const observations = within(problems).getByRole("table", { name: t("home.observations") });
  expect(within(observations).getByRole("link").getAttribute("href")).toBe("/app/events/37");
  const weaknesses = screen.getByRole("table", { name: t("home.weakSpots") });
  for (const check of example.weak_spots.items) {
    const object = within(weaknesses).getByRole("link", { name: check.name });
    const row = object.closest("tr")!;
    expect(within(row).getByText(check.label)).toBeTruthy();
    expect(within(row).getByText(check.actual)).toBeTruthy();
    expect(object.getAttribute("href")).toBe(check.href);
  }
  const changes = screen.getByRole("table", { name: t("home.changes") });
  expect(within(changes).getByText(/Account created/)).toBeTruthy();
  expect(within(changes).getByText("admin-example")).toBeTruthy();
  expect(within(changes).getByText(/14 → 16/)).toBeTruthy();
  expect(within(changes).getByText(/8:00 AM.*8:45 AM/)).toBeTruthy();
  expect(screen.getByRole("link", { name: t("home.domainChanges") }).getAttribute("href"))
    .toContain("security.events.chains");
  expect(screen.queryByRole("figure")).toBeNull();
  expect(request).toHaveBeenCalledTimes(1);
});

it("does not expand a problem that has no observed events", async () => {
  const quiet = { ...example.problems.items[0], id: 13, fact: "Kerberos pre-authentication disabled", observations: [] };
  show(() => ({ ...example, problems: { ...example.problems, items: [quiet] } }));
  const problems = await screen.findByRole("table", { name: t("home.problems") });
  const row = within(problems).getByText(quiet.fact).closest("tr")!;
  expect(row.getAttribute("aria-expanded")).toBeNull();
  expect(row.getAttribute("tabindex")).toBeNull();
  fireEvent.click(row);
  expect(within(problems).queryByRole("link", { name: t("home.openProblem") })).toBeNull();
});

it("shows the password problem totals alongside the event sample size", async () => {
  const finding = {
    ...example.problems.items[0], name: "Accounts: 18", fact: "Password guessing",
    first_at: "2026-11-21T23:20:00Z",
    occurrence_count: 2002,
    repeats_href: "/app/report/security.problems?domain=7&fold=false&cohort=example",
    attack: { addresses: ["192.0.2.28", "198.51.100.30"], address_count: 2, event_count: 2002, successful_sign_in_count: 0 },
    observations_are_sample: true,
  };
  show(() => ({ ...example, problems: { ...example.problems, items: [finding] } }));

  const accounts = await screen.findByRole("link", { name: "Accounts: 18" });
  const row = accounts.closest("tr")!;
  const fact = within(row).getAllByRole("cell")[2];
  expect(fact.textContent).toContain("192.0.2.28, 198.51.100.30 · Addresses: 2 · Attempts: 2,002");
  expect(fact.textContent).toContain("Successful sign-ins: no");
  expect(fact.textContent?.match(/2,?002/g)).toHaveLength(1);
  expect(within(fact).getByRole("link", { name: "Attempts: 2,002" }).getAttribute("href")).toBe(finding.repeats_href);
  expect(within(row).getAllByRole("cell")[3].textContent).toBe(
    formatDateTime(finding.at, "UTC", { withYear: false, seconds: true }),
  );
  fireEvent.keyDown(row, { key: "Enter" });
  expect(screen.getByRole("table", { name: "Event sample (1)" })).toBeTruthy();
});

it.each([true, undefined])("omits unknown password facts with successful sign-in %s", async successfulSignIn => {
  const finding = {
    ...example.problems.items[0], fact: "Password guessing",
    attack: { successful_sign_in: successfulSignIn },
  };
  show(() => ({ ...example, problems: { ...example.problems, items: [finding] } }));
  const title = await screen.findByRole("link", { name: finding.fact });
  const fact = title.closest("td")!;
  expect(fact.textContent).toBe(successfulSignIn ? "Password guessing · Successful sign-ins: yes" : "Password guessing");
});

it("shows the selected period only once while choosing another period", async () => {
  const request = show();
  await screen.findByRole("table", { name: t("home.problems") });
  await userEvent.click(screen.getByLabelText("Period · 24 hours"));
  await userEvent.click(screen.getByRole("radio", { name: "7 days" }));
  await waitFor(() => expect(request.mock.calls.some(([url]) => url.includes("period=7d"))).toBe(true));
});

it("renders the full requested page of 100 problems with the oldest critical one still first", async () => {
  route.searchStr = "?domain=7&limit=100";
  const request = show(() => ({ ...example, problems: { ...example.problems, items: Array.from({ length: 100 }, (_, index) => ({
    ...example.problems.items[0], id: index + 1, fact: `Finding ${index + 1}`, severity: index === 0 ? "critical" : "high",
    at: index === 0 ? "2026-11-01T00:00:00Z" : "2026-11-22T01:15:00Z",
  })) } }));
  const problems = await screen.findByRole("table", { name: t("home.problems") });
  expect(within(problems).getAllByRole("row")).toHaveLength(101);
  expect(within(problems).getAllByRole("row")[1].textContent).toContain("Critical");
  expect(request.mock.calls[0][0]).toContain("limit=100");
  expect(screen.getByRole("link", { name: t("home.openQueue") }).getAttribute("href")).toBe(example.problems.href);
});

it("updates the previous window without losing the current open queue", async () => {
  const request = show((url) => url.includes("period=custom") ? {
    ...example, from: "2026-11-20T02:00:00Z", to: example.from, changes: { ...example.changes, items: [] },
  } : example);
  await screen.findByText("admin-example");
  fireEvent.click(screen.getByRole("button", { name: t("home.period.previous") }));
  expect(await screen.findByRole("table", { name: t("home.problems") })).toBeTruthy();
  expect(screen.queryByRole("table", { name: t("home.changes") })).toBeNull();
  const query = new URL(request.mock.calls[1][0], "http://localhost").searchParams;
  expect(query.get("from")).toBe("2026-11-20T02:00:00.000Z");
  expect(query.get("to")).toBe("2026-11-21T02:00:00.000Z");
});

it("omits Weak spots when every check passed", async () => {
  show(() => ({ ...example, weak_spots: { ...example.weak_spots, items: [] } }));
  await screen.findByRole("table", { name: t("home.problems") });
  expect(screen.queryByRole("heading", { name: t("home.weakSpots") })).toBeNull();
});

it("omits the changes panel when the selected period has no changes", async () => {
  show(() => ({ ...example, changes: { ...example.changes, items: [] } }));
  await screen.findByRole("table", { name: t("home.problems") });
  expect(screen.queryByRole("heading", { name: t("home.changes") })).toBeNull();
  expect(screen.queryByRole("link", { name: t("home.domainChanges") })).toBeNull();
});

it("paints the queue while checks and changes are still being read", async () => {
  let finishContext!: (value: HomePeriod) => void;
  const pendingContext = new Promise<HomePeriod>((resolve) => { finishContext = resolve; });
  const request = show((url) => url.includes("section=context") ? pendingContext
    : { ...example, section: "queue", changes: null, weak_spots: null });
  await screen.findByRole("link", { name: example.problems.items[0].fact });
  expect(screen.queryByRole("table", { name: t("home.changes") })).toBeNull();
  await waitFor(() => expect(request.mock.lastCall?.[0]).toContain("section=context"));
  const bounds = new URL(request.mock.lastCall![0], "http://localhost").searchParams;
  expect(bounds.get("from")).toBe(example.from);
  expect(bounds.get("to")).toBe(example.to);
  finishContext({ ...example, section: "context" });
  await screen.findByRole("table", { name: t("home.changes") });
});

it("hides assignment controls for a single operator with a saved unassigned filter", async () => {
  sessionStorage.setItem("sli.home.queue:7", JSON.stringify({ filter: "unassigned", limit: 25, page: 2 }));
  show(() => ({ ...example, active_operator_count: 1 }));
  const problems = await screen.findByRole("table", { name: t("home.problems") });
  expect(screen.getByRole("button", { name: "Open 131" })).toBeTruthy();
  expect(within(problems).queryByRole("columnheader", { name: t("home.assignee") })).toBeNull();
  expect(within(problems).queryByText("analyst-example")).toBeNull();
});

it("shows the sign-in delta and links new problems to the server's time bounds", async () => {
  show();
  const link = await screen.findByRole("link", { name: "+3 new problems" });
  expect(link.getAttribute("href")).toBe(example.since_previous_login.new_href);
  expect(screen.getByRole("link", { name: "−2 closed" }).getAttribute("href")).toBe(example.since_previous_login.closed_href);
  expect(link.closest("header")?.textContent).toContain("Since previous sign-in: +3 new problems · −2 closed");
});

it("omits the sign-in delta when there is no previous sign-in", async () => {
  show(() => ({ ...example, since_previous_login: null }));
  await screen.findByRole("table", { name: t("home.problems") });
  expect(screen.queryByText(/Since previous sign-in/)).toBeNull();
});

it.each(["problems", "weak_spots", "changes"] as const)("retries the failed %s block while leaving the others visible", async (block) => {
  const name = block === "weak_spots" ? "weakSpots" : block;
  let response: HomePeriod = { ...example, [block]: null };
  const request = show(() => response);
  expect((await screen.findByRole("alert")).textContent).toContain(t(`home.loadFailed.${name}`));
  for (const other of ["problems", "weakSpots", "changes"] as const) {
    if (other !== name) screen.getByRole("table", { name: t(`home.${other}`) });
  }
  response = example;
  fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
  await screen.findByRole("table", { name: t(`home.${name}`) });
  expect(screen.queryByRole("alert")).toBeNull();
  expect(request).toHaveBeenCalledTimes(2);
});

it("recovers when the summary request fails before any block has loaded", async () => {
  let response: HomePeriod | Response = new Response(null, { status: 503 });
  show(() => response);
  expect((await screen.findByRole("alert")).textContent).toContain(t("home.loadFailed"));
  response = example;
  fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
  await screen.findByRole("table", { name: t("home.problems") });
});
