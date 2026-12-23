// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, createRootRoute, createRoute, createRouter, RouterProvider } from "@tanstack/react-router";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import fixture from "../../../config/navigation_v3.json";
import { localeRuntime, setLocale } from "../i18n";
import { AppShell } from "./App";
import { ScreenError, screenErrorRuntime } from "./ScreenError";
import { domainSearchMiddleware } from "./domain-navigation";
import { navigationBeforeLoad, parseShellSearch, stringifyShellSearch } from "./navigation";

const fetchSpy = vi.fn();

vi.mock("../api/client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api/client")>();
  return {
    ...actual,
    api: {
      ...actual.api,
      bootstrap: vi.fn().mockResolvedValue({ capabilities: [], principal: { type: "session", id: 1, username: "test.operator" } }),
      diagnostics: vi.fn().mockResolvedValue({ status: "ok" }),
      v4Access: vi.fn().mockResolvedValue({
        subject: { username: "test.operator" },
        capabilities: ["problem.view"],
        reports: [{ report_key: "ad.users.v2", allowed: true }],
      }),
      reportsV2Catalog: vi.fn().mockResolvedValue({
        contract_id: "sli.report-catalog.v2",
        items: [],
        navigation: { ...fixture, modules_preview: false },
      }),
      plugins: vi.fn().mockResolvedValue({ items: [], can_manage: false }),
      setupStatus: vi.fn().mockResolvedValue({ sources: [], domains: [], domain_controllers: [] }),
    },
  };
});

function mountWithRouter({
  initialPath = "/",
  shouldThrow = () => false,
  thrownError = new Error("INTERNAL_SECRET_TRACE"),
  shellThrows = false,
  withErrorComponents = true,
}: {
  initialPath?: string;
  shouldThrow?: () => boolean;
  thrownError?: Error;
  shellThrows?: boolean;
  withErrorComponents?: boolean;
} = {}) {
  const rootRoute = createRootRoute({
    component: shellThrows ? () => { throw thrownError; } : AppShell,
    beforeLoad: ({ location }) => navigationBeforeLoad(location),
    search: { middlewares: [domainSearchMiddleware] },
    ...(withErrorComponents ? { errorComponent: ScreenError } : {}),
  });
  const homeRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: "/",
    component: () => <h1 data-page-heading tabIndex={-1}>Главная страница</h1>,
  });
  const reportsRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: "/reports",
    component: () => {
      if (shouldThrow()) throw thrownError;
      return <h1 data-page-heading tabIndex={-1}>Отчёты</h1>;
    },
  });
  const router = createRouter({
    routeTree: rootRoute.addChildren([homeRoute, reportsRoute]),
    history: createMemoryHistory({ initialEntries: [initialPath] }),
    parseSearch: parseShellSearch,
    stringifySearch: stringifyShellSearch,
    ...(withErrorComponents ? { defaultErrorComponent: ScreenError } : {}),
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(<QueryClientProvider client={client}><RouterProvider router={router}/></QueryClientProvider>);
  return { router, client, ...view };
}

beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  vi.spyOn(window, "scrollTo").mockImplementation(() => undefined);
  vi.stubGlobal("fetch", fetchSpy);
  fetchSpy.mockClear();
  setLocale("ru");
});

afterEach(() => {
  cleanup();
  setLocale("ru");
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("ScreenError", () => {
  it.each([
    ["ru", "Экран не открылся", "Обновить страницу"],
    ["en", "This screen did not open", "Reload page"],
  ] as const)("keeps the menu, shows neutral %s copy, focuses the single button, logs once and sends no requests", async (locale, title, reloadLabel) => {
    setLocale(locale);
    const consoleSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const reloadSpy = vi.spyOn(screenErrorRuntime, "reload").mockImplementation(() => undefined);
    let broken = true;
    const err = new Error("INTERNAL_SECRET_TRACE");

    const { router } = mountWithRouter({ initialPath: "/", shouldThrow: () => broken, thrownError: err });
    await waitFor(() => expect(screen.getByRole("heading", { name: "Главная страница" })).toBeTruthy());

    await act(async () => {
      await router.navigate({ to: "/reports" });
    });

    const alert = await screen.findByRole("alert");
    expect(alert.classList.contains("sli-ds-state")).toBe(true);
    expect(alert.hasAttribute("data-tone")).toBe(false);
    expect(alert.textContent).toBe(`${title}${reloadLabel}`);
    expect(document.body.textContent).not.toContain("Something went wrong");
    expect(document.body.textContent).not.toContain("INTERNAL_SECRET_TRACE");

    const buttons = within(alert).getAllByRole("button");
    expect(buttons).toHaveLength(1);
    expect(buttons[0].textContent).toBe(reloadLabel);

    // Wait past AppShell's requestAnimationFrame focus effect (App.tsx:207).
    await act(async () => {
      await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    });
    expect(document.activeElement).toBe(buttons[0]);

    // Sidebar/menu remains mounted.
    expect(screen.getByRole("navigation")).toBeTruthy();

    expect(consoleSpy).toHaveBeenCalledWith(err);
    expect(fetchSpy).not.toHaveBeenCalled();

    fireEvent.click(buttons[0]);
    expect(reloadSpy).toHaveBeenCalledOnce();

    // Navigating to another menu item clears the error; returning retries cleanly once fixed.
    await act(async () => {
      await router.navigate({ to: "/" });
    });
    expect(await screen.findByRole("heading", { name: "Главная страница" })).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();

    broken = false;
    await act(async () => {
      await router.navigate({ to: "/reports" });
    });
    expect(await screen.findByRole("heading", { name: "Отчёты" })).toBeTruthy();
  });

  it("renders standalone at the root route when AppShell itself throws", async () => {
    const consoleSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const err = new Error("SHELL_BOOM");

    mountWithRouter({ initialPath: "/", shellThrows: true, thrownError: err });

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("Экран не открылсяОбновить страницу");
    expect(screen.queryByRole("navigation")).toBeNull();
    expect(document.body.textContent).not.toContain("SHELL_BOOM");
    expect(document.body.textContent).not.toContain("Something went wrong");
    expect(consoleSpy).toHaveBeenCalledWith(err);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("works directly without AppShell contexts", () => {
    const consoleSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const err = new Error("DIRECT_BOOM");
    render(<ScreenError error={err}/>);
    const alert = screen.getByRole("alert");
    expect(alert.textContent).toBe("Экран не открылсяОбновить страницу");
    expect(within(alert).getAllByRole("button")).toHaveLength(1);
    expect(document.activeElement).toBe(within(alert).getByRole("button"));
    expect(consoleSpy).toHaveBeenCalledWith(err);
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
