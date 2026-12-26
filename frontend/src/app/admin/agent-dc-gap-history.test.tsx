// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiResponseError, type AgentDcGapHistoryPage } from "../../api/client";
import { localeRuntime, setLocale, t } from "../../i18n";
import { AgentDcGapHistory } from "./agent-dc-gap-history";

const empty: AgentDcGapHistoryPage = {
  days: 7, from_utc: "2026-12-19T08:00:00Z", to_utc: "2026-12-26T08:00:00Z",
  supported: true, has_more: false, next_cursor: null, items: [],
};
const thirty: AgentDcGapHistoryPage = { ...empty, days: 30, from_utc: "2026-11-26T08:00:00Z" };
const packet = {
  packet_id: "00000000-0000-4000-8000-000000000011", channel: "Microsoft-Windows-PowerShell/Operational",
  observed_at_utc: null, received_at_utc: "2026-12-25T16:05:00Z", oversized_records: 1,
  read_error: true, transport_gap: true, bookmark_recovered: false, channel_reset: false,
};
const more = { ...empty, has_more: true, next_cursor: packet.received_at_utc + "|" + packet.packet_id };

const fixed = { ...empty, from_utc: "2026-12-19T02:52:10.123456Z", to_utc: "2026-12-26T02:52:10.123456Z" };
const first = { ...fixed, items: [packet], has_more: true, next_cursor: "C1" };
const malformed = { ...fixed, has_more: true, next_cursor: null };
const older = { ...packet, packet_id: "older", channel: "Security" };
const initialRequest = { path: "/api/v1/admin/agents/dc-gaps", agent_id: "dc1", days: "7" };
const continuation = { ...initialRequest, to: fixed.to_utc, cursor: "C1" };

// Keep the actual API client's serialization and HTTP error handling in these tests.
function mockPages(...replies: (AgentDcGapHistoryPage | Promise<AgentDcGapHistoryPage> | 503)[]) {
  const requests: Record<string, string>[] = [];
  vi.stubGlobal("fetch", async (path: string) => {
    const url = new URL(path, "https://sli.invalid");
    requests.push({ path: url.pathname, ...Object.fromEntries(url.searchParams) });
    const reply = await replies.shift();
    if (reply === undefined) throw new Error("Unexpected history request");
    return reply === 503 ? new Response(null, { status: 503 }) : Response.json(reply);
  });
  return requests;
}

function mount(locale: "ru" | "en") {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale(locale);
  const client = new QueryClient();
  const card = (agentId: string, sessionKey: string) => <QueryClientProvider client={client}>
    <AgentDcGapHistory agentId={agentId} sessionKey={sessionKey} timeZone="UTC" />
  </QueryClientProvider>;
  const view = render(card("dc1", "session1"));
  return (agent: string, session: string) => view.rerender(card(agent, session));
}

afterEach(() => {
  cleanup();
  setLocale("ru");
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe.each([
  { locale: "en", none: "No gaps", unavailable: "Gap history unavailable", partial: "Only part of the gap history is available" },
  { locale: "ru", none: "Разрывов нет", unavailable: "История разрывов недоступна", partial: "Доступна только часть истории разрывов" },
] as const)("DC gap history ($locale)", ({ locale, none, unavailable, partial }) => {
  it("distinguishes unsupported history from a completed empty response", async () => {
    vi.spyOn(api, "agentDcGapHistory").mockResolvedValueOnce({ ...empty, supported: false }).mockResolvedValue(empty);
    mount(locale);
    expect(screen.getByText(t("state.loading"))).toBeTruthy();
    await screen.findByText(unavailable);
    expect(screen.queryByText(none)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
    await screen.findByText(none);
    expect(screen.queryByText(unavailable)).toBeNull();
  });

  it.each([
    ["missing support", { supported: undefined }], ["missing list", { items: undefined }],
    ["invalid list", { items: {} }], ["unknown completion", { has_more: undefined }],
    ["no cursor", { has_more: true }], ["blank cursor", { has_more: true, next_cursor: "  " }],
  ])("does not report success for %s", async (_, fields) => {
    vi.spyOn(api, "agentDcGapHistory").mockResolvedValue({ ...empty, ...fields } as AgentDcGapHistoryPage);
    mount(locale);
    await screen.findByText(unavailable);
    expect(screen.queryByText(none)).toBeNull();
    expect(screen.queryByText(t("table.loadMore"))).toBeNull();
  });

  it("waits for a complete sequence even when the first page has no items", async () => {
    vi.spyOn(api, "agentDcGapHistory").mockResolvedValueOnce(more).mockResolvedValue(empty);
    mount(locale);
    const load = await screen.findByRole("button", { name: t("table.loadMore") });
    expect(screen.queryByText(none)).toBeNull();
    fireEvent.click(load);
    await screen.findByText(none);
  });

  it("keeps the same packet and cursor through page errors and an unavailable page", async () => {
    const history = vi.spyOn(api, "agentDcGapHistory")
      .mockResolvedValueOnce({ ...more, items: [packet] })
      .mockRejectedValueOnce(new Error("offline"))
      .mockResolvedValueOnce({ ...empty, supported: false })
      .mockResolvedValue({ ...empty, items: [packet, { ...packet, packet_id: "older", channel: "Security" }] });
    mount(locale);
    const cell = await screen.findByText([t("agents.dcGaps.reason.oversized"), t("agents.dcGaps.reason.readError"),
      t("agents.dcGaps.reason.transport")].join(", "));
    expect(cell.closest(".sli-ds-table")?.hasAttribute("data-wrap")).toBe(true);
    expect(within(cell.closest("tr")!).getAllByRole("cell")[2].textContent).toBe("—");
    fireEvent.click(screen.getByRole("button", { name: t("table.loadMore") }));
    await screen.findByText(t("agents.dcGaps.loadError"));
    expect(screen.getByText(packet.channel)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
    await screen.findByText(partial);
    expect(screen.getByText(packet.channel)).toBeTruthy();
    expect(screen.queryByText(none)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
    await screen.findByText("Security");
    expect(screen.getAllByText(packet.channel)).toHaveLength(1);
    expect(screen.queryByText(partial)).toBeNull();
    expect(history.mock.calls.slice(1).map(call => call[2])).toEqual(
      Array(3).fill({ to: more.to_utc, cursor: more.next_cursor }));
  });

  it.each([
    ["absent bounds", { from_utc: undefined, to_utc: undefined }],
    ["missing start", { from_utc: undefined }],
    ["missing end", { to_utc: undefined }],
    ["invalid start", { from_utc: "2026-12-19T08:00:00" }],
    ["invalid end", { to_utc: "invalid" }],
    ["normalized calendar day", { from_utc: "2026-02-30T08:00:00Z", to_utc: "2026-03-09T08:00:00Z" }],
    ["reversed bounds", { from_utc: empty.to_utc, to_utc: empty.from_utc }],
    ["wrong duration", { from_utc: "2026-12-18T08:00:00Z" }],
    ["unequal microseconds", { from_utc: "2026-12-19T08:00:00.000001+00:00" }],
  ])("rejects empty history with %s", async (_, bounds) => {
    vi.spyOn(api, "agentDcGapHistory").mockResolvedValue({ ...empty, ...bounds } as AgentDcGapHistoryPage);
    mount(locale);
    await waitFor(() => expect(screen.queryByText(t("state.loading"))).toBeNull());
    expect(screen.queryByText(none)).toBeNull();
    expect(screen.getByText(unavailable)).toBeTruthy();
  });

  it.each([false, true])("rejects a shifted continuation and retries the original cursor (rows: %s)", async withRows => {
    const first = { ...more, items: withRows ? [packet] : [] };
    const shifted = { ...empty, from_utc: "2026-12-18T08:00:00Z", to_utc: "2026-12-25T08:00:00Z" };
    const history = vi.spyOn(api, "agentDcGapHistory").mockResolvedValueOnce(first)
      .mockResolvedValueOnce(shifted).mockResolvedValue(empty);
    mount(locale);
    fireEvent.click(await screen.findByRole("button", { name: t("table.loadMore") }));
    await screen.findByText(withRows ? partial : unavailable);
    expect(screen.queryByText(none)).toBeNull();
    if (withRows) expect(screen.getByText(packet.channel)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
    expect(screen.getByText(withRows ? packet.channel : none)).toBeTruthy();
    expect(history.mock.calls.slice(1).map(call => call[2])).toEqual(
      Array(2).fill({ to: first.to_utc, cursor: first.next_cursor }));
  });

  it.each([false, true])("retries the rejected continuation in its original window (503: %s)", async with503 => {
    const requests = mockPages(first, malformed, ...(with503 ? [503 as const] : []), { ...fixed, items: [older] });
    mount(locale);
    fireEvent.click(await screen.findByRole("button", { name: t("table.loadMore") }));
    await screen.findByText(partial);
    expect(screen.getByText(packet.channel)).toBeTruthy();
    expect(requests).toEqual([initialRequest, continuation]);
    fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
    if (with503) {
      await screen.findByText(t("agents.dcGaps.loadError"));
      expect(screen.queryByText(partial)).toBeNull();
      expect(screen.getByText(packet.channel)).toBeTruthy();
      fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
    }
    await screen.findByText(older.channel);
    expect(requests).toEqual([initialRequest, ...Array(with503 ? 3 : 2).fill(continuation)]);
    expect(screen.getAllByText(packet.channel)).toHaveLength(1);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByText(none)).toBeNull();
  });

  it("retries an empty first page's continuation before claiming no gaps", async () => {
    const requests = mockPages({ ...first, items: [] }, malformed, fixed);
    mount(locale);
    fireEvent.click(await screen.findByRole("button", { name: t("table.loadMore") }));
    await screen.findByText(unavailable);
    expect(screen.queryByText(none)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
    await screen.findByText(none);
    expect(requests).toEqual([initialRequest, continuation, continuation]);
  });

  it.each([
    { has_more: true, next_cursor: "C1" },
    { has_more: true, next_cursor: "C2" },
    { has_more: true, next_cursor: " " },
    { has_more: false, next_cursor: "C3" },
  ])("rejects $has_more / '$next_cursor' without accepting stray rows or advancing", async invalid => {
    const second = { ...first, from_utc: fixed.from_utc.replace("Z", "+00:00"),
      to_utc: fixed.to_utc.replace("Z", "+00:00"), next_cursor: "C2", items: [older] };
    const bad = { ...fixed, ...invalid, items: [{ ...packet, packet_id: "bad", channel: "Unaccepted" }] };
    const requests = mockPages(first, second, bad, fixed);
    mount(locale);
    fireEvent.click(await screen.findByRole("button", { name: t("table.loadMore") }));
    await screen.findByText(older.channel);
    fireEvent.click(screen.getByRole("button", { name: t("table.loadMore") }));
    await screen.findByText(partial);
    expect(screen.queryByText("Unaccepted")).toBeNull();
    expect(screen.queryByText(t("table.loadMore"))).toBeNull();
    const next = { ...continuation, cursor: "C2" };
    expect(requests).toEqual([initialRequest, continuation, next]);
    fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
    expect(requests).toEqual([initialRequest, continuation, next, next]);
    expect(screen.getByText(packet.channel)).toBeTruthy();
    expect(screen.getByText(older.channel)).toBeTruthy();
    expect(screen.queryByText("Unaccepted")).toBeNull();
  });

  it.each(["agent", "period"])("discards a delayed retry after changing %s", async change => {
    let reply!: (page: AgentDcGapHistoryPage) => void;
    const late = new Promise<AgentDcGapHistoryPage>(resolve => { reply = resolve; });
    const requests = mockPages(first, malformed, late, change === "agent" ? empty : thirty);
    const select = mount(locale);
    fireEvent.click(await screen.findByRole("button", { name: t("table.loadMore") }));
    await screen.findByText(partial);
    fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
    await waitFor(() => expect(requests).toHaveLength(3));
    if (change === "agent") select("dc2", "session1");
    else fireEvent.click(screen.getByRole("button", { name: t("agents.dcGaps.period.30d") }));
    await screen.findByText(none);
    await act(async () => { reply({ ...fixed, items: [older] }); await late; });
    expect(screen.getByText(none)).toBeTruthy();
    expect(screen.queryByText(packet.channel)).toBeNull();
    expect(screen.queryByText(older.channel)).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(requests).toEqual([initialRequest, continuation, continuation,
      change === "agent" ? { ...initialRequest, agent_id: "dc2" } : { ...initialRequest, days: "30" }]);
  });

  it("keeps fractional UTC precision across pages", async () => {
    const bounds = { from_utc: "2026-12-19T08:00:00.123456+00:00", to_utc: "2026-12-26T08:00:00.123456+00:00" };
    const history = vi.spyOn(api, "agentDcGapHistory").mockResolvedValueOnce({ ...more, ...bounds })
      .mockResolvedValueOnce({ ...empty, from_utc: "2026-12-19T08:00:00.123457Z", to_utc: "2026-12-26T08:00:00.123457Z" })
      .mockResolvedValue({ ...empty, ...bounds });
    mount(locale);
    fireEvent.click(await screen.findByRole("button", { name: t("table.loadMore") }));
    await screen.findByText(unavailable);
    fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
    await screen.findByText(none);
    expect(history.mock.calls[2][2]).toEqual({ to: bounds.to_utc, cursor: more.next_cursor });
  });

  it("ignores string false and coerced reasons in a 30 day response", async () => {
    const unverified = { ...packet, read_error: "false", transport_gap: false, oversized_records: 0 };
    const mixed = { ...packet, packet_id: "mixed", channel: "System", oversized_records: "1", read_error: 1,
      bookmark_recovered: "true", channel_reset: "false" };
    const fractional = { ...packet, packet_id: "fractional", channel: "Security", oversized_records: 0.5 };
    vi.spyOn(api, "agentDcGapHistory").mockResolvedValueOnce(empty).mockResolvedValue({
      ...thirty, items: [unverified, mixed, fractional] as unknown as AgentDcGapHistoryPage["items"],
    });
    mount(locale);
    await screen.findByText(none);
    fireEvent.click(screen.getByRole("button", { name: t("agents.dcGaps.period.30d") }));
    const log = await screen.findByText(packet.channel);
    const reason = (cell: HTMLElement) => within(cell.closest("tr")!).getAllByRole("cell")[3].textContent;
    expect(reason(log)).toBe("—");
    expect(reason(screen.getByText("System"))).toBe(t("agents.dcGaps.reason.transport"));
    expect(reason(screen.getByText("Security"))).toBe(
      [t("agents.dcGaps.reason.readError"), t("agents.dcGaps.reason.transport")].join(", "));
  });

  it("shows the current 503 after an unusable cursor and allows recovery", async () => {
    vi.spyOn(api, "agentDcGapHistory").mockResolvedValueOnce({ ...more, next_cursor: "" })
      .mockRejectedValueOnce(new ApiResponseError(503)).mockResolvedValue({ ...empty, items: [packet] });
    mount(locale);
    await screen.findByText(unavailable);
    fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
    await screen.findByText(t("agents.dcGaps.loadError"));
    expect(screen.queryByText(unavailable)).toBeNull();
    expect(screen.queryByText(none)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
    await screen.findByText(packet.channel);
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it.each(["period", "agent", "session"])("ignores late responses after a %s change", async change => {
    let reply!: (page: AgentDcGapHistoryPage) => void;
    const late = new Promise<AgentDcGapHistoryPage>(resolve => { reply = resolve; });
    const history = vi.spyOn(api, "agentDcGapHistory").mockReturnValueOnce(late)
      .mockResolvedValue({ ...(change === "period" ? thirty : empty), items: [packet] });
    const select = mount(locale);
    if (change === "period") fireEvent.click(screen.getByRole("button", { name: t("agents.dcGaps.period.30d") }));
    else select(change === "agent" ? "dc2" : "dc1", change === "session" ? "session2" : "session1");
    await screen.findByText(packet.channel);
    expect(history.mock.calls[0][3].aborted).toBe(true);
    await act(async () => { reply(empty); await late; });
    expect(screen.getByText(packet.channel)).toBeTruthy();
    expect(screen.queryByText(none)).toBeNull();
  });
});
