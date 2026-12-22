// @vitest-environment jsdom
import { QueryClient, QueryObserver } from "@tanstack/react-query";
import { afterEach, expect, it, vi } from "vitest";
import { cancelQueriesWhileAway } from "./page-restore";

let cleanup: (() => void)[] = [];
afterEach(() => { cleanup.forEach((stop) => stop()); cleanup = []; });

const pageEvent = (type: "pagehide" | "pageshow", persisted: boolean) =>
  window.dispatchEvent(Object.assign(new Event(type), { persisted }));

// One observed query whose requests are answered by the test.
function watch(client: QueryClient, key: string, useSignal = true, meta?: Record<string, unknown>) {
  const requests: { answer: (value: string) => void; signal?: AbortSignal }[] = [];
  const request = (signal?: AbortSignal) => new Promise<string>((resolve, reject) => {
    requests.push({ answer: resolve, signal });
    signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
  });
  const observer = new QueryObserver<string>(client, {
    queryKey: [key],
    meta,
    // Reading `signal` is what marks a request as abortable.
    queryFn: useSignal ? ({ signal }) => request(signal) : () => request(),
  });
  cleanup.push(observer.subscribe(() => {}));
  return { requests, state: () => observer.getCurrentResult() };
}

async function setup() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  cleanup.push(cancelQueriesWhileAway(client), () => client.clear());
  const loaded = watch(client, "loaded");
  loaded.requests[0].answer("old rows");
  await vi.waitFor(() => expect(loaded.state().data).toBe("old rows"));
  void client.refetchQueries({ queryKey: ["loaded"] });
  const first = watch(client, "first");
  const unsignalled = watch(client, "unsignalled", false);
  await vi.waitFor(() => expect(loaded.requests).toHaveLength(2));
  return { loaded, first, unsignalled };
}

it("aborts the requests in flight on pagehide and loads them again when the page is restored", async () => {
  const { loaded, first, unsignalled } = await setup();

  pageEvent("pagehide", true);
  expect(first.requests[0].signal?.aborted).toBe(true);
  expect(loaded.requests[1].signal?.aborted).toBe(true);
  await vi.waitFor(() => expect(unsignalled.state().fetchStatus).toBe("idle"));
  for (const query of [loaded, first, unsignalled]) expect(query.state().error).toBeNull();
  expect(loaded.state().data).toBe("old rows");

  pageEvent("pageshow", true);
  await vi.waitFor(() => {
    expect(loaded.requests).toHaveLength(3);
    expect(first.requests).toHaveLength(2);
    expect(unsignalled.requests).toHaveLength(2);
  });
  // Old rows stay until the answer comes.
  expect(loaded.state().data).toBe("old rows");
  // A late answer to a cancelled request is ignored.
  unsignalled.requests[0].answer("stale");
  loaded.requests[2].answer("new rows");
  first.requests[1].answer("first rows");
  unsignalled.requests[1].answer("unsignalled rows");
  await vi.waitFor(() => {
    expect(loaded.state().data).toBe("new rows");
    expect(first.state().data).toBe("first rows");
    expect(unsignalled.state().data).toBe("unsignalled rows");
  });
});

it("does nothing on a pageshow that did not come from the back/forward cache", async () => {
  const { loaded, first, unsignalled } = await setup();

  pageEvent("pageshow", false);
  await Promise.resolve();

  expect([loaded, first, unsignalled].map((query) => query.requests.length)).toEqual([2, 1, 1]);
  expect(first.requests[0].signal?.aborted).toBe(false);
  expect(loaded.requests[1].signal?.aborted).toBe(false);
});

it("keeps the data of a marked query on return and still loads one cancelled in its first load", async () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  cleanup.push(cancelQueriesWhileAway(client), () => client.clear());
  const mark = { refetchOnReturn: false };
  const loaded = watch(client, "loaded", true, mark);
  loaded.requests[0].answer("old rows");
  await vi.waitFor(() => expect(loaded.state().data).toBe("old rows"));
  const first = watch(client, "first", true, mark);
  await vi.waitFor(() => expect(first.requests).toHaveLength(1));

  pageEvent("pagehide", true);
  expect(first.requests[0].signal?.aborted).toBe(true);
  pageEvent("pageshow", true);

  await vi.waitFor(() => expect(first.requests).toHaveLength(2));
  first.requests[1].answer("first rows");
  await vi.waitFor(() => expect(first.state().data).toBe("first rows"));
  expect(loaded.requests).toHaveLength(1);
  expect(loaded.state().data).toBe("old rows");
  expect(loaded.state().isFetching).toBe(false);
});
