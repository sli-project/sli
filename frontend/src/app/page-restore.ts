import type { QueryClient } from "@tanstack/react-query";

// A left document can stay in the back/forward cache with its requests in flight,
// and the server keeps running their queries. Abort them on leave, load them on return.
// A screen that drops typed input while it refetches marks its query with
// `meta: { refetchOnReturn: false }`: the restored page keeps the data it has.
export function cancelQueriesWhileAway(client: QueryClient) {
  const leave = () => { void client.cancelQueries(); };
  const restore = (event: PageTransitionEvent) => {
    // A marked query without data was cancelled in its first load: it starts again.
    if (event.persisted) void client.refetchQueries({ type: "active",
      predicate: (query) => query.meta?.refetchOnReturn !== false || query.state.data === undefined });
  };
  window.addEventListener("pagehide", leave);
  window.addEventListener("pageshow", restore);
  return () => {
    window.removeEventListener("pagehide", leave);
    window.removeEventListener("pageshow", restore);
  };
}
