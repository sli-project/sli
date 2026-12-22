import type { QueryClient } from "@tanstack/react-query";

// A left document can stay in the back/forward cache with its requests in flight,
// and the server keeps running their queries. Abort them on leave, load them on return.
export function cancelQueriesWhileAway(client: QueryClient) {
  const leave = () => { void client.cancelQueries(); };
  const restore = (event: PageTransitionEvent) => {
    if (event.persisted) void client.refetchQueries({ type: "active" });
  };
  window.addEventListener("pagehide", leave);
  window.addEventListener("pageshow", restore);
  return () => {
    window.removeEventListener("pagehide", leave);
    window.removeEventListener("pageshow", restore);
  };
}
