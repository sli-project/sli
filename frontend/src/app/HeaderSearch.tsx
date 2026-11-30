import { useEffect, useId, useRef, useState } from "react";
import { useQueries } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { api } from "../api/client";
import { Button } from "../design-system";
import { t } from "../i18n";
import { globalSearchTarget } from "./navigation";

const objectTypes = [
  { type: "computer", label: "shell.search.computers" },
  { type: "user", label: "shell.search.users" },
  { type: "ad_group", label: "shell.search.groups" },
] as const;

export function HeaderSearch({ currentSearch, journalQuery, onHome, canSearchObjects, reports, onNavigate }: {
  currentSearch: string;
  journalQuery: string | null;
  onHome: boolean;
  canSearchObjects: boolean;
  reports: ReadonlySet<string>;
  onNavigate: () => void;
}) {
  const resultsId = useId();
  const input = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState(journalQuery ?? "");
  const [focused, setFocused] = useState(false);
  const [debounced, setDebounced] = useState("");
  useEffect(() => { setQuery(journalQuery ?? ""); }, [journalQuery]);
  const term = query.trim();
  useEffect(() => {
    const timeout = window.setTimeout(() => setDebounced(term), 250);
    return () => window.clearTimeout(timeout);
  }, [term]);
  const showResults = focused && term.length > 0;
  const readObjects = showResults && canSearchObjects && term === debounced;
  const results = useQueries({ queries: objectTypes.map(({ type }) => ({
    queryKey: ["shell", "object-search", type, debounced],
    queryFn: ({ signal }: { signal: AbortSignal }) => api.v4Objects(new URLSearchParams({ q: debounced, type, limit: "5", search_scope: "directory" }), signal),
    enabled: readObjects,
    staleTime: 30_000,
    retry: false,
  })) });
  const target = globalSearchTarget(query, currentSearch, onHome);
  const domain = new URLSearchParams(currentSearch).get("domain");
  const reportTypes = [
    { key: "ad.gpo.v2", label: "shell.search.policies", filters: { tab: "gpos", view: "all" } },
    { key: "security.problems", label: "shell.search.problems", filters: { queue_view: "all" } },
    { key: "events.journal", label: "shell.search.events", filters: { journal_part: "rows" } },
  ] as const;
  const reportResults = useQueries({ queries: reportTypes.map(({ key, filters }) => ({
    queryKey: ["shell", "report-search", key, debounced, domain, JSON.stringify(target.search)],
    queryFn: ({ signal }: { signal: AbortSignal }) => {
      const params = new URLSearchParams({ ...target.search, ...filters, q: debounced, limit: "5" });
      if (domain) params.set("domain", domain);
      return api.reportV2Data(key, params, signal);
    },
    enabled: showResults && term === debounced && reports.has(key),
    staleTime: 30_000,
    retry: false,
  })) });
  const reportGroups = reportTypes.map(({ key, label }, index) => ({
    key, label,
    items: (reportResults[index].data?.items ?? []).slice(0, 5).flatMap((item) => {
      const id = String(item.id ?? "");
      const name = key === "ad.gpo.v2" ? item.display_name : item.title_text;
      const itemDomain = domain || String(item.domain_id ?? reportResults[index].data?.coverage.domain_id ?? "");
      const scope: Record<string, string> = itemDomain ? { domain: itemDomain } : {};
      if (typeof name !== "string" || !name.trim()) return [];
      if (key === "ad.gpo.v2") {
        if (typeof item.guid !== "string" || !item.guid || !itemDomain) return [];
        return [{ href: "/app/report/ad.gpo.v2?" + new URLSearchParams({ ...scope, policy: item.guid }), name }];
      }
      if (!/^[1-9]\d*$/.test(id)) return [];
      if (key === "security.problems")
        return [{ href: "/app/report/security.problems?" + new URLSearchParams({ ...scope, id }), name }];
      if (item.journal_evidence_available !== true) return [];
      const returnTo = "/app/report/events.journal?" + new URLSearchParams({ ...target.search, ...scope });
      return [{ href: "/app/events/" + id + "?" + new URLSearchParams({ return_to: returnTo }), name }];
    }),
  }));
  const queries = [...(canSearchObjects ? results : []), ...reportResults.filter((_, index) => reports.has(reportTypes[index].key))];
  const loading = term !== debounced || queries.some((result) => result.isLoading);
  const failed = queries.some((result) => result.isError || (result.data && result.data.state === "error"));
  const hasResults = (canSearchObjects && results.some((result) => result.data?.items.length)) ||
    reportGroups.some(({ items }) => items.length);
  const close = () => {
    setFocused(false);
    onNavigate();
  };
  return <form className="sli-ds-shell__search" role="search" onSubmit={(event) => {
    event.preventDefault();
    if (term) { setDebounced(term); setFocused(true); }
  }} onFocus={() => setFocused(true)} onBlur={(event) => {
    if (!event.currentTarget.contains(event.relatedTarget)) setFocused(false);
  }} onKeyDown={(event) => {
    if (event.key === "Escape" && showResults) {
      event.preventDefault();
      event.stopPropagation();
      input.current?.focus();
      setFocused(false);
    }
  }}>
    <Button type="submit" variant="ghost" className="sli-ds-shell__search-submit" icon="search" aria-label={t("shell.search.submit")}/>
    <input id="global-search" ref={input} name="q" type="search" value={query} maxLength={256}
      aria-controls={showResults ? resultsId : undefined} onChange={(event) => { setQuery(event.target.value); setFocused(true); }}
      placeholder={t("shell.search.placeholder")} aria-label={t("shell.search.aria")}/>
    {showResults ? <div id={resultsId} className="sli-ds-suggestions sli-ds-shell__search-results">
      <div className="sli-ds-suggestions__list">
        {readObjects ? results.map(({ data }, index) => {
          const items = data?.items ?? [];
          const group = objectTypes[index];
          return items.length ? <div key={group.type} role="group" aria-label={t(group.label)}>
            <div className="sli-ds-shell__menu-title">{t(group.label)}</div>
            {items.map((item) => <Link key={item.object_id} className="sli-ds-suggestions__item"
              to="/entities/$entityId" params={{ entityId: item.object_id }}
              search={item.object_type === "ad_computer" ? { computer: true } : undefined}
              onClick={close}>{item.display_name.slice(0, 512)}</Link>)}
          </div> : null;
        }) : null}
        {term === debounced ? reportGroups.map(({ key, label, items }) => items.length ? <div key={key} role="group" aria-label={t(label)}>
          <div className="sli-ds-shell__menu-title">{t(label)}</div>
          {items.map(({ href, name }) => <a key={href} className="sli-ds-suggestions__item" href={href} onClick={close}>{name.slice(0, 256)}</a>)}
        </div> : null) : null}
        {loading || failed || !hasResults ? <p role="status" className="sli-ds-suggestions__item">
          {t(loading ? "state.loading" : failed ? "shell.search.objectsFailed" : "shell.search.empty")}
        </p> : null}
      </div>
      <Link className="sli-ds-suggestions__item" to={target.to} search={target.search} onClick={close}>{t("shell.search.journal")}</Link>
    </div> : null}
  </form>;
}
