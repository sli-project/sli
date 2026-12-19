import { useEffect, useId, useRef, useState } from "react";
import { useQueries, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { api } from "../api/client";
import { Button } from "../design-system";
import { t } from "../i18n";
import { browserTimeZone, formatDateTime, isValidTimeZone } from "../shared/date-time";
import { useTimeZone } from "../shared/time-zone";
import { globalSearchTarget } from "./navigation";
import { readWorkspacePeriod, workspacePeriodSearch } from "./workspace-period";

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
  const client = useQueryClient();
  const { timeZone: preferredZone } = useTimeZone();
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const focusSearch = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.code === "KeyK") {
        event.preventDefault();
        input.current?.focus();
        input.current?.select();
      }
    };
    window.addEventListener("keydown", focusSearch);
    return () => window.removeEventListener("keydown", focusSearch);
  }, []);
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
  const source = new URLSearchParams(currentSearch);
  const domain = source.get("domain") ?? source.get("domain_id");
  const zone = target.search.tz || preferredZone;
  const timeZone = zone === "browser" ? browserTimeZone() ?? "UTC" : isValidTimeZone(zone) ? zone : "UTC";
  const period = readWorkspacePeriod(target.to, new URLSearchParams(target.search).toString(), timeZone);
  const reportTypes = [
    { key: "ad.gpo.v2", access: "ad.gpo.v2", label: "shell.search.policies", filters: { tab: "gpos", view: "all" } },
    { key: "security.problems", access: "security.queue", label: "shell.search.problems", filters: { queue_view: "all" } },
    { key: "events.journal", access: "events.explorer", label: "shell.search.events", filters: { journal_part: "rows" } },
  ] as const;
  const reportResults = useQueries({ queries: reportTypes.map(({ key, access, filters }) => ({
    queryKey: ["shell", "report-search", key, debounced, domain, period, timeZone],
    queryFn: async ({ signal }: { signal: AbortSignal }) => {
      const definition = await client.ensureQueryData({ queryKey: ["report-v2", "definition", key],
        queryFn: () => api.reportV2Definition(key), retry: false });
      const declared = new Set(definition.params.map(({ key }) => key));
      if (!declared.has("q")) return null;
      const params = new URLSearchParams({ q: debounced, limit: "5", tz: timeZone });
      for (const [name, value] of Object.entries(filters)) {
        if (declared.has(name) || name === "tab" && definition.views.some(({ key }) => key === value)) params.set(name, value);
      }
      // GPO inventory uses the latest snapshot and its endpoint accepts a domain selector separately.
      if (domain && (declared.has("domain") || key === "ad.gpo.v2")) params.set("domain", domain);
      if (period && declared.has("time_from") && declared.has("time_to")) {
        const bounds = workspacePeriodSearch("/report/security.problems", period, timeZone);
        if (bounds?.time_from && bounds.time_to) {
          params.set("time_from", bounds.time_from);
          params.set("time_to", bounds.time_to);
        }
      } else if (period && key !== "ad.gpo.v2" && definition.params.some((param) => param.kind === "period" && param.presets?.includes(period.preset))) {
        params.set("period", period.preset);
        if (period.from && period.to) {
          params.set("from", period.from);
          params.set("to", period.to);
        }
      }
      return api.reportV2Data(key, params, signal);
    },
    enabled: showResults && term === debounced && reports.has(access),
    staleTime: 30_000,
    retry: false,
  })) });
  const cleanMeta = (value: unknown) => {
    const text = typeof value === "string" ? value.trim() : "";
    return !text || text === "-" || text === "—" || /^S-1-(?:\d+-)+\d+$/i.test(text) ? "" : text;
  };
  type ReportSearchResult = {
    key: string;
    to: "/report/$reportKey" | "/" | "/events/$eventId";
    params?: Record<string, string>;
    search: Record<string, string | number>;
    name: string;
    meta: string;
  };
  const reportGroups = reportTypes.map(({ key, label }, index) => ({
    key, label,
    items: (reportResults[index].data?.items ?? []).slice(0, 5).flatMap<ReportSearchResult>((item) => {
      const id = String(item.id ?? "");
      const name = key === "ad.gpo.v2" ? item.display_name : item.title_text;
      const itemDomain = domain || String(item.domain_id ?? reportResults[index].data?.coverage.domain_id ?? "");
      const scope: Record<string, string | number> = itemDomain
        ? { domain: /^[1-9]\d*$/.test(itemDomain) ? Number(itemDomain) : itemDomain }
        : {};
      if (typeof name !== "string" || !name.trim()) return [];
      if (key === "ad.gpo.v2") {
        if (typeof item.guid !== "string" || !item.guid || !itemDomain) return [];
        return [{
          key: `gpo:${itemDomain}:${item.guid}`,
          to: "/report/$reportKey",
          params: { reportKey: "ad.gpo.v2" },
          search: { ...scope, policy: item.guid },
          name,
          meta: "",
        }];
      }
      if (!/^[1-9]\d*$/.test(id)) return [];
      if (key === "security.problems") {
        const subject = cleanMeta(item.queue_participant) || cleanMeta(item.entity_text) || cleanMeta(item.target)
          || cleanMeta(item.actor_text) || cleanMeta(item.actor);
        return [{
          key: `problem:${id}`,
          to: "/",
          search: { ...scope, id: Number(id) },
          name,
          meta: [`#${id}`, subject].filter(Boolean).join(" · "),
        }];
      }
      if (item.journal_evidence_available !== true) return [];
      const returnTo = "/app/report/events.journal?" + new URLSearchParams({ ...target.search, ...(itemDomain ? { domain: itemDomain } : {}) });
      const rawTime = typeof item.time_created_utc === "string" ? item.time_created_utc : "";
      const when = rawTime && Number.isFinite(Date.parse(rawTime)) ? formatDateTime(rawTime, timeZone, { withYear: false }) : "";
      const account = cleanMeta(item.journal_account) || cleanMeta(item.participant) || cleanMeta(item.journal_initiator);
      const host = cleanMeta(item.journal_computer) || cleanMeta(item.hostname);
      const meta = [when, account, host && host.toLowerCase() !== account.toLowerCase() ? host : ""].filter(Boolean).join(" · ");
      return [{
        key: `event:${id}`,
        to: "/events/$eventId",
        params: { eventId: id },
        search: { return_to: returnTo },
        name,
        meta,
      }];
    }),
  }));
  const queries = [...(canSearchObjects ? results : []), ...reportResults.filter((_, index) => reports.has(reportTypes[index].access))];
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
    <kbd aria-hidden="true">Ctrl K</kbd>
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
              onClick={close}>{item.display_name.slice(0, 512)}{item.local_account ? ` · ${t("entities.card.localAccount")}` : ""}</Link>)}
          </div> : null;
        }) : null}
        {term === debounced ? reportGroups.map(({ key, label, items }) => items.length ? <div key={key} role="group" aria-label={t(label)}>
          <div className="sli-ds-shell__menu-title">{t(label)}</div>
          {items.map(({ key: itemKey, to, params, search, name, meta }) => <Link key={itemKey} className="sli-ds-suggestions__item"
            to={to} params={params as never} search={search as never} onClick={close}>
            <span>{name.slice(0, 256)}</span>
            {meta ? <span className="sli-ds-muted"> · {meta.slice(0, 256)}</span> : null}
          </Link>)}
        </div> : null) : null}
        {loading || failed || !hasResults ? <p role="status" className="sli-ds-suggestions__item">
          {t(loading ? "state.loading" : failed ? "shell.search.objectsFailed" : "shell.search.empty")}
        </p> : null}
      </div>
      <Link className="sli-ds-suggestions__item" to={target.to} search={target.search} onClick={close}>{t("shell.search.journal")}</Link>
    </div> : null}
  </form>;
}
