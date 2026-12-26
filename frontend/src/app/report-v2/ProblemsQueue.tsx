import { auditChange, auditGroups } from "./audit-change";
import { DateInput } from "../../design-system/PeriodPicker";
import { useCallback, useContext, useEffect, useId, useMemo, useRef, useState, type CSSProperties, type FormEvent } from "react";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";
import { api, ApiResponseError } from "../../api/client";
import type { ReportDefinitionDto, ReportResultDto } from "../../api/report-v2-types";
import { Button, Checkbox, DataTable, DetailDrawer, FactList, FilterChip, FilterChips, Pager, Panel, ReportLayout, Select, SeverityBadge, StateView,
  type PeriodValue, type SortState, type TableColumn, useOverlays } from "../../design-system";
import { isSeverity } from "../../design-system/SeverityBadge";
import { getLocale, t } from "../../i18n";
import { eventSemanticText } from "../../i18n/event-metadata";
import { browserTimeZone, formatClockWithOffset, formatDateTime, isValidTimeZone, localDateTimeToUtc } from "../../shared/date-time";
import { EMPTY_VALUE, formatNumber } from "../../shared/format";
import { confirmedSidebarCount, SidebarCountsContext, type SidebarCounts } from "../sidebar-counts";
import { useEffectiveAccess, useTimeZone } from "../App";
import { HomeContextTables, SinceLastLogin, useHomeContext } from "../home";
import { ProblemsTrend, trendBucket, trendSeverities } from "./ProblemsTrend";
import { ReportDenied } from "./ReportDenied";
import { FirstAdSource, isEmptyFirstAdReportResult, useFirstAdSource } from "../first-ad-source";
import { statusLabel } from "../problem-lifecycle";
import { automaticClosureReason } from "../security-problems-report";
import { SecurityProblemAclEvidence } from "../security-problem-acl-evidence";
import { passwordAttackDetails, passwordAttackSummary } from "../password-attack-facts";
import { defaultWorkspacePeriod, readWorkspacePeriod, useWorkspacePeriod, workspacePeriodPresets, workspacePeriodSearch } from "../workspace-period";
import "./ProblemsQueue.css";

const views = ["all", "open", "active", "deferred", "resolved"] as const;
const pageSizes = [25, 50, 100, 200];
const queuePath = "/report/security.problems";
const states = ["new", "active", "deferred", "closed", "false_positive"] as const;
type View = typeof homeViews[number];
type State = typeof states[number];
type Decision = Parameters<typeof api.decideProblems>[0];
type RecordRow = Record<string, unknown>;
type Problem = ReturnType<typeof problemRow>;

const asText = (value: unknown) => typeof value === "string" && value.trim() && value !== "-" ? value.trim() : "";
const text = (value: unknown) => asText(value) || EMPTY_VALUE;
const record = (value: unknown): RecordRow => value && typeof value === "object" && !Array.isArray(value) ? value as RecordRow : {};
const asCount = (value: unknown) => value == null || !Number.isSafeInteger(Number(value)) || Number(value) < 0 ? null : Number(value);
const stateOf = (raw: string): State => raw === "review" ? "active" : raw === "confirmed" || raw === "repeated" ? "new" : states.find((state) => state === raw) ?? "new";
const stateName = (state: State) => t(`problems.queue.state.${state}`);
const severityOptions = ["critical", "high", "medium", "low"] as const;
const hostText = (value: unknown) => asText(value).slice(0, 256);
const technicalIdentity = /(?:\bS-1-(?:[0-9]+-)+[0-9]+\b|\b(?:CN|OU|DC)=[^,]+,|\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b|%%[0-9]{4,})/iu;

function distinctNames(value: unknown) {
  const names = new Map<string, string>();
  if (Array.isArray(value)) {
    for (const item of value) {
      const name = hostText(item);
      const key = name.toLowerCase();
      if (name && name !== EMPTY_VALUE && !names.has(key)) names.set(key, name);
    }
  }
  return [...names.values()];
}

function quantityForm(count: number) {
  const plural = new Intl.PluralRules(getLocale()).select(count);
  return plural === "zero" || plural === "two" ? "other" : plural;
}

function eventQuantity(count: number) {
  return t(`problems.queue.eventCount.${quantityForm(count)}`, { count: formatNumber(count) });
}

function queueValues(values: string[], total: number | null, visible = 2) {
  if (!values.length) return EMPTY_VALUE;
  const count = Math.max(values.length, total ?? 0) - Math.min(values.length, visible);
  const full = (visible === 1 ? values.slice(0, 1) : values).join(", ");
  return <span data-problems-queue-values ref={(node) => {
    const cell = node?.closest("td");
    if (!cell) return;
    cell.title = full;
    return () => cell.removeAttribute("title");
  }}>
    <span>{values.slice(0, visible).join(", ")}</span>
    {count > 0 ? <span>{t("problems.queue.moreValues", { count: formatNumber(count) })}</span> : null}
  </span>;
}

const homeViews = ["current", "open", "active", "deferred", "resolved", "all"] as const;
const optional = ["rule", "actor", "evidence", "duration", "state"] as const;
type OptionalColumn = typeof optional[number];

function useQueuePreferences(key: string, narrow: boolean) {
  const initial = useMemo(() => {
    try { return record(JSON.parse(localStorage.getItem(key) ?? "{}")); }
    catch { return {}; }
  }, [key]);
  const [changed, setChanged] = useState<{ key: string; values: RecordRow }>();
  const saved = changed?.key === key ? changed.values : initial;
  const toggle = (field: OptionalColumn | "comfortable", value: boolean) => {
    const next = { ...saved, [field]: value };
    setChanged({ key, values: next });
    try { localStorage.setItem(key, JSON.stringify(next)); } catch { /* Private browsing */ }
  };
  const visible = (field: OptionalColumn) => typeof saved[field] === "boolean"
    ? saved[field] : !(narrow && ["rule", "actor", "state"].includes(field));
  return { comfortable: saved.comfortable === true, visible, toggle };
}

function QueueOptions({ comfortable, visible, toggle }: ReturnType<typeof useQueuePreferences>) {
  const [open, setOpen] = useState(false);
  const picker = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const dismiss = (event: Event) => {
      if (event.target instanceof Node && !picker.current?.contains(event.target)) setOpen(false);
    };
    document.addEventListener("pointerdown", dismiss);
    return () => {
      document.removeEventListener("pointerdown", dismiss);
    };
  }, [open]);
  return <>
    <div data-density-switch>
      <Button aria-pressed={!comfortable} onClick={() => toggle("comfortable", false)}>{t("problems.queue.compact")}</Button>
      <Button aria-pressed={comfortable} onClick={() => toggle("comfortable", true)}>{t("problems.queue.comfortable")}</Button>
    </div>
    <div data-column-picker ref={picker} onKeyDown={(event) => {
      if (event.key === "Escape" && open) { setOpen(false); picker.current?.querySelector("button")?.focus(); }
    }}>
      <Button aria-expanded={open} onClick={() => setOpen(!open)}>
        <svg aria-hidden="true" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <rect x="3" y="3" width="18" height="18" rx="2"/><path d="M9 3v18M15 3v18"/>
        </svg>{t("problems.queue.columns")}
      </Button>
      {open && <div role="group" aria-label={t("problems.queue.columns")}>
        {optional.map((key) => <Checkbox key={key} checked={visible(key)}
          onChange={(event) => toggle(key, event.target.checked)}>{t(`problems.queue.optional.${key}`)}</Checkbox>)}
      </div>}
    </div>
  </>;
}

function duration(row: Problem) {
  const s = Math.floor((Date.parse(row.attack?.last || row.last) - Date.parse(row.attack?.first || row.first)) / 1000);
  if (!Number.isFinite(s) || s <= 0) return EMPTY_VALUE;
  const h = Math.floor(s / 3600), m = Math.floor(s / 60) % 60;
  const time = h ? t("problems.queue.hoursMinutes", { h, m }) : m ? t("problems.queue.minutes", { m }) : t("problems.queue.seconds", { s });
  return t("problems.queue.duration", { time });
}

export function category(rule: string) {
  switch (rule) {
    case "semantic.qw.password-success":
    case "semantic.qw.password-brute-force": return t("problems.queue.brute");
    case "semantic.qw.password-spray": return t("problems.queue.spray");
    case "semantic.qw.disabled-account-logon":
    case "semantic.qw.workstation-local-admin":
    case "semantic.qw.privileged-group-addition": return t("problems.queue.privilege");
    case "semantic.qw.kerberoasting": return t("problems.queue.kerberos");
    case "semantic.qw.asrep-roasting": return t("problems.queue.kerberosAttack");
    case "semantic.qw.agent-tamper":
    case "semantic.qw.agent-silenced": return t("problems.queue.agent");
    case "semantic.security.dc_scheduled_task_created":
    case "semantic.security.audit_controls_changed":
    case "semantic.qw.audit-disabled":
    case "semantic.qw.security-log-cleared": return t("problems.queue.audit");
    default: return EMPTY_VALUE;
  }
}

function problemRow(row: RecordRow, isMember = false) {
  const attack = record(row.queue_attack);
  const isAttack = Object.keys(attack).length > 0;
  const accounts = distinctNames(attack.accounts);
  const sources = distinctNames(attack.addresses);
  const sourceCounts = new Map((Array.isArray(attack.address_counts) ? attack.address_counts : [])
    .map(record).map((item) => [hostText(item.address), asCount(item.count)] as const));
  const sourceAddress = sources[0] || hostText(attack.workstation) || hostText(row.queue_source) || hostText(row.actor_text);
  const accountCount = asCount(attack.account_count);
  const rule = asText(row.rule_code);
  const messages = record(row.presentation_messages);
  const displayText = (value: unknown, code: unknown) => {
    const label = asText(value);
    return label === EMPTY_VALUE || label === rule || label === code || /^semantic\.[\w.-]+$/u.test(label) ? "" : label;
  };
  const rawTitle = displayText(row.title_text, record(messages.title_text).code) || t("problems.queue.title");
  const brute = rule === "semantic.qw.password-brute-force";
  const sourceAttack = attack.source_attack === true;
  const guessGroup = attack.guess_address_group === true;
  const ntlm = rule === "semantic.qw.password-spray" && Boolean(hostText(attack.workstation));
  const spray = !ntlm && (sourceAttack || rule === "semantic.qw.password-spray");
  const title = guessGroup ? sources[0] && accountCount !== null
    ? t("security.problems.presentation.guess_address_title", { address: sources[0], accounts: formatNumber(accountCount) })
    : rawTitle : spray ? t("problems.queue.sprayTitle")
    : brute ? (attack.successful_sign_in === true ? t("problems.queue.bruteSuccessTitle") : t("security.problems.presentation.brute_title")) : rawTitle;
  const readableCount = Math.max(accounts.length, accountCount ?? 0);
  const addressCount = Math.max(asCount(attack.address_count) ?? 0, sources.length) || null;
  const attempts = asCount(attack.event_count);
  const cardTitle = [title, spray && sourceAddress,
    spray && readableCount > 0 && t(`problems.queue.attackAccounts.${quantityForm(readableCount)}`, { count: formatNumber(readableCount) }),
    spray && attempts !== null && t(`problems.queue.attackAttempts.${quantityForm(attempts)}`, { count: formatNumber(attempts) }),
    brute && !sourceAttack && !guessGroup && accounts.length === 1 && accounts[0],
  ].filter(Boolean).join(" · ");
  const participant = hostText(row.queue_participant);
  const group = hostText(row.queue_group);
  const entity = hostText(row.entity_text);
  const entities = distinctNames(Array.isArray(row.entity_messages)
    ? row.entity_messages.map((value) => typeof value === "string" ? value : record(value).text) : []).filter((value) => !technicalIdentity.test(value));
  const named = (value: string) => !technicalIdentity.test(value) && value !== t("security.problems.actor.unknown");
  const origins = sources.length ? sources : [sourceAddress].filter(Boolean);
  const links = new Map<string, string>();
  for (const entry of Array.isArray(row.queue_links) ? row.queue_links : []) {
    const link = record(entry);
    const id = asCount(link.entity_id);
    if (!id) continue;
    const computer = ["ad_computer", "computer", "server", "domain_controller"].includes(asText(link.entity_type));
    links.set(hostText(link.label).toLowerCase(), "/app/entities/" + id + (computer ? "?computer=true" : ""));
  }
  const objects = isAttack ? origins : distinctNames([participant, group, ...(entities.length ? entities : [entity])]).filter(named);
  const what = record(messages.what_happened);
  const whatCode = what.code;
  const whyCode = record(messages.why_text).code;
  const computer = hostText(record(what.params).computer);
  const related = distinctNames([computer, hostText(row.queue_source)])
    .filter(value => links.has(value.toLowerCase()) && ![...objects, ...accounts, hostText(row.actor_text)]
      .some(name => name.toLowerCase() === value.toLowerCase()));
  const nextCode = record(messages.next_text).code;
  const action = nextCode === "security.problems.presentation.default_next"
    ? ""
    : displayText(row.next_text ?? row.recommended_action, nextCode);
  const description = whatCode === "security.problems.presentation.default_what"
    ? ""
    : displayText(row.what_happened, whatCode);
  const why = whyCode === "security.problems.presentation.default_why"
    ? ""
    : displayText(row.why_text ?? row.why_it_matters, whyCode);
  const own = displayText(row.own_text, record(messages.own_text).code);
  const first = asText(row.first_seen_utc), last = asText(row.last_seen_utc);
  const cohort = row.problem_cohort;
  return {
    id: Number(row.id), state: stateOf(asText(row.status)), severity: row.severity, category: category(rule), title, cardTitle, guessGroup, isMember,
    objects, accounts, links, related, accountCount, addressCount, sourceCounts,
    actors: isAttack ? origins : [hostText(row.actor_text)].filter(Boolean),
    objectCount: isAttack ? addressCount : null,
    assignee: asText(row.assigned_to), cohort: Array.isArray(cohort) && cohort.length ? JSON.stringify(cohort) : asText(cohort),
    isAttack, ntlm, fileEpisode: rule === "semantic.qw.file-ransom",
    evidence: asCount(isAttack ? attack.event_count : row.evidence_total), occurrences: asCount(row.occurrence_count) ?? 1,
    first, last, until: asText(row.deferred_until),
    groupTitle: [title, group || objects[0]].filter((value, i) => value && (i === 0 || !title.toLowerCase().includes(value.toLowerCase()))).join(" · "),
    originalIdentities: technicalIdentity.test(asText(row.entity_identifiers)) ? hostText(row.entity_identifiers) : "",
    mainFact: asText(row.queue_fact),
    factAt: asText(row.queue_fact_at_utc),
    description,
    why,
    own,
    action,
    successfulBrute: brute && !spray && !guessGroup && attack.successful_sign_in === true,
    rule: displayText(row.rule_name, record(messages.rule_name).code) || EMPTY_VALUE,
    attack: isAttack ? {
      address_count: addressCount, event_count: attempts,
      first: asText(attack.first) || null, last: asText(attack.last) || null,
      successful_sign_in: attack.successful_sign_in === true,
      successful_sign_in_count: asCount(attack.successful_sign_in_count),
    } : null,
    history: Array.isArray(row.status_history) ? row.status_history.map(record).filter((entry) =>
      !(entry.changed_by === "semantic-worker" && entry.note === "created from enabled semantic scenario")) : [],
  };
}

function attackFact(row: Problem) {
  if (!row.attack) return "";
  const details = passwordAttackDetails(row.attack, row.first, row.last, { omitUnknown: true });
  const accounts = row.accountCount, attempts = row.attack.event_count;
  if (accounts == null || attempts == null) return Object.values(details).filter(Boolean).join(" · ");
  return [t(`problems.queue.attackAccounts.${quantityForm(accounts)}`, { count: formatNumber(accounts) }),
    t(`problems.queue.attackAttempts.${quantityForm(attempts)}`, { count: formatNumber(attempts) }),
    details.duration, details.signIns].filter(Boolean).join(" · ");
}

function cardValues(row: Problem, values: string[], total: number | null = null) {
  const extra = (total ?? 0) - values.length;
  if (!values.length && extra <= 0) return EMPTY_VALUE;
  return <>{values.map((name, index) => {
    const href = row.links.get(name.toLowerCase());
    return <span key={name}>{index > 0 && ", "}{href ? <a href={href}>{name}</a> : name}</span>;
  })}{extra > 0 && " " + t("problems.drawer.more", { count: formatNumber(extra) })}</>;
}

function timeLabel(value: string, zone: string, compact = false) {
  if (!value || !Number.isFinite(Date.parse(value))) return EMPTY_VALUE;
  return formatDateTime(value, zone, { withTime: true, withYear: !compact, seconds: true });
}

function historyAction(entry: RecordRow, zone: string) {
  const rawNote = asText(entry.note);
  if (entry.new_status === "closed" && entry.changed_by === "SLI") {
    const reason = automaticClosureReason(rawNote);
    if (reason) return reason;
  }
  if (entry.new_status === "closed" && (entry.changed_by === "SLI" || entry.changed_by === "system" || entry.changed_by === "semantic-worker")) {
    if (rawNote === "password_rule_replaced420") return t("problems.queue.ruleReplaced");
    if (/^(?:password_rule_merged420|problem_campaign_merged444):[0-9]+$/u.test(rawNote)) return t("problems.queue.problemMerged");
  }
  let note = rawNote;
  let decision: RecordRow = {};
  if (rawNote.startsWith("sli.queue:")) {
    try { decision = record(JSON.parse(rawNote.slice("sli.queue:".length))); note = asText(decision.comment); } catch { /* Preserve the original note. */ }
  }
  const classification = asText(decision.classification);
  const reason = classification === "fixed" || classification === "expected" || classification === "false_positive" ? t(`problems.queue.reason.${classification}`) : "";
  const statuses = [entry.old_status, entry.new_status].flatMap((value) => typeof value === "string" ? [value === "deferred" ? stateName("deferred") : statusLabel(value)] : []);
  const until = asText(decision.until);
  const assignment = decision.assignment_changed ? t("problems.queue.assignment", { from: text(decision.old_assignee), to: text(decision.new_assignee) }) : "";
  if (entry.changed_by === "system" && note === "created from event") note = t("reports.problemLifecycle.createdFromEvent");
  if (entry.changed_by === "system" && note === "repeat evidence added") note = t("reports.problemLifecycle.repeatEvidence");
  if (note === "risk_acceptance_expired") note = t("reports.risk.expired");
  if (note === "risk_acceptance_revoked") note = t("reports.risk.revoked");
  return [statuses[0] === statuses[1] && assignment ? "" : [...new Set(statuses)].join(" → "), reason, assignment, until && timeLabel(until, zone), note].filter(Boolean).join(" · ");
}

function setOpenEntityScope(params: URLSearchParams, entity: string | null) {
  if (entity) {
    params.set("entity_id", entity);
    params.set("population", "open");
  }
}

export function ProblemsQueue({ definition, initialSearch, startScreen: showOverview = false }: { definition: ReportDefinitionDto; initialSearch?: string; startScreen?: boolean }) {
  const { timeZone: preference } = useTimeZone();
  const access = useEffectiveAccess();
  const canManage = Boolean(access?.capabilities.includes("investigations.manage"));
  const ownerAllowed = definition.params.some(({ key }) => key === "queue_assignee");
  const router = useRouter({ warn: false });
  const workspace = useWorkspacePeriod();
  const [initial] = useState(() => new URLSearchParams(initialSearch ?? window.location.search));
  const [localSearch, setLocalSearch] = useState<string>();
  const route = new URLSearchParams(router?.history.location.search ?? localSearch ?? initialSearch ?? window.location.search);
  const linkedGroup = route.has("cohort") ? asText(route.get("group_name")) : "";
  const startScreen = showOverview && !linkedGroup;
  const activityFrom = route.get("activity_from") ?? (route.get("trend_bucket") === "1" ? route.get("created_from") : null);
  const activityTo = route.get("activity_to") ?? (route.get("trend_bucket") === "1" ? route.get("created_to") : null);
  const activityBucket = Boolean(activityFrom && activityTo);
  const clearBucket = () => {
    route.delete("activity_from"); route.delete("activity_to"); route.delete("trend_anchor");
    if (route.get("trend_bucket") === "1") {
      route.delete("created_from"); route.delete("created_to"); route.delete("trend_bucket");
    }
  };
  const population = route.get("population");
  const status = route.get("status");
  const linkedFrom = route.get("time_from");
  const linkedTo = route.get("time_to");
  const linkedZone = route.get("tz");
  const fixedOpen = route.get("queue_view") === "open" && linkedFrom && linkedTo && !activityBucket
    && (!route.has("period") || route.get("period") === "custom")
    ? { preset: "custom" as const, from: linkedFrom, to: linkedTo } : null;
  const exactReport = !activityBucket && !route.has("queue_view") && !route.has("entity_id")
    && (population !== null || (linkedFrom !== null && linkedTo !== null && (status !== null || linkedZone !== null)));
  const timeZone = (fixedOpen || exactReport || linkedGroup || route.get("period") === "custom") && linkedZone && isValidTimeZone(linkedZone) ? linkedZone
    : preference === "browser" ? browserTimeZone() : preference;
  const openEntity = population === "open" ? route.get("entity_id") : null;
  const tabs = startScreen ? homeViews : views;
  const view: View = activityBucket ? "open" : tabs.find((item) => item === route.get("queue_view"))
    ?? (route.get("queue") === "in_work" || status === "active" || status === "review" ? "active"
      : route.get("risk") === "accepted" ? "deferred"
      : status === "closed" || status === "false_positive" ? "resolved"
      : status === "new" || status === "confirmed" || status === "repeated" || population === "attention" ? "open"
      : exactReport ? "all"
      : ["id", "problem", "entity_id", "cohort", "created_from", "created_to"].some((key) => route.has(key)) ? "all" : startScreen ? "current" : "open");
  const domain = route.get("domain_id") ?? route.get("domain")
    ?? (exactReport || route.get("scope") === "all" || (!router && !startScreen) ? "" : String(definition.default_domain_id ?? ""));
  const severity = route.get("severity") ?? "";
  const owner = route.get("queue_assignee") ?? (route.get("queue") === "unassigned" ? "-" : "");
  const search = route.get("q") ?? "";
  const [draft, setDraft] = useState(search);
  useEffect(() => setDraft(search), [search]);
  const [localPeriod, setLocalPeriod] = useState<PeriodValue>(() =>
    readWorkspacePeriod(queuePath, initial.toString(), timeZone) ?? defaultWorkspacePeriod);
  const period = fixedOpen ?? workspace?.period ?? localPeriod;
  const [refreshAt, setRefreshAt] = useState(() => new Date(Math.floor(Date.now() / 1000) * 1000));
  const [priorPeriod, setPriorPeriod] = useState<PeriodValue | null>(null);
  const historicalLink = activityBucket || ["created_from", "created_to", "closed_from", "closed_to"].some((key) => route.has(key));
  const { preset, from, to } = period;
  const savedAnchor = Date.parse(route.get("trend_anchor") ?? "");
  const chosenPeriodFields = useMemo(() => workspacePeriodSearch(queuePath, { preset, from, to }, timeZone,
    Number.isFinite(savedAnchor) && savedAnchor <= Date.now() ? new Date(savedAnchor) : refreshAt),
    [preset, from, to, savedAnchor, refreshAt, timeZone]);
  const periodFields = (fixedOpen || (exactReport && !route.has("period")) || (historicalLink && route.get("period") === "custom")) && linkedFrom && linkedTo
    ? { time_from: linkedFrom, time_to: linkedTo } : chosenPeriodFields;
  const fold = route.get("collapse") !== "off" && route.get("fold") !== "false";
  const [tableSettingsTarget, setTableSettingsTarget] = useState<HTMLDivElement | null>(null);
  const [narrow, setNarrow] = useState(false);
  const observeHome = useCallback((toolbar: HTMLDivElement | null) => {
    const report = toolbar?.closest(".sli-ds-report");
    if (!report || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(([entry]) => setNarrow(entry.contentRect.width < 960));
    observer.observe(report);
    return () => observer.disconnect();
  }, []);
  const preferences = useQueuePreferences(`sli.problems.layout.${access?.subject?.type}.${access?.subject?.id ?? access?.subject?.username}`, startScreen && narrow);
  const size = pageSizes.find((size) => String(size) === route.get("limit")) ?? 50;
  const requestedPage = Number(route.get("page"));
  const startPage = Number.isSafeInteger(requestedPage) && requestedPage > 1 && requestedPage <= 2147483647 ? requestedPage : 1;
  const [sort, setSort] = useState<SortState>({ field: "severity", direction: "desc" });
  const [page, setPage] = useState<{ key: string; cursors: string[] }>({ key: "", cursors: [] });
  const [expanded, setExpanded] = useState<number | null>(null);
  const [selected, setSelected] = useState<number | null>(() => {
    const id = Number(initial.get("problem") ?? initial.get("id"));
    return Number.isSafeInteger(id) && id > 0 ? id : null;
  });
  const [showEvents, setShowEvents] = useState(false);
  const [checked, setChecked] = useState<number[]>([]);
  const queueTable = useRef<HTMLDivElement>(null);
  const returnToProblem = useRef<number | null>(null);
  const clearRows = () => { setPage({ key: "", cursors: [] }); setExpanded(null); setSelected(null); setChecked([]); };
  const writeSearch = (params: URLSearchParams, push = false) => {
    const location = router?.history.location ?? window.location;
    const search = params.size ? `?${params}` : "";
    const url = `${location.pathname}${search}${location.hash}`;
    if (router) {
      if (push) router.history.push(url);
      else router.history.replace(url);
    } else if (push) window.history.pushState(window.history.state, "", url);
    else window.history.replaceState(window.history.state, "", url);
    if (!router) setLocalSearch(search);
  };
  useEffect(() => {
    const params = new URLSearchParams(initialSearch ?? window.location.search);
    const id = Number(params.get("problem") ?? params.get("id"));
    setSelected(Number.isSafeInteger(id) && id > 0 ? id : null);
  }, [initialSearch]);
  const changeView = (next: string) => {
    const chosen = tabs.find((item) => item === next);
    if (!chosen || (chosen === view && !exactReport)) return;
    changeFilter("queue_view", chosen);
  };
  const changeFilter = (key: string, value: string) => {
    if (["q", "queue_assignee", "severity", "queue_view"].includes(key)) clearBucket();
    if (key === "queue_view" && exactReport) {
      route.delete("status");
      route.delete("population");
      if (!domain) route.set("scope", "all");
    }
    if (value) route.set(key, value);
    else route.delete(key);
    if (key === "queue_assignee") route.delete("queue");
    if (key === "cohort" && !value) { route.delete("group_name"); route.delete("fold"); }
    route.delete("page");
    writeSearch(route);
    clearRows();
  };
  const params = new URLSearchParams({ tz: timeZone, limit: String(size), direction: sort.direction });
  if (exactReport) {
    if (status) params.set("status", status);
    if (population) params.set("population", population);
  } else {
    params.set("queue_view", view);
    if (linkedGroup && view === "resolved" && (status === "closed" || status === "false_positive")) params.set("status", status);
  }
  if (sort.field !== "severity" || sort.direction !== "desc") params.set("sort", sort.field);
  if (domain) params.set("domain", domain);
  if (severity) params.set("severity", severity);
  if (owner && ownerAllowed) params.set("queue_assignee", owner);
  if (search && definition.params.some(({ key }) => key === "q")) params.set("q", search);
  if (!fold) params.set("fold", "false");
  for (const key of ["entity_id", "cohort", "rule_code", "file_check", "created_from", "created_to", "closed_from", "closed_to", "show_suppressed", "risk"]) {
    if (activityBucket) break;
    const value = route.get(key);
    if (value && value !== "accepted" && definition.params.some((param) => param.key === key)) params.set(key, value);
  }
  if (activityBucket && activityFrom && activityTo) {
    params.set("activity_from", activityFrom);
    params.set("activity_to", activityTo);
  }
  setOpenEntityScope(params, openEntity);
  // Object cards count all open findings, including those last seen before the workspace period.
  if ((!openEntity || route.has("period") || linkedFrom) && periodFields?.time_from && periodFields.time_to) {
    params.set("time_from", periodFields.time_from);
    params.set("time_to", periodFields.time_to);
  }
  if (startPage > 1 && definition.params.some(({ key }) => key === "page")) params.set("page", String(startPage));
  const base = params.toString();
  const sidebarSearch = route.toString();
  const cursors = page.key === base ? page.cursors : [];
  const cursor = cursors.at(-1);
  const list = useQuery({ queryKey: ["report-v2", "data", definition.key, base, cursor, access], retry: false, queryFn: () => {
    const params = new URLSearchParams(base);
    if (cursor) params.set("cursor", cursor);
    return api.reportV2Data(definition.key, params);
  } });
  const result = list.data;
  const showAssignment = ownerAllowed && result?.series?.show_assignment === true;
  const rows = (result?.items ?? []).map((row) => problemRow(row));
  const representative = rows.find((row) => row.id === expanded);
  const memberParams = (row: Problem, cursor?: string | null) => {
    const params = new URLSearchParams(base);
    params.set("cohort", row.cohort);
    params.delete("activity_from");
    params.delete("activity_to");
    params.set("limit", "200");
    params.delete("page");
    if (cursor) params.set("cursor", cursor);
    const state = row.state;
    if (!exactReport) {
      params.set("queue_view", state === "new" ? "open" : state === "closed" || state === "false_positive" ? "resolved" : state);
      if (state === "closed" || state === "false_positive") params.set("status", state);
    }
    if (showAssignment) params.set("queue_assignee", row.assignee || "-");
    return params;
  };
  const members = useInfiniteQuery({ queryKey: ["report-v2", "data", definition.key, "members", base, representative?.cohort, representative?.state, representative?.assignee], retry: false,
    enabled: Boolean(representative?.cohort), queryFn: ({ pageParam }) => api.reportV2Data(definition.key, memberParams(representative!, pageParam)),
    initialPageParam: null as string | null, getNextPageParam: (page) => page.has_more ? page.next_cursor : null });
  const expandedRows = members.data?.pages.flatMap((page) => page.items.map((row) => problemRow(row, true)))
    .filter((member) => member.state === representative?.state) ?? [];
  const visibleRows = rows.flatMap((row) => row.id !== expanded ? [row] : [row, ...expandedRows]);
  const visibleChecked = checked.filter((id) => visibleRows.some((row) => row.id === id));
  const currentSelection = useRef(visibleChecked);
  useEffect(() => { currentSelection.current = visibleChecked; });
  // Direct links keep the full page. Quick view leaves the route and scroll position intact.
  const preview = startScreen && selected !== null && !route.has("problem") && !route.has("id");
  const groupedDetails = preview ? fold && selected !== expanded && rows.some((row) => row.id === selected && row.cohort)
    : route.get("group") === "1";
  const detailRows = groupedDetails ? rows : visibleRows.filter((row) => row !== representative);
  const listed = detailRows.find((row) => row.id === selected && (groupedDetails || !row.guessGroup));
  const detailScope = groupedDetails ? base : "";
  const details = useQuery({ queryKey: ["report-v2", "data", definition.key, "finding", selected, domain, timeZone, openEntity, detailScope], retry: false, enabled: selected !== null,
    queryFn: async () => {
      const params = new URLSearchParams({ queue_view: "all", tz: timeZone });
      params.set("id", String(selected));
      params.set("limit", "1");
      if (domain) params.set("domain", domain);
      setOpenEntityScope(params, openEntity);
      const find = async (query: URLSearchParams) => (await api.reportV2Data(definition.key, query))
        .items.find((item) => Number(item.id) === selected);
      if (groupedDetails) {
        const groupParams = new URLSearchParams(detailScope);
        params.forEach((value, key) => groupParams.set(key, value));
        groupParams.set("fold", "true");
        groupParams.delete("page");
        try {
          const group = await find(groupParams);
          if (group) return { item: group, grouped: true, domain };
        } catch (error) {
          if (error instanceof ApiResponseError && [401, 403].includes(error.status)) throw error;
        }
      }
      const item = await find(params);
      if (item) return { item, grouped: false, domain };
      if (!domain) return null;
      // A linked problem can be outside the selected domain; without one the server applies the reader's rights.
      const anyDomain = new URLSearchParams(params);
      anyDomain.delete("domain");
      const outside = await find(anyDomain);
      return outside ? { item: outside, grouped: false, domain: "" } : null;
    } });
  const detailRow = details.data ? problemRow(details.data.item) : null;
  const detailDomain = details.data?.domain ?? domain;
  const notFound = !details.isPending && !details.isError;
  const missingDetails = details.isPending ? <StateView state="loading"/>
    : notFound ? <p role="status">{t("problem.case.err.finding_not_found")}</p>
    : details.error instanceof ApiResponseError && [401, 403].includes(details.error.status) ? <StateView state="denied"/>
    : <StateView state="error" detail={t("problems.queue.detailsFailed")} onRetry={() => void details.refetch()}/>;
  const active = detailRow && listed && groupedDetails && !details.data?.grouped
    ? { ...listed, links: detailRow.links, related: detailRow.related, history: detailRow.history, originalIdentities: detailRow.originalIdentities,
      description: detailRow.description || listed.description, why: detailRow.why || listed.why, own: detailRow.own || listed.own, action: detailRow.action || listed.action,
      cohort: detailRow.cohort || listed.cohort, occurrences: Math.max(detailRow.occurrences, listed.occurrences) }
    : detailRow ?? listed;
  const position = listed ? detailRows.indexOf(listed) : -1;
  const denied = list.error instanceof ApiResponseError && [401, 403].includes(list.error.status) || result?.state === "denied";
  const error = list.isError || result?.state === "error";
  const firstAdSource = useFirstAdSource(initial, !startScreen && initial.size === 0 && !cursor && !domain
    && view === "open" && !severity && !owner && !search
    && definition.access?.allowed !== false && list.isSuccess && !list.isFetching && isEmptyFirstAdReportResult(result));
  const periodParams = periodFields?.time_from && periodFields.time_to
    ? new URLSearchParams({ period: "custom", from: periodFields.time_from, to: periodFields.time_to, tz: timeZone }) : null;
  if (domain) periodParams?.set("domain_id", domain);
  const contextParams = periodParams && new URLSearchParams(periodParams);
  contextParams?.set("section", "context");
  const startEnabled = startScreen && !denied && definition.access?.allowed !== false && (preview || selected === null);
  const home = useHomeContext(contextParams, startEnabled);
  const login = home.context.data?.since_previous_login;
  // Count exactly the same admitted queue rows that the two links will open.
  const since = useQuery({
    queryKey: ["report-v2", "data", definition.key, "since", base, login?.from, login?.to, access],
    enabled: startEnabled && !!login && !historicalLink && !exactReport && !home.context.isError,
    retry: false,
    queryFn: async () => {
      if (!login) return null;
      const read = async (field: "created" | "closed") => {
        const filter = new URLSearchParams(base);
        filter.delete("page");
        filter.set("queue_view", field === "created" ? "all" : "resolved");
        filter.set(field + "_from", login.from);
        filter.set(field + "_to", login.to);
        filter.set("limit", "1");
        const response = await api.reportV2Data(definition.key, filter);
        if (response.state !== "ok" && response.state !== "empty") return null;
        filter.delete("limit");
        if (!domain) filter.set("scope", "all");
        filter.set("period", "custom");
        return { count: asCount(response.filtered_count), href: "/app" + queuePath + "?" + filter };
      };
      const [created, closed] = await Promise.all([read("created"), read("closed")]);
      if (created?.count == null || closed?.count == null) return null;
      return { ...login, new_count: created.count, closed_count: closed.count, new_href: created.href, closed_href: closed.href };
    },
  });
  const user = access?.subject?.id ?? access?.subject?.username;
  const setBadges = useContext(SidebarCountsContext);
  const trendKey = user == null ? null : `sli.problems.trend.hidden.${access?.subject?.type}.${user}`;
  const [choice, setChoice] = useState<{ key: string | null; hidden: boolean }>();
  const savedHidden = trendKey ? localStorage.getItem(trendKey) : null;
  const hidden = choice?.key === trendKey ? choice.hidden : savedHidden === null ? narrow : savedHidden === "true";
  const toggleTrend = () => {
    setChoice({ key: trendKey, hidden: !hidden });
    if (trendKey) localStorage.setItem(trendKey, String(!hidden));
  };
  const trendParams = periodParams && new URLSearchParams(periodParams);
  if (!fold) trendParams?.set("fold", "false");
  const trend = useQuery({
    queryKey: ["home", "trend", getLocale(), access, trendParams?.toString()],
    queryFn: () => api.problemsTrend(trendParams!), retry: false, staleTime: 30_000,
    enabled: startEnabled && trendParams !== null,
  });
  const bucketIndex = trend.data?.items.findIndex((item, index, items) => Date.parse(item.at) === Date.parse(activityFrom ?? "")
    && Date.parse(items[index + 1]?.at ?? trend.data!.to) === Date.parse(activityTo ?? "")) ?? -1;
  const contextResult = startEnabled && !home.context.isError && !home.context.isFetching ? home.context.data : undefined;
  const reportDomain = route.get("scope") !== "all" && Number.isSafeInteger(Number(domain)) && Number(domain) > 0
    && Number(domain) === contextResult?.domain_id ? Number(domain) : undefined;
  const contextCounts = reportDomain ? contextResult?.sidebar_counts : undefined;
  const failed = confirmedSidebarCount(contextCounts?.ad_failures);
  const total = confirmedSidebarCount(contextCounts?.ad_total);
  const adState = contextCounts?.ad_failures_state;
  const adFailuresState = adState === "partial" || adState === "stale" ? adState : undefined;
  const adCounts = reportDomain && failed && total && failed <= total && (adState == null || adFailuresState)
    ? { domain: reportDomain, failed, total } : undefined;
  useEffect(() => {
    if (!startScreen) return;
    const problemSearch: SidebarCounts["problemSearch"] = { queue_view: "current", ...(domain ? { domain: Number(domain) } : { scope: "all" }),
      ...(!fold ? { collapse: "off" } : {}) };
    // Dedicated navigation counts describe the main, unfiltered destination. A narrowed queue has its own tab counts.
    const queueParams = new URLSearchParams(base);
    const filtered = [...queueParams.keys()].some(key => !["tz", "limit", "direction", "queue_view", "sort", "domain", "fold", "time_from", "time_to", "page"].includes(key));
    const ready = startEnabled && !list.isError && !list.isFetching && (result?.state === "ok" || result?.state === "empty") && !filtered;
    setBadges({ search: sidebarSearch, access, problemSearch, reportDomain, adFailuresState, counts: {
      problems: ready ? confirmedSidebarCount(record(result?.series?.queue_counts).current) : undefined,
      "security-events": confirmedSidebarCount(contextCounts?.domain_changes),
      "ad-report": adCounts?.failed,
    } });
    return () => setBadges({});
  }, [setBadges, startScreen, startEnabled, domain, fold, base, list.isError, list.isFetching, result,
    home.context.data, home.context.isError, home.context.isFetching, sidebarSearch, access]);
  const changeBucket = (index: number) => {
    if (index < 0 || index === bucketIndex) {
      clearBucket();
    } else if (trend.data) {
      const bucket = trendBucket(trend.data, index, timeZone);
      clearBucket();
      for (const key of ["created_from", "created_to", "closed_from", "closed_to", "entity_id", "population", "status", "cohort", "rule_code", "file_check",
        "show_suppressed", "risk", "q", "queue_assignee", "queue", "severity"]) route.delete(key);
      route.set("activity_from", bucket.from);
      route.set("activity_to", bucket.to);
      route.set("queue_view", "open");
      if (period.preset !== "custom") route.set("trend_anchor", trend.data.to);
    }
    route.delete("page");
    writeSearch(route);
    clearRows();
  };
  const counter = (value: string) => {
    if (exactReport) {
      route.delete("status");
      route.delete("population");
      if (!domain) route.set("scope", "all");
    }
    route.set("queue_view", "open");
    route.delete("closed_from");
    route.delete("closed_to");
    changeFilter("severity", severity === value && view === "open" ? "" : value);
  };
  const refresh = () => {
    setChecked([]);
    if (period.preset !== "custom" && !route.has("trend_anchor")) {
      setRefreshAt(new Date(Math.floor(Date.now() / 1000) * 1000));
      setPage({ key: "", cursors: [] });
      if (historicalLink) void list.refetch();
    } else {
      void list.refetch();
      if (startEnabled) void trend.refetch();
      if (startEnabled) { home.refresh(); if (since.isEnabled) void since.refetch(); }
    }
  };

  const incomplete = (result?.state === "not_collected" || result?.state === "partial" || result?.state === "stale" || result?.state === "processing") && rows.length === 0;
  const counts = incomplete ? {} : record(result?.series?.queue_counts);
  const names = new Set([...(result?.filter_options?.queue_assignee?.map(({ value }) => value) ?? []), ...rows.map((row) => row.assignee), owner]);
  const assignees = [...names].filter((name) => name && name !== "-").sort();
  const showOwnerFilter = showAssignment && (assignees.length > 0 || owner !== "");
  const client = useQueryClient();
  const { openModal, closeModal } = useOverlays();
  const update = useMutation({ mutationFn: (payload: Decision) => api.decideProblems(payload), onSuccess: async () => {
    closeModal(); setChecked([]);
    await Promise.all([client.invalidateQueries({ queryKey: ["report-v2", "data", definition.key] }), client.invalidateQueries({ queryKey: ["home"] })]);
  } });
  const isCollapsedCohort = (row: Problem) => fold && !row.isMember && Boolean(row.cohort) && row.occurrences > 1;
  const countSelectedProblems = (selectedIds: number[], candidates: Problem[], respectFold = true) => {
    const parentChecked = representative ? selectedIds.includes(representative.id) : false;
    const expandedMemberIds = new Set(expandedRows.map((row) => row.id));
    let total = 0;
    for (const id of new Set(selectedIds)) {
      const row = candidates.find((item) => item.id === id);
      if (!row) { total += 1; continue; }
      if (row.isMember && parentChecked && expandedMemberIds.has(row.id)) continue;
      if ((respectFold ? isCollapsedCohort(row) : !row.isMember && Boolean(row.cohort) && row.occurrences > 1)) {
        total += row.occurrences;
      } else {
        total += 1;
      }
    }
    return total;
  };
  const selectedProblemCount = countSelectedProblems(visibleChecked, visibleRows, true);
  const decide = (kind: "state" | "assign" | "defer", ids: number[], choose?: State, groupCandidates?: Problem[]) => {
    if (!canManage || !ids.length) return;
    update.reset();
    const pool = groupCandidates ?? rows;
    const groups = pool.filter((row) => (groupCandidates
      ? !row.isMember && Boolean(row.cohort) && row.occurrences > 1
      : isCollapsedCohort(row)) && ids.includes(row.id));
    const decisionCount = countSelectedProblems(ids, groupCandidates ?? visibleRows, !groupCandidates);
    const save = async (decision: Decision): Promise<string | null> => {
      try {
        if (groups.length) {
          const passwordGroups: Record<string, number[]> = {};
          const cohortGroups: Record<string, number[]> = {};
          const resolved = await Promise.all(groups.map(async (row) => {
            const memberIds = new Set<number>();
            const cursors = new Set<string>();
            let cursor: string | null = null;
            do {
              const page = await api.reportV2Data(definition.key, memberParams(row, cursor));
              for (const item of page.items) if (stateOf(asText(item.status)) === row.state) memberIds.add(Number(item.id));
              cursor = page.has_more ? page.next_cursor : null;
              if (page.has_more && (!cursor || cursors.has(cursor))) throw new Error("cohort_changed");
              if (cursor) cursors.add(cursor);
            } while (cursor);
            if (!memberIds.has(row.id) || memberIds.size !== row.occurrences) return { row, error: true as const, ids: [] as number[] };
            return { row, error: false as const, ids: Array.from(memberIds) };
          }));
          if (resolved.some((entry) => entry.error)) return t("problems.queue.cohortChanged");
          for (const entry of resolved) {
            if (entry.row.guessGroup) passwordGroups[String(entry.row.id)] = entry.ids;
            else cohortGroups[String(entry.row.id)] = entry.ids;
          }
          if (Object.keys(passwordGroups).length) decision.password_guess_groups = passwordGroups;
          if (Object.keys(cohortGroups).length) decision.cohort_groups = cohortGroups;
        }
        if (!groupCandidates && decision.ids.some((id) => !currentSelection.current.includes(id))) return t("problems.queue.cohortChanged");
        await update.mutateAsync(decision);
        return null;
      } catch (err) {
        if (err instanceof ApiResponseError && (err.status === 409 && err.code === "cohort_changed")) {
          return t("problems.queue.cohortChanged");
        }
        if (err instanceof Error && err.message === "cohort_changed") {
          return t("problems.queue.cohortChanged");
        }
        return t("problems.queue.saveFailedAtomic");
      }
    };
    openModal({ title: t(`problems.queue.action.${kind}`), bodyOwnsForm: true, body: <DecisionForm kind={kind} choose={choose} ids={ids} count={decisionCount}
      current={ids.length === 1 && ids[0] === active?.id ? active?.assignee : undefined} zone={timeZone} onSave={save}/> });
  };
  const listSearch = new URLSearchParams(route);
  listSearch.delete("id");
  listSearch.delete("problem");
  listSearch.delete("group");
  const detailSearch = (id: number, isMember = false) => {
    const params = new URLSearchParams(listSearch);
    params.set("problem", String(id));
    if (!isMember && fold && rows.some((row) => row.id === id && row.cohort)) params.set("group", "1");
    return params;
  };
  const select = (id: number | null, events = false, isMember = false) => {
    setShowEvents(events);
    setSelected(id);
    if (preview || (startScreen && selected === null)) return;
    if (id !== null) writeSearch(detailSearch(id, isMember), selected === null);
    else if (selected !== null) writeSearch(listSearch);
  };
  const problemHref = (row: Problem) => (startScreen ? "/app/" : "/app" + queuePath) + "?" + detailSearch(row.id, row.isMember);
  const repeatsHref = (row: Problem) => {
    const query = memberParams(row);
    query.set("fold", "false");
    query.set("group_name", row.groupTitle);
    query.delete("limit");
    query.delete("direction");
    query.delete("sort");
    if (!domain) query.set("scope", "all");
    if (periodFields?.time_from && periodFields.time_to && !historicalLink) query.set("period", "custom");
    return `/app${queuePath}?${query}`;
  };
  const canExpand = (row: Problem) => fold && !row.isMember && Boolean(row.cohort) && row.occurrences > 1;
  const openRow = (row: Problem, events = false) => !(startScreen && events) && canExpand(row)
    ? setExpanded((current) => current === row.id ? null : row.id) : select(row.id, events, row.isMember);
  useEffect(() => {
    if (selected !== null) {
      returnToProblem.current = selected;
    } else if (queueTable.current && returnToProblem.current !== null) {
      queueTable.current.querySelector<HTMLAnchorElement>(`[data-problem-link="${returnToProblem.current}"]`)?.focus({ preventScroll: true });
      returnToProblem.current = null;
    }
  }, [selected, list.isLoading]);
  const selectColumn: TableColumn<Problem> = { key: "select", label: "", width: "var(--sli-space-10)",
    render: (row) => row.isMember && row.id === representative?.id ? null :
      <Checkbox aria-label={t("problems.queue.selectNumber", { id: row.id })} checked={visibleChecked.includes(row.id)}
        disabled={visibleChecked.length >= 200 && !visibleChecked.includes(row.id)}
        onClick={(event) => event.stopPropagation()}
        onChange={(event) => setChecked(event.target.checked ? [...visibleChecked, row.id] : visibleChecked.filter((id) => id !== row.id))}/> };
  const evidenceColumn: TableColumn<Problem> = {
    key: "evidence", align: "end", width: "11%", wrap: true,
    label: t(rows.some((row) => row.isAttack) ? "problems.queue.evidenceOrAttempts" : "problems.queue.evidence"),
    render: (row) => {
      if (row.evidence === null) return EMPTY_VALUE;
      const label = row.isAttack ? t("problems.queue.attemptTotal", { count: formatNumber(row.evidence) }) : eventQuantity(row.evidence);
      return <button className="sli-ds-link" type="button" aria-label={label} title={label}
        onClick={(event) => { event.stopPropagation(); openRow(row, true); }}>{formatNumber(row.evidence)}</button>;
    },
  };
  const actorLabel = rows.some(row => row.isAttack)
    ? t(rows.every(row => row.isAttack) ? "problems.queue.accounts" : "problems.queue.actorAccounts")
    : t("problems.queue.actor");
  const actorCell = (row: Problem) => row.isAttack ? queueValues(row.accounts, row.accountCount, 1) : queueValues(row.actors, null, 1);
  const columns: TableColumn<Problem>[] = [
    ...(canManage ? [selectColumn] : []),
    { key: "severity", label: t("problems.queue.severity"), sortable: true, width: "calc(var(--sli-space-10) * 2 + var(--sli-space-6))", render: (row) => <SeverityBadge severity={row.severity}/> },
    { key: "title", label: t("problems.queue.title"), render: (row) => {
      const detail = row.ntlm ? row.mainFact : attackFact(row);
      const grouped = canExpand(row);
      return <>
        {grouped ? <><Button variant="ghost" aria-expanded={expanded === row.id} aria-label={t(expanded === row.id ? "problems.queue.collapse" : "problems.queue.expand", { id: row.id })} onClick={(event) => { event.stopPropagation(); openRow(row); }}>{expanded === row.id ? "⌄" : "›"}</Button>
          <button className="sli-ds-link" type="button" title={row.title} aria-expanded={expanded === row.id}
            onClick={(event) => { event.stopPropagation(); openRow(row); }}>{row.title}</button></> :
        <a data-problem-link={row.id} title={row.title} href={problemHref(row)} onClick={(event) => {
          event.stopPropagation();
          if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
          event.preventDefault(); openRow(row);
        }}>{row.title}</a>}
        {grouped && !row.guessGroup && (!row.isAttack || row.occurrences !== row.evidence) ? <> ×{formatNumber(row.occurrences)}</> : null}
        {detail ? <span className="sli-ds-muted" title={detail} ref={(node) => {
          const cell = node?.closest("td");
          if (!cell) return;
          cell.title = detail;
          return () => cell.removeAttribute("title");
        }}> · {detail}</span> : null}
      </>;
    } },
    { key: "entities", label: t("problems.queue.object"), width: "11.5%", render: (row) => queueValues(row.objects, row.objectCount, row.isAttack ? 1 : 2) },
    { key: "actor", label: actorLabel, width: "calc(var(--sli-space-10) * 4)", render: actorCell },
    { key: "last_seen_utc", label: t("problems.queue.latest"), width: "11%", sortable: true, wrap: true, render: (row) => timeLabel(row.last, timeZone, true) },
    evidenceColumn,
    { key: "state", label: t("problems.queue.status"), width: "8%", render: (row) => stateName(row.state) },
    { key: "owner", label: t("problems.queue.owner"), width: "10.5%", value: (row) => row.assignee },
  ];
  const ids = [...new Set(visibleRows.map(({ id }) => id))];
  const homeColumns: TableColumn<Problem>[] = !startScreen ? [] : [
    ...(canManage ? [{ ...selectColumn, width: "var(--sli-home-select-width, 32px)", renderHeader: () =>
      <Checkbox aria-label={t("problems.queue.allVisible")} checked={ids.length > 0 && visibleChecked.length === ids.length}
        disabled={ids.length > 200} indeterminate={visibleChecked.length > 0 && visibleChecked.length < ids.length}
        onChange={(event) => setChecked(event.target.checked ? ids : [])}/> }] : []),
    { key: "severity", label: t("problems.queue.severity"), sortable: true, width: "var(--sli-home-severity-width, clamp(96px, 9cqw, 124px))",
      renderHeader: narrow ? () => <span className="sli-ds-sr-only">{t("problems.queue.severity")}</span> : undefined,
      render: (row) => {
        const label = row.severity === "critical" ? t("problems.queue.critical") : undefined;
        if (!narrow || !isSeverity(row.severity)) return <SeverityBadge severity={row.severity} label={label}/>;
        const word = label ?? t(`shell.severity.${row.severity}`);
        return <span className="sli-ds-severity" data-severity={row.severity} title={word}>
          <span className="sli-ds-severity__shape" aria-hidden="true"/>
          <span className="sli-ds-sr-only">{word}</span>
        </span>;
      } },
    { key: "last_seen_utc", label: t("problems.queue.latest"), sortable: true, width: "var(--sli-home-time-width, clamp(104px, 9cqw, 124px))", render: (row) => {
      const elapsed = preferences.visible("duration") ? duration(row) : EMPTY_VALUE;
      return <div data-queue-time title={timeLabel(row.last, timeZone)}>
        <span>{formatDateTime(row.last, timeZone, { withYear: false })}</span>
        {elapsed !== EMPTY_VALUE && <small>{elapsed}</small>}
      </div>;
    } },
    { key: "entities", label: t("problems.queue.object"), width: "var(--sli-home-object-width, clamp(94px, 12cqw, 190px))", render: (row) => row.objects.length
      ? <button className="sli-ds-link" type="button" title={row.objects.join(", ")} onClick={(event) => {
        event.stopPropagation();
        changeFilter("q", search === row.objects[0] ? "" : row.objects[0]);
      }}>{queueValues(row.objects, row.objectCount, 1)}</button> : EMPTY_VALUE },
    { key: "title", label: t("problems.queue.fact"), minWidth: "var(--sli-home-fact-width, clamp(220px, 22cqw, 334px))", render: (row) => {
      const attack = !row.ntlm && attackFact(row);
      const at = formatDateTime(row.factAt, timeZone, { withYear: false, seconds: true });
      const fact = attack || [row.mainFact, at !== EMPTY_VALUE ? `${t("home.time")}: ${at}` : ""].filter(Boolean).join(" · ")
        || (row.description !== row.title ? row.description : "");
      const source = narrow && !preferences.visible("actor") && !row.isAttack && row.actors[0];
      const extra = Math.max(row.actors.length, row.addressCount ?? 0) - 1;
      return <div data-queue-problem>
        <div>
          <a data-problem-link={row.id} title={row.title} href={problemHref(row)} onClick={(event) => {
            event.stopPropagation();
            if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
            event.preventDefault(); select(row.id, false, row.isMember);
          }}>{row.title}</a>
          {canExpand(row) && <a href={repeatsHref(row)} data-queue-repeats
            aria-label={t("problems.queue.openRepeats", { group: row.groupTitle, count: formatNumber(row.occurrences) })}
            onClick={(event) => event.stopPropagation()}>×{formatNumber(row.occurrences)}</a>}
        </div>
        <span title={fact}>{source && <span data-home-source title={source}>{source}
          {extra > 0 && " " + t("problems.queue.moreValues", { count: formatNumber(extra) })}</span>}{fact || (source ? null : EMPTY_VALUE)}</span>
      </div>;
    } },
    { key: "rule", label: t("problems.queue.category"), width: "var(--sli-home-category-width, clamp(84px, 10cqw, 162px))", render: (row) => <small title={row.category}>{row.category}</small> },
    { key: "actor", label: actorLabel, width: "var(--sli-home-source-width, clamp(98px, 10.5cqw, 176px))", render: actorCell },
    { ...evidenceColumn, label: t("problems.queue.attempts"), width: "var(--sli-home-attempts-width, clamp(75px, 6.7cqw, 94px))", wrap: false },
    { key: "state", label: t("problems.queue.status"), width: "var(--sli-home-state-width, clamp(100px, 8.4cqw, 104px))", render: (row) => {
      const label = stateName(row.state);
      return <span data-queue-state={row.state} title={label}>{label}</span>;
    } },
  ];
  const offset = (startPage + cursors.length - 1) * size;
  const availableColumns = startScreen ? homeColumns.filter(({ key }) => !optional.some((field) => field === key && !preferences.visible(field))) : columns.filter(({ key }) =>
    (key !== "owner" || showAssignment) && (key !== "evidence" || rows.some((row) => row.evidence !== null)));
  const homeTableStyle = startScreen ? {
    "--sli-home-table-min-width": `calc(${availableColumns.map(({ width, minWidth }) => width ?? minWidth ?? "0px").join(" + ")})`,
  } as CSSProperties : undefined;
  const count = incomplete ? null : result?.filtered_count;
  const totalPages = typeof count === "number" ? Math.max(1, Math.ceil(count / size)) : null;
  const viewFilters = <FilterChips label={t("problems.queue.views")} value={view}
    items={tabs.map((item) => ({ key: item, label: startScreen && item === "open" ? t("problems.queue.newTab") : t(`problems.queue.view.${item}`),
      count: asCount(counts[item]) === null ? startScreen ? EMPTY_VALUE : undefined : formatNumber(Number(counts[item])) }))}
    onChange={changeView}/>;
  const homeControls = startScreen && <div data-queue-tools>
    {viewFilters}
    {severity && <FilterChip onClick={() => changeFilter("severity", "")}>{severityOptions.includes(severity as typeof severityOptions[number])
      ? t(`shell.severity.${severity as typeof severityOptions[number]}`) : EMPTY_VALUE} ×</FilterChip>}
    {owner && <FilterChip onClick={() => changeFilter("queue_assignee", "")}>{owner === "-" ? t("security.problems.assignee.unassigned") : owner} ×</FilterChip>}
    <form onSubmit={(event) => { event.preventDefault(); changeFilter("q", draft.trim()); }}>
      <div data-queue-search>
        <svg aria-hidden="true" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
          <circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/>
        </svg>
        <input aria-label={t("problems.queue.lookup")} title={t("problems.queue.lookup")}
          type="search" maxLength={256} placeholder={t("problems.queue.lookup")}
          value={draft} onChange={(event) => { setDraft(event.target.value); if (!event.target.value) changeFilter("q", ""); }}/>
        <span aria-hidden="true" data-queue-search-short>{t("filters.search")}</span>
      </div>
      <Checkbox checked={fold} onChange={(event) => {
        route.delete("fold"); route.delete("groups");
        changeFilter("collapse", event.target.checked ? "" : "off");
      }}>{t("problems.queue.fold")}</Checkbox>
      <QueueOptions {...preferences}/>
    </form>
  </div>;
  const bulk = startScreen && visibleChecked.length > 0 && <div data-queue-bulk role="group" aria-label={t("problems.queue.bulk")}>
    <span>{t("problems.queue.selection")} <strong>{formatNumber(selectedProblemCount)}</strong></span>
    <Button onClick={() => decide("state", visibleChecked, "active")}>{t("problems.queue.work")}</Button>
    <Button onClick={() => decide("defer", visibleChecked)}>{t("problems.queue.snooze")}</Button>
    <Button variant="primary" onClick={() => decide("state", visibleChecked, "closed")}>{t("problems.queue.resolve")}</Button>
    <Button variant="ghost" onClick={() => setChecked([])}>{t("problems.queue.clear")}</Button>
  </div>;
  const controls = !denied ? startScreen ? <div data-home-toolbar ref={observeHome}>{homeControls}{bulk}</div> : <>
    <form className="sli-ds-list-filters sli-ds-list-toolbar" onSubmit={(event) => { event.preventDefault(); changeFilter("q", draft.trim()); }}>
      {definition.params.some(({ key }) => key === "q") ? <input aria-label={t("problems.queue.search")} type="search" maxLength={256} placeholder={t("problems.queue.search")} value={draft} onChange={(event) => { setDraft(event.target.value); if (!event.target.value) { changeFilter("q", ""); } }}/> : null}
      <Select label={t("problems.queue.severity")} value={severity} onChange={(value) => changeFilter("severity", value)}
          options={[{ value: "", label: t("problems.queue.anySeverity") }, ...severityOptions.map((value) => ({ value, label: t(`shell.severity.${value}`) }))]}/>
      {showOwnerFilter ? <div className="sli-ds-control-field"><span>{t("problems.queue.owner")}</span>
        <Select label={t("problems.queue.owner")} value={owner} onChange={(value) => changeFilter("queue_assignee", value)}
          options={[{ value: "", label: t("filters.any") }, { value: "-", label: t("security.problems.assignee.unassigned") },
            ...assignees.map((name) => ({ value: name, label: name }))]}/>
      </div> : null}

      {viewFilters}
      {linkedGroup && <FilterChip onClick={() => changeFilter("cohort", "")}>{linkedGroup} ×</FilterChip>}
      <Checkbox checked={fold} disabled={Boolean(linkedGroup)} onChange={(event) => {
        const next = event.target.checked;
        route.delete("fold");
        route.delete("page");
        if (next) route.delete("collapse");
        else route.set("collapse", "off");
        writeSearch(route);
        clearRows();
      }}>{t("problems.queue.fold")}</Checkbox>
      <span>{t(fold ? "problems.queue.groupUnit" : "problems.queue.findingUnit")}</span>
      <div className="sli-ds-header__actions">
        <div ref={setTableSettingsTarget}/>
      </div>
    </form>
    {visibleChecked.length ? <div className="sli-ds-list-toolbar" role="group" aria-label={t("problems.queue.bulk")}>
      <span>{t("problems.queue.selected", { count: selectedProblemCount })}</span><div className="sli-ds-header__actions">
        <Button onClick={() => decide("state", visibleChecked)}>{t("problems.queue.action.state")}</Button>
        {showAssignment ? <Button onClick={() => decide("assign", visibleChecked)}>{t("problems.queue.action.assign")}</Button> : null}
        <Button onClick={() => decide("defer", visibleChecked)}>{t("problems.queue.action.defer")}</Button>
      </div>
    </div> : null}
  </> : null;
  const footer = <Pager pageSize={{ value: size, options: pageSizes, onChange: (value) => {
    changeFilter("limit", String(value));
  } }}
    label={startScreen ? t("problems.queue.range", { from: rows.length ? offset + 1 : 0, to: rows.length ? offset + rows.length : 0, total: count == null ? EMPTY_VALUE : formatNumber(count) }) : t("table.page", { page: startPage + cursors.length, total: totalPages ?? EMPTY_VALUE })} busy={list.isFetching}
    onPrevious={cursors.length ? () => { setExpanded(null); setChecked([]); select(null); setPage({ key: base, cursors: cursors.slice(0, -1) }); }
      : startPage > 1 ? () => {
        if (startPage > 2) route.set("page", String(startPage - 1));
        else route.delete("page");
        writeSearch(route); clearRows();
      } : undefined}
    onNext={result?.next_cursor ? () => { setExpanded(null); setChecked([]); select(null); setPage({ key: base, cursors: [...cursors, result.next_cursor!] }); } : undefined}/>;

  const domainPicker = !denied ? <Select label={t("problems.queue.domain")} value={domain}
    onChange={(value) => {
      route.delete("domain_id");
      if (value) { route.set("domain", value); route.delete("scope"); }
      else { route.delete("domain"); route.set("scope", "all"); }
      route.delete("page");
      writeSearch(route); clearRows();
    }}
    options={[{ value: "", label: startScreen && definition.filter_options.domain?.length
      ? t("problems.trend.allDomains", { count: definition.filter_options.domain.length })
      : t("reports.filters.all_domains") }, ...(definition.filter_options.domain ?? [])]}/> : undefined;

  const canEvidence = !active?.fileEpisode && Boolean(definition.detail) && typeof definition.detail === "object" && definition.detail.query_available !== false;
  if (selected !== null && !preview) {
    if (!active) return <ReportLayout title={notFound ? t("problems.queue.problemNumber", { id: selected }) : definition.title} showDomain={false}
      actions={<Button autoFocus onClick={() => select(null)}>{t("problems.queue.closeDetails")}</Button>}>
      {missingDetails}
    </ReportLayout>;
    return <ProblemPanel key={active.id} row={active} detailError={details.isError}
      retryDetails={() => void details.refetch()} domain={detailDomain} zone={timeZone} openEntity={openEntity} canManage={canManage}
      canAssign={showAssignment} canEvidence={canEvidence}
      showEvents={showEvents}
      canHistory={!definition.access?.hidden_categories?.some((category) => category === "raw_evidence" || category === "identity_basic")}
      onClose={() => select(null)} previous={position > 0 ? () => select(detailRows[position - 1].id, false, detailRows[position - 1].isMember) : undefined}
      next={position >= 0 && position < detailRows.length - 1 ? () => select(detailRows[position + 1].id, false, detailRows[position + 1].isMember) : undefined}
      onChange={(kind, choose) => decide(kind, [active.id], choose, groupedDetails ? [active] : [])}/>;
  }

  const context = home.context.data;
  const title = startScreen ? t("shell.nav.problems") : definition.title;
  const noOpen = startScreen && (view === "open" || view === "current" && count === 0) && !exactReport && !search && !owner && !severity && !historicalLink && rows.length === 0
    && !incomplete && (view === "current" || (trend.data ? trendSeverities.every((key) => trend.data!.open_by_severity[key] === 0) : asCount(counts.open) === 0));
  const changePeriod = (value: PeriodValue) => {
    if (value.preset === "custom" && (!value.from || !value.to)) return;
    clearBucket();
    for (const key of ["created_from", "created_to", "closed_from", "closed_to"]) route.delete(key);
    if (exactReport && !population) route.set("population", "open");
    route.delete("page");
    if (!workspace) {
      for (const key of ["period", "from", "to", "time_from", "time_to"]) route.delete(key);
      for (const [key, field] of Object.entries(workspacePeriodSearch(queuePath, value, timeZone) ?? {})) route.set(key, field);
    }
    writeSearch(route);
    router?.history.flush();
    (workspace?.setPeriod ?? setLocalPeriod)(value);
    clearRows();
  };
  const updated = context?.updated_at && Number.isFinite(Date.parse(context.updated_at)) ? formatClockWithOffset(new Date(context.updated_at), timeZone) : null;
  return <><ReportLayout title={title} showDomain={false} domainPicker={domainPicker}
      periodPicker={startScreen && !denied ? <div className="sli-ds-segmented" role="group" aria-label={t("problems.trend.period")}>
        {(["24h", "7d", "30d"] as const).map(preset => <button key={preset} aria-pressed={preset === period.preset}
          onClick={() => { setPriorPeriod(null); changePeriod({ preset }); }}>{t(`period.${preset}`)}</button>)}
      </div> : undefined}
      actions={startScreen && !denied && <>
        <Button aria-label={t("shell.header.previousPeriod")} aria-pressed={priorPeriod !== null} disabled={!periodFields?.time_from || !periodFields.time_to} onClick={() => {
          if (priorPeriod) { changePeriod(priorPeriod); setPriorPeriod(null); return; }
          const from = Date.parse(periodFields!.time_from), to = Date.parse(periodFields!.time_to);
          setPriorPeriod(period);
          changePeriod({ preset: "custom", from: new Date(from - (to - from)).toISOString(), to: new Date(from).toISOString() });
        }}>‹ {t("problems.trend.previous")}</Button>
        <SinceLastLogin ad={adCounts} delta={since.isError || home.context.isError ? null : since.data ?? null}/>
        <div className="sli-ds-header-right">
          <span className="sli-ds-updated-stamp">{updated ? t("home.updated", { time: updated.time }) + " · " + updated.zone : EMPTY_VALUE}</span>
          <Button icon="refresh" disabled={list.isFetching} onClick={refresh}>{t("shell.header.refresh")}</Button>
          {!hidden && <Button variant="ghost" aria-expanded onClick={toggleTrend}>{t("problems.trend.hide")}</Button>}
        </div>
      </>}
      controls={denied ? {} : { refreshing: list.isFetching, onRefresh: startScreen ? undefined : refresh, period: {
        value: period, presets: workspacePeriodPresets, strictRange: true,
        precision: "datetime-local", showPrevious: false, showSelection: startScreen, onChange: (value) => {
          setPriorPeriod(null);
          changePeriod(value);
        },
      }}}
      state={denied ? "denied" : list.isLoading ? "loading" : error ? "error" : "ok"}
      busy={list.isFetching && !list.isLoading} stateView={denied ? <ReportDenied reportKey={definition.key} reason={startScreen && domain ? t("home.domainDenied") : undefined}/> : error ? <StateView state="error" detail={t("problems.queue.loadFailed")} onRetry={() => void list.refetch()}/> : undefined}
      metrics={startScreen && <>
        {home.onboarding}
        {hidden && <div data-home-counters>
          {trend.data && trendSeverities.map(key => {
            const count = formatNumber(trend.data.open_by_severity[key]);
            return <button key={key} type="button" className="sli-ds-link" aria-pressed={severity === key}
              aria-label={t(`problems.trend.count.${key}`, { count })} onClick={() => counter(key)}>
              <span className={`sli-ds-shape sli-ds-shape--${key}`} aria-hidden="true"/>
              {key === "critical" ? t("problems.trend.critical") : t(`shell.severity.${key}`)} <strong>{count}</strong>
            </button>;
          })}
          <Button variant="ghost" aria-expanded={false} onClick={toggleTrend}>{t("problems.trend.show")}</Button>
        </div>}
        <ProblemsTrend data={trend.data} zone={timeZone} hidden={hidden}
          counts={counts} onView={changeView} domain={definition.filter_options.domain?.find(item => item.value === domain)?.label}
          search={search} onObject={value => changeFilter("q", search === value ? "" : value)}
          onBucket={changeBucket} selected={bucketIndex} severity={severity} onSeverity={counter}
          failed={trend.isError} retry={() => void trend.refetch()}/>
        {activityBucket && activityFrom &&
          <div><FilterChip onClick={() => changeBucket(-1)}>{formatDateTime(activityFrom, timeZone,
            { withYear: false, withTime: trend.data?.bucket === "hour" })} ×</FilterChip></div>}
      </>}
      tabs={controls}>
      <div data-home-list={startScreen || undefined} data-comfortable={startScreen && preferences.comfortable || undefined}
        className={startScreen ? undefined : "sli-ds-report__views"} style={homeTableStyle}>
      {startScreen && rows.length === 0 ? <>
        <p role="status">{t(noOpen ? "problems.queue.noOpen" : incomplete ? "reports.states.not_collected.title" : "problems.queue.empty")}</p>
        {startPage > 1 ? footer : null}
      </> : <>
      <div ref={queueTable} data-problems-queue-table><DataTable caption={title}
        showEmptyColumns={startScreen} columns={startScreen ? availableColumns : availableColumns.map((column) => ({ ...column, hiddenByDefault: ["select", "title"].includes(column.key) ? undefined : false }))}
        rows={visibleRows} rowKey={(row) => row.isMember ? `member-${row.id}` : String(row.id)} preferenceKey={startScreen ? undefined : definition.key} columnsControlTarget={tableSettingsTarget}
        settingsLabel={t("problems.queue.tableSettings")} density="compact" densityOptions={startScreen ? undefined : ["compact", "standard"]}
        onRowClick={openRow} selectedKey={selected === null ? null : String(selected)} showFooter={false}
        sort={sort} onSort={(field) => {
          setSort((current) => ({ field, direction: current.field === field && current.direction === "desc" ? "asc" : "desc" }));
          if (route.has("page")) { route.delete("page"); writeSearch(route); }
          clearRows();
        }}
        afterRow={representative ? (row) => {
          if (row === representative && expandedRows.length <= 1 && !members.hasNextPage)
            return <ExpandedEvidence id={row.id} domain={domain} zone={timeZone} openEntity={openEntity} members={members.data?.pages[0]} failed={members.isError} retry={() => void members.refetch()}/>;
          if (row === (expandedRows.at(-1) ?? representative) && members.hasNextPage)
            return <Button disabled={members.isFetchingNextPage} onClick={() => void members.fetchNextPage()}>{t(members.isFetchNextPageError ? "state.retry" : "table.loadMore")}</Button>;
          return null;
        } : undefined}/></div>
      {firstAdSource ? <FirstAdSource/>
        : rows.length === 0 ? <p role="status">{incomplete ? EMPTY_VALUE : t("problems.queue.empty")}</p> : null}
      {footer}</>}
      </div>
      {startEnabled && <HomeContextTables zone={timeZone}
        data={context ?? { weak_spots: null, changes: null }} pending={!context && !home.context.isError}
        fetching={home.context.isFetching} retry={home.refresh}/>}
    </ReportLayout>
    {preview && !denied && (active
      ? <ProblemPreview key={active.id} row={active} domain={detailDomain} zone={timeZone} openEntity={openEntity}
          domainName={definition.filter_options.domain?.find((option) => option.value === detailDomain)?.label}
          canManage={canManage} canEvidence={canEvidence} onClose={() => select(null)}
          href={`/app/?${detailSearch(active.id, !groupedDetails)}`}
          onChange={(state) => decide(state === "deferred" ? "defer" : "state", [active.id], state, groupedDetails ? [active] : [])}/>
      : <DetailDrawer open title={t("problems.queue.title")} onClose={() => select(null)} className="sli-problem-preview">
          {missingDetails}
        </DetailDrawer>)}
  </>;
}

function DecisionForm({ kind, choose, ids, count, current, zone, onSave }: {
  kind: "state" | "assign" | "defer"; choose?: State; ids: number[]; count: number; current?: string;
  zone: string; onSave: (input: Decision) => Promise<string | null>;
}) {
  const [state, setState] = useState<State>(kind === "defer" ? "deferred" : choose ?? "active");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const responsibles = useQuery({ queryKey: ["findings", "responsibles"], queryFn: api.riskResponsibles, enabled: kind === "assign", retry: false });
  const users = responsibles.data?.items ?? [];
  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    const payload: Decision = { ids };
    const comment = String(values.get("comment") ?? "").trim();
    if (comment) payload.comment = comment;
    if (kind === "assign") payload.assignee_id = values.get("assignee") ? Number(values.get("assignee")) : null;
    else {
      payload.state = state;
      if (state === "closed" || state === "false_positive") {
        const classification = state === "false_positive" ? "false_positive" : String(values.get("classification"));
        if (classification !== "fixed" && classification !== "expected" && classification !== "false_positive") return;
        payload.classification = classification;
        if (classification === "false_positive") payload.state = "false_positive";
      }
      if (state === "deferred") {
        const until = localDateTimeToUtc(String(values.get("until") ?? ""), zone);
        if (!until || Date.parse(until) <= Date.now()) { setError(t("problems.queue.future")); return; }
        payload.until = until;
      }
    }
    setError(""); setSaving(true);
    const failure = await onSave(payload);
    if (failure) { setError(failure); setSaving(false); }
  };
  return <form className="sli-ds-report__views" onSubmit={(event) => void submit(event)}>
    <p data-decision-count>{t("problems.queue.selection")} <strong>{formatNumber(count)}</strong></p>
    {kind === "state" ? <div className="sli-ds-field">{t("problems.queue.status")}<Select label={t("problems.queue.status")} value={state} onChange={(selectedValue) => setState(stateOf(selectedValue))}
      options={states.map((item) => ({ value: item, label: stateName(item) }))}/></div> : null}
    {kind === "assign" ? responsibles.isError ? <StateView state="error" detail={t("problems.queue.usersFailed")} onRetry={() => void responsibles.refetch()}/>
      : responsibles.isPending ? <StateView state="loading"/> : <div className="sli-ds-field">{t("problems.queue.owner")}<Select label={t("problems.queue.owner")} name="assignee" defaultValue={users.find(({ username }) => username === current)?.id ?? ""}
        options={[{ value: "", label: t("security.problems.assignee.unassigned") }, ...(users.map(({ id, username }) => ({ value: id, label: username })) ?? [])]}/></div> : null}
    {kind !== "assign" && state === "closed" ? <div className="sli-ds-field">{t("problems.queue.classification")}<Select label={t("problems.queue.classification")} name="classification" required defaultValue=""
      options={[{ value: "", label: EMPTY_VALUE, disabled: true }, ...((["fixed", "expected", "false_positive"] as const).map((reason) => ({ value: reason, label: t(`problems.queue.reason.${reason}`) })) ?? [])]}/></div> : null}
    {kind !== "assign" && state === "deferred" ? <div className="sli-ds-field"><label htmlFor="problem-until">{t("problems.queue.until")}</label>
      <DateInput id="problem-until" name="until" label={t("problems.queue.until")} required/></div> : null}
    <label className="sli-ds-field">{t("reports.problemLifecycle.optionalComment")}<textarea name="comment" maxLength={2000}/></label>
    {error ? <span role="alert" className="sli-ds-field__error">{error}</span> : null}
    <Button type="submit" variant="primary" disabled={saving || kind === "assign" && !responsibles.data}>{t(error ? "state.retry" : "reports.problemLifecycle.save")}</Button>
  </form>;
}

function useProblemEvidence(id: number, domain: string, zone: string, enabled = true, openEntity: string | null = null) {
  return useInfiniteQuery({ queryKey: ["report-v2", "data", "security.problems", "evidence", id, domain, zone, openEntity], enabled, retry: false,
    queryFn: ({ pageParam }) => {
      const params = new URLSearchParams({ queue_view: "all", tz: zone });
      if (domain) params.set("domain", domain);
      setOpenEntityScope(params, openEntity);
      if (pageParam) params.set("cursor", pageParam);
      return api.reportV2Detail("security.problems", String(id), params);
    }, initialPageParam: null as string | null, getNextPageParam: (page) => page.has_more ? page.next_cursor : null });
}

function eventHref(row: RecordRow) {
  if (row.event_link_available === false) return undefined;
  const id = asCount(row.event_db_id);
  return id && id > 0 ? `/app/events/${id}` : undefined;
}

function evidenceTitle(row: RecordRow) {
  const code = String(row.event_id);
  return code === "4776" ? t("problems.queue.credentialsChecked")
    : code === "4624" ? t("home.event.4624") : eventSemanticText(asText(row.event_title_code), "")
      || (code === "4625" ? t("home.event.4625") : "");
}

function EvidenceTable({ evidence, zone, headingId, preview = false }: {
  preview?: boolean;
  evidence: ReturnType<typeof useProblemEvidence>; zone: string; headingId?: string;
}) {
  const card = preview || headingId !== undefined;
  const [expandedEvent, setExpandedEvent] = useState<string | null>(null);
  const key = (row: RecordRow) => `${row.evidence_id ?? row.evidence_key ?? row.event_db_id}:${row.time_created_utc ?? ""}:${row.evidence_role ?? ""}`;
  const rows = evidence.data?.pages.flatMap((page) => page.items) ?? [];
  const snapshots = rows.filter((row) => row.storage_kind === "file_audit_snapshot");
  const originals = rows.filter((row) => row.storage_kind !== "file_audit_snapshot");
  const groups = card ? auditGroups(originals.filter((row) => String(row.event_id) === "4719")) : [];
  const byFirst = new Map(groups.map((group) => [group.members[0], group]));
  const folded = new Set(groups.flatMap(({ members }) => members.slice(1)));
  const events = originals.filter((row) => !folded.has(row));
  const source = (row: RecordRow) => hostText(row.source) || hostText(row.hostname);
  const account = (row: RecordRow) => hostText(row.account_raw) || hostText(row.account);
  const summarySource = (row: RecordRow) => {
    const value = source(row);
    return byFirst.get(row)?.members.some(member => source(member) !== value) ? EMPTY_VALUE : value || EMPTY_VALUE;
  };
  const summaryAccount = (row: RecordRow) => {
    const value = hostText(row.account);
    const group = byFirst.get(row);
    if (!group) return value;
    const identity = account(row);
    return group.members.every(member => hostText(member.account) === value && account(member) === identity)
      ? value || EMPTY_VALUE : EMPTY_VALUE;
  };
  const eventTime = (row: RecordRow) => timeLabel(asText(row.time_created_utc ?? row.observed_at_utc), zone, true);
  const timeColumn: TableColumn<RecordRow> = { key: "time", label: t("problems.queue.time"),
    width: card ? "150px" : "calc(var(--sli-space-10) * 5)", render: eventTime };
  const cardColumns: TableColumn<RecordRow>[] = [
    timeColumn,
    { key: "event", label: t("problems.queue.event"), render: (row) => {
      if (row.event_id == null) return EMPTY_VALUE;
      const code = String(row.event_id);
      const group = byFirst.get(row);
      const label = group?.title ?? [evidenceTitle(row), code].filter(Boolean).join(" · ");
      if (!group && row.event_record_id == null && !eventHref(row)) return label;
      const id = key(row);
      return <Button variant="ghost" aria-expanded={id === expandedEvent}
        style={group ? { whiteSpace: "normal", overflowWrap: "anywhere", height: "auto", textAlign: "left" } : undefined}
        onClick={() => setExpandedEvent(id === expandedEvent ? null : id)}>{label}</Button>;
    } },
    { key: "account", label: t("problems.queue.account"), value: summaryAccount },
    { key: "source", label: t("problems.queue.source"), width: "170px", value: summarySource },
  ];
  const columns: TableColumn<RecordRow>[] = card ? cardColumns.filter(({ key }) =>
    key === "source" ? originals.some(source) : key !== "account" || originals.some(row => hostText(row.account))) : [
    timeColumn,
    { key: "code", label: t("problems.queue.code"), render: (row) => {
      const href = eventHref(row);
      return row.event_id == null ? EMPTY_VALUE : href ? <a href={href}>{String(row.event_id)}</a> : String(row.event_id);
    } },
    { key: "source", label: t("problems.queue.source"), value: (row) => asText(row.hostname) || asText(row.channel) },
  ];
  const loadFailed = t(card ? "problems.queue.eventsFailed" : "problems.queue.evidenceFailed");
  const forbidden = evidence.error instanceof ApiResponseError && [401, 403].includes(evidence.error.status);
  if (forbidden && !rows.length) return <StateView state="denied"/>;
  if (evidence.isError && !rows.length) return <StateView state="error" detail={loadFailed} onRetry={() => void evidence.refetch()}/>;
  if (evidence.isPending) return <StateView state="loading"/>;
  if (!rows.length && evidence.data?.pages.some((page) => Number(page.coverage?.evidence_missing_sources) > 0))
    return <p role="status">{t("problems.queue.evidenceSourceMissing")}</p>;
  if (!rows.length) return card ? <p role="status">{t("security.problems.evidence.empty")}</p> : <span>{EMPTY_VALUE}</span>;
  if (preview) return !events.length ? <span>{EMPTY_VALUE}</span> : <table aria-label={t("problems.card.events")}>
    <thead><tr><th>{t("problems.queue.time")}</th><th>{t("problems.queue.event")}</th><th>{t("problems.queue.source")}</th></tr></thead>
    <tbody>{events.slice(0, 3).map((event) => <tr key={key(event)}>
      <td>{formatDateTime(asText(event.time_created_utc ?? event.observed_at_utc), zone, { withYear: false, seconds: true })}</td>
      <td>{byFirst.get(event)?.title ?? (evidenceTitle(event) || (asCount(event.event_id) ?? EMPTY_VALUE))}
        {asCount(event.event_id) === 4624 && hostText(event.hostname) ? ` → ${hostText(event.hostname)}` : null}</td>
      <td>{summarySource(event)}</td>
    </tr>)}</tbody>
  </table>;
  function eventFacts(row: RecordRow, grouped: boolean) {
    const actor = grouped ? account(row) : row.account_raw;
    return [
      ...(grouped ? [
        { label: t("problems.queue.time"), value: eventTime(row) },
        { label: t("reports.domain_changes.change"), value: auditChange(asText(row.observed_value), true) },
        { label: t("problems.queue.source"), value: source(row) || EMPTY_VALUE },
      ] : []),
      { label: t("problems.queue.log"), value: text(row.channel) },
      { label: t("problems.queue.windowsRecord"), value: row.event_record_id == null ? EMPTY_VALUE : String(row.event_record_id) },
      ...(actor ? [{ label: t("problems.queue.account"), value: hostText(actor) }] : []),
    ];
  }
  const tableLabel = headingId ? { labelledBy: headingId } : { caption: t("problems.queue.proof") };
  return <>{events.length > 0 && <DataTable {...tableLabel} rows={events} columns={columns} density="compact" stickyHeader={false}
    showEmptyColumns={groups.length > 0} rowKey={key} expandedContent={card ? (first) => expandedEvent === key(first)
      ? (byFirst.get(first)?.members ?? [first]).map((row) => <div key={key(row)}>
        <FactList facts={eventFacts(row, byFirst.has(first))}/>
        {eventHref(row) ? <a href={eventHref(row)}>{t("problems.queue.original")}</a> : <span>{EMPTY_VALUE}</span>}
      </div>) : null : undefined}
    showFooter={false}/>}
    {snapshots.map((row) => <SecurityProblemAclEvidence key={key(row)} row={row}/>)}
    {evidence.hasNextPage && <Button disabled={evidence.isFetchingNextPage} onClick={() => void evidence.fetchNextPage()}>{t("table.loadMore")}</Button>}
    {evidence.isFetchNextPageError ? <StateView state="error" detail={loadFailed} onRetry={() => void evidence.fetchNextPage()}/> : null}</>;
}

function ExpandedEvidence({ id, domain, zone, openEntity, members, failed, retry }: { id: number; domain: string; zone: string; openEntity: string | null; members?: ReportResultDto; failed: boolean; retry: () => void }) {
  const showEvidence = members?.items.length === 1;
  const evidence = useProblemEvidence(id, domain, zone, showEvidence, openEntity);
  if (failed) return <StateView state="error" detail={t("problems.queue.repeatsFailed")} onRetry={retry}/>;
  if (!members) return <StateView state="loading"/>;
  return showEvidence ? <EvidenceTable evidence={evidence} zone={zone}/> : null;
}

export function ProblemJournal({ definition, finding, domain }: { definition: ReportDefinitionDto; finding: number; domain: string }) {
  const { timeZone: preference } = useTimeZone();
  const timeZone = preference === "browser" ? browserTimeZone() : preference;
  const evidence = useProblemEvidence(finding, domain, timeZone, definition.access?.allowed !== false);
  const query = new URLSearchParams({ id: String(finding), ...(domain ? { domain } : {}) });
  if (definition.access?.allowed === false) return <ReportDenied reportKey={definition.key} page/>;
  return <ReportLayout title={definition.title} actions={<a className="sli-ds-button" href={`/app/report/security.problems?${query}`}>{t("problems.queue.problemNumber", { id: finding })}</a>}>
    <EvidenceTable evidence={evidence} zone={timeZone}/>
  </ReportLayout>;
}

function problemJournalHref(id: number, domain: string, view?: "all") {
  const params = new URLSearchParams({ finding: String(id), ...(domain ? { domain } : {}), hide_open_problem_evidence: "off" });
  // A finding without an explicit view opens logon failures for password investigations.
  if (view) params.set("view", view);
  return `/app/report/events.journal?${params}`;
}

function formatDescription(value: string, zone: string) {
  return value.replace(
    /\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\b/gu,
    (stamp) => timeLabel(stamp, zone));
}

function parseActionSteps(value: string): string[] {
  const normalized = value.trim();
  const first = /^1([.)])\s+/u.exec(normalized);
  if (!first) return [];
  const delimiter = first[1] === ")" ? "\\)" : "\\.";
  const steps: string[] = [];
  let start = first[0].length;
  let next = 2;
  while (true) {
    const marker = new RegExp(`\\s+${next}${delimiter}\\s+`, "gu");
    marker.lastIndex = start;
    const match = marker.exec(normalized);
    if (!match) break;
    const step = normalized.slice(start, match.index).trim();
    if (step) steps.push(step);
    start = match.index + match[0].length;
    next += 1;
  }
  const tail = normalized.slice(start).trim();
  if (tail) steps.push(tail);
  return steps.length >= 2 ? steps : [];
}

function renderAction(value: string) {
  const steps = parseActionSteps(value);
  return steps.length >= 2
    ? <ol>{steps.map((step, index) => <li key={index}>{step}</li>)}</ol>
    : <p>{value}</p>;
}

function ProblemPreview({ row, domain, domainName, zone, openEntity, canManage, canEvidence, href, onClose, onChange }: {
  row: Problem; domain: string; domainName?: string; zone: string; openEntity: string | null;
  canManage: boolean; canEvidence: boolean; href: string; onClose: () => void; onChange: (state: State) => void;
}) {
  const evidence = useProblemEvidence(row.id, domain, zone, canEvidence, openEntity);
  const hasEvents = canEvidence && evidence.data?.pages[0]?.items.some((item) => asCount(item.event_db_id));
  const firstAt = row.attack?.first || row.first;
  const elapsed = duration(row);
  const observations = row.attack && passwordAttackSummary({ ...row.attack, first: firstAt }, firstAt, row.last,
    { showAddressCount: false, omitUnknown: true });
  const description = row.description && row.description !== row.title ? formatDescription(row.description, zone) : "";
  const hasWhat = Boolean(description || row.isAttack || row.objects.length || row.actors.length || row.related.length);
  const actions = [
    ["active", t("problems.drawer.take")],
    ["deferred", t("problems.drawer.defer")],
    ["closed", t("problems.drawer.resolve")],
  ] as const;
  return <DetailDrawer open className="sli-problem-preview" onClose={onClose}
    closeIcon={<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"/></svg>}
    title={row.successfulBrute ? t("problems.drawer.success") : row.title}
    eyebrow={<><SeverityBadge severity={row.severity} label={row.severity === "critical" ? t("problems.drawer.critical") : undefined}/>
      <span>#{row.id}</span><span data-state={row.state}>{stateName(row.state)}</span></>}
    footer={<>{canManage && <div className="sli-problem-card__acts" data-review>{actions.map(([state, label]) => <Button key={state} variant={state === "closed" ? "primary" : undefined}
      aria-pressed={row.state === state || (state === "closed" && row.state === "false_positive")} onClick={() => onChange(state)}>{label}</Button>)}</div>}
      <a className="sli-ds-button" href={href}>{t("problems.drawer.full")}</a></>}>
    {hasWhat && <section className="sli-problem-card__section"><h3>{t("problems.card.what")}</h3>
      <div>
        {description && <p>{description}</p>}
        {row.isAttack && <>
          {observations ? <p>{observations}</p> : elapsed !== EMPTY_VALUE ? <p>{elapsed}</p> : null}
          {(row.accounts.length > 0 || (row.accountCount ?? 0) > 0) && <p>{cardValues(row, row.accounts, row.accountCount)}</p>}
          {row.objects.length > 0 && <p>{cardValues(row, row.objects.slice(0, 2), row.objectCount)}{domainName ? " (" + domainName + ")" : ""}</p>}
        </>}
        {!row.isAttack && !description && (row.objects.length > 0 || row.actors.length > 0) && <p>
          {row.actors.length > 0 ? cardValues(row, row.actors) : null}
          {row.actors.length > 0 && row.objects.length > 0 ? " · " : null}
          {row.objects.length > 0 ? <>{cardValues(row, row.objects.slice(0, 2), row.objectCount)}{domainName ? " (" + domainName + ")" : ""}</> : null}
        </p>}
        {row.related.length > 0 && <p>{cardValues(row, row.related)}</p>}
      </div>
    </section>}
    {row.why && <section className="sli-problem-card__section"><h3>{t("problems.card.why")}</h3><p>{row.why}</p></section>}
    {row.own && <section className="sli-problem-card__section"><h3>{t("problems.card.own")}</h3><p>{row.own}</p></section>}
    {row.action && <section className="sli-problem-card__section"><h3>{t("problems.card.todo")}</h3>{renderAction(row.action)}</section>}
    {canEvidence && <section className="sli-problem-card__section sli-problem-card__ev"><div data-events><h3>{t("problems.card.events")}</h3>
      {hasEvents && <a href={problemJournalHref(row.id, domain, "all")}>{t("problems.drawer.journal")}</a>}</div>
      <EvidenceTable evidence={evidence} zone={zone} preview/>
    </section>}
  </DetailDrawer>;
}

function ProblemPanel({ row, detailError, retryDetails, domain, zone, openEntity, canManage, canAssign, canEvidence, canHistory, showEvents, onClose, previous, next, onChange }: {
  row: Problem; detailError: boolean; retryDetails: () => void; domain: string; zone: string; openEntity: string | null;
  canManage: boolean; canAssign: boolean; canEvidence: boolean; canHistory: boolean; showEvents: boolean; onClose: () => void;
  previous?: () => void; next?: () => void; onChange: (kind: "state" | "assign" | "defer", state?: State) => void;
}) {
  const eventsHeadingId = useId();
  const eventsHeading = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    if (showEvents) eventsHeading.current?.focus();
  }, [showEvents]);
  const evidence = useProblemEvidence(row.id, domain, zone, canEvidence, openEntity);
  const eventRows = evidence.data?.pages[0]?.items.filter((item) => item.storage_kind !== "file_audit_snapshot");
  const event = eventRows?.find((item) => asCount(item.event_db_id));
  const firstAt = row.attack?.first || row.first;
  const first = timeLabel(firstAt, zone, true);
  const last = timeLabel(row.attack?.last || row.last, zone, true);
  const elapsed = duration(row);
  const observations = row.attack && passwordAttackSummary({ ...row.attack, first: firstAt }, firstAt, row.last,
    { showAddressCount: false, omitUnknown: true });
  const attackSummary = observations || (elapsed !== EMPTY_VALUE ? elapsed : "");
  const sourceLabel = (address: string) => {
    const count = row.sourceCounts.get(address);
    const label = count == null ? address : t("problems.queue.sourceCount", { address, count: formatNumber(count) });
    const href = row.links.get(address.toLowerCase());
    return href ? <a href={href}>{label}</a> : label;
  };
  const remaining = row.actors.slice(3);
  const attackSources = <>
    {row.addressCount != null && row.addressCount >= row.actors.length && <div>{row.actors.length > 0 && row.actors.length < row.addressCount
      ? t("problems.queue.addressSample", { shown: formatNumber(row.actors.length), total: formatNumber(row.addressCount) })
      : t("problems.queue.addressTotal", { count: formatNumber(row.addressCount) })}</div>}
    {row.actors.slice(0, 3).map((address) => <div key={address}>{sourceLabel(address)}</div>)}
    {remaining.length > 0 && <details>
      <summary>{t("problems.queue.moreSources", { count: formatNumber(remaining.length) })}</summary>
      {remaining.map((address) => <div key={address}>{sourceLabel(address)}</div>)}
    </details>}
  </>;
  const description = row.description && row.description !== row.title ? formatDescription(row.description, zone) : "";
  const mentioned = `${description}\n${row.cardTitle}`.toLowerCase();
  const mentionsWholeValue = (value: string) => {
    const trimmed = value.trim().toLowerCase();
    if (!trimmed) return true;
    const escaped = trimmed.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return new RegExp(`(?<![\\p{L}\\p{N}_-])(?<![\\p{L}\\p{N}]\\.)${escaped}(?![\\p{L}\\p{N}_-])(?!\\.[\\p{L}\\p{N}])`, "u").test(mentioned);
  };
  const hasUnmentioned = (values: string[]) => values.some((value) => value.trim() && !mentionsWholeValue(value));
  const showAccountsOrObject = row.isAttack
    ? row.accounts.length > 0 || (row.accountCount ?? 0) > 0
    : !description || hasUnmentioned(row.objects);
  const showSourcesOrActor = row.isAttack
    ? row.actors.length > 0 || (row.addressCount ?? 0) > 0
    : !description || hasUnmentioned(row.actors);
  const showRelated = row.related.length > 0 && (!description || hasUnmentioned(row.related));
  const summaryValue = row.isAttack ? attackSummary : observations;
  const facts = [
    ...(showAccountsOrObject ? [{ label: t(row.isAttack ? "problems.queue.accounts" : "problems.queue.object"),
      value: row.isAttack ? cardValues(row, row.accounts, row.accountCount) : cardValues(row, row.objects) }] : []),
    ...(showSourcesOrActor ? [{ label: t(row.isAttack ? "problems.queue.sources" : "problems.queue.actor"),
      value: row.isAttack && (row.actors.length > 0 || row.addressCount != null) ? attackSources : cardValues(row, row.actors) }] : []),
    ...(showRelated ? [{ label: t("problems.queue.source"), value: cardValues(row, row.related) }] : []),
    ...(!description ? [
      { label: t("problems.queue.first"), value: first },
      { label: t("problems.queue.latest"), value: last },
    ] : []),
    ...((row.isAttack || !description) && summaryValue
      ? [{ label: t("problems.queue.observations"), value: summaryValue }]
      : []),
  ];
  const hasWhat = Boolean(description || row.isAttack || row.objects.length || row.actors.length || row.related.length);
  const actions = [
    ["active", t("problems.drawer.take")],
    ["deferred", t("problems.drawer.defer")],
    ["closed", t("problems.drawer.resolve")],
  ] as const;
  return <div data-problem-card><ReportLayout title={row.cardTitle} showDomain={false} actions={<>
      {(previous || next) && <Button variant="ghost" aria-label={t("problems.queue.previous")} disabled={!previous} onClick={previous}>↑</Button>}
      {(previous || next) && <Button variant="ghost" aria-label={t("problems.queue.next")} disabled={!next} onClick={next}>↓</Button>}
      <Button autoFocus={!showEvents} onClick={onClose}>{t("problems.queue.closeDetails")}</Button>
    </>}>
    <div className="sli-problem-card__status">
      <SeverityBadge severity={row.severity} label={row.severity === "critical" ? t("problems.drawer.critical") : undefined}/>
      <span>#{row.id}</span>
      <span aria-hidden="true">·</span>
      <span data-state={row.state}>{stateName(row.state)}</span>
      {row.until ? <time>{timeLabel(row.until, zone)}</time> : null}
      {canManage ? <div className="sli-problem-card__acts" data-review>
        {actions.map(([state, label]) => <Button key={state}
          variant={state === "closed" ? "primary" : undefined}
          aria-pressed={row.state === state || (state === "closed" && row.state === "false_positive")}
          onClick={() => state === "deferred" ? onChange("defer") : onChange("state", state)}>{label}</Button>)}
      </div> : null}
    </div>
    {canAssign ? <div className="sli-ds-header__actions"><span>{t("problems.queue.owner")}</span><span>{row.assignee || EMPTY_VALUE}</span>
      {canManage ? <Button variant="ghost" onClick={() => onChange("assign")}>{t("problems.queue.action.assign")}</Button> : null}</div> : null}
    <div className={row.action ? "sli-problem-card__two" : "sli-problem-card__one"}>
      <div className="sli-problem-card__box">
        {hasWhat && <section className="sli-problem-card__section"><h3>{t("problems.card.what")}</h3>
          {description && <p>{description}</p>}
          {facts.length > 0 && <FactList facts={facts}/>}
          {canHistory && row.originalIdentities && <details>
            <summary>{t("events.card.tabRaw")}</summary>
            <div>{row.originalIdentities}</div>
          </details>}
        </section>}
        {row.why && <section className="sli-problem-card__section"><h3>{t("problems.card.why")}</h3><p>{row.why}</p></section>}
        {row.own && <section className="sli-problem-card__section"><h3>{t("problems.card.own")}</h3><p>{row.own}</p></section>}
      </div>
      {row.action && <div className="sli-problem-card__box">
        <section className="sli-problem-card__section"><h3>{t("problems.card.todo")}</h3>{renderAction(row.action)}</section>
      </div>}
    </div>
    {canEvidence && <div className="sli-problem-card__ev"><Panel
      title={<span ref={eventsHeading} id={eventsHeadingId} tabIndex={-1}>{t("problems.card.events")}</span>}
      action={event ? <a href={problemJournalHref(row.id, domain, row.isAttack ? undefined : "all")}>{t("problems.drawer.journal")}</a> : undefined}>
      <EvidenceTable evidence={evidence} zone={zone} headingId={eventsHeadingId}/>
    </Panel></div>}
    <Panel title={t("problems.queue.history")}>
      {row.history.length ? <ul className="sli-ds-decision-list">{row.history.map((entry) => <li key={String(entry.id)}>
        <time>{timeLabel(asText(entry.changed_at), zone)}</time>
        <span>{entry.changed_by === "semantic-worker" || entry.changed_by === "system" ? t("reports.problemLifecycle.system") : text(entry.changed_by)}</span>
        <span>{historyAction(entry, zone)}</span>
      </li>)}</ul> : canHistory && detailError
        ? <StateView state="error" detail={t("problems.queue.historyFailed")} onRetry={retryDetails}/>
        : <p>{t(canHistory ? "problems.queue.noHistory" : "state.denied.title")}</p>}
    </Panel>
    {row.rule !== EMPTY_VALUE ? <Panel title={t("problems.queue.rule")}>{row.rule}</Panel> : null}
  </ReportLayout></div>;
}
