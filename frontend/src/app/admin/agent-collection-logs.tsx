import { useRef, useState } from "react";
import { Button, DataTable, FactList } from "../../design-system";
import { Checkbox } from "../../design-system/Checkbox";
import { t, type MessageKey } from "../../i18n";
import { en } from "../../i18n/en";
import { ru } from "../../i18n/ru";
import { authenticationPolicyChannel, dcFirewallChannel, smbAuditChannel } from "./agent-actions";

const logs = new Map<string, { name?: MessageKey; purpose: MessageKey }>([
  ["Security", { purpose: "agents.collectionLogs.security.purpose" }],
  ["System", { purpose: "agents.collectionLogs.system.purpose" }],
  ["Directory Service", { purpose: "agents.collectionLogs.directory.purpose" }],
  ["Microsoft-Windows-PowerShell/Operational", { name: "agents.collectionLogs.shell.name", purpose: "agents.collectionLogs.shell.purpose" }],
  ["Microsoft-Windows-TaskScheduler/Operational", { name: "agents.collectionLogs.scheduler.name", purpose: "agents.collectionLogs.scheduler.purpose" }],
  ["DNS Server", { purpose: "agents.collectionLogs.dns.purpose" }],
  ["DFS Replication", { purpose: "agents.collectionLogs.dfs.purpose" }],
  ["Microsoft-Windows-LAPS/Operational", { name: "agents.collectionLogs.laps.name", purpose: "agents.collectionLogs.laps.purpose" }],
  ["Microsoft-Windows-DNSServer/Audit", { name: "agents.collectionLogs.dnsAudit.name", purpose: "agents.collectionLogs.dnsAudit.purpose" }],
  ["Microsoft-Windows-NTLM/Operational", { name: "agents.collectionLogs.ntlm.name", purpose: "agents.collectionLogs.ntlm.purpose" }],
  [authenticationPolicyChannel, { name: "agents.collectionLogs.authentication.name", purpose: "agents.collectionLogs.authentication.purpose" }],
  [smbAuditChannel, { name: "agents.collectionLogs.smb.name", purpose: "agents.collectionLogs.smb.purpose" }],
  [dcFirewallChannel, { name: "agents.collectionLogs.firewall.name", purpose: "agents.collectionLogs.firewall.purpose" }],
  ["Microsoft-Windows-PrintService/Admin", { name: "agents.collectionLogs.print.name", purpose: "agents.collectionLogs.print.purpose" }],
]);

// The UI dictionary also describes workstation events and legacy events the DC does not collect.
// The test checks these exclusions against the agent's actual fact/summary identities.
const excluded = new Map<string, number[]>([
  ["Directory Service", [700, 701, 1162, 2001]],
  ["Microsoft-Windows-TaskScheduler/Operational", [141]],
  ["Security", [4656, 4658, 4659, 4660, 4663, 4664, 4670, 4772, 4773, 4778, 4779, 5140, 5145, 5168, 6416]],
  ["System", [33, 139, 142, 6013, 14554]],
]);

const npsGranted = "events.semantic.Security:Microsoft-Windows-Security-Auditing:6272.title";

export function indexCollectionTitles(keys: string[]) {
  const titles = new Map<string, Map<number, MessageKey | null>>();
  for (const key of new Set([...keys, npsGranted])) {
    const match = /^events\.semantic\.([^:]+):([^:]+):(\d+)\.title$/.exec(key);
    if (!match || !logs.has(match[1]) || excluded.get(match[1])?.includes(Number(match[3]))) continue;
    const channel = titles.get(match[1]) ?? new Map<number, MessageKey | null>();
    const id = Number(match[3]);
    const title = key === npsGranted ? "agents.collectionLogs.security.npsGranted"
      : Object.hasOwn(ru, key) ? key as MessageKey : null;
    // A shared number cannot identify a provider within this channel.
    channel.set(id, channel.has(id) ? null : title);
    titles.set(match[1], channel);
  }
  return titles;
}
const titles = indexCollectionTitles(Object.keys(en));

export function collectionTitleKey(channel: string, id: number) {
  return titles.get(channel)?.get(id) ?? undefined;
}

type LogRow = { channel: string; name: string; purpose: string; enabled?: boolean; independent: boolean };
type SelectedEvent = { id: number; unavailable: boolean; matches: { log: LogRow; title: string }[] };

function logRow(channel: string): LogRow {
  const info = logs.get(channel);
  return { channel, name: info?.name ? t(info.name) : channel,
    purpose: t(info?.purpose ?? "agents.collectionLogs.noPurpose"),
    independent: channel === authenticationPolicyChannel || channel === smbAuditChannel };
}

function logMatch(log: LogRow, id: number) {
  const key = collectionTitleKey(log.channel, id);
  return { log, title: t(key ?? "agents.collectionLogs.noTitle") };
}

function LogReference({ log, unavailable }: { log: LogRow; unavailable: number[] }) {
  const ids = [...(titles.get(log.channel)?.keys() ?? [])].filter(id => !unavailable.includes(id)).sort((a, b) => a - b);
  const entries = ids.map(id => ({ id, unavailable: false, matches: [logMatch(log, id)] }));
  return <>
    {log.independent ? <p>{t("agents.collectionLogs.independent")}</p> : null}
    {entries.length ? <>
      <p>{t("agents.collectionLogs.reference")}</p>
      <EventSearch entries={entries} log={log}/>
    </> : t("agents.collectionLogs.noTitle")}
  </>;
}

type Selection = { values: Set<number>; change: (next: number[]) => void };

export function AgentEventPicker({ channels, selected, unavailable, change }: {
  channels: string[]; selected: number[]; unavailable: number[]; change: Selection["change"];
}) {
  const [open, setOpen] = useState(false);
  const toggle = <Button aria-expanded={open} onClick={() => setOpen(value => !value)}>
    {t("agents.collectionLogs.choose")}
  </Button>;
  if (!open) return toggle;
  const values = new Set(selected);
  const blocked = new Set(unavailable);
  const entries = new Map<number, SelectedEvent>();
  for (const id of values) entries.set(id, { id, unavailable: blocked.has(id), matches: [] });
  for (const channel of channels) {
    const log = logRow(channel);
    if (log.independent) continue;
    for (const id of titles.get(channel)?.keys() ?? []) {
      if (blocked.has(id)) continue;
      const entry: SelectedEvent = entries.get(id) ?? { id, unavailable: false, matches: [] };
      entry.matches.push(logMatch(log, id));
      entries.set(id, entry);
    }
  }
  return <>
    {toggle}
    <EventSearch entries={[...entries.values()].sort((a, b) => a.id - b.id)} selection={{ values, change }}/>
  </>;
}

function EventSearch({ entries, log, selection }: { entries: SelectedEvent[]; log?: LogRow; selection?: Selection }) {
  const [query, setQuery] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const search = query.trim().toLowerCase();
  const rows = entries.map(entry => ({ ...entry, matches: entry.matches.filter(item => !log || item.log === log) }))
    .filter(entry => !log || entry.matches.length)
    .filter(entry => String(entry.id).includes(search) || entry.matches.some(item => item.title.toLowerCase().includes(search)));
  return <>
    <div className="sli-ds-form__actions">
      <label className="sli-ds-field">{t("agents.collectionLogs.search")}
        <input ref={input} type="search" value={query} onChange={event => setQuery(event.target.value)}
          onKeyDown={event => { if (selection && event.key === "Enter") event.preventDefault(); }}/>
      </label>
      <Button disabled={!query} onClick={() => {
        setQuery("");
        input.current?.focus();
      }}>{t("filters.reset")}</Button>
    </div>
    {rows.length ? <DataTable key={query} caption={log?.name ?? t("agents.collectionLogs.shared")} compact wrapCells="all"
      rows={rows} rowKey={entry => String(entry.id)} localPagination={rows.length > 50} showFooter={rows.length > 50}
      columns={[
        { key: "id", label: t("agents.collectionLogs.id"), render: entry => selection
          ? <Checkbox checked={selection.values.has(entry.id)} onChange={event => {
            const next = new Set(selection.values);
            if (event.target.checked) next.add(entry.id);
            else next.delete(entry.id);
            selection.change([...next]);
          }}>{entry.id}</Checkbox> : String(entry.id) },
        { key: "name", label: t("agents.collectionLogs.event"), render: entry => entry.matches.length
          ? entry.matches.map(({ log: source, title }) => <div key={source.channel}>
            {!log ? <strong>{source.name} · </strong> : null}{title}
          </div>)
          : t(entry.unavailable ? "agents.collectionLogs.unsupported" : "agents.collectionLogs.noTitle") },
      ]}/> : <p role="status">{t(search ? "agents.collectionLogs.noMatches" : "agents.collectionLogs.noSelection")}</p>}
  </>;
}

export function AgentCollectionLogs({ configured, enabled, reported, ids, unavailable }: {
  configured: string[]; enabled: string[]; reported: string[]; ids: unknown; unavailable: number[];
}) {
  const [open, setOpen] = useState<string>();
  const toggle = (key: string) => setOpen(current => current === key ? undefined : key);
  const rows: LogRow[] = [...new Set([...configured, ...reported])].map(channel => {
    return { ...logRow(channel), enabled: configured.includes(channel) ? enabled.includes(channel) : undefined };
  });
  const entries: SelectedEvent[] = Array.isArray(ids) ? [...new Set<number>(ids)].map(id => ({
    id, unavailable: unavailable.includes(id),
    matches: unavailable.includes(id) ? [] : rows
      .filter(log => log.enabled && !log.independent && titles.get(log.channel)?.has(id))
      .map(log => logMatch(log, id)),
  })) : [];
  const mode = t(!Array.isArray(ids) ? "agents.collectionLogs.defaultIds"
    : rows.some(row => row.enabled && row.independent) ? "agents.collectionLogs.emptySelection" : "agents.dcNoAllowedIds");
  const shared = t("agents.collectionLogs.shared");
  return <>
    <DataTable caption={t("agents.collectionLogs.logs")} rows={rows} compact wrapCells="all" stickyHeader={false}
      showFooter={false} rowKey={row => row.channel} selectedKey={open} onRowClick={row => toggle(row.channel)}
      columns={[
        { key: "log", label: t("agents.collectionLogs.journal"), render: row =>
          <Button variant="ghost" aria-expanded={open === row.channel}
            onClick={event => { event.stopPropagation(); toggle(row.channel); }}>
            <span aria-hidden="true">{open === row.channel ? "▾" : "▸"}</span>{row.name}
          </Button> },
        { key: "purpose", label: t("agents.collectionLogs.purpose"), render: row => row.purpose },
        { key: "enabled", label: t("agents.collectionLogs.setting"), render: row => t(row.enabled === undefined
          ? "agents.collectionLogs.notConfigured" : row.enabled ? "agents.on" : "agents.off") },
      ]}
      renderExpandedRow={row => <>
        {row.channel !== row.name ? <div>{row.channel}</div> : null}
        {row.enabled === undefined ? t("agents.collectionLogs.notConfigured") : !row.enabled ? t("agents.off")
          : row.independent || !Array.isArray(ids) ? <LogReference key={row.channel} log={row} unavailable={unavailable}/>
            : entries.length ? <EventSearch key={row.channel} entries={entries} log={row}/> : mode}
      </>}/>
    {entries.length ? <>
      <Button aria-expanded={open === ""} onClick={() => toggle("")}>
        <span aria-hidden="true">{open === "" ? "▾" : "▸"}</span>{shared}
        <span>{t("agents.collectionLogs.count", { count: entries.length })}</span>
      </Button>
      {open === "" ? <EventSearch entries={entries}/> : null}
    </> : <FactList facts={[{ label: shared, value: mode }]}/>}
    <FactList facts={[
      ...(reported.length ? [{ label: t("agents.collectionLogs.reported"), value: reported.join(", ") }] : []),
      { label: t("agents.collectionLogs.statistics"), value: t("agents.collectionLogs.unavailable") },
    ]}/>
  </>;
}
