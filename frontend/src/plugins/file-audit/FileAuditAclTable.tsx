import { useMemo, useState } from "react";
import { Button, DataTable, FactList, FilterBar, SeverityBadge, type TableColumn } from "../../design-system";
import { t } from "../../i18n";
import { formatNumber } from "../../shared/format";
import { fileMaskLabel } from "./permissionMasks";
import { fileMaskLabels, hostText } from "./FileAuditCells";
import { FILE_AUDIT_PAGE_SIZES } from "./report";
import { aceSubject, filterAces, type AceFilter, type FileAuditAce, type FileAuditAcl } from "./acl";

export const aceKind = (ace: FileAuditAce) => ace.type === "allow" ? t("file-audit.acl.allow")
  : ace.type === "deny" ? t("file-audit.acl.deny") : ace.type === "audit" ? t("file-audit.acl.audit")
  : t("file-audit.acl.unsupported", { type: ace.ace_type.slice(0, 32) });
const rightBits = [
  [0x1, "read_data"], [0x2, "write_data"], [0x4, "append_data"], [0x8, "read_ea"], [0x10, "write_ea"],
  [0x20, "execute"], [0x40, "delete_child"], [0x80, "read_attributes"], [0x100, "write_attributes"],
  [0x10000, "delete"], [0x20000, "read_permissions"], [0x40000, "change_permissions"], [0x80000, "take_ownership"],
  [0x100000, "synchronize"], [0x1000000, "system_audit"], [0x2000000, "maximum_allowed"],
  [0x10000000, "all"], [0x20000000, "generic_execute"], [0x40000000, "generic_write"], [0x80000000, "generic_read"],
] as const;
const sddlRights: Readonly<Record<string, number>> = {
  FA: 0x1f01ff, FR: 0x120089, FW: 0x120116, FX: 0x1200a0,
  GA: 0x10000000, GR: 0x80000000, GW: 0x40000000, GX: 0x20000000,
  CC: 0x1, DC: 0x2, LC: 0x4, SW: 0x8, RP: 0x10, WP: 0x20, DT: 0x40, LO: 0x80, CR: 0x100,
  SD: 0x10000, RC: 0x20000, WD: 0x40000, WO: 0x80000,
};
export const aceRights = (ace: FileAuditAce) => {
  const labels = fileMaskLabels();
  const tokens = ace.mask == null ? ace.mask_raw.slice(0, 256).match(/.{1,2}/g) ?? [] : [];
  const unrecognized = tokens.some(token => !Object.hasOwn(sddlRights, token));
  const mask = ace.mask ?? (tokens.reduce((value, token) => value | (sddlRights[token] ?? 0), 0) >>> 0);
  const common = fileMaskLabel(mask, labels, false);
  if (common && !unrecognized && (ace.mask != null || tokens.length)) return common;
  const rights = rightBits.filter(([bit]) => mask & bit).map(([, key]) => t(`file-audit.acl.right.${key}`));
  const described = rightBits.reduce((bits, [bit]) => bits | bit, 0);
  if (unrecognized || (mask & ~described)) rights.push(t("file-audit.acl.rights_unknown"));
  return rights.join(", ") || t("file-audit.acl.rights_unknown");
};
export const aceAppliesTo = (ace: FileAuditAce) => [
  !ace.inherit_only ? t("file-audit.acl.this_object") : null,
  ace.flags.includes("CI") ? t("file-audit.acl.children") : null,
  ace.flags.includes("OI") ? t("file-audit.acl.files") : null,
  ace.inherit_only ? t("file-audit.acl.inherit_only") : null,
  ace.flags.includes("NP") ? t("file-audit.acl.no_propagate") : null,
].filter(Boolean).join(", ");

export const aceInheritance = (ace: FileAuditAce) =>
  ace.inherited ? hostText(ace.inherited_from) ?? t("file-audit.acl.inherited") : t("file-audit.acl.explicit");

export function FileAuditAceDetails({ ace }: { ace: FileAuditAce }) {
  return <div className="sli-file-audit__ace-details"><FactList facts={[
    { label: t("file-audit.acl.subject"), value: aceSubject(ace) },
    { label: t("file-audit.acl.rights"), value: aceRights(ace) },
    { label: t("file-audit.acl.applies_to"), value: aceAppliesTo(ace) },
    { label: t("file-audit.acl.inheritance"), value: aceInheritance(ace) },
  ]}/><details><summary>{t("file-audit.acl.technical")}</summary><FactList facts={[
    { label: t("file-audit.acl.position"), value: String(ace.ordinal) },
    { label: "SID", value: hostText(ace.sid, 256) },
    { label: t("file-audit.acl.mask"), value: hostText(ace.mask_raw, 256) },
    ...(ace.flags_raw ? [{ label: t("file-audit.acl.flags"), value: hostText(ace.flags_raw, 256) }] : []),
    { label: t("file-audit.acl.raw"), value: <pre>{hostText(ace.raw)}</pre> },
  ]}/></details></div>;
}

export function FileAuditAclTable({ acl, title, initialPageSize = 50, onPageSize, shareLevel = false, auditLevel = false }: {
  acl?: FileAuditAcl; title: string; initialPageSize?: number; shareLevel?: boolean; auditLevel?: boolean; onPageSize?: (size: number) => void;
}) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<AceFilter>("all");
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(initialPageSize);
  const [selected, setSelected] = useState<string | null>(null);
  const filterValues = useMemo(() => ({ search, filter }), [search, filter]);
  const aces = useMemo(() => {
    const entries = acl?.aces ?? [];
    if (!auditLevel) return entries;
    const seen = new Set<string>();
    return entries.filter(ace => {
      // For basic audit ACEs the parsed SID, mask and flags preserve the rule.
      // Keep the exact encoding for ACEs that may contain GUIDs or conditions.
      const rule = ace.ace_type === "AU" && ace.mask !== null && /^\(AU;[^;]*;[^;]*;;;[^;()]+\)$/.test(ace.raw)
        ? [ace.mask, [...new Set(ace.flags)].sort()] : ace.raw;
      const key = JSON.stringify([rule, ace.sid, ace.inherited_from ?? null]);
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }, [acl, auditLevel]);
  const entries = useMemo(() => filterAces(aces, search, filter), [aces, search, filter]);
  const toggle = (ace: FileAuditAce) => setSelected(current => current === String(ace.ordinal) ? null : String(ace.ordinal));
  const columns: TableColumn<FileAuditAce>[] = [
    { key: "sid", label: t("file-audit.acl.subject"), width: "30%", wrap: true, render: ace => {
      const expanded = selected === String(ace.ordinal);
      return <span className="sli-file-audit__interval">
        <Button variant="ghost" icon={expanded ? "chevron-down" : "chevron-right"} aria-expanded={expanded}
          aria-label={t(expanded ? "file-audit.activity.collapse" : "file-audit.activity.expand")}
          onClick={event => { event.stopPropagation(); toggle(ace); }}/>
        {ace.severity ? <SeverityBadge severity={ace.severity}
          label={t("shell.severity." + ace.severity as "shell.severity.high") + " · " + aceSubject(ace)}/> : aceSubject(ace)}
      </span>;
    } },
    { key: "type", label: t("file-audit.acl.kind"), value: aceKind },
    { key: "rights", label: t("file-audit.acl.rights"), value: aceRights },
    { key: "applies_to", label: t("file-audit.acl.applies_to"), wrap: true, value: aceAppliesTo },
    { key: "inheritance", label: t("file-audit.acl.inherited_from"), wrap: true, value: aceInheritance },
    { key: "ordinal", label: t("file-audit.acl.position"), kind: "number", hiddenByDefault: true },
  ];
  const common = shareLevel || !aces.length ? [] : columns.filter(column =>
    (column.key === "inheritance" || column.key === "applies_to") && column.value
      && aces.every(ace => column.value!(ace) === column.value!(aces[0])));
  const visibleColumns = shareLevel ? columns.slice(0, 3) : columns.filter(column => !common.includes(column));
  const reset = () => { setPage(0); setSelected(null); };
  return <section className="sli-file-audit__acl" aria-label={title}>
    <h2>{title}</h2>
    {common.length ? <small>{common.map(column => column.value!(aces[0])).join(" · ")}</small> : null}
    {!acl || acl.state === "missing" ? <p className="sli-file-audit__local-state">{t("file-audit.acl.not_read")}</p> : <>
      <DataTable caption={title} preferenceKey="file-audit.acl" columns={visibleColumns} rows={entries.slice(page * pageSize, (page + 1) * pageSize)}
        rowKey={ace => String(ace.ordinal)} compact density="compact" showFooter={!shareLevel || entries.length > pageSize} wrapCells selectedKey={selected}
        onRowClick={toggle}
        renderExpandedRow={ace => <FileAuditAceDetails ace={ace}/>}
        toolbar={!shareLevel || (acl.aces.length > initialPageSize) ? <FilterBar layout="inline" applyInline compact
          primaryKeys={["search", "filter"]} fields={[
            { key: "search", kind: "text", label: t("file-audit.acl.search"), placeholder: t("file-audit.acl.search"), immediate: true },
            { key: "filter", kind: "select", label: t("file-audit.acl.filter"), hideLabel: true, options: (["all", "explicit", "inherited", "deny"] as const)
              .map(value => ({ value, label: t("file-audit.acl." + value as "file-audit.acl.all") })) },
          ]}
          values={filterValues} onApply={next => { reset(); setSearch(String(next.search ?? "")); setFilter((next.filter ?? "all") as AceFilter); }}/>
          : undefined} total={entries.length}
        pageSize={{ value: pageSize, options: FILE_AUDIT_PAGE_SIZES, onChange: size => { reset(); setPageSize(size); onPageSize?.(size); } }}
        pagination={{ start: page * pageSize + 1,
          pageLabel: entries.length ? t("file-audit.acl.range", { from: formatNumber(page * pageSize + 1),
            to: formatNumber(Math.min((page + 1) * pageSize, entries.length)), total: formatNumber(entries.length) }) : undefined,
          onPrevious: page > 0 ? () => { setSelected(null); setPage(page - 1); } : undefined,
          onNext: (page + 1) * pageSize < entries.length ? () => { setSelected(null); setPage(page + 1); } : undefined }}/>
    </>}
  </section>;
}
