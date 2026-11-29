import { useMemo, useState } from "react";
import { Button, DataTable, FactList, FilterBar, SeverityBadge, type TableColumn } from "../../design-system";
import { t } from "../../i18n";
import { formatNumber } from "../../shared/format";
import { fileMaskLabel } from "./permissionMasks";
import { fileMaskLabels } from "./FileAuditCells";
import { FILE_AUDIT_PAGE_SIZES } from "./report";
import { aceSubject, filterAces, type AceFilter, type FileAuditAce, type FileAuditAcl } from "./acl";

export const aceKind = (ace: FileAuditAce) => ace.type === "allow" ? t("file-audit.acl.allow")
  : ace.type === "deny" ? t("file-audit.acl.deny") : ace.type === "audit" ? t("file-audit.acl.audit")
  : t("file-audit.acl.unsupported", { type: ace.ace_type });
export const aceRights = (ace: FileAuditAce) => fileMaskLabel(ace.mask, fileMaskLabels()) ?? ace.mask_raw ?? "—";
export const aceAppliesTo = (ace: FileAuditAce) => [
  !ace.inherit_only ? t("file-audit.acl.this_object") : null,
  ace.flags.includes("CI") ? t("file-audit.acl.children") : null,
  ace.flags.includes("OI") ? t("file-audit.acl.files") : null,
  ace.inherit_only ? t("file-audit.acl.inherit_only") : null,
  ace.flags.includes("NP") ? t("file-audit.acl.no_propagate") : null,
].filter(Boolean).join(", ");

export const aceInheritance = (ace: FileAuditAce) =>
  ace.inherited ? ace.inherited_from ?? t("file-audit.acl.inherited") : t("file-audit.acl.explicit");

export function FileAuditAceDetails({ ace }: { ace: FileAuditAce }) {
  return <div className="sli-file-audit__ace-details"><FactList facts={[
    { label: t("file-audit.acl.position"), value: String(ace.ordinal) },
    { label: "SID", value: ace.sid },
    { label: t("file-audit.acl.kind"), value: `${aceKind(ace)} (${ace.ace_type})` },
    { label: t("file-audit.acl.mask"), value: ace.mask_raw },
    { label: t("file-audit.acl.flags"), value: ace.flags_raw || "—" },
    { label: t("file-audit.acl.applies_to"), value: aceAppliesTo(ace) },
    { label: t("file-audit.acl.inheritance"), value: aceInheritance(ace) },
  ]}/><details><summary>{t("file-audit.acl.raw")}</summary><pre>{ace.raw}</pre></details></div>;
}

export function FileAuditAclTable({ acl, title, initialPageSize = 50, onPageSize, shareLevel = false }: {
  acl?: FileAuditAcl; title: string; initialPageSize?: number; shareLevel?: boolean; onPageSize?: (size: number) => void;
}) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<AceFilter>("all");
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(initialPageSize);
  const [selected, setSelected] = useState<string | null>(null);
  const entries = useMemo(() => filterAces(acl?.aces ?? [], search, filter), [acl, search, filter]);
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
  const visibleColumns = shareLevel ? columns.slice(0, 3) : columns;
  const reset = () => { setPage(0); setSelected(null); };
  return <section className="sli-file-audit__acl" aria-label={title}>
    <h2>{title}</h2>
    {!acl || acl.state === "missing" ? <p className="sli-file-audit__local-state">{t("file-audit.acl.not_read")}</p> : <>
      <DataTable caption={title} columns={visibleColumns} rows={entries.slice(page * pageSize, (page + 1) * pageSize)}
        rowKey={ace => String(ace.ordinal)} compact density="compact" showFooter={!shareLevel || entries.length > pageSize} wrapCells selectedKey={selected}
        onRowClick={toggle}
        renderExpandedRow={ace => <FileAuditAceDetails ace={ace}/>}
        toolbar={!shareLevel || (acl.aces.length > initialPageSize) ? <FilterBar layout="inline" applyInline compact
          primaryKeys={["search", "filter"]} fields={[
            { key: "search", kind: "text", label: t("file-audit.acl.search"), placeholder: t("file-audit.acl.search"), immediate: true },
            { key: "filter", kind: "select", label: t("file-audit.acl.filter"), hideLabel: true, options: (["all", "explicit", "inherited", "deny"] as const)
              .map(value => ({ value, label: t("file-audit.acl." + value as "file-audit.acl.all") })) },
          ]}
          values={{ search, filter }} onApply={next => { reset(); setSearch(String(next.search ?? "")); setFilter((next.filter ?? "all") as AceFilter); }}/>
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
