import { useMemo, useState } from "react";
import { Button, DataTable, FactList, FilterBar, type TableColumn } from "../../design-system";
import { t } from "../../i18n";
import { aceSubject, aclDifferences, type AclDifference, type FileAuditComparison as Comparison, type FileAuditObservation } from "./acl";
import { aceAppliesTo, aceInheritance, aceKind, aceRights, FileAuditAceDetails } from "./FileAuditAclTable";
import { FILE_AUDIT_PAGE_SIZES } from "./report";

type Layer = "ntfs" | "smb" | "owner" | "sacl";
const aclAt = (item: FileAuditObservation | undefined, layer: Layer) => layer === "smb" ? item?.share.dacl
  : layer === "sacl" ? item?.object?.sacl : item?.object?.dacl;

export function equalObservations(before?: FileAuditObservation, after?: FileAuditObservation) {
  if (!before?.object || !after?.object || before.object.owner_sid !== after.object.owner_sid
      || before.object.sacl_protected !== after.object.sacl_protected) return false;
  return (["smb", "ntfs", "sacl"] as const).every(layer => {
    const oldAcl = aclAt(before, layer), newAcl = aclAt(after, layer);
    if (layer === "sacl" && oldAcl?.state === "missing" && newAcl?.state === "missing") return true;
    return oldAcl?.state === "complete" && newAcl?.state === "complete" && oldAcl.raw === newAcl.raw
      && oldAcl.flags_raw === newAcl.flags_raw && aclDifferences(oldAcl, newAcl)?.every(row => row.change === "unchanged");
  });
}

export function FileAuditComparison({ comparison, pageSize: initialSize, eventsHref }: { comparison: Comparison; pageSize: number; eventsHref?: string }) {
  const [copyState, setCopyState] = useState<"copied" | "failed">();
  const [layer, setLayer] = useState<Layer>("ntfs");
  const [search, setSearch] = useState("");
  const [onlyChanges, setOnlyChanges] = useState(true);
  const [selected, setSelected] = useState<string | null>(null);
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(initialSize);
  const filterValues = useMemo(() => ({ search, onlyChanges: String(onlyChanges) }), [search, onlyChanges]);
  const before = comparison.before, after = comparison.after;
  const beforeFlags = aclAt(before, layer)?.flags_raw, afterFlags = aclAt(after, layer)?.flags_raw;
  const flagsChanged = layer !== "owner" && beforeFlags !== undefined && afterFlags !== undefined && beforeFlags !== afterFlags;
  const changes = useMemo(() => aclDifferences(aclAt(before, layer), aclAt(after, layer)), [before, after, layer]);
  const rows = useMemo(() => changes?.filter(row => (!onlyChanges || row.change !== "unchanged")
    && (!search || [row.before, row.after].flatMap(ace => ace ? [aceSubject(ace), ace.sid, ace.raw, aceRights(ace)] : [])
      .some(value => value?.toLocaleLowerCase().includes(search.toLocaleLowerCase())))) ?? [], [changes, onlyChanges, search]);
  if (equalObservations(before, after)) return <p role="status">{t("file-audit.compare.no_differences")}</p>;
  const reset = () => { setPage(0); setSelected(null); };
  const labels = { ntfs: t("file-audit.acl.ntfs"), smb: t("file-audit.acl.smb"), owner: t("file-audit.workspace.owner"), sacl: t("file-audit.acl.sacl") };
  const rights = (ace?: AclDifference["before"]) => ace
    ? aceKind(ace) + " · " + aceRights(ace) : t("file-audit.compare.not_present");
  const subject = (row: AclDifference) => aceSubject((row.after ?? row.before)!);
  const scope = (row: AclDifference) => {
    const oldScope = row.before && aceAppliesTo(row.before);
    const newScope = row.after && aceAppliesTo(row.after);
    return oldScope && newScope && oldScope !== newScope ? oldScope + " → " + newScope : newScope || oldScope || "—";
  };
  const inheritance = (row: AclDifference) => row.before && row.after
    ? aceInheritance(row.before) + " → " + aceInheritance(row.after) : aceInheritance((row.after ?? row.before)!);
  const columns: TableColumn<AclDifference>[] = [
    { key: "change", label: t("file-audit.compare.change"), render: row => <span className="sli-file-audit__change" data-change={row.change}>
      <span aria-hidden="true">{row.change === "added" ? "+" : row.change === "removed" ? "−" : row.change === "changed" ? "↔" : "="}</span>{t(`file-audit.compare.${row.change}`)}</span> },
    { key: "sid", label: t("file-audit.acl.subject"), wrap: true, value: subject },
    { key: "before", label: t("file-audit.compare.before"), wrap: true, value: row => rights(row.before) },
    { key: "after", label: t("file-audit.compare.after"), wrap: true, value: row => rights(row.after) },
    { key: "applies_to", label: t("file-audit.acl.applies_to"), wrap: true, value: scope },
    { key: "inheritance", label: t("file-audit.acl.inheritance"), wrap: true, value: inheritance },
  ];
  const differences = rows.filter(row => row.change !== "unchanged");
  const copy = async () => {
    const lines = [columns.map(column => column.label), ...differences.map(row => [
      t("file-audit.compare." + row.change as "file-audit.compare.changed"), subject(row), rights(row.before),
      rights(row.after), scope(row), inheritance(row),
    ])];
    try {
      await navigator.clipboard.writeText(lines.map(line => line.map(value => {
        const cell = value.replace(/[\t\r\n]/g, " ");
        return /^\s*[=+\-@]/.test(cell) ? "'" + cell : cell;
      }).join("\t")).join("\n"));
      setCopyState("copied");
    } catch { setCopyState("failed"); }
  };
  return <section className="sli-file-audit__comparison" aria-label={t("file-audit.compare.title")}>
    <div className="sli-file-audit__segments" role="group" aria-label={t("file-audit.compare.layer")}>
      {(Object.keys(labels) as Layer[]).map(key => <Button key={key} aria-pressed={key === layer} onClick={() => { reset(); setLayer(key); }}>{labels[key]}</Button>)}
    </div>
    {flagsChanged ? <div className="sli-file-audit__comparison-sides" aria-label={t("file-audit.compare.acl_flags")}>
      <section><h3>{t("file-audit.compare.before")}</h3><FactList facts={[{ label: t("file-audit.compare.acl_flags"), value: beforeFlags || "—" }]}/></section>
      <section><h3>{t("file-audit.compare.after")}</h3><FactList facts={[{ label: t("file-audit.compare.acl_flags"), value: afterFlags || "—" }]}/></section>
    </div> : null}
    {layer === "owner" ? <div className="sli-file-audit__comparison-sides">
      <section><h3>{t("file-audit.compare.before")}</h3><FactList facts={[{ label: labels.owner, value: before?.object?.owner_name ?? before?.object?.owner_sid ?? t("file-audit.acl.not_read") }]}/></section>
      <section><h3>{t("file-audit.compare.after")}</h3><FactList facts={[{ label: labels.owner, value: after?.object?.owner_name ?? after?.object?.owner_sid ?? t("file-audit.acl.not_read") }]}/></section>
    </div> : changes === null ? <p className="sli-file-audit__local-state">{t("file-audit.compare.incomplete")}</p> : <DataTable
      caption={labels[layer]} columns={columns} rows={rows.slice(page * pageSize, (page + 1) * pageSize)} rowKey={row => row.id}
      compact density="compact" wrapCells selectedKey={selected} onRowClick={row => setSelected(current => current === row.id ? null : row.id)}
      toolbar={<FilterBar layout="inline" applyInline compact primaryKeys={["onlyChanges", "search"]} fields={[
        { key: "onlyChanges", kind: "checkbox", label: t("file-audit.compare.only_changes"), onValue: "true", offValue: "false" },
        { key: "search", kind: "text", label: t("file-audit.acl.search"), placeholder: t("file-audit.acl.search"), immediate: true },
      ]} values={filterValues} onApply={next => {
        reset(); setSearch(String(next.search ?? "")); setOnlyChanges(next.onlyChanges === "true");
      }}/>}
      total={rows.length}
      pageSize={{ value: pageSize, options: FILE_AUDIT_PAGE_SIZES, onChange: size => { reset(); setPageSize(size); } }}
      pagination={{ start: page * pageSize + 1, onPrevious: page > 0 ? () => { setSelected(null); setPage(page - 1); } : undefined,
        onNext: (page + 1) * pageSize < rows.length ? () => { setSelected(null); setPage(page + 1); } : undefined }}
      renderExpandedRow={row => <div className="sli-file-audit__comparison-sides">
        <section><h3>{t("file-audit.compare.before")}</h3>{row.before ? <FileAuditAceDetails ace={row.before}/> : <p>{t("file-audit.compare.not_present")}</p>}</section>
        <section><h3>{t("file-audit.compare.after")}</h3>{row.after ? <FileAuditAceDetails ace={row.after}/> : <p>{t("file-audit.compare.not_present")}</p>}</section>
      </div>}/>}
    {layer !== "owner" ? <details className="sli-file-audit__raw"><summary>{t("file-audit.acl.descriptor")}</summary><div className="sli-file-audit__comparison-sides">
      <section><h3>{t("file-audit.compare.before")}</h3><pre>{aclAt(before, layer)?.raw ?? t("file-audit.acl.not_read")}</pre></section>
      <section><h3>{t("file-audit.compare.after")}</h3><pre>{aclAt(after, layer)?.raw ?? t("file-audit.acl.not_read")}</pre></section>
    </div></details> : null}
    {eventsHref || differences.length > 0 && layer !== "owner" ? <div className="sli-file-audit__segments">
      {eventsHref ? <a className="sli-ds-button" href={eventsHref}>{t("file-audit.compare.path_events")}</a> : null}
      {differences.length > 0 && layer !== "owner" && navigator.clipboard ? <Button onClick={() => void copy()}>
        {t(copyState === "copied" ? "file-audit.workspace.copied" : "file-audit.compare.copy")}
      </Button> : null}
      {copyState === "failed" ? <span role="alert">{t("file-audit.workspace.copy_error")}</span> : null}
    </div> : null}
  </section>;
}
