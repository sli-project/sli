import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Dialog, Heading, Modal, ModalOverlay } from "react-aria-components";
import { api, type BackupSettingsResponse, type BackupSettingsUpdate, type StorageOverview } from "../../api/client";
import { Button, DataTable, PageHeader, StateView, type TableColumn } from "../../design-system";
import { t } from "../../i18n";
import { formatByteSize } from "../../shared/byte-size";
import { EMPTY_VALUE } from "../../shared/format";
import { formatDateTime } from "../../shared/date-time";
import { useEffectiveAccess, useTimeZone } from "../App";
import { bootstrapEffectiveRole } from "../access-control";
import { daysLabel, diskForecast } from "./disk-forecast";
import { BackupSettingsSection, backupSaveError, validDirectory } from "./backup-settings";

const eventKey = "storage.event_retention_days";
const historyKey = "ad.snapshot_history_days";
const workstationKey = "workstations.evidence_retention_days";
const retentionRows = [
  { key: eventKey, label: "operations.retention.events", min: 7, max: 365 },
  { key: historyKey, label: "operations.history.title", min: 7, max: 3650 },
  { key: workstationKey, label: "operations.retention.workstations", min: 1, max: 3650 },
] as const;
type Retention = typeof retentionRows[number];
type DraftKey = Retention["key"] | "path" | "time" | "copies" | "enabled";
type Failure = { field: DraftKey; message: string };
const retentionQuery = ["storage-retention"] as const;
const storageQuery = ["operations-storage"] as const;
const validNumber = (value: string, min: number, max: number) => /^[0-9]+$/.test(value) && Number(value) >= min && Number(value) <= max;

function DiskTable({ storage }: { storage: StorageOverview["storage"] }) {
  const database = storage.places?.find(row => row.place === "database");
  const inbox = storage.places?.find(row => row.place === "inbox");
  const rows = [
    { label: t("operations.disk.database"), path: database?.path ?? storage.postgres_volume?.mount_point,
      bytes: database?.sli_bytes ?? storage.footprint?.components?.find(row => row.key === "postgres_database")?.bytes,
      free: database?.free_bytes ?? storage.postgres_volume?.free_bytes, total: database?.total_bytes,
      days: diskForecast(database?.forecast_days ?? storage.postgres_volume_forecast_days) },
    { label: t("operations.disk.inbox"), path: inbox?.path, bytes: inbox?.sli_bytes,
      free: inbox?.free_bytes ?? storage.disk_pressure?.disk?.free_bytes, total: inbox?.total_bytes,
      days: diskForecast(inbox?.forecast_days) },
  ];
  const formatBytes = (value: number | null | undefined) => formatByteSize(value) ?? EMPTY_VALUE;
  const columns: TableColumn<typeof rows[number]>[] = [
    { key: "label", label: t("operations.disk.place") },
    { key: "path", label: t("operations.disk.path"), wrap: true, render: row => row.path ?? EMPTY_VALUE },
    { key: "bytes", label: t("operations.disk.used"), align: "end", render: row => formatBytes(row.bytes) },
    { key: "free", label: t("operations.disk.free"), align: "end", render: row => formatBytes(row.free) },
    { key: "total", label: t("operations.disk.total"), align: "end", render: row => formatBytes(row.total) },
    { key: "days", label: t("operations.disk.forecastColumn"), align: "end", render: row => row.days === null
      ? EMPTY_VALUE : t("operations.disk.approximate", { days: daysLabel(row.days) }) },
  ];
  return <section id="storage-diagnostics" className="sli-ds-home-section">
    <h2 id="storage-disk-title" className="sli-ds-section-title">{t("operations.disk.title")}</h2>
    <DataTable columns={columns} rows={rows} rowKey={row => row.label} labelledBy="storage-disk-title"
      showFooter={false} stickyHeader={false} showEmptyColumns/>
  </section>;
}

function OperationsContent() {
  const access = useEffectiveAccess();
  const canEdit = access?.platform_owner === true && !access.preview;
  const client = useQueryClient();
  const { timeZone } = useTimeZone();
  const [draft, setDraft] = useState<Partial<Record<DraftKey, string>>>({});
  const [failure, setFailure] = useState<Failure>();
  const [confirming, setConfirming] = useState(false);
  const [confirmed, setConfirmed] = useState<string>();
  const [saved, setSaved] = useState<Date>();
  const storage = useQuery({ queryKey: storageQuery, queryFn: api.storageOverview });
  const retention = useQuery({ queryKey: retentionQuery, queryFn: api.storageRetention });
  const plugins = useQuery({ queryKey: ["plugins"], queryFn: api.plugins, refetchInterval: 5_000 });
  const backupQuery = ["backup-settings", canEdit] as const;
  const backup = useQuery({ queryKey: backupQuery, enabled: !!access, retry: false,
    queryFn: ({ signal }) => canEdit ? api.backupSettings(signal) : api.readStorageBackupSettings(signal) });

  const backupFields = backup.data;
  const base: Partial<Record<DraftKey, string>> = {
    ...retention.data,
    path: backupFields?.path ?? "",
    time: backupFields?.time ?? "",
    copies: backupFields?.copies == null ? "" : String(backupFields.copies),
    enabled: String(backupFields?.enabled ?? false),
  };
  const rows = retentionRows.filter(row => row.key !== workstationKey
    || plugins.data?.items.some(plugin => plugin.plugin_id === "sli.workstations" && plugin.enabled));
  const editableKeys: DraftKey[] = [...rows.map(row => row.key), "path", "time", "copies", "enabled"];
  const changed = editableKeys.filter(key => draft[key] !== undefined && draft[key] !== base[key]);
  const current = (key: DraftKey) => (canEdit ? draft[key] : undefined) ?? base[key] ?? "";
  const validRetention = (row: Retention) => validNumber(current(row.key), row.min, row.max);
  const backupChanged = changed.some(key => key === "path" || key === "time" || key === "copies" || key === "enabled");
  const directory = current("path").trim();
  const scheduled = current("enabled") === "true";
  const badPath = directory ? !validDirectory(directory) : scheduled;
  const badTime = !/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/.test(current("time"));
  const badCopies = !validNumber(current("copies"), 1, 365);
  const canSave = canEdit && changed.length > 0
    && rows.every(row => !changed.includes(row.key) || validRetention(row))
    && (!backupChanged || (!!backupFields?.revision && !badPath && !badTime && !badCopies));
  const oldEvent = Number(base[eventKey]);
  const nextEvent = Number(current(eventKey));
  const inbox = storage.data?.storage.places?.find(row => row.place === "inbox");
  const database = storage.data?.storage.places?.find(row => row.place === "database");
  const estimate = diskForecast(inbox?.forecast_days);
  const forecast = estimate ?? diskForecast(database?.forecast_days ?? storage.data?.storage.postgres_volume_forecast_days);
  const forecastPath = estimate === null ? database?.path : inbox?.mount_point ?? inbox?.path;
  const eventChanged = changed.includes(eventKey) && nextEvent !== oldEvent;
  const historyShortened = changed.includes(historyKey) && Number(current(historyKey)) < Number(base[historyKey]);
  const confirmKey = eventChanged || historyShortened
    ? JSON.stringify([eventChanged ? nextEvent : null, historyShortened ? current(historyKey) : null]) : undefined;

  function edit(key: DraftKey, value: string) {
    setDraft(previous => ({ ...previous, [key]: value }));
    setSaved(undefined);
    if (failure?.field === key) setFailure(undefined);
    if (key === eventKey || key === historyKey) setConfirmed(undefined);
  }

  const save = useMutation({
    mutationFn: async () => {
      setFailure(undefined);
      if (backupChanged && backupFields?.revision) {
        const update: BackupSettingsUpdate = {
          enabled: scheduled, path: directory || null, revision: backupFields.revision,
          time: current("time"), copies: Number(current("copies")),
        };
        try {
          const result = await api.updateBackupSettings(update);
          client.setQueryData<BackupSettingsResponse>(backupQuery, result);
          setDraft(previous => {
            const next = { ...previous };
            for (const key of ["path", "time", "copies", "enabled"] as const) delete next[key];
            return next;
          });
          void client.invalidateQueries({ queryKey: ["backups"] });
        } catch (error) {
          const message = backupSaveError(error, directory);
          setFailure({ field: message.field ?? changed.find(key => !rows.some(row => row.key === key)) ?? "path", message: message.text });
          if (message.conflict) void backup.refetch();
          throw error;
        }
      }
      for (const row of [...rows].reverse()) {
        if (!changed.includes(row.key)) continue;
        try {
          const { item } = await api.updatePlatformSetting(row.key, String(Number(current(row.key))));
          client.setQueryData<Record<string, string>>(retentionQuery, before => ({ ...before, [row.key]: item.value }));
          setDraft(previous => {
            const next = { ...previous };
            delete next[row.key];
            return next;
          });
          void client.invalidateQueries({ queryKey: ["platform-settings"] });
          if (row.key === eventKey) void client.invalidateQueries({ queryKey: storageQuery });
        } catch (error) {
          setFailure({ field: row.key, message: t("operations.retention.saveError", { name: t(row.label) }) });
          throw error;
        }
      }
    },
    onSuccess: () => { setSaved(new Date()); setConfirmed(undefined); },
  });

  function submit(event: FormEvent) {
    event.preventDefault();
    if (!canSave || save.isPending) return;
    if (confirmKey && confirmKey !== confirmed) setConfirming(true);
    else save.mutate();
  }

  const columns: TableColumn<Retention>[] = [
    { key: "name", label: t("operations.retention.data"), render: row => t(row.label), wrap: true },
    { key: "days", label: t("operations.retention.period"), width: "8rem", render: row => {
      const invalid = changed.includes(row.key) && !validRetention(row);
      const errorId = `retention-${row.key.replace(/[^a-z0-9_-]/gi, "-")}-error`;
      return <>
        <label className="sli-ds-field sli-ds-form__inline-number">
          <input type="number" aria-label={t(row.label)} value={current(row.key)} min={row.min} max={row.max} step={1}
            readOnly={!canEdit} disabled={save.isPending} onChange={event => edit(row.key, event.target.value)}
            aria-invalid={invalid || failure?.field === row.key}
            aria-describedby={invalid ? errorId : failure?.field === row.key ? "storage-save-error" : undefined}/>
          <span>{t("operations.retention.days")}</span>
        </label>
        {invalid ? <span id={errorId} className="sli-ds-field__error" role="alert">{t("pluginPage.invalid", { label: t(row.label) })}</span> : null}
      </>;
    } },
    { key: "reset", label: "", width: "10rem", render: row => canEdit && changed.includes(row.key)
      ? <Button variant="ghost" disabled={save.isPending} onClick={() => edit(row.key, base[row.key] ?? "")}>
          {t("operations.retention.revert", { days: base[row.key] ?? "" })}
        </Button> : null },
  ];
  const backupErrors = backupChanged ? {
    path: badPath ? t("pluginPage.invalid", { label: t("backupSettings.path") }) : undefined,
    time: badTime ? t("pluginPage.invalid", { label: t("backupSettings.time") }) : undefined,
    copies: badCopies ? t("pluginPage.invalid", { label: t("backupSettings.keep") }) : undefined,
  } : undefined;
  const changes = changed.length;
  const modalTitle = eventChanged ? t("operations.retention.confirm", { days: daysLabel(nextEvent) })
    : t("operations.history.confirmShorten", { days: daysLabel(Number(current(historyKey))) });
  const removesOlder = eventChanged && nextEvent < oldEvent || historyShortened;
  const showForecast = eventChanged && forecast !== null && !!forecastPath;
  return <section className="sli-ds-report">
    <PageHeader title={t("operations.page.title")}/>
    <form className="sli-ds-form sli-ds-form__bounded" onSubmit={submit} noValidate>
      {storage.isLoading ? <StateView state="loading" skeleton="table"/> : storage.isError ? <p role="alert">
        {t("operations.page.unavailable")} <Button onClick={() => void storage.refetch()}>{t("state.retry")}</Button>
      </p> : storage.data ? <DiskTable storage={storage.data.storage}/> : null}
      <section id="history-retention" className="sli-ds-home-section sli-ds-form__fit-table">
        <h2 id="storage-history" className="sli-ds-section-title">{t("operations.retention.title")}</h2>
        {retention.isLoading ? <StateView state="loading" skeleton="table"/> : retention.isError ? <p role="alert">
          {t("operations.history.loadError")} <Button onClick={() => void retention.refetch()}>{t("state.retry")}</Button>
        </p> : retention.data ? <DataTable columns={columns} rows={rows} rowKey={row => row.key}
          labelledBy="storage-history" showFooter={false} stickyHeader={false} showEmptyColumns/> : null}
      </section>
      <BackupSettingsSection canEdit={canEdit} saving={save.isPending} dirty={backupChanged} query={backup}
        fields={{ path: current("path"), time: current("time"), copies: current("copies"), enabled: scheduled }}
        onChange={edit} validationErrors={backupErrors} invalidField={failure?.field ?? (backupChanged
          ? badPath ? "path" : badTime ? "time" : badCopies ? "copies" : undefined : undefined)}/>
      {canEdit && changes > 0 ? <div className="sli-ds-form__save-bar">
        {failure ? <span id="storage-save-error" role="alert">{failure.message}</span> : null}
        <span>{t("operations.settings.changed", { count: changes })}</span>
        <div className="sli-ds-form__actions">
          <Button type="submit" variant="primary" disabled={!canSave || save.isPending}>
            {t(save.isPending ? "plugins.saving" : "operations.settings.save")}
          </Button>
          <Button disabled={save.isPending} onClick={() => { setDraft({}); setFailure(undefined); setConfirmed(undefined); }}>
            {t("settings.general.cancel")}
          </Button>
        </div>
      </div> : null}
      {canEdit && saved && changes === 0 ? <p role="status">{t("operations.settings.saved", {
        time: formatDateTime(saved, timeZone, { timeOnly: true }),
      })}</p> : null}
    </form>
    <ModalOverlay className="sli-ds-modal" isOpen={canEdit && confirming} isDismissable
      onOpenChange={open => { if (!open) setConfirming(false); }}>
      <Modal className="sli-ds-modal__panel"><Dialog aria-describedby={showForecast || removesOlder ? "storage-retention-impact" : undefined}>
        <div className="sli-ds-modal__head"><Heading slot="title" level={2}>{modalTitle}</Heading></div>
        {showForecast || removesOlder ? <div id="storage-retention-impact" className="sli-ds-modal__body">
          {showForecast
            ? <div>{t("operations.retention.forecast", { path: forecastPath, days: daysLabel(forecast) })}</div> : null}
          {eventChanged && historyShortened ? <div>{t("operations.history.confirmShorten", { days: daysLabel(Number(current(historyKey))) })}</div> : null}
          {removesOlder ? <div>{t("operations.retention.deleteOlder")}</div> : null}
        </div> : null}
        <div className="sli-ds-modal__footer">
          <Button autoFocus onClick={() => setConfirming(false)}>{t("settings.general.cancel")}</Button>
          <Button variant="primary" data-danger={removesOlder || undefined}
            disabled={!canSave} onClick={() => { setConfirming(false); setConfirmed(confirmKey); save.mutate(); }}>
            {t("operations.settings.save")}
          </Button>
        </div>
      </Dialog></Modal>
    </ModalOverlay>
  </section>;
}

function deniedDetail() {
  const text = t("operations.auth.denied").replace(/^HTTP\s*403:\s*/i, "");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function OperationsPage() {
  const bootstrap = useQuery({ queryKey: ["bootstrap"], queryFn: api.bootstrap, staleTime: 60_000 });
  if (bootstrap.isLoading) return <section className="sli-ds-report"><PageHeader title={t("operations.page.title")}/><StateView state="loading"/></section>;
  const role = bootstrapEffectiveRole(bootstrap.data) ?? "";
  if (!["admin", "operator"].includes(role)) return <section className="sli-ds-report"><PageHeader title={t("operations.page.title")}/><StateView state="denied" detail={deniedDetail()}/></section>;
  return <OperationsContent/>;
}
