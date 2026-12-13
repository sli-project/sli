import { useMutation, useQuery, useQueryClient, type UseQueryResult } from "@tanstack/react-query";
import { api, ApiResponseError, type BackupList, type BackupSet, type BackupSettingsResponse } from "../../api/client";
import { Button, DataTable, StateView, type TableColumn } from "../../design-system";
import { Switch } from "../../design-system/Switch";
import { t, type MessageKey } from "../../i18n";
import { resolveMessage } from "../../i18n/messages";
import { formatByteSize } from "../../shared/byte-size";
import { formatDateTime } from "../../shared/date-time";
import { useTimeZone } from "../../shared/time-zone";

const pathErrors = new Map<string, MessageKey>([
  ["native_backup_root_invalid", "backupSettings.pathMissing"],
  ["native_backup_root_untrusted", "backupSettings.pathUntrusted"],
  ["native_backup_root_same_device", "backupSettings.pathSameDisk"],
  ["native_backup_root_insufficient_space", "backupSettings.pathSpace"],
  ["native_backup_root_mount_mismatch", "backupSettings.pathMount"],
]);

export function validDirectory(value: string): boolean {
  return /^(\/[A-Za-z0-9_.-]+)+$/.test(value)
    && !value.split("/").some(segment => segment === "." || segment === "..");
}

export function backupSaveError(error: unknown, path: string) {
  const code = error instanceof ApiResponseError ? error.code : "";
  const pathError = pathErrors.get(code ?? "");
  const conflict = code === "backup_settings_revision_conflict";
  if (pathError) return { field: "path" as const, conflict, text: t(pathError, { path }) };
  return { conflict, text: t(conflict ? "backupSettings.conflict" : "backupSettings.saveError") };
}

type BackupFields = { path: string; time: string; copies: string; enabled: boolean };

type BackupFieldErrorKey = "path" | "time" | "copies";

export function BackupSettingsSection({ canEdit, saving, dirty, query, fields, onChange, invalidField, validationErrors }: {
  canEdit: boolean;
  saving: boolean;
  dirty: boolean;
  query: UseQueryResult<BackupSettingsResponse>;
  fields: BackupFields;
  onChange: (key: keyof BackupFields, value: string) => void;
  invalidField?: string;
  validationErrors?: Partial<Record<BackupFieldErrorKey, string>>;
}) {
  const client = useQueryClient();
  const { timeZone } = useTimeZone();
  const backupsKey = ["backups", canEdit] as const;
  const storageUnavailable = query.data?.storage_status === "unavailable";
  const configured = !!query.data?.path && !storageUnavailable;
  const list = useQuery({
    queryKey: backupsKey, queryFn: ({ signal }) => canEdit ? api.backups(signal) : api.readStorageBackups(signal),
    enabled: configured, retry: false, refetchOnWindowFocus: false, refetchOnReconnect: false,
    refetchInterval: query => query.state.data?.run.status === "running" ? 5000 : false,
  });
  const start = useMutation({
    mutationFn: api.runBackup,
    onSuccess: async run => {
      await client.cancelQueries({ queryKey: backupsKey });
      client.setQueryData<BackupList>(backupsKey, previous => ({ items: previous?.items ?? [], run }));
    },
    onError: error => {
      if (error instanceof ApiResponseError && error.code === "native_backup_running") void list.refetch();
    },
  });
  const data = configured ? list.data : undefined;
  const running = !list.isError && data?.run.status === "running" ? data.run : undefined;
  const startError = start.error instanceof ApiResponseError ? start.error : undefined;
  const showStartError = start.isError && (startError?.code !== "native_backup_running" || list.dataUpdatedAt < start.submittedAt);
  const failedRun = data?.run.status === "failed" ? data.run : undefined;
  const reason = showStartError ? resolveMessage(startError?.payload?.message, t("backupRuns.generic"))
    : failedRun && !data?.items.some(row => row.status === "failed" && row.backup_id === failedRun.backup_id)
      ? resolveMessage(failedRun.message, t("backupRuns.generic")) : undefined;
  const columns: TableColumn<BackupSet>[] = [
    { key: "finished_at_utc", label: t("backupRuns.date"), kind: "datetime" },
    { key: "size_bytes", label: t("backupRuns.size"), align: "end",
      render: row => formatByteSize(row.size_bytes) ?? t("table.noValue") },
    { key: "verified_at_utc", label: t("backupRuns.verified"), render: row => row.status === "failed"
      ? row.message?.code === "backupRuns.integrity" ? t("backupRuns.rowIntegrity")
        : row.message?.code === "backupRuns.lowSpace" ? t("backupRuns.rowLowSpace")
          : t("backupRuns.failure", { reason: resolveMessage(row.message, t("backupRuns.generic")) })
      : row.verified_at_utc ? formatDateTime(row.verified_at_utc, timeZone) : t("table.noValue") },
  ];
  const disabled = !canEdit || saving || !query.data?.revision;
  return <section id="backup" className="sli-ds-home-section" aria-labelledby="backup-settings-title">
    <div className="sli-ds-form__section-heading">
      <h2 id="backup-settings-title" className="sli-ds-section-title">{t("backupSettings.title")}</h2>
      {canEdit ? <Button onClick={() => start.mutate()}
        disabled={disabled || dirty || query.data?.storage_status !== "ready" || list.isPending || list.isError || start.isPending || !!running}>
        {t("backupRuns.run")}
      </Button> : null}
    </div>
    {query.isLoading ? <StateView state="loading"/> : null}
    {query.isError || storageUnavailable ? <p role="alert">
      {t("backupSettings.loadError")} <Button onClick={() => void query.refetch()}>{t("state.retry")}</Button>
    </p> : null}
    {!query.isError && query.data ? <div className="sli-ds-form__rows">
      <div className="sli-ds-form__inline-row" data-testid="backup-settings-row">
        <label className="sli-ds-field" data-grow>{t("backupSettings.path")}
          <input type="text" value={fields.path} readOnly={disabled} onChange={event => onChange("path", event.target.value)}
            placeholder="/mnt/backup" aria-invalid={invalidField === "path" || Boolean(validationErrors?.path)}
            aria-describedby={validationErrors?.path ? "backup-path-error" : undefined} maxLength={4096}/>
          {validationErrors?.path ? <span id="backup-path-error" className="sli-ds-field__error" role="alert">{validationErrors.path}</span> : null}
        </label>
        <label className="sli-ds-field sli-ds-form__time">{t("backupSettings.time")}
          <input type="text" inputMode="numeric" value={fields.time} readOnly={disabled}
            placeholder="03:00" onChange={event => onChange("time", event.target.value)}
            aria-invalid={invalidField === "time" || Boolean(validationErrors?.time)}
            aria-describedby={validationErrors?.time ? "backup-time-error" : undefined} maxLength={5}/>
          {validationErrors?.time ? <span id="backup-time-error" className="sli-ds-field__error" role="alert">{validationErrors.time}</span> : null}
        </label>
        <label className="sli-ds-field">{t("backupSettings.keep")}
          <input type="number" value={fields.copies} readOnly={disabled} onChange={event => onChange("copies", event.target.value)}
            aria-invalid={invalidField === "copies" || Boolean(validationErrors?.copies)}
            aria-describedby={validationErrors?.copies ? "backup-copies-error" : undefined} min={1} max={365} step={1}/>
          <span>{t("backupSettings.copies")}</span>
          {validationErrors?.copies ? <span id="backup-copies-error" className="sli-ds-field__error" role="alert">{validationErrors.copies}</span> : null}
        </label>
        <Switch label={t("backupSettings.enabled")} disabled={disabled} checked={fields.enabled} invalid={invalidField === "enabled"}
          onChange={checked => onChange("enabled", String(checked))}/>
      </div>
    </div> : null}
    {running ? <p role="status">{t("backupRuns.running", {
      time: formatDateTime(running.started_at_utc, timeZone, { timeOnly: true }),
    })}</p> : reason && !start.isPending ? <p role="alert">{t("backupRuns.failure", { reason })}</p> : null}
    {configured && list.isError ? <p role="alert">{t("backupRuns.loadError")}{" "}
      <Button onClick={() => void list.refetch()}>{t("state.retry")}</Button>
    </p> : configured && list.isLoading ? <StateView state="loading" skeleton="table"/>
      : data?.items.length ? <DataTable columns={columns} rows={data.items}
          rowKey={row => row.backup_id} labelledBy="backup-settings-title" showFooter={false} stickyHeader={false} showEmptyColumns/>
      : query.isSuccess && (configured || query.data.storage_status === "unconfigured") && !running ? <p>{t("backupRuns.empty")}</p> : null}
  </section>;
}
