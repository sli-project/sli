import { Checkbox } from "../../design-system/Checkbox";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, ApiResponseError, type BackupList, type BackupSet } from "../../api/client";
import { Button, DataTable, StateView, type TableColumn } from "../../design-system";
import { t, type MessageKey } from "../../i18n";
import { resolveMessage } from "../../i18n/messages";
import { formatByteSize } from "../../shared/byte-size";
import { formatDateTime } from "../../shared/date-time";
import { useTimeZone } from "../../shared/time-zone";

const queryKey = ["backup-settings"] as const;
const backupsKey = ["backups"] as const;
const pathErrors = new Map<string, MessageKey>([
  ["backup_settings_invalid", "backupSettings.pathInvalid"],
  ["native_backup_root_invalid", "backupSettings.pathMissing"],
  ["native_backup_root_untrusted", "backupSettings.pathUntrusted"],
  ["native_backup_root_same_device", "backupSettings.pathSameDisk"],
  ["native_backup_root_insufficient_space", "backupSettings.pathSpace"],
  ["native_backup_root_mount_mismatch", "backupSettings.pathMount"],
]);
function validDirectory(value: string): boolean {
  return /^(\/[A-Za-z0-9_.-]+)+$/.test(value)
    && !value.split("/").some((segment) => segment === "." || segment === "..");
}

function BackupRuns({ configured, ready }: { configured: boolean; ready: boolean }) {
  const client = useQueryClient();
  const { timeZone } = useTimeZone();
  const list = useQuery({
    queryKey: backupsKey, queryFn: ({ signal }) => api.backups(signal), enabled: configured,
    retry: false, refetchOnWindowFocus: false, refetchOnReconnect: false,
    refetchInterval: (query) => query.state.data?.run.status === "running" ? 5000 : false,
  });
  const start = useMutation({
    mutationFn: api.runBackup,
    onSuccess: async (run) => {
      await client.cancelQueries({ queryKey: backupsKey });
      client.setQueryData<BackupList>(backupsKey, (previous) => ({ items: previous?.items ?? [], run }));
    },
    onError: (error) => {
      if (error instanceof ApiResponseError && error.code === "native_backup_running") void list.refetch();
    },
  });
  const data = configured ? list.data : undefined;
  const running = !list.isError && data?.run.status === "running" ? data.run : undefined;
  const startError = start.error instanceof ApiResponseError ? start.error : undefined;
  const showStartError = start.isError && (startError?.code !== "native_backup_running" || list.dataUpdatedAt < start.submittedAt);
  const reason = showStartError ? resolveMessage(startError?.payload?.message, t("backupRuns.generic"))
    : data?.run.status === "failed" ? resolveMessage(data.run.message, t("backupRuns.generic")) : undefined;
  const copies = data?.items.filter((row) => row.status === "created").slice(0, 20) ?? [];
  const columns: TableColumn<BackupSet>[] = [
    { key: "finished_at_utc", label: t("backupRuns.date"), kind: "datetime" },
    { key: "size_bytes", label: t("backupRuns.size"), align: "end", render: (row) => formatByteSize(row.size_bytes) },
    { key: "verified_at_utc", label: t("backupRuns.verified"), kind: "date" },
    { key: "actions", label: "", render: () => null },
  ];
  return <>
    <div className="sli-ds-state__actions">
      <Button onClick={() => start.mutate()}
        disabled={!ready || list.isPending || list.isError || start.isPending || Boolean(running)}>{t("backupRuns.run")}</Button>
    </div>
    {running ? <p role="status">{t("backupRuns.running", {
      time: formatDateTime(running.started_at_utc, timeZone, { timeOnly: true }),
    })}</p> : reason && !start.isPending ? <p role="alert">
      {t("backupRuns.failure", { reason })}
    </p> : null}
    {configured && list.isError ? <p role="alert">{t("backupRuns.loadError")}{" "}
      <Button onClick={() => void list.refetch()}>{t("state.retry")}</Button>
    </p> : null}
    {copies.length ? <DataTable columns={columns} rows={copies}
      rowKey={(row) => row.backup_id} labelledBy="backup-settings-title" showFooter={false} stickyHeader={false} showEmptyColumns/> : null}
  </>;
}

export function BackupSettingsSection() {
  const client = useQueryClient();
  const query = useQuery({
    queryKey, queryFn: ({ signal }) => api.backupSettings(signal),
    refetchOnWindowFocus: false, refetchOnReconnect: false,
  });
  const [draft, setDraft] = useState<{ enabled: boolean; path: string } | null>(null);
  const [saved, setSaved] = useState<Date>();
  const { timeZone } = useTimeZone();
  const save = useMutation({
    mutationFn: api.updateBackupSettings,
    onSuccess: (confirmed) => {
      client.setQueryData(queryKey, confirmed);
      setDraft(null);
      setSaved(new Date());
      void client.invalidateQueries({ queryKey: backupsKey });
    },
  });
  const edit = (next: { enabled: boolean; path: string }) => {
    setDraft(next);
    setSaved(undefined);
    save.reset();
  };
  const reload = async () => {
    const refreshed = await query.refetch();
    if (refreshed.isSuccess && refreshed.data.revision !== null) {
      setDraft(null);
      setSaved(undefined);
      save.reset();
    }
  };
  const settings = query.data;
  let content;
  if (query.isPending) {
    content = <StateView state="loading" compact/>;
  } else if (query.isError || !settings?.revision) {
    const denied = query.error instanceof ApiResponseError && query.error.status === 403;
    content = denied ? <StateView state="denied" compact/> : <StateView state="unavailable" compact
      message={t("backupSettings.loadError")} onRetry={() => void reload()}/>;
  } else {
    const enabled = draft?.enabled ?? settings.enabled;
    const path = draft?.path ?? settings.path ?? "";
    const nextPath = path.trim() || null;
    const changed = enabled !== settings.enabled || nextPath !== settings.path;
    const valid = nextPath === null ? !enabled && settings.path === null : validDirectory(nextPath);
    const failure = save.error instanceof ApiResponseError ? save.error : null;
    const conflict = failure?.code === "backup_settings_revision_conflict" || failure?.status === 409;
    const pathError = !valid ? "backupSettings.pathInvalid" : pathErrors.get(failure?.code ?? "");
    const locked = query.isFetching || save.isPending || conflict;
    const storageText = settings.storage_status === "ready" ? "backupSettings.storageReady"
      : settings.storage_status === "unavailable" ? "backupSettings.storageUnavailable" : "backupSettings.storageUnconfigured";
    content = <><form className="sli-ds-form" noValidate aria-busy={save.isPending} onSubmit={(event) => {
      event.preventDefault();
      if (!locked && valid && changed) {
        setSaved(undefined);
        save.mutate({ enabled, path: nextPath, revision: settings.revision });
      }
    }}>
      <div className="sli-ds-form__fields">
        <Checkbox checked={enabled} disabled={locked} onChange={(event) => edit({ enabled: event.target.checked, path })}>{" "}
          {t("backupSettings.enabled")}</Checkbox>
        <div className="sli-ds-form__row">
          <label className="sli-ds-form__label" htmlFor="backup-settings-path">{t("backupSettings.path")}</label>
          <div className="sli-ds-form__value sli-ds-field">
            <input id="backup-settings-path" type="text" autoComplete="off" spellCheck={false} value={path}
              disabled={locked} aria-invalid={Boolean(pathError)}
              aria-describedby={pathError ? "backup-settings-path-error" : undefined}
              onChange={(event) => edit({ enabled, path: event.target.value })}/>
            {pathError ? <p className="sli-ds-field__error" id="backup-settings-path-error" role="alert">{t(pathError)}</p> : null}
          </div>
        </div>
        <p>{t(settings.enabled ? "backupSettings.savedEnabled" : "backupSettings.savedDisabled")}{" "}
          <span>{t(storageText)}</span></p>
      </div>
      {conflict ? <p role="alert">{t("backupSettings.conflict")}</p> : save.isError && !pathError ?
        <p role="alert">{t(failure?.code === "backup_settings_unavailable" ? "backupSettings.saveUnavailable" : "backupSettings.saveError")}</p> : null}
      <div className="sli-ds-filters__actions">
        <Button variant="primary" type="submit" disabled={locked || !changed || !valid}>
          {t(save.isPending ? "platformSettings.saving" : "backupSettings.save")}
        </Button>
        {conflict ? <Button disabled={query.isFetching}
          onClick={() => void reload()}>{t("backupSettings.reload")}</Button> : null}
        {saved ? <span role="status">{t("operations.settings.saved", {
          time: formatDateTime(saved, timeZone, { timeOnly: true }),
        })}</span> : null}
      </div>
    </form>
    <BackupRuns configured={settings.path !== null} ready={settings.storage_status === "ready" && !locked && !changed}/>
    </>;
  }
  return <section id="backup" className="sli-ds-home-section" aria-labelledby="backup-settings-title">
    <h2 id="backup-settings-title" className="sli-ds-section-title">{t("backupSettings.title")}</h2>
    {content}
  </section>;
}
