import { useEffect, useState, type FormEvent } from "react";
import { ApiResponseError } from "../../api/client";
import { Button, Checkbox, Icon, Select } from "../../design-system";
import { getLocale, t } from "../../i18n";
import { createFolderAudit, deleteFolderAudit, updateUnwantedCategory } from "./controls-api";
import type { FleetPostureRow, FolderAuditTarget, UnwantedCategory } from "./controls-types";

const FOLDER_PRESETS = [
  { label: "C:\\Finance\\Reports", path: "C:\\Finance\\Reports" },
  { label: "C:\\1C_Export", path: "C:\\1C_Export" },
  { label: "C:\\Users\\admin\\.ssh", path: "C:\\Users\\admin\\.ssh" },
  { label: "D:\\Contracts", path: "D:\\Contracts" },
];

const SW_PRESETS = ["LM Studio", "UltraViewer", "Radmin Viewer", "WireGuard"];

function useEscapeClose(open: boolean, onClose: () => void) {
  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open, onClose]);
}

export function FolderAuditModal({
  open,
  stations,
  initialStationId,
  onClose,
  onCreated,
}: {
  open: boolean;
  stations: FleetPostureRow[];
  initialStationId?: string;
  onClose: () => void;
  onCreated: (path: string) => Promise<void>;
}) {
  useEscapeClose(open, onClose);
  const [stationKey, setStationKey] = useState(initialStationId || stations[0]?.station_id || "");
  const [localPath, setLocalPath] = useState("");
  const [recursive, setRecursive] = useState(true);
  const [auditWriteDelete, setAuditWriteDelete] = useState(true);
  const [auditPermissions, setAuditPermissions] = useState(true);
  const [auditDenials, setAuditDenials] = useState(true);
  const [auditRead, setAuditRead] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setStationKey(initialStationId || stations[0]?.station_id || "");
      setLocalPath("");
      setRecursive(true);
      setAuditWriteDelete(true);
      setAuditPermissions(true);
      setAuditDenials(true);
      setAuditRead(false);
      setError(null);
    }
  }, [open, initialStationId, stations]);

  if (!open) return null;

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const trimmed = localPath.trim();
    if (!trimmed) {
      setError(t("workstations.flagship.modal.folder_path_required"));
      return;
    }
    if (!auditRead && !auditWriteDelete && !auditPermissions && !auditDenials) {
      setError(t("workstations.flagship.modal.folder_ops_required"));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await createFolderAudit({
        station_key: stationKey,
        local_path: trimmed,
        recursive,
        audit_read: auditRead,
        audit_write_delete: auditWriteDelete,
        audit_permissions: auditPermissions,
        audit_denials: auditDenials,
      });
      await onCreated(trimmed);
      onClose();
    } catch (err) {
      setError(err instanceof ApiResponseError ? err.message : t("workstations.flagship.software.mutation_error"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="sli-ds-modal"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="sli-ds-modal__panel" role="dialog" aria-modal="true" aria-labelledby="ws-folder-modal-title">
        <form onSubmit={(e) => void submit(e)}>
          <div className="sli-ds-modal__head">
            <h2 id="ws-folder-modal-title">{t("workstations.flagship.modal.folder_title")}</h2>
            <button
              type="button"
              className="sli-ds-button"
              data-variant="ghost"
              onClick={onClose}
              aria-label={t("drawer.close")}
            >
              <Icon name="close" />
            </button>
          </div>
          <div className="sli-ds-modal__body">
            {error ? (
              <div role="alert" className="sli-ws-modal-alert">
                {error}
              </div>
            ) : null}
            <div className="sli-ws-form-grid-2">
              <div className="sli-ds-field">
                <label>{t("workstations.flagship.modal.folder_station")}</label>
                <Select
                  label={t("workstations.flagship.modal.folder_station")}
                  value={stationKey}
                  onChange={setStationKey}
                  options={stations.map((s) => ({
                    value: s.station_id,
                    label: s.display_name || s.host_name || s.station_id,
                  }))}
                />
              </div>
              <div className="sli-ds-field">
                <label>{t("workstations.flagship.modal.folder_scope")}</label>
                <div className="sli-ds-segments" role="group" aria-label={t("workstations.flagship.modal.folder_scope")}>
                  <button
                    type="button"
                    className="sli-ds-segment"
                    data-selected={recursive || undefined}
                    onClick={() => setRecursive(true)}
                  >
                    {t("workstations.flagship.modal.folder_scope_recursive")}
                  </button>
                  <button
                    type="button"
                    className="sli-ds-segment"
                    data-selected={!recursive || undefined}
                    onClick={() => setRecursive(false)}
                  >
                    {t("workstations.flagship.modal.folder_scope_only")}
                  </button>
                </div>
              </div>
            </div>

            <div className="sli-ds-field">
              <label htmlFor="ws-folder-path-input">{t("workstations.flagship.modal.folder_path")}</label>
              <input
                id="ws-folder-path-input"
                type="text"
                className="sli-ws-mono"
                value={localPath}
                onChange={(e) => setLocalPath(e.target.value)}
                placeholder={t("workstations.flagship.modal.folder_path_placeholder")}
              />
              <div className="sli-ws-preset-row">
                {FOLDER_PRESETS.map((preset) => (
                  <button
                    key={preset.path}
                    type="button"
                    className="sli-ds-chip"
                    onClick={() => setLocalPath(preset.path)}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
              <p className="sli-ws-muted sli-ws-text-xs" style={{ margin: "4px 0 0" }}>
                {t("workstations.flagship.modal.folder_path_hint")}
              </p>
            </div>

            <div className="sli-ds-field">
              <label>{t("workstations.flagship.modal.folder_ops_label")}</label>
              <div className="sli-ws-form-grid-2">
                <div className="sli-ws-check-card">
                  <Checkbox checked={auditWriteDelete} onChange={(e) => setAuditWriteDelete(e.target.checked)}>
                    <span>
                      <strong>{t("workstations.flagship.controls.op_write_delete")}</strong>
                      <span className="sli-ws-muted sli-ws-text-xs sli-ws-block">
                        {t("workstations.flagship.modal.folder_op_write_desc")}
                      </span>
                    </span>
                  </Checkbox>
                </div>
                <div className="sli-ws-check-card">
                  <Checkbox checked={auditPermissions} onChange={(e) => setAuditPermissions(e.target.checked)}>
                    <span>
                      <strong>{t("workstations.flagship.controls.op_permissions")}</strong>
                      <span className="sli-ws-muted sli-ws-text-xs sli-ws-block">
                        {t("workstations.flagship.modal.folder_op_perms_desc")}
                      </span>
                    </span>
                  </Checkbox>
                </div>
                <div className="sli-ws-check-card">
                  <Checkbox checked={auditDenials} onChange={(e) => setAuditDenials(e.target.checked)}>
                    <span>
                      <strong>{t("workstations.flagship.controls.op_denials")}</strong>
                      <span className="sli-ws-muted sli-ws-text-xs sli-ws-block">
                        {t("workstations.flagship.modal.folder_op_deny_desc")}
                      </span>
                    </span>
                  </Checkbox>
                </div>
                <div className="sli-ws-check-card">
                  <Checkbox checked={auditRead} onChange={(e) => setAuditRead(e.target.checked)}>
                    <span>
                      <strong>{t("workstations.flagship.controls.op_read")}</strong>
                      <span className="sli-ws-muted sli-ws-text-xs sli-ws-block">
                        {t("workstations.flagship.modal.folder_op_read_desc")}
                      </span>
                    </span>
                  </Checkbox>
                </div>
              </div>
            </div>

            <div className="sli-ws-kv">
              <span className="sli-ws-kv__label">{t("workstations.flagship.modal.folder_preview_label")}</span>
              <span className="sli-ws-kv__val">{t("workstations.flagship.modal.folder_preview_text")}</span>
            </div>
          </div>
          <div className="sli-ds-modal__footer">
            <Button onClick={onClose}>{t("workstations.flagship.modal.cancel")}</Button>
            <Button type="submit" variant="primary" disabled={busy || !stationKey}>
              {t("workstations.flagship.modal.folder_submit")}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function RevokeFolderModal({
  target,
  onClose,
  onRevoked,
}: {
  target: FolderAuditTarget | null;
  onClose: () => void;
  onRevoked: () => Promise<void>;
}) {
  useEscapeClose(Boolean(target), onClose);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!target) return null;

  const confirm = async () => {
    setBusy(true);
    setError(null);
    try {
      await deleteFolderAudit(target.target_id);
      await onRevoked();
      onClose();
    } catch (err) {
      setError(err instanceof ApiResponseError ? err.message : t("workstations.flagship.software.mutation_error"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="sli-ds-modal"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="sli-ds-modal__panel" data-size="compact" role="dialog" aria-modal="true" aria-labelledby="ws-revoke-modal-title">
        <div className="sli-ds-modal__head">
          <h2 id="ws-revoke-modal-title">{t("workstations.flagship.modal.revoke_title")}</h2>
          <button
            type="button"
            className="sli-ds-button"
            data-variant="ghost"
            onClick={onClose}
            aria-label={t("drawer.close")}
          >
            <Icon name="close" />
          </button>
        </div>
        <div className="sli-ds-modal__body">
          {error ? (
            <div role="alert" className="sli-ws-modal-alert">
              {error}
            </div>
          ) : null}
          <div className="sli-ws-kv">
            <span className="sli-ws-kv__label">{t("workstations.flagship.modal.revoke_target_label")}</span>
            <span className="sli-ws-kv__val">
              <strong>{target.station_name || target.station_key}</strong> ·{" "}
              <span className="sli-ws-mono">{target.local_path}</span>
            </span>
          </div>
          <p className="sli-ws-muted">{t("workstations.flagship.modal.revoke_note")}</p>
        </div>
        <div className="sli-ds-modal__footer">
          <Button onClick={onClose}>{t("workstations.flagship.modal.cancel")}</Button>
          <Button variant="primary" disabled={busy} onClick={() => void confirm()}>
            {t("workstations.flagship.modal.revoke_confirm")}
          </Button>
        </div>
      </div>
    </div>
  );
}

export function SoftwareRuleModal({
  open,
  categories,
  initialCategoryId,
  onClose,
  onSaved,
}: {
  open: boolean;
  categories: UnwantedCategory[];
  initialCategoryId?: string;
  onClose: () => void;
  onSaved: (pattern: string) => Promise<void>;
}) {
  useEscapeClose(open, onClose);
  const locale = getLocale();
  const [categoryId, setCategoryId] = useState(initialCategoryId || categories[0]?.category_id || "");
  const [pattern, setPattern] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setCategoryId(initialCategoryId || categories[0]?.category_id || "");
      setPattern("");
      setError(null);
    }
  }, [open, initialCategoryId, categories]);

  if (!open) return null;

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const trimmed = pattern.trim();
    if (!trimmed) {
      setError(t("workstations.flagship.modal.sw_pattern_required"));
      return;
    }
    const cat = categories.find((c) => c.category_id === categoryId);
    if (!cat) return;
    const nextPatterns = cat.patterns.includes(trimmed) ? cat.patterns : [...cat.patterns, trimmed];
    setBusy(true);
    setError(null);
    try {
      await updateUnwantedCategory(cat.category_id, { patterns: nextPatterns });
      await onSaved(trimmed);
      onClose();
    } catch (err) {
      setError(err instanceof ApiResponseError ? err.message : t("workstations.flagship.software.mutation_error"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="sli-ds-modal"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="sli-ds-modal__panel" role="dialog" aria-modal="true" aria-labelledby="ws-sw-modal-title">
        <form onSubmit={(e) => void submit(e)}>
          <div className="sli-ds-modal__head">
            <h2 id="ws-sw-modal-title">{t("workstations.flagship.modal.sw_title")}</h2>
            <button
              type="button"
              className="sli-ds-button"
              data-variant="ghost"
              onClick={onClose}
              aria-label={t("drawer.close")}
            >
              <Icon name="close" />
            </button>
          </div>
          <div className="sli-ds-modal__body">
            {error ? (
              <div role="alert" className="sli-ws-modal-alert">
                {error}
              </div>
            ) : null}
            <div className="sli-ds-field">
              <label>{t("workstations.flagship.modal.sw_category")}</label>
              <Select
                label={t("workstations.flagship.modal.sw_category")}
                value={categoryId}
                onChange={setCategoryId}
                options={categories.map((c) => ({
                  value: c.category_id,
                  label: locale === "en" ? c.display_name_en : c.display_name_ru,
                }))}
              />
            </div>

            <div className="sli-ds-field">
              <label htmlFor="ws-sw-pattern-input">{t("workstations.flagship.modal.sw_pattern")}</label>
              <input
                id="ws-sw-pattern-input"
                type="text"
                className="sli-ws-mono"
                value={pattern}
                onChange={(e) => setPattern(e.target.value)}
                placeholder={t("workstations.flagship.modal.sw_pattern_placeholder")}
              />
              <div className="sli-ws-preset-row">
                {SW_PRESETS.map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    className="sli-ds-chip"
                    onClick={() => setPattern(preset)}
                  >
                    {preset}
                  </button>
                ))}
              </div>
            </div>

            <div className="sli-ws-kv">
              <span className="sli-ws-kv__label">{t("workstations.flagship.modal.sw_note_label")}</span>
              <span className="sli-ws-kv__val">{t("workstations.flagship.modal.sw_note_text")}</span>
            </div>
          </div>
          <div className="sli-ds-modal__footer">
            <Button onClick={onClose}>{t("workstations.flagship.modal.cancel")}</Button>
            <Button type="submit" variant="primary" disabled={busy || !categoryId}>
              {t("workstations.flagship.modal.sw_submit")}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
}
