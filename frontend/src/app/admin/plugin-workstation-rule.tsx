import { useEffect, useId, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import { Button, DetailDrawer } from "../../design-system";
import { t } from "../../i18n";
import { fetchWorkstationControls } from "../../plugins/workstations/controls-api";
import { browserTimeZone } from "../../shared/date-time";
import { EMPTY_VALUE } from "../../shared/format";
import { scheduleLabel, workstationLogonPolicy } from "./plugin-settings-model";
import { effectiveWorkingTime, weekdays, workingTimeHref } from "./working-time";
import {
  buildScopeOptions,
  countHourChanges,
  draftToEntry,
  entryToDraft,
  isOvernightShift,
  labelForScope,
  sortHourRows,
  validateHourRows,
  type DraftHourRow,
  type HourFieldKey,
  type HourRowErrors,
  type ScopeOption,
  type WorkstationLogonEntry,
  type WorkstationLogonPolicy,
} from "./workstation-hours-model";
import "./plugin-workstation-rule.css";

function parseEntries(value: unknown): WorkstationLogonPolicy | null {
  const raw = workstationLogonPolicy(value);
  if (!raw) return null;
  const policies = raw.policies.filter(
    (entry): entry is WorkstationLogonEntry =>
      entry !== null && typeof entry === "object" && "scope" in entry && "weekdays" in entry,
  );
  return { version: raw.version, ...(raw.enabled !== undefined ? { enabled: raw.enabled } : {}), policies };
}

function formatDaySummary(days: number[]): string {
  const sorted = [...days].sort((a, b) => a - b);
  if (!sorted.length) return EMPTY_VALUE;
  const label = (day: number) => t(`platformSettings.day.${weekdays[day]}`);
  const first = sorted[0];
  const last = sorted.at(-1) ?? first;
  return sorted.length > 2 && last - first + 1 === sorted.length
    ? `${label(first)}–${label(last)}`
    : sorted.map(label).join(", ");
}

export function WorkstationRule({ value, disabled, readOnly = disabled, onSave }: {
  value: unknown;
  disabled: boolean;
  readOnly?: boolean;
  onSave: (next: WorkstationLogonPolicy) => Promise<{ ok: true; savedText: string } | { ok: false; error: string }>;
}) {
  const [open, setOpen] = useState(false);
  const label = t("plugins.sli.workstations.rules.C07.name");
  return <>
    {readOnly ? label : <Button variant="ghost" disabled={disabled} onClick={() => setOpen(true)}>{label}</Button>}
    {open && !readOnly ? <StationHoursDrawer value={value} title={label} onSave={onSave} onClose={() => setOpen(false)}/> : null}
  </>;
}

function StationHoursDrawer({ value, title, onSave, onClose }: {
  value: unknown;
  title: string;
  onSave: (next: WorkstationLogonPolicy) => Promise<{ ok: true; savedText: string } | { ok: false; error: string }>;
  onClose: () => void;
}) {
  const uidCounter = useRef(0);
  const nextUid = () => `row-${++uidCounter.current}`;
  const listboxId = useId();

  const controls = useQuery({
    queryKey: ["workstations.overview", "station-hours-controls"],
    queryFn: ({ signal }) => fetchWorkstationControls(null, "24h", signal, "all"),
    retry: false,
    staleTime: 30_000,
  });
  const platform = useQuery({
    queryKey: ["platform-settings"],
    queryFn: api.platformSettings,
    retry: false,
  });

  const sharedReady = platform.isSuccess;
  const shared = sharedReady ? effectiveWorkingTime(platform.data?.items) : null;

  const scopeData = useMemo(
    () => buildScopeOptions(controls.data?.fleet_posture ?? []),
    [controls.data],
  );

  type SavedSnapshot = {
    version: number;
    enabled: boolean | undefined;
    entries: WorkstationLogonEntry[];
    byId: Map<string, WorkstationLogonEntry>;
    rows: DraftHourRow[];
  };
  const createSnapshot = (policy: WorkstationLogonPolicy | null, byKey: Map<string, ScopeOption>): SavedSnapshot => {
    const entries = policy?.policies ?? [];
    const byId = new Map<string, WorkstationLogonEntry>();
    const rows = entries.map((entry) => {
      const uid = nextUid();
      byId.set(uid, entry);
      return entryToDraft(entry, uid, byKey);
    });
    return { version: policy?.version ?? 0, enabled: policy?.enabled, entries, byId, rows: sortHourRows(rows) };
  };

  const savedPolicy = useMemo(() => parseEntries(value), [value]);
  const savedSignature = useMemo(() => JSON.stringify(savedPolicy), [savedPolicy]);
  const lastSyncedSigRef = useRef(savedSignature);
  const [savedSnapshot, setSavedSnapshot] = useState<SavedSnapshot>(() => createSnapshot(savedPolicy, scopeData.byKey));

  const [draft, setDraft] = useState<DraftHourRow[]>(savedSnapshot.rows);
  const [errors, setErrors] = useState<Map<string, HourRowErrors>>(new Map());
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState("");
  const [savedText, setSavedText] = useState("");
  const [pendingFocusUid, setPendingFocusUid] = useState<string | null>(null);

  const [openListUid, setOpenListUid] = useState<string | null>(null);
  const [filterText, setFilterText] = useState("");
  const [cursorIndex, setCursorIndex] = useState(-1);
  const [listRect, setListRect] = useState<{ left: number; width: number; top?: number; bottom?: number; maxHeight: number } | null>(null);

  const fieldRefs = useRef<Map<string, HTMLElement>>(new Map());
  const addBtnRef = useRef<HTMLButtonElement>(null);

  const diffCount = useMemo(
    () => countHourChanges(savedSnapshot.entries, draft, savedSnapshot.byId),
    [savedSnapshot, draft],
  );

  // Sync background setting updates only when the drawer has no unsaved edits.
  // When dirty, keep the original snapshot and its version so the server rejects stale writes.
  useEffect(() => {
    if (savedSignature === lastSyncedSigRef.current) return;
    if (diffCount > 0 || saving) return;
    if ((savedPolicy?.version ?? 0) < savedSnapshot.version) return;
    lastSyncedSigRef.current = savedSignature;
    const next = createSnapshot(savedPolicy, scopeData.byKey);
    setSavedSnapshot(next);
    setDraft(next.rows);
    setErrors(new Map());
    setSaveError("");
  }, [savedSignature, savedPolicy, savedSnapshot.version, diffCount, saving, scopeData.byKey]);

  // Refresh saved snapshot and untouched draft labels once controls arrive without overwriting user edits.
  useEffect(() => {
    if (!controls.data) return;
    setSavedSnapshot((prev) => {
      let changed = false;
      const rows = prev.rows.map((row) => {
        if (!row.scope) return row;
        const nextLabel = labelForScope(row.scope, scopeData.byKey);
        if (nextLabel === row.label) return row;
        changed = true;
        return { ...row, label: nextLabel };
      });
      return changed ? { ...prev, rows } : prev;
    });
    setDraft((prev) => prev.map((row) => {
      if (!row.scope) return row;
      const nextLabel = labelForScope(row.scope, scopeData.byKey);
      return nextLabel === row.label ? row : { ...row, label: nextLabel };
    }));
  }, [controls.data, scopeData.byKey]);

  useEffect(() => {
    if (!pendingFocusUid) return;
    const target = fieldRefs.current.get(`${pendingFocusUid}:who`);
    target?.focus();
    setPendingFocusUid(null);
  }, [pendingFocusUid, draft]);

  const closeList = () => {
    setOpenListUid(null);
    setCursorIndex(-1);
    setListRect(null);
  };

  useEffect(() => {
    if (!openListUid) return;
    const onResize = () => closeList();
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, [openListUid]);

  const filteredGroups = useMemo(() => {
    const query = filterText.trim().toLowerCase();
    const match = (opt: ScopeOption) => !query || opt.displayLabel.toLowerCase().includes(query) || opt.searchText.includes(query);
    return [
      { label: t("stationHours.groupComputers"), items: scopeData.computers.filter(match) },
      { label: t("stationHours.groupOus"), items: scopeData.ous.filter(match) },
    ].filter((group) => group.items.length > 0);
  }, [filterText, scopeData]);

  const flatOptions = useMemo(() => filteredGroups.flatMap((group) => group.items), [filteredGroups]);

  function openListFor(uid: string, query: string, input: HTMLInputElement) {
    const rect = input.getBoundingClientRect();
    const below = window.innerHeight - rect.bottom;
    const openUp = below < 200 && rect.top > below;
    setOpenListUid(uid);
    setFilterText(query);
    setCursorIndex(-1);
    setListRect({
      left: rect.left,
      width: Math.max(rect.width, 220),
      maxHeight: Math.min(280, Math.max(120, (openUp ? rect.top : below) - 16)),
      ...(openUp ? { bottom: window.innerHeight - rect.top } : { top: rect.bottom }),
    });
  }

  function clearFieldError(uid: string, field: HourFieldKey) {
    setErrors((prev) => {
      const rowErr = prev.get(uid);
      if (!rowErr || !rowErr[field]) return prev;
      const next = new Map(prev);
      const copy = { ...rowErr };
      delete copy[field];
      if (Object.keys(copy).length) next.set(uid, copy);
      else next.delete(uid);
      return next;
    });
  }

  function chooseOption(uid: string, option: ScopeOption) {
    setDraft((prev) => sortHourRows(prev.map((row) =>
      row.uid === uid ? { ...row, scope: option.scope, label: option.displayLabel, fromSaved: false } : row,
    )));
    clearFieldError(uid, "who");
    setSavedText("");
    setSaveError("");
    closeList();
    requestAnimationFrame(() => fieldRefs.current.get(`${uid}:who`)?.focus());
  }

  function updateRow(uid: string, patch: Partial<DraftHourRow>, clearFields: HourFieldKey[] = []) {
    setDraft((prev) => prev.map((row) => (row.uid === uid ? { ...row, ...patch } : row)));
    for (const field of clearFields) clearFieldError(uid, field);
    setSavedText("");
    setSaveError("");
  }

  function addRow() {
    if (!sharedReady) return;
    closeList();
    const uid = nextUid();
    const newRow: DraftHourRow = {
      uid,
      savedId: null,
      scope: null,
      label: "",
      fromSaved: false,
      timezone: shared?.timezone || browserTimeZone() || "UTC",
      weekdays: shared ? [...shared.weekdays].sort((a, b) => a - b) : [],
      start: shared?.start ?? "",
      end: shared?.end ?? "",
      include_cached_interactive: false,
    };
    setDraft((prev) => [newRow, ...prev]);
    setSavedText("");
    setSaveError("");
    setPendingFocusUid(uid);
  }

  function removeRow(uid: string, index: number) {
    closeList();
    setDraft((prev) => {
      const next = prev.filter((row) => row.uid !== uid);
      const focusTarget = next[index] ?? next[index - 1];
      requestAnimationFrame(() => {
        if (focusTarget) fieldRefs.current.get(`${focusTarget.uid}:who`)?.focus();
        else addBtnRef.current?.focus();
      });
      return next;
    });
    setErrors((prev) => {
      if (!prev.has(uid)) return prev;
      const next = new Map(prev);
      next.delete(uid);
      return next;
    });
    setSavedText("");
    setSaveError("");
  }

  function handleUndo() {
    closeList();
    setDraft(savedSnapshot.rows.map((row) => ({
      ...row,
      label: row.scope ? labelForScope(row.scope, scopeData.byKey) : row.label,
      weekdays: [...row.weekdays],
    })));
    setErrors(new Map());
    setSaveError("");
    setSavedText("");
  }

  async function handleSave() {
    closeList();
    if (saving || diffCount === 0) return;
    const { errors: nextErrors, firstInvalid } = validateHourRows(draft, scopeData.byKey);
    if (firstInvalid) {
      setErrors(nextErrors);
      const el = fieldRefs.current.get(`${firstInvalid.uid}:${firstInvalid.field}`);
      el?.scrollIntoView?.({ block: "nearest" });
      el?.focus();
      return;
    }
    setErrors(new Map());
    setSaving(true);
    setSaveError("");
    const orderedEntries = sortHourRows(draft).map(draftToEntry);
    const keepEnabled = orderedEntries.length === 0 && (savedSnapshot.entries.length > 0 || savedSnapshot.enabled === true) && savedSnapshot.enabled !== false;
    const nextPolicy: WorkstationLogonPolicy = {
      version: savedSnapshot.version + 1,
      ...(savedSnapshot.enabled !== undefined ? { enabled: savedSnapshot.enabled } : keepEnabled ? { enabled: true } : {}),
      policies: orderedEntries,
    };
    const result = await onSave(nextPolicy);
    setSaving(false);
    if (!result.ok) {
      setSaveError(result.error);
      return;
    }
    lastSyncedSigRef.current = JSON.stringify(nextPolicy);
    const nextById = new Map<string, WorkstationLogonEntry>();
    const nextRows = orderedEntries.map((entry) => {
      const uid = nextUid();
      nextById.set(uid, entry);
      return entryToDraft(entry, uid, scopeData.byKey);
    });
    setSavedSnapshot({ version: nextPolicy.version, enabled: nextPolicy.enabled, entries: orderedEntries, byId: nextById, rows: nextRows });
    setDraft(nextRows);
    setSavedText(result.savedText);
  }

  const showFooter = diffCount > 0 || Boolean(savedText) || Boolean(saveError);

  return <DetailDrawer
    open
    size="wide"
    className="sli-station-hours"
    title={title}
    onClose={() => {
      if (openListUid) {
        closeList();
        return;
      }
      onClose();
    }}
    footer={showFooter ? <div className="sli-station-hours__footer" aria-live="polite">
      {saveError ? <div role="alert" className="sli-station-hours__save-error">{saveError}</div> : null}
      {diffCount > 0 ? <>
        <span>{t("pluginPage.checks.changed", { count: diffCount })}</span>
        <span className="sli-station-hours__push"/>
        <Button disabled={saving} onClick={handleUndo}>{t("agents.cancel")}</Button>
        <Button variant="primary" disabled={saving} onClick={() => void handleSave()}>
          {t(saving ? "plugins.saving" : "platformSettings.save")}
        </Button>
      </> : savedText ? <span>{savedText}</span> : null}
    </div> : undefined}
  >
    <div className="sli-ds-table" onScroll={closeList}>
      <table>
        <thead>
          <tr>
            <th>{t("stationHours.colWho")}</th>
            <th>{t("stationHours.colDays")}</th>
            <th>{t("stationHours.colStart")}</th>
            <th>{t("stationHours.colEnd")}</th>
            <th aria-label={t("stationHours.colActions")}/>
          </tr>
        </thead>
        <tbody>
          {draft.map((row, index) => {
            const rowErr = errors.get(row.uid) ?? {};
            const whoErrId = `${row.uid}-err-who`;
            const daysErrId = `${row.uid}-err-days`;
            const startErrId = `${row.uid}-err-start`;
            const endErrId = `${row.uid}-err-end`;
            const overnight = isOvernightShift(row.start, row.end);
            const activeExpanded = openListUid === row.uid && flatOptions.length > 0;
            const activeOptionId = activeExpanded && cursorIndex >= 0 && flatOptions[cursorIndex]
              ? `${listboxId}-${cursorIndex}` : undefined;
            return <tr key={row.uid}>
              <td>
                <div className="sli-station-hours__who-wrap">
                  <input
                    ref={(el) => { if (el) fieldRefs.current.set(`${row.uid}:who`, el); else fieldRefs.current.delete(`${row.uid}:who`); }}
                    className="sli-station-hours__who"
                    role="combobox"
                    aria-label={t("stationHours.colWho")}
                    aria-controls={listboxId}
                    aria-expanded={activeExpanded}
                    aria-autocomplete="list"
                    aria-activedescendant={activeOptionId}
                    aria-invalid={Boolean(rowErr.who) || undefined}
                    aria-describedby={rowErr.who ? whoErrId : undefined}
                    autoComplete="off"
                    value={row.label}
                    onClick={(event) => {
                      event.currentTarget.select();
                      openListFor(row.uid, row.scope ? "" : row.label, event.currentTarget);
                    }}
                    onChange={(event) => {
                      const nextLabel = event.target.value;
                      updateRow(row.uid, { label: nextLabel, scope: null, fromSaved: false }, ["who"]);
                      openListFor(row.uid, nextLabel, event.currentTarget);
                    }}
                    onBlur={() => closeList()}
                    onKeyDown={(event) => {
                      if (event.key === "Escape" && openListUid === row.uid) {
                        event.preventDefault();
                        event.stopPropagation();
                        closeList();
                        return;
                      }
                      if (event.key === "Enter" && activeExpanded) {
                        event.preventDefault();
                        const chosen = flatOptions[cursorIndex >= 0 ? cursorIndex : 0];
                        if (chosen) chooseOption(row.uid, chosen);
                        return;
                      }
                      if (event.key === "ArrowDown" || event.key === "ArrowUp") {
                        event.preventDefault();
                        if (openListUid !== row.uid) {
                          openListFor(row.uid, row.scope ? "" : row.label, event.currentTarget);
                          return;
                        }
                        if (!flatOptions.length) return;
                        const delta = event.key === "ArrowDown" ? 1 : -1;
                        setCursorIndex((prev) => (prev < 0 ? (delta > 0 ? 0 : flatOptions.length - 1) : (prev + flatOptions.length + delta) % flatOptions.length));
                      }
                    }}
                  />
                  {rowErr.who ? <div id={whoErrId} className="sli-station-hours__error">{rowErr.who}</div> : null}
                </div>
              </td>
              <td>
                <div
                  className="sli-station-hours__days"
                  role="group"
                  aria-label={t("stationHours.colDays")}
                  aria-invalid={Boolean(rowErr.weekdays) || undefined}
                  aria-describedby={rowErr.weekdays ? daysErrId : undefined}
                >
                  {weekdays.map((day, dayIndex) => {
                    const active = row.weekdays.includes(dayIndex);
                    return <button
                      key={day}
                      type="button"
                      className="sli-ds-button"
                      data-variant={active ? "primary" : "secondary"}
                      ref={dayIndex === 0 ? (el) => { if (el) fieldRefs.current.set(`${row.uid}:weekdays`, el); else fieldRefs.current.delete(`${row.uid}:weekdays`); } : undefined}
                      aria-pressed={active}
                      onClick={() => {
                        const nextDays = active
                          ? row.weekdays.filter((d) => d !== dayIndex)
                          : [...row.weekdays, dayIndex].sort((a, b) => a - b);
                        updateRow(row.uid, { weekdays: nextDays }, ["weekdays"]);
                      }}
                    >
                      {t(`platformSettings.day.${day}`)}
                    </button>;
                  })}
                </div>
                {rowErr.weekdays ? <div id={daysErrId} className="sli-station-hours__error">{rowErr.weekdays}</div> : null}
              </td>
              <td>
                <input
                  ref={(el) => { if (el) fieldRefs.current.set(`${row.uid}:start`, el); else fieldRefs.current.delete(`${row.uid}:start`); }}
                  className="sli-station-hours__clock"
                  aria-label={t("stationHours.colStart")}
                  maxLength={5}
                  value={row.start}
                  aria-invalid={Boolean(rowErr.start) || undefined}
                  aria-describedby={rowErr.start ? startErrId : undefined}
                  onChange={(event) => updateRow(row.uid, { start: event.target.value }, ["start", "end"])}
                />
                {rowErr.start ? <div id={startErrId} className="sli-station-hours__error">{rowErr.start}</div> : null}
              </td>
              <td>
                <div className="sli-station-hours__end">
                  <input
                    ref={(el) => { if (el) fieldRefs.current.set(`${row.uid}:end`, el); else fieldRefs.current.delete(`${row.uid}:end`); }}
                    className="sli-station-hours__clock"
                    aria-label={t("stationHours.colEnd")}
                    maxLength={5}
                    value={row.end}
                    aria-invalid={Boolean(rowErr.end) || undefined}
                    aria-describedby={rowErr.end ? endErrId : undefined}
                    onChange={(event) => updateRow(row.uid, { end: event.target.value }, ["end"])}
                  />
                  {overnight ? <span className="sli-station-hours__next-day">{t("stationHours.nextDay")}</span> : null}
                </div>
                {rowErr.end ? <div id={endErrId} className="sli-station-hours__error">{rowErr.end}</div> : null}
              </td>
              <td>
                <Button variant="ghost" onClick={() => removeRow(row.uid, index)}>{t("stationHours.delete")}</Button>
              </td>
            </tr>;
          })}
          <tr className="sli-station-hours__base">
            <td>{t("stationHours.allOther")}</td>
            {!sharedReady ? <>
              <td>{EMPTY_VALUE}</td>
              <td>{EMPTY_VALUE}</td>
              <td>{EMPTY_VALUE}</td>
            </> : !shared ? <td colSpan={3}>{t("pluginPage.checks.noWorkingTime")}</td> : <>
              <td>{formatDaySummary(shared.weekdays)}</td>
              <td>{shared.start || EMPTY_VALUE}</td>
              <td>{shared.end || EMPTY_VALUE}</td>
            </>}
            <td><a href={workingTimeHref}>{t("stationHours.sharedLink")}</a></td>
          </tr>
        </tbody>
      </table>
    </div>
    {platform.isError ? <div role="alert" className="sli-station-hours__save-error">{t("pluginPage.hoursFailed")}</div> : null}
    <button type="button" ref={addBtnRef} className="sli-ds-button sli-station-hours__add" disabled={!sharedReady} onClick={addRow}>{t("stationHours.addException")}</button>
    {openListUid && listRect && flatOptions.length > 0 ? <div
      id={listboxId}
      role="listbox"
      className="sli-station-hours__options"
      style={{
        left: `${listRect.left}px`,
        width: `${listRect.width}px`,
        maxHeight: `${listRect.maxHeight}px`,
        ...(listRect.top !== undefined ? { top: `${listRect.top}px` } : { bottom: `${listRect.bottom}px` }),
      }}
      onMouseDown={(event) => event.preventDefault()}
    >
      {filteredGroups.map((group) => {
        return <div key={group.label} role="group" aria-label={group.label}>
          <strong>{group.label}</strong>
          {group.items.map((option) => {
            const idx = flatOptions.indexOf(option);
            return <div
              key={option.key}
              id={`${listboxId}-${idx}`}
              role="option"
              aria-selected={cursorIndex === idx}
              onClick={() => chooseOption(openListUid, option)}
            >
              {option.optionLabel}
            </div>;
          })}
        </div>;
      })}
    </div> : null}
  </DetailDrawer>;
}

export { scheduleLabel };
