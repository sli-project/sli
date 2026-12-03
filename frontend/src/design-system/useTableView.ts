import { useEffect, useState } from "react";
import { api, type TableView, type TableViewPatch } from "../api/client";

type Snapshot = { key: string; view: TableView; saving?: boolean; error?: "load" | "save" };
const defaults: TableView = {};

export function useTableView(key?: string) {
  const [snapshot, setSnapshot] = useState<Snapshot>();
  const [attempt, setAttempt] = useState(0);
  const current = snapshot?.key === key ? snapshot : undefined;

  useEffect(() => {
    if (!key) return;
    const controller = new AbortController();
    setSnapshot(undefined);
    void Promise.resolve().then(() => api.tableView(key, controller.signal)).then(({ item }) => {
      if (!controller.signal.aborted) setSnapshot({ key, view: item ?? defaults });
    }).catch(() => {
      if (!controller.signal.aborted) setSnapshot({ key, view: defaults, error: "load" });
    });
    return () => controller.abort();
  }, [key, attempt]);

  const update = (patch: TableViewPatch) => {
    if (!current || current.saving) return;
    const view = "reset" in patch ? defaults : {
      ...current.view, ...patch, columns: { ...current.view.columns, ...patch.columns },
    };
    const pending = { key: current.key, view, saving: true };
    setSnapshot(pending);
    void Promise.resolve().then(() => api.saveTableView(current.key, patch)).then(({ item }) => {
      setSnapshot((latest) => latest === pending ? { key: current.key, view: item ?? view } : latest);
    }).catch(() => {
      setSnapshot((latest) => latest === pending ? { key: current.key, view: current.view, error: "save" } : latest);
    });
  };

  return { view: current?.view ?? defaults, busy: Boolean(key && (!current || current.saving)),
    error: current?.error, update, reload: () => setAttempt((value) => value + 1) };
}
