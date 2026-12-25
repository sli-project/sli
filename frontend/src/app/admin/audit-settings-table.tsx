import { useId, type ReactNode } from "react";
import { Button as AriaButton, Dialog, Heading, Modal, ModalOverlay, Switch } from "react-aria-components";
import { Button, DataTable, type TableColumn } from "../../design-system";
import { t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import "./agent-audit-plan.css";

export type AuditRowTone = "ok" | "muted" | "danger" | "pending";

export type AuditSettingDetail = {
  key: string;
  label: string;
  requiredText: string;
  currentText: string;
  ownerText: string;
};

export type AuditOptionalSwitch = {
  title: string;
  warning: string;
  checked: boolean;
  disabled: boolean;
  onToggle: (next: boolean) => void;
};

export type AuditTableRow = {
  key: string;
  title: string;
  detect: string;
  statusText: string;
  statusTone?: AuditRowTone;
  hasSwitch?: boolean;
  checked: boolean;
  switchDisabled: boolean;
  settings: AuditSettingDetail[];
  eventIds: number[];
  issueText?: string;
  issueTone?: "alert" | "status";
  canRetry?: boolean;
  onToggle: (next: boolean) => void;
  onRetry?: () => void;
  optional?: AuditOptionalSwitch;
  extraDetails?: ReactNode;
  renderDetails?: () => ReactNode;
};

export type AuditConfirmDialog = {
  title: string;
  description: string;
  confirmLabel: string;
  confirmDisabled?: boolean;
  extra?: ReactNode;
  onConfirm: () => void;
  onClose: () => void;
};

export type AuditTableViewProps = {
  ariaLabel?: string;
  beforeToolbar?: ReactNode;
  rows: AuditTableRow[];
  expandedRow: string | null;
  onToggleExpand: (rowKey: string) => void;
  hasReport: boolean;
  enabledCount: number;
  totalCount: number;
  showEnableAll: boolean;
  enableAllDisabled: boolean;
  onEnableAll: () => void;
  toolbarActions?: ReactNode;
  checkedAt?: string | null;
  timeZone: string;
  retryDisabled: boolean;
  globalError?: { message: string; onRetry?: () => void; retryDisabled?: boolean };
  confirmDialog?: AuditConfirmDialog | null;
  children?: ReactNode;
};

export function formatEventIds(ids: number[]) {
  const sorted = [...new Set(ids)].sort((a, b) => a - b);
  if (!sorted.length) return "—";
  const parts: string[] = [];
  let index = 0;
  while (index < sorted.length) {
    let end = index;
    while (end + 1 < sorted.length && sorted[end + 1] === sorted[end] + 1) end++;
    if (end - index >= 3) parts.push(`${sorted[index]}–${sorted[end]}`);
    else {
      for (let cursor = index; cursor <= end; cursor++) parts.push(String(sorted[cursor]));
    }
    index = end + 1;
  }
  return parts.join(", ");
}

export function auditMaskText(mask: 1 | 2 | 3) {
  return t(mask === 3 ? "agents.auditMask.both" : mask === 1 ? "agents.auditMask.success" : "agents.auditMask.failure");
}

export function actualMaskText(success: boolean | null, failure: boolean | null) {
  if (success === null || failure === null) return "—";
  if (success && failure) return t("agents.auditMask.both");
  if (success) return t("agents.auditMask.success");
  if (failure) return t("agents.auditMask.failure");
  return t("agents.auditTable.val.none");
}

export function formatAuditRowStatus(params: {
  pendingAction?: "enabling" | "disabling";
  errorAction?: "enabling" | "disabling";
  total: number;
  inForceCount: number;
  disabledCount: number;
  isGpoControlled: boolean;
  policyNames: string[];
}): { statusText: string; statusTone: AuditRowTone } {
  const { pendingAction, errorAction, total, inForceCount, disabledCount, isGpoControlled, policyNames } = params;
  if (pendingAction) {
    return {
      statusText: t(pendingAction === "enabling" ? "agents.auditTable.enabling" : "agents.auditTable.disabling"),
      statusTone: "pending",
    };
  }
  if (errorAction) {
    return {
      statusText: t(errorAction === "disabling" ? "agents.auditTable.disableFailed" : "agents.auditTable.enableFailed"),
      statusTone: "danger",
    };
  }
  if (total <= 0) {
    return { statusText: "—", statusTone: "muted" };
  }
  let base: string | null = null;
  let statusTone: AuditRowTone = "muted";
  if (inForceCount === total) {
    base = t("agents.auditTable.enabled");
    statusTone = "ok";
  } else if (disabledCount > 0 && inForceCount === 0 && disabledCount === total) {
    base = t("agents.auditTable.disabled");
    statusTone = "muted";
  } else if (disabledCount > 0) {
    base = t("agents.auditTable.disabledPartial", { disabled: disabledCount, total });
    statusTone = "muted";
  }
  if (isGpoControlled) {
    if (policyNames.length > 0) {
      const suffix = t("agents.auditTable.policySuffix", { name: policyNames.join(", ") });
      return {
        statusText: base ? `${base}${suffix}` : `${t("agents.auditTable.managedByGpo")}${suffix}`,
        statusTone,
      };
    }
    return {
      statusText: base ? `${base} · ${t("agents.auditTable.managedByGpo")}` : t("agents.auditTable.managedByGpo"),
      statusTone,
    };
  }
  return { statusText: base ?? "—", statusTone };
}

export function AuditTableView({
  ariaLabel,
  beforeToolbar,
  rows,
  expandedRow,
  onToggleExpand,
  hasReport,
  enabledCount,
  totalCount,
  showEnableAll,
  enableAllDisabled,
  onEnableAll,
  toolbarActions,
  checkedAt,
  timeZone,
  retryDisabled,
  globalError,
  confirmDialog,
  children,
}: AuditTableViewProps) {
  const confirmDescriptionId = useId();
  const label = ariaLabel ?? t("agents.windowsAudit");

  const columns: TableColumn<AuditTableRow>[] = [
    {
      key: "group",
      label: t("agents.auditTable.col.group"),
      width: "26%",
      wrap: true,
      render: row => <span className="sli-agent-audit-table__group">
        <span aria-hidden="true" className="sli-agent-audit-table__chevron">{expandedRow === row.key ? "▾" : "▸"}</span>
        <span>{row.title}</span>
      </span>,
    },
    {
      key: "detect",
      label: t("agents.auditTable.col.detect"),
      width: "40%",
      wrap: true,
      value: row => row.detect,
    },
    {
      key: "status",
      label: t("agents.auditTable.col.status"),
      width: "26%",
      wrap: true,
      render: row => <span className="sli-agent-audit-table__status" data-tone={row.statusTone}>
        <span>{row.statusText}</span>
        {row.canRetry && row.onRetry ? <Button variant="ghost" className="sli-agent-audit-table__retry" disabled={retryDisabled} onClick={event => {
          event.stopPropagation();
          row.onRetry?.();
        }}>{t("agents.auditTable.retry")}</Button> : null}
      </span>,
    },
    {
      key: "toggle",
      label: "",
      width: "8%",
      align: "end",
      renderHeader: () => <span className="sli-ds-sr-only">{t("agents.auditTable.col.toggle")}</span>,
      render: row => row.hasSwitch === false ? null : <div className="sli-agent-audit-table__switch"
        onClick={event => event.stopPropagation()}
        onKeyDown={event => event.stopPropagation()}>
        <Switch className="sli-ds-switch" aria-label={row.title}
          isSelected={row.checked} isDisabled={row.switchDisabled}
          onChange={row.onToggle}>
          <span className="sli-ds-switch__track" aria-hidden="true"/>
        </Switch>
      </div>,
    },
  ];

  function renderDetails(row: AuditTableRow) {
    if (row.renderDetails) {
      return <div className="sli-agent-audit-details">{row.renderDetails()}</div>;
    }
    return <div className="sli-agent-audit-details">
      {row.settings.length > 0 ? <div className="sli-agent-audit-details__grid" role="group" aria-label={row.title}>
        <div className="sli-agent-audit-details__head">
          <span>{t("agents.auditTable.details.setting")}</span>
          <span>{t("agents.auditTable.details.required")}</span>
          <span>{t("agents.auditTable.details.current")}</span>
          <span>{t("agents.auditTable.details.owner")}</span>
        </div>
        {row.settings.map(item => <div className="sli-agent-audit-details__row" key={item.key}>
          <span>{item.label}</span>
          <span>{item.requiredText}</span>
          <span>{item.currentText}</span>
          <span>{item.ownerText}</span>
        </div>)}
      </div> : null}
      {row.issueText ? <div className="sli-agent-audit-details__issue" role={row.issueTone ?? "status"}>
        <span>{row.issueText}</span>
        {row.canRetry && row.onRetry ? <Button disabled={retryDisabled} onClick={row.onRetry}>{t("agents.auditTable.retry")}</Button> : null}
      </div> : null}
      <div className="sli-agent-audit-details__events">
        {t("agents.auditTable.events", { ids: formatEventIds(row.eventIds) })}
      </div>
      {row.optional ? <div className="sli-agent-audit-details__optional">
        <div className="sli-agent-audit-details__optional-text">
          <span>{row.optional.title}</span>
          <small>{row.optional.warning}</small>
        </div>
        <div className="sli-agent-audit-table__switch"
          onClick={event => event.stopPropagation()}
          onKeyDown={event => event.stopPropagation()}>
          <Switch className="sli-ds-switch" aria-label={row.optional.title}
            isSelected={row.optional.checked} isDisabled={row.optional.disabled}
            onChange={row.optional.onToggle}>
            <span className="sli-ds-switch__track" aria-hidden="true"/>
          </Switch>
        </div>
      </div> : null}
      {row.extraDetails}
    </div>;
  }

  return <section className="sli-agent-audit-table" aria-label={label}>
    {beforeToolbar}
    <div className="sli-agent-audit-table__toolbar">
      {hasReport ? <span className="sli-agent-audit-table__summary">{t("agents.auditTable.enabledSummary", { enabled: enabledCount, total: totalCount })}</span> : null}
      {showEnableAll ? <Button variant="primary" disabled={enableAllDisabled} onClick={onEnableAll}>
        {t("agents.auditTable.enableAll")}
      </Button> : null}
      {toolbarActions}
      {checkedAt ? <span className="sli-agent-audit-table__checked">
        {t("agents.auditTable.checkedAt", { date: formatDateTime(checkedAt, timeZone, { withYear: false }) })}
      </span> : null}
    </div>
    {globalError ? <div className="sli-agent-audit-details__issue" role="alert">
      <span>{globalError.message}</span>
      {globalError.onRetry ? <Button disabled={globalError.retryDisabled ?? retryDisabled} onClick={globalError.onRetry}>{t("agents.auditTable.retry")}</Button> : null}
    </div> : null}
    <DataTable
      columns={columns}
      rows={rows}
      rowKey={row => row.key}
      caption={label}
      density="compact"
      showFooter={false}
      stickyHeader={false}
      selectedKey={expandedRow ?? undefined}
      onRowClick={row => onToggleExpand(row.key)}
      renderExpandedRow={renderDetails}
    />
    {children}
    <ModalOverlay className="sli-ds-modal" isOpen={Boolean(confirmDialog)} isDismissable onOpenChange={open => { if (!open) confirmDialog?.onClose(); }}>
      <Modal className="sli-ds-modal__panel">
        <Dialog className="sli-agent-audit-confirm" aria-describedby={confirmDescriptionId}>
          {confirmDialog ? <>
            <Heading slot="title" level={2}>{confirmDialog.title}</Heading>
            <p id={confirmDescriptionId}>{confirmDialog.description}</p>
            {confirmDialog.extra}
            <div className="sli-ds-form__actions">
              <AriaButton className="sli-ds-button" autoFocus onPress={confirmDialog.onClose}>{t("agents.cancel")}</AriaButton>
              <AriaButton className="sli-ds-button sli-ds-button--primary" isDisabled={confirmDialog.confirmDisabled} onPress={confirmDialog.onConfirm}>
                {confirmDialog.confirmLabel}
              </AriaButton>
            </div>
          </> : null}
        </Dialog>
      </Modal>
    </ModalOverlay>
  </section>;
}
