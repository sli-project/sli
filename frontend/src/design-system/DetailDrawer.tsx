import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { t } from "../i18n";
import { Button } from "./Primitives";

/** Side panel for a selected row or entity; traps focus and closes on Escape. */
export function DetailDrawer({ open, title, subtitle, eyebrow, className, closeIcon, headerActions, onClose, children, footer, size, inline: inlineRequested = false, inlineDialog = false, inlineKeyboard = true, responsive = false, expanded = false }: {
  open: boolean;
  title: ReactNode;
  className?: string;
  closeIcon?: ReactNode;
  subtitle?: ReactNode;
  eyebrow?: ReactNode;
  headerActions?: ReactNode;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  size?: "wide";
  inline?: boolean;
  inlineDialog?: boolean;
  /** A permanently embedded panel can leave keyboard handling to the page. */
  inlineKeyboard?: boolean;
  responsive?: boolean;
  expanded?: boolean;
}) {
  const panel = useRef<HTMLElement | null>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  const titleId = useId();
  const [wide, setWide] = useState(false);
  const inline = inlineRequested || (responsive && wide);

  useEffect(() => {
    if (!responsive || typeof window.matchMedia !== "function") return;
    const screen = window.matchMedia("(min-width: 2200px)");
    const update = () => setWide(screen.matches);
    update();
    screen.addEventListener("change", update);
    return () => screen.removeEventListener("change", update);
  }, [responsive]);

  useEffect(() => {
    if (!open || (inline && (!inlineRequested || !inlineKeyboard))) return;
    const previous = document.activeElement as HTMLElement | null;
    const focusable = () => [...(panel.current?.querySelectorAll<HTMLElement>("button:not(:disabled),a[href],input:not(:disabled),select:not(:disabled),textarea:not(:disabled),[tabindex='0']") ?? [])]
      .filter((element) => !element.closest('[hidden],[inert],[aria-hidden="true"]') && getComputedStyle(element).display !== "none" && getComputedStyle(element).visibility !== "hidden");
    if (!inline || inlineDialog) panel.current?.focus({ preventScroll: true });
    const onKey = (event: KeyboardEvent) => {
      if (panel.current?.closest("[inert]")) return;
      if (event.key === "Escape") { event.preventDefault(); closeRef.current(); return; }
      if (inline || event.key !== "Tab") return;
      const items = focusable();
      if (!items.length) { event.preventDefault(); return; }
      const first = items[0], last = items[items.length - 1];
      if (!items.includes(document.activeElement as HTMLElement)) { event.preventDefault(); (event.shiftKey ? last : first).focus(); }
      else if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    };
    document.addEventListener("keydown", onKey);
    return () => { document.removeEventListener("keydown", onKey); if ((!inline || inlineDialog) && previous?.isConnected) previous.focus({ preventScroll: true }); };
  }, [open, inline, inlineRequested, inlineDialog, inlineKeyboard]);

  if (!open) return null;
  return <div className={className ? `sli-ds-drawer ${className}` : "sli-ds-drawer"} data-open data-size={size} data-inline={inline || undefined} data-responsive={responsive || undefined} data-expanded={expanded || undefined}>
    {inline ? null : <div className="sli-ds-drawer__scrim" onClick={onClose} aria-hidden="true"/>}
    <aside ref={panel} className="sli-ds-drawer__panel" role={!inline || inlineDialog ? "dialog" : undefined} aria-modal={inline ? undefined : true} aria-labelledby={titleId} tabIndex={inline && !inlineKeyboard ? undefined : -1}
      onKeyDown={inline && !inlineRequested ? (event) => { if (event.key === "Escape") { event.stopPropagation(); onClose(); } } : undefined}>
      <header className="sli-ds-drawer__header">
        <div>
          {eyebrow ? <div className="sli-ds-drawer__eyebrow">{eyebrow}</div> : null}
          <h2 id={titleId}>{title}</h2>
          {subtitle ? <div className="sli-ds-drawer__subtitle">{subtitle}</div> : null}
        </div>
        {headerActions ? <div className="sli-ds-header__actions">{headerActions}<Button variant="ghost" onClick={onClose} aria-label={t("drawer.close")}>{closeIcon ?? "✕"}</Button></div>
          : <Button variant="ghost" onClick={onClose} aria-label={t("drawer.close")}>{closeIcon ?? "✕"}</Button>}
      </header>
      <div className="sli-ds-drawer__body">{children}</div>
      {footer ? <footer className="sli-ds-drawer__footer">{footer}</footer> : null}
    </aside>
  </div>;
}

/** Definition list for drawer and entity-card facts; missing values are shown explicitly. */
export function FactList({ facts, columns = 1 }: { facts: Array<{ label: string; value: ReactNode }>; columns?: 1 | 2 }) {
  return <dl className="sli-ds-facts" data-columns={columns === 2 ? 2 : undefined}>{facts.map((fact) => <div key={fact.label}>
    <dt>{fact.label}</dt>
    <dd>{fact.value === null || fact.value === undefined || fact.value === "" ? t("table.noValue") : fact.value}</dd>
  </div>)}</dl>;
}
