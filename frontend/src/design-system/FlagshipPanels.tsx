import { useEffect, useRef, useState, type ReactNode } from "react";

export function FlagshipCard({ title, count, meta, children, className }: {
  title: string;
  count?: string | number;
  meta?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={className ? `sli-ds-card ${className}` : "sli-ds-card"}>
      <header className="sli-ds-card__head">
        <h2 className="sli-ds-card__title">{title}</h2>
        {meta !== undefined || count !== undefined ? (
          <div className="sli-ds-card__meta">
            {meta}
            {count !== undefined ? <span className="sli-ds-card__count">{count}</span> : null}
          </div>
        ) : null}
      </header>
      <div className="sli-ds-card__body">{children}</div>
    </section>
  );
}

export function SegmentedHealthBar({ fail = 0, warn = 0, ok = 0, info = 0 }: {
  fail?: number;
  warn?: number;
  ok?: number;
  info?: number;
}) {
  const total = Math.max(1, fail + warn + ok + info);
  const pct = (value: number) => `${Math.round((value / total) * 1000) / 10}%`;
  return (
    <div className="sli-ds-seg-bar" aria-hidden="true">
      {fail > 0 ? <span className="sli-ds-seg-bar__fail" style={{ width: pct(fail) }} /> : null}
      {warn > 0 ? <span className="sli-ds-seg-bar__warn" style={{ width: pct(warn) }} /> : null}
      {ok > 0 ? <span className="sli-ds-seg-bar__ok" style={{ width: pct(ok) }} /> : null}
      {info > 0 ? <span className="sli-ds-seg-bar__info" style={{ width: pct(info) }} /> : null}
    </div>
  );
}

export type StackedBarPoint = {
  label: string;
  normal: number;
  alert: number;
};

/** 1:1 responsive SVG stacked bar chart driven by ResizeObserver (no stretched text). */
export function FlagshipBarChart({ points, ariaLabel }: { points: StackedBarPoint[]; ariaLabel: string }) {
  const hostRef = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(560);

  useEffect(() => {
    const el = hostRef.current;
    if (!el) return;
    const measure = (next?: number) => {
      const w = Math.round(next ?? el.getBoundingClientRect().width ?? el.clientWidth);
      if (w >= 160) setWidth(w);
    };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) measure(entry.contentRect.width);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const height = 114;
  const padL = 30;
  const padR = 12;
  const padT = 14;
  const padB = 20;
  const plotW = Math.max(120, width - padL - padR);
  const plotH = height - padT - padB;
  const maxY = Math.max(2, ...points.map((p) => p.normal + p.alert));
  const slotW = plotW / Math.max(1, points.length);
  const barW = Math.max(8, Math.min(28, slotW * 0.58));
  const ticks = [0, Math.ceil(maxY / 2), maxY];
  const labelStep = points.length > 12 ? 3 : points.length > 8 ? 2 : 1;

  return (
    <div className="sli-ds-svg-chart" ref={hostRef} role="img" aria-label={ariaLabel}>
      <svg viewBox={`0 0 ${width} ${height}`} width={width} height={height}>
        {ticks.map((v) => {
          const y = padT + plotH - (v / maxY) * plotH;
          return (
            <g key={v}>
              <line x1={padL} y1={y} x2={width - padR} y2={y} stroke="var(--sli-row-separator)" strokeDasharray={v ? "2 3" : undefined} />
              <text x={padL - 6} y={y + 3.5} textAnchor="end" fill="var(--sli-text-muted)" fontSize="10.5" fontFamily="var(--sli-font-mono)">{v}</text>
            </g>
          );
        })}
        {points.map((p, i) => {
          const cx = padL + i * slotW + slotW / 2;
          const x = cx - barW / 2;
          const alertH = p.alert > 0 ? Math.max(3, (p.alert / maxY) * plotH) : 0;
          const normH = p.normal > 0 ? Math.max(3, (p.normal / maxY) * plotH) : 0;
          const baseY = padT + plotH;
          return (
            <g key={`${p.label}-${i}`}>
              {i % labelStep === 0 || i === points.length - 1 ? (
                <text x={cx} y={height - 4} textAnchor="middle" fill="var(--sli-text-muted)" fontSize="10.5" fontFamily="var(--sli-font-mono)">{p.label}</text>
              ) : null}
              {alertH > 0 ? (
                <rect x={x} y={baseY - alertH} width={barW} height={Math.max(1, alertH - 1)} rx="1.5" fill="var(--sli-severity-high)" />
              ) : null}
              {normH > 0 ? (
                <rect x={x} y={baseY - alertH - normH} width={barW} height={Math.max(1, normH - 1)} rx="1.5" fill="var(--sli-chart-ok)" />
              ) : null}
            </g>
          );
        })}
      </svg>
    </div>
  );
}
