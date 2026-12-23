import { useMemo, useState } from "react";
import { Radio, RadioGroup } from "react-aria-components";
import { Badge, SeverityBadge } from "../../design-system";
import { useDateFormatters } from "../../design-system/useDateFormatters";
import { getLocale, t, type MessageKey } from "../../i18n";
import { formatNumber } from "../../shared/format";
import { deviceClassLabel } from "./StationActivity";
import { hardwareChangeLabel, hardwareChangeValues, type HardwareChange } from "./hardware-model";
import type { SeverityLevel, StationDrawerTab, WorkstationControlsDto } from "./controls-types";

export interface WorkstationHwUsbTabProps {
  controls: WorkstationControlsDto | null;
  searchQuery: string;
  onOpenStationDrawer: (stationId: string, tab?: StationDrawerTab) => void;
}

interface HwUsbRow {
  id: string;
  category: "hw" | "usb";
  kindLabel: string;
  severity: SeverityLevel | "ok";
  stationId: string;
  stationName: string;
  observedAt: string | null;
  object: string;
  detail: string;
  rawClass?: string | null;
}

export function WorkstationHwUsbTab({ controls, searchQuery, onOpenStationDrawer }: WorkstationHwUsbTabProps) {
  const { formatDateTime } = useDateFormatters();
  const [mode, setMode] = useState<"all" | "hw" | "usb">("all");
  const [showVirtual, setShowVirtual] = useState(false);
  const locale = getLocale();
  const q = searchQuery.trim().toLowerCase();

  const virtualUsbCount = useMemo(
    () => (controls?.hardware_usb.usb_events ?? []).filter((u) => u.is_virtual === true).length,
    [controls],
  );

  const items = useMemo<HwUsbRow[]>(() => {
    if (!controls) return [];
    const list: HwUsbRow[] = [];

    for (const ch of controls.hardware_usb.hardware_changes) {
      const asChange: HardwareChange = {
        id: ch.id,
        time: ch.observed_at_utc ?? "",
        section: (ch.section as HardwareChange["section"]) ?? "computer",
        component_id: String(ch.component_id ?? ch.id),
        component: typeof ch.component === "string" ? ch.component : null,
        kind: (ch.kind as HardwareChange["kind"]) ?? "changed",
        field: (ch.field as HardwareChange["field"]) ?? null,
        before: (ch.before ?? null) as HardwareChange["before"],
        after: (ch.after ?? null) as HardwareChange["after"],
        severity: (ch.severity as HardwareChange["severity"]) ?? "medium",
      };
      const sev: SeverityLevel =
        ch.severity === "critical" || ch.severity === "high" || ch.severity === "medium" || ch.severity === "low"
          ? ch.severity
          : "medium";
      list.push({
        id: `hw:${ch.id}`,
        category: "hw",
        kindLabel: t("workstations.flagship.hwusb.kind_hw"),
        severity: sev,
        stationId: ch.station_id,
        stationName: ch.station_name || ch.station_id,
        observedAt: ch.observed_at_utc,
        object: asChange.component || String(ch.section ?? "Hardware"),
        detail: `${hardwareChangeLabel(asChange)} · ${hardwareChangeValues(asChange)}`,
      });
    }

    for (const st of controls.fleet_posture) {
      if (st.bl !== "off") continue;
      const offVols = st.bitlocker_volumes.filter((v) => v.bitlocker === "off");
      for (const vol of offVols) {
        list.push({
          id: `bl:${st.station_id}:${vol.mount ?? "sys"}`,
          category: "hw",
          kindLabel: t("workstations.flagship.hwusb.kind_bitlocker"),
          severity: vol.system ? "critical" : "high",
          stationId: st.station_id,
          stationName: st.display_name || st.host_name || st.station_id,
          observedAt: st.last_seen_utc,
          object: vol.mount || "—",
          detail: t("workstations.flagship.hwusb.bitlocker_off", { mount: vol.mount || "—" }),
        });
      }
    }

    for (const usb of controls.hardware_usb.usb_events) {
      if (!showVirtual && usb.is_virtual === true) continue;
      const deviceClass = usb.class_name ? deviceClassLabel(usb.class_name) : null;
      const eventKey = `workstations.flagship.hwusb.usb_${usb.event_kind}` as MessageKey;
      const kindDesc =
        usb.event_kind === 6416 || usb.event_kind === 6423 || usb.event_kind === 6424
          ? t(eventKey)
          : t("workstations.flagship.hwusb.kind_usb");
      const sev: SeverityLevel = usb.event_kind === 6423 ? "medium" : "low";
      list.push({
        id: `usb:${usb.event_id}`,
        category: "usb",
        kindLabel: t("workstations.flagship.hwusb.kind_usb"),
        severity: sev,
        stationId: usb.station_id,
        stationName: usb.station_name || usb.station_id,
        observedAt: usb.observed_at_utc,
        object: usb.device_description || usb.device_id || deviceClass || "USB",
        rawClass: usb.class_name,
        detail: [kindDesc, deviceClass, usb.location].filter(Boolean).join(" · "),
      });
    }

    return list;
  }, [controls, showVirtual, locale]);

  const hwCount = items.filter((i) => i.category === "hw").length;
  const usbCount = items.filter((i) => i.category === "usb").length;

  const filtered = useMemo(() => {
    return items.filter((row) => {
      if (mode !== "all" && row.category !== mode) return false;
      if (q) {
        const hay = `${row.stationName} ${row.stationId} ${row.object} ${row.detail} ${row.kindLabel} ${row.rawClass ?? ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [items, mode, q]);

  return (
    <div className="sli-ds-table sli-ws-panel-wrap">
      <div className="sli-ws-toolbar">
        <RadioGroup
          className="sli-ds-segments"
          orientation="horizontal"
          aria-label={t("workstations.flagship.tab.hwusb")}
          value={mode}
          onChange={(val) => setMode(val === "hw" || val === "usb" ? val : "all")}
        >
          <Radio className="sli-ds-segment" value="all">
            {t("workstations.flagship.hwusb.mode_all", { count: formatNumber(items.length) })}
          </Radio>
          <Radio className="sli-ds-segment" value="hw">
            {t("workstations.flagship.hwusb.mode_hw", { count: formatNumber(hwCount) })}
          </Radio>
          <Radio className="sli-ds-segment" value="usb">
            {t("workstations.flagship.hwusb.mode_usb", { count: formatNumber(usbCount) })}
          </Radio>
        </RadioGroup>

        {virtualUsbCount > 0 ? (
          <div className="sli-ws-toolbar__end">
            <button
              type="button"
              className="sli-ds-chip"
              aria-pressed={showVirtual}
              onClick={() => setShowVirtual((cur) => !cur)}
            >
              {t("workstations.flagship.hwusb.show_virtual", { count: formatNumber(virtualUsbCount) })}
            </button>
          </div>
        ) : null}
      </div>

      <div className="sli-ds-table__scroll">
        <table>
          <thead>
            <tr>
              <th>{t("workstations.flagship.threats.col_severity")}</th>
              <th>{t("workstations.flagship.hwusb.col_time")}</th>
              <th>{t("workstations.flagship.hwusb.col_station")}</th>
              <th>{t("workstations.flagship.hwusb.col_kind")}</th>
              <th>{t("workstations.flagship.hwusb.col_object")}</th>
              <th>{t("workstations.flagship.hwusb.col_detail")}</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={6} className="sli-ws-empty-cell">
                  {t("workstations.flagship.hwusb.empty")}
                </td>
              </tr>
            ) : (
              filtered.map((row) => (
                <tr
                  key={row.id}
                  className="sli-ws-data-row"
                  data-clickable="true"
                  onClick={() => onOpenStationDrawer(row.stationId, "hardware")}
                >
                  <td>
                    {row.severity === "ok" ? (
                      <Badge tone="success">{t("workstations.flagship.noc.health_ok")}</Badge>
                    ) : (
                      <SeverityBadge severity={row.severity} />
                    )}
                  </td>
                  <td className="sli-ws-mono sli-ws-muted sli-ws-nowrap">
                    {row.observedAt ? formatDateTime(row.observedAt) : "—"}
                  </td>
                  <td className="sli-ws-nowrap" onClick={(e) => e.stopPropagation()}>
                    <button
                      type="button"
                      className="sli-ds-table__link"
                      onClick={() => onOpenStationDrawer(row.stationId, "hardware")}
                    >
                      <strong>{row.stationName}</strong>
                    </button>
                  </td>
                  <td className="sli-ws-nowrap">
                    <Badge tone={row.category === "usb" ? "accent" : "warning"}>{row.kindLabel}</Badge>
                  </td>
                  <td>
                    <strong>{row.object}</strong>
                  </td>
                  <td>{row.detail}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
