import { Switch as AriaSwitch } from "react-aria-components";
import type { ReactNode } from "react";

export function Switch({ label, children, checked, disabled, invalid, onChange }: {
  label: string; children?: ReactNode; checked: boolean; disabled?: boolean; invalid?: boolean; onChange?: (checked: boolean) => void;
}) {
  return <AriaSwitch className="sli-ds-switch" aria-label={label} data-invalid={invalid || undefined}
    isSelected={checked} isDisabled={disabled} onChange={onChange}>
    {children}
    <span className="sli-ds-switch__track" aria-hidden="true"/>
  </AriaSwitch>;
}
