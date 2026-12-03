import { useId, useState, type FormEvent } from "react";
import { api, ApiResponseError } from "../api/client";
import { Button, useOverlays } from "../design-system";
import { t, type MessageKey } from "../i18n";
import { formatDateTime } from "../shared/date-time";

const fields = [
  { name: "current_password", label: "shell.password.current", autocomplete: "current-password" },
  { name: "new_password", label: "shell.password.new", autocomplete: "new-password" },
  { name: "repeat_password", label: "shell.password.repeat", autocomplete: "new-password" },
] as const;

type FieldName = typeof fields[number]["name"];
type FormError = { field?: FieldName; message: MessageKey };

const passwordErrors: Record<string, FormError> = {
  invalid_current_password: { field: "current_password", message: "shell.password.incorrect" },
  password_mismatch: { field: "repeat_password", message: "shell.password.mismatch" },
  new_password_invalid: { field: "new_password", message: "shell.password.invalid" },
  initial_password_reused: { field: "new_password", message: "shell.password.reused" },
  login_temporarily_locked: { field: "current_password", message: "shell.password.throttled" },
};

export function ChangePasswordForm({ timeZone }: { timeZone: string }) {
  const { closeModal, toast } = useOverlays();
  const [busy, setBusy] = useState(false);
  const [edited, setEdited] = useState(false);
  const [error, setError] = useState<FormError>();
  const prefix = useId();

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const missing = fields.find(({ name }) => !data.get(name));
    if (missing) {
      setError({ field: missing.name, message: "shell.password.required" });
      return;
    }
    const current = String(data.get("current_password"));
    const next = String(data.get("new_password"));
    const repeat = String(data.get("repeat_password"));
    if (next !== repeat) {
      setError(passwordErrors.password_mismatch);
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      await api.changePassword({ current_password: current, new_password: next, repeat_password: repeat });
      if (form.isConnected) closeModal();
      toast(t("platformSettings.savedAt", { time: formatDateTime(new Date(), timeZone, { timeOnly: true }) }), "");
    } catch (failure) {
      const known = failure instanceof ApiResponseError && failure.code && Object.hasOwn(passwordErrors, failure.code)
        ? passwordErrors[failure.code] : undefined;
      setError(known ?? { message: "shell.password.failed" });
    } finally {
      setBusy(false);
    }
  }

  return <form className="sli-ds-form" noValidate onSubmit={submit}>
    <fieldset className="sli-ds-form sli-ds-form__fields" disabled={busy}>
      {fields.map(({ name, label, autocomplete }) => {
        const id = `${prefix}-${name}`;
        const fieldError = error?.field === name ? error : undefined;
        return <div className="sli-ds-field" key={name}>
          <label htmlFor={id}>{t(label)}</label>
          <input id={id} name={name} type="password" autoComplete={autocomplete} required
            aria-invalid={fieldError ? true : undefined} aria-describedby={fieldError ? `${id}-error` : undefined}
            onChange={() => { setEdited(true); if (fieldError) setError(undefined); }}/>
          {fieldError ? <p id={`${id}-error`} className="sli-ds-field__error" role="alert">{t(fieldError.message)}</p> : null}
        </div>;
      })}
    </fieldset>
    {error && !error.field ? <p className="sli-ds-field__error" role="alert">{t(error.message)}</p> : null}
    <div className="sli-ds-form__actions">
      <Button type="submit" variant="primary" disabled={!edited || busy}>{t(busy ? "plugins.saving" : "platformSettings.save")}</Button>
      <Button variant="ghost" onClick={closeModal}>{t("access.assign.drawer.cancel")}</Button>
    </div>
  </form>;
}
