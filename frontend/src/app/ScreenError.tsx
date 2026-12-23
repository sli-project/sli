import { useEffect, useRef } from "react";
import { t } from "../i18n";

export const screenErrorRuntime = {
  reload: () => { window.location.reload(); },
};

export function ScreenError({ error }: { error: unknown }) {
  const reloadRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    console.error(error);
  }, [error]);

  useEffect(() => {
    const focusButton = () => reloadRef.current?.focus({ preventScroll: true });
    focusButton();
    let innerFrame: number | undefined;
    const outerFrame = window.requestAnimationFrame(() => {
      innerFrame = window.requestAnimationFrame(focusButton);
    });
    return () => {
      window.cancelAnimationFrame(outerFrame);
      if (innerFrame !== undefined) window.cancelAnimationFrame(innerFrame);
    };
  }, []);

  return <div className="sli-ds-state" role="alert">
    <div className="sli-ds-state__title">{t("screenError.title")}</div>
    <div className="sli-ds-state__actions">
      <button
        ref={reloadRef}
        type="button"
        className="sli-ds-button"
        onClick={() => screenErrorRuntime.reload()}
      >
        {t("screenError.reload")}
      </button>
    </div>
  </div>;
}
