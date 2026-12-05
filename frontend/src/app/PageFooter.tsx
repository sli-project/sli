import { t } from "../i18n";

const authorEmail = "suvorov2013@gmail.com";

export function PageFooter({ version }: { version?: string }) {
  return <footer className="sli-ds-page-footer">
    {version && t("footer.release", { version })}
    {t("footer.copyright")} <a href={`mailto:${authorEmail}`}>{t("footer.author")}</a>
  </footer>;
}
