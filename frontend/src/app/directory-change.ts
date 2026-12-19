import { t, type MessageKey } from "../i18n";
import { en } from "../i18n/en";

function label(key: string) {
  const code = `reports.domain_changes.${key}` as MessageKey;
  return Object.hasOwn(en, code) ? t(code) : "";
}

export function directoryField(attribute: string, key: string) {
  return label(`attribute.${key}`) || attribute;
}

export function directoryOperation(operation: string, permissions?: unknown) {
  if (Array.isArray(permissions)) {
    const changes = permissions.flatMap((item) => {
      const right = label(`right.${item?.right}`);
      if (!right || typeof item.account !== "string" || typeof item.added !== "boolean") return [];
      return [t(item.added ? "reports.domain_changes.right.granted" : "reports.domain_changes.right.revoked",
        { account: item.account, right })];
    });
    if (changes.length) return changes.join(" · ");
  }
  return label(operation === "created" || operation === "deleted" ? operation : `operation.${operation}`);
}
