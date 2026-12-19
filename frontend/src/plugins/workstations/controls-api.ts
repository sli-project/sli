import { ApiResponseError } from "../../api/client";
import { getLocale } from "../../i18n";
import type {
  ControlsPeriod,
  CreateFolderAuditInput,
  CreateUnwantedExceptionInput,
  FolderAuditTarget,
  UnwantedCategory,
  UnwantedException,
  UpdateUnwantedCategoryInput,
  WorkstationControlsDto,
} from "./controls-types";

const BASE = "/api/v2/reports/workstations.overview";

async function parseError(response: Response): Promise<ApiResponseError> {
  let code: string | undefined;
  let detail: string | undefined;
  let payload: Record<string, unknown> | undefined;
  try {
    const raw = await response.json();
    if (raw && typeof raw === "object") {
      payload = raw as Record<string, unknown>;
      if (typeof payload.error === "string") code = payload.error;
      if (typeof payload.message === "string") detail = payload.message;
    }
  } catch { /* non-JSON body */ }
  return new ApiResponseError(response.status, code, detail, payload);
}

async function sendControlsMutation<T>(path: string, method: "PUT" | "POST" | "DELETE", body?: unknown): Promise<T> {
  const response = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: {
      Accept: "application/json",
      "Accept-Language": getLocale(),
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  if (!response.ok) throw await parseError(response);
  return response.json() as Promise<T>;
}

export function isValidControlsPayload(raw: unknown): raw is WorkstationControlsDto {
  if (!raw || typeof raw !== "object") return false;
  const obj = raw as Record<string, unknown>;
  return (
    typeof obj.state === "string" &&
    obj.posture_summary !== null &&
    typeof obj.posture_summary === "object" &&
    Array.isArray(obj.fleet_posture) &&
    Array.isArray(obj.remote_sessions) &&
    Array.isArray(obj.fleet_software) &&
    Array.isArray(obj.unwanted_categories) &&
    obj.folder_audits !== null &&
    typeof obj.folder_audits === "object" &&
    obj.hardware_usb !== null &&
    typeof obj.hardware_usb === "object" &&
    Array.isArray(obj.promoted_signals)
  );
}

export async function fetchWorkstationControls(
  domain: string | null,
  period: ControlsPeriod,
  signal?: AbortSignal,
  collection = "all",
): Promise<WorkstationControlsDto | null> {
  const query = new URLSearchParams({ period });
  if (collection && collection !== "all") query.set("collection", collection);
  if (domain && /^[1-9]\d*$/.test(domain)) query.set("domain", domain);
  const response = await fetch(`${BASE}/controls?${query.toString()}`, {
    credentials: "same-origin",
    headers: { Accept: "application/json", "Accept-Language": getLocale() },
    ...(signal ? { signal } : {}),
  });
  if (response.status === 404 || response.status === 501 || response.status === 401 || response.status === 403) {
    return null;
  }
  if (!response.ok) throw await parseError(response);
  const raw: unknown = await response.json();
  return isValidControlsPayload(raw) ? raw : null;
}

export function updateUnwantedCategory(categoryId: string, body: UpdateUnwantedCategoryInput): Promise<UnwantedCategory> {
  return sendControlsMutation<UnwantedCategory>(
    `${BASE}/unwanted-software/categories/${encodeURIComponent(categoryId)}`,
    "PUT",
    body,
  );
}

export function createUnwantedException(body: CreateUnwantedExceptionInput): Promise<UnwantedException> {
  return sendControlsMutation<UnwantedException>(`${BASE}/unwanted-software/exceptions`, "POST", body);
}

export function deleteUnwantedException(exceptionId: string): Promise<{ deleted: boolean; exception_id: string }> {
  return sendControlsMutation<{ deleted: boolean; exception_id: string }>(
    `${BASE}/unwanted-software/exceptions/${encodeURIComponent(exceptionId)}`,
    "DELETE",
  );
}

export function createFolderAudit(body: CreateFolderAuditInput): Promise<FolderAuditTarget> {
  return sendControlsMutation<FolderAuditTarget>(`${BASE}/folder-audits`, "POST", body);
}

export function deleteFolderAudit(targetId: string): Promise<{ revoked: boolean; target_id: string }> {
  return sendControlsMutation<{ revoked: boolean; target_id: string }>(
    `${BASE}/folder-audits/${encodeURIComponent(targetId)}`,
    "DELETE",
  );
}
