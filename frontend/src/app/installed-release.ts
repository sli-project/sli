import { api, type ReleaseMetadata } from "../api/client";

export const diagnosticsQuery = {
  queryKey: ["operations-diagnostics"],
  queryFn: () => api.diagnostics(),
  retry: false,
  staleTime: 60_000,
};

export function installedReleaseVersion(release?: Pick<ReleaseMetadata, "release_tag" | "project_version">) {
  return (release?.release_tag || release?.project_version)?.replace(/(?:^|[-+])[0-9a-f]{7,64}$/i, "");
}
