const adModulePath = "/admin/plugins/sli.ad";

export function adSettingsHref(setting?: string) {
  const search = new URLSearchParams({ tab: "settings" });
  if (setting) search.set("setting", setting);
  return `/app${adModulePath}?${search}`;
}
