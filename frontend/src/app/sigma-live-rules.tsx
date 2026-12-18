import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiResponseError } from "../api/client";
import type { SigmaLiveRule } from "../api/sigma-types";
import { Button, DataTable, DetailDrawer, FactList, SeverityBadge, StateView, useOverlays, type TableColumn } from "../design-system";
import { Checkbox } from "../design-system/Checkbox";
import { t, type MessageKey } from "../i18n";

const queryKey = ["sigma-live-rules"];

const ruleTitleKeys: Record<string, MessageKey> = {
  "d99b79d2-0a6f-4f46-ad8b-260b6e17f982": "security.sigma.live.title.auditCleared",
  "14c71865-6cd3-44ae-adaa-1db923fae5f2": "security.sigma.live.title.defenderTamper",
  "7b449a5e-1db5-4dd0-a2dc-4e3a67282538": "security.sigma.live.title.hiddenUser",
  "cfeed607-6aa4-4bbd-9627-b637deb723c8": "security.sigma.live.title.dollarAccount",
  "192a0330-c20b-4356-90b6-7b7049ae0b87": "security.sigma.live.title.overpassTheHash",
  "8eef149c-bd26-49f2-9e5a-9b00e3af499b": "security.sigma.live.title.passTheHash",
  "749c9f5e-b353-4b90-a9c1-05243357ca4b": "security.sigma.live.title.kerberosRelay",
  "c265cf08-3f99-46c1-8d59-328247057d57": "security.sigma.live.title.localAdmin",
  "3a734d25-df5c-4b99-8034-af1ddb5883a4": "security.sigma.live.title.scheduledTask",
  "1d61f71d-59d2-479e-9562-4ff5f4ead16b": "security.sigma.live.title.serviceInstall",
  "42c575ea-e41e-41f1-b248-8093c3e82a28": "security.sigma.live.title.psExec",
  "ffa6861c-4461-4f59-8a41-578c39f3f23e": "security.sigma.live.title.lsassDumpCommand",
  "89ca78fd-b37c-4310-b3d3-81a023f83936": "security.sigma.live.title.schtasksSystem",
  "259a9cdf-c4dd-4fa2-b243-2269e5ab18a2": "security.sigma.live.title.publicRdp",
  "51e33403-2a37-4d66-a574-1fda1782cc31": "security.sigma.live.title.localRdp",
  "0f63e1ef-1eb9-4226-9d54-8927ca08520a": "security.sigma.live.title.adminRdp",
  "1bbf25b9-8038-4154-a50b-118f2a32be27": "security.sigma.live.title.anonymousAccount",
  "6c130acd-0adb-4545-bcc4-2e85d0883c9a": "security.sigma.live.title.kapekaTask",
  "52a85084-6989-40c3-8f32-091e12e13f09": "security.sigma.live.title.smbExec",
  "e97d9903-53b2-41fc-8cb9-889ed4093e80": "security.sigma.live.title.krbRelayUp",
  "4976aa50-8f41-45c6-8b15-ab3fc10e79ed": "security.sigma.live.title.credentialService",
  "a2e5019d-a658-4c6a-92bf-7197b54e2cae": "security.sigma.live.title.powershellService",
  "a27e5fa9-c35e-4e3d-b7e0-1ce2af66ad12": "security.sigma.live.title.csExec",
  "31c51af6-e7aa-4da7-84d4-8f32cc580af2": "security.sigma.live.title.sliverService",
  "91c49341-e2ef-40c0-ac45-49ec5c3fe26c": "security.sigma.live.title.rtCore",
  "5e993621-67d4-488a-b9ae-b420d08b96cb": "security.sigma.live.title.serviceFolder",
  "70f00d10-60b2-4f34-b9a0-dc3df3fe762a": "security.sigma.live.title.serviceScript",
  "060c3ef1-fd0a-4091-bf46-e7d625f60b73": "security.sigma.live.title.adReplication",
  "189e3b02-82b2-4b90-9662-411eb64486d4": "security.sigma.live.title.invokeMimikatz",
  "e0d6c087-2d1c-47fd-8799-3904103c5a98": "security.sigma.live.title.amsiBypass",
  "cdfa73b6-3c9d-4bb8-97f8-ddbd8921f5c5": "security.sigma.live.title.delegationSearch",
  "c1337eb8-921a-4b59-855b-4ba188ddcc42": "security.sigma.live.title.shadowDeletion",
  "c1344fa2-323b-4d2e-9176-84b4d4821c88": "security.sigma.live.title.defenderExclusions",
};
const ruleTitle = (row: SigmaLiveRule) => Object.hasOwn(ruleTitleKeys, row.rule_id) ? t(ruleTitleKeys[row.rule_id]) : row.title;

export function SigmaLiveRules() {
  const [selectedRuleId, setSelectedRuleId] = useState<string>();
  const { openModal, closeModal } = useOverlays();
  const client = useQueryClient();
  const rules = useQuery({ queryKey, queryFn: api.sigmaLiveRules, retry: false });
  const change = useMutation({
    mutationFn: (row: SigmaLiveRule) => api.setSigmaLiveRule(row.rule_id, !row.enabled),
    onMutate: () => client.cancelQueries({ queryKey }),
    onSuccess: (result) => client.setQueryData(queryKey, result),
    onError: () => void client.invalidateQueries({ queryKey }),
  });
  if (rules.isPending) return <StateView state="loading" skeleton="table"/>;
  if (rules.isError) {
    const denied = rules.error instanceof ApiResponseError && [401, 403].includes(rules.error.status);
    if (denied) return <p role="status">{t("state.denied.title")}</p>;
    return <p role="alert">{t("security.sigma.live.read_failed")} <Button onClick={() => void rules.refetch()}>{t("state.retry")}</Button></p>;
  }
  if (!rules.data.rules.length) return <p role="status">{t("security.sigma.live.catalog_empty")}</p>;
  const selected = rules.data.rules.find(row => row.rule_id === selectedRuleId);
  const description = selected && ruleTitleKeys[selected.rule_id]?.replace(".title.", ".detection.") as MessageKey | undefined;
  const columns: TableColumn<SigmaLiveRule>[] = [
    { key: "rule", label: t("security.sigma.live.rule"), render: (row) => <>
      <Checkbox role="switch" aria-label={t("security.sigma.live.toggle", { rule: ruleTitle(row) })} checked={row.enabled} disabled={change.isPending}
        onClick={(event) => event.stopPropagation()}
        onChange={() => {
          if (!row.enabled) {
            change.mutate(row);
            return;
          }
          const name = ruleTitle(row);
          openModal({
            title: t("plugins.disable"),
            body: <p>{t("pluginPage.confirmDisable", { name })}</p>,
            footer: <>
              <Button onClick={closeModal}>{t("agents.cancel")}</Button>
              <Button variant="primary" data-danger onClick={() => { closeModal(); change.mutate(row); }}>{t("plugins.disable")}</Button>
            </>,
          });
        }}/>
      <Button variant="ghost" onClick={() => setSelectedRuleId(row.rule_id)}>{ruleTitle(row)}</Button>
      {change.isError && change.variables?.rule_id === row.rule_id
        ? <div role="alert">{t("security.sigma.live.save_failed")}</div> : null}
    </> },
    { key: "level", label: t("security.sigma.live.level"), render: (row) => <SeverityBadge severity={row.level}
      label={row.level === "informational" ? t("security.sigma.live.informational") : undefined}/> },
  ];
  if (rules.data.rules.some(row => row.matches_24h > 0)) {
    columns.push({ key: "matches", label: t("security.sigma.live.matches"), render: row => row.matches_24h });
  }
  return <>
    <DataTable columns={columns} rows={rules.data.rules} rowKey={row => row.rule_id}
      onRowClick={row => setSelectedRuleId(row.rule_id)} caption={t("pluginPage.tab.rules")}/>
    {selected ? <DetailDrawer open title={ruleTitle(selected)} onClose={() => setSelectedRuleId(undefined)}>
      {description ? <p>{t(description)}</p> : null}
      <FactList facts={[
        { label: t("security.sigma.live.originalTitle"), value: <a href={selected.source_uri} target="_blank" rel="noreferrer">{selected.title}</a> },
        { label: t("security.sigma.live.author"), value: selected.author },
        { label: t("security.sigma.live.license"), value: selected.license },
      ]}/>
    </DetailDrawer> : null}
  </>;
}
