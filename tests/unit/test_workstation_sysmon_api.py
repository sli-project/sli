"""Keep the workstation Sysmon grant and bounded transport in sync with OpenAPI."""
from pathlib import Path
import re

import yaml

ROOT = Path(__file__).resolve().parents[2]
API = yaml.safe_load((ROOT / "docs/api/openapi.yaml").read_text(encoding="utf-8"))
SCHEMAS = API["components"]["schemas"]
CORE = (ROOT / "agent-dotnet/src/Sli.Agent.Core/WorkstationSysmon.cs").read_text(encoding="utf-8")
CONSTANTS = dict(re.findall(r'public const string (\w+) = "([^"]+)";', CORE))


def test_sysmon_requires_separate_preview_and_confirmation():
    client = (ROOT / "frontend/src/api/client.ts").read_text(encoding="utf-8")
    plan = SCHEMAS["WorkstationSysmonPlan"]
    assert set(plan["required"]) == set(plan["properties"]) == {"agent_id", "expected_revision", CONSTANTS["Key"]}
    actions = ["probe", "subscribe", "stop"]
    assert plan["properties"]["sysmon_1"]["enum"] == ["inspect", "recent", *actions]
    for suffix in ("", "/apply"):
        url = "/api/v1/admin/agents/workstation-audit-plan" + suffix
        assert f'"{url}"' in client
        post = API["paths"][url]["post"]
        branch = post["requestBody"]["content"]["application/json"]["schema"]["oneOf"][0]
        assert branch["allOf"][0]["$ref"] == "#/components/schemas/WorkstationSysmonPlan"
        assert branch["unevaluatedProperties"] is False
        if suffix:
            change = branch["allOf"][1]
            assert change["required"] == ["plan_sha256"]
            assert change["properties"]["sysmon_1"]["enum"] == actions


def test_sysmon_is_an_independent_mtls_observation_without_raw_fields():
    identity = API["paths"]["/api/v1/agent/identity"]["get"]
    post = API["paths"]["/api/v1/agent/windows-audit-report"]["post"]
    assert post["security"] == identity["security"] == [{"agentMutualTls": []}]
    headers = {item["name"] for item in identity["parameters"] if item["in"] == "header"}
    assert {CONSTANTS["Header"], "X-SLI-Agent-Clock"} <= headers
    request = "#/components/schemas/WorkstationSysmonRequest"
    assert SCHEMAS["AgentCheckIn"]["properties"][CONSTANTS["Request"]]["$ref"] == request
    choices = post["requestBody"]["content"]["application/json"]["schema"]["oneOf"]
    assert {"$ref": "#/components/schemas/WorkstationSysmonReport"} in choices
    packet = SCHEMAS["WorkstationSysmonReport"]
    assert set(packet["required"]) == {CONSTANTS["Report"], "signature"}
    report = packet["properties"][CONSTANTS["Report"]]
    assert report["properties"]["request"]["$ref"] == request
    observation = report["properties"]["observation"]
    fields = observation["properties"]
    assert fields["channel"]["const"] == CONSTANTS["Channel"]
    assert fields["provider"]["const"] == CONSTANTS["Provider"]
    assert fields["id"]["const"] == 1 and fields["version"]["const"] == 5
    assert fields["events"]["maxItems"] == SCHEMAS["WorkstationSysmonRequest"]["properties"]["limit"]["maximum"] == 32
    event = fields["events"]["items"]
    assert set(event["required"]) == {"record", "at", "process_guid", "image", "sha256", "hash_status"}
    for schema in (SCHEMAS["WorkstationSysmonRequest"], packet, report, observation, event):
        assert schema["additionalProperties"] is False
        assert set(schema["required"]) == set(schema["properties"])
