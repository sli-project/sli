"""Keep the public CA diagnostic routes and the fixed wire contract in sync."""
from pathlib import Path
import re

import yaml

ROOT = Path(__file__).resolve().parents[2]
API = yaml.safe_load((ROOT / "docs/api/openapi.yaml").read_text(encoding="utf-8"))
SCHEMAS = API["components"]["schemas"]
AGENTS = ROOT / "server-dotnet/src/Sli.Server/Agents"


def test_certificate_authority_control_routes_and_confirmation_shape():
    service = (AGENTS / "Control/CertificateAuthorityControl.cs").read_text(encoding="utf-8")
    routes = (AGENTS / "Control/AgentControlEndpoints.cs").read_text(encoding="utf-8")
    client = (ROOT / "frontend/src/api/client.ts").read_text(encoding="utf-8")
    path = "/api/v1/admin/agents/certificate-authority"
    assert f'PreviewPath = "{path}"' in service
    assert 'ApplyPath = PreviewPath + "/apply"' in service
    request = SCHEMAS["CertificateAuthorityRequest"]
    assert set(request["required"]) == set(request["properties"]) == {"agent_id", "expected_revision", "action"}
    assert request["properties"]["agent_id"]["format"] == "uuid"
    actions = ["probe", "subscribe", "stop"]
    assert request["properties"]["action"]["enum"] == ["inspect", *actions]
    for name, url in (("PreviewPath", path), ("ApplyPath", path + "/apply")):
        assert f"MapPost(CertificateAuthorityControl.{name}," in routes
        assert f'"{url}", "POST"' in client
        operation = API["paths"][url]["post"]
        assert operation["security"] == [{"sessionCookie": []}]
        assert operation["x-sli-capability"] == "access.manage"
        assert {"200", "400", "401", "403", "409"} <= operation["responses"].keys()
        schema = operation["requestBody"]["content"]["application/json"]["schema"]
        assert schema["unevaluatedProperties"] is False
        assert schema["allOf"][0]["$ref"] == "#/components/schemas/CertificateAuthorityRequest"
        response = operation["responses"]["200"]["content"]["application/json"]["schema"]
        if name == "ApplyPath":
            confirmation = schema["allOf"][1]
            assert confirmation["required"] == ["plan_sha256"]
            assert confirmation["properties"]["action"]["enum"] == actions
            assert confirmation["properties"]["plan_sha256"]["pattern"] == "^[0-9a-f]{64}$"
            assert set(response["required"]) == {"status", "subscribed"}
        else:
            assert response["oneOf"][0]["$ref"] == "#/components/schemas/CertificateAuthorityPreview"


def test_certificate_authority_agent_wire_is_bounded_and_signed():
    core = (ROOT / "agent-dotnet/src/Sli.Agent.Core/CertificateAuthorityAudit.cs").read_text(encoding="utf-8")
    constants = dict(re.findall(r'public const string (\w+) = "([^"]+)";', core))
    identity = API["paths"]["/api/v1/agent/identity"]["get"]
    post = API["paths"]["/api/v1/agent/windows-audit-report"]["post"]
    assert post["security"] == identity["security"] == [{"agentMutualTls": []}]
    headers = {item["name"] for item in identity["parameters"] if item["in"] == "header"}
    assert {constants["Header"], "X-SLI-Agent-Clock"} <= headers
    assert SCHEMAS["AgentCheckIn"]["properties"][constants["Request"]]["$ref"] == "#/components/schemas/CertificateAuthorityChallenge"
    choices = post["requestBody"]["content"]["application/json"]["schema"]["oneOf"]
    assert {"$ref": "#/components/schemas/CertificateAuthorityPacket"} in choices
    packet = SCHEMAS["CertificateAuthorityPacket"]
    assert set(packet["required"]) == {constants["Report"], "signature"}
    report = packet["properties"][constants["Report"]]
    assert set(report["required"]) == {"request", "observation"}
    assert report["properties"]["request"]["$ref"] == "#/components/schemas/CertificateAuthorityChallenge"
    challenge = SCHEMAS["CertificateAuthorityChallenge"]
    assert set(challenge["required"]) == {"agent_id", "source_id", "revision", "command", "challenge",
                                         "issued_at", "client_at", "authority"}
    assert challenge["properties"]["command"]["enum"] == ["probe", "read"]
    observation = report["properties"]["observation"]
    preview = SCHEMAS["CertificateAuthorityPreview"]
    entries = SCHEMAS["CertificateAuthorityEntries"]
    for schema in (packet, report, observation, entries["items"], challenge, preview):
        assert schema["additionalProperties"] is False
        assert set(schema["required"]) == set(schema["properties"])
    for schema in (observation, preview):
        fields = schema["properties"]
        assert fields["channel"]["const"] == constants["Channel"] == "Security"
        assert fields["provider"]["const"] == constants["Provider"] == "Microsoft-Windows-Security-Auditing"
        assert fields["events"]["$ref"] == "#/components/schemas/CertificateAuthorityEntries"
    assert entries["maxItems"] == preview["properties"]["limit"]["const"] == 64
    assert preview["properties"]["window_hours"]["const"] == 24
    assert set(entries["items"]["required"]) == {"id", "record", "at"}
    assert entries["items"]["properties"]["record"]["type"] == "string"
    assert entries["items"]["properties"]["id"]["enum"] == preview["properties"]["event_ids"]["const"] == [4882, 4885]
    assert "off" in preview["properties"]["state"]["enum"]
