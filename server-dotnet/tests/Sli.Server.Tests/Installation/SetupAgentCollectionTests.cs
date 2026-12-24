using System.Text.Json;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Server.InstallationSetup;
using Sli.Server.Workspace;
using Xunit;

namespace Sli.Server.Tests.InstallationSetup;

// Behavioral vectors from tests/core/test_setup_agent_collection.py.
public sealed class SetupAgentCollectionTests
{
    [Fact]
    public void Setup_keeps_online_workstations_without_dc_sources_and_separates_snapshot_period_from_import_grace()
    {
        var now = DateTimeOffset.UtcNow;
        var agents = Agents();
        agents[0]!["assigned_modules"]!.AsArray().Add(O("""
            {"module_id":"sli.ad-snapshot","enabled":true,"config":{"schedule":{"hours":[0,6,12,18]}}}
            """));
        agents.Add(new JsonObject {
            ["id"] = "agent-2", ["host_id"] = "host-2", ["machine_role"] = "workstation",
            ["status"] = "active", ["last_seen"] = now.ToString("O"), ["assigned_modules"] = new JsonArray()
        });
        var health = SetupCollectionHealth.View(agents, Streams(), now.AddSeconds(1));
        var online = health["items"]!.AsArray().Where(a => T(a!["connection"]) == "online");
        Assert.Equal(["host-1", "host-2"], online.Select(a => T(a!["host_id"])).Order());
        Assert.Equal(1, health["connected_domain_controllers"]!.GetValue<int>());
        var snapshot = online.Single(a => T(a!["id"]) == "agent-1")!["modules"]![1]!["channels"]![0]!;
        Assert.Equal(21600L, snapshot["snapshot_period_seconds"]!.GetValue<long>());
        Assert.Equal(22800L, snapshot["budget_seconds"]!.GetValue<long>());
    }

    [Fact]
    public void Explicit_dc_channels_get_independent_stream_checks_without_changing_legacy_defaults()
    {
        var now = DateTimeOffset.Parse(Stamp);
        var agents = Agents();
        var agent = agents[0]!;
        agent["created_at"] = now.AddHours(-1).ToString("O");
        agent["last_seen"] = Stamp;
        var config = agent["assigned_modules"]![0]!["config"]!.AsObject();
        string[] baseline = ["Security", "System", "Directory Service"];
        string[] additional = ["Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-TaskScheduler/Operational", "DNS Server"];
        string[] channels = [.. baseline, .. additional];
        string[] Requested() => SetupCollectionHealth.Requested(agents).Select(row => T(row!["channel"])).ToArray();
        config.Remove("channels");
        Assert.Equal(baseline, Requested());
        config["channels"] = new JsonObject { ["System"] = false };
        Assert.Equal(new[] { "Security", "Directory Service" }, Requested());

        var enabled = new JsonObject(channels.Select(channel => KeyValuePair.Create(channel, (JsonNode?)JsonValue.Create(true))));
        config["channels"] = enabled;
        Assert.Equal(channels, Requested());
        var streams = new JsonArray(channels.Select(channel => (JsonNode?)new JsonObject {
            ["agent_id"] = "agent-1", ["module_id"] = Dc, ["revision"] = "1", ["channel"] = channel,
            ["last_packet_at"] = Stamp, ["last_import_at"] = Stamp,
        }).ToArray());
        JsonNode Source() => Assert.Single(SetupCollectionHealth.View(agents, streams, now)["items"]!.AsArray())!;
        Assert.Equal("current", T(Source()["state"]));

        streams.RemoveAt(streams.Count - 1);
        var missing = Source();
        Assert.Equal("error", T(missing["state"]));
        var missingCheck = missing["modules"]![0]!["channels"]!.AsArray().Single(channel => T(channel!["state"]) == "error");
        Assert.Equal("DNS Server", T(missingCheck!["channel"]));
        Assert.Equal("packet_missing", T(missingCheck["failure_reason"]));

        enabled["DNS Server"] = false;
        Assert.Equal(channels[..^1], Requested());
        Assert.Equal("current", T(Source()["state"]));
    }

    [Fact]
    public void Setup_checks_the_seventh_dc_channel_only_if_dfs_replication_is_explicitly_enabled()
    {
        var now = DateTimeOffset.Parse(Stamp);
        var agents = Agents();
        var agent = agents[0]!;
        agent["created_at"] = now.AddHours(-1).ToString("O");
        agent["last_seen"] = Stamp;
        var config = agent["assigned_modules"]![0]!["config"]!.AsObject();
        var channels = new JsonObject(DcCursor.DfsChannels.Select(channel => KeyValuePair.Create(channel, (JsonNode?)JsonValue.Create(true))));
        config["channels"] = channels;
        Assert.Equal(DcCursor.DfsChannels, SetupCollectionHealth.Requested(agents).Select(row => T(row!["channel"])));
        var streams = new JsonArray(DcCursor.Channels.Select(channel => (JsonNode?)new JsonObject {
            ["agent_id"] = "agent-1", ["module_id"] = Dc, ["revision"] = "1", ["channel"] = channel,
            ["last_packet_at"] = Stamp, ["last_import_at"] = Stamp,
        }).ToArray());
        JsonNode Source() => Assert.Single(SetupCollectionHealth.View(agents, streams, now)["items"]!.AsArray())!;
        var missing = Source()["modules"]![0]!["channels"]!.AsArray().Single(row => T(row!["state"]) == "error");
        Assert.Equal(DcCursor.DfsReplication, T(missing!["channel"]));
        Assert.Equal("packet_missing", T(missing["failure_reason"]));

        channels[DcCursor.Laps] = true;
        channels[DcCursor.DnsAudit] = true;
        Assert.Equal(DcCursor.SupportedChannels, SetupCollectionHealth.Requested(agents).Select(row => T(row!["channel"])));
        Assert.Equal(new[] { DcCursor.DfsReplication, DcCursor.Laps, DcCursor.DnsAudit },
            Source()["modules"]![0]!["channels"]!.AsArray().Where(row => T(row!["state"]) == "error")
                .Select(row => T(row!["channel"])));
        channels[DcCursor.Ntlm] = true;
        string[] ntlmChannels = [.. DcCursor.SupportedChannels, DcCursor.Ntlm];
        Assert.Equal(ntlmChannels, SetupCollectionHealth.Requested(agents).Select(row => T(row!["channel"])));

        channels[DcCursor.AuthenticationPolicy] = false;
        channels[DcCursor.SmbAudit] = true;
        string[] smbChannels = [.. ntlmChannels, DcCursor.SmbAudit];
        Assert.Equal(smbChannels, SetupCollectionHealth.Requested(agents).Select(row => T(row!["channel"])));

        channels[DcCursor.AuthenticationPolicy] = true;
        string[] authSmbChannels = [.. ntlmChannels, DcCursor.AuthenticationPolicy, DcCursor.SmbAudit];
        Assert.Equal(authSmbChannels, SetupCollectionHealth.Requested(agents).Select(row => T(row!["channel"])));
        var checks = Source()["modules"]![0]!["channels"]!.AsArray();
        Assert.Equal(authSmbChannels, checks.Select(row => T(row!["channel"])));
        foreach (string channel in new[] { DcCursor.AuthenticationPolicy, DcCursor.SmbAudit })
        {
            var check = Assert.Single(checks, row => T(row!["channel"]) == channel)!;
            Assert.Equal("packet_missing", T(check["failure_reason"]));
        }
        streams.Add(new JsonObject {
            ["agent_id"] = "agent-1", ["module_id"] = Dc, ["revision"] = "1", ["channel"] = DcCursor.AuthenticationPolicy,
            ["last_packet_at"] = Stamp, ["last_import_at"] = Stamp,
        });
        checks = Source()["modules"]![0]!["channels"]!.AsArray();
        Assert.Equal("current", T(Assert.Single(checks, row => T(row!["channel"]) == DcCursor.AuthenticationPolicy)!["state"]));
        Assert.Equal("packet_missing", T(Assert.Single(checks, row => T(row!["channel"]) == DcCursor.SmbAudit)!["failure_reason"]));

        channels[DcCursor.AuthenticationPolicy] = false;
        channels[DcCursor.SmbAudit] = false;
        channels[DcCursor.Ntlm] = false;
        channels[DcCursor.Laps] = false;
        channels[DcCursor.DnsAudit] = false;
        channels[DcCursor.DfsReplication] = false;
        Assert.Equal(DcCursor.Channels, SetupCollectionHealth.Requested(agents).Select(row => T(row!["channel"])));
        Assert.Equal("current", T(Source()["state"]));
    }

    [Theory]
    [InlineData(null, "[2004]", true, false)]
    [InlineData("false", "[2004]", true, false)]
    [InlineData("\"true\"", "[2004]", true, false)]
    [InlineData("true", null, true, false)]
    [InlineData("true", "[]", true, false)]
    [InlineData("true", "[4954,5157]", true, false)]
    [InlineData("true", "[\"2004\"]", true, false)]
    [InlineData("true", "[2004,42424]", true, false)]
    [InlineData("true", "[2004]", false, false)]
    [InlineData("true", "[2004]", true, true)]
    public void Setup_checks_firewall_only_for_a_valid_explicit_operational_subscription(
        string? channelFlag, string? eventIds, bool completeShape, bool expected)
    {
        var now = DateTimeOffset.Parse(Stamp);
        var agents = Agents();
        agents[0]!["created_at"] = now.AddHours(-1).ToString("O");
        agents[0]!["last_seen"] = Stamp;
        var config = agents[0]!["assigned_modules"]![0]!["config"]!.AsObject();
        config["connect_address"] = "dc.example.test";
        string[] historical = ["Security", "System", "Directory Service"];
        var channels = config["channels"]!.AsObject();
        channels["System"] = true;
        channels["Directory Service"] = true;
        if (channelFlag is not null) channels[DcFirewallAudit.Channel] = JsonNode.Parse(channelFlag);
        if (!completeShape) channels.Remove("System");
        if (eventIds is not null) config["allow_event_ids"] = JsonNode.Parse(eventIds);

        string[] requested = expected ? [.. historical, DcFirewallAudit.Channel] : historical;
        Assert.Equal(requested, SetupCollectionHealth.Requested(agents).Select(row => T(row!["channel"])));
        JsonObject Stream(string channel) => new()
        {
            ["agent_id"] = "agent-1", ["module_id"] = Dc, ["revision"] = "1", ["channel"] = channel,
            ["last_packet_at"] = Stamp, ["last_import_at"] = Stamp,
        };
        var streams = new JsonArray(historical.Select(channel => (JsonNode?)Stream(channel)).ToArray());
        JsonNode Source() => Assert.Single(SetupCollectionHealth.View(agents, streams, now)["items"]!.AsArray())!;
        var checks = Source()["modules"]![0]!["channels"]!.AsArray();
        Assert.Equal(requested, checks.Select(row => T(row!["channel"])));
        if (expected)
            Assert.Equal("packet_missing", T(Assert.Single(checks, row => T(row!["channel"]) == DcFirewallAudit.Channel)!["failure_reason"]));
        streams.Add(Stream(DcFirewallAudit.Channel));
        Assert.Equal("current", T(Source()["state"]));
    }

    [Theory]
    [InlineData(20, "online")]
    [InlineData(-300000, "online")]
    [InlineData(-301000, "offline")]
    [InlineData(301000, "offline")]
    public void Contact_handles_session_racing_the_read(int milliseconds, string expected)
    {
        var now = DateTimeOffset.UtcNow;
        var agents = Agents();
        var seen = now.AddMilliseconds(milliseconds);
        agents[0]!["last_seen"] = seen.ToString("O");
        var source = Assert.Single(SetupCollectionHealth.View(agents, Streams(), now)["items"]!.AsArray())!;
        Assert.Equal(expected, T(source["connection"]));
        Assert.Equal(expected == "online", SetupCollectionHealth.InContact(now, seen, SetupCollectionHealth.ContactBudgetSeconds(60)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Receipt_racing_the_read_keeps_its_timestamp(bool readError)
    {
        var now = DateTimeOffset.Parse(Stamp);
        var receipt = now.AddMilliseconds(20);
        var streams = Streams(readError ? "error" : "current");
        streams[0]!["last_packet_at"] = receipt.ToString("O");
        streams[0]!["last_import_at"] = receipt.ToString("O");
        var source = Assert.Single(SetupCollectionHealth.View(Agents(), streams, now)["items"]!.AsArray())!;
        Assert.Equal(receipt, DateTimeOffset.Parse(T(source["last_packet_at"])));
        var check = source["modules"]![0]!["channels"]![0]!;
        Assert.Equal(readError ? "error" : "current", T(check["state"]));
        if (readError) Assert.Equal(receipt, DateTimeOffset.Parse(T(check["issue_observed_at_utc"])));
    }

    [Fact]
    public void Setup_reports_the_newest_receipt_and_retains_gaps_of_at_least_five_minutes()
    {
        var now = DateTimeOffset.Parse(Stamp);
        var agents = Agents();
        agents[0]!["last_packet_at"] = now.AddMinutes(-2).ToString("O");
        agents[0]!["packet_expiry"] = O("""
            {"sli.heartbeat":{"data_gap":{"from_utc":"2026-09-30T23:00:00Z","to_utc":"2026-09-30T23:04:59Z"}},
             "sli.windows.ad-dc":{"data_gap":{"from_utc":"2026-09-30T23:00:00Z","to_utc":"2026-09-30T23:05:00Z"}}}
            """);
        var streams = Streams();
        streams[0]!["last_packet_at"] = Stamp;
        var source = Assert.Single(SetupCollectionHealth.View(agents, streams, now)["items"]!.AsArray())!;
        Assert.Equal(now, DateTimeOffset.Parse(T(source["last_packet_at"])));
        var gap = Assert.Single(source["data_gaps"]!.AsArray());
        Assert.Equal(Dc, T(gap!["module_id"]));
    }

    [Fact]
    public void System_status_counts_only_dropped_live_dc_packets()
    {
        var agents = Agents();
        agents[0]!["packet_expiry"] = O("""
            {"sli.file-audit":{"rejected_count":9},"sli.windows.ad-dc":{"rejected_count":2}}
            """);
        JsonNode Source() => Assert.Single(SetupCollectionHealth.View(agents, Streams(), DateTimeOffset.Parse(Stamp))["items"]!.AsArray())!;
        Assert.Equal(2L, Source()["dc_dropped_packets"]!.GetValue<long>());
        agents[0]!["packet_expiry"]!.AsObject().Remove(Dc);
        Assert.Null(Source()["dc_dropped_packets"]);
    }

    [Fact]
    public void Skipped_file_audit_packets_expire_from_system_status_without_losing_completeness_history()
    {
        var acceptedAt = DateTimeOffset.Parse(Stamp);
        var agents = Agents();
        agents[0]!["last_accepted_gap_at"] = Stamp;
        agents[0]!["packet_expiry"] = new JsonObject {
            ["sli.file-audit"] = new JsonObject { ["sequence_gap"] = new JsonObject {
                ["accepted_at"] = Stamp, ["from_sequence"] = "17850", ["to_sequence"] = "17857"
            } }
        };

        JsonNode SourceAt(DateTimeOffset now) => Assert.Single(SetupCollectionHealth.View(agents, Streams(), now)["items"]!.AsArray())!;
        Assert.Null(SourceAt(acceptedAt.AddSeconds(-1))["file_audit_sequence_gap"]);
        Assert.Equal("17850", T(SourceAt(acceptedAt)["file_audit_sequence_gap"]?["from_sequence"]));
        Assert.Equal("17857", T(SourceAt(acceptedAt.AddDays(1).AddSeconds(-1))["file_audit_sequence_gap"]?["to_sequence"]));

        var expired = SourceAt(acceptedAt.AddDays(1));
        Assert.Null(expired["file_audit_sequence_gap"]);
        Assert.Equal("known_gaps", T(expired["completeness"]?["state"]));
    }

    [Theory]
    [InlineData("active", "domain_controller", false, false, true)]
    [InlineData("disabled", "domain_controller", false, false, true)]
    [InlineData("disabled", "domain_controller", false, true, false)]
    [InlineData("active", "workstation", false, false, false)]
    [InlineData("active", null, true, false, true)]
    [InlineData("active", "file_server", true, false, false)]
    [InlineData("replaced", "domain_controller", true, false, false)]
    public void First_run_uses_registered_dc_agents_even_before_they_send_data(
        string status, string? role, bool legacyAssignment, bool removalRequested, bool expected)
    {
        var agents = Agents();
        var agent = agents[0]!;
        agent["status"] = status;
        agent["machine_role"] = role;
        agent["removal_requested"] = removalRequested;
        agent["last_seen"] = null;
        if (!legacyAssignment) agent["assigned_modules"] = new JsonArray();

        var health = SetupCollectionHealth.View(agents, new JsonArray(), DateTimeOffset.Parse(Stamp), diagnosticsAvailable: false);
        Assert.Equal(expected, health["has_domain_controller_agent"]!.GetValue<bool>());
        Assert.Equal(0, health["connected_domain_controllers"]!.GetValue<int>());
    }

    [Theory]
    [InlineData(20, 20, "current", null)]
    [InlineData(20, 900, "current", null)]
    [InlineData(20, 901, "error", "import_overdue")]
    [InlineData(901, null, "error", "packet_stale")]
    public void Stream_health_distinguishes_normal_import_wait_from_overdue_import_and_stale_packets(
        int packetAge, int? pendingAge, string expectedState, string? expectedReason)
    {
        var now = DateTimeOffset.Parse(Stamp);
        var agents = Agents();
        agents[0]!["last_seen"] = Stamp;
        agents[0]!["created_at"] = now.AddHours(-1).ToString("O");
        var streams = new JsonArray(new JsonObject {
            ["agent_id"] = "agent-1", ["module_id"] = Dc, ["revision"] = "1", ["channel"] = "Security",
            ["last_packet_at"] = now.AddSeconds(-packetAge).ToString("O"),
            ["last_import_at"] = now.AddSeconds(-60).ToString("O"),
            ["pending_since"] = pendingAge is int age ? now.AddSeconds(-age).ToString("O") : null
        });
        var setup = SetupCollectionHealth.View(agents, streams, now);
        var workspace = JsonSerializer.SerializeToNode(AgentCollectionOverview.Compose(
            JsonSerializer.SerializeToElement(agents).EnumerateArray().ToArray(),
            JsonSerializer.SerializeToElement(streams).EnumerateArray().ToArray(), now))!.AsObject();
        foreach (var view in new[] { setup, Sli.Server.Operations.OperationsService.AgentView(agents, streams, now), workspace })
        {
            var source = Assert.Single(view["items"]!.AsArray())!;
            var channel = Assert.Single(source["modules"]![0]!["channels"]!.AsArray())!;
            Assert.Equal("online", T(source["connection"]));
            Assert.Equal(expectedState, T(source["state"]));
            Assert.Equal(expectedState, T(channel["state"]));
            Assert.Equal(expectedReason, channel["failure_reason"]?.GetValue<string>());
            if (pendingAge is int wait) Assert.Equal((long)wait, channel["import_lag_seconds"]!.GetValue<long>());
        }
        Assert.Equal(expectedState == "current",
            Instance(Project(setup, SetupCollectionHealth.Bindings(agents), Controllers()))["data_received"]!.GetValue<bool>());
    }

    [Theory]
    [InlineData("short_event_attestation_failed")]
    [InlineData("short_event_summary_conflict")]
    public void Packet_refusal_is_visible_immediately_even_after_a_new_successful_import(string reason)
    {
        var now=DateTimeOffset.UtcNow;
        var agents=Agents(); var streams=Streams();
        streams[0]!["import_failure_reason"]=reason;
        streams[0]!["import_failure_at"]=now.ToString("O");
        foreach(var view in new[] { SetupCollectionHealth.View(agents,streams,now),
            Sli.Server.Operations.OperationsService.AgentView(agents,streams,now) }) {
            var source=Assert.Single(view["items"]!.AsArray())!;
            var check=Assert.Single(source["modules"]![0]!["channels"]!.AsArray())!;
            Assert.Equal("error",T(check["state"])); Assert.Equal("import_rejected",T(check["failure_reason"]));
            Assert.Equal(reason,T(check["import_failure_reason"]));
            Assert.Equal(now.ToUnixTimeMilliseconds(),DateTimeOffset.Parse(T(check["import_failure_at"])).ToUnixTimeMilliseconds());
            Assert.Null(check["issue_since_utc"]);
        }
    }

    [Fact]
    public void Setup_source_keeps_reported_audit_and_event_log_observations()
    {
        var agents = Agents();
        agents[0]!["windows_audit"] = O("""{"policy_revision":1,"families":{"domain_controller":{"state":"managed_by_gpo"}}}""");
        agents[0]!["eventlog_diagnostics"] = O("""{"items":[{"channel":"Security","policy_revision":1,"error":{"winerror":5}}]}""");
        var source = Assert.Single(SetupCollectionHealth.View(agents, Streams(), DateTimeOffset.Parse(Stamp))["items"]!.AsArray())!;
        Assert.Equal("managed_by_gpo", T(source["windows_audit"]!["families"]!["domain_controller"]!["state"]));
        var observed = Assert.Single(source["eventlog_diagnostics"]!["items"]!.AsArray())!;
        Assert.Equal("Security", T(observed["channel"]));
        Assert.Equal(5, observed["error"]!["winerror"]!.GetValue<int>());
    }

    [Fact]
    public void Setup_exposes_current_task_shortfalls_without_names_or_duplicate_detector_rows()
    {
        var now = DateTimeOffset.Parse(Stamp);
        var agents = Agents();
        var agent = agents[0]!;
        agent["id"] = "22222222-2222-4222-8222-222222222222";
        agent["dc_audit_client_v1"] = true;
        agent["collection_policy"] = O("""
            {"state":"active","dc_audit_groups":["logons","dns","replication"],
             "dc_audit_consent_agent_id":"22222222-2222-4222-8222-222222222222"}
            """);
        agent["windows_audit"] = O("""
            {"policy_revision":1,"reported_at":"2026-10-01T00:00:00Z","checked_at":"2026-09-30T23:59:00Z",
             "dc_audit_support":"v1","management_state":"blocked","families":{"domain_controller":{"state":"missing","required":[
               {"guid":"0cce9215-69ae-11d9-bed3-505054503030","subcategory":"logon","policy_name":"Fixture Private Audit GPO",
                "state":"managed_by_gpo","success":true,"failure":true,"actual_success":true,"actual_failure":false,"detections":[1,2,3]}
             ]}},"dc_settings":[{"name":"Security","state":"ok","enabled":true},{"name":"DNS Server","state":"unavailable","enabled":null},
                                  {"name":"Directory Service","state":"managed_by_gpo","enabled":true}]}
            """);
        JsonNode Read(DateTimeOffset at) => Assert.Single(SetupCollectionHealth.View(agents, Streams(), at)["items"]!.AsArray())!;
        var source = Read(now);
        var issue = Assert.Single(source["audit_plan_issues"]!.AsArray())!;
        Assert.Equal("dns", T(issue["group"]));
        Assert.Equal("DNS Server", T(issue["name"]));
        Assert.Equal("unavailable", T(issue["state"]));
        Assert.DoesNotContain("Fixture Private Audit GPO", source.ToJsonString(), StringComparison.Ordinal);
        Assert.DoesNotContain("0cce9215", source.ToJsonString(), StringComparison.Ordinal);
        Assert.Null(Read(now.AddHours(1))["audit_plan_issues"]);
        agent["dc_audit_client_v1"] = false;
        Assert.Null(Read(now)["audit_plan_issues"]);
    }

    [Fact]
    public void Canonical_dc_has_one_source_and_retains_replaced_agent_for_removal()
    {
        var agents=new JsonArray();
        foreach(var (id,name,status,version) in new[] { ("old","DC","replaced","1.0.0"),("new","dc.example.test","active","1.1.0"),("extra","DC","active","1.0.0") })
            agents.Add(new JsonObject { ["id"]=id,["host_id"]=id,["registration_host_name"]=name,["canonical_host_name"]="dc.example.test",["server_id"]=7,
                ["status"]=status,["agent_version"]=version,["identity_conflict"]=id=="extra",["assigned_modules"]=new JsonArray(),["collection_policy"]=new JsonObject(),["policy_revision"]=1,["applied_policy_revision"]=1,["applied_collection_state"]="active" });
        var view=SetupCollectionHealth.View(agents,new JsonArray(),DateTimeOffset.Parse(Stamp));
        var source=Assert.Single(view["items"]!.AsArray());
        Assert.Equal("dc.example.test",T(source!["name"])); Assert.Equal("new",T(source["id"])); Assert.Equal(2,(int)source["duplicate_agents"]!);
        Assert.True((bool)source["identity_conflict"]!);
        Assert.Equal(1,(int)view["active_agents"]!);
        var old=Assert.Single(view["replaced_agents"]!.AsArray());
        Assert.Equal("1.0.0",T(old!["agent_version"])); Assert.Equal("1.1.0",T(old["replacement_version"]));
    }

    [Theory]
    [InlineData("online", false, true)]
    [InlineData("offline", false, false)]
    [InlineData("online", true, false)]
    public void Silent_replacement_exposes_previous_delivery(string connection,bool hasPacket,bool expected)
    {
        var now=DateTimeOffset.Parse(Stamp);
        var agents=Agents(); var current=agents[0]!;
        current["server_id"]=7; current["agent_version"]="1.1.0";
        current["created_at"]=now.AddHours(-2).ToString("O");
        current["policy_applied_at"]=now.AddHours(-1).ToString("O");
        current["last_seen"]=(connection=="online"?now:now.AddHours(-1)).ToString("O");
        var old=current.DeepClone(); old["id"]="old"; old["status"]="replaced";
        old["last_packet_at"]=now.AddMinutes(-20).ToString("O"); old["can_restore"]=true;
        agents.Add(old);
        var streams=hasPacket ? new JsonArray(new JsonObject { ["agent_id"]="agent-1",["module_id"]=Dc,["revision"]="1",["channel"]="Security",
            ["last_packet_at"]=now.ToString("O"),["last_import_at"]=now.ToString("O") }) : new JsonArray();
        var view=SetupCollectionHealth.View(agents,streams,now);
        var source=Assert.Single(view["items"]!.AsArray())!;
        if(!expected) { Assert.Null(source["delivery_fallback"]); return; }
        Assert.Equal("old",T(source["delivery_fallback"]!["agent_id"]));
        Assert.Equal(now.AddMinutes(-20),DateTimeOffset.Parse(T(source["delivery_fallback"]!["last_packet_at"])));
        Assert.True(DateTimeOffset.Parse(T(source["delivery_fallback"]!["since"]))<now);
    }

    const string Dc = "sli.windows.ad-dc", Context = "sli.windows.ad-context";
    const string Stamp = "2026-10-01T00:00:00+00:00";
    static string T(JsonNode? n) => InstallationPackages.Text(n);
    static JsonObject O(string json) => JsonNode.Parse(json)!.AsObject();
    static JsonArray Bindings(string? name = "dc.example.test", bool enabled = true) => new(new JsonObject {
        ["agent_id"] = "agent-1", ["module_id"] = Dc, ["source_name"] = name, ["domain_dns"] = null, ["enabled"] = enabled });
    static JsonObject Health(string state = "current") => new() {
        ["state"] = state == "current" ? "current" : state == "error" ? "error" : "partial",
        ["active_agents"] = 1, ["current_agents"] = state == "current" ? 1 : 0,
        ["items"] = new JsonArray(new JsonObject { ["id"] = "agent-1", ["state"] = state,
            ["modules"] = new JsonArray(new JsonObject { ["module_id"] = Dc,
                ["channels"] = new JsonArray(new JsonObject { ["channel"] = "Security", ["state"] = state,
                    ["last_import_at"] = Stamp, ["last_packet_at"] = Stamp }) }) }) };
    static JsonObject Controllers(string name = "dc.example.test", bool enabled = true) => new() {
        ["items"] = new JsonArray(new JsonObject { ["hostname"] = name, ["enabled"] = enabled }), ["source"] = "db" };
    static JsonObject Project(JsonObject health, JsonArray bindings, JsonObject? controllers = null, string pack = Dc, JsonArray? domains = null)
        => InstallationService.SourceSummary(new JsonObject { ["pack_id"] = pack, ["display_name"] = "AD", ["version"] = "1",
            ["source_kind"] = pack == Context ? "context" : "event" },
            InstallationService.AgentSourceConfiguration(pack, controllers, domains, health, bindings), null);
    static JsonObject Instance(JsonObject source) => Assert.Single(source["instances"]!.AsArray())!.AsObject();
    static JsonObject Source(JsonNode body, string pack = Dc) => body["sources"]!.AsArray().OfType<JsonObject>().Single(s => T(s["pack_id"]) == pack);
    static JsonObject Step(JsonNode body, string id) => body["steps"]!.AsArray().OfType<JsonObject>().Single(s => T(s["id"]) == id);

    [Fact]
    public void ExactCaseInsensitiveAssignmentOverridesDisabledLegacyTarget()
    {
        var item = Instance(Project(Health(), Bindings(), Controllers("DC.EXAMPLE.TEST", false)));
        Assert.True(item["configured"]!.GetValue<bool>()); Assert.True(item["enabled"]!.GetValue<bool>());
        Assert.True(item["data_received"]!.GetValue<bool>()); Assert.Equal("current", T(item["collection_state"]));
    }

    [Theory]
    [InlineData("other.example.test", "dc.example.test")]
    [InlineData(null, "dc.example.test")]
    [InlineData("dc.other.example.test", "dc")]
    public void UnrelatedOrAbsentClaimDoesNotEnableLegacyTarget(string? claim, string target)
    {
        var source = Project(Health(), Bindings(claim), Controllers(target));
        var item = source["instances"]!.AsArray().Single(i => T(i?["source_instance_id"]) == target)!;
        Assert.Null(item["configured"]); Assert.Null(item["enabled"]); Assert.Null(item["data_received"]);
        Assert.Equal("unknown", T(item["collection_state"])); Assert.Equal("check_configuration", T(item["next_action"]));
    }

    [Theory]
    [InlineData("current", true, "current", true, null)]
    [InlineData("error", true, "error", false, "check_data")]
    [InlineData("waiting", true, "waiting", false, "check_data")]
    [InlineData("unknown", true, "unknown", null, "check_data")]
    [InlineData("paused", false, "disabled", false, "enable")]
    [InlineData("disabled", false, "disabled", false, "enable")]
    [InlineData("lagging", true, "lagging", false, "check_data")]
    public void OldImportDoesNotMakeInactiveOrUnconfirmedAssignmentFresh(string state, bool enabled, string expectedState, bool? received, string? action)
    {
        var source = Project(Health(state), Bindings(enabled: enabled)); var item = Instance(source);
        Assert.Equal(expectedState, T(item["collection_state"])); Assert.Equal(received, item["data_received"]?.GetValue<bool>());
        Assert.Equal(received, source["data_received"]?.GetValue<bool>()); Assert.Equal(action, item["next_action"]?.GetValue<string>());
        Assert.Equal(received == true ? "fresh" : received is null ? "unavailable" : "stale", T(item["data_state"]));
    }

    [Fact]
    public void FailedDiagnosticsPreserveAssignmentButCannotProveDelivery()
    {
        var health = Health(); health["diagnostics"] = O("""{"state":"unavailable","reason":"timeout"}""");
        var source = Project(health, Bindings()); Assert.True(source["configured"]!.GetValue<bool>());
        Assert.Null(source["data_received"]); Assert.Equal("unknown", T(Instance(source)["collection_state"]));
    }

    [Fact]
    public void OneCurrentAgentCannotMaskMissingSecondAssignment()
    {
        var bindings = Bindings(); var missing = bindings[0]!.DeepClone(); missing["agent_id"] = "missing-agent"; bindings.Add(missing);
        var source = Project(Health(), bindings); Assert.Null(source["data_received"]);
        Assert.Equal("unknown", T(Instance(source)["collection_state"]));
    }

    [Fact]
    public void DisabledAssignmentWithoutModuleAndPausedAssignmentKeepTheirStates()
    {
        var health = Health(); health["items"]![0]!["modules"] = new JsonArray();
        var item = Instance(Project(health, Bindings(enabled: false)));
        Assert.True(item["configured"]!.GetValue<bool>()); Assert.False(item["enabled"]!.GetValue<bool>());
        Assert.False(item["data_received"]!.GetValue<bool>()); Assert.Equal("disabled", T(item["collection_state"]));
        var bindings = Bindings(enabled: false); bindings[0]!["paused"] = true;
        Assert.Equal("paused", T(Instance(Project(Health("paused"), bindings))["collection_state"]));
    }

    [Theory]
    [InlineData("agent-1")]
    [InlineData("HOST-1")]
    [InlineData(null)]
    public void RegistryIdentifiersCannotBecomeSourceHostClaims(string? source)
    {
        var agents = Agents(); agents[0]!["assigned_modules"]![0]!["config"]!["source_name"] = source;
        Assert.Null(Assert.Single(SetupCollectionHealth.Bindings(agents))!["source_name"]);
    }

    static JsonArray Agents(string state = "current", string? name = "dc.example.test")
    {
        string now = DateTimeOffset.UtcNow.ToString("o");
        var agents = new JsonArray(O("""
            {"id":"agent-1","host_id":"host-1","status":"active","policy_revision":1,"applied_policy_revision":1,
             "applied_collection_state":"active","collection_policy":{"state":"active"},"assigned_modules":[
               {"module_id":"sli.windows.ad-dc","enabled":true,"config":{"source_name":"dc.example.test",
                "channels":{"Security":true,"System":false,"Directory Service":false}}}]}
            """));
        var agent = agents[0]!; agent["created_at"] = now; agent["last_seen"] = now;
        agent["assigned_modules"]![0]!["config"]!["source_name"] = name;
        if (state == "disabled") agent["assigned_modules"]![0]!["enabled"] = false;
        if (state == "paused") agent["assigned_modules"]![0]!["config"]!["paused"] = true;
        if (state == "waiting") agent["applied_policy_revision"] = 0;
        return agents;
    }
    static JsonArray Streams(string state = "current") => new(new JsonObject {
        ["agent_id"] = "agent-1", ["module_id"] = Dc, ["revision"] = "1", ["channel"] = "Security",
        ["last_packet_at"] = DateTimeOffset.UtcNow.ToString("o"),
        ["last_import_at"] = state == "unknown" ? null : DateTimeOffset.UtcNow.ToString("o"),
        ["read_error"] = state == "error", ["pending_since"] = state == "lagging" ? DateTimeOffset.UtcNow.ToString("o") : null });

    [Fact]
    public async Task System_status_receives_gpo_source_failures_with_the_snapshot_observation_time()
    {
        var agents = Agents();
        agents[0]!["assigned_modules"]!.AsArray().Add(O("""
            {"module_id":"sli.gpo-snapshot","enabled":true,"config":{"domain_dns":"example.test"}}
            """));
        var observed = DateTimeOffset.UtcNow.AddMinutes(-5);
        var streams = Streams();
        streams.Add(new JsonObject
        {
            ["agent_id"] = "agent-1", ["module_id"] = "sli.gpo-snapshot", ["revision"] = "1",
            ["last_packet_at"] = observed.AddMinutes(1).ToString("o"),
            ["last_import_at"] = observed.AddMinutes(2).ToString("o"),
            ["gpo_failed_sources"] = new JsonArray("acl"), ["gpo_observed_at"] = observed.ToString("o"),
        });
        await using var fixture = new InstallationFixture();
        Configure(fixture, agents, streams, Controllers());
        await fixture.StartAsync();
        var (status, body) = await fixture.SendAsync("GET", "/api/v1/setup/status");
        Assert.Equal(200, status);
        var agent = Assert.Single(body["agent_collection"]!["items"]!.AsArray())!;
        var module = Assert.Single(agent["modules"]!.AsArray(), row => T(row?["module_id"]) == "sli.gpo-snapshot")!;
        var channel = Assert.Single(module["channels"]!.AsArray())!;
        Assert.Equal("acl", T(Assert.Single(channel["gpo_failed_sources"]!.AsArray())));
        Assert.Equal(observed.ToUnixTimeMilliseconds(), DateTimeOffset.Parse(T(channel["gpo_observed_at"])).ToUnixTimeMilliseconds());
    }

    [Theory]
    [InlineData(true, "error", false)]
    [InlineData(false, "current", true)]
    public async Task FreshSecurityCannotMaskAnExpectedChannelThatNeverReported(bool directoryEnabled, string expectedState, bool received)
    {
        var agents = Agents();
        var now = DateTimeOffset.UtcNow;
        agents[0]!["policy_applied_at"] = now.AddHours(-1).ToString("o");
        agents[0]!["assigned_modules"]![0]!["config"]!["channels"]!["Directory Service"] = directoryEnabled;
        await using var f = new InstallationFixture();
        Configure(f, agents, Streams(), Controllers());
        await f.StartAsync();
        var (status, body) = await f.SendAsync("GET", "/api/v1/setup/status");
        Assert.Equal(200, status);
        var item = Instance(Source(body));
        Assert.Equal(expectedState, T(item["collection_state"]));
        Assert.Equal(received, item["data_received"]!.GetValue<bool>());
        var health = Assert.Single(body["agent_collection"]!["items"]!.AsArray())!;
        Assert.Equal("online", T(health["connection"]));
        var channels = health["modules"]![0]!["channels"]!.AsArray();
        Assert.Equal("current", T(channels.Single(c => T(c?["channel"]) == "Security")!["state"]));
        var directory = channels.SingleOrDefault(c => T(c?["channel"]) == "Directory Service");
        if (directoryEnabled)
        {
            Assert.NotNull(directory);
            Assert.Equal("error", T(directory["state"]));
            Assert.Equal("packet_missing", T(directory["failure_reason"]));
            Assert.Null(directory["last_packet_at"]);
            Assert.True(DateTimeOffset.Parse(T(directory["issue_since_utc"])) < now);
        }
        else Assert.Null(directory);
    }
    static void Configure(InstallationFixture f, JsonArray agents, JsonArray streams, JsonObject? controllers, bool diagnosticsFailure = false, bool history = false, bool includeDomains = true)
    {
        f.Database.Override = (sql, _) => sql.Contains("from sli_agents a", StringComparison.Ordinal) ? agents.DeepClone().AsArray()
            : sql.Contains("with requested as materialized", StringComparison.Ordinal) ? diagnosticsFailure ? throw new TimeoutException("synthetic diagnostic failure") : streams.DeepClone().AsArray()
            : sql.Contains("from domain_controller_targets t", StringComparison.Ordinal) ? controllers?["items"]!.DeepClone().AsArray() ?? new()
            : sql.Contains("from domains d join forests", StringComparison.Ordinal) && !includeDomains ? new()
            : sql.Contains("from ad_snapshot_manifests m", StringComparison.Ordinal) && history
                ? new(new JsonObject { ["source_instance_id"] = "example.test", ["last_data_utc"] = Stamp })
            : sql.Contains("collector_channel_runs", StringComparison.Ordinal) ? throw new InvalidOperationException("legacy history read") : null;
    }
    static void AssertSingleHealthRead(InstallationFixture f)
    {
        Assert.Single(f.Database.Calls, c => c.Sql.Contains("from sli_agents a", StringComparison.Ordinal));
        Assert.DoesNotContain(f.Database.Calls, c => c.Sql.Contains("collector_channel_runs", StringComparison.Ordinal)
            || c.Sql.Contains("runtime_collection", StringComparison.Ordinal) || c.Sql.Contains("insert ", StringComparison.OrdinalIgnoreCase)
            || c.Sql.Contains("update ", StringComparison.OrdinalIgnoreCase));
    }

    public static TheoryData<bool, string> ControllerStates => new() {
        { false, "current" }, { true, "current" }, { false, "waiting" }, { true, "waiting" },
        { false, "error" }, { true, "error" }, { false, "unknown" }, { true, "unknown" },
        { false, "disabled" }, { true, "disabled" }, { false, "paused" }, { true, "paused" } };
    [Theory, MemberData(nameof(ControllerStates))]
    public async Task ControllerStepUsesContactRegardlessOfCollectionStateOrLegacyFlag(bool legacyEnabled, string state)
    {
        await using var f = new InstallationFixture(); Configure(f, Agents(state), Streams(state), Controllers(enabled: legacyEnabled));
        await f.StartAsync(); var (status, body) = await f.SendAsync("GET", "/api/v1/setup/status");
        Assert.Equal(200, status); var source = Source(body); var item = Instance(source);
        Assert.Equal(state, T(item["collection_state"]));
        Assert.Equal("done", T(Step(body, "domain-controllers")["state"]));
        Assert.Equal(1, body["agent_collection"]!["connected_domain_controllers"]!.GetValue<int>());
        Assert.Equal(legacyEnabled, body["domain_controllers"]![0]!["enabled"]!.GetValue<bool>());
        Assert.False(body["domains"]![0]!["is_archived"]!.GetValue<bool>());
        Assert.Equal("agents", T(source["collection_basis"])); Assert.Null(body["collection"]!["block_reason"]);
        AssertSingleHealthRead(f); Assert.DoesNotContain("_setup_bindings", body.ToJsonString()); Assert.DoesNotContain("_agent_source_bindings", body.ToJsonString());
        if (state == "current")
        {
            Assert.Equal("done", T(Step(body, "first-collection")["state"]));
            Assert.Equal("Сбор работает.", T(Step(body, "first-collection")["summary"]));
        }
        if (state == "error")
        {
            Assert.Equal("todo", T(Step(body, "first-collection")["state"]));
            Assert.Equal("check_data", T(item["next_action"]));
        }
    }

    [Theory]
    [InlineData("sli.windows.ad-dc", "active", 600, 1)]
    [InlineData("sli.windows.ad-dc", "active", 601, 0)]
    [InlineData("sli.windows.ad-dc", "active", -1, 1)]
    [InlineData("sli.windows.ad-dc", "active", -600, 1)]
    [InlineData("sli.windows.ad-dc", "active", -601, 0)]
    [InlineData("sli.windows.ad-dc", "active", null, 0)]
    [InlineData("sli.windows.ad-dc", "disabled", 0, 0)]
    [InlineData("sli.windows.ad-dc-history", "active", 0, 1)]
    [InlineData("sli.file-audit", "active", 0, 0)]
    public void ConnectedControllersUseDcRoleAndExpectedContactWindow(string module, string status, int? age, int expected)
    {
        var now = DateTimeOffset.Parse(Stamp);
        var agents = Agents();
        var agent = agents[0]!;
        agent["status"] = status;
        agent["collection_policy"]!["interval_seconds"] = 200;
        agent["last_seen"] = age is int seconds ? now.AddSeconds(-seconds).ToString("O") : null;
        agent["assigned_modules"]![0]!["module_id"] = module;
        var duplicate = agent.DeepClone();
        duplicate["id"] = "agent-2";
        agents.Add(duplicate);

        var health = SetupCollectionHealth.View(agents, new(), now, diagnosticsAvailable: false);

        Assert.Equal(expected, health["connected_domain_controllers"]!.GetValue<int>());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SnapshotHistoryCannotProveAssignmentOrCurrentCollection(bool historical)
    {
        await using var f = new InstallationFixture(); Configure(f, Agents(), Streams(), null, history: historical);
        await f.StartAsync(); var (status, body) = await f.SendAsync("GET", "/api/v1/setup/status");
        Assert.Equal(200, status); var item = Instance(Source(body, Context));
        Assert.Null(item["configured"]); Assert.Null(item["enabled"]); Assert.Null(item["data_received"]);
        Assert.Equal(historical ? Stamp : null, item["last_data_utc"]?.GetValue<string>());
        Assert.Equal("unavailable", T(item["data_state"]));
    }

    [Fact]
    public async Task AgentOnlyControllerIsReadyWithoutLegacyTarget()
    {
        await using var f = new InstallationFixture(); Configure(f, Agents(), Streams(), null);
        await f.StartAsync(); var (status, body) = await f.SendAsync("GET", "/api/v1/setup/status");
        Assert.Equal(200, status); Assert.Empty(body["domain_controllers"]!.AsArray());
        Assert.Equal("done", T(Step(body, "domain-controllers")["state"]));
        Assert.Equal("dc.example.test", T(Instance(Source(body))["source_instance_id"]));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UnboundOrEmptyAgentSourceKeepsAgentDestinationAndUnknownReadiness(bool empty)
    {
        await using var f = new InstallationFixture(); Configure(f, empty ? new() : Agents("unknown", name: null), Streams("unknown"), null);
        await f.StartAsync(); var (status, body) = await f.SendAsync("GET", "/api/v1/setup/status");
        Assert.Equal(200, status); var source = Source(body); Assert.Equal("agents", T(source["collection_basis"]));
        Assert.Equal(empty ? false : (bool?)null, source["configured"]?.GetValue<bool>());
        Assert.NotEqual("done", T(Step(body, "first-collection")["state"]));
        Assert.DoesNotContain("_setup_bindings", body.ToJsonString());
    }

    [Fact]
    public async Task ConnectedDcWithoutSourceBindingCompletesControllerStep()
    {
        await using var f = new InstallationFixture(); Configure(f, Agents(name: null), Streams(), Controllers());
        await f.StartAsync(); var (status, body) = await f.SendAsync("GET", "/api/v1/setup/status");
        Assert.Equal(200, status); Assert.Equal("done", T(Step(body, "domain-controllers")["state"]));
        Assert.Null(Instance(Source(body))["configured"]);
    }

    [Fact]
    public async Task FailedDiagnosticsKeepPrivateAssignmentAndDegradePublicSetup()
    {
        await using var f = new InstallationFixture(); Configure(f, Agents(), Streams(), Controllers(), diagnosticsFailure: true);
        await f.StartAsync(); var (status, body) = await f.SendAsync("GET", "/api/v1/setup/status");
        Assert.Equal(200, status); var source = Source(body); Assert.True(source["configured"]!.GetValue<bool>());
        Assert.Null(source["data_received"]); Assert.Equal("unknown", T(Instance(source)["collection_state"]));
        Assert.Equal("timeout", T(body["agent_collection"]!["diagnostics"]!["reason"]));
        Assert.Equal("unavailable", T(Step(body, "first-collection")["state"]));
        Assert.DoesNotContain("synthetic diagnostic failure", body.ToJsonString()); AssertSingleHealthRead(f);
    }

    [Fact]
    public async Task NextStepRetainsTheFailingSourceAction()
    {
        await using var f = new InstallationFixture(); Configure(f, Agents("error"), Streams("error"), null, includeDomains: false);
        await f.StartAsync(); var (status, body) = await f.SendAsync("GET", "/api/v1/setup/status");
        Assert.Equal(200, status); Assert.Equal(Dc, T(body["next_step"]!["pack_id"]));
        Assert.Equal("dc.example.test", T(body["next_step"]!["source_instance_id"])); Assert.Equal("check_data", T(body["next_step"]!["action"]));
        Assert.Equal("todo", T(Step(body, "first-collection")["state"]));
    }

    [Fact]
    public async Task PublicHealthAndSetupBindingsExposeOnlyAllowedPolicyFields()
    {
        var agents = Agents(); var config = agents[0]!["assigned_modules"]![0]!["config"]!;
        config["credential"] = "synthetic-never-expose"; config["connect_address"] = "not-for-setup.example.test";
        var streams = Streams(); var now = DateTimeOffset.UtcNow;
        var publicHealth = JsonSerializer.SerializeToNode(AgentCollectionOverview.Compose(
            agents.Select(a => JsonSerializer.SerializeToElement(a)).ToArray(), streams.Select(s => JsonSerializer.SerializeToElement(s)).ToArray(), now))!;
        Assert.False(publicHealth.AsObject().ContainsKey("_setup_bindings"));
        var bindings = SetupCollectionHealth.Bindings(agents); Assert.Equal("dc.example.test", T(Assert.Single(bindings)!["source_name"]));
        await using var f = new InstallationFixture(); Configure(f, agents, streams, null);
        var privateHealth = await SetupCollectionHealth.ReadAsync(f.Database, TestContext.Current.CancellationToken);
        Assert.True(privateHealth.Remove("_setup_bindings"));
        Assert.Equal(T(publicHealth["state"]),T(privateHealth["state"]));
        Assert.Equal(T(publicHealth["active_agents"]),T(privateHealth["active_agents"]));
        Assert.Equal(T(publicHealth["current_agents"]),T(privateHealth["current_agents"]));
        string exposed = publicHealth.ToJsonString() + privateHealth.ToJsonString() + bindings.ToJsonString();
        Assert.DoesNotContain("synthetic-never-expose", exposed); Assert.DoesNotContain("not-for-setup", exposed);
    }

    [Fact]
    public async Task RegistryTimeoutMakesCollectionUnavailableWithoutLeakingError()
    {
        await using var f = new InstallationFixture();
        f.Database.Override = (sql, _) => sql.Contains("from sli_agents a", StringComparison.Ordinal) ? throw new TimeoutException("synthetic registry failure") : null;
        await f.StartAsync(); var (status, body) = await f.SendAsync("GET", "/api/v1/setup/status");
        Assert.Equal(200, status); Assert.Equal("unavailable", T(body["agent_collection"]!["state"]));
        Assert.Equal("unavailable", T(Step(body, "first-collection")["state"]));
        Assert.DoesNotContain("synthetic registry failure", body.ToJsonString()); AssertSingleHealthRead(f);
    }
}
