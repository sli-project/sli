using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Registry;
using Sli.Server.InstallationSetup;
using Sli.Server.Semantic.Detections;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AgentDcPolicyUpgradeTests
{
    private static JsonObject Legacy() => JsonSerializer.SerializeToNode(new
    {
        id = Guid.NewGuid().ToString(), policy_revision = 6L, machine_role = "domain_controller",
        collection_policy = new { manage_windows_audit = true, interval_seconds = 17 },
        assigned_modules = new[] { new { module_id = AdDcModule.ModuleId, enabled = true, config = new
        {
            source_name = "dc.example.test", connect_address = "dc.example.test", policy_revision = "6", batch_size = 32,
            channels = DcCursor.Channels.Take(3).ToDictionary(c => c, _ => true), allow_event_ids = new[] { 4624, 1102 },
            channel_generations = new { Security = "saved" }, initial_read_hours = 17
        } } }
    })!.AsObject();

    private static AgentPolicy Deliver(JsonObject agent) => AgentPolicy.Parse(
        AgentClientPolicy.CheckIn(agent, false, dcAuditClientV1: true, netlogonEvents: true, adminEvents: true), agent["id"]!.ToString(), EventCatalog.Load());

    [Fact]
    public void Netlogon_ids_are_delivered_only_to_supported_dc_catalogs()
    {
        var agent = AgentEnrollmentService.UpgradeDcPolicy(Legacy(), [])!;
        var catalog = EventCatalog.Load();
        var legacy = AgentPolicy.Parse(AgentClientPolicy.CheckIn(agent, false, dcAuditClientV1: true),
            agent["id"]!.ToString(), catalog);
        var oldIds = AdDcConfig.Parse(legacy.AdDc, catalog).AllowEventIds!;
        Assert.Contains(104, oldIds);
        Assert.Empty(oldIds.Intersect(DcAuditPlan.NetlogonEvents));
        Assert.Empty(oldIds.Intersect(DcAuditPlan.ShareIds));
        Assert.DoesNotContain(DcAuditPlan.Shares, legacy.Control.DcAuditGroups!);
        var current = AdDcConfig.Parse(Deliver(agent).AdDc, catalog);
        Assert.True(current.Channels["System"]);
        Assert.Empty(DcAuditPlan.NetlogonEvents.Except(current.AllowEventIds!));
    }

    [Fact]
    public void CheckIn_subscribes_confirmed_controllers_once_without_changing_windows_consent()
    {
        var agent = AgentEnrollmentService.UpgradeDcPolicy(Legacy(), [])!;
        Assert.False(AgentEnrollmentService.NeedsNtlmSubscription(agent));
        agent["rights_probe"] = new JsonObject { ["windows_product_type"] = "LanmanNT" };
        Assert.Null(AgentEnrollmentService.UpgradeDcPolicy(agent, ["ntlm_dc"], subscribeNtlm: true));
        var updated = AgentEnrollmentService.UpgradeDcPolicy(agent, [], subscribeNtlm: true)!;
        Assert.True(JsonNode.DeepEquals(agent["collection_policy"], updated["collection_policy"]));
        Assert.Null(AgentEnrollmentService.UpgradeDcPolicy(updated, [], subscribeNtlm: true));
        Assert.Null(AgentEnrollmentService.UpgradeDcPolicy(updated, []));
        var catalog = EventCatalog.Load();
        AdDcConfig Read(bool current)
        {
            var response = AgentClientPolicy.CheckIn(updated, false, dcAuditClientV1: true, optionalLogs: true,
                ntlm: true, ntlmAudit: current);
            var policy = AgentPolicy.Parse(response, updated["id"]!.ToString(), catalog);
            return AdDcConfig.Parse(policy.AdDc, catalog);
        }
        var legacy = Read(false);
        Assert.True(legacy.Channels[DcCursor.Ntlm]);
        Assert.Contains(8004, legacy.AllowEventIds!);
        Assert.Empty(legacy.AllowEventIds!.Intersect([8001, 8002, 8003]));
        var current = Read(true);
        Assert.True(current.Channels[DcCursor.Ntlm]);
        Assert.Equal("saved", current.ChannelGenerations["Security"]);
        Assert.Empty(new[] { 4776, 8001, 8002, 8003, 8004 }.Except(current.AllowEventIds!));
        Assert.DoesNotContain(4022, current.AllowEventIds!);
        agent["assigned_modules"]![0]!["config"]!["channels"]![DcCursor.Ntlm] = false;
        Assert.Null(AgentEnrollmentService.UpgradeDcPolicy(agent, [], subscribeNtlm: true));
    }

    [Fact]
    public async Task Startup_upgrades_revision_six_once_and_retains_signed_history()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var agent = Legacy();
        var id = Guid.Parse(agent["id"]!.ToString());
        await using var db = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await db.OpenAsync(ct);
        await using (var tx = await db.BeginTransactionAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            insert into sli_agents(id,host_id,key_fingerprint,machine_role,registration_host_name,collection_policy,policy_revision)
            values(@id,@id,@key,'domain_controller','dc.example.test',@control::jsonb,5);
            insert into sli_agent_policy_history(agent_id,revision,assigned_modules,collection_policy)
            values(@id,6,@modules::jsonb,@control::jsonb);
            update sli_agents set assigned_modules=@modules::jsonb,policy_revision=6 where id=@id
            """, db, tx))
        {
            seed.Parameters.AddWithValue("id", id);
            seed.Parameters.AddWithValue("key", id.ToString("N") + id.ToString("N"));
            seed.Parameters.AddWithValue("modules", agent["assigned_modules"]!.ToJsonString());
            seed.Parameters.AddWithValue("control", agent["collection_policy"]!.ToJsonString());
            await seed.ExecuteNonQueryAsync(ct);
            await tx.CommitAsync(ct);
        }
        for (int start = 0; start < 2; start++)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            await AgentEnrollmentService.ReconcileRegistrationsAsync(db, tx, ct);
            await tx.CommitAsync(ct);
        }
        await using var read = new NpgsqlCommand("""
            select to_jsonb(a),
              (select count(*) from sli_agent_audit where target=a.id::text and action='policy_update'),
              (select assigned_modules from sli_agent_policy_history where agent_id=a.id and revision=6),
              (select assigned_modules from sli_agent_policy_history where agent_id=a.id and revision=7)
            from sli_agents a where a.id=@id
            """, db);
        read.Parameters.AddWithValue("id", id);
        await using var row = await read.ExecuteReaderAsync(ct);
        Assert.True(await row.ReadAsync(ct));
        var updated = JsonNode.Parse(row.GetString(0))!.AsObject();
        Assert.Equal(1L, row.GetInt64(1));
        Assert.True(JsonNode.DeepEquals(agent["assigned_modules"], JsonNode.Parse(row.GetString(2))));
        Assert.True(JsonNode.DeepEquals(updated["assigned_modules"], JsonNode.Parse(row.GetString(3))));
        var policy = Deliver(updated);
        Assert.Equal(7, policy.Revision);
        Assert.True(policy.Control.ManageWindowsAudit);
        Assert.Equal(17, policy.Control.IntervalSeconds);
        Assert.True(DcAuditPlan.CoreGroups.ToHashSet().SetEquals(policy.Control.DcAuditGroups!));
        Assert.Contains(DcAuditPlan.Requirements(policy.Control.DcAuditGroups!), r => r.Name == "directory_service_changes");
        var dc = AdDcConfig.Parse(policy.AdDc, EventCatalog.Load());
        Assert.Equal("7", dc.PolicyRevision);
        Assert.Equal("saved", dc.ChannelGenerations["Security"]);
        Assert.Equal(17, dc.InitialReadHours);
        Assert.True(dc.Channels[DcAuditPlan.Scheduler]);
        Assert.True(dc.Channels[DcAuditPlan.PowerShell]);
        Assert.False(dc.Channels[DcAuditPlan.DnsServer]);
        Assert.Empty(dc.AllowEventIds!.Intersect(DcAuditPlan.ExplicitEventIds));
        Assert.Empty(new[] { 4907, 4616, 4906, 4704, 4705, 4912, 4794, 104, 5136, 5137, 5141, 1104 }.Except(dc.AllowEventIds!));
        await row.DisposeAsync();

        await using var check = await db.BeginTransactionAsync(ct);
        await using var confirm = new NpgsqlCommand("""
            update sli_agents set rights_probe=rights_probe || '{"windows_product_type":"LanmanNT"}'::jsonb where id=@id
            """, db, check);
        confirm.Parameters.AddWithValue("id", id);
        await confirm.ExecuteNonQueryAsync(ct);
        var service = new AgentClientControlService(new AgentControlAudit(), TimeProvider.System);
        var identity = new Sli.Server.Agents.AgentIdentity(id, id, id.ToString("N") + id.ToString("N"), "active");
        foreach (bool capable in new[] { false, true, true })
        {
            var wire = await service.CheckInAsync(db, check, identity, ct, dcAuditClientV1: true,
                optionalLogs: true, ntlm: capable, ntlmAudit: capable);
            var delivered = AgentPolicy.Parse(wire, id.ToString(), EventCatalog.Load());
            Assert.Equal(capable ? 8 : 7, delivered.Revision);
            var subscription = AdDcConfig.Parse(delivered.AdDc, EventCatalog.Load());
            Assert.Equal(capable, subscription.Channels.GetValueOrDefault(DcCursor.Ntlm));
            Assert.All(DcAuditPlan.NtlmAuditEvents, code => Assert.Equal(capable, subscription.AllowEventIds!.Contains(code)));
        }
        await check.CommitAsync(ct);
    }

    [Fact]
    public void A_removed_group_stays_off_while_missing_groups_and_new_codes_are_added()
    {
        var agent = Legacy();
        var control = agent["collection_policy"]!.AsObject();
        control["dc_audit_groups"] = new JsonArray("accounts", "powershell");
        control[AgentDcAuditConsent.RegistrationKey] = agent["id"]!.DeepClone();
        control["manage_windows_audit"] = false;
        string[] previous = ["accounts", "policy_changes", "powershell"];
        var updated = AgentEnrollmentService.UpgradeDcPolicy(agent, previous)!;
        var policy = Deliver(updated);
        Assert.False(policy.Control.ManageWindowsAudit);
        Assert.DoesNotContain("policy_changes", policy.Control.DcAuditGroups!);
        Assert.Contains("powershell", policy.Control.DcAuditGroups!);
        Assert.Contains("directory_changes", policy.Control.DcAuditGroups!);
        var ids = AdDcConfig.Parse(policy.AdDc, EventCatalog.Load()).AllowEventIds!;
        Assert.DoesNotContain(4907, ids);
        Assert.Contains(4794, ids);
        Assert.Null(AgentEnrollmentService.UpgradeDcPolicy(updated, previous));
        agent["id"] = Guid.NewGuid().ToString();
        Assert.Null(AgentEnrollmentService.UpgradeDcPolicy(agent, previous));
    }

    [Fact]
    public void Existing_core_plan_receives_only_script_blocks_once()
    {
        var agent = AgentEnrollmentService.UpgradeDcPolicy(Legacy(), [])!;
        var ids = agent["assigned_modules"]![0]!["config"]!["allow_event_ids"]!.AsArray();
        ids.Remove(ids.Single(id => id!.GetValue<int>() == 4104));
        var updated = AgentEnrollmentService.UpgradeDcPolicy(agent, DcAuditPlan.CoreGroups)!;
        Assert.True(JsonNode.DeepEquals(agent["collection_policy"], updated["collection_policy"]));
        var dc = AdDcConfig.Parse(Deliver(updated).AdDc, EventCatalog.Load());
        Assert.True(dc.Channels[DcAuditPlan.PowerShell]);
        Assert.Contains(4104, dc.AllowEventIds!);
        Assert.DoesNotContain(4103, dc.AllowEventIds!);
        Assert.Null(AgentEnrollmentService.UpgradeDcPolicy(updated, DcAuditPlan.CoreGroups));
    }

    [Fact]
    public void A_new_event_in_an_existing_group_repairs_the_filter_without_changing_optional_consent()
    {
        var agent = AgentEnrollmentService.UpgradeDcPolicy(Legacy(), [])!;
        var control = agent["collection_policy"]!.AsObject();
        control["dc_audit_groups"]!.AsArray().Add("powershell");
        control["audit_powershell_script_block"] = true;
        var config = agent["assigned_modules"]![0]!["config"]!;
        config["channels"]![DcAuditPlan.PowerShell] = true;
        var ids = config["allow_event_ids"]!.AsArray();
        ids.Remove(ids.Single(id => id!.GetValue<int>() == 4104));
        ids.Remove(ids.Single(id => id!.GetValue<int>() == 4907));
        var before = SetupCollectionHealth.DcDetectionGaps(agent, [], DateTimeOffset.UtcNow)!;
        Assert.Contains(before, gap => gap!["rule"]!.ToString() == "qw.dc-sacl-changed");
        var updated = AgentEnrollmentService.UpgradeDcPolicy(agent, DcAuditPlan.CoreGroups)!;
        Assert.True(JsonNode.DeepEquals(control, updated["collection_policy"]));
        var delivered = Deliver(updated);
        Assert.Equal(8, delivered.Revision);
        var dc = AdDcConfig.Parse(delivered.AdDc, EventCatalog.Load());
        Assert.True(dc.Channels[DcAuditPlan.PowerShell]);
        Assert.Contains(4907, dc.AllowEventIds!);
        Assert.Contains(4104, dc.AllowEventIds!);
        Assert.DoesNotContain(4103, dc.AllowEventIds!);
        Assert.DoesNotContain(SetupCollectionHealth.DcDetectionGaps(updated, [], DateTimeOffset.UtcNow)!,
            gap => gap!["rule"]!.ToString() is "qw.dc-sacl-changed" or "qw.ransom-precursor");
    }

    [Fact]
    public void Upgrade_replaces_retired_logon_ids_once_and_clears_the_watch_gap()
    {
        var agent = AgentEnrollmentService.UpgradeDcPolicy(Legacy(), [])!;
        var config = agent["assigned_modules"]![0]!["config"]!;
        agent["policy_revision"] = 11L;
        config["policy_revision"] = "11";
        var ids = config["allow_event_ids"]!.AsArray();
        ids.Remove(ids.Single(id => id!.GetValue<int>() == 4634));
        ids.Add(4773);
        var now = DateTimeOffset.UtcNow;
        Assert.Contains(SetupCollectionHealth.DcDetectionGaps(agent, [], now)!,
            gap => gap!["rule"]!.ToString() == "qw.account-watch");

        var updated = AgentEnrollmentService.UpgradeDcPolicy(agent, DcAuditPlan.CoreGroups)!;
        var delivered = Deliver(updated);
        Assert.Equal(12, delivered.Revision);
        var dc = AdDcConfig.Parse(delivered.AdDc, EventCatalog.Load());
        Assert.Equal("12", dc.PolicyRevision);
        Assert.Contains(4634, dc.AllowEventIds!);
        Assert.DoesNotContain(4773, dc.AllowEventIds!);
        Assert.DoesNotContain(SetupCollectionHealth.DcDetectionGaps(updated, [], now)!,
            gap => gap!["rule"]!.ToString() == "qw.account-watch");
        Assert.Null(AgentEnrollmentService.UpgradeDcPolicy(updated, DcAuditPlan.CoreGroups));

        ids.Add(4634);
        var removalOnly = AgentEnrollmentService.UpgradeDcPolicy(agent, DcAuditPlan.CoreGroups)!;
        Assert.DoesNotContain(4773, AdDcConfig.Parse(Deliver(removalOnly).AdDc, EventCatalog.Load()).AllowEventIds!);
        Assert.Null(AgentEnrollmentService.UpgradeDcPolicy(removalOnly, DcAuditPlan.CoreGroups));
    }

    [Fact]
    public void Template_changes_require_a_capable_dc_bound_consent_and_a_subscribed_ca()
    {
        var agent = AgentEnrollmentService.UpgradeDcPolicy(Legacy(), [])!;
        var control = agent["collection_policy"]!.AsObject();
        var module = agent["assigned_modules"]![0]!.AsObject();
        var config = module["config"]!.AsObject();
        config["allow_event_ids"] = new JsonArray(4624);
        var groups = JsonSerializer.SerializeToElement(new[] { DcAuditPlan.CertificateTemplates });
        var consent = JsonSerializer.SerializeToElement(new { audit_certificate_templates_sacl = true });
        Assert.Throws<AgentControlException>(() => AgentDcAuditPlanService.Plan(config, control,
            JsonSerializer.SerializeToElement(new[] { "directory_changes" }), consent));
        var plan = AgentDcAuditPlanService.Plan(config, control, groups, consent);
        Assert.Contains(DcAuditPlan.Requirements(plan.Groups), need => need.Name == "directory_service_changes" && need.Mask == 1);
        module["config"] = plan.Config!;
        foreach (var pair in plan.Policy) control[pair.Key] = pair.Value?.DeepClone();
        AgentPolicy Policy(bool ca) => AgentPolicy.Parse(AgentClientPolicy.CheckIn(agent, false,
            dcAuditClientV1: true, templates: true, caSubscribed: ca), agent["id"]!.ToString(), EventCatalog.Load());
        Assert.False(Deliver(agent).Control.AuditCertificateTemplatesSacl);
        Assert.False(Policy(false).Control.AuditCertificateTemplatesSacl);
        var active = Policy(true);
        Assert.True(active.Control.AuditCertificateTemplatesSacl);
        var live = AdDcConfig.Parse(active.AdDc, EventCatalog.Load());
        Assert.True(live.Channels["Security"]);
        foreach (int id in new[] { 4624, 5136, 5137, 5141 }) Assert.Contains(id, live.AllowEventIds!);
        var revoke = AgentDcAuditPlanService.Plan(plan.Config!, control, groups,
            JsonSerializer.SerializeToElement(new { audit_certificate_templates_sacl = false }));
        Assert.False(revoke.Policy[DcAuditPlan.TemplateConsent]!.GetValue<bool>());
        control[AgentDcAuditConsent.RegistrationKey] = Guid.NewGuid().ToString();
        Assert.False(Policy(true).Control.AuditCertificateTemplatesSacl);
    }

    [Fact]
    public void Backup_key_auditing_is_explicit_and_survives_an_older_agent_check_in()
    {
        var agent = AgentEnrollmentService.UpgradeDcPolicy(Legacy(), [])!;
        var control = agent["collection_policy"]!.AsObject();
        var config = agent["assigned_modules"]![0]!["config"]!.AsObject();
        var group = JsonSerializer.SerializeToElement(new[] { DcAuditPlan.DpapiBackupKey });
        var consent = JsonSerializer.SerializeToElement(new { audit_dpapi_backup_key_sacl = true });
        Assert.Throws<AgentControlException>(() => AgentDcAuditPlanService.Plan(config, control,
            JsonSerializer.SerializeToElement(new[] { "directory_changes" }), consent));
        var plan = AgentDcAuditPlanService.Plan(config, control, group, consent);
        foreach (var pair in plan.Policy) control[pair.Key] = pair.Value?.DeepClone();
        Assert.False(Deliver(agent).Control.AuditDpapiBackupKeySacl);
        var current = AgentPolicy.Parse(AgentClientPolicy.CheckIn(agent, false, dcAuditClientV1: true, backupKey: true),
            agent["id"]!.ToString(), EventCatalog.Load());
        Assert.True(current.Control.AuditDpapiBackupKeySacl);
        Assert.Contains(DcAuditPlan.DpapiBackupKey, current.Control.DcAuditGroups!);
        var revoke = AgentDcAuditPlanService.Plan(config, control, group,
            JsonSerializer.SerializeToElement(new { audit_dpapi_backup_key_sacl = false }));
        Assert.False(revoke.Policy[DcAuditPlan.BackupKeyConsent]!.GetValue<bool>());
    }

    [Fact]
    public void Every_dc_detection_input_is_collected_or_identified_on_system_status()
    {
        var agent = AgentEnrollmentService.UpgradeDcPolicy(Legacy(), [])!;
        var dc = AdDcConfig.Parse(Deliver(agent).AdDc, EventCatalog.Load());
        var gaps = SetupCollectionHealth.DcDetectionGaps(agent, [], DateTimeOffset.UtcNow)!;
        var inputs = SetupCollectionHealth.DcDetections().ToDictionary(pair => pair.Rule, pair => pair.Events);
        foreach (var rule in IdentityAttacks.Rules.Keys.Where(r => r != "qw.ad-preauth-disabled")
            .Concat(AttackPrecursors.Rules.Except(["qw.file-ransom-fast", "qw.mass-file-read"]))
            .Concat(PasswordAttacks.Rules).Concat(DcAuditEvents.Rules.Keys))
            Assert.True(inputs.ContainsKey(rule), rule);
        var catalog = EventCatalog.Load();
        var coreEvents = DcAuditPlan.EventIds(DcAuditPlan.CoreGroups).ToHashSet();
        var delivered = dc.Channels.Where(pair => pair.Value).SelectMany(pair => catalog.EventIds(pair.Key))
            .Intersect(dc.AllowEventIds!).ToHashSet();
        var watch = inputs["qw.account-watch"];
        Assert.Equal([4662], inputs[IdentityAttacks.DcSync]);
        Assert.Equal([4768, 4769], inputs[IdentityAttacks.GoldenTicket].Order());
        Assert.Equal([4768, 4769], inputs[IdentityAttacks.GoldenEncryption].Order());
        Assert.Equal([4624, 4768, 4769], inputs[IdentityAttacks.GoldenSid].Order());
        Assert.Equal([4768, 4769], inputs[IdentityAttacks.PassTicket].Order());
        Assert.Equal([4720, 4728, 4732, 4756], inputs[IdentityAttacks.NewAdmin].Order());
        Assert.Contains(4769, watch);
        Assert.Empty(watch.Except(coreEvents.Intersect(delivered)));
        Assert.DoesNotContain(gaps, gap => gap!["rule"]!.ToString() == "qw.account-watch");
        foreach (var (rule, events) in inputs)
        {
            var expected = events.Where(code => rule == DcAuditEvents.BackupKey || !coreEvents.Contains(code) || !delivered.Contains(code));
            var actual = gaps.SingleOrDefault(g => g!["rule"]!.ToString() == rule)?["missing"]?.AsArray();
            Assert.Equal(expected.Order(), (actual ?? []).Select(item => item!["event_id"]!.GetValue<int>()).Order());
        }
        foreach (var (code, rule) in DcAuditEvents.Events)
        {
            if (rule.Id == DcAuditEvents.Adws)
            {
                Assert.DoesNotContain(code, dc.AllowEventIds!);
                Assert.Contains(gaps, g => g!["rule"]!.ToString() == rule.Id
                    && g["missing"]![0]!["name"]!.ToString() == DcAuditPlan.Adws);
                continue;
            }
            Assert.Contains(code, dc.AllowEventIds!);
            if (rule.Id == DcAuditEvents.BackupKey)
                Assert.Contains(gaps, g => g!["rule"]!.ToString() == rule.Id
                    && g["missing"]![0]!["name"]!.ToString() == DcAuditPlan.DpapiBackupKey);
            else Assert.DoesNotContain(gaps, g => g!["rule"]!.ToString() == rule.Id);
        }
    }

    [Fact]
    public void Every_detection_has_nonempty_groups_of_its_own_events()
    {
        foreach (var (_, events, needs) in SetupCollectionHealth.DcDetections())
        {
            Assert.NotEmpty(needs);
            foreach (var group in needs)
            {
                Assert.NotEmpty(group);
                Assert.Empty(group.Except(events));
            }
        }
    }

    [Fact]
    public void Alternative_events_keep_detections_running_but_correlation_requires_every_group()
    {
        static JsonObject Gap(string rule, params int[] omitted)
        {
            var agent = AgentEnrollmentService.UpgradeDcPolicy(Legacy(), [])!;
            var config = agent["assigned_modules"]![0]!["config"]!;
            var ids = config["allow_event_ids"]!.AsArray();
            foreach (var id in ids.ToArray())
                if (omitted.Contains(int.Parse(id!.ToString()))) ids.Remove(id);
            config["channels"]![DcCursor.PrintAdmin] = false;
            if (omitted.Contains(7045)) config["channels"]!["System"] = false;
            return Assert.Single(SetupCollectionHealth.DcDetectionGaps(agent, [], DateTimeOffset.UtcNow)!,
                gap => gap!["rule"]!.ToString() == rule)!.AsObject();
        }

        var tamper = Gap("qw.agent-tamper", 4688, 4104);
        Assert.True(tamper["partial"]!.GetValue<bool>());
        Assert.Equal(["4688", "4104"], tamper["missing"]!.AsArray().Select(input => input!["event_id"]!.ToString()));
        Assert.False(Gap("qw.ransom-precursor", 4688, 4104).ContainsKey("partial"));
        Assert.True(Gap(DcAuditEvents.Print)["partial"]!.GetValue<bool>());
        Assert.False(Gap(DcAuditEvents.Print, 4697, 7045).ContainsKey("partial"));
        Assert.False(Gap(IdentityAttacks.GoldenTicket, 4768).ContainsKey("partial"));
        Assert.False(Gap(IdentityAttacks.NewAdmin, 4720).ContainsKey("partial"));
        Assert.True(Gap("qw.privileged-group-addition", 4720)["partial"]!.GetValue<bool>());
        Assert.False(Gap(PasswordAttacks.Success, 4624).ContainsKey("partial"));
        Assert.False(Gap(PasswordAttacks.Success, 4625, 4771).ContainsKey("partial"));
        Assert.True(Gap(PasswordAttacks.Success, 4625)["partial"]!.GetValue<bool>());
    }

    [Theory]
    [InlineData(false, true, false)]
    [InlineData(false, false, false)]
    [InlineData(true, true, false)]
    [InlineData(null, true, false)]
    [InlineData(false, true, true)]
    public void Command_line_requires_current_negative_readback(bool? enabled, bool creation, bool stale)
    {
        var now = DateTimeOffset.UtcNow;
        var at = now.AddDays(stale ? -1 : 0).UtcDateTime;
        var agent = AgentEnrollmentService.UpgradeDcPolicy(Legacy(), [])!;
        agent["applied_policy_revision"] = 7L;
        agent["windows_audit"] = JsonSerializer.SerializeToNode(new
        {
            policy_revision = 7L, reported_at = at, checked_at = at, dc_audit_support = "v1",
            command_line_enabled = enabled,
            dc_settings = new[] { new { name = "process_creation", enabled = creation },
                new { name = DcAuditPlan.ScriptBlock, enabled = false } }
        });
        var gaps = SetupCollectionHealth.DcDetectionGaps(agent, [], now)!;
        foreach (var rule in new[] { "qw.ransom-precursor", "qw.agent-tamper", "qw.agent-silenced" })
        {
            var gap = gaps.SingleOrDefault(item => item!["rule"]!.ToString() == rule);
            var missing = gap?["missing"]?.AsArray() ?? [];
            Assert.Equal(!stale && enabled == false, missing.Any(input => input!["name"]!.ToString() == "process_command_line"
                && input["event_id"]!.ToString() == "4688" && input["cause"]!.ToString() == "missing"));
            Assert.Equal(!stale && !creation, missing.Any(input => input!["name"]!.ToString() == "process_creation"));
            if (!stale && rule == "qw.ransom-precursor")
                Assert.Equal(enabled != false, gap!.AsObject().ContainsKey("partial"));
        }
    }

    [Fact]
    public void Status_uses_current_audit_readback_and_reports_refused_channels_and_missing_groups()
    {
        var now = DateTimeOffset.UtcNow;
        var agent = AgentEnrollmentService.UpgradeDcPolicy(Legacy(), [])!;
        agent["applied_policy_revision"] = 7L;
        agent["windows_audit"] = JsonSerializer.SerializeToNode(new
        {
            policy_revision = 7L, reported_at = now.UtcDateTime, checked_at = now.UtcDateTime, dc_audit_support = "v1",
            dc_settings = new[] { new { name = "System", state = "access_denied", enabled = (bool?)null } },
            families = new { domain_controller = new { required = new[] {
                new { subcategory = "audit_policy_change", state = "managed_by_gpo", success = true, actual_success = false } } } }
        });
        var groups = agent["collection_policy"]!["dc_audit_groups"]!.AsArray();
        groups.Remove(groups.Single(g => g!.ToString() == "accounts"));
        var gaps = SetupCollectionHealth.DcDetectionGaps(agent, [], now)!;
        string Reason(string rule) => Assert.Single(gaps, gap => gap!["rule"]!.ToString() == rule)!["missing"]![0]!["name"]!.ToString();
        Assert.Equal(DcAuditPlan.Adws, Reason("qw.dc-adws-client"));
        Assert.Equal(DcAuditPlan.DpapiBackupKey, Reason("qw.dc-dpapi-backup-key"));
        Assert.DoesNotContain(gaps, gap => gap!["rule"]!.ToString() == IdentityAttacks.DcSync);
        Assert.Equal("accounts", Reason(IdentityAttacks.NewAdmin));
        groups.Add(DcAuditPlan.DpapiBackupKey);
        agent["collection_policy"]![DcAuditPlan.BackupKeyConsent] = true;
        agent["windows_audit"]!["dc_settings"]!.AsArray().Add(new JsonObject {
            ["name"] = DcAuditPlan.DpapiBackupKey, ["state"] = "ok", ["enabled"] = true });
        agent["windows_audit"]!["dc_settings"]!.AsArray().Add(new JsonObject {
            ["name"] = DcAuditPlan.ReplicationRights, ["state"] = "missing", ["enabled"] = false });
        gaps = SetupCollectionHealth.DcDetectionGaps(agent, [], now)!;
        Assert.Equal(DcAuditPlan.ReplicationRights, Reason(IdentityAttacks.DcSync));
        Assert.DoesNotContain(gaps, gap => gap!["rule"]!.ToString() == "qw.dc-dpapi-backup-key");
        Assert.Equal("System", Reason("qw.dc-log-cleared"));
        string Cause(string rule) => Assert.Single(gaps, gap => gap!["rule"]!.ToString() == rule)!["missing"]![0]!["cause"]!.ToString();
        Assert.Equal("audit_policy_change", Reason("qw.dc-sacl-changed"));
        Assert.Equal("managed_by_gpo", Cause("qw.dc-sacl-changed"));
        Assert.Equal("access_denied", Cause("qw.dc-log-cleared"));
        Assert.Equal("missing", Cause(IdentityAttacks.NewAdmin));
        Assert.Equal("accounts", Reason("qw.dc-dsrm-password"));
        var streams = JsonSerializer.SerializeToNode(new[] { new { module_id = AdDcModule.ModuleId,
            channels = new[] { new { channel = "Security", failure_reason = "read_error" } } } })!.AsArray();
        gaps = SetupCollectionHealth.DcDetectionGaps(agent, streams, now)!;
        Assert.Equal("Security", Reason("l1-dc-scheduled-task-created"));
        Assert.Equal("Security", Reason("qw.dc-sacl-changed"));
        Assert.Equal("read_error", Cause("qw.dc-sacl-changed"));
        agent["applied_policy_revision"] = 6L;
        Assert.DoesNotContain(SetupCollectionHealth.DcDetectionGaps(agent, [], now)!,
            gap => gap!["rule"]!.ToString() is "qw.dc-log-cleared" or "qw.dc-sacl-changed");
    }
}
