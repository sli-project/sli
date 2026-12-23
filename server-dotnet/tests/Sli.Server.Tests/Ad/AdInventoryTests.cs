using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Sli.Server.Ad;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Ad;

public sealed class AdInventoryTests
{
    [Fact]
    public async Task Missing_checks_keep_only_authorized_recent_facts_at_the_original_observation()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await SeedRecentFactsAsync(db, ct);
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["ConnectionStrings:Sli"] = fixture.Pg.ConnectionString }).Build();
        var store = new AdV2Store(new PostgresConnectionFactory(config), config);
        async Task<JsonArray> Read(long domain, bool technical = true)
        {
            var request = new AdV2Request("ad.infrastructure", "view", null, [domain], new(), "controls", null, false, 100, null, "UTC");
            return (await store.ReadAsync(request, fields => technical || !fields.Contains("technical"), ct))["items"]!.AsArray();
        }
        var rows = await Read(1);
        var checks = rows.OfType<JsonObject>().ToDictionary(row => row.Text("control_id")!);
        Assert.Equal("20348.1234", checks["dc.security_updates"].Text("actual_value"));
        Assert.Equal("185", checks["domain.krbtgt"].Text("actual_value"));
        Assert.Equal("passed", checks["dc.services"].Text("actual_value"));
        Assert.Contains(checks.Values, row => row.Text("actual_value")?.Contains("Operators") == true);
        Assert.DoesNotContain("dc.dns", checks.Keys);
        foreach (var row in checks.Values)
        {
            Assert.Equal("not_evaluated", row.Text("qualification"));
            Assert.Equal(row.Text("previous_at_utc"), row.Text("observed_at_utc"));
            Assert.InRange(row.Time("observed_at_utc"), DateTimeOffset.UtcNow.AddHours(-49), DateTimeOffset.UtcNow.AddHours(-47));
        }
        Assert.Contains("20348.1234", AdInfrastructure.CsvControls(rows));
        await PostCollectionPostgres.Sql(db, """
            update ad_context_entity_versions set attributes_json=jsonb_set(attributes_json,'{attributes,write_trustees}','[]')
            where valid_to_utc is null and entity_id=(select id from entities_v2 where natural_key='history-certificate_template');
            """, ct);
        Assert.DoesNotContain((await Read(1)).OfType<JsonObject>(), row => row.Text("entity_type") == "certificate_template");
        Assert.Empty(await Read(2));
        Assert.Empty(await Read(1, false));
    }

    internal static async Task SeedRecentFactsAsync(Npgsql.NpgsqlConnection db, CancellationToken ct)
    {
        await PostCollectionPostgres.Sql(db, """
            insert into storage_v2_entity_type(value) values ('domain'),('ad_computer'),('ad_user'),('certificate_template') on conflict do nothing;
            insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
                select id,'history-'||value,value,1,sha256(value::bytea) from storage_v2_entity_type
                where value in ('domain','ad_computer','ad_user','certificate_template');
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
                select md5(n::text)::uuid,'synthetic','1',1,'full',now()-n*interval '1 day',sha256(convert_to(n::text,'UTF8')),'completed'
                from unnest(array[0,1,2,32]) n;
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,valid_to_utc,last_observed_at_utc,
                content_sha256,attributes_json,source_run_id)
            select e.id,case e.display_name when 'domain' then 'domain_posture' when 'certificate_template' then 'domain_posture' when 'ad_user' then 'directory_accounts' else 'domain_health' end,
                r.observed_at_utc,case when n>0 then r.observed_at_utc+interval '1 day' end,r.observed_at_utc,r.bundle_sha256,
                jsonb_build_object('identity',jsonb_build_object('object_sid','S-1-5-21-100000001-200000002-300000003-502'),
                'attributes',case e.display_name
                  when 'ad_computer' then jsonb_build_object('infrastructure_role','domain_controller','dc_diagnostic_source','windows_dc') ||
                    case n when 2 then '{"dc_patch":{"build":20348,"ubr":1234},"services_state":"passed"}'::jsonb
                           when 32 then '{"dns_state":"passed"}'::jsonb else '{"services_state":"not_collected"}'::jsonb end
                  when 'certificate_template' then case when n=2 then '{"publishing_cas":["CA"],"write_trustees":["Operators"]}'::jsonb
                      else '{"publishing_cas":["CA"]}'::jsonb end
                  when 'ad_user' then jsonb_build_object('password_last_set_utc',case when n=2 then r.observed_at_utc-interval '185 days' end)
                  else '{}'::jsonb end),r.run_id
            from entities_v2 e cross join unnest(array[0,1,2,32]) n join ad_context_runs r on r.run_id=md5(n::text)::uuid
            where e.natural_key in ('history-domain','history-ad_user','history-ad_computer','history-certificate_template');
            """, ct);
    }

    [Fact] public void User_rows_keep_known_observations_separate_from_unavailable_facts()
    {
        using var stream=typeof(AdInventoryTests).Assembly.GetManifestResourceStream("Sli.Server.Tests.Ad.inventory-reference.json")!;
        foreach(var vector in JsonNode.Parse(stream)!.AsArray())
        {
            // The frozen generator supplies this policy explicitly, independently of platform defaults.
            var actual=AdInventoryRows.User((JsonObject)vector!["user"]!.DeepClone(),vector["observed"]!.ToString(),new JsonObject{["password_age"]=90,["inactivity"]=90});
            var expected = vector["row"]!;
            foreach (string field in new[] { "reason_keys", "information_keys", "activity_at", "account_expired", "group_graph_partial" })
                Assert.True(JsonNode.DeepEquals(expected[field], actual[field]), Difference(expected[field], actual[field], field));
            Assert.All(actual["reasons"]!.AsArray(), reason => Assert.NotNull(reason?["severity"]));
        }
    }
    static string Difference(JsonNode? a,JsonNode? b,string path="")
    {
        if(JsonNode.DeepEquals(a,b))return "";
        if(a is JsonObject first&&b is JsonObject second)foreach(string key in first.Select(p=>p.Key).Union(second.Select(p=>p.Key))){string diff=Difference(first[key],second[key],path+"."+key);if(diff.Length>0)return diff;}
        if(a is JsonArray x&&b is JsonArray y&&x.Count==y.Count)for(int i=0;i<x.Count;i++){string diff=Difference(x[i],y[i],path+"["+i+"]");if(diff.Length>0)return diff;}
        return path+" expected "+a+" actual "+b;
    }
    [Fact] public void User_snapshot_changes_match_python_and_do_not_invent_actors()
    {
        using var stream=typeof(AdInventoryTests).Assembly.GetManifestResourceStream("Sli.Server.Tests.Ad.changes-reference.json")!;
        foreach(var vector in JsonNode.Parse(stream)!.AsArray())
        {
            var actual=System.Text.Json.JsonSerializer.SerializeToNode(AdSnapshotChanges.CompareUsers(vector!["current"]!.AsObject(),vector["previous"]!.AsObject()));
            Assert.True(JsonNode.DeepEquals(vector["rows"],actual),Difference(vector["rows"],actual));
        }
    }
    [Fact] public void Naive_agent_timestamps_are_rejected()
    {
        using var stream=typeof(AdInventoryTests).Assembly.GetManifestResourceStream("Sli.Server.Tests.Ad.snapshot-reference.json")!;
        var bundle=JsonNode.Parse(stream)!["families"]!["ad_context_base"]!.AsObject();bundle["observed_at_utc"]="2026-11-01T00:00:00";
        Assert.Throws<FormatException>(()=>AdContextBundle.Normalize(bundle));
    }
    [Fact] public void Infrastructure_controls_preserve_observations_alongside_requirements()
    {
        using var stream=typeof(AdInventoryTests).Assembly.GetManifestResourceStream("Sli.Server.Tests.Ad.control-reference.json")!;
        var reference=JsonNode.Parse(stream)!;
        var actual=AdInfrastructure.Compose(reference["entities"]!.AsArray().OfType<JsonObject>().ToArray(),new());
        Assert.NotEmpty(actual);
        foreach (var row in actual)
        {
            var expected=reference["rows"]!.AsArray().Single(r=>r!["row_id"]!.ToString()==row["row_id"]!.ToString());
            foreach (string field in new[] { "actual_value", "object_context", "observed_at_utc" })
                Assert.True(JsonNode.DeepEquals(expected![field],row[field]),field);
        }
    }
    [Fact]
    public void Infrastructure_requirements_publish_a_source_for_each_sourced_check()
    {
        foreach (var (_, _, template) in AdInfrastructure.ControlTemplates())
        {
            if (template.Text("authority") == "not_defined" || template.Text("control_id") == "dc.operating_system")
            {
                Assert.Null(template["basis"]);
                continue;
            }
            var basis = Assert.IsType<JsonObject>(template["basis"]);
            Assert.Contains(basis.Text("source"), new[] { "microsoft", "cis" });
            if (template.Text("control_id") == "dc.security_updates")
            {
                Assert.Equal("microsoft", basis.Text("source"));
                Assert.Equal("Microsoft Security Update Guide", basis.Text("title"));
                Assert.False(basis.ContainsKey("url"));
            }
            else Assert.StartsWith("https://", basis.Text("url"));
            Assert.False(string.IsNullOrWhiteSpace(basis.Text("title")));
            Assert.False(string.IsNullOrWhiteSpace(basis.Text("excerpt")));
        }
    }

    [Theory]
    [InlineData(20, "failed")]
    [InlineData(5, "passed")]
    [InlineData(0, "failed")]
    public void Lockout_uses_the_cis_attempt_range(int threshold, string outcome)
    {
        var entity = HealthEntity(1, "password_policy", "example.test", new() { ["lockout_threshold"] = threshold });
        var row = Assert.Single(AdInfrastructure.Compose([entity], new()));
        Assert.Equal(outcome, row.Text("qualification"));
        Assert.Equal(outcome == "failed", row["finding"] is not null);
    }

    [Theory]
    [InlineData(0, "failed")]
    [InlineData(400, "failed")]
    [InlineData(90, "passed")]
    public void Maximum_password_age_is_capped_by_cis_even_with_a_looser_setting(int age, string outcome)
    {
        var entity = HealthEntity(1, "password_policy", "example.test", new()
        {
            ["password_max_age"] = TimeSpan.FromDays(age).ToString("c"),
        });
        Assert.Equal(outcome, Assert.Single(AdInfrastructure.Compose([entity], new(), 500)).Text("qualification"));
    }

    [Fact]
    public void Channel_binding_when_supported_fails_the_always_requirement()
    {
        var entity = HealthEntity(1, "domain", "example.test", new() { ["ldap_channel_binding_requirement"] = "when_supported" });
        Assert.Equal("failed", Assert.Single(AdInfrastructure.Compose([entity], new())).Text("qualification"));
    }

    [Theory]
    [InlineData("2025,2025", 7, 2025, "failed")]
    [InlineData("2016,2019,2022", 7, 2016, "passed")]
    [InlineData("2012 R2,2022", 6, 2012, "passed")]
    [InlineData("2012 R2,2025", 6, null, "not_evaluated")]
    [InlineData("Unknown,2022", 7, null, "not_evaluated")]
    public void Functional_levels_follow_the_highest_common_dc_level(string versions, int level, int? expected, string outcome)
    {
        var domain = HealthEntity(1, "domain", "example.test", new() { ["domain_mode"] = level, ["forest_mode"] = level });
        var controllers = versions.Split(',').Select((version, index) => HealthEntity(index + 2, "ad_computer",
            $"dc{index}.example.test", new() { ["infrastructure_role"] = "domain_controller", ["operating_system"] = $"Windows Server {version}" }));
        var rows = AdInfrastructure.Compose([domain, ..controllers], new());
        foreach (string control in new[] { "domain.functional_level", "forest.functional_level" })
        {
            var row = Assert.Single(rows, item => item.Text("control_id") == control);
            Assert.Equal(outcome, row.Text("qualification"));
            if (expected is not null) Assert.Contains(expected.Value.ToString(), row.Text("expected_condition")!);
        }
    }

    [Fact]
    public void Failed_dns_names_the_controller_and_domain_in_both_languages()
    {
        var dc = HealthEntity(1, "ad_computer", "dc01.example.test", new()
        {
            ["infrastructure_role"] = "domain_controller",
            ["dns_host_name"] = "dc01.example.test",
            ["dns_state"] = "failed",
        });
        var row = Assert.Single(AdInfrastructure.Compose([dc], new()));
        Assert.Equal("failed", row.Text("qualification"));
        foreach (bool english in new[] { true, false })
        {
            var payload = new JsonObject { ["report_key"] = "ad.infrastructure", ["items"] = new JsonArray(row.DeepClone()) };
            var localized = Sli.Server.Reporting.V2.ReportPresentation.Apply(payload, english)["items"]![0]!.AsObject();
            Assert.Contains("dc01.example.test", localized.Text("finding")!);
            Assert.Contains("_ldap._tcp.dc._msdcs.example.test", localized.Text("finding")!);
            Assert.False(string.IsNullOrWhiteSpace(localized.Text("threat")));
            Assert.Contains("dc01", localized.Text("action")!);
            Assert.Contains("_ldap._tcp.dc._msdcs.example.test", localized.Text("action")!);
            Assert.Contains("nltest /dsregdns", localized.Text("action")!);
            Assert.Equal(english ? "Not in DNS" : "Нет записи в DNS", localized.Text("actual_text"));
        }
    }

    [Fact]
    public async Task Dc_security_updates_use_current_reports_only_for_the_registered_controller()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var pg = new PostCollectionPostgres(canonicalSchema: true);
        await pg.StartAsync(ct);
        await using var db = await pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            create table servers(id bigint, domain_id bigint, role text, is_active boolean, hostname text, fqdn text);
            create table sli_agent_audit(id bigint, target text, action text, actor text, details jsonb);
            create table sli_agent_module_bindings(agent_id uuid, source_instance_id text, module_id text, source_name text, policy_revision text);
            create table sli_agents(id uuid, host_id uuid, source_host_id uuid, machine_role text, status text, rights_probe jsonb,
                assigned_modules jsonb, policy_revision bigint, applied_policy_revision bigint, collection_policy jsonb, windows_audit jsonb);
            insert into servers select n, 1, 'domain_controller', true, 'DC0'||n, 'dc0'||n||'.example.test' from generate_series(1,3) n;
            insert into sli_agents
                select gen_random_uuid(), gen_random_uuid(), null, 'domain_controller', 'active', '{}',
                    '[{"module_id":"sli.windows.ad-dc","enabled":true,"config":{}}]', 3, 3, '{}',
                    jsonb_build_object('dc_audit_support','v1','policy_revision',3,'checked_at',now(),'reported_at',now(),
                        'dc_patch',jsonb_build_object('build',20348,'ubr',ubr))
                from (values (5870),(587)) as patches(ubr);
            insert into sli_agent_module_bindings
                select id, host_id::text, 'sli.windows.ad-dc', case when windows_audit#>>'{dc_patch,ubr}'='587' then 'DC02' else 'DC01' end, '1'
                from sli_agents;
            update sli_agents set machine_role=null where windows_audit#>>'{dc_patch,ubr}'='587';
            """, ct);
        JsonObject[] Controllers() => Enumerable.Range(1, 3).Select(id => HealthEntity(id, "ad_computer", $"dc0{id}.example.test",
            new() { ["infrastructure_role"] = "domain_controller", ["dns_host_name"] = $"DC0{id}.example.test",
                ["dc_patch"] = id == 1 ? new JsonObject { ["build"] = 20348, ["ubr"] = 587 } : null })).ToArray();
        async Task<List<JsonObject>> Controls()
        {
            var rows = Controllers();
            foreach (var row in rows) row["observed_at_utc"] = AdJson.Iso(DateTimeOffset.UtcNow.AddHours(-3));
            await DcPatchLevel.AddReportsAsync(db, rows, [1], ct);
            return AdInfrastructure.Compose(rows, new() { ["view"] = "domain_controllers" });
        }
        var controls = await Controls();
        Assert.Equal("passed", Assert.Single(controls, r => r.Int("entity_id") == 1).Text("qualification"));
        var problem = Assert.Single(controls, r => r.Text("severity") == "high");
        Assert.Equal("dc02.example.test", problem.Text("entity_name"));
        Assert.Equal("failed", problem.Text("qualification"));
        Assert.Equal("20348.587", problem.Text("actual_text"));
        Assert.Contains("KB5131090", problem.Text("expected_condition"));
        Assert.Equal("not_evaluated", Assert.Single(controls, r => r.Int("entity_id") == 3).Text("qualification"));

        // A short source name shared by two domains cannot identify a controller.
        await PostCollectionPostgres.Sql(db, """
            insert into servers values (4,2,'domain_controller',true,'DC02','dc02.other.example.test');
            """, ct);
        Assert.Equal("not_evaluated", Assert.Single(await Controls(), r => r.Int("entity_id") == 2).Text("qualification"));
        await PostCollectionPostgres.Sql(db, """
            delete from servers where id=4;
            update sli_agents set windows_audit=jsonb_set(windows_audit,'{checked_at}',to_jsonb(now()-interval '2 hours'));
            """, ct);
        var stale = await Controls();
        Assert.Equal("failed", Assert.Single(stale, r => r.Int("entity_id") == 1).Text("qualification"));
        Assert.Equal("not_evaluated", Assert.Single(stale, r => r.Int("entity_id") == 2).Text("qualification"));
    }

    [Theory]
    [InlineData(14393, 9688, "KB5131291")]
    [InlineData(17763, 9487, "KB5131085")]
    [InlineData(20348, 5870, "KB5131090")]
    [InlineData(26100, 33822, "KB5131080")]
    public void Dc_security_updates_compare_numeric_revisions_and_cite_the_required_kb(int build, int minimum, string kb)
    {
        foreach (int ubr in new[] { 0, minimum - 1, minimum, minimum + 1 })
        {
            var patch = new JsonObject { ["build"] = build, ["ubr"] = ubr, ["last_install_utc"] = "2026-11-10T01:02:03Z" };
            var dc = HealthEntity(1, "ad_computer", "dc01.example.test",
                new() { ["infrastructure_role"] = "domain_controller", ["dc_patch"] = patch });
            var row = Assert.Single(AdInfrastructure.Compose([dc], new() { ["view"] = "domain_controllers" }));
            bool failed = ubr < minimum;
            Assert.Equal(failed ? "failed" : "passed", row.Text("qualification"));
            Assert.Equal(failed ? "high" : null, row.Text("severity"));
            Assert.Equal($"{build}.{ubr} · 2026-11-10", row.Text("actual_text"));
            Assert.Equal($"≥ {build}.{minimum} ({kb})", row.Text("expected_condition"));
            var basis = Assert.IsType<JsonObject>(row["basis"]);
            Assert.Equal("microsoft", basis.Text("source"));
            Assert.Equal($"Microsoft {kb}", basis.Text("title"));
            Assert.Equal($"OS Build {build}.{minimum}", basis.Text("excerpt"));
            Assert.Equal($"https://support.microsoft.com/en-us/help/{kb[2..]}", basis.Text("url"));
            foreach (bool english in new[] { true, false })
            {
                var payload = new JsonObject { ["report_key"] = "ad.infrastructure", ["items"] = new JsonArray(row.DeepClone()) };
                var localized = Sli.Server.Reporting.V2.ReportPresentation.Apply(payload, english)["items"]![0]!;
                Assert.Equal(english ? "Domain controller security updates" : "Обновления безопасности контроллера", localized.Text("label"));
                string finding = english ? $"Security update {kb} is not installed" : $"Не установлено обновление безопасности {kb}";
                Assert.Equal(failed ? finding : null, localized.Text("finding"));
                Assert.Equal(failed, localized.Text("action")?.Contains("dc01.example.test") == true);
                Assert.Equal(row.Text("expected_condition"), localized.Text("expected_condition"));
            }
        }
    }

    [Fact]
    public void Dc_security_updates_recognize_the_server_2025_hotpatch_without_lowering_the_cumulative_threshold()
    {
        var patch = new JsonObject { ["build"] = 26100, ["ubr"] = 33730 };
        var result = DcPatchLevel.Evaluate(patch, DcPatchLevel.Shipped);
        Assert.Equal("passed", result.Result);
        Assert.Equal("26100.33730 (KB5131077)", result.Requirement);
        patch["ubr"] = 33729;
        Assert.Equal("failed", DcPatchLevel.Evaluate(patch, DcPatchLevel.Shipped).Result);
    }

    [Fact]
    public void Dc_security_updates_show_the_observation_without_a_verdict_when_no_threshold_is_available()
    {
        var levels = DcPatchLevel.Load(JsonNode.Parse("""
            {"version":1,"versions":[{"server":"2022","build":20348,"minimum_ubr":null,"kb":null}]}
            """)!.AsObject());
        var dc = HealthEntity(1, "ad_computer", "dc01.example.test", new()
        {
            ["infrastructure_role"] = "domain_controller",
            ["dc_patch"] = new JsonObject { ["build"] = 20348, ["ubr"] = 1234 },
        });
        var row = Assert.Single(AdInfrastructure.Compose([dc], new(), patchLevels: levels));
        Assert.Equal("20348.1234", row.Text("actual_text"));
        Assert.Equal("not_evaluated", row.Text("qualification"));
        Assert.Null(row["finding"]);
        Assert.Null(row["severity"]);
        Assert.Null(row["basis"]);
    }

    [Fact]
    public void Dc_security_updates_do_not_guess_unmeasured_revisions_or_change_legacy_checks()
    {
        JsonObject Controller(int id, JsonObject? patch) => HealthEntity(id, "ad_computer", $"dc{id}.example.test",
            new() { ["infrastructure_role"] = "domain_controller", ["dc_patch"] = patch });
        var legacy = HealthEntity(4, "ad_computer", "dc4.example.test",
            new() { ["infrastructure_role"] = "domain_controller", ["services_state"] = "passed" });
        var rows = AdInfrastructure.Compose([Controller(1, new() { ["build"] = 99999, ["ubr"] = 1234 }),
            Controller(2, new() { ["build"] = 20348 }), Controller(3, null), legacy], new());
        Assert.Equal("—", Assert.Single(rows, r => r.Int("entity_id") == 1).Text("actual_text"));
        Assert.All(rows.Where(r => r.Int("entity_id") != 4), r => {
            Assert.Equal("not_evaluated", r.Text("qualification"));
            Assert.Null(r["finding"]);
            if (r.Int("entity_id") != 1) Assert.Null(r["actual_value"]);
        });
        Assert.Equal("dc.services", Assert.Single(rows, r => r.Int("entity_id") == 4).Text("control_id"));
    }

    [Fact]
    public void Dc_patch_observations_survive_both_bundle_validators_without_allowing_arbitrary_attributes()
    {
        using var stream = typeof(AdInventoryTests).Assembly.GetManifestResourceStream("Sli.Server.Tests.Ad.snapshot-reference.json")!;
        var bundle = JsonNode.Parse(stream)!["families"]!["ad_domain_health"]!.AsObject();
        bundle.Remove("bundle_sha256");
        bundle["sections"]![0]!["record_count"] = JsonNode.Parse("1");
        var patch = JsonNode.Parse("""
            {"build":20348,"ubr":0,"product_name":"Windows Server 2022","edition_id":"ServerStandard","last_install_utc":"2026-11-01T01:02:03.0000000Z"}
            """)!;
        bundle["records"] = new JsonArray(new JsonObject
        {
            ["section"] = "domain_health", ["record_type"] = "entity", ["record_key"] = "ad-infrastructure:ad_computer:dc.example.test",
            ["observed_at_utc"] = bundle["observed_at_utc"]!.DeepClone(),
            ["identity"] = new JsonObject { ["kind"] = "ad_computer", ["domain_sid"] = bundle["domain"]!["sid"]!.DeepClone(),
                ["object_guid"] = "00000000-0000-4000-8000-000000000065" },
            ["attributes"] = new JsonObject { ["infrastructure_role"] = "domain_controller", ["dc_patch"] = patch },
        });
        var published = Sli.Server.Agents.SnapshotPublication.AdContextBundle.Normalize(bundle);
        var restored = AdContextBundle.Normalize(published);
        Assert.True(JsonNode.DeepEquals(patch, restored["records"]![0]!["attributes"]!["dc_patch"]));
        patch["extra"] = "unexpected";
        Assert.Throws<Sli.Agent.Protocol.ProtocolException>(() => AdContextBundle.Normalize(bundle));
        Assert.Throws<Sli.Agent.Protocol.ProtocolException>(() => Sli.Server.Agents.SnapshotPublication.AdContextBundle.Normalize(bundle));
    }

    [Fact]
    public void Dc_update_table_requires_unique_versions_and_paired_kb_thresholds()
    {
        Assert.NotEmpty(DcPatchLevel.Shipped);
        var table = JsonNode.Parse("""
            {"version":1,"versions":[{"server":"2022","build":20348,"minimum_ubr":1000,"kb":"KB0000001","source":"https://support.microsoft.com/en-us/help/0000001"}]}
            """)!.AsObject();
        var versions = table["versions"]!.AsArray();
        versions.Add(versions[0]!.DeepClone());
        versions[1]!["build"] = 26100;
        Assert.Throws<InvalidDataException>(() => DcPatchLevel.Load(table));
        versions[1]!["server"] = "2025";
        versions[1]!["build"] = 20348;
        Assert.Throws<InvalidDataException>(() => DcPatchLevel.Load(table));
        versions.RemoveAt(1);
        versions[0]!["source"] = "https://support.microsoft.com/en-us/help/0000002";
        Assert.Throws<InvalidDataException>(() => DcPatchLevel.Load(table));
        versions[0]!["source"] = "https://support.microsoft.com/en-us/help/0000001";
        foreach (string? invalid in new[] { "KB123", "KB0000001/extra", "kb0000001", null })
        {
            versions[0]!["kb"] = invalid;
            Assert.Throws<InvalidDataException>(() => DcPatchLevel.Load(table));
        }
    }

    static JsonObject HealthEntity(int id, string kind, string name, JsonObject attributes) => new()
    {
        ["entity_id"] = id, ["entity_type"] = kind, ["domain_id"] = 1, ["domain_name"] = "example.test",
        ["display_name"] = name, ["observed_at_utc"] = "2026-11-29T06:06:00Z",
        ["source_section"] = kind == "ad_computer" ? "domain_health" : "domain_posture",
        ["record"] = new JsonObject { ["attributes"] = attributes }.ToJsonString(),
    };

    [Fact]
    public void Failed_replication_names_both_controllers_without_directory_paths()
    {
        var link = HealthEntity(1, "replication_link", "Replication link", new()
        {
            ["source_dc"] = "CN=NTDS Settings,CN=DC01,CN=Servers,DC=example,DC=test",
            ["destination_dc"] = "CN=NTDS Settings,CN=DC02,CN=Servers,DC=example,DC=test",
            ["last_replication_result"] = 1722,
        });
        var row = Assert.Single(AdInfrastructure.Compose([link], new()));
        foreach (string field in new[] { "finding", "action" })
        {
            Assert.Contains("DC01 → DC02", row.Text(field));
            Assert.DoesNotContain("CN=", row.Text(field));
        }
    }

    [Fact] public void Infrastructure_csv_omits_basis_and_preserves_values_and_escaping()
    {
        var rows=new JsonArray(new JsonObject {
            ["label"]="=1+1", ["entity_name"]="dc.example.test", ["entity_type"]="domain_controller",
            ["object_context"]=new JsonObject(), ["actual_value"]="passed", ["expected_condition"]="passed",
            ["qualification"]="passed", ["basis"]="removed basis", ["authority"]="collector_diagnostic",
            ["source_section"]="domain_health", ["observed_at_utc"]="2026-11-01T12:00:00Z"
        });
        var csv=AdInfrastructure.CsvControls(rows);
        Assert.DoesNotContain("Основание",csv);
        Assert.DoesNotContain("removed basis",csv);
        Assert.Equal("Параметр;Объект;Тип объекта;Контекст;Фактическое значение;Ожидаемое условие;Результат;Источник правила;Секция;Наблюдалось\r\n"
            + "'=1+1;dc.example.test;domain_controller;{};passed;passed;passed;collector_diagnostic;domain_health;2026-11-01T12:00:00Z\r\n",csv);
    }

    [Fact] public void Password_parameters_compare_collected_values_with_the_report_conditions()
    {
        var entity = new JsonObject {
            ["entity_id"] = 7L, ["entity_type"] = "password_policy", ["domain_name"] = "example.test",
            ["source_section"] = "domain_posture", ["observed_at_utc"] = "2026-11-22T01:45:00Z",
            ["record"] = """{"attributes":{"password_min_length":16,"lockout_threshold":0,"lockout_duration":"00:30:00","password_properties":4,"password_min_age":null}}"""
        };
        var rows = AdInfrastructure.Compose([entity], new());
        Assert.Equal("passed", rows.Single(row => AdJson.Text(row, "control_id") == "password.minimum_length")["qualification"]!.ToString());
        Assert.Equal("failed", rows.Single(row => AdJson.Text(row, "control_id") == "password.lockout_threshold")["qualification"]!.ToString());
        Assert.Equal("passed", rows.Single(row => AdJson.Text(row, "control_id") == "password.lockout_duration")["qualification"]!.ToString());
        Assert.Equal("failed", rows.Single(row => AdJson.Text(row, "control_id") == "password.properties")["qualification"]!.ToString());
        Assert.DoesNotContain(rows, row => AdJson.Text(row, "control_id") == "password.minimum_age" && AdJson.Text(row, "qualification") == "passed");
    }

    [Fact] public void Saved_password_limit_rechecks_the_same_observation()
    {
        var entity = new JsonObject {
            ["entity_id"] = 7L, ["entity_type"] = "password_policy", ["domain_name"] = "example.test",
            ["source_section"] = "domain_posture", ["observed_at_utc"] = "2026-11-22T01:45:00Z",
            ["record"] = """{"attributes":{"password_max_age":"90.00:00:00"}}"""
        };
        var before = Assert.Single(AdInfrastructure.Compose([entity], new(), 180));
        var after = Assert.Single(AdInfrastructure.Compose([entity], new(), 60));
        Assert.Equal("passed", before.Text("qualification"));
        Assert.Equal("failed", after.Text("qualification"));
        Assert.Contains("60", after.Text("expected_condition")!);
        Assert.Equal(before.Text("actual_value"), after.Text("actual_value"));
        Assert.Equal(before.Text("observed_at_utc"), after.Text("observed_at_utc"));
    }

    [Fact] public void Infrastructure_preserves_the_os_version_without_a_requirement()
    {
        var entity = new JsonObject {
            ["entity_id"] = 7L, ["entity_type"] = "ad_computer", ["display_name"] = "dc.example.test",
            ["source_section"] = "domain_health", ["observed_at_utc"] = "2026-11-22T01:45:00Z",
            ["record"] = """{"attributes":{"infrastructure_role":"domain_controller","operating_system":"Windows Server 2019 Standard","operating_system_version":"10.0 (17763)"}}"""
        };
        var rows = AdInfrastructure.Compose([entity], new());
        Assert.Equal("Windows Server 2019 Standard", AdJson.Text(Assert.Single(rows, r => AdJson.Text(r, "control_id") == "dc.operating_system"), "actual_value"));
        var version = Assert.Single(rows, r => AdJson.Text(r, "control_id") == "dc.operating_system_version");
        Assert.Equal("10.0 (17763)", AdJson.Text(version, "actual_value"));
        Assert.Equal("policy_not_defined", AdJson.Text(version, "qualification"));
    }
    [Fact]
    public void Infrastructure_qualifies_dc_diagnostics_and_names_the_observed_sources()
    {
        JsonObject Entity(long id, string type, string section, string attributes) => new()
        {
            ["entity_id"] = id, ["entity_type"] = type, ["source_section"] = section,
            ["domain_name"] = "example.test", ["display_name"] = "dc.example.test",
            ["observed_at_utc"] = "2026-11-29T06:06:00Z", ["record"] = "{\"attributes\":" + attributes + "}"
        };
        var entities = new[]
        {
            Entity(1, "domain", "domain_posture", """
                {"ldap_policy_dc":"dc.example.test","ldap_signing_requirement":"require_signing","ldap_channel_binding_requirement":"never"}
                """),
            Entity(2, "ad_computer", "domain_health", """
                {"infrastructure_role":"domain_controller","dc_diagnostic_source":"windows_dc","advertising_state":"passed",
                 "connectivity_state":"passed","services_state":"failed","sysvol_state":"passed","netlogon_state":"failed",
                 "dns_state":null,"replication_state":"single_controller"}
                """),
            Entity(3, "replication_link", "domain_health", """
                {"source_dc":"dc2.example.test","destination_dc":"dc.example.test","naming_context":"DC=example,DC=test",
                 "replication_state":"failed","last_replication_result":1722,"consecutive_failure_count":1}
                """),
        };
        var report = new JsonObject { ["report_key"] = "ad.infrastructure", ["items"] = new JsonArray(AdInfrastructure.Compose(entities, new()).ToArray()) };
        var rows = Sli.Server.Reporting.V2.ReportPresentation.Apply(report, false)["items"]!.AsArray();
        JsonNode Check(string id, string outcome, string? source)
        {
            var row = Assert.Single(rows, row => row?["control_id"]?.ToString() == id)!;
            Assert.Equal(outcome, row["qualification"]?.ToString());
            Assert.Equal(source, row["fact_source"]?.ToString());
            Assert.False(string.IsNullOrWhiteSpace(row["expected_condition"]?.ToString()));
            return row;
        }
        Check("domain.ldap_signing", "passed", "Реестр Windows");
        Check("domain.ldap_channel_binding", "failed", "Реестр Windows");
        Check("dc.advertising", "passed", "Netlogon");
        Check("dc.connectivity", "passed", "LDAP RootDSE");
        Check("dc.services", "failed", "Службы Windows");
        Check("dc.sysvol", "passed", "Общие ресурсы SMB и состояние SYSVOL");
        Check("dc.netlogon", "failed", "Общие ресурсы SMB");
        Assert.Null(Check("dc.dns", "not_evaluated", null)["actual_value"]);
        Assert.Equal("Один контроллер — репликации нет", Check("dc.replication", "passed", "Метаданные соседей репликации")["actual_text"]?.ToString());
        Assert.Equal(1722, Check("replication.result_code", "failed", "Метаданные соседей репликации")["actual_value"]!.GetValue<int>());
    }

    [Fact]
    public void Infrastructure_prefers_the_observed_controller_check_over_the_ntds_alias()
    {
        JsonObject Record(long id, string kind, string name, string attributes) => new()
        {
            ["entity_id"] = id, ["domain_id"] = 2, ["entity_type"] = kind, ["display_name"] = name,
            ["source_section"] = "domain_health", ["observed_at_utc"] = "2026-11-29T06:06:00Z",
            ["record"] = "{\"attributes\":" + attributes + "}"
        };
        var rows = AdInfrastructure.Compose([
            Record(1, "ad_computer", "DC-01", """
                {"infrastructure_role":"domain_controller","dns_host_name":"dc-01.example.test","netlogon_state":"passed"}
                """),
            Record(2, "domain_controller", "NTDS Settings", """
                {"distinguished_name":"CN=NTDS Settings,CN=DC-01,CN=Servers,CN=Main Site,CN=Sites,DC=example,DC=test",
                 "netlogon_state":"not_collected","sysvol_state":"not_collected"}
                """),
        ], new());
        var netlogon = Assert.Single(rows, row => AdJson.Text(row, "control_id") == "dc.netlogon");
        Assert.Equal("passed", AdJson.Text(netlogon, "qualification"));
        var sysvol = Assert.Single(rows, row => AdJson.Text(row, "control_id") == "dc.sysvol");
        Assert.Equal("DC-01", AdJson.Text(sysvol, "entity_name"));
        Assert.Equal(1, AdJson.Int(sysvol, "entity_id"));
        Assert.Equal("not_evaluated", AdJson.Text(sysvol, "qualification"));
    }

    [Fact]
    public void Infrastructure_distinguishes_replication_zero_and_missing_observations_from_unset_quota()
    {
        JsonObject Record(long id, string type, string attributes) => new()
        {
            ["entity_id"] = id, ["entity_type"] = type, ["source_section"] = "domain_health",
            ["domain_name"] = "example.test", ["observed_at_utc"] = "2026-11-29T06:06:00Z",
            ["record"] = "{\"attributes\":" + attributes + "}"
        };
        var rows = AdInfrastructure.Compose([
            Record(1, "replication_link", """{"last_replication_result":null,"consecutive_failure_count":0}"""),
            Record(2, "domain", """{"ldap_signing_requirement":"not_collected","machine_account_quota":10}"""),
        ], new());
        JsonObject ByControl(string id) => Assert.Single(rows, row => AdJson.Text(row, "control_id") == id);
        Assert.Equal("not_evaluated", AdJson.Text(ByControl("replication.result_code"), "qualification"));
        Assert.Equal("passed", AdJson.Text(ByControl("replication.consecutive_failures"), "qualification"));
        Assert.Equal("not_evaluated", AdJson.Text(ByControl("domain.ldap_signing"), "qualification"));
        var quota = ByControl("domain.machine_account_quota");
        Assert.Equal(10, quota["actual_value"]!.GetValue<int>());
        Assert.Equal("policy_not_defined", AdJson.Text(quota, "qualification"));
        var csv = AdInfrastructure.CsvControls(new JsonArray(quota.DeepClone()));
        Assert.Contains("10;", csv);
        Assert.Contains("policy_not_defined", csv);
    }

    [Fact] public void Cursor_interoperates_with_python_and_rejects_another_domain_or_filter()
    {
        using var stream=typeof(AdInventoryTests).Assembly.GetManifestResourceStream("Sli.Server.Tests.Ad.control-reference.json")!;
        var reference=JsonNode.Parse(stream)!;var context=reference["cursor_context"]!.AsObject();string token=reference["cursor"]!.ToString();
        Assert.True(JsonNode.DeepEquals(reference["cursor_position"],AdCursors.Read(token,context)));
        // JSON property order in the envelope is immaterial to the shared decoder.
        Assert.True(JsonNode.DeepEquals(reference["cursor_position"],AdCursors.Read(AdCursors.Encode(context,reference["cursor_position"]!.AsObject()),context)));
        context["domain"]=8;Assert.Throws<AdInputException>(()=>AdCursors.Read(token,context));context["domain"]=7;context["q"]="другой";Assert.Throws<AdInputException>(()=>AdCursors.Read(token,context));
    }
    [Fact] public void User_checks_preserve_three_valued_results()
    {
        using var stream=typeof(AdInventoryTests).Assembly.GetManifestResourceStream("Sli.Server.Tests.Ad.control-reference.json")!;
        foreach(var vector in JsonNode.Parse(stream)!["checks"]!.AsArray())
        {
            var actual=System.Text.Json.JsonSerializer.SerializeToNode(AdReviewChecks.Evaluate(true,(JsonObject)vector!["user"]!.DeepClone(),DateTimeOffset.Parse(vector["at"]!.ToString()),vector["previous"]!.AsObject(),true));
            foreach (var (key, expected) in vector["result"]!.AsObject())
                Assert.True(JsonNode.DeepEquals(expected, actual![key]), Difference(expected, actual[key], key));
        }
    }
    [Fact] public void Result_states_and_source_failure_details_match_python()
    {
        using var stream=typeof(AdInventoryTests).Assembly.GetManifestResourceStream("Sli.Server.Tests.Ad.control-reference.json")!;
        foreach(var vector in JsonNode.Parse(stream)!["results"]!.AsArray())
        {
            var actual=AdV2Store.Result("ad.users.v2","ok",coverage:(JsonObject)vector!["coverage"]!.DeepClone());AdV2Result.Finish(actual);
            Assert.True(JsonNode.DeepEquals(vector["result"],actual),Difference(vector["result"],actual));
        }
    }
    [Fact] public void Spn_collisions_are_comparable_only_inside_the_same_domain_and_collection()
    {
        using var stream=typeof(AdInventoryTests).Assembly.GetManifestResourceStream("Sli.Server.Tests.Ad.control-reference.json")!;var reference=JsonNode.Parse(stream)!;
        var inputs=reference["spn_inputs"]!.AsArray().OfType<JsonObject>().ToArray();var now=DateTimeOffset.Parse("2026-11-01T12:00:00Z");
        var actual=System.Text.Json.JsonSerializer.SerializeToNode(AdInfrastructureExtras.SpnRows(inputs,new(),now,out int identity,out int spn,out bool truncated));
        Assert.True(JsonNode.DeepEquals(reference["spn_result"]!["items"],actual),Difference(reference["spn_result"]!["items"],actual));Assert.Equal(0,identity);Assert.Equal(0,spn);Assert.False(truncated);
        inputs[1]["domain_id"]=8;Assert.Empty(AdInfrastructureExtras.SpnRows(inputs,new(),now,out _,out _,out _));inputs[1]["domain_id"]=7;inputs[1]["run_id"]="00000000-0000-0000-0000-000000000002";Assert.Empty(AdInfrastructureExtras.SpnRows(inputs,new(),now,out _,out _,out _));
    }
    [Fact] public void Csv_preserves_lists_state_labels_and_neutralizes_formulas()
    {
        var columns=JsonNode.Parse("[{\"key\":\"name\",\"label\":\"Имя\"},{\"key\":\"groups\",\"label\":\"Группы\"},{\"key\":\"state\",\"label\":\"Состояние\",\"labels\":{\"unknown\":\"Нет данных\"}}]")!.AsArray();
        var rows=JsonNode.Parse("[{\"name\":\"=1+1\",\"groups\":[\"one\",\"two\"],\"state\":\"unknown\"}]")!.AsArray();Assert.Equal("Имя,Группы,Состояние\r\n'=1+1,\"one, two\",Нет данных\r\n",AdV2Endpoints.Csv(columns,rows));
    }
    [Theory][InlineData("0")][InlineData("01")][InlineData("+1")][InlineData(" 1")][InlineData("9223372036854775808")]
    public void Domain_parser_rejects_noncanonical_ids(string value)
    {
        var context=new Microsoft.AspNetCore.Http.DefaultHttpContext();context.Request.QueryString=new("?domain_id="+Uri.EscapeDataString(value));
        Assert.Equal("domain_scope_invalid",Assert.Throws<AdInputException>(()=>AdV2Endpoints.Parse(context.Request,"ad.users.v2","view",[1])).Message);
    }
}
