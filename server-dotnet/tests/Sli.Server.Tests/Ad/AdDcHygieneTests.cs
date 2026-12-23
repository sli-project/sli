using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Sli.Server.Ad;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using ReportPresentation = Sli.Server.Reporting.V2.ReportPresentation;
using Xunit;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Tests.Ad;

public sealed class AdDcHygieneTests
{
    private const string At = "2026-12-19T00:00:00Z";

    [Theory]
    [InlineData(181, "failed")]
    [InlineData(182, "failed")]
    [InlineData(185, "failed")]
    [InlineData(211, "failed")]
    [InlineData(180, "passed")]
    [InlineData(1, "passed")]
    [InlineData(-1, "not_evaluated")]
    [InlineData(null, "not_evaluated")]
    public void Password_age_is_measured_at_the_snapshot(int? days, string result)
    {
        var age = AdDcHygiene.PasswordDays(Obj(new { observed = At,
            changed = days is int n ? Iso(DateTimeOffset.Parse(At).AddDays(-n)) : null }));
        var domain = Obj(new { domain_id = 1, entity_id = 10, domain_name = "example.test", display_name = "example.test",
            entity_type = "domain", source_section = "domain_posture", krbtgt_password_days_at = At,
            record = Obj(new { attributes = new { krbtgt_password_days = age } }).ToJsonString() });
        var row = Assert.Single(AdInfrastructure.Compose([domain], new()));
        Assert.Equal(result, row.Text("qualification"));
        Assert.Contains("180", row.Text("expected_condition"));
        if (result == "not_evaluated") Assert.Null(row["actual_value"]);
        if (days == 1) Assert.Equal("1 день", row.Text("actual_text"));
        if (result != "failed") return;
        Assert.Equal(days.ToString(), row.Text("actual_value"));
        string unit = days switch { 181 => "день", 182 => "дня", _ => "дней" };
        AssertTitles(row, $"The krbtgt password has not changed for {days} days", $"Пароль krbtgt не менялся {days} {unit}");
    }

    [Fact]
    public void Service_state_is_per_controller_and_start_mode_alone_is_unknown()
    {
        JsonObject Controller(int id) => Obj(new { domain_id = 1, entity_id = id, domain_name = "example.test",
            entity_type = "ad_computer", source_section = "domain_health", display_name = "dc" + id,
            record = Obj(new { attributes = new { infrastructure_role = "domain_controller",
                dns_host_name = $"dc{id}.example.test" } }).ToJsonString() });
        var rows = new[] { Controller(1), Controller(2), Controller(3), Controller(4) };
        AdDcHygiene.AddServices(rows, [
            Obj(new { domain_id = 1, controller = "DC1", observed = At, event_id = 7036, state = "running" }),
            Obj(new { domain_id = 1, controller = "dc2.example.test", observed = At, event_id = 7036, state = "остановлена" }),
            Obj(new { domain_id = 1, controller = "dc3", observed = At, event_id = 7040, state = "auto start" }),
            Obj(new { domain_id = 2, controller = "dc4", observed = At, event_id = 7036, state = "running" })
        ]);
        var controls = AdInfrastructure.Compose(rows, new()).ToDictionary(row => row.Int("entity_id"));
        Assert.Equal("failed", controls[1].Text("qualification"));
        Assert.Equal(At, controls[1].Text("observed_at_utc"));
        AssertTitles(controls[1], "Print Spooler is running on a domain controller", "Диспетчер печати запущен на контроллере домена");
        Assert.Equal("passed", controls[2].Text("qualification"));
        Assert.Equal("not_evaluated", controls[3].Text("qualification"));
        Assert.Equal("not_evaluated", controls[4].Text("qualification"));
    }

    [Fact]
    public async Task Snapshot_and_authorized_service_transitions_feed_the_controls()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            insert into storage_v2_entity_type(value) values('ad_user') on conflict do nothing;
            insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
                select id,'krbtgt','krbtgt',1,sha256('ticket'::bytea) from storage_v2_entity_type where value='ad_user';
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
                values(md5('hygiene')::uuid,'synthetic','1',1,'full',now(),sha256('run'::bytea),'completed');
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,content_sha256,attributes_json,source_run_id)
                select id,'directory_accounts',now(),now(),sha256(natural_key::bytea),
                    jsonb_build_object('identity',jsonb_build_object('kind','ad_user','object_sid','S-1-5-21-100000001-200000002-300000003-502'),
                        'attributes',jsonb_build_object('sam_account_name','krbtgt','password_last_set_utc',now()-interval '185 days')),
                    md5('hygiene')::uuid from entities_v2 where natural_key='krbtgt';
            """, ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(db, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "System", ct, "Security", completePolicy: true);
        var at = DateTimeOffset.UtcNow.AddMinutes(-1);
        async Task Transition(int seq, string service, string state)
        {
            var batch = await ShortEventAdmissionPostgresTests.SeedAsync(db, ct, eventChannel: "System",
                eventKinds: [7036], registered: dc, occurredAt: at.AddSeconds(seq), packetId: Guid.NewGuid(),
                sequence: seq, firstRecordId: seq, nativeFields: new Dictionary<string,string> { ["param1"] = service, ["param2"] = state });
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, batch, ct);
        }
        async Task<Dictionary<string,JsonObject>> Read(bool events)
        {
            List<JsonObject> rows = [
                Obj(new { domain_id = 1, entity_id = 1, entity_type = "domain", record = """{"attributes":{}}""" }),
                Obj(new { domain_id = 1, domain_name = "example.test", entity_id = 2, display_name = "DC",
                    entity_type = "ad_computer", source_section = "domain_health",
                    record = """{"attributes":{"infrastructure_role":"domain_controller","dns_host_name":"dc.example.test"}}""" })
            ];
            var request = new AdV2Request("ad.infrastructure", "view", null, [1], new(), "controls", null, false, 100, null, "UTC")
                { Access = AdLdapAuditTests.Access(dc.Item3, true, true, "System", events) };
            await AdDcHygiene.AddAsync(db, rows, request, new ConfigurationBuilder().Build(), ct);
            var history = new Dictionary<(long, string, string), JsonObject>();
            if (rows[1]["previous_spooler"] is JsonObject previous)
                history[(2, "domain_health", "spooler_state")] = previous;
            return AdInfrastructure.Compose(rows, new(), history: history).ToDictionary(r => r.Text("control_id")!);
        }
        await Transition(1, "Print Spooler", "running");
        await Transition(2, "Other", "stopped");
        var controls = await Read(true);
        Assert.Equal("185", controls["domain.krbtgt"].Text("actual_value"));
        Assert.Equal("failed", controls["dc.spooler"].Text("qualification"));
        Assert.DoesNotContain("dc.spooler", (await Read(false)).Keys);
        await Transition(3, "Spooler", "stopped");
        Assert.Equal("passed", (await Read(true))["dc.spooler"].Text("qualification"));
        await Transition(4, "Spooler", "unknown");
        var missing = (await Read(true))["dc.spooler"];
        Assert.Equal("not_evaluated", missing.Text("qualification"));
        Assert.Equal("stopped", missing.Text("actual_value"));
        Assert.Equal(at.AddSeconds(3).ToUnixTimeMilliseconds(), missing.Time("previous_at_utc").ToUnixTimeMilliseconds());
        Assert.DoesNotContain("dc.spooler", (await Read(false)).Keys);
    }

    private static void AssertTitles(JsonObject row, string en, string ru)
    {
        var message = row["presentation_messages"]!["finding"]!;
        Assert.Equal(ru, row.Text("finding"));
        Assert.Equal(en, ReportPresentation.Message(message.Text("code")!, true, message["params"]!.AsObject()).Text("text"));
    }
}
