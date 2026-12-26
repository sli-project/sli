using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Agents.Control;
using Sli.Server.Auth;
using Sli.Server.Auth.Lifecycle;
using Sli.Server.Hosting;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Reporting;
using Sli.Server.Workstations;
using Xunit;
using static System.Net.HttpStatusCode;

namespace Sli.Server.Tests.Workstations;

public sealed class WorkstationSoftwareCategoriesPostgresTests
{
    private const string Root = "/api/v2/reports/workstations.overview";
    private const string Categories = Root + "/unwanted-software/categories";
    private const string Exceptions = Root + "/unwanted-software/exceptions";
    private const string Ai = Categories + "/ai/card";
    private const string Profile = Categories + "/unsigned_user/card";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Connections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }

    private static AccessFacts Admin(params long[] domains) => WorkstationWorkspaceTests.AuthorizedFacts(
        domains.Length == 0 ? """{"kind":"all"}""" : JsonSerializer.Serialize(new { kind = "domain", ids = domains }))
        with { Role = "admin" };

    private static Task<ReportFixture.Host> Host(SqlPostgresFixture fixture, AccessFacts? facts = null) =>
        ReportFixture.Start(facts ?? Admin(), workstationRoutes: true, connections: new Connections(fixture));

    private static async Task<JsonObject> Send(HttpClient client, HttpMethod method, string path,
        HttpStatusCode expected, object? payload = null, string? error = null)
    {
        using var request = new HttpRequestMessage(method, path);
        if (payload is not null)
            request.Content = new StringContent(payload as string ?? JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
        using var response = await client.SendAsync(request, Ct);
        var result = await ReportFixture.Body(response);
        Assert.Equal(expected, response.StatusCode);
        if (error is not null) Assert.Equal(error, result.Text("error"));
        if (error == "upgrade_in_progress")
        {
            Assert.Equal(TimeSpan.FromSeconds(30), response.Headers.RetryAfter?.Delta);
            Assert.True(response.Headers.CacheControl?.NoStore);
            Assert.Single(result);
        }
        if (!response.IsSuccessStatusCode)
        {
            Assert.False(result.ContainsKey("version"));
            Assert.False(result.ContainsKey("state_tag"));
            Assert.False(result.ContainsKey("expected_state_tag"));
            Assert.False(result.ContainsKey("items"));
        }
        return result;
    }

    private static async Task<JsonObject> Card(HttpClient client, string category = "ai") =>
        Assert.Single((await Send(client, HttpMethod.Get, Categories, OK))["items"]!.AsArray().OfType<JsonObject>(),
            item => item.Text("category_id") == category);

    private static async Task<JsonArray> Report(HttpClient client)
    {
        var categories = (await Send(client, HttpMethod.Get, Root + "/controls", OK))["unwanted_categories"]!.AsArray();
        Assert.All(categories.OfType<JsonObject>(), row =>
        {
            Assert.False(row.ContainsKey("version"));
            Assert.False(row.ContainsKey("state_tag"));
        });
        return categories;
    }

    private static string Tag(JsonObject snapshot)
    {
        string tag = snapshot["state_tag"]!.GetValue<string>();
        Assert.Matches("^[0-9A-F]{64}$", tag);
        return tag;
    }

    // A draft always uses the caller's snapshot. Never fetch newer metadata here.
    private static JsonObject Draft(JsonObject snapshot, object edits)
    {
        var payload = JsonSerializer.SerializeToNode(edits)!.AsObject();
        payload.Add("expected_version", snapshot.Number("version"));
        payload.Add("expected_state_tag", Tag(snapshot));
        return payload;
    }

    private static object Create(string name, params string[] patterns) => new { name, severity = "high", enabled = true, patterns };
    private static object ExceptionFor(Guid station, string pattern = "Cursor") =>
        new { station_key = station.ToString("D").ToUpperInvariant(), pattern, reason = "Approved" };

    private static async Task<(Guid Id, long Server, Guid Source)> Station(NpgsqlConnection db, long domain, string host, string key)
    {
        var id = Guid.NewGuid();
        var source = Guid.NewGuid();
        long server = (long)(await Ws.Scalar(db, """
            insert into servers(domain_id,hostname,fqdn,role) values(@p0,@p1,@p1,'workstation') returning id
            """, Ct, domain, host))!;
        var policy = AgentModuleAssignmentRules.NormalizeWorkstation(new JsonObject { ["policy_revision"] = "1" }, true);
        await Ws.Exec(db, """
            update plugin_installations_v1 set desired_activation='enabled_manual', component_runtime='running'
                where plugin_id='sli.workstations';
            insert into sli_agents(id,host_id,key_fingerprint,registration_host_name,machine_role,status,
                policy_revision,applied_policy_revision,applied_collection_state,assigned_modules,last_seen,rights_probe)
            values (@p0,@p1,repeat(@p2,64),@p3,'workstation','active',1,1,'active',
                jsonb_build_array(jsonb_build_object('module_id','sli.workstations','enabled',true,'config',@p4)),
                now(),'{"windows_product_type":"WinNT","workstation_audit_client_v1":true}');
            select set_workstation_journal_grant412(@p0,true)
            """, Ct, id, source, key, host, policy);
        return (id, server, source);
    }

    private static async Task<long> Domain(NpgsqlConnection db) =>
        (long)(await Ws.Scalar(db, "select id from domains where fqdn='example.test'", Ct))!;

    [Fact]
    public async Task Scoped_admins_cannot_infer_other_station_edits_even_with_all_current_domains_or_an_archived_domain()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        await using var db = await fixture.Pg.OpenAsync(Ct);
        long a = await Domain(db);
        long b = (long)(await Ws.Scalar(db, """
            insert into domains(forest_id,fqdn) select forest_id,'other.example.test' from domains where id=@p0 returning id
            """, Ct, a))!;
        var visible = await Station(db, a, "first.example.test", "a");
        var hidden = await Station(db, b, "second.other.example.test", "b");
        await using var onlyA = await Host(fixture, Admin(a));
        await using var onlyB = await Host(fixture, Admin(b));
        await using var scopedBoth = await Host(fixture, Admin(a, b));
        await using var all = await Host(fixture);
        await using var denied = await Host(fixture, WorkstationWorkspaceTests.AuthorizedFacts(
            deniedAgent: hidden.Id.ToString("D")) with { Role = "admin" });

        static async Task Denied(HttpClient client)
        {
            await Send(client, HttpMethod.Get, Categories, Forbidden);
            await Send(client, HttpMethod.Post, Categories, Forbidden, Create("denied", "app"));
            await Send(client, HttpMethod.Put, Categories + "/ai", Forbidden, new { enabled = false });
            foreach (long version in new[] { 1L, 2L, 3L, 99L })
                await Send(client, HttpMethod.Put, Ai, Forbidden, new { expected_version = version, enabled = false },
                    "insufficient_permissions");
        }
        await Denied(onlyA.Client);
        await Denied(onlyB.Client);
        await Denied(scopedBoth.Client);
        await Denied(denied.Client);
        var prior = await Card(all.Client);
        Assert.Equal(1L, prior.Number("version"));
        var baseline = await Report(onlyA.Client);
        var aStation = Assert.Single((await Send(onlyA.Client, HttpMethod.Get, Root + "/controls", OK))["fleet_posture"]!.AsArray());
        Assert.Equal(visible.Server, aStation.Number("server_id"));
        object scopedAdd = new { category_id = "ai", station_key = hidden.Id, pattern = "Cursor", reason = "Approved" };
        await Send(onlyA.Client, HttpMethod.Post, Exceptions, NotFound, scopedAdd, "workstation_not_found");
        var added = await Send(onlyB.Client, HttpMethod.Post, Exceptions, Created, scopedAdd);
        string route = Exceptions + "/" + added.Text("exception_id");
        await Send(onlyA.Client, HttpMethod.Delete, route, NotFound, error: "unwanted_exception_not_found");
        await Denied(onlyA.Client);
        Assert.True(JsonNode.DeepEquals(baseline, await Report(onlyA.Client)));
        var current = await Card(all.Client);
        Assert.Equal(2L, current.Number("version"));
        var ex = Assert.Single(current["exceptions"]!.AsArray());
        Assert.Equal(added.Text("exception_id"), ex.Text("exception_id"));
        Assert.Equal(hidden.Id.ToString("D"), ex.Text("station_key"));
        Assert.Equal("Approved", ex.Text("reason"));
        await Send(all.Client, HttpMethod.Put, Ai, Conflict,
            Draft(prior, new { name = "stale", exceptions_remove = new[] { ex.Text("exception_id") } }), "category_changed");
        Assert.True(JsonNode.DeepEquals(current, await Card(all.Client)));
        await Send(onlyB.Client, HttpMethod.Delete, route, OK);
        Assert.True(JsonNode.DeepEquals(baseline, await Report(onlyA.Client)));

        var afterDelete = await Card(all.Client);
        Assert.Equal(3L, afterDelete.Number("version"));
        var card = await Send(all.Client, HttpMethod.Put, Ai, OK, Draft(afterDelete, new
        {
            enabled = true, patterns = prior["patterns"], exceptions_add = new[] { ExceptionFor(hidden.Id) }
        }));
        Assert.Equal(4L, card.Number("version"));
        var item = Assert.Single(card["exceptions"]!.AsArray());
        Assert.Equal(hidden.Id.ToString("D"), item.Text("station_key"));
        Assert.True(JsonNode.DeepEquals(baseline, await Report(onlyA.Client)));
        var removed = await Send(all.Client, HttpMethod.Put, Ai, OK,
            Draft(card, new { exceptions_remove = new[] { item.Text("exception_id") } }));
        Assert.Equal(5L, removed.Number("version"));
        Assert.True(JsonNode.DeepEquals(baseline, await Report(onlyA.Client)));
        Assert.Empty(removed["exceptions"]!.AsArray());

        foreach (bool archived in new[] { true, false })
        {
            await Ws.Exec(db, "update domains set is_archived=@p1 where id=@p0", Ct, b, archived);
            await Denied(onlyA.Client);
            await Denied(scopedBoth.Client);
            await Denied(denied.Client);
            Assert.Equal(5L, (await Card(all.Client)).Number("version"));
        }
        Assert.Equal(true, await Ws.Scalar(db, """
            select count(distinct action)=3 and bool_and(not (details_json ? 'version'))
            from access_audit_v4 where action in ('workstation_unwanted_exception_created',
                'workstation_unwanted_exception_deleted','workstation_unwanted_category_updated')
            """, Ct));
        await fixture.AssertNoSqlErrorsAsync(Ct);
    }

    [Fact]
    public async Task Creation_edit_reset_and_legacy_put_preserve_contracts_and_check_both_labels()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        await using var db = await fixture.Pg.OpenAsync(Ct);
        var station = await Station(db, await Domain(db), "first.example.test", "a");
        await using var host = await Host(fixture);
        var client = host.Client;
        var initial = await Card(client);
        var original = initial["original"]!;
        string ru = original.Text("name_ru")!, en = original.Text("name_en")!;
        object pair = new { ru, en };
        Assert.True(initial["built_in"]!.GetValue<bool>());
        Assert.False(initial["modified"]!.GetValue<bool>());
        foreach (var name in new[] { ru.ToUpperInvariant(), en.ToUpperInvariant() })
            await Send(client, HttpMethod.Post, Categories, Conflict, Create(name, "other"), "category_name_taken");

        var edited = await Send(client, HttpMethod.Put, Ai, OK, Draft(initial, new
        {
            name = "  Personal  ", severity = "low", enabled = false,
            patterns = Array.Empty<string>(), exceptions_add = new[] { ExceptionFor(station.Id) }
        }));
        Assert.Equal(("Personal", "Personal", "low", 2L),
            (edited.Text("name_ru"), edited.Text("name_en"), edited.Text("severity"), edited.Number("version")));
        Assert.True(edited["modified"]!.GetValue<bool>());
        Assert.Empty(edited["patterns"]!.AsArray());
        var cross = (await Card(client, "rmm"))["original"]!;
        foreach (object invalid in new object[] { new { ru }, new { ru, en = "substitute" },
            new { ru = cross.Text("name_ru"), en = cross.Text("name_en") }, new { ru = " " + ru, en } })
        {
            var error = await Send(client, HttpMethod.Put, Ai, BadRequest, Draft(edited, new { name = invalid }));
            Assert.Equal("name", error.Text("field"));
        }

        var custom = await Send(client, HttpMethod.Post, Categories, Created, Create(en.ToLowerInvariant(), "first", "second"));
        Assert.False(custom["built_in"]!.GetValue<bool>());
        Assert.Null(custom["original"]);
        Assert.Equal(1L, custom.Number("version"));
        string path = Categories + "/" + custom.Text("category_id") + "/card";
        await Send(client, HttpMethod.Put, path, BadRequest, Draft(custom, new { name = pair }));
        await Send(client, HttpMethod.Put, path, BadRequest, Draft(custom, new { severity = "automatic" }));
        var reset = Draft(edited, new { name = pair, severity = original.Text("severity"), patterns = original["patterns"] });
        await Send(client, HttpMethod.Put, Ai, Conflict, reset, "category_name_taken");
        Assert.True(JsonNode.DeepEquals(edited, await Card(client)));
        var renamed = await Send(client, HttpMethod.Put, path, OK, Draft(custom, new { name = ru.ToUpperInvariant() }));
        await Send(client, HttpMethod.Put, Ai, Conflict, reset, "category_name_taken");
        await Send(client, HttpMethod.Put, path, OK, Draft(renamed, new { name = "Other" }));
        var restored = await Send(client, HttpMethod.Put, Ai, OK, reset);
        Assert.Equal((ru, en, "high", 3L),
            (restored.Text("name_ru"), restored.Text("name_en"), restored.Text("severity"), restored.Number("version")));
        Assert.False(restored["enabled"]!.GetValue<bool>());
        Assert.False(restored["modified"]!.GetValue<bool>());
        Assert.True(restored["severity_chosen"]!.GetValue<bool>());
        Assert.True(JsonNode.DeepEquals(edited["exceptions"], restored["exceptions"]));
        Assert.True(JsonNode.DeepEquals(original["patterns"], restored["patterns"]));
        await Send(client, HttpMethod.Put, Ai, BadRequest, Draft(restored, new { severity = "automatic" }));
        var legacy = await Send(client, HttpMethod.Put, Categories + "/ai", OK, new { patterns = new[] { "X", " x ", "Y" } });
        Assert.Equal(2, legacy["patterns"]!.AsArray().Count);
        Assert.False(legacy.ContainsKey("version"));
        Assert.False(legacy.ContainsKey("state_tag"));
        Assert.Equal((ru, en, "forbidden"), (legacy.Text("display_name_ru"), legacy.Text("display_name_en"), legacy.Text("action_mode")));
        Assert.Equal(4L, (await Card(client)).Number("version"));
        Assert.Equal(true, await Ws.Scalar(db, """
            select exists(select from access_audit_v4 where action='workstation_unwanted_category_updated' and target_key='ai'
                and details_json#>>'{previous,display_name_ru}'=@p0 and details_json#>>'{current,display_name_ru}'='Personal'
                and details_json->>'pattern_count'='0')
                and exists(select from access_audit_v4 where action='workstation_unwanted_exception_created'
                    and details_json->>'station_key'=@p1)
                and exists(select from access_audit_v4 where action='workstation_unwanted_category_created' and target_key=@p2)
            """, Ct, ru, station.Id.ToString("D"), custom.Text("category_id")));
        Assert.Equal(true, await Ws.Scalar(db, """
            select bool_and(not (details_json ? 'version') and position('state_tag' in details_json::text)=0)
            from access_audit_v4 where action like 'workstation_unwanted_%'
            """, Ct));
        await Ws.Exec(db, """
            delete from workstation_unwanted_software_categories625 where category_id='cloud';
            update workstation_software_originals761 set deleted_at=now() where category_id='cloud'
            """, Ct);
        var editor = await Send(client, HttpMethod.Get, Categories, OK);
        Assert.Equal(custom.Text("category_id"), editor["items"]!.AsArray().Last().Text("category_id"));
        Assert.Equal("cloud", Assert.Single(editor["deleted"]!.AsArray()).Text("category_id"));
        await fixture.AssertNoSqlErrorsAsync(Ct);
    }

    [Fact]
    public async Task Only_editor_writes_include_a_field_for_an_invalid_json_body()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        await using var host = await Host(fixture);
        var client = host.Client;
        string legacy = Categories + "/ai";
        var before = await Send(client, HttpMethod.Get, Categories, OK);
        foreach (var (payload, code) in new[] { ("[]", "json_object_required"), ("{", "invalid_json") })
        {
            foreach (var (method, path) in new[] { (HttpMethod.Post, Categories), (HttpMethod.Put, Ai) })
            {
                var result = await Send(client, method, path, BadRequest, payload, code);
                Assert.Equal("body", result.Text("field"));
            }
            Assert.Single(await Send(client, HttpMethod.Put, legacy, BadRequest, payload, code));
            Assert.Single(await Send(client, HttpMethod.Post, Exceptions, BadRequest, payload, code));
        }
        Assert.Single(await Send(client, HttpMethod.Put, legacy, BadRequest,
            new { severity = "unknown" }, "unwanted_category_update_invalid"));
        Assert.Single(await Send(client, HttpMethod.Post, Exceptions, BadRequest,
            new { station_key = "missing" }, "unwanted_exception_invalid"));
        Assert.True(JsonNode.DeepEquals(before, await Send(client, HttpMethod.Get, Categories, OK)));
        await fixture.AssertNoSqlErrorsAsync(Ct);
    }

    [Fact]
    public async Task Validation_and_concurrent_name_revision_and_capacity_conflicts_are_atomic()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        await using var db = await fixture.Pg.OpenAsync(Ct);
        await using var host = await Host(fixture);
        var client = host.Client;
        string limit = new('x', 80);
        string[] patterns = Enumerable.Range(0, 64).Select(i => i.ToString("D3") + new string('p', 253)).ToArray();
        foreach (var (payload, field) in new (object, string)[]
        {
            (Create("  ", "A"), "name"), (Create("\tlabel", "A"), "name"), (Create(limit + "x", "A"), "name"),
            (Create("x"), "patterns"), (Create("x", "A", " a "), "patterns"), (Create("x", "a\n"), "patterns"),
            (Create("x", new string('p', 257)), "patterns"), (Create("x", [.. patterns, "extra"]), "patterns"),
            ("""{"name":"X","name":"Y","enabled":true,"severity":"high","patterns":["A"]}""", "name"),
            (new { name = "x", enabled = "true", severity = "high", patterns = new[] { "A" } }, "enabled"),
            (new { name = "x", enabled = true, severity = "automatic", patterns = new[] { "A" } }, "severity")
        })
            Assert.Equal(field, (await Send(client, HttpMethod.Post, Categories, BadRequest, payload)).Text("field"));
        var initial = await Card(client);
        string tag = Tag(initial);
        foreach (object invalid in new object[] { new { expected_state_tag = tag, name = "missing version" },
            new { expected_version = 0, expected_state_tag = tag, enabled = false },
            new { expected_version = "1", expected_state_tag = tag, patterns }, Draft(initial, new { action_mode = "other" }),
            Draft(initial, new { patterns = new[] { "dup", "DUP" } }),
            Draft(initial, new { exceptions_remove = Enumerable.Repeat(Guid.NewGuid(), 65) }) })
            Assert.NotNull((await Send(client, HttpMethod.Put, Ai, BadRequest, invalid)).Text("field"));

        var max = await Send(client, HttpMethod.Post, Categories, Created, Create(" " + limit + " ", patterns));
        Assert.Equal(limit, max.Text("name_ru"));
        Assert.Equal(patterns, max["patterns"]!.AsArray().Select(x => x!.GetValue<string>()).ToArray());
        Assert.InRange(max.Text("category_id")!.Length, 1, 64);

        async Task<(HttpStatusCode Status, JsonObject Body)> Submit(HttpMethod method, string path, object change)
        {
            using var request = new HttpRequestMessage(method, path)
            {
                Content = new StringContent(JsonSerializer.Serialize(change), Encoding.UTF8, "application/json")
            };
            using var response = await client.SendAsync(request, Ct);
            return (response.StatusCode, await ReportFixture.Body(response));
        }
        async Task Race(string first, string second, string expectedError)
        {
            var result = await Task.WhenAll(Submit(HttpMethod.Post, Categories, Create(first, "A")),
                Submit(HttpMethod.Post, Categories, Create(second, "B")));
            Assert.Single(result, x => x.Status == Created);
            Assert.Equal(expectedError, Assert.Single(result, x => x.Status == Conflict).Body.Text("error"));
        }
        var saves = await Task.WhenAll(Submit(HttpMethod.Put, Ai, Draft(initial, new { name = "One" })),
            Submit(HttpMethod.Put, Ai, Draft(initial, new { name = "Two" })));
        var winner = Assert.Single(saves, x => x.Status == OK).Body;
        Assert.Equal("category_changed", Assert.Single(saves, x => x.Status == Conflict).Body.Text("error"));
        Assert.Equal(2L, winner.Number("version"));
        Assert.True(JsonNode.DeepEquals(winner, await Card(client)));
        await Race("Same Name", " same NAME ", "category_name_taken");
        await Ws.Exec(db, """
            insert into workstation_unwanted_software_categories625(category_id,display_name_en,display_name_ru,severity,sort_order)
            select 'test'||n,'Label'||n,'Имя'||n,'low',n from generate_series(
                (select count(*)::int+1 from workstation_unwanted_software_categories625),63) n
            """, Ct);
        await Race("Last slot A", "Last slot B", "category_limit");
        var items = (await Send(client, HttpMethod.Get, Categories, OK))["items"]!.AsArray();
        Assert.Equal(64, items.Count);
        Assert.StartsWith("Last slot", items.Last().Text("name_en"));
        await Send(client, HttpMethod.Post, Categories, Conflict, Create("excess", "A"), "category_limit");
        await fixture.AssertNoSqlErrorsAsync(Ct);
    }

    [Fact]
    public async Task Last_invalid_station_wrong_category_and_journal_failure_leave_every_row_unchanged()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        await using var db = await fixture.Pg.OpenAsync(Ct);
        var station = await Station(db, await Domain(db), "first.example.test", "a");
        await using var host = await Host(fixture);
        var client = host.Client;
        var other = await Send(client, HttpMethod.Post, Exceptions, Created,
            new { station_key = station.Id, category_id = "rmm", pattern = "AnyDesk" });
        var initial = await Send(client, HttpMethod.Get, Categories, OK);
        var snapshot = Assert.Single(initial["items"]!.AsArray().OfType<JsonObject>(), item => item.Text("category_id") == "ai");
        async Task AssertInitial()
        {
            Assert.True(JsonNode.DeepEquals(initial, await Send(client, HttpMethod.Get, Categories, OK)));
            Assert.Equal(1L, await Ws.Scalar(db, "select count(*) from access_audit_v4 where action like 'workstation_unwanted_%'", Ct));
        }
        await Send(client, HttpMethod.Put, Ai, NotFound, Draft(snapshot, new
        {
            name = "partial", exceptions_add = new[] { ExceptionFor(station.Id), ExceptionFor(Guid.NewGuid()) }
        }), "workstation_not_found");
        await AssertInitial();
        await Send(client, HttpMethod.Put, Ai, NotFound, Draft(snapshot, new
        {
            enabled = false, exceptions_remove = new[] { other.Text("exception_id") }
        }), "unwanted_exception_not_found");
        await AssertInitial();
        await Ws.Exec(db, """
            insert into workstation_unwanted_software_exceptions625(station_key,category_id,pattern,created_by)
            values(@p0,'ai','unknown','test')
            """, Ct, Guid.NewGuid().ToString("D"));
        await Send(client, HttpMethod.Get, Categories, Conflict, error: "category_exceptions_unavailable");
        await Send(client, HttpMethod.Put, Ai, Conflict, Draft(snapshot, new { enabled = false }), "category_exceptions_unavailable");
        await Ws.Exec(db, "delete from workstation_unwanted_software_exceptions625 where created_by='test'", Ct);
        await AssertInitial();
        await fixture.AssertNoSqlErrorsAsync(Ct);
        // Fail the final journal write, after the exception and its own audit entry.
        await Ws.Exec(db, """
            alter table access_audit_v4 add constraint fail_category_journal
            check (action <> 'workstation_unwanted_category_updated') not valid
            """, Ct);
        await Send(client, HttpMethod.Put, Ai, ServiceUnavailable, Draft(snapshot, new
        {
            name = "rolled back", exceptions_add = new[] { ExceptionFor(station.Id) }
        }), "workstation_controls_unavailable");
        await AssertInitial();
    }

    [Fact]
    public async Task Automatic_severity_restores_compatible_storage_and_report_after_rollback_and_reapplication()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct, throughVersion: 761);
        await using var db = await fixture.Pg.OpenAsync(Ct);
        long domain = await Domain(db);
        var station = await Station(db, domain, "first.example.test", "a");
        await Ws.Exec(db, """
            insert into workstation_software_entries566(server_id,domain_id,source_id,scope,entry_id,entry)
            values (@p0,@p1,@p2,'machine','app','{"name":"app.exe","signature_status":"signed","location":"C:\\Users\\test\\AppData\\app.exe"}')
            """, Ct, station.Server, domain, station.Source);
        await using var host = await Host(fixture);
        var client = host.Client;
        var profile = await Card(client, "unsigned_user");
        var original = profile["original"]!;
        Assert.Null(original["severity"]);
        async Task Check(string stored, bool chosen, string effective)
        {
            var item = await Card(client, "unsigned_user");
            Assert.Equal(chosen, item["severity_chosen"]!.GetValue<bool>());
            Assert.Equal(chosen, item["modified"]!.GetValue<bool>());
            Assert.Equal(effective, item.Text("severity"));
            Assert.Equal(true, await Ws.Scalar(db, """
                select severity=@p0 and severity_chosen=@p1 from workstation_unwanted_software_categories625
                where category_id='unsigned_user'
                """, Ct, stored, chosen));
            var report = await Send(client, HttpMethod.Get, Root + "/controls", OK);
            var hit = Assert.Single(report["fleet_software"]!.AsArray().OfType<JsonObject>(),
                h => h.Text("category_id") == "unsigned_user" && h.Text("name") == "app.exe");
            Assert.Equal(effective, hit.Text("severity"));
        }
        var low = await Send(client, HttpMethod.Put, Profile, OK, Draft(profile, new { severity = "low" }));
        await Check("low", true, "low");
        var enabled = await Send(client, HttpMethod.Put, Profile, OK, Draft(low, new { enabled = true }));
        await Check("low", true, "low");
        await Send(client, HttpMethod.Put, Profile, OK, Draft(enabled, new { severity = "automatic" }));
        await Check("high", false, "medium");
        string migration = MigrationDirectory.Read(761).Single(m => m.Version == 761).Path;
        string rollback = Path.ChangeExtension(migration, ".rollback.sql");
        await fixture.Pg.ApplyFileAsync(rollback, null, Ct);
        await fixture.Pg.ApplyFileAsync(migration, null, Ct);
        await Check("high", false, "medium");
        var reapplied = await Card(client, "unsigned_user");
        Assert.Equal(1L, reapplied.Number("version"));
        await Send(client, HttpMethod.Put, Profile, OK, Draft(reapplied, new { severity = "high" }));
        await Check("high", true, "high");
        await fixture.AssertNoSqlErrorsAsync(Ct);
        await using (var attempt = await fixture.Pg.OpenAsync(Ct))
        {
            var sql = await File.ReadAllTextAsync(rollback, Ct);
            var refusal = await Assert.ThrowsAsync<PostgresException>(() => PostCollectionPostgres.Sql(attempt, sql, Ct));
            Assert.Equal("55000", refusal.SqlState);
            Assert.Equal("workstation_software_categories761_rollback_explicit_high", refusal.MessageText);
            await PostCollectionPostgres.Sql(attempt, "rollback", Ct);
        }
        await Check("high", true, "high");
    }

    private sealed class RestrictedAuth : IPrincipalAuthenticator
    {
        public ValueTask<AuthenticationResult> AuthenticateAsync(HttpContext context, CancellationToken ct) =>
            ValueTask.FromResult(AuthenticationResult.Success(new Principal("api_key", 1, "admin", ReportSubjectId: 7)));
    }

    private static Task<IHost> LocalServer(SqlPostgresFixture fixture, IConfiguration config, ReportFixture.FactsRepo repo) =>
        new HostBuilder().ConfigureWebHost(web => web.UseTestServer()
            .ConfigureServices(services =>
            {
                services.AddRouting();
                services.AddLogging();
                services.AddSingleton<IConfiguration>(config);
                services.AddSingleton(new AuthRequestPolicy(config));
                services.AddSingleton(new TransportGate(config));
                services.AddSingleton<IPrincipalAuthenticator>(new RestrictedAuth());
                services.AddSingleton<IAccessFactsRepository>(repo);
                services.AddSingleton<IPostgresConnectionFactory>(new Connections(fixture));
            })
            .Configure(app =>
            {
                app.UseRouting();
                app.UseEndpoints(routes => WorkstationControlsEndpoints.Map(routes));
            })).StartAsync(Ct);

    private static async Task<string> Snapshot(NpgsqlConnection db) => (string)(await Ws.Scalar(db, """
        select jsonb_build_object(
            'categories', (select jsonb_agg(to_jsonb(c) order by category_id)
                           from workstation_unwanted_software_categories625 c),
            'exceptions', (select jsonb_agg(to_jsonb(e) order by exception_id)
                           from workstation_unwanted_software_exceptions625 e),
            'journal', (select jsonb_agg(to_jsonb(j) order by to_jsonb(j)) from access_audit_v4 j
                        where action like 'workstation_unwanted_%'))::text
        """, Ct))!;

    [Fact]
    public async Task Editor_requires_the_original_tag_and_does_not_disclose_it_on_denial_or_error()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        await using var db = await fixture.Pg.OpenAsync(Ct);
        await using var all = await Host(fixture);
        await using var scoped = await Host(fixture, Admin(await Domain(db)));
        var initial = await Card(all.Client);
        var original = await Snapshot(db);
        var request = Draft(initial, new { enabled = false });
        await Send(scoped.Client, HttpMethod.Put, Ai, Forbidden, request, "insufficient_permissions");
        await Report(scoped.Client);
        request.Remove("expected_state_tag");
        async Task Invalid()
        {
            var result = await Send(all.Client, HttpMethod.Put, Ai, BadRequest, request, "unwanted_category_update_invalid");
            Assert.Equal("expected_state_tag", result.Text("field"));
            Assert.DoesNotContain(Tag(initial), result.ToJsonString());
        }
        await Invalid();
        foreach (var value in new JsonNode?[] { null, JsonValue.Create(1), JsonValue.Create(""),
            JsonValue.Create("short"), JsonValue.Create(new string('1', 65)), JsonValue.Create(new string('g', 64)) })
        {
            request["expected_state_tag"] = value;
            await Invalid();
        }
        request["expected_state_tag"] = new string('0', 64);
        var conflict = await Send(all.Client, HttpMethod.Put, Ai, Conflict, request, "category_changed");
        Assert.Single(conflict);
        Assert.Equal(original, await Snapshot(db));
        Assert.Equal(Tag(initial), Tag(await Card(all.Client)));
        await fixture.AssertNoSqlErrorsAsync(Ct);
    }

    [Theory]
    [InlineData("definition")]
    [InlineData("original_ru")]
    [InlineData("original_en")]
    [InlineData("exception_reason")]
    [InlineData("exception_id")]
    [InlineData("version_only")]
    public async Task Stale_editor_cannot_overwrite_the_same_version_after_a_change_or_an_equal_state_at_a_new_version(string change)
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        await using var db = await fixture.Pg.OpenAsync(Ct);
        var station = await Station(db, await Domain(db), "first.example.test", "a");
        await using var all = await Host(fixture);
        var client = all.Client;
        var added = await Send(client, HttpMethod.Post, Exceptions, Created,
            new { station_key = station.Id, category_id = "ai", pattern = "Cursor", reason = "First reason" });
        var id = Guid.Parse(added.Text("exception_id")!);
        static JsonObject RenameAndRemove(JsonObject card) => Draft(card, new
        {
            name = "Explicit save",
            exceptions_remove = new[] { Assert.Single(card["exceptions"]!.AsArray()).Text("exception_id") }
        });
        var before = await Card(client);
        var stale = RenameAndRemove(before);
        // Substitute one persisted value only. This models equal version numbers, not a system restore.
        int changed = change switch
        {
            "definition" => await Ws.Exec(db, """
                update workstation_unwanted_software_categories625 set display_name_ru='Изменено' where category_id='ai'
                """, Ct),
            "original_ru" => await Ws.Exec(db, """
                update workstation_software_originals761 set display_name_ru='Исходное имя' where category_id='ai'
                """, Ct),
            "original_en" => await Ws.Exec(db, """
                update workstation_software_originals761 set display_name_en='Changed original' where category_id='ai'
                """, Ct),
            "exception_reason" => await Ws.Exec(db, """
                update workstation_unwanted_software_exceptions625 set reason='Second reason' where exception_id=@p0
                """, Ct, id),
            "exception_id" => await Ws.Exec(db, """
                update workstation_unwanted_software_exceptions625 set exception_id=@p1 where exception_id=@p0
                """, Ct, id, Guid.NewGuid()),
            "version_only" => await Ws.Exec(db, """
                update workstation_unwanted_software_categories625 set version=version+1 where category_id='ai'
                """, Ct),
            _ => throw new ArgumentOutOfRangeException(nameof(change))
        };
        Assert.Equal(1, changed);
        string preserved = await Snapshot(db);
        var conflict = await Send(client, HttpMethod.Put, Ai, Conflict, stale, "category_changed");
        Assert.Single(conflict);
        Assert.Equal(preserved, await Snapshot(db));

        var reloaded = await Card(client);
        if (change == "version_only")
        {
            Assert.Equal(before.Number("version") + 1, reloaded.Number("version"));
            Assert.Equal(Tag(before), Tag(reloaded));
        }
        else
        {
            Assert.Equal(before.Number("version"), reloaded.Number("version"));
            Assert.NotEqual(Tag(before), Tag(reloaded));
        }
        var saved = await Send(client, HttpMethod.Put, Ai, OK, RenameAndRemove(reloaded));
        Assert.Equal(reloaded.Number("version") + 1, saved.Number("version"));
        Assert.Equal("Explicit save", saved.Text("name_ru"));
        Assert.Empty(saved["exceptions"]!.AsArray());
        Assert.NotEqual(Tag(reloaded), Tag(saved));
        Assert.True(JsonNode.DeepEquals(saved, await Card(client)));
        await fixture.AssertNoSqlErrorsAsync(Ct);
    }

    [Fact]
    public async Task Exception_presentation_order_does_not_rebase_the_editor()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        await using var db = await fixture.Pg.OpenAsync(Ct);
        long domain = await Domain(db);
        var a = await Station(db, domain, "first.example.test", "a");
        var b = await Station(db, domain, "second.example.test", "b");
        await using var all = await Host(fixture);
        var client = all.Client;
        foreach (var station in new[] { a.Id, b.Id })
            await Send(client, HttpMethod.Post, Exceptions, Created,
                new { station_key = station, category_id = "ai", pattern = "Cursor" });
        var before = await Card(client);
        var draft = Draft(before, new { name = "After reorder" });
        var rows = before["exceptions"]!.AsArray();
        Assert.Equal(2, rows.Count);
        var oldFirst = Guid.Parse(rows.First().Text("exception_id")!);
        Assert.Equal(2, await Ws.Exec(db, """
            update workstation_unwanted_software_exceptions625
            set created_at=case when exception_id=@p0 then '2025-01-01'::timestamptz else '2025-01-02'::timestamptz end
            where category_id='ai'
            """, Ct, oldFirst));
        var reordered = await Card(client);
        Assert.Equal(rows.Last().Text("exception_id"), reordered["exceptions"]!.AsArray().First().Text("exception_id"));
        Assert.Equal(Tag(before), Tag(reordered));
        Assert.Equal(before.Number("version"), reordered.Number("version"));
        var saved = await Send(client, HttpMethod.Put, Ai, OK, draft);
        Assert.Equal("After reorder", saved.Text("name_en"));
        Assert.True(JsonNode.DeepEquals(saved, await Card(client)));
        await fixture.AssertNoSqlErrorsAsync(Ct);
    }

    [Fact]
    public async Task Upgrade_testing_pauses_each_authorized_write_after_scope_checks_and_keeps_reads_available()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        await using var db = await fixture.Pg.OpenAsync(Ct);
        long a = await Domain(db);
        long b = (long)(await Ws.Scalar(db, """
            insert into domains(forest_id,fqdn) select forest_id,'other.example.test' from domains where id=@p0 returning id
            """, Ct, a))!;
        var visible = await Station(db, a, "first.example.test", "a");
        var hidden = await Station(db, b, "second.other.example.test", "b");
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Sli:AuthRequired"] = "false", ["Sli:AllowUnauthenticated"] = "true",
            ["Sli:OperatorToken"] = Guid.NewGuid().ToString("N")
        }).Build();
        var repo = new ReportFixture.FactsRepo(Admin());
        using var server = await LocalServer(fixture, config, repo);
        using var client = server.GetTestClient();
        client.BaseAddress = new Uri("https://localhost");
        const string header = "X-ADLog-Operator-Token";
        client.DefaultRequestHeaders.Add(header, config["Sli:OperatorToken"]);
        static object Add(Guid station, string pattern) => new { station_key = station, category_id = "ai", pattern };
        var first = await Send(client, HttpMethod.Post, Exceptions, Created, Add(visible.Id, "First"));
        var other = await Send(client, HttpMethod.Post, Exceptions, Created, Add(hidden.Id, "Other"));
        string delete = Exceptions + "/" + first.Text("exception_id");
        var prior = await Card(client);
        long version = prior.Number("version");
        var create = Create("Temporary category", "Example");
        var save = Draft(prior, new { name = "New label" });
        var legacy = new { enabled = false };
        var add = Add(visible.Id, "Another");

        string original = await Snapshot(db);
        async Task Paused(HttpMethod method, string route, object? body = null)
        {
            await Send(client, method, route, ServiceUnavailable, body, "upgrade_in_progress");
            Assert.Equal(original, await Snapshot(db));
        }

        config[UpgradeTestingGate.Setting] = "1";
        Assert.True(JsonNode.DeepEquals(prior, await Card(client)));
        Assert.NotEmpty(await Report(client));
        await Paused(HttpMethod.Post, Categories, create);
        await Paused(HttpMethod.Put, Ai, save);
        await Paused(HttpMethod.Put, Categories + "/ai", legacy);

        client.DefaultRequestHeaders.Remove(header);
        await Send(client, HttpMethod.Get, Categories, Unauthorized, error: "operator_token_required");
        await Send(client, HttpMethod.Put, Ai, Unauthorized, save, "operator_token_required");
        await Send(client, HttpMethod.Post, Exceptions, Unauthorized, add, "operator_token_required");
        client.DefaultRequestHeaders.Add(header, config["Sli:OperatorToken"]);
        client.DefaultRequestHeaders.Add("Origin", "https://other.invalid");
        await Send(client, HttpMethod.Delete, delete, Forbidden, error: "cross_origin_request_rejected");
        client.DefaultRequestHeaders.Remove("Origin");

        repo.Value = Admin(a);
        await Send(client, HttpMethod.Get, Categories, Forbidden, error: "insufficient_permissions");
        await Send(client, HttpMethod.Post, Categories, Forbidden, create, "insufficient_permissions");
        await Send(client, HttpMethod.Put, Ai, Forbidden, save, "insufficient_permissions");
        await Send(client, HttpMethod.Put, Categories + "/ai", Forbidden, legacy, "insufficient_permissions");
        await Send(client, HttpMethod.Post, Exceptions, NotFound, Add(hidden.Id, "Another"), "workstation_not_found");
        await Send(client, HttpMethod.Post, Exceptions, NotFound, Add(Guid.NewGuid(), "Another"), "workstation_not_found");
        await Send(client, HttpMethod.Delete, Exceptions + "/" + other.Text("exception_id"), NotFound,
            error: "unwanted_exception_not_found");
        await Send(client, HttpMethod.Delete, Exceptions + "/" + Guid.NewGuid(), NotFound,
            error: "unwanted_exception_not_found");
        Assert.Equal(original, await Snapshot(db));
        await Paused(HttpMethod.Post, Exceptions, add);
        await Paused(HttpMethod.Delete, delete);
        repo.Value = Admin();
        Assert.True(JsonNode.DeepEquals(prior, await Card(client)));

        config[UpgradeTestingGate.Setting] = "0";
        var created = await Send(client, HttpMethod.Post, Categories, Created, create);
        Assert.Equal("Temporary category", (await Card(client, created.Text("category_id")!)).Text("name_en"));
        await Send(client, HttpMethod.Put, Ai, OK, save);
        await Send(client, HttpMethod.Put, Categories + "/ai", OK, legacy);
        repo.Value = Admin(a);
        var added = await Send(client, HttpMethod.Post, Exceptions, Created, add);
        await Send(client, HttpMethod.Delete, delete, OK);
        repo.Value = Admin();
        var current = await Card(client);
        Assert.Equal(version + 4, current.Number("version"));
        Assert.Equal("New label", current.Text("name_en"));
        Assert.False(current["enabled"]!.GetValue<bool>());
        var remaining = current["exceptions"]!.AsArray().Select(item => item.Text("exception_id")).ToArray();
        Assert.Equal(2, remaining.Length);
        Assert.Contains(added.Text("exception_id"), remaining);
        Assert.Contains(other.Text("exception_id"), remaining);
        await server.StopAsync(Ct);
        await fixture.AssertNoSqlErrorsAsync(Ct);
    }

    [Fact]
    public async Task Editor_get_and_writes_require_mutation_rights_same_origin_and_a_configured_local_token()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        await using var viewer = await Host(fixture, WorkstationWorkspaceTests.AuthorizedFacts());
        await using var admin = await Host(fixture);
        admin.Client.DefaultRequestHeaders.Add("Origin", "https://other.invalid");
        static async Task Rejected(HttpClient client, HttpStatusCode status, string code)
        {
            await Send(client, HttpMethod.Get, Categories, status, error: code);
            await Send(client, HttpMethod.Post, Categories, status, Create("Example", "x"), code);
            await Send(client, HttpMethod.Put, Ai, status, new { expected_version = 1, enabled = false }, code);
            await Send(client, HttpMethod.Put, Categories + "/ai", status, new { enabled = false }, code);
        }
        await Rejected(viewer.Client, Forbidden, "insufficient_permissions");
        await Rejected(admin.Client, Forbidden, "cross_origin_request_rejected");

        foreach (bool restricted in new[] { true, false })
        {
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Sli:AuthRequired"] = restricted ? "true" : "false", ["Sli:AllowUnauthenticated"] = "true",
                ["Sli:OperatorToken"] = ""
            }).Build();
            var repo = new ReportFixture.FactsRepo(Admin());
            using var server = await LocalServer(fixture, config, repo);
            using var client = server.GetTestClient();
            client.BaseAddress = new Uri("https://localhost");
            if (restricted)
            {
                await Rejected(client, Forbidden, "insufficient_permissions");
                config[UpgradeTestingGate.Setting] = "1";
                await Rejected(client, Forbidden, "insufficient_permissions");
            }
            else
            {
                const string header = "X-ADLog-Operator-Token";
                await Rejected(client, Unauthorized, "operator_token_required");
                client.DefaultRequestHeaders.Add(header, "incorrect");
                config["Sli:OperatorToken"] = "  ";
                await Rejected(client, Unauthorized, "operator_token_required");
                config["Sli:OperatorToken"] = Guid.NewGuid().ToString("N");
                await Rejected(client, Unauthorized, "operator_token_required");
                client.DefaultRequestHeaders.Remove(header);
                await Rejected(client, Unauthorized, "operator_token_required");
                await Report(client);
                client.DefaultRequestHeaders.Add(header, config["Sli:OperatorToken"]);
                repo.Value = Admin(1);
                await Rejected(client, Forbidden, "insufficient_permissions");
                repo.Value = Admin();
                var initial = await Card(client);
                Assert.Equal(1L, initial.Number("version"));
                await Send(client, HttpMethod.Put, Ai, OK, Draft(initial, new { enabled = false }));
                Assert.False((await Card(client))["enabled"]!.GetValue<bool>());
                await Send(client, HttpMethod.Post, Categories, Created, Create("Example", "x"));
            }
            await server.StopAsync(Ct);
        }
        await fixture.AssertNoSqlErrorsAsync(Ct);
    }

    // Each fixture owns a separate cluster. Wait for actual lock contention, not elapsed time.
    private static async Task Waiting(NpgsqlConnection owner, int count, Task request)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        while (!request.IsCompleted)
        {
            if (await Ws.Scalar(owner, """
                select count(distinct pid) from pg_locks
                where not granted and pid<>pg_backend_pid() and cardinality(pg_blocking_pids(pid))>0
                """, deadline.Token) is long waiting && waiting >= count)
                return;
            await Task.Delay(10, deadline.Token);
        }
        await request;
        Assert.Fail("The operation completed before waiting for the expected database lock.");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Card_and_legacy_delete_contend_on_the_category_before_the_exception(bool deleteFirst)
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        await using var db = await fixture.Pg.OpenAsync(Ct);
        var station = await Station(db, await Domain(db), "first.example.test", "a");
        await using var host = await Host(fixture);
        var client = host.Client;
        var added = await Send(client, HttpMethod.Post, Exceptions, Created,
            new { station_key = station.Id, category_id = "ai", pattern = "Cursor" });
        string id = added.Text("exception_id")!;
        var snapshot = await Card(client);
        Assert.Equal(2L, snapshot.Number("version"));
        Task<JsonObject> Save() => Send(client, HttpMethod.Put, Ai, deleteFirst ? Conflict : OK,
            Draft(snapshot, new { enabled = false, exceptions_remove = new[] { id } }),
            deleteFirst ? "category_changed" : null);
        Task<JsonObject> Delete() => Send(client, HttpMethod.Delete, Exceptions + "/" + id, deleteFirst ? OK : NotFound,
            error: deleteFirst ? null : "unwanted_exception_not_found");

        await using var tx = await db.BeginTransactionAsync(Ct);
        await Ws.Exec(db, "select 1 from workstation_unwanted_software_categories625 where category_id='ai' for update", Ct);
        var first = deleteFirst ? Delete() : Save();
        await Waiting(db, 1, first);
        var second = deleteFirst ? Save() : Delete();
        await Waiting(db, 2, second);
        await tx.CommitAsync(Ct);
        await Task.WhenAll(first, second);
        var current = await Card(client);
        Assert.Equal(3L, current.Number("version"));
        Assert.Equal(deleteFirst, current["enabled"]!.GetValue<bool>());
        Assert.Empty(current["exceptions"]!.AsArray());
        Assert.Equal(1L, await Ws.Scalar(db, """
            select count(*) from access_audit_v4 where action='workstation_unwanted_exception_deleted' and target_key=@p0
            """, Ct, id));
        await fixture.AssertNoSqlErrorsAsync(Ct);
    }

    [Fact]
    public async Task Editor_reads_exceptions_and_version_from_one_snapshot()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        await using var db = await fixture.Pg.OpenAsync(Ct);
        var station = await Station(db, await Domain(db), "first.example.test", "a");
        await using var host = await Host(fixture);
        await using var tx = await db.BeginTransactionAsync(Ct);
        await Ws.Exec(db, "lock table workstation_unwanted_software_exceptions625 in access exclusive mode", Ct);
        var read = Card(host.Client);
        await Waiting(db, 1, read);
        await Ws.Exec(db, """
            update workstation_unwanted_software_categories625 set version=version+1 where category_id='ai';
            insert into workstation_unwanted_software_exceptions625(station_key,category_id,pattern,created_by)
            values(@p0,'ai','Cursor','other writer')
            """, Ct, station.Id.ToString("D"));
        await tx.CommitAsync(Ct);
        var prior = await read;
        Assert.Equal(1L, prior.Number("version"));
        Assert.Empty(prior["exceptions"]!.AsArray());
        var latest = await Card(host.Client);
        Assert.Equal(2L, latest.Number("version"));
        Assert.Single(latest["exceptions"]!.AsArray());
        Assert.NotEqual(Tag(prior), Tag(latest));
        Assert.Equal(Tag(latest), Tag(await Card(host.Client)));
        await fixture.AssertNoSqlErrorsAsync(Ct);
    }
}
