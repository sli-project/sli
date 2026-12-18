using System.Text.Json.Nodes;
using System.Xml.Linq;
using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Password;
using Xunit;

namespace Sli.Server.Tests.Semantic;

[Collection("Semantic producer environment")]
public sealed class SigmaPilotPostgresTests
{
    private static readonly (string Id, int Event, string Field, string Value)[] Cases =
    [
        ("259a9cdf-c4dd-4fa2-b243-2269e5ab18a2", 4624, "IpAddress", "192.0.2.9"),
        ("51e33403-2a37-4d66-a574-1fda1782cc31", 4624, "IpAddress", "::1"),
        ("0f63e1ef-1eb9-4226-9d54-8927ca08520a", 4624, "TargetUserName", "Admin-example"),
        ("1bbf25b9-8038-4154-a50b-118f2a32be27", 4720, "SamAccountName", "ANONYMOUS LOGON"),
        ("6c130acd-0adb-4545-bcc4-2e85d0883c9a", 4698, "TaskContent", @"OneDrive rundll32 C:\ProgramData\fixture.wll #1"),
        ("52a85084-6989-40c3-8f32-091e12e13f09", 7045, "ServiceName", "BTOBTO"),
        ("e97d9903-53b2-41fc-8cb9-889ed4093e80", 7045, "ServiceName", "KrbSCM"),
        ("4976aa50-8f41-45c6-8b15-ab3fc10e79ed", 7045, "ImagePath", "dumpsvc.exe"),
        ("a2e5019d-a658-4c6a-92bf-7197b54e2cae", 7045, "ImagePath", "pwsh.exe"),
        ("a27e5fa9-c35e-4e3d-b7e0-1ce2af66ad12", 7045, "ServiceName", "csexecsvc"),
        ("31c51af6-e7aa-4da7-84d4-8f32cc580af2", 7045, "ServiceName", "Sliver"),
        ("91c49341-e2ef-40c0-ac45-49ec5c3fe26c", 7045, "ServiceName", "RTCore64"),
        ("5e993621-67d4-488a-b9ae-b420d08b96cb", 7045, "ImagePath", @"C:\AppData\fixture.exe"),
        ("70f00d10-60b2-4f34-b9a0-dc3df3fe762a", 7045, "ImagePath", "cscript -c fixture"),
        ("060c3ef1-fd0a-4091-bf46-e7d625f60b73", 4104, "ScriptBlockText", "Get-ADReplAccount -All -Server dc.example.test"),
        ("189e3b02-82b2-4b90-9662-411eb64486d4", 4104, "ScriptBlockText", "DumpCreds DumpCerts"),
        ("e0d6c087-2d1c-47fd-8799-3904103c5a98", 4104, "ScriptBlockText", "NonPublic,Static [Ref].Assembly.GetType SetValue($null,$true)"),
        ("cdfa73b6-3c9d-4bb8-97f8-ddbd8921f5c5", 4104, "ScriptBlockText", "-Properties TrustedForDelegation"),
        ("c1337eb8-921a-4b59-855b-4ba188ddcc42", 4104, "ScriptBlockText", "gcim Win32_ShadowCopy rcim"),
        ("c1344fa2-323b-4d2e-9176-84b4d4821c88", 4104, "ScriptBlockText", "Add-MpPreference -ExclusionPath fixture")
    ];

    private static SigmaEvent Map(int id, string field, string value)
    {
        var (channel, provider) = id switch
        {
            4104 => ("Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell"),
            7045 => ("System", "Service Control Manager"),
            _ => ("Security", "Microsoft-Windows-Security-Auditing")
        };
        var fields = new Dictionary<string, string>();
        if (id == 4624)
        {
            fields["LogonType"] = "10";
            fields["AuthenticationPackageName"] = "Negotiate";
        }
        if (id == 7045)
        {
            fields["ImagePath"] = "fixture.exe";
            fields["ServiceName"] = "Fixture";
        }
        fields[field] = value;
        XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
        var data = new XElement(ns + "EventData", fields.Select(pair =>
            new XElement(ns + "Data", new XAttribute("Name", pair.Key), pair.Value)));
        return SigmaEvent.Map($"""
            <Event xmlns="{ns}"><System><Provider Name="{provider}"/><EventID>{id}</EventID>
            <Version>{(id == 4104 ? 1 : 0)}</Version><Channel>{channel}</Channel>
            <Computer>dc.example.test</Computer><TimeCreated SystemTime="2026-12-18T00:00:00Z"/>
            <EventRecordID>1</EventRecordID></System>{data}</Event>
            """);
    }

    [Fact]
    public async Task Fresh_install_lists_pilot_rules_with_switches_off()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var api = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await api.OpenAsync(ct);
        await using var tx = await api.BeginTransactionAsync(ct);
        var rows = await new SemanticSession(api, tx).QueryAsync("select * from public.sigma_live_list433()", ct);
        foreach (var item in Cases)
            Assert.False(Assert.Single(rows, row => row.Text("rule_id") == item.Id)!["enabled"]!.GetValue<bool>());
    }

    [Fact]
    public async Task Pilot_is_opt_in_and_preserves_existing_choices_and_pinned_revisions()
    {
        var ct = TestContext.Current.CancellationToken;
        var migrations = MigrationDirectory.Read();
        var migration = migrations.Single(m => m.Version == 657);
        var root = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(migration.Path)!, "../sigma"));
        var pins = JsonNode.Parse(File.ReadAllText(Path.Combine(root, "lock.json")))!["rules"]!
            .AsArray().ToDictionary(pin => pin.Text("id")!);
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, migrations.Last(m => m.Version < migration.Version).Version);
        await using var api = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await api.OpenAsync(ct);
        await using var runtime = PasswordProducerRuntime.Create(
            name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);

        async Task<JsonArray> Read(NpgsqlConnection db, string sql)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            return await new SemanticSession(db, tx).QueryAsync(sql, ct);
        }
        async Task Toggle(string id, bool enabled, bool accepted = true)
        {
            await using var cmd = new NpgsqlCommand("select public.sigma_live_toggle433($1,$2,'fixture-admin')", api);
            cmd.Parameters.AddWithValue(Guid.Parse(id));
            cmd.Parameters.AddWithValue(enabled);
            Assert.Equal(accepted, await cmd.ExecuteScalarAsync(ct));
        }

        const string list = "select * from public.sigma_live_list433()";
        const string revisions = "select * from public.sigma_starter433()";
        await Toggle("7b449a5e-1db5-4dd0-a2dc-4e3a67282538", false);
        var before = await Read(worker, revisions);
        Assert.Contains(before, row => row.Flag("enabled"));
        Assert.Contains(before, row => !row.Flag("enabled"));
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        var installed = (await Read(worker, revisions)).ToDictionary(row => row.Text("rule_id")!);
        Assert.All(before, row => Assert.True(JsonNode.DeepEquals(row, installed[row.Text("rule_id")!])));
        var visible = (await Read(api, list)).ToDictionary(row => row.Text("rule_id")!);
        foreach (var (id, eventId, field, value) in Cases)
        {
            var revision = installed[id];
            var pin = pins[id];
            Assert.False(visible[id]!["enabled"]!.GetValue<bool>());
            Assert.False(revision!["enabled"]!.GetValue<bool>());
            Assert.Equal(pin.Text("source_uri"), visible[id].Text("source_uri"));
            Assert.Equal("DRL-1.1", visible[id].Text("license"));
            string raw = File.ReadAllText(Path.Combine(root, "starter", Path.GetFileName(pin.Text("path"))!));
            Assert.Equal(raw, revision.Text("raw_yaml"));
            var rule = SigmaRule.Compile(raw, revision.Text("license"), revision.Text("source_uri")!);
            Assert.Equal(id, rule.Id);
            Assert.Equal(pin.Text("sha256"), rule.Sha);
            Assert.Equal(rule.Sha, revision.Text("raw_sha256"));
            Assert.Equal(rule.Document.Text("level"), visible[id].Text("level"));
            Assert.Equal(rule.Document.Text("author"), visible[id].Text("author"));
            Assert.Equal("matched", rule.Match(Map(eventId, field, value).Fields));
            Assert.Equal("not_matched", rule.Match(Map(eventId, field, field == "IpAddress" ? "-" : "fixture").Fields));
        }

        string chosen = Cases[0].Id;
        await Toggle(chosen, true);
        var choices = await Read(api, list);
        Assert.True(Assert.Single(choices, row => row.Text("rule_id") == chosen).Flag("enabled"));
        Assert.All(Cases.Skip(1), item => Assert.False(Assert.Single(choices, row => row.Text("rule_id") == item.Id).Flag("enabled")));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration.Path, ".rollback.sql"), null, ct);
        Assert.True(JsonNode.DeepEquals(before, await Read(worker, revisions)));
        await Toggle(chosen, true, accepted: false);
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        Assert.True(JsonNode.DeepEquals(choices, await Read(api, list)));
    }
}
