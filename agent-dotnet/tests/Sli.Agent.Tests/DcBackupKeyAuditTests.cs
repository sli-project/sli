using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Tests.Support;
using Sli.Agent.Windows;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class DcBackupKeyAuditTests : IDisposable
{
    private const string Sid = "S-1-5-21-100000001-200000002-300000003-1001";
    private static readonly LocalController Local = new(Sid, "dc.example.test", "EXAMPLE");
    private static readonly Guid Key = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private static readonly Guid Laps = Guid.NewGuid();
    private const string Replication = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";
    private static readonly EventCatalog Catalog = EventCatalog.Load();
    private static readonly AdDcConfig Config = AdDcConfig.Parse(new JsonObject
        { ["source_name"] = "dc.example.test", ["connect_address"] = "localhost", ["batch_size"] = 128 }, Catalog);

    private static string Read(int id, string extra = "") => $"""
        <Event xmlns="{EventXml.Namespace}"><System><Provider Name="{DcDpapiAudit.Provider}"/><EventID>4662</EventID>
        <EventRecordID>{id}</EventRecordID><Channel>Security</Channel><Computer>dc.example.test</Computer>
        <Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime="2026-10-07T11:00:00.000000000Z"/></System>
        <EventData><Data Name="SubjectUserSid">{Sid}</Data><Data Name="SubjectUserName">DC$</Data>
        <Data Name="SubjectDomainName">EXAMPLE</Data><Data Name="SubjectLogonId">0x3e7</Data>
        <Data Name="ObjectName">%{Key:B}</Data><Data Name="ObjectType">secret</Data>
        <Data Name="AccessMask">0x10</Data>{extra}</EventData></Event>
        """;

    private sealed class Batch(IEnumerable<string> rows) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) =>
            new(rows.Where(xml => RecordId(xml) > (progress.RecordId ?? 0)).Take(limit)
                .Select(xml => new EventRow(xml, "bookmark")).ToArray());

        private static long RecordId(string xml) => (long)EventXml.ParseBounded(xml)
            .Descendants(System.Xml.Linq.XName.Get("EventRecordID", EventXml.Namespace)).Single();
    }

    private static AdDcModule Module(IEnumerable<string> rows, LocalController? dc, DcLogonSessions? sessions = null) =>
        new(Helpers.HostId, Config, new Batch(rows), Catalog, new HashSet<Guid> { Key }, () => new HashSet<Guid> { Laps }, () => dc, sessions);

    private const string Address = "fe80::1111:222:3333:4444";
    private static readonly LocalController Controller = new(Sid, "DC01.example.test", "EXAMPLE");
    private static string SampleRead(int record, string extra = "") => Read(record, extra).Replace("dc.example", "DC01.example")
        .Replace("DC$", "DC01$").Replace(Sid, "S-1-5-18").Replace("0x3e7", "0x33bb2d404")
        .Replace("secret", "%{bf967aae-0de6-11d0-a285-00aa003049e2}");

    private static string Logon(int record = 1) => $"""
        <Event xmlns="{EventXml.Namespace}"><System><Provider Name="{DcDpapiAudit.Provider}"/><EventID>4624</EventID>
        <EventRecordID>{record}</EventRecordID><Channel>Security</Channel><Computer>DC01.example.test</Computer>
        <Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime="2026-10-07T10:59:59.600000000Z"/></System>
        <EventData><Data Name="TargetUserSid">S-1-5-18</Data><Data Name="TargetUserName">DC01$</Data>
        <Data Name="TargetDomainName">EXAMPLE.TEST</Data><Data Name="TargetLogonId">0x33bb2d404</Data>
        <Data Name="LogonType">3</Data><Data Name="IpAddress">{Address}</Data>
        <Data Name="AuthenticationPackageName">Kerberos</Data><Data Name="SubjectUserSid">S-1-0-0</Data>
        <Data Name="SubjectUserName">-</Data><Data Name="WorkstationName">-</Data><Data Name="ProcessName">-</Data>
        <Data Name="ElevatedToken">%%1842</Data><Data Name="TargetLinkedLogonId">0x0</Data></EventData></Event>
        """;

    private static DcLogonSessions ServiceSession() => new((_, _, _, _) => Logon()
        .Replace("DC01.example", "dc.example").Replace("DC01$", "DC$").Replace("S-1-5-18", Sid)
        .Replace("0x33bb2d404", "0x3e7").Replace(">3<", ">5<").Replace(Address, "-"));

    private static IEnumerable<System.Net.IPAddress> Interfaces() =>
        [System.Net.IPAddress.Parse(Address + "%12"), System.Net.IPAddress.Parse("192.0.2.1")];

    private static string Fixture(int id, string prefix = "") =>
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Dpapi", $"sample-{prefix}{id}.xml"));

    [Theory]
    [InlineData("191047400")]
    [InlineData("191047499")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void Lookup_includes_nanoseconds_in_the_read_tick_but_excludes_two_ticks_later(string fraction)
    {
        static string Stamp(string xml) => EventXml.ParseBounded(xml)
            .Descendants(System.Xml.Linq.XName.Get("TimeCreated", EventXml.Namespace)).Single()
            .Attribute("SystemTime")!.Value;
        var read = Iso8601.ParseUtc(Stamp(Fixture(4662).Replace("223435400", fraction)));
        var query = EventLogBookmarkSource.LogonQuery(0x33f831c20, read.AddMinutes(-1), read, 55720589);
        var bound = System.Text.RegularExpressions.Regex.Match(query, @"@SystemTime <= '([^']+)'");
        Assert.True(bound.Success);
        // Compare at Windows precision. Parsing both sides into ticks would erase the regression.
        var end = bound.Groups[1].Value.Replace("Z", "00Z");
        var login = Fixture(4624);
        Assert.True(string.CompareOrdinal(Stamp(login.Replace("191047400", "191047480")), end) <= 0);
        Assert.True(string.CompareOrdinal(Stamp(login.Replace("191047400", "191047600")), end) > 0);
    }

    [Theory]
    [InlineData("")]
    [InlineData("foreign-")]
    [InlineData("local-admin-")]
    public void Reads_without_controller_self_access_proof_preserve_the_whole_pair(string prefix)
    {
        var login = Fixture(4624, prefix);
        var read = Fixture(4662, prefix);
        var sample = Module([login, read], Controller, new(addresses: () => [System.Net.IPAddress.Parse("192.0.2.1")]))
            .Collect(null, Helpers.Now, "Security").Sample!;
        Assert.Equal(0, sample.FilteredCount);
        Assert.Collection(sample.Payload["records"]!.AsArray(),
            row => Assert.Equal(login, row!["payload"]!["xml"]!.ToString()),
            row => Assert.Equal(read, row!["payload"]!["xml"]!.ToString()));
    }

    [Fact]
    public void Missing_logon_preserves_the_whole_read()
    {
        var read = Fixture(4662);
        int calls = 0;
        var sample = Module([read], Controller, new((_, _, _, _) => { calls++; return null; }, Interfaces))
            .Collect(null, Helpers.Now, "Security").Sample!;
        Assert.Equal(1, calls);
        Assert.Equal(0, sample.FilteredCount);
        Assert.Equal(read, Assert.Single(sample.Payload["records"]!.AsArray())!["payload"]!["xml"]!.ToString());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Controller_pair_filters_only_the_key_read(bool restart)
    {
        var login = Fixture(4624);
        var read = Fixture(4662);
        int calls = 0;
        string Lookup(ulong id, DateTimeOffset start, DateTimeOffset end, long before)
        {
            calls++;
            return id == 0x33f831c20 && before == 55720589
                && end == Iso8601.ParseUtc("2026-12-23T00:30:27.223435400Z")
                && start == end.AddMinutes(-1) ? login : "";
        }
        var sample = Module(restart ? [read] : [login, read], Controller, new(Lookup, Interfaces))
            .Collect(null, Helpers.Now, "Security").Sample!;
        Assert.Equal(1, sample.FilteredCount);
        Assert.Equal(55720589, DcCursor.Parse(sample.CursorAfter).Progress["Security"].RecordId);
        Assert.Equal(restart ? 1 : 0, calls);
        var records = sample.Payload["records"]!.AsArray();
        if (restart) Assert.Empty(records);
        else Assert.Equal(login, Assert.Single(records)!["payload"]!["xml"]!.ToString());
    }

    [Theory]
    [InlineData("2026-10-07T11:00:00Z", true)]
    [InlineData("2026-10-07T11:00:00.123Z", true)]
    [InlineData("2026-10-07T11:00:00.1234567Z", true)]
    [InlineData("2026-10-07T11:00:00.123456789Z", true)]
    [InlineData(null, false)]
    [InlineData("2026-10-07T12:00:00+01:00", false)]
    [InlineData("invalid", false)]
    public void Only_a_valid_utc_time_can_prove_a_read(string? time, bool filtered)
    {
        var read = SampleRead(2).Replace("<TimeCreated SystemTime=\"2026-10-07T11:00:00.000000000Z\"/>",
            time is null ? "" : $"<TimeCreated SystemTime=\"{time}\"/>");
        var sample = Module([Logon(), read], Controller, new(addresses: Interfaces))
            .Collect(null, Helpers.Now, "Security").Sample!;
        Assert.Equal(filtered ? 1 : 0, sample.FilteredCount);
        var records = sample.Payload["records"]!.AsArray();
        if (filtered) Assert.Single(records);
        else Assert.Equal(read, records.Last()!["payload"]!["xml"]!.ToString());
    }

    [Fact]
    public void Other_windows_event_readers_keep_nine_digit_timestamps()
    {
        const string time = "2026-12-23T00:22:42.446383800Z";
        var xml = SampleRead(2).Replace("2026-10-07T11:00:00.000000000Z", time);
        System.Xml.Linq.XElement Security(int id) => EventXml.ParseBounded(
            xml.Replace(">4662</EventID>", $">{id}</EventID><Version>0</Version>"));
        Assert.Contains(time, DcDpapiAudit.Minimize(Security(4692)));
        Assert.Contains(time, DcFirewallAudit.Minimize(Security(5157)));
        Assert.Contains(time, HostIntegrityAudit.Minimize(Security(5038)));
        Assert.Contains(time, WorkstationSessions.Minimize(Security(4778)));
        var laps = xml.Replace(DcDpapiAudit.Provider, "Microsoft-Windows-LAPS")
            .Replace(">Security<", $">{DcCursor.Laps}<").Replace(">4662<", ">10031<");
        Assert.Contains(time, DcOptionalEvent.Project(laps, DcCursor.Laps));
        Assert.Equal(time, EventXml.Parse(xml, Controller.HostName, "localhost", "Security")["time_created"]!.ToString());
    }

    [Fact]
    public void Only_the_latest_local_logon_proves_the_read()
    {
        JsonArray Sent(params string[] rows) => Module(rows, Controller, new(addresses: Interfaces))
            .Collect(null, Helpers.Now, "Security").Sample!.Payload["records"]!.AsArray();
        Assert.Empty(Module([Read(2)], Local, ServiceSession()).Collect(null, Helpers.Now, "Security")
            .Sample!.Payload["records"]!.AsArray());
        var read = SampleRead(3);
        var login = Logon();
        Assert.Equal(login, Assert.Single(Sent(login, read))!["payload"]!["xml"]!.ToString());
        Assert.Single(Sent(login.Replace(Address, "::ffff:192.0.2.1"), read));
        Assert.Single(Sent(login.Replace(Address, "::1"), read));
        Assert.Single(Sent(read));
        foreach (var other in new[] { login.Replace(Address, "192.0.2.2"), login.Replace(Address, "-"),
            login.Replace("DC01.example", "DC02.example"), login.Replace("DC01$", "DC02$"),
            login.Replace("10:59:", "09:59:"), login.Replace("0x33bb2d404", "0x123") })
            Assert.Equal(read, Sent(other, read).Last()!["payload"]!["xml"]!.ToString());
        var startup = Logon(2).Replace(">4624<", ">4608<");
        Assert.Equal(read, Sent(login, startup, read).Last()!["payload"]!["xml"]!.ToString());
        Assert.Equal(3, Sent(login, Logon(2).Replace(Address, "192.0.2.2"), read).Count);
        Assert.Equal(2, Sent(login, read.Replace("DC01$", "DC02$")).Count);
        Assert.Equal(2, Sent(login, read.Replace("S-1-5-18", Sid[..^1] + "2")).Count);
        Assert.Equal(2, Sent(login, read.Replace("bf967aae", "bf967a86")).Count);
        foreach (var ambiguous in new[] {
            read.Replace("</System>", "<TimeCreated SystemTime='2026-10-07T11:00:00.000000000Z'/></System>"),
            SampleRead(3, $"<Data Name='Properties'>{Laps:B}</Data>"),
            SampleRead(3, $"<Data Name='Properties'>{Replication}</Data>") })
            Assert.Equal(ambiguous, Sent(login, ambiguous).Last()!["payload"]!["xml"]!.ToString());
    }

    [Fact]
    public void Sessions_survive_module_recreation_and_restart_searches_once_per_burst()
    {
        int calls = 0;
        string Lookup(ulong id, DateTimeOffset start, DateTimeOffset end, long before)
        {
            calls++;
            return Logon();
        }
        var sessions = new DcLogonSessions(Lookup, Interfaces);
        var first = Module([Logon()], Controller, sessions).Collect(null, Helpers.Now, "Security").Sample!;
        var rows = new[] { Logon() }.Concat(Enumerable.Range(2, 23).Select(id => SampleRead(id))).ToArray();
        JsonArray Next(DcLogonSessions cache) => Module(rows, Controller, cache)
            .Collect(new(Helpers.HostId, first.CursorAfter), Helpers.Now, "Security").Sample!.Payload["records"]!.AsArray();
        Assert.Empty(Next(sessions));
        Assert.Equal(0, calls);
        Assert.Empty(Next(new(Lookup, Interfaces)));
        Assert.Equal(1, calls);
        Assert.Equal(23, Next(new((_, _, _, _) => { calls++; throw new IOException(); }, Interfaces)).Count);
        Assert.Equal(2, calls);
    }

    [Fact]
    public void Uncertain_identity_remote_context_and_overlapping_rights_survive_intact()
    {
        var one = Read(2);
        string[] reads = [
            one.Replace("secret", Guid.NewGuid().ToString("B")),
            one.Replace("secret", "%{bf967a86-0de6-11d0-a285-00aa003049e2}"),
            one.Replace($"<Data Name=\"SubjectUserSid\">{Sid}</Data>", ""),
            one.Replace(Sid, Sid[..^1] + "2"), one.Replace(Sid, "S-1-5-18"), one.Replace(Sid, "invalid"),
            one.Replace("DC$", "OTHER$"), one.Replace("EXAMPLE", "OTHER"), one.Replace("dc.example", "other.example"),
            one.Replace("0x3e7", "0x457"), one.Replace("0x3e7", ""), one.Replace("0x10", "0x30"),
            Read(2, "<Data Name='IpAddress'>192.0.2.1</Data>"),
            Read(2, $"<Data Name='SubjectUserSid'>{Sid}</Data>"),
            Read(2, $"<Data Name='Properties'>{Replication}</Data>"),
            Read(2, $"<Data Name='Properties'>{Laps:B}</Data>") ];
        foreach (var xml in reads)
        {
            var sample = Module([xml], Local, ServiceSession()).Collect(null, Helpers.Now, "Security").Sample!;
            Assert.Equal(xml, Assert.Single(sample.Payload["records"]!.AsArray())!["payload"]!["xml"]!.ToString());
        }
        Assert.Single(Module([one], null).Collect(null, Helpers.Now, "Security").Sample!.Payload["records"]!.AsArray());
    }

    [Fact]
    public void Network_logon_vetoes_self_read_even_when_it_follows_the_read_in_the_batch()
    {
        var logon = Read(2, "<Data Name='TargetLogonId'>0x3e7</Data><Data Name='LogonType'>3</Data>")
            .Replace(">4662<", ">4624<");
        var sample = Module([Read(1), logon], Local).Collect(null, Helpers.Now, "Security").Sample!;
        Assert.Equal(2, sample.Payload["records"]!.AsArray().Count);
        Assert.Equal(0, sample.FilteredCount);
    }

    [Theory]
    [InlineData(184)]
    [InlineData(480)]
    public void Minute_replay_restarts_from_filtered_checkpoint_and_keeps_other_events(int count)
    {
        var rows = Enumerable.Range(1, count).Select(id => Read(id + 1)).ToList();
        rows.InsertRange(128, [
            Read(130).Replace(Sid, Sid[..^1] + "2"),
            Read(131, $"<Data Name='Properties'>{Laps:B}</Data>").Replace("secret", "computer"),
            Read(132, $"<Data Name='Properties'>{Replication}</Data>"),
            Read(133).Replace(">4662<", ">5136<") ]);
        for (int i = 132; i < rows.Count; i++) rows[i] = Read(i + 2);
        CapturedPosition? saved = null;
        long filtered = 0;
        var sent = new List<int>();
        for (int offset = 0; offset < rows.Count; offset += 128)
        {
            var result = Module(rows, Local, ServiceSession()).Collect(saved, Helpers.Now, "Security");
            var sample = result.Sample!;
            var records = sample.Payload["records"]!.AsArray();
            if (offset == 0)
            {
                Assert.Empty(records);
                Assert.Equal("Security", result.CatchUpChannel);
                Assert.Equal("filtered", sample.ContinuityState);
                Assert.Equal(0, sample.LostCount);
                Assert.Null(sample.Payload["context"]!["ad_dc"]![DcBackupKeyAudit.Inventory]);
            }
            Assert.Equal(Math.Min(offset + 128, rows.Count) + 1, DcCursor.Parse(sample.CursorAfter).Progress["Security"].RecordId);
            saved = new(Helpers.HostId, sample.CursorAfter);
            filtered += (long)sample.FilteredCount;
            sent.AddRange(records.Select(row => int.Parse(row!["record_id"]!.ToString())));
        }
        Assert.Equal(count, filtered);
        Assert.Equal([130, 131, 132, 133], sent);
    }

    private const string Group = DcAuditPlan.DpapiBackupKey;
    private const string Other = "S:(AU;FA;RP;;;AU)";
    private readonly string _directory = Helpers.TempDirectory();
    private readonly DcWindowsAuditTests.AuditApi _api = new();
    public void Dispose() => Directory.Delete(_directory, true);

    private string AddKey(string suffix, string sddl = Other)
    {
        string name = $"{Group}/{Guid.NewGuid():D}";
        _api.Secrets[name] = sddl;
        _api.Names[name] = $"CN=BCKUPKEY_{suffix} Secret,CN=System,DC=example,DC=test";
        return name;
    }

    private JsonObject Reconcile(bool consent)
    {
        var control = CollectionControl.Parse(new JsonObject {
            ["manage_windows_audit"] = true, ["dc_audit_groups"] = new JsonArray(Group),
            [DcAuditPlan.BackupKeyConsent] = consent
        });
        var policy = new AgentPolicy(3, control, [], new JsonObject(), null, null);
        // Reopen the on-disk journal on each pass, including revoke.
        return new WindowsAuditManager(_directory, new PhysicalDurableFiles(), _api).Reconcile(policy, Helpers.Now);
    }

    [Fact]
    public void Four_existing_keys_require_six_cold_directory_requests_and_none_while_cached()
    {
        if (!OperatingSystem.IsWindows()) return;
        _api.Secrets[Group] = WindowsAuditApi.WithDirectoryMask(Group, Other, 1, _api.SecretClass);
        foreach (var suffix in new[] { "P", "PREFERRED", Guid.NewGuid().ToString("B"), Guid.NewGuid().ToString("B") })
            AddKey(suffix, Other + "(AU;SA;RPCR;;;WD)");
        var cache = new DirectoryReads(() => 0);
        int requests = 0;
        JsonObject Bind(JsonObject request)
        {
            requests++;
            if (request["listBackupKeys"] is not null)
                return new() { ["objects"] = DcBackupKeyAudit.Report(_api.BackupKeyObjects()) };
            var key = request["backupKey"]?.ToString();
            return new()
            {
                ["domain"] = "DC=example,DC=test", ["identity"] = key ?? Guid.NewGuid().ToString("D"),
                ["secretClass"] = _api.SecretClass.ToString("D"),
                ["sddl"] = _api.Secrets[key is null ? Group : $"{Group}/{key}"]
            };
        }
        var native = new WindowsAuditApi { DirectoryRequest = request => cache.Run(request, Bind) };
        void Pass()
        {
            var keys = native.BackupKeyObjects();
            Assert.Equal(1, native.ReadDcSetting(Group));
            foreach (var key in keys) Assert.Equal(1, native.ReadDcSetting($"{Group}/{key:D}"));
        }
        Pass();
        Assert.Equal(6, requests);
        Pass();
        Assert.Equal(6, requests);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Consent_covers_existing_keys_and_revoke_preserves_external_entries(bool externalContainer)
    {
        if (!OperatingSystem.IsWindows()) return;
        var container = externalContainer ? WindowsAuditApi.WithDirectoryMask(Group, Other, 1, _api.SecretClass) : Other;
        _api.Secrets[Group] = container;
        string[] keys = [AddKey("P"), AddKey("PREFERRED"), AddKey(Guid.NewGuid().ToString("B")),
            AddKey(Guid.NewGuid().ToString("B"), Other + "(AU;IDSA;RP;;;WD)")];
        // SLIQA-DC01, 17 Dec, during.jsonl. The drill recorded no direct ACE.
        var inherited = AddKey("INHERITED", Other + $"(OU;CIIDSA;RPCR;;{_api.SecretClass:D};WD)");
        var external = AddKey("EXTERNAL", Other + "(AU;SA;RPCR;;;WD)");
        var original = new Dictionary<string, string>(_api.Secrets);
        Reconcile(false);
        Assert.Empty(_api.Writes);

        var row = DcBackupKeyAudit.Setting(Reconcile(true))!;
        Assert.Equal("ok", row["state"]!.ToString());
        Assert.Equal(1, _api.ReadDcSetting(Group));
        foreach (var key in keys)
        {
            var acl = new RawSecurityDescriptor(_api.Secrets[key]).SystemAcl!;
            var ace = Assert.Single(acl.OfType<CommonAce>(), entry => OperatingSystem.IsWindows()
                && entry.AceFlags == AceFlags.SuccessfulAccess);
            Assert.Equal(AceQualifier.SystemAudit, ace.AceQualifier);
            Assert.Equal(0x110, ace.AccessMask);
            Assert.True(ace.SecurityIdentifier.IsWellKnown(WellKnownSidType.WorldSid));
            Assert.False(ace.IsInherited);
        }
        Assert.DoesNotContain(inherited, _api.Writes);
        Assert.DoesNotContain(external, _api.Writes);
        _api.Writes.Clear();
        Reconcile(true);
        Assert.Empty(_api.Writes);

        const string added = "(AU;SA;WP;;;WD)";
        _api.Secrets[keys[0]] += added;
        original[keys[0]] += added;
        Reconcile(false);
        Assert.DoesNotContain(inherited, _api.Writes);
        Assert.DoesNotContain(external, _api.Writes);
        foreach (var (name, sddl) in original) Assert.Equal(sddl, _api.Secrets[name]);
    }

    [Fact]
    public void Inherited_coverage_is_effective_only_on_the_key_and_never_removed()
    {
        if (!OperatingSystem.IsWindows()) return;
        // SLIQA-DC01 during.jsonl, varying one permission or scope at a time.
        var entry = $"(OU;CIIDSA;RPCR;;{_api.SecretClass:D};WD)";
        var name = AddKey("P", Other + entry);
        Assert.True(WindowsAuditApi.CoversBackupKey(Other + entry));
        Assert.False(WindowsAuditApi.CoversBackupKey(Other + entry.Replace("CIID", "CIIOID")));
        Assert.False(WindowsAuditApi.CoversBackupKey(Other + entry.Replace("RPCR", "RP")));
        Assert.False(WindowsAuditApi.CoversBackupKey(Other + entry.Replace("WD)", "SY)")));
        Assert.False(WindowsAuditApi.CoversBackupKey(Other + entry.Replace(";;", $";{Guid.NewGuid():D};")));
        var both = WindowsAuditApi.WithDirectoryMask(name, Other + entry, 1);
        var restored = WindowsAuditApi.WithDirectoryMask(name, both, 0);
        Assert.True(WindowsAuditApi.CoversBackupKey(restored));
        Assert.Equal(0, WindowsAuditApi.DirectoryAuditMask(name, restored));
    }

    [Theory]
    [InlineData("SACL read")]
    [InlineData("SACL write")]
    public void Key_failure_blocks_consent_and_reports_the_safe_step_and_hresult(string step)
    {
        // A preconfigured container must not hide a failure on an existing key.
        _api.Settings[Group] = 1;
        var key = AddKey("P");
        var failure = new BackupKeyAuditException(step, unchecked((int)0x80072020), "COMException");
        if (step == "SACL read") _api.ReadFailures[key] = failure;
        else _api.WriteFailure = failure;
        var report = Reconcile(true);
        Assert.Equal("blocked", report["windows_audit"]!["management_state"]!.ToString());
        Assert.Null(DcBackupKeyAudit.Setting(report)!["enabled"]);
        Assert.Equal($"Windows audit read-back failed. DPAPI backup key {step} (COMException, HRESULT 0x80072020).", _api.BackupError);
        _api.ReadFailures.Clear();
        _api.WriteFailure = null;
        Reconcile(true);
        Assert.Null(_api.BackupError);
        Assert.Equal(1, _api.ReadDcSetting(key));
    }
}
