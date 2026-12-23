using System.Runtime.Versioning;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Tests.Support;
using Sli.Agent.Windows;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class WorkstationFolderAuditTests : IDisposable
{
    private readonly string _dir = Helpers.TempDirectory();
    private readonly PhysicalDurableFiles _files = new();
    public void Dispose() => Directory.Delete(_dir, true);

    private static JsonObject TargetJson(
        string id = "11111111-1111-1111-1111-111111111111",
        string path = @"C:\Finance\Reports",
        bool recursive = true,
        bool read = true,
        bool writeDelete = true,
        bool permissions = true,
        bool denials = true) => new()
    {
        ["target_id"] = id,
        ["path"] = path,
        ["recursive"] = recursive,
        ["audit_read"] = read,
        ["audit_write_delete"] = writeDelete,
        ["audit_permissions"] = permissions,
        ["audit_denials"] = denials,
    };

    private static AgentPolicy WorkstationAgentPolicy(JsonArray? targets = null, string state = "active")
    {
        var config = new JsonObject
        {
            ["policy_revision"] = "1",
            ["families"] = new JsonObject
            {
                ["logons"] = true,
                ["processes"] = false,
                ["usb"] = false,
                ["local_admins"] = false,
                ["protection"] = false,
            },
        };
        if (targets is not null)
            config["folder_audit_targets"] = targets.DeepClone();

        var body = new JsonObject
        {
            ["agent_id"] = Helpers.AgentId,
            ["policy_revision"] = 1,
            ["collection_policy"] = new JsonObject
            {
                ["state"] = state,
                ["interval_seconds"] = 60,
                ["batch_size"] = 32,
                ["rate_limit_per_minute"] = 120,
            },
            ["assigned_modules"] = new JsonArray(new JsonObject
            {
                ["module_id"] = WorkstationsModule.ModuleId,
                ["enabled"] = true,
                ["config"] = config,
            }),
        };
        return AgentPolicy.Parse(body, Helpers.AgentId, EventCatalog.Load());
    }

    private sealed class RowsSource(List<EventRow> rows) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) =>
            new(rows.Where(r => progress.RecordId is null || r.RecordId > progress.RecordId).Take(limit).ToList());
    }

    private static EventRow SecurityEvent(
        long recordId,
        int eventId,
        string? objectName,
        string subjectSid = "S-1-5-21-1-2-3-1001",
        string subjectName = "alice",
        string? accessMask = "0x1",
        string keywords = "0x8020000000000000",
        string objectType = "File",
        string handleId = "0x44",
        string processId = "0x10")
    {
        XNamespace ns = EventXml.Namespace;
        var eventData = new XElement(ns + "EventData",
            new XElement(ns + "Data", new XAttribute("Name", "ObjectServer"), "Security"),
            new XElement(ns + "Data", new XAttribute("Name", "ObjectType"), objectType),
            new XElement(ns + "Data", new XAttribute("Name", "SubjectUserSid"), subjectSid),
            new XElement(ns + "Data", new XAttribute("Name", "SubjectUserName"), subjectName),
            new XElement(ns + "Data", new XAttribute("Name", "ProcessId"), processId),
            new XElement(ns + "Data", new XAttribute("Name", "HandleId"), handleId));
        if (objectName is not null)
            eventData.Add(new XElement(ns + "Data", new XAttribute("Name", "ObjectName"), objectName));
        if (accessMask is not null)
            eventData.Add(new XElement(ns + "Data", new XAttribute("Name", "AccessMask"), accessMask));

        var root = new XElement(ns + "Event",
            new XElement(ns + "System",
                new XElement(ns + "Provider", new XAttribute("Name", WorkstationPolicy.Providers[0])),
                new XElement(ns + "EventID", eventId),
                new XElement(ns + "Keywords", keywords),
                new XElement(ns + "EventRecordID", recordId),
                new XElement(ns + "TimeCreated", new XAttribute("SystemTime", "2026-10-01T01:02:03.0000000Z")),
                new XElement(ns + "Channel", "Security")),
            eventData);
        return new EventRow(root.ToString(SaveOptions.DisableFormatting), $"bookmark-{recordId}", recordId);
    }

    private sealed class FakeFolderState
    {
        public string ObjectId { get; set; } = "vol1:0:100";
        public string ObjectType { get; set; } = "directory";
        public string OwnerSid { get; set; } = "S-1-5-32-544";
        public string Dacl { get; set; } = "D:(A;;FA;;;BA)";
        public string Sacl { get; set; } = "S:";
        public string EmptyReadback { get; init; } = "S:";
        public bool IsReparsePoint { get; set; }
        public uint? NativeOpenError { get; set; }
        public bool ThrowDirectoryNotFound { get; set; }
    }

    private sealed class FakeFileAuditApi : IFileAuditApi
    {
        public Dictionary<string, FakeFolderState> Folders { get; } = new(StringComparer.OrdinalIgnoreCase);
        public string PreflightResult { get; set; } = "ok";
        public (bool Succeeded, int AceCount, uint Status)? GlobalQuery { get; init; }
        public string? GlobalSaclState { get; private set; }
        public Func<string, string, IFileAuditObject>? OpenNative { get; init; }
        public List<string> OpenedPaths { get; } = [];
        public List<(string Path, string Sacl)> Writes { get; } = [];
        public Action<string, string>? OnBeforeWrite { get; set; }
        public bool FailReadback { get; set; }

        public string Preflight(JsonArray roots) => throw new InvalidOperationException("Legacy file-audit command");
        public string Preflight(JsonArray roots, bool describeReadErrors)
        {
            if (GlobalQuery is not { } query) return PreflightResult;
            var result = GlobalFileSaclPreflight.Evaluate(query.Succeeded, query.AceCount, query.Status);
            GlobalSaclState = result.State;
            return result.BlockReason ?? PreflightResult;
        }
        public Dictionary<string, int> QueryMasks(IReadOnlyCollection<string> guids) => guids.ToDictionary(g => g, _ => 3);
        public JsonObject Share(string name, string root) => throw new NotSupportedException();
        public JsonObject LocalGroups(int limit, bool allowUnresolvedSid = false) => throw new NotSupportedException();

        public IFileAuditObject Open(string path, string root)
        {
            OpenedPaths.Add(path);
            if (OpenNative is not null) return OpenNative(path, root);
            if (!Folders.TryGetValue(path, out var folder))
                throw new FileAuditNativeReadException("file_audit_path_unavailable", 3);
            if (folder.ThrowDirectoryNotFound)
                throw new DirectoryNotFoundException(path);
            if (folder.NativeOpenError is { } err)
                throw new FileAuditNativeReadException("file_audit_path_unavailable", err);
            if (folder.IsReparsePoint)
                throw new AgentException("file_audit_reparse_point");
            return new FakeFileObject(path, folder, this);
        }

        private sealed class FakeFileObject(string path, FakeFolderState state, FakeFileAuditApi api) : IFileAuditObject
        {
            public JsonObject Describe() => new()
            {
                ["object_id"] = state.ObjectId,
                ["object_type"] = state.ObjectType,
                ["owner_sid"] = state.OwnerSid,
                ["dacl"] = state.Dacl,
                ["sacl"] = state.Sacl,
                ["sacl_protected"] = false,
            };

            public string Plan(JsonArray aces)
            {
                if (aces.Count == 0) return state.Sacl;
                var tokens = aces.OfType<JsonObject>().Select(a =>
                    $"({a["sid"]}:{a["flags"]}:{a["mask"]})");
                var addition = string.Concat(tokens);
                if (state.Sacl.Contains(addition, StringComparison.Ordinal))
                    return state.Sacl;
                return (state.Sacl == "S:" ? "S:" : state.Sacl) + addition;
            }

            public string ExpectedSacl(string value) => value;

            public void SetSacl(string value)
            {
                api.OnBeforeWrite?.Invoke(path, value);
                api.Writes.Add((path, value));
                if (!api.FailReadback)
                    state.Sacl = value == "S:" ? state.EmptyReadback : value;
            }

            public IEnumerable<string> Children() => [];
            public bool InheritedFrom(string previous, string applied) => false;
            public void Dispose() { }
        }
    }

    [Fact]
    public void DomainPolicyPreventsFolderMaskWrites()
    {
        var audit = new WindowsAuditTests.Api { DomainPolicy = true };
        audit.Values[WorkstationFolderAudit.FileSystemAuditGuid] = 0;
        var native = new WindowsAuditManager(_dir, _files, audit);
        native.Reconcile(WorkstationAgentPolicy(new JsonArray(TargetJson())), Helpers.Now);
        Assert.Equal(0, audit.Writes);
    }

    [Fact]
    public void PolicyParsingHandlesEmptyLegacyAndPopulatedTargets()
    {
        var legacy = WorkstationPolicy.Parse(new JsonObject());
        Assert.Empty(legacy.FolderAuditTargets);
        Assert.False(legacy.HasValidFolderAuditTargets);

        var nullTargets = WorkstationPolicy.Parse(new JsonObject { ["folder_audit_targets"] = null });
        Assert.Empty(nullTargets.FolderAuditTargets);

        var populated = WorkstationPolicy.Parse(new JsonObject
        {
            ["folder_audit_targets"] = new JsonArray(TargetJson(recursive: false, read: true, writeDelete: false, permissions: true, denials: false)),
        });
        var target = Assert.Single(populated.FolderAuditTargets);
        Assert.Equal("11111111-1111-1111-1111-111111111111", target.TargetId);
        Assert.Equal(@"C:\Finance\Reports", target.Path);
        Assert.False(target.Recursive);
        Assert.True(target.AuditRead);
        Assert.False(target.AuditWriteDelete);
        Assert.True(target.AuditPermissions);
        Assert.False(target.AuditDenials);
        Assert.True(populated.HasValidFolderAuditTargets);

        var tooMany = new JsonArray();
        for (int i = 0; i < 17; i++)
            tooMany.Add(TargetJson(id: $"target-{i}", path: $@"C:\Finance\Folder{i}"));
        Assert.Throws<AgentException>(() => WorkstationPolicy.Parse(new JsonObject { ["folder_audit_targets"] = tooMany }));

        var duplicateIds = new JsonArray(
            TargetJson(id: "same-id", path: @"C:\Finance\A"),
            TargetJson(id: "same-id", path: @"C:\Finance\B"));
        Assert.Throws<AgentException>(() => WorkstationPolicy.Parse(new JsonObject { ["folder_audit_targets"] = duplicateIds }));
    }

    [Theory]
    [InlineData(@"C:\", false)]
    [InlineData(@"C:\Windows", false)]
    [InlineData(@"C:\Windows\System32", false)]
    [InlineData(@"C:\Program Files", false)]
    [InlineData(@"C:\Program Files\Vendor", false)]
    [InlineData(@"C:\Program Files (x86)", false)]
    [InlineData(@"d:\PROGRAM FILES (Arm)", false)]
    [InlineData(@"C:\Program Files (x86)\Vendor", false)]
    [InlineData(@"C:\ProgramData", false)]
    [InlineData(@"C:\ProgramData\Vendor", false)]
    [InlineData(@"C:\System Volume Information\Restore", false)]
    [InlineData(@"C:\$Recycle.Bin\S-1-5", false)]
    [InlineData(@"\\server\share\folder", false)]
    [InlineData(@"\\?\C:\Finance\Reports", false)]
    [InlineData(@"C:\Finance\..\Secret", false)]
    [InlineData(@"C:\Finance\.", false)]
    [InlineData(@"C:\Users", false)]
    [InlineData(@"C:\Users\", false)]
    [InlineData(@"C:\Finance", true)]
    [InlineData(@"C:\Data\", true)]
    [InlineData(@"C:\Users\alice", true)]
    [InlineData(@"C:/Finance/Reports", false)]
    [InlineData(@"C:\Finance\Reports:stream", false)]
    [InlineData(@"C:\Finance\Reports", true)]
    [InlineData(@"C:\Finance\Reports\", true)]
    [InlineData(@"C:\Users\alice\Documents", true)]
    [InlineData(@"d:\Shares\HR", true)]
    public void PathValidatorEnforcesStrictLocalFolderSafety(string path, bool expectedValid)
    {
        bool actual = WorkstationFolderAudit.TryValidatePath(path, out var normalized, out var reason);
        Assert.Equal(expectedValid, actual);
        if (expectedValid)
            Assert.NotEmpty(normalized);
        else
            Assert.NotEmpty(reason);
    }

    [Fact]
    public void ValidateTargetsRejectsMoreThanSixteenTargets()
    {
        var targets = Enumerable.Range(0, 17)
            .Select(i => new WorkstationFolderAuditTarget($"id-{i}", $@"C:\Finance\Dir{i}", true, true, true, true, true))
            .ToArray();
        Assert.False(WorkstationFolderAudit.ValidateTargets(targets, out var reason));
        Assert.Equal("too_many_targets", reason);
    }

    [Fact]
    public void DesiredAcesMapFlagsAndRecursionExactly()
    {
        var recursiveAll = new WorkstationFolderAuditTarget("t1", @"C:\Finance\Reports", true, true, true, true, true);
        var aces = WorkstationFolderAudit.BuildDesiredAces(recursiveAll);
        Assert.Equal(2, aces.Count);
        Assert.Equal("S-1-1-0", aces[0]!["sid"]!.GetValue<string>());
        Assert.Equal(3 | 64, aces[0]!["flags"]!.GetValue<int>()); // ObjectInherit | ContainerInherit | SuccessfulAccess
        Assert.Equal(WorkstationFolderAudit.AllAuditRightsMask, aces[0]!["mask"]!.GetValue<int>());
        Assert.Equal(3 | 128, aces[1]!["flags"]!.GetValue<int>()); // ObjectInherit | ContainerInherit | FailedAccess
        Assert.Equal(WorkstationFolderAudit.AllAuditRightsMask, aces[1]!["mask"]!.GetValue<int>());

        var nonRecursiveWriteOnly = new WorkstationFolderAuditTarget("t2", @"C:\Finance\Reports", false, false, true, false, false);
        var writeAces = WorkstationFolderAudit.BuildDesiredAces(nonRecursiveWriteOnly);
        var single = Assert.Single(writeAces)!;
        Assert.Equal(64, single["flags"]!.GetValue<int>()); // None | SuccessfulAccess
        Assert.Equal(WorkstationFolderAudit.WriteDeleteRightsMask, single["mask"]!.GetValue<int>());
    }

    [Theory]
    [InlineData(false, 0, 2, "absent", "active", null)]
    [InlineData(true, 0, 0, "absent", "active", null)]
    [InlineData(true, 1, 0, "present", "gpo_conflict", "global_sacl_present")]
    [InlineData(false, 0, 5, "unknown", "error", "global_sacl_unknown")]
    public void WorkstationPreflightOnlyOpensFoldersWhenGlobalSaclIsAbsent(
        bool succeeded, int aceCount, int status, string state, string expectedStatus, string? detail)
    {
        const string path = @"C:\Data";
        var api = new FakeFileAuditApi { GlobalQuery = (succeeded, aceCount, (uint)status) };
        api.Folders[path] = new FakeFolderState();
        var manager = new WorkstationFolderAuditManager(_dir, _files, api);
        var policy = WorkstationAgentPolicy(new JsonArray(TargetJson(path: path)));
        var row = Assert.Single(manager.Reconcile(policy, Helpers.Now))!;
        Assert.Equal(state, api.GlobalSaclState);
        Assert.Equal(expectedStatus, row["status"]!.ToString());
        Assert.Equal(detail, row["detail"]?.ToString());
        if (state == "absent")
            Assert.Equal(path, Assert.Single(api.Writes).Path);
        else
            Assert.Empty(api.OpenedPaths);
    }

    [Theory]
    [InlineData("S:AI", true)]
    [InlineData("S:P", false)]
    [InlineData("S:(AU;SA;FA;;;BA)", false)]
    public void RestoreOnlyReleasesOwnershipForEquivalentEmptySacl(string readback, bool restored)
    {
        const string path = @"C:\Data";
        var api = new FakeFileAuditApi();
        api.Folders[path] = new FakeFolderState { EmptyReadback = readback };
        var manager = new WorkstationFolderAuditManager(_dir, _files, api);
        var policy = WorkstationAgentPolicy(new JsonArray(TargetJson(path: path)));
        Assert.Equal("active", Assert.Single(manager.Reconcile(policy, Helpers.Now))!["status"]!.ToString());
        manager.Reconcile(WorkstationAgentPolicy(), Helpers.Now.AddMinutes(1));
        Assert.Equal(readback, api.Folders[path].Sacl);
        var targets = JsonNode.Parse(File.ReadAllText(Path.Combine(_dir, "workstation-folder-audit.json")))!["targets"]!;
        if (restored)
            Assert.Empty(targets.AsObject());
        else
            Assert.Equal("conflict", targets[path]!["phase"]!.ToString());
    }

    [WindowsAdminFact]
    [SupportedOSPlatform("windows")]
    public void WorkstationRestoresNativeTempFolderSaclOnRemoval()
    {
        string path = Directory.CreateDirectory(Path.Combine(_dir, "Data")).FullName;
        var native = new NativeFileAuditApi();
        JsonObject ReadFolder()
        {
            using var folder = native.Open(path, path);
            return folder.Describe();
        }

        var before = ReadFolder();
        var api = new FakeFileAuditApi { OpenNative = native.Open, GlobalQuery = (false, 0, 2) };
        var manager = new WorkstationFolderAuditManager(_dir, _files, api);
        var policy = WorkstationAgentPolicy(new JsonArray(TargetJson(path: path)));
        var row = Assert.Single(manager.Reconcile(policy, Helpers.Now))!;
        Assert.Equal("active", row["status"]!.ToString());
        var applied = ReadFolder();

        manager.Reconcile(WorkstationAgentPolicy(), Helpers.Now.AddMinutes(1));
        var restored = ReadFolder();
        foreach (string key in new[] { "object_id", "dacl", "owner_sid", "sacl_protected" })
        {
            Assert.Equal(before[key]!.ToString(), applied[key]!.ToString());
            Assert.Equal(before[key]!.ToString(), restored[key]!.ToString());
        }
        static string AuditEntries(JsonObject row)
        {
            var sddl = row["sacl"]!.ToString();
            var start = sddl.IndexOf('(');
            return start < 0 ? "" : sddl[start..];
        }
        Assert.NotEqual(AuditEntries(before), AuditEntries(applied));
        Assert.Equal(AuditEntries(before), AuditEntries(restored));
        Assert.Empty(JsonNode.Parse(File.ReadAllText(Path.Combine(_dir, "workstation-folder-audit.json")))!["targets"]!.AsObject());
    }

    [Fact]
    public void ReconcilerAppliesSaclLeavingDaclUntouchedPersistsBeforeWriteIsIdempotentAndRestoresCleanly()
    {
        var api = new FakeFileAuditApi();
        api.Folders[@"C:\Finance\Reports"] = new FakeFolderState
        {
            Dacl = "D:(A;;FA;;;BA)(A;;0x1200a9;;;AU)",
            OwnerSid = "S-1-5-32-544",
            Sacl = "S:(AU;SA;WP;;;WD)", // pre-existing unrelated SACL ACE must survive rollback
        };

        var manager = new WorkstationFolderAuditManager(_dir, _files, api);
        var stateFile = Path.Combine(_dir, "workstation-folder-audit.json");
        string? persistedDuringWrite = null;
        api.OnBeforeWrite = (_, _) => persistedDuringWrite = File.ReadAllText(stateFile);

        var policy = WorkstationAgentPolicy(new JsonArray(TargetJson()));
        var first = manager.Reconcile(policy, Helpers.Now);
        var row = Assert.Single(first)!;
        Assert.Equal("active", row["status"]!.GetValue<string>());
        Assert.Null(row["detail"]);
        Assert.Single(api.Writes);

        // State was persisted BEFORE SetSacl ran, with previous baseline and pending phase.
        Assert.NotNull(persistedDuringWrite);
        var preWriteState = JsonNode.Parse(persistedDuringWrite!)!["targets"]![@"C:\Finance\Reports"]!;
        Assert.Equal("pending", preWriteState["phase"]!.GetValue<string>());
        Assert.Equal("S:(AU;SA;WP;;;WD)", preWriteState["previous"]!.GetValue<string>());

        // After readback, phase is confirmed and DACL/Owner are untouched.
        var confirmedState = JsonNode.Parse(File.ReadAllText(stateFile))!["targets"]![@"C:\Finance\Reports"]!;
        Assert.Equal("confirmed", confirmedState["phase"]!.GetValue<string>());
        Assert.Equal("D:(A;;FA;;;BA)(A;;0x1200a9;;;AU)", api.Folders[@"C:\Finance\Reports"].Dacl);
        Assert.Equal("S-1-5-32-544", api.Folders[@"C:\Finance\Reports"].OwnerSid);
        Assert.StartsWith("S:(AU;SA;WP;;;WD)(S-1-1-0:", api.Folders[@"C:\Finance\Reports"].Sacl);
        Assert.False(File.Exists(Path.Combine(_dir, "state.json")));

        // Repeat reconcile is idempotent (0 additional writes).
        var second = manager.Reconcile(policy, Helpers.Now.AddMinutes(1));
        Assert.Equal("active", Assert.Single(second)!["status"]!.GetValue<string>());
        Assert.Single(api.Writes);

        // Removing the target restores ONLY SLI's ACE, keeping pre-existing SACL intact.
        var revoked = WorkstationAgentPolicy(new JsonArray());
        var afterRevoke = manager.Reconcile(revoked, Helpers.Now.AddMinutes(2));
        Assert.Empty(afterRevoke);
        Assert.Equal(2, api.Writes.Count);
        Assert.Equal("S:(AU;SA;WP;;;WD)", api.Folders[@"C:\Finance\Reports"].Sacl);
        Assert.Equal("D:(A;;FA;;;BA)(A;;0x1200a9;;;AU)", api.Folders[@"C:\Finance\Reports"].Dacl);
        var emptyState = JsonNode.Parse(File.ReadAllText(stateFile))!["targets"]!.AsObject();
        Assert.Empty(emptyState);
    }

    [Fact]
    public void RestoreGuardRefusesToOverwriteExternalSaclDrift()
    {
        var api = new FakeFileAuditApi();
        api.Folders[@"C:\Finance\Reports"] = new FakeFolderState { Sacl = "S:" };
        var manager = new WorkstationFolderAuditManager(_dir, _files, api);

        Assert.Equal("active", Assert.Single(manager.Reconcile(WorkstationAgentPolicy(new JsonArray(TargetJson())), Helpers.Now))!["status"]!.GetValue<string>());
        Assert.Single(api.Writes);

        // Simulate external admin changing the SACL directly.
        api.Folders[@"C:\Finance\Reports"].Sacl = "S:(AU;SA;FA;;;BA)";
        manager.Reconcile(WorkstationAgentPolicy(new JsonArray()), Helpers.Now.AddMinutes(1));

        // RestoreGuard must refuse to clobber the external SACL.
        Assert.Single(api.Writes);
        Assert.Equal("S:(AU;SA;FA;;;BA)", api.Folders[@"C:\Finance\Reports"].Sacl);
        var saved = JsonNode.Parse(File.ReadAllText(Path.Combine(_dir, "workstation-folder-audit.json")))!["targets"]![@"C:\Finance\Reports"]!;
        Assert.Equal("conflict", saved["phase"]!.GetValue<string>());
    }

    [Fact]
    public void ReconcilerHandlesMissingPathReparsePointBlockedPathGpoConflictAndPausedSafely()
    {
        var api = new FakeFileAuditApi();
        api.Folders[@"C:\Finance\Missing"] = new FakeFolderState { NativeOpenError = 3 };
        api.Folders[@"C:\Finance\Junction"] = new FakeFolderState { IsReparsePoint = true };
        api.Folders[@"C:\Finance\Valid"] = new FakeFolderState();

        var targets = new JsonArray(
            TargetJson("t-blocked", @"C:\Windows\System32"),
            TargetJson("t-missing", @"C:\Finance\Missing"),
            TargetJson("t-reparse", @"C:\Finance\Junction"),
            TargetJson("t-valid", @"C:\Finance\Valid"));

        var manager = new WorkstationFolderAuditManager(_dir, _files, api);

        // Paused policy marks valid targets pending without writing SACLs.
        var paused = manager.Reconcile(WorkstationAgentPolicy(targets, state: "paused"), Helpers.Now);
        Assert.Empty(api.Writes);
        Assert.Equal("blocked_path", paused[0]!["status"]!.GetValue<string>());
        Assert.Equal("pending", paused[1]!["status"]!.GetValue<string>());
        Assert.Equal("pending", paused[2]!["status"]!.GetValue<string>());
        Assert.Equal("pending", paused[3]!["status"]!.GetValue<string>());

        // Active policy never opens blocked C:\Windows\System32 and classifies each target accurately.
        var active = manager.Reconcile(WorkstationAgentPolicy(targets, state: "active"), Helpers.Now);
        Assert.DoesNotContain(@"C:\Windows\System32", api.OpenedPaths);
        Assert.Equal("blocked_path", active[0]!["status"]!.GetValue<string>());
        Assert.Equal("path_not_found", active[1]!["status"]!.GetValue<string>());
        Assert.Equal("blocked_path", active[2]!["status"]!.GetValue<string>());
        Assert.Equal("reparse_point", active[2]!["detail"]!.GetValue<string>());
        Assert.Equal("active", active[3]!["status"]!.GetValue<string>());
        Assert.Single(api.Writes);

        // GPO conflict is reported as gpo_conflict without touching folders.
        api.PreflightResult = "managed_by_gpo";
        var gpoReport = manager.Reconcile(WorkstationAgentPolicy(new JsonArray(TargetJson("t-gpo", @"C:\Finance\GpoManaged"))), Helpers.Now.AddMinutes(1));
        Assert.Equal("gpo_conflict", Assert.Single(gpoReport)!["status"]!.GetValue<string>());
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void NativeWindowsAuditEnablesFileSystemPolicyAndReportsTargetsOnlyWhenPresent()
    {
        var auditApi = new WindowsAuditTests.Api();
        auditApi.Values[WorkstationFolderAudit.FileSystemAuditGuid] = 0;
        var fileApi = new FakeFileAuditApi();
        fileApi.Folders[@"C:\Finance\Reports"] = new FakeFolderState();

        var nativeAudit = new NativeWindowsAudit(_dir, _files, fileApi, auditApi);

        // Legacy policy without folder_audit_targets emits no folder_audit_targets field and does not touch 921d.
        var legacyReport = nativeAudit.Reconcile(WorkstationAgentPolicy(null), Helpers.Now)["windows_audit"]!.AsObject();
        Assert.False(legacyReport.ContainsKey(WorkstationFolderAudit.ReportKey));
        Assert.Equal(0, auditApi.Values[WorkstationFolderAudit.FileSystemAuditGuid]);

        // Active folder target enables File System audit policy (0cce921d = 3) and reports folder_audit_targets.
        var activeReport = nativeAudit.Reconcile(WorkstationAgentPolicy(new JsonArray(TargetJson())), Helpers.Now)["windows_audit"]!.AsObject();
        Assert.Equal(3, auditApi.Values[WorkstationFolderAudit.FileSystemAuditGuid]);
        var reported = Assert.Single(activeReport[WorkstationFolderAudit.ReportKey]!.AsArray())!;
        Assert.Equal("active", reported["status"]!.GetValue<string>());

        // Removal restores both SACL and 0cce921d.
        var removedReport = nativeAudit.Reconcile(WorkstationAgentPolicy(new JsonArray()), Helpers.Now.AddMinutes(1))["windows_audit"]!.AsObject();
        Assert.False(removedReport.ContainsKey(WorkstationFolderAudit.ReportKey));
        Assert.Equal(0, auditApi.Values[WorkstationFolderAudit.FileSystemAuditGuid]);
        Assert.Equal("S:", fileApi.Folders[@"C:\Finance\Reports"].Sacl);
    }

    [Fact]
    public void EmptyTargetsEmitZeroExtraEventQueriesAndRejectFileEvents()
    {
        var policy = WorkstationPolicy.Parse(new JsonObject { ["allow_event_ids"] = new JsonArray(4624) });
        var query = EventQueries.BuildWorkstation("Security", new ChannelProgress(1, "bm", Helpers.HostId), policy);
        Assert.DoesNotContain("4663", query);
        Assert.DoesNotContain("4660", query);
        Assert.DoesNotContain("4670", query);

        var source = new RowsSource([
            SecurityEvent(1, 4663, @"C:\Finance\Reports\q4.xlsx"),
            SecurityEvent(2, 4670, @"C:\Finance\Reports\q4.xlsx"),
            SecurityEvent(3, 4624, null),
        ]);
        var sample = new WorkstationsModule(Helpers.HostId, policy, source).Collect(null, Helpers.Now, "Security").Sample!;
        Assert.Equal([3L], sample.Payload["records"]!.AsArray().Select(r => r!["record_id"]!.GetValue<long>()).ToArray());
        Assert.Equal(2, sample.FilteredCount);
        Assert.False(JsonNode.Parse(sample.CursorAfter.Token)!.AsObject().ContainsKey("folder_rate"));
    }

    [Fact]
    public void ScopedCollectionRespectsRecursionExcludesSystemReadChatterAndCorrelatesDelete()
    {
        var config = new JsonObject
        {
            ["allow_event_ids"] = new JsonArray(4624),
            ["families"] = new JsonObject { ["logons"] = false, ["processes"] = false, ["usb"] = false, ["local_admins"] = false, ["protection"] = false },
            ["folder_audit_targets"] = new JsonArray(
                TargetJson("t-rec", @"C:\Finance\Reports", recursive: true),
                TargetJson("t-flat", @"C:\Legal\Contracts", recursive: false)),
        };
        var policy = WorkstationPolicy.Parse(config);
        Assert.True(policy.ChannelEnabled(0));
        var query = EventQueries.BuildWorkstation("Security", new ChannelProgress(1, "bm", Helpers.HostId), policy);
        Assert.Contains("EventID=4660", query);
        Assert.Contains("EventID=4658", query);
        Assert.Contains("EventID=4663", query);
        Assert.Contains("EventID=4670", query);

        var source = new RowsSource([
            SecurityEvent(1, 4663, @"C:\Finance\Reports\2026\q4.xlsx"),                               // admit: recursive match
            SecurityEvent(2, 4663, @"C:\Finance\ReportsOther\q4.xlsx"),                                // reject: sibling prefix
            SecurityEvent(3, 4663, @"C:\Legal\Contracts"),                                             // admit: exact non-recursive folder
            SecurityEvent(4, 4663, @"C:\Legal\Contracts\nda.docx"),                                    // reject: non-recursive child
            SecurityEvent(5, 4663, @"C:\Finance\Reports\q4.xlsx", "S-1-5-18", "SYSTEM", "0x1"),        // reject: SYSTEM read chatter
            SecurityEvent(6, 4663, @"C:\Finance\Reports\q4.xlsx", "S-1-5-21-1-2-3-50", "WS01$", "0x1"),// reject: machine$ read chatter
            SecurityEvent(7, 4663, @"C:\Finance\Reports\q4.xlsx", "S-1-5-18", "SYSTEM", "0x2"),        // admit: SYSTEM write
            SecurityEvent(8, 4670, @"C:\Finance\Reports\q4.xlsx", "S-1-5-21-1-2-3-50", "WS01$", null), // admit: machine$ perm change
            SecurityEvent(9, 4663, @"C:\Finance\Reports\old.xlsx", "S-1-5-21-1-2-3-1001", "alice", "0x10000", handleId: "0x99"), // admit: delete intent
            SecurityEvent(10, 4660, null, "S-1-5-21-1-2-3-1001", "alice", null, handleId: "0x99"),     // admit: correlated 4660
            SecurityEvent(11, 4660, null, accessMask: null, handleId: "0x123"),                         // admit without a path
            SecurityEvent(12, 4663, @"C:\Windows\System32\drivers\etc\hosts"),                         // reject: unrelated system path
        ]);

        var module = new WorkstationsModule(Helpers.HostId, policy, source);
        var sample = module.Collect(null, Helpers.Now).Sample!;
        var keptIds = sample.Payload["records"]!.AsArray().Select(r => r!["record_id"]!.GetValue<long>()).ToArray();
        Assert.Equal([1L, 3L, 7L, 8L, 9L, 10L, 11L], keptIds);
        Assert.Equal(5L, sample.FilteredCount);
    }

    private static Sample CollectAudit(Sample? previous, List<EventRow> rows, int seconds = 0)
    {
        var policy = WorkstationPolicy.Parse(new JsonObject { ["folder_audit_targets"] = new JsonArray(TargetJson()) });
        return new WorkstationsModule(Helpers.HostId, policy, new RowsSource(rows)).Collect(
            previous is null ? null : new CapturedPosition(previous.Generation, previous.CursorAfter),
            Helpers.Now.AddSeconds(seconds), "Security").Sample!;
    }

    private static string? Field(Sample sample, int index, string name) =>
        EventXml.ParseBounded(sample.Payload["records"]![index]!["payload"]!["xml"]!.GetValue<string>())
            .Descendants(XName.Get("Data", EventXml.Namespace)).SingleOrDefault(x => x.Attribute("Name")?.Value == name)?.Value;

    [Fact]
    public void DeleteSurvivesCursorRestartAndUnknownHandleKeepsItsIdentity()
    {
        const string path = @"C:\Finance\Reports\q4 & q3.xlsx";
        var first = CollectAudit(null, [SecurityEvent(29386, 4663, path, accessMask: "0x10000")]);
        var second = CollectAudit(first, [SecurityEvent(29387, 4660, null), SecurityEvent(29388, 4660, null, handleId: "0x55")], 1);
        Assert.Equal(path, Field(second, 0, "ObjectName"));
        Assert.Null(Field(second, 1, "ObjectName"));
        Assert.Equal("0x55", Field(second, 1, "HandleId"));
        Assert.Equal(0L, second.FilteredCount);
        Assert.Equal(0L, second.LostCount);
        Assert.Null(Field(CollectAudit(second, [SecurityEvent(29389, 4660, null)], 2), 0, "ObjectName"));
    }

    [Theory]
    [InlineData(true, 1)]
    [InlineData(false, 300)]
    public void ClosedAndExpiredHandlesDoNotAttributeDeletes(bool close, int seconds)
    {
        var first = CollectAudit(null, [SecurityEvent(1, 4663, @"C:\Finance\Reports\old.txt", accessMask: "0x10000")]);
        if (close) first = CollectAudit(first, [SecurityEvent(2, 4658, null)]);
        var last = CollectAudit(first, [SecurityEvent(3, 4660, null)], seconds);
        Assert.Null(Field(last, 0, "ObjectName"));
        Assert.Equal(0L, last.LostCount);
    }

    [Fact]
    public void OversizedFolderEventCountsAsALossAndAdvancesTheCursor()
    {
        var batch = CollectAudit(null, [SecurityEvent(1, 4660, null, subjectName: new string('x', 24000)),
            SecurityEvent(2, 4660, "-")]);
        Assert.Equal(1L, batch.LostCount);
        Assert.Equal("1", batch.Payload["context"]!["workstations"]!["dropped_by_event_id"]!["4660"]!.ToString());
        Assert.Equal("2", Assert.Single(batch.Payload["records"]!.AsArray())!["record_id"]!.ToString());
        Assert.Equal("gap", batch.ContinuityState);
    }

    [Fact]
    public void OnlyOldestHandleIsEvictedWhenTableFills()
    {
        int last = WorkstationFolderAudit.MaxDeleteHandles + 1;
        var first = CollectAudit(null, Enumerable.Range(1, last).Select(i =>
            SecurityEvent(i, 4663, $@"C:\Finance\Reports\{i}.txt", accessMask: "0x10000", handleId: $"{i}")).ToList());
        var second = CollectAudit(first, [SecurityEvent(last + 1, 4660, null, handleId: "1"),
            SecurityEvent(last + 2, 4660, null, handleId: "2"), SecurityEvent(last + 3, 4660, null, handleId: $"{last}")]);
        Assert.Null(Field(second, 0, "ObjectName"));
        Assert.Equal(@"C:\Finance\Reports\2.txt", Field(second, 1, "ObjectName"));
        Assert.Equal($@"C:\Finance\Reports\{last}.txt", Field(second, 2, "ObjectName"));
    }

    [Fact]
    public void PerTargetPerMinuteRateCapPreventsQueueFloodAndResetsNextMinute()
    {
        var policy = WorkstationPolicy.Parse(new JsonObject
        {
            ["folder_audit_targets"] = new JsonArray(
                TargetJson("t-busy", @"C:\Finance\Busy"),
                TargetJson("t-quiet", @"C:\Finance\Quiet")),
        });

        var rows = new List<EventRow>();
        for (int i = 1; i <= 5; i++)
            rows.Add(SecurityEvent(i, 4663, $@"C:\Finance\Busy\file{i}.txt"));
        rows.Add(SecurityEvent(6, 4663, @"C:\Finance\Quiet\doc.txt"));

        var module = new WorkstationsModule(Helpers.HostId, policy, new RowsSource(rows), folderAuditRateLimit: 3);
        var first = module.Collect(null, Helpers.Now, "Security").Sample!;
        Assert.Equal([1L, 2L, 3L, 6L], first.Payload["records"]!.AsArray().Select(r => r!["record_id"]!.GetValue<long>()).ToArray());
        Assert.Equal(2L, first.LostCount);
        Assert.Equal("gap", first.ContinuityState);

        // Same minute: busy folder remains capped, quiet folder still admits within its independent quota.
        var sameMinuteSource = new RowsSource([
            SecurityEvent(7, 4663, @"C:\Finance\Busy\file7.txt"),
            SecurityEvent(8, 4663, @"C:\Finance\Quiet\doc2.txt"),
        ]);
        var second = new WorkstationsModule(Helpers.HostId, policy, sameMinuteSource, folderAuditRateLimit: 3)
            .Collect(new CapturedPosition(first.Generation, first.CursorAfter), Helpers.Now.AddSeconds(20), "Security").Sample!;
        Assert.Equal([8L], second.Payload["records"]!.AsArray().Select(r => r!["record_id"]!.GetValue<long>()).ToArray());
        Assert.Equal(1L, second.LostCount);

        // Next minute: rate window resets for busy folder.
        var nextMinuteSource = new RowsSource([SecurityEvent(9, 4663, @"C:\Finance\Busy\file9.txt")]);
        var third = new WorkstationsModule(Helpers.HostId, policy, nextMinuteSource, folderAuditRateLimit: 3)
            .Collect(new CapturedPosition(second.Generation, second.CursorAfter), Helpers.Now.AddMinutes(1), "Security").Sample!;
        Assert.Equal([9L], third.Payload["records"]!.AsArray().Select(r => r!["record_id"]!.GetValue<long>()).ToArray());
        Assert.Equal(0L, third.LostCount);
    }
}
