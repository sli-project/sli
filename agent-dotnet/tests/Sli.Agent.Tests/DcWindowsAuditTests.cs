using System.Security.AccessControl;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Tests.Support;
using Sli.Agent.Windows;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class DcWindowsAuditTests : IDisposable
{
    private readonly string _directory = Helpers.TempDirectory();
    private readonly AuditApi _api = new();
    public void Dispose() => Directory.Delete(_directory, true);

    internal sealed class AuditApi : IWindowsAuditApi, IBackupKeyAuditDiagnostics
    {
        public Dictionary<string,int> Masks { get; } = [];
        public Dictionary<string,int?> Settings { get; } = new() { [DcAuditPlan.ScriptBlock] = null };
        public List<string> Writes { get; } = [];
        public Dictionary<string, string> Secrets { get; } = [];
        public Guid SecretClass { get; } = Guid.NewGuid();
        public Dictionary<string, string> Names { get; } = [];
        public Exception? SearchFailure { get; set; }
        public Dictionary<string, Exception> ReadFailures { get; } = [];
        public Exception? WriteFailure { get; set; }
        public string? BackupError { get; private set; }
        public void RecordBackupKeyError(string? error) => BackupError = error;
        public int InventoryCalls { get; private set; }
        public Guid[] BackupKeyObjects()
        {
            InventoryCalls++;
            if (SearchFailure is not null) throw SearchFailure;
            return Secrets.Keys.Where(DcAuditPlan.IsBackupKeyObject).Where(key => DcBackupKeyAudit.ReadObject(Names[key], "secret", "0x110", null) != null)
                .Select(key => Guid.Parse(key.Split('/')[1])).ToArray();
        }
        public List<string> Reads { get; } = [];
        public string Owner { get; set; } = "ok";
        public string AuditOwner { get; set; } = "ok";
        public Dictionary<string, string> Policies { get; } = [];
        public string Scope { get; set; } = "fixture";
        public (int Build, int Ubr)? Patch { get; set; }
        public (int Build, int Ubr)? ReadDcPatch() => Patch;
        public string DcSettingIdentity(string name) => Scope;
        public bool IsSystem { get; set; } = true;
        public HashSet<string> WrittenMasks { get; } = [];
        public Action? AfterSet { get; init; }
        public bool IgnoreMasks { get; set; }
        public bool IgnoreWrites { get; set; }
        public string? Absent { get; set; }
        public int? CommandLine { get; set; }
        public string CommandLineOwnership() => Owner;
        public bool? DomainAuditPolicy() => Policies.Count > 0;
        public string Ownership() => AuditOwner;
        public IReadOnlyDictionary<string, string> PolicyNames(IReadOnlyCollection<string> guids) => Policies;
        public Dictionary<string,int> Query(IReadOnlyCollection<string> guids) =>
            guids.ToDictionary(g => g, g => Masks.GetValueOrDefault(g));
        public void Set(IReadOnlyDictionary<string,int> changes)
        {
            if (IgnoreMasks) return;
            foreach (var pair in changes) Masks[pair.Key] = pair.Value;
            WrittenMasks.UnionWith(changes.Keys);
            AfterSet?.Invoke();
        }
        public bool InheritedBackupKeyAudit(string name) =>
            OperatingSystem.IsWindows() && Secrets.TryGetValue(name, out var acl) && WindowsAuditApi.CoversBackupKey(acl);
        public int? ReadDcSetting(string name)
        {
            Reads.Add(name);
            if (ReadFailures.TryGetValue(name, out var failure)) throw failure;
            if (OperatingSystem.IsWindows() && Secrets.TryGetValue(name, out string? sddl)) return WindowsAuditApi.DirectoryAuditMask(name, sddl, SecretClass);
            return name == Absent ? throw new NotSupportedException() : Settings.GetValueOrDefault(name, 0);
        }
        public string DcSettingOwnership(string name) => Owner;
        public void SetDcSetting(string name, int? expected, int? value)
        {
            if (Secrets.ContainsKey(name) && WriteFailure is not null) throw WriteFailure;
            Assert.Equal(expected, ReadDcSetting(name));
            Writes.Add(name);
            if (IgnoreWrites) return;
            if (OperatingSystem.IsWindows() && Secrets.TryGetValue(name, out string? sddl))
                Secrets[name] = WindowsAuditApi.WithDirectoryMask(name, sddl, value!.Value, SecretClass);
            else Settings[name] = value;
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Group_selection_under_domain_policy_never_changes_masks(bool enabledBeforePolicy)
    {
        var files = new PhysicalDurableFiles();
        var manager = new WindowsAuditManager(_directory, files, _api);
        JsonNode Pass(long revision, bool selected)
        {
            var policy = new AgentPolicy(revision, Profile(selected ? ["processes"] : []), [], new JsonObject(), null, null)
            {
                WindowsAuditV2 = true, WindowsAuditGroupOff = true,
                RemovedAuditGroups = selected ? [] : ["processes"]
            };
            return manager.Reconcile(policy, Helpers.Now)["windows_audit"]!;
        }

        if (enabledBeforePolicy)
        {
            Pass(1, true);
            Assert.NotEmpty(_api.WrittenMasks);
            _api.WrittenMasks.Clear();
        }
        var path = Path.Combine(_directory, "state.json");
        var original = files.ReadAll(path);
        if (enabledBeforePolicy) Assert.NotNull(original);
        _api.Policies[DcAuditPlan.Requirements(["logons"]).First().Guid] = "Example policy";
        _api.Masks.Clear();
        var rows = Pass(2, true)["families"]!["domain_controller"]!["required"]!.AsArray();
        Assert.Contains(rows, row => row!["state"]!.ToString() == "managed_by_gpo" && row["policy_name"] is null);
        Pass(3, false);
        Pass(4, true);
        manager = new WindowsAuditManager(_directory, files, _api);
        Pass(4, true);
        Assert.Empty(_api.WrittenMasks);
        Assert.Equal(original, files.ReadAll(path));
    }

    [Fact]
    public void Domain_policy_does_not_own_process_command_line()
    {
        var control = Profile("processes") with { AuditProcessCommandLine = true };
        _api.AuditOwner = "managed_by_gpo";
        _api.Policies[DcAuditPlan.Requirements(control.DcAuditGroups!).First().Guid] = "Example policy";
        _api.CommandLine = 0;
        Run(control);
        Assert.Equal(1, _api.CommandLine);
        Run(control with { AuditProcessCommandLine = false });
        Assert.Equal(0, _api.CommandLine);
        Assert.Empty(_api.WrittenMasks);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Policy_arrival_preserves_confirmed_masks_on_refresh_and_withdrawal(bool withdraw)
    {
        var control = Profile("processes");
        Run(control);
        var path = Path.Combine(_directory, "state.json");
        var before = File.ReadAllText(path);
        Assert.NotEmpty(_api.WrittenMasks);
        Assert.All(JsonNode.Parse(before)!["subcategories"]!.AsObject(), entry =>
        {
            Assert.Equal("confirmed", entry.Value!["phase"]!.ToString());
            Assert.Equal(0, entry.Value["previous"]!.GetValue<int>());
        });
        _api.WrittenMasks.Clear();
        _api.Policies["00000000-0000-0000-0000-000000000001"] = "Other audit settings";
        if (!withdraw) _api.Masks.Clear();
        for (int i = 0; i < 2; i++)
        {
            var report = Run(control with { ManageWindowsAudit = !withdraw });
            Assert.Equal("blocked", report["management_state"]!.ToString());
            if (!withdraw) Assert.All(report["families"]!["domain_controller"]!["required"]!.AsArray(),
                row => Assert.Equal("managed_by_gpo", row!["state"]!.ToString()));
            Assert.Empty(_api.WrittenMasks);
            Assert.Equal(before, File.ReadAllText(path));
        }
    }

    [Fact]
    public void Lab_file_masks_keep_owners_and_block_unlisted_changes()
    {
        if (!OperatingSystem.IsWindows()) return;
        // sample-lab-gpo-audit-1223.md sections 2 and 7. Only the matching rows of each export.
        const string header = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value";
        const string lab = """
            ,System,Lab,{0cce922f-69ae-11d9-bed3-505054503030},Success and Failure,,3
            ,System,Lab,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,,3
            """;
        const string sli = """
            ,System,SLI LAB,{0cce921d-69ae-11d9-bed3-505054503030},Success and Failure,,3
            ,System,SLI LAB,{0cce9224-69ae-11d9-bed3-505054503030},Success and Failure,,3
            ,System,SLI LAB,{0cce9244-69ae-11d9-bed3-505054503030},Success and Failure,,3
            ,System,SLI LAB,{0cce922f-69ae-11d9-bed3-505054503030},Success and Failure,,3
            ,System,SLI LAB,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,,3
            ,System,SLI LAB,{0cce9211-69ae-11d9-bed3-505054503030},Success and Failure,,3
            ,System,SLI LAB,{0cce9230-69ae-11d9-bed3-505054503030},Success and Failure,,3
            ,System,SLI LAB,{0cce9231-69ae-11d9-bed3-505054503030},Success and Failure,,3
            """;
        var masks = new Dictionary<string,int>();
        foreach (string suffix in new[] { "9215", "921d", "9224", "922f", "9244" })
        {
            var guid = $"0cce{suffix}-69ae-11d9-bed3-505054503030";
            masks[guid] = suffix == "922f" ? 1 : 3;
            _api.Masks[guid] = 3;
        }
        var profile = Profile("policy_changes", "processes", DcAuditPlan.Shares);
        var guids = DcAuditPlan.Requirements(profile.DcAuditGroups!).Select(item => item.Guid).Union(masks.Keys).ToArray();
        var native = new WindowsAuditApi();
        _api.AuditOwner = native.ResolvePolicies(["LAB-Audit", "SLI LAB-DC01 Audit"], name => (name,
            new Microsoft.VisualBasic.FileIO.TextFieldParser(new StringReader(header + "\r\n" + (name == "LAB-Audit" ? lab : sli)))), guids);
        foreach (var (guid, name) in native.PolicyNames(guids)) _api.Policies[guid] = name;
        var policy = new AgentPolicy(3, profile, [], new JsonObject(), null, null)
            { FileAuditMasks = masks };
        var audit = new WindowsAuditManager(_directory, new PhysicalDurableFiles(), _api);
        var rows = audit.Reconcile(policy, Helpers.Now)["windows_audit"]!["families"]!["domain_controller"]!["required"]!.AsArray();
        JsonNode Row(string name) => rows.Single(row => row!["subcategory"]!.ToString() == name)!;
        Assert.Equal("SLI LAB-DC01 Audit", Row("file_share")["policy_name"]!.ToString());
        Assert.Equal("managed_by_gpo", Row("file_share")["state"]!.ToString());
        Assert.Equal("LAB-Audit; SLI LAB-DC01 Audit", Row("audit_policy_change")["policy_name"]!.ToString());
        Assert.DoesNotContain(Row("security_system_extension")["guid"]!.ToString(), _api.Masks.Keys);
        Assert.Empty(_api.WrittenMasks);
        Assert.Equal("managed_by_gpo", Row("process_creation")["state"]!.ToString());
        Assert.All(masks.Keys, guid => Assert.Equal(3, _api.Masks[guid]));
    }

    [Fact]
    public void Two_domain_policies_prevent_all_eight_local_writes_across_restarts()
    {
        string[] local = ["detailed_directory_service_replication", "security_state_change", "system_integrity",
            "process_creation", "process_termination", "pnp_activity", "dpapi_activity", "other_policy_change"];
        string GuidFor(string suffix) => $"0cce{suffix}-69ae-11d9-bed3-505054503030";
        var files = new[] { "9215", "921d", "9224", "922f", "9244" }.ToDictionary(GuidFor, s => s == "922f" ? 1 : 3);
        var profile = Profile([.. DcAuditPlan.CoreGroups, HostIntegrityAudit.Devices, DcDpapiAudit.Group]);
        var requirements = DcAuditPlan.Requirements(profile.DcAuditGroups!);
        string[] first = ["9215", "922f", "9216", "921b", "9242", "9240", "923f", "9235", "9237", "9236",
            "923a", "923c", "923b", "9227", "9213", "9214", "9217", "9218", "9219"];
        string[] second = ["921d", "9224", "9244", "922f", "9215", "9211", "9230", "9231"];
        foreach (var suffix in first.Concat(second))
        {
            string guid = GuidFor(suffix);
            _api.Masks[guid] = 3;
            _api.Policies[guid] = first.Contains(suffix) && second.Contains(suffix) ? "LAB-Audit; SLI LAB-DC01 Audit"
                : first.Contains(suffix) ? "LAB-Audit" : "SLI LAB-DC01 Audit";
        }
        _api.AuditOwner = "managed_by_gpo";
        var policy = new AgentPolicy(3, profile, [], new JsonObject(), null, null)
            { FileAuditMasks = files, FileAuditManage = false, WindowsAuditV2 = true };
        var manager = new WindowsAuditManager(_directory, new PhysicalDurableFiles(), _api);
        for (int cycle = 0; cycle < 5; cycle++)
        {
            if (cycle == 4)
            {
                var entries = new JsonObject();
                foreach (var item in requirements.Where(r => local.Contains(r.Name)))
                    entries[item.Guid] = new JsonObject { ["previous"] = 0, ["applied"] = item.Mask, ["phase"] = "conflict" };
                File.WriteAllText(Path.Combine(_directory, "state.json"),
                    new JsonObject { ["command_line"] = null, ["subcategories"] = entries }.ToJsonString());
            }
            if (cycle is 2 or 4) manager = new WindowsAuditManager(_directory, new PhysicalDurableFiles(), _api);
            if (cycle == 3) policy = policy with { Revision = 4 };
            foreach (var item in requirements.Where(r => local.Contains(r.Name))) _api.Masks[item.Guid] = 0;
            var path = Path.Combine(_directory, "state.json");
            var before = File.Exists(path) ? File.ReadAllText(path) : null;
            var report = manager.Reconcile(policy, Helpers.Now.AddMinutes(5 * cycle))["windows_audit"]!;
            Assert.Empty(_api.WrittenMasks);
            Assert.Equal(before, File.Exists(path) ? File.ReadAllText(path) : null);
            Assert.Equal("blocked", report["management_state"]!.ToString());
            var rows = report["families"]!["domain_controller"]!["required"]!.AsArray();
            Assert.Equal(local.Order(), rows.Where(r => r!["policy_name"] is null).Select(r => r!["subcategory"]!.ToString()).Order());
            foreach (var row in rows)
            {
                Assert.Equal("managed_by_gpo", row!["state"]!.ToString());
                Assert.Equal(_api.Policies.GetValueOrDefault(row["guid"]!.ToString()), row["policy_name"]?.ToString());
            }
        }
    }

    private sealed class CrashStore(Action afterSave) : IDurableFiles
    {
        private readonly Dictionary<string, byte[]> data = [];
        public void WriteAtomic(string path, ReadOnlySpan<byte> bytes)
        {
            data[path] = bytes.ToArray();
            if (Path.GetFileName(path) == "state.json") afterSave();
        }
        public byte[]? ReadAll(string path) => data.GetValueOrDefault(path);
        public void Delete(string path) => data.Remove(path);
        public long Length(string path) => ReadAll(path)?.Length ?? 0;
        public IReadOnlyList<string> List(string directory, string searchPattern) => throw new NotSupportedException();
        public void EnsureDirectory(string directory) { }
    }

    [Fact]
    public void Shared_mask_recovers_after_every_save_and_set()
    {
        var guid = Assert.Single(DcAuditPlan.Requirements([DcAuditPlan.Shares])).Guid;
        int Scenario(int stop)
        {
            int step = 0;
            void Checkpoint()
            {
                if (++step == stop) throw new OperationCanceledException();
            }
            var files = new CrashStore(Checkpoint);
            var api = new AuditApi { AfterSet = Checkpoint };
            foreach (int mask in new[] { 3, 2, 0 })
            {
                var policy = new AgentPolicy(3, Profile(mask == 3 ? [DcAuditPlan.Shares] : []), [], new JsonObject(), null, null)
                {
                    WindowsAuditV2 = true, FileAuditManage = true,
                    FileAuditMasks = mask == 0 ? new Dictionary<string,int>() : new Dictionary<string,int> { [guid] = 2 },
                    RemovedAuditGroups = mask == 3 ? [] : [DcAuditPlan.Shares],
                };
                JsonNode Pass() => new WindowsAuditManager(_directory, files, api).Reconcile(policy, Helpers.Now)["windows_audit"]!;
                int passes = 1;
                for (int i = 0; i < passes; i++)
                {
                    try { Assert.Equal("applied", Pass()["management_state"]!.ToString()); }
                    catch (OperationCanceledException) when (step == stop)
                    {
                        passes = i + 4;
                        continue;
                    }
                    Assert.Equal(mask, api.Masks[guid]);
                    var entry = JsonNode.Parse(files.ReadAll(Path.Combine(_directory, "state.json"))!)!["subcategories"]![guid];
                    if (mask == 0) Assert.Null(entry);
                    else
                    {
                        Assert.Equal("confirmed", entry!["phase"]!.ToString());
                        Assert.Equal(api.Masks[guid], entry["applied"]!.GetValue<int>());
                    }
                }
            }
            return step;
        }
        int checkpoints = Scenario(0);
        for (int stop = 1; stop <= checkpoints; stop++) Scenario(stop);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Restart_after_restoring_success_preserves_folder_or_firewall_failure(bool folder)
    {
        var guid = folder ? WorkstationFolderAudit.FileSystemAuditGuid : DcFirewallAudit.RejectedConnections.Guid;
        var state = new JsonObject
        {
            ["command_line"] = null,
            ["subcategories"] = new JsonObject
            {
                [guid] = new JsonObject { ["previous"] = 0, ["applied"] = 3, ["phase"] = "restoring" },
            },
        };
        var files = new PhysicalDurableFiles();
        var path = Path.Combine(_directory, "state.json");
        files.WriteAtomic(path, System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(state));
        _api.Masks[guid] = 2;
        var ws = JsonNode.Parse("""
            {"policy_revision":"1","families":{"logons":true,"processes":false,"usb":false,"local_admins":false,"protection":false},
             "folder_audit_targets":[{"target_id":"11111111-1111-1111-1111-111111111111","path":"C:\\Finance",
                "recursive":true,"audit_read":false,"audit_write_delete":false,"audit_permissions":false,"audit_denials":true}]}
            """)!.AsObject();
        var policy = folder ? new AgentPolicy(3, CollectionControl.Parse(new JsonObject()), [], null, ws, null)
            : new AgentPolicy(3, Profile(), [], new JsonObject(), null, null) { RemovedAuditGroups = [DcAuditPlan.Adws] };
        for (int pass = 0; pass < 3; pass++)
        {
            new WindowsAuditManager(_directory, files, _api).Reconcile(policy, Helpers.Now);
            Assert.DoesNotContain(guid, _api.WrittenMasks);
            Assert.Equal(2, _api.Masks[guid]);
            var entry = JsonNode.Parse(files.ReadAll(path)!)!["subcategories"]![guid];
            // Firewall owns failure independently. Folder auditing still owns its failure bit here.
            if (!folder) Assert.Null(entry);
            else
            {
                Assert.Equal("confirmed", entry!["phase"]!.ToString());
                Assert.Equal(2, entry["applied"]!.GetValue<int>());
            }
        }
    }

    [Fact]
    public void File_and_dc_share_only_their_requested_bits()
    {
        var guid = Assert.Single(DcAuditPlan.Requirements([DcAuditPlan.Shares])).Guid;
        void Pass(bool dc, int file, bool apply)
        {
            var policy = new AgentPolicy(3, dc ? Profile(DcAuditPlan.Shares) : Profile("processes"), [], new JsonObject(), null, null)
            {
                FileAuditMasks = new Dictionary<string,int> { [guid] = file }, FileAuditManage = apply,
                RemovedAuditGroups = dc ? [] : [DcAuditPlan.Shares],
            };
            new WindowsAuditManager(_directory, new PhysicalDurableFiles(), _api).Reconcile(policy, Helpers.Now);
        }
        Pass(true, 2, false);
        Assert.Equal(1, _api.Masks[guid]);
        Pass(true, 2, true);
        Assert.Equal(3, _api.Masks[guid]);
        Pass(false, 2, false);
        Assert.Equal(2, _api.Masks[guid]);
        Pass(true, 2, true);
        Pass(true, 0, false);
        Assert.Equal(1, _api.Masks[guid]);
        Pass(false, 0, false);
        Assert.Equal(0, _api.Masks[guid]);
    }

    [Fact]
    public void Failed_module_restore_retries_the_journaled_value_after_restart()
    {
        _api.Settings[DcAuditPlan.ModuleLogging] = 8;
        Run(Profile("powershell") with { AuditPowershellModules = true });
        Assert.Equal(7, _api.Settings[DcAuditPlan.ModuleLogging]);
        _api.IgnoreWrites = true;
        Assert.Equal("conflict", Row(Run(Profile("logons")), DcAuditPlan.ModuleLogging)["state"]!.ToString());
        _api.IgnoreWrites = false;
        Assert.Equal("restored", Row(Run(Profile("logons")), DcAuditPlan.ModuleLogging)["state"]!.ToString());
        Assert.Equal(8, _api.Settings[DcAuditPlan.ModuleLogging]);
    }

    [Fact]
    public void Removal_preserves_shared_masks_and_retries_failed_restore_after_restart()
    {
        var shared = DcAuditPlan.Requirements(["group_policy"]).Single(item => item.Name == "directory_service_changes");
        var access = DcAuditPlan.Requirements(["directory_changes"]).Single(item => item.Name == "directory_service_access");
        _api.Masks[access.Guid] = 2;
        void Pass(string[] groups, string[] removed)
        {
            var policy = new AgentPolicy(3, Profile(groups), [], new JsonObject(), null, null)
                { WindowsAuditV2 = true, RemovedAuditGroups = removed };
            new WindowsAuditManager(_directory, new PhysicalDurableFiles(), _api).Reconcile(policy, Helpers.Now);
        }
        Pass(["directory_changes", "group_policy"], []);
        Assert.Equal(3, _api.Masks[access.Guid]);
        Pass(["group_policy"], []);
        Assert.Equal(3, _api.Masks[access.Guid]);
        _api.IgnoreMasks = true;
        Pass(["group_policy"], ["directory_changes"]);
        _api.IgnoreMasks = false;
        Pass(["group_policy"], ["directory_changes"]);
        Assert.Equal(2, _api.Masks[access.Guid]);
        Assert.Equal(1, _api.Masks[shared.Guid]);
        Pass([], ["directory_changes", "group_policy"]);
        Assert.Equal(0, _api.Masks[shared.Guid]);
    }

    [Fact]
    public void Non_publishing_dc_reports_local_build_only_when_requested_and_measured()
    {
        var policy = new AgentPolicy(3, Profile("logons"), [], new JsonObject(), null, null)
            { DcAuditReportV1 = true, DcPatchReportV1 = true };
        Assert.Empty(policy.Snapshots);
        var manager = new WindowsAuditManager(_directory, new PhysicalDurableFiles(), _api);
        _api.Patch = (20348, 587);
        var report = manager.Reconcile(policy, Helpers.Now)["windows_audit"]!;
        Assert.Equal(20348, report["dc_patch"]!["build"]!.GetValue<int>());
        Assert.Equal(587, report["dc_patch"]!["ubr"]!.GetValue<int>());
        Assert.Null(manager.Reconcile(policy with { DcPatchReportV1 = false }, Helpers.Now.AddMinutes(3))["windows_audit"]!["dc_patch"]);
        _api.Patch = null;
        Assert.Null(manager.Reconcile(policy, Helpers.Now.AddMinutes(4))["windows_audit"]!["dc_patch"]);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Adws_and_firewall_consent_restore_only_their_own_bits(bool adwsFirst)
    {
        var both = new[] { DcAuditPlan.Adws, DcFirewallAudit.Blocks };
        Assert.Equal(3, Assert.Single(DcAuditPlan.Requirements(adwsFirst ? both : both.Reverse())).Mask);
        var setting = DcFirewallAudit.RejectedConnections;
        int Reconcile(bool success, bool failure)
        {
            var control = success ? CollectionControl.Parse(JsonNode.Parse("""
                {"manage_windows_audit":true,"dc_audit_groups":["adws_connections"],"audit_adws_connections":true}
                """)) : Profile("logons");
            var policy = new AgentPolicy(3, control, [], new JsonObject(), null, null)
            {
                FirewallAuditPlanSupported = true, FirewallAuditRegistration = Helpers.AgentId,
                FirewallAuditSelection = failure ? [setting.Name] : [],
            };
            new WindowsAuditManager(_directory, new PhysicalDurableFiles(), _api).Reconcile(policy, Helpers.Now);
            return _api.Masks.GetValueOrDefault(setting.Guid);
        }
        Assert.Equal(adwsFirst ? 1 : 2, Reconcile(adwsFirst, !adwsFirst));
        Assert.Equal(3, Reconcile(true, true));
        Assert.Equal(adwsFirst ? 2 : 1, Reconcile(!adwsFirst, adwsFirst));
        Assert.Equal(0, Reconcile(false, false));
        _api.Masks[setting.Guid] = adwsFirst ? 2 : 1;
        Assert.Equal(3, Reconcile(true, true));
        Assert.Equal(adwsFirst ? 2 : 1, Reconcile(false, false));
    }

    [Fact]
    public async Task Template_target_uses_the_forest_configuration_partition_on_a_child_dc()
    {
        if (!OperatingSystem.IsWindows()) return;
        // Execute only the DN selection with synthetic RootDSE properties, never bind to AD.
        string script = """
            $ErrorActionPreference = 'Stop'
            $request = @{templateContainer=$true}
            $dse = @{Properties=@{configurationNamingContext=@('CN=Configuration,DC=example,DC=test')}}
            $domain = 'DC=child,DC=example,DC=test'
            """ + "\n" + WindowsAuditApi.TemplateContainerScript + "\n$dn";
        string dn = await RunPowerShell(script);
        Assert.Equal("CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=test", dn);
    }

    [Fact]
    public async Task Directory_entry_members_bypass_the_ADSI_adapter()
    {
        if (!OperatingSystem.IsWindows()) return;
        // Parse the production script as data. Never execute its directory binds.
        const string parse = """
            $ErrorActionPreference = 'Stop'
            $tokens = $errors = $null
            $ast = [Management.Automation.Language.Parser]::ParseInput([Console]::In.ReadToEnd(), [ref]$tokens, [ref]$errors)
            if ($errors.Count) { throw 'Invalid script' }
            $members = $ast.FindAll({ param($n) $n -is [Management.Automation.Language.MemberExpressionAst] }, $true)
            foreach ($m in $members) {
                $base = $m.Expression
                if ($base -is [Management.Automation.Language.VariableExpressionAst] -and $base.VariablePath.UserPath -eq 'root') {
                    if ($m.Member.Value -ne 'PSBase') { throw 'Adapted root member' }
                    $m.Parent.Member.Value
                }
            }
            """;
        var members = (await RunPowerShell(parse, WindowsAuditApi.DomainAuditScript)).Split(
            ['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        foreach (string member in new[] { "Options", "Guid", "ObjectSecurity", "CommitChanges", "RefreshCache", "Dispose" })
            Assert.Contains(member, members);
    }

    private static async Task<string> RunPowerShell(string script, string? input = null)
    {
        var start = new System.Diagnostics.ProcessStartInfo {
            FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardInput = true,
            ArgumentList = { "-NoProfile", "-NonInteractive", "-EncodedCommand",
                Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script)) },
        };
        using var process = System.Diagnostics.Process.Start(start)!;
        if (input is not null) await process.StandardInput.WriteAsync(input);
        process.StandardInput.Close();
        string output = await process.StandardOutput.ReadToEndAsync();
        await process.WaitForExitAsync();
        Assert.Equal(0, process.ExitCode);
        return output.Trim();
    }

    [Fact]
    public void Template_audit_needs_consent_and_restores_only_its_exact_entry()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string group = DcAuditPlan.CertificateTemplates;
        const string other = "S:(AU;FA;RP;;;AU)";
        _api.Secrets[group] = other;
        var off = Profile(group);
        var on = CollectionControl.Parse(JsonNode.Parse("""
            {"manage_windows_audit":true,"dc_audit_groups":["certificate_templates_sacl"],"audit_certificate_templates_sacl":true}
            """));
        JsonObject Row(CollectionControl control) => Run(control)["dc_settings"]!.AsArray().OfType<JsonObject>()
            .Single(item => item["name"]!.ToString() == group);
        Assert.Equal("missing", Row(off)["state"]!.ToString());
        Assert.Empty(_api.Writes);
        Assert.Equal("ok", Row(on)["state"]!.ToString());
        var applied = _api.Secrets[group];
        var acl = new System.Security.AccessControl.RawSecurityDescriptor(applied).SystemAcl!;
        var ace = Assert.IsType<System.Security.AccessControl.ObjectAce>(acl[1]);
        Assert.Equal(System.Security.AccessControl.AceQualifier.SystemAudit, ace.AceQualifier);
        Assert.Equal(System.Security.AccessControl.AceFlags.SuccessfulAccess | System.Security.AccessControl.AceFlags.ContainerInherit, ace.AceFlags);
        Assert.True(ace.SecurityIdentifier.IsWellKnown(System.Security.Principal.WellKnownSidType.WorldSid));
        Assert.Equal(0x10063, ace.AccessMask);
        Assert.Equal(System.Security.AccessControl.ObjectAceFlags.InheritedObjectAceTypePresent, ace.ObjectAceFlags);
        Assert.Equal(new Guid("e5209ca2-3bba-11d2-90cc-00c04fd91ab1"), ace.InheritedObjectAceType);
        Assert.Equal("ok", Row(on)["state"]!.ToString());
        const string added = "(AU;SA;WP;;;WD)";
        _api.Secrets[group] += added;
        Assert.Equal("restored", Row(off)["state"]!.ToString());
        Assert.Equal(other + added, _api.Secrets[group]);
        _api.Secrets[group] = applied;
        Run(on);
        Run(off);
        Assert.Equal(applied, _api.Secrets[group]);
        Assert.Equal([group, group], _api.Writes);
    }

    [Fact]
    public void Directory_read_errors_retain_each_target_and_clear_after_recovery()
    {
        var control = Profile("directory_changes", DcAuditPlan.CertificateTemplates) with {
            AuditGpoChildrenSacl = true, AuditReplicationRightsSacl = true, AuditCertificateTemplatesSacl = true
        };
        const int result = unchecked((int)0x80131501);
        _api.ReadFailures[DcAuditPlan.GpoChildren] = new BackupKeyAuditException("SACL read", result, "RuntimeException");
        _api.ReadFailures[DcAuditPlan.ReplicationRights] = new BackupKeyAuditException("bind", result, "MethodException");
        _api.ReadFailures[DcAuditPlan.CertificateTemplates] = new BackupKeyAuditException("CN=private", result, "CN=private");
        var report = Run(control, v2: true);
        Assert.Equal("blocked", report["management_state"]!.ToString());
        Assert.Empty(_api.Writes);
        foreach (string name in _api.ReadFailures.Keys)
        {
            var row = Row(report, name);
            Assert.Equal("unavailable", row["state"]!.ToString());
            Assert.Null(row["enabled"]);
            Assert.Equal(name == DcAuditPlan.ReplicationRights ? "bind" : "SACL read", row["step"]!.ToString());
            Assert.Equal(result, row["hresult"]!.GetValue<int>());
        }
        Assert.Contains("GPO children SACL read (RuntimeException, HRESULT 0x80131501)", _api.BackupError);
        Assert.Contains("Replication rights bind (MethodException, HRESULT 0x80131501)", _api.BackupError);
        Assert.Contains("Certificate templates SACL read (Exception, HRESULT 0x80131501)", _api.BackupError);
        Assert.DoesNotContain("private", _api.BackupError);
        Assert.DoesNotContain("private", report.ToJsonString());

        report = Run(control);
        foreach (string name in new[] { DcAuditPlan.GpoChildren, DcAuditPlan.ReplicationRights })
        {
            var row = Row(report, name).AsObject();
            Assert.False(row.ContainsKey("step"));
            Assert.False(row.ContainsKey("hresult"));
            Assert.Equal("unavailable", row["state"]!.ToString());
        }
        var template = Row(report, DcAuditPlan.CertificateTemplates);
        Assert.Equal("unknown", template["state"]!.ToString());
        Assert.Equal("SACL read", template["step"]!.ToString());
        Assert.Equal(result, template["hresult"]!.GetValue<int>());

        _api.ReadFailures.Clear();
        Assert.Equal("ok", Row(Run(control), DcAuditPlan.GpoChildren)["state"]!.ToString());
        Assert.Null(_api.BackupError);
    }

    [Fact]
    public void Template_failure_reports_only_the_safe_step_and_hresult()
    {
        const string group = DcAuditPlan.CertificateTemplates;
        _api.Secrets[group] = "S:(AU;FA;RP;;;AU)";
        const int denied = unchecked((int)0x80070005);
        _api.WriteFailure = new BackupKeyAuditException("SACL write", denied, "CN=private");
        var report = Run(Profile(group) with { AuditCertificateTemplatesSacl = true });
        var item = report["dc_settings"]!.AsArray().Single(row => row!["name"]!.ToString() == group)!;
        Assert.Equal("blocked", report["management_state"]!.ToString());
        Assert.Equal("access_denied", item["state"]!.ToString());
        Assert.Equal("SACL write", item["step"]!.ToString());
        Assert.Equal(denied, item["hresult"]!.GetValue<int>());
        Assert.DoesNotContain("private", report.ToJsonString());
    }

    [Fact]
    public void Backup_key_audit_covers_future_secrets_and_restores_only_its_container_entry()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string group = DcAuditPlan.DpapiBackupKey;
        Assert.DoesNotContain(group, DcAuditPlan.CoreGroups);
        var off = Profile(group);
        var on = off with { AuditDpapiBackupKeySacl = true };
        const string other = "S:(AU;FA;RP;;;AU)";
        _api.Secrets[group] = other;
        var manager = new WindowsAuditManager(_directory, new PhysicalDurableFiles(), _api);
        var now = Helpers.Now;
        JsonObject Row(CollectionControl control) => DcBackupKeyAudit.Setting(manager.Reconcile(
            new AgentPolicy(3, control, [], new JsonObject(), null, null), now))!;
        Assert.Equal("missing", Row(off)["state"]!.ToString());
        Assert.Empty(_api.Writes);
        var empty = Row(on);
        Assert.Equal("ok", empty["state"]!.ToString());
        Assert.True(empty["enabled"]!.GetValue<bool>());
        Assert.Empty(empty[DcBackupKeyAudit.Inventory]!.AsArray());
        Assert.Null(_api.BackupError);
        var applied = _api.Secrets[group];
        var ace = Assert.IsType<ObjectAce>(new RawSecurityDescriptor(applied).SystemAcl![1]);
        Assert.Equal(AceQualifier.SystemAudit, ace.AceQualifier);
        Assert.Equal(AceFlags.SuccessfulAccess | AceFlags.ContainerInherit | AceFlags.InheritOnly, ace.AceFlags);
        Assert.True(ace.SecurityIdentifier.IsWellKnown(System.Security.Principal.WellKnownSidType.WorldSid));
        Assert.Equal(0x110, ace.AccessMask);
        Assert.Equal(ObjectAceFlags.InheritedObjectAceTypePresent, ace.ObjectAceFlags);
        Assert.Equal(_api.SecretClass, ace.InheritedObjectAceType);
        Assert.Throws<InvalidDataException>(() =>
        {
            if (OperatingSystem.IsWindows()) WindowsAuditApi.WithDirectoryMask(group, other, 1);
        });

        var id = Guid.NewGuid();
        string key = $"{group}/{id:D}";
        _api.Secrets[key] = other;
        _api.Names[key] = "CN=BCKUPKEY_P Secret,CN=System,DC=example,DC=test";
        // A cached inventory refresh between full reconciliations is read-only.
        now = now.AddMinutes(3);
        var calls = _api.InventoryCalls;
        Assert.Equal(id, Assert.Single(DcBackupKeyAudit.ReadInventory(Row(on)[DcBackupKeyAudit.Inventory])!));
        Assert.Equal(calls + 1, _api.InventoryCalls);
        _api.SearchFailure = new InvalidDataException();
        Assert.Null(Row(on)[DcBackupKeyAudit.Inventory]);
        Assert.Equal(calls + 2, _api.InventoryCalls);
        _api.SearchFailure = null;
        Assert.Equal([group], _api.Writes);
        const string added = "(AU;SA;WP;;;WD)";
        _api.Secrets[group] += added;
        Assert.Equal("restored", Row(off)["state"]!.ToString());
        Assert.Equal(other + added, _api.Secrets[group]);
        Assert.Equal(other, _api.Secrets[key]);
        _api.Secrets.Remove(key);
        _api.Secrets[group] = applied;
        Row(on);
        Row(off);
        Assert.Equal(applied, _api.Secrets[group]);
        Assert.Equal([group, group], _api.Writes);
        _api.Secrets[group] = other;
        _api.IgnoreWrites = true;
        Assert.Equal("conflict", Row(on)["state"]!.ToString());
    }

    [Fact]
    public void Backup_key_revoke_restores_journaled_legacy_entries_only()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string group = DcAuditPlan.DpapiBackupKey;
        var off = Profile(group);
        string owned = $"{group}/{Guid.NewGuid():D}", external = $"{group}/{Guid.NewGuid():D}";
        const string applied = "S:(AU;FA;RP;;;AU)(AU;SA;RPCR;;;WD)";
        _api.Secrets[owned] = _api.Secrets[external] = applied;
        _api.Names[owned] = "CN=BCKUPKEY_P Secret,CN=System,DC=example,DC=test";
        _api.Names[external] = "CN=BCKUPKEY_PREFERRED Secret,CN=System,DC=example,DC=test";
        File.WriteAllText(Path.Combine(_directory, "dc-settings.json"), new JsonObject {
            [owned] = new JsonObject { ["scope"] = _api.Scope, ["phase"] = "confirmed", ["previous"] = 0 }
        }.ToJsonString());
        Run(off with { AuditDpapiBackupKeySacl = true });
        Assert.Equal([group], _api.Writes);
        Run(off);
        Assert.Equal("S:(AU;FA;RP;;;AU)", _api.Secrets[owned]);
        Assert.Equal(applied, _api.Secrets[external]);
        Assert.Equal([group, group, owned], _api.Writes);
    }

    [Fact]
    public void Backup_key_failures_report_only_the_step_and_hresult_and_clear_on_recovery()
    {
        var control = CollectionControl.Parse(JsonNode.Parse("""
            {"manage_windows_audit":true,"dc_audit_groups":["dpapi_backup_key_sacl"],"audit_dpapi_backup_key_sacl":true}
            """));
        const int operationsError = unchecked((int)0x80072020);
        _api.SearchFailure = new System.Runtime.InteropServices.COMException("CN=private", operationsError);
        Assert.Equal("blocked", Run(control)["management_state"]!.ToString());
        Assert.Equal("Windows audit read-back failed. DPAPI backup key search (COMException, HRESULT 0x80072020).", _api.BackupError);
        _api.SearchFailure = null;
        _api.Secrets[DcAuditPlan.DpapiBackupKey] = "S:(AU;FA;RP;;;AU)";
        _api.WriteFailure = new BackupKeyAuditException("SACL write", unchecked((int)0x80070005));
        Assert.Equal("blocked", Run(control)["management_state"]!.ToString());
        Assert.Equal("Windows audit read-back failed. DPAPI backup key SACL write (Exception, HRESULT 0x80070005).", _api.BackupError);
        _api.WriteFailure = null;
        Run(control);
        Assert.Null(_api.BackupError);
        _api.SearchFailure = new System.Runtime.InteropServices.COMException("CN=private", operationsError);
        Run(Profile(DcAuditPlan.DpapiBackupKey));
        Assert.Equal(0, _api.ReadDcSetting(DcAuditPlan.DpapiBackupKey));
        Assert.Equal("Windows audit read-back failed. DPAPI backup key search (COMException, HRESULT 0x80072020).", _api.BackupError);
    }

    [Fact]
    public void Directory_entries_use_implicit_credentials_and_safe_cleanup()
    {
        if (!OperatingSystem.IsWindows()) return;
        string script = WindowsAuditApi.DomainAuditScript;
        Assert.All(script.Split('\n').Where(line => line.Contains("[DirectoryServices.DirectoryEntry]::new")),
            line => Assert.Contains("[NullString]::Value, [NullString]::Value, $auth", line));
        foreach (string name in new[] { "$entry", "$container", "$root", "$dse" })
        {
            Assert.Contains(name + ".PSBase.Dispose()", script);
            Assert.DoesNotContain(name + ".Dispose()", script);
        }
        Assert.DoesNotContain("$search.SecurityMasks", script);
    }

    [Theory]
    [InlineData("bind")]
    [InlineData("search")]
    [InlineData("SACL read")]
    [InlineData("SACL write")]
    [InlineData("privilege")]
    [InlineData("helper start")]
    [InlineData("helper exit")]
    public void Backup_helper_failures_reach_readback_without_directory_values(string step)
    {
        if (!OperatingSystem.IsWindows()) return;
        var output = new JsonObject { ["step"] = step, ["type"] = "CN=private", ["result"] = unchecked((int)0x80072020) };
        _api.SearchFailure = Assert.Throws<BackupKeyAuditException>(() =>
        {
            if (OperatingSystem.IsWindows())
                WindowsAuditApi.BackupKeyResponse(step == "helper exit" ? 5 : 0, output.ToJsonString());
        });
        Run(Profile(DcAuditPlan.DpapiBackupKey));
        string code = step == "helper exit" ? "80070005" : "80072020";
        Assert.Equal($"Windows audit read-back failed. DPAPI backup key {step} (Exception, HRESULT 0x{code}).", _api.BackupError);
    }

    private JsonObject Run(CollectionControl control, bool extra = false, bool v2 = false)
    {
        var manager = new WindowsAuditManager(_directory, new PhysicalDurableFiles(), _api);
        var policy = new AgentPolicy(3, control, [], new JsonObject(), null, null) { OptionalDcLogs = extra, WindowsAuditV2 = v2 };
        return manager.Reconcile(policy, Helpers.Now)["windows_audit"]!.AsObject();
    }

    [Theory]
    [InlineData(true, null)]
    [InlineData(false, 0)]
    public void Ntlm_traffic_requires_consent_and_restores_both_values_after_restart(bool revoke, int? incoming)
    {
        const string domain = DcAuthSmbSettings.NtlmDomain, inbound = DcAuthSmbSettings.NtlmIncoming;
        _api.Settings[domain] = 3;
        _api.Settings[inbound] = incoming;
        var control = Profile("ntlm_dc");
        JsonArray Run(CollectionControl policy) => new WindowsAuditManager(_directory, new PhysicalDurableFiles(), _api)
            .Reconcile(new AgentPolicy(3, policy, [], new JsonObject(), null, null) {
                OptionalDcLogs = true, NtlmDcLog = true, AuthSmbDcLogs = true, AuthSmbManagement = true,
            }, Helpers.Now)["windows_audit"]!["dc_settings"]!.AsArray();
        Run(control);
        Assert.Empty(_api.Writes);
        var approved = CollectionControl.Parse(new JsonObject {
            ["manage_windows_audit"] = true, ["dc_audit_groups"] = new JsonArray("ntlm_dc"),
            ["audit_dc_ntlm_traffic"] = true,
        });
        _api.Owner = "managed_by_gpo";
        var blocked = Run(approved);
        foreach (var name in DcAuthSmbSettings.NtlmNames)
            Assert.Equal("managed_by_gpo", blocked.Single(row => row!["name"]!.ToString() == name)!["state"]!.ToString());
        Assert.Empty(_api.Writes);
        _api.Owner = "ok";
        Run(approved);
        Assert.Equal(7, _api.Settings[domain]);
        Assert.Equal(2, _api.Settings[inbound]);
        Run(revoke ? control : approved with { DcAuditGroups = ["logons"] });
        Assert.Equal(3, _api.Settings[domain]);
        Assert.Equal(incoming, _api.Settings[inbound]);
    }

    [Fact]
    public void Protocol_settings_require_capability_and_local_ownership_and_detect_drift_after_restart()
    {
        var control = Profile(DcAuthSmbSettings.SmbGroup) with {
            DcAuthSmbSettings = [DcCursor.SmbAudit, DcAuthSmbSettings.Signing],
        };
        JsonObject Reconcile(CollectionControl requested, bool compatible = true)
        {
            var manager = new WindowsAuditManager(_directory, new PhysicalDurableFiles(), _api);
            return manager.Reconcile(new AgentPolicy(3, requested, [], new JsonObject(), null, null) {
                OptionalDcLogs = true, AuthSmbDcLogs = true, AuthSmbManagement = compatible,
            }, Helpers.Now)["windows_audit"]!.AsObject();
        }
        string State(JsonObject report, string channel) => report["dc_settings"]!.AsArray().OfType<JsonObject>()
            .Single(row => row["name"]!.ToString() == channel)["state"]!.ToString();

        Reconcile(control, compatible: false);
        Assert.Empty(_api.Writes);
        _api.IsSystem = false;
        _api.Settings[DcCursor.SmbAudit] = 1;
        Assert.Equal("access_denied", State(Reconcile(control with { DcAuthSmbSettings = [] }), DcCursor.SmbAudit));
        Assert.Equal("access_denied", State(Reconcile(control), DcCursor.SmbAudit));
        Assert.Empty(_api.Writes);
        _api.IsSystem = true;
        _api.Settings[DcCursor.SmbAudit] = 0;
        _api.Owner = "managed_by_gpo";
        Assert.Equal("managed_by_gpo", State(Reconcile(control), DcCursor.SmbAudit));
        _api.Owner = "unknown";
        Assert.Equal("unknown", State(Reconcile(control), DcAuthSmbSettings.Signing));
        Assert.Empty(_api.Writes);

        _api.Owner = "ok";
        Assert.Equal("ok", State(Reconcile(control), DcAuthSmbSettings.Signing));
        Assert.Equal(new[] { DcCursor.SmbAudit, DcAuthSmbSettings.Signing }, _api.Writes);
        _api.Settings[DcAuthSmbSettings.Signing] = 0; // Another owner changed it.
        Assert.Equal("conflict", State(Reconcile(control), DcAuthSmbSettings.Signing));
        Assert.Equal(2, _api.Writes.Count);
        var revoked = control with { DcAuthSmbSettings = [] };
        var report = Reconcile(revoked);
        Assert.Equal("restored", State(report, DcCursor.SmbAudit));
        Assert.Equal("conflict", State(report, DcAuthSmbSettings.Signing));
        Assert.Equal(new[] { DcCursor.SmbAudit, DcAuthSmbSettings.Signing, DcCursor.SmbAudit }, _api.Writes);
    }

    [Theory]
    [InlineData(DcAuthSmbSettings.Smb1, "AuditSmb1Access")]
    [InlineData(DcAuthSmbSettings.Signing, "AuditClientDoesNotSupportSigning")]
    public void Smb_writes_have_one_audit_parameter_and_check_the_previous_value(string name, string property)
    {
        var enable = WindowsSmbAuditSettings.Script(name, 0, 1);
        Assert.Contains("if ($p.Value -ne $false)", enable);
        Assert.Contains("Set-SmbServerConfiguration -" + property + " $true -Confirm:$false", enable);
        Assert.DoesNotContain("EnableSMB1Protocol", enable);
        Assert.DoesNotContain("RequireSecuritySignature", enable);
        Assert.DoesNotContain("SmbServerNameHardeningLevel", enable);
        Assert.Throws<NotSupportedException>(() => WindowsSmbAuditSettings.Script("RequireSecuritySignature", 0, 1));
        Assert.Throws<NotSupportedException>(() => WindowsSmbAuditSettings.Script(DcAuthSmbSettings.Spn, 0, 1));
    }

    [Fact]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void Smb_audit_state_is_read_from_windows()
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.InRange(WindowsSmbAuditSettings.Read(DcAuthSmbSettings.Smb1), 0, 1);
        Assert.Throws<NotSupportedException>(() => WindowsSmbAuditSettings.Read("RequireSecuritySignature"));
        // A setting this Windows version does not have is reported as unsupported.
        try { Assert.InRange(WindowsSmbAuditSettings.Read(DcAuthSmbSettings.Spn), 0, 1); }
        catch (NotSupportedException) { }
    }

    [Fact]
    public void Ntlm_keeps_existing_positions_and_the_original_cursor_size_limit()
    {
        var state = new DcCursor();
        foreach (var channel in DcCursor.AllChannels)
            state.Progress[channel] = new ChannelProgress(123456789,
                $"<BookmarkList><Bookmark Channel='{channel}' RecordId='123456789' IsCurrent='true'/></BookmarkList>",
                Helpers.HostId, "2026-12-14T00:00:00Z");
        var token = state.ToCursor();
        Assert.InRange(token.Token.Length, 1, 4096);
        Assert.True(JsonNode.DeepEquals(state.ToJson(), DcCursor.Parse(token).ToJson()));
        state.Progress[DcCursor.Ntlm] = state.Progress[DcCursor.Ntlm] with { Bookmark = new string('x', 2048) };
        Assert.Equal("agent_ad_dc_cursor_size_limit", Assert.Throws<AgentException>(() => state.ToCursor()).Code);
    }

    [Fact]
    public void Ntlm_requires_the_extension_before_changing_its_channel()
    {
        var manager = new WindowsAuditManager(_directory, new PhysicalDurableFiles(), _api);
        var control = Profile("ntlm_dc") with { AuditEventChannels = true, DcAuditManagedEventChannels = [DcCursor.Ntlm] };
        var prior = new AgentPolicy(3, control, [], new JsonObject(), null, null) { OptionalDcLogs = true };
        manager.Reconcile(prior, Helpers.Now);
        Assert.DoesNotContain(DcCursor.Ntlm, _api.Reads);
        var newer = prior with { NtlmDcLog = true };
        manager.Reconcile(newer, Helpers.Now.AddSeconds(8));
        Assert.Equal([DcCursor.Ntlm], _api.Writes);
        var removed = newer with { Revision = 4, Control = control with { ManageWindowsAudit = false } };
        manager.Reconcile(removed, Helpers.Now.AddSeconds(20));
        Assert.Equal(0, _api.Settings[DcCursor.Ntlm]);
        Assert.Equal([DcCursor.Ntlm, DcCursor.Ntlm], _api.Writes);
    }

    [Fact]
    public void Optional_log_prefilters_bind_the_exact_ids_and_saved_anchor()
    {
        var start = ChannelProgress.Start("fixture");
        var catalog = EventCatalog.Load();
        Assert.Equal("EventID=10031 or EventID=10043 or EventID=10044", EventQueries.CatalogFilter(DcCursor.Laps, start, catalog));
        Assert.Equal(string.Join(" or ", Enumerable.Range(513, 8).Select(id => $"EventID={id}")) + " or EventRecordID=19",
            EventQueries.CatalogFilter(DcCursor.DnsAudit, start with { Bookmark = "fixture", RecordId = 19 }, catalog));
    }

    [Fact]
    public void Optional_log_groups_require_both_protocol_flags()
    {
        var assignment = PolicyCycleTests.Assignment();
        assignment["collection_policy"]!["dc_audit_groups"] = new JsonArray("dc_laps");
        var catalog = EventCatalog.Load();
        AgentPolicy Parse() => AgentPolicy.Parse(assignment, Helpers.AgentId, catalog);
        assignment["dc_audit_report_v1"] = true;
        Assert.Throws<AgentException>(Parse);
        assignment["dc_optional_logs"] = true;
        Assert.True(Parse().OptionalDcLogs);
        assignment.Remove("dc_audit_report_v1");
        Assert.Throws<AgentException>(Parse);
    }

    private static CollectionControl Profile(params string[] groups) => CollectionControl.Parse(new JsonObject {
        ["manage_windows_audit"] = true, ["dc_audit_groups"] = new JsonArray(groups.Select(s => (JsonNode?)s).ToArray())
    });

    private static JsonNode Row(JsonObject report, string name) => report["dc_settings"]!.AsArray()
        .Single(item => item!["name"]!.ToString() == name)!;

    [Fact]
    public void Empty_rsop_audit_policy_allows_local_dc_audit_changes()
    {
        if (!OperatingSystem.IsWindows()) return;
        var api = new WindowsAuditApi();
        _api.AuditOwner = api.AuditPolicyOwnership(new WindowsAuditSecurityTests.AuditRows(0));
        var report = Run(Profile("policy_changes", "directory_changes"));
        Assert.Null(api.ReadbackError);
        Assert.Equal("applied", report["management_state"]!.ToString());
        var rows = report["families"]!["domain_controller"]!["required"]!.AsArray();
        foreach (var name in new[] { "authorization_policy_change", "directory_service_changes" })
        {
            var row = Assert.Single(rows, row => row!["subcategory"]!.ToString() == name)!;
            Assert.True(row["actual_success"]!.GetValue<bool>());
        }
    }

    [Fact]
    public void Missing_rsop_property_prevents_writes_to_unverified_subcategories()
    {
        if (!OperatingSystem.IsWindows()) return;
        var api = new WindowsAuditApi();
        _api.AuditOwner = api.RsopRowOwnership(new object(), false);
        var report = Run(Profile("policy_changes", "directory_changes"));
        Assert.Contains("Group Policy", api.ReadbackError);
        Assert.Empty(_api.Masks);
        Assert.Equal("unknown", report["families"]!["domain_controller"]!["state"]!.ToString());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("authorization_policy_change")]
    [InlineData("directory_service_changes")]
    public void Core_plan_writes_local_masks_only_without_domain_policy(string? managed)
    {
        var required = DcAuditPlan.Requirements(DcAuditPlan.CoreGroups);
        if (managed is not null)
        {
            _api.AuditOwner = "managed_by_gpo";
            _api.Policies[required.Single(item => item.Name == managed).Guid] = "Example audit";
        }
        var report = Run(Profile([.. DcAuditPlan.CoreGroups]));
        Assert.Equal(managed is null ? "applied" : "blocked", report["management_state"]!.ToString());
        var rows = report["families"]!["domain_controller"]!["required"]!.AsArray();
        foreach (var name in new[] { "authorization_policy_change", "directory_service_changes" })
        {
            var row = Assert.Single(rows, row => row!["subcategory"]!.ToString() == name)!;
            Assert.Equal(managed is null, row["actual_success"]!.GetValue<bool>());
        }
        foreach (var spec in required)
        {
            var row = Assert.Single(rows, row => row!["guid"]!.ToString() == spec.Guid)!;
            if (managed is not null)
            {
                Assert.DoesNotContain(spec.Guid, _api.Masks.Keys);
                Assert.Equal("managed_by_gpo", row["state"]!.ToString());
                Assert.Equal(spec.Name == managed ? "Example audit" : null, row["policy_name"]?.ToString());
                continue;
            }
            Assert.Equal(spec.Mask, _api.Masks[spec.Guid]);
            Assert.Equal("ok", row["state"]!.ToString());
            Assert.Equal((spec.Mask & 1) != 0, row["actual_success"]!.GetValue<bool>());
            Assert.Equal((spec.Mask & 2) != 0, row["actual_failure"]!.GetValue<bool>());
        }
    }

    [Theory]
    [InlineData("dc_laps", DcCursor.Laps)]
    [InlineData("dns_records", DcCursor.DnsAudit)]
    public void Optional_logs_require_a_new_handshake_group_and_separate_consent(string group, string name)
    {
        var profile = Profile(group) with { AuditEventChannels = true, DcAuditManagedEventChannels = [name] };
        var old = Run(profile);
        Assert.DoesNotContain(name, _api.Reads);
        Assert.DoesNotContain(name, old["dc_settings"]!.ToJsonString());
        Run(Profile(group), true);
        Assert.Empty(_api.Writes);
        var applied = Run(profile, true);
        Assert.Equal([name], _api.Writes);
        Assert.True(Row(applied, name)["enabled"]!.GetValue<bool>());
        var restored = Run(profile with { ManageWindowsAudit = false }, true);
        Assert.Equal("restored", Row(restored, name)["state"]!.ToString());
        Assert.Equal(0, _api.Settings[name]);
    }

    [Fact]
    public void Legacy_management_keeps_exact_requirements_and_only_observes_new_settings()
    {
        var result = Run(CollectionControl.Parse(new JsonObject { ["manage_windows_audit"] = true }));
        Assert.Equal("v1", result["dc_audit_support"]!.ToString());
        Assert.False(result.ContainsKey("dc_audit_groups"));
        Assert.Equal(DcAuditPlan.SettingNames.Length, result["dc_settings"]!.AsArray().Count);
        Assert.Equal(WindowsAuditManager.Families["domain_controller"].Select(s => s.Guid).Order(), _api.Masks.Keys.Order());
        Assert.Empty(_api.Writes);
        Assert.Null(_api.CommandLine);
    }

    [Fact]
    public void Every_group_has_matching_admitted_event_ids_and_deduplicated_masks()
    {
        var catalog = EventCatalog.Load();
        foreach (var group in DcAuditPlan.Groups.Values)
            Assert.All(group.EventIds, id => Assert.Contains(id, group.Channels.SelectMany(catalog.EventIds)));
        var all = DcAuditPlan.Requirements(DcAuditPlan.Groups.Keys);
        Assert.Equal(all.Length, all.DistinctBy(item => item.Guid).Count());
        Assert.DoesNotContain(all, item => item == WindowsAuditManager.DomainRootRequirement);
        Assert.Equal(3, all.Single(item => item.Name == "detailed_directory_service_replication").Mask);
    }

    [Theory]
    [InlineData("logons", "kerberos_authentication_service", 3, "1,2,5", false)]
    [InlineData("logons", "kerberos_service_ticket_operations", 1, "4", false)]
    [InlineData("logons", "credential_validation", 3, "1,2", false)]
    [InlineData("logons", "logon", 3, "1,2,3", false)]
    [InlineData("accounts", "user_account_management", 1, "1", true)]
    [InlineData("accounts", "security_group_management", 1, "6", false)]
    [InlineData("accounts", "computer_account_management", 1, "", true)]
    [InlineData("policy_changes", "audit_policy_change", 1, "8", false)]
    [InlineData("scheduled_tasks", "other_object_access", 1, "10", false)]
    [InlineData("directory_changes", "directory_service_changes", 1, "", true)]
    public void Grouped_profile_preserves_dc_detection_dependencies(string group, string name, int minimum, string detections, bool changes)
    {
        var legacy = WindowsAuditManager.Families["domain_controller"].Single(item => item.Name == name);
        var item = DcAuditPlan.Requirements([group]).Single(item => item.Name == name);
        Assert.Equal(legacy.Guid, item.Guid);
        Assert.Equal(minimum, item.Mask & minimum);
        Assert.Equal(changes, item.DomainChanges);
        Assert.Equal(detections, string.Join(",", item.Detections ?? []));
        var report = Run(Profile(group));
        var requirement = report["families"]!["domain_controller"]!["required"]!.AsArray()
            .Single(row => row!["subcategory"]!.ToString() == name)!;
        Assert.Equal(detections, string.Join(",", requirement["detections"]!.AsArray()));
        Assert.Equal(item.Mask, _api.Masks[item.Guid]);
    }

    [Fact]
    public void ShareChangesRequestFileShareSuccessWithoutDetailedAccess()
    {
        var report = Run(Profile(DcAuditPlan.Shares));
        var required = report["families"]!["domain_controller"]!["required"]!.AsArray();
        Assert.Contains(required, row => row!["subcategory"]!.ToString() == "file_share");
        Assert.Equal(1, _api.Masks[FileServerSpn.FileShare]);
        Assert.DoesNotContain(required, row => row!["subcategory"]!.ToString() == "detailed_file_share");
    }

    [Fact]
    public void Explicit_profiles_never_inherit_legacy_root_consent_and_scope_new_settings_independently()
    {
        var profile = Profile("directory_changes","group_policy","powershell");
        _api.Settings[DcAuditPlan.GpoChildren] = 1; // an existing creation audit
        _api.Settings[DcAuditPlan.ReplicationRights] = 5; // two existing rights audits
        _api.Settings[DcAuditPlan.ModuleLogging] = 8; // explicitly disabled
        var initial = Run(profile);
        Assert.Empty(_api.Writes);
        Assert.DoesNotContain(initial["families"]!["domain_controller"]!["required"]!.AsArray(),
            row => row!["subcategory"]!.ToString() == "domain_root_sacl");
        var active = profile with { AuditGpoChildrenSacl = true, AuditReplicationRightsSacl = true, AuditPowershellModules = true };
        var applied = Run(active);
        Assert.Equal("applied", applied["management_state"]!.ToString());
        Assert.Equal(3, _api.Settings[DcAuditPlan.GpoChildren]);
        Assert.Equal(7, _api.Settings[DcAuditPlan.ReplicationRights]);
        Assert.Equal(7, _api.Settings[DcAuditPlan.ModuleLogging]);
        Assert.Null(_api.Settings[DcAuditPlan.ScriptBlock]);
        var changed = Run(active with { AuditGpoChildrenSacl = false });
        Assert.Equal(1, _api.Settings[DcAuditPlan.GpoChildren]);
        Assert.Equal("restored", Row(changed,DcAuditPlan.GpoChildren)["state"]!.ToString());
        Assert.Equal(7, _api.Settings[DcAuditPlan.ReplicationRights]);
        Run(active with { ManageWindowsAudit = false });
        Assert.Equal(5, _api.Settings[DcAuditPlan.ReplicationRights]);
        Assert.Equal(8, _api.Settings[DcAuditPlan.ModuleLogging]);
    }

    [Fact]
    public void A_changed_directory_identity_prevents_restoring_another_domains_settings()
    {
        var policy = Profile("directory_changes") with { AuditReplicationRightsSacl = true };
        Run(policy);
        _api.Scope = "replacement";
        var result = Run(policy with { ManageWindowsAudit = false });
        Assert.Equal("conflict", Row(result,DcAuditPlan.ReplicationRights)["state"]!.ToString());
        Assert.Single(_api.Writes);
    }

    [Fact]
    public void Kerberos_failures_use_4769_in_the_plan_but_legacy_4773_assignments_still_parse()
    {
        var login = DcAuditPlan.Groups["logons"];
        Assert.Contains(4769, login.EventIds);
        Assert.DoesNotContain(4773, login.EventIds);
        Assert.Equal(3, login.Requirements.Single(r => r.Name == "kerberos_service_ticket_operations").Mask);
        var legacy = new JsonObject { ["source_name"] = "fixture", ["connect_address"] = "fixture", ["allow_event_ids"] = new JsonArray(4773) };
        Assert.Equal(4773, Assert.Single(AdDcConfig.Parse(legacy, EventCatalog.Load()).AllowEventIds!));
    }

    [Fact]
    public void Applying_another_group_leaves_previous_masks_until_explicit_disable()
    {
        var profile = Profile("replication");
        var id = Assert.Single(DcAuditPlan.Requirements(profile.DcAuditGroups!)).Guid;
        _api.Masks[id] = 2;
        Run(profile);
        Assert.Equal(3, _api.Masks[id]);
        Run(Profile("processes") with { AuditProcessCommandLine = true });
        Assert.Equal(1, _api.CommandLine);
        Assert.Equal(3, _api.Masks[id]);
        Run(profile with { ManageWindowsAudit = false });
        Assert.Equal(2, _api.Masks[id]);
        Assert.Null(_api.CommandLine);
        Assert.All(_api.Masks.Where(pair => pair.Key != id), pair => Assert.Equal(0, pair.Value));
    }

    [Fact]
    public void Channels_and_script_logging_need_separate_approval_and_restore_the_original_values()
    {
        var control = CollectionControl.Parse(JsonNode.Parse("""
            {"manage_windows_audit":true,"dc_audit_groups":["scheduled_tasks","powershell","dfsr"],
             "audit_event_channels":true,"dc_audit_managed_event_channels":["Microsoft-Windows-TaskScheduler/Operational"]}
            """));
        Run(control);
        Assert.Equal([DcAuditPlan.Scheduler], _api.Writes);
        Run(control with { AuditPowershellScriptBlock = true });
        Assert.Equal([DcAuditPlan.Scheduler, DcAuditPlan.ScriptBlock], _api.Writes);
        var restored = Run(control with { ManageWindowsAudit = false });
        Assert.Equal(0, _api.Settings[DcAuditPlan.Scheduler]);
        Assert.Null(_api.Settings[DcAuditPlan.ScriptBlock]);
        Assert.Equal("restored", Row(restored,DcAuditPlan.ScriptBlock)["state"]!.ToString());
        Assert.DoesNotContain(DcCursor.DfsReplication, _api.Writes);
        Assert.DoesNotContain(DcAuditPlan.PowerShell, _api.Writes);
    }

    private static CollectionControl ChannelProfile() => CollectionControl.Parse(JsonNode.Parse("""
        {"manage_windows_audit":true,"dc_audit_groups":["scheduled_tasks","powershell","replication","dns","dfsr"],
         "audit_event_channels":true,"dc_audit_managed_event_channels":["Microsoft-Windows-TaskScheduler/Operational",
         "Microsoft-Windows-PowerShell/Operational","Directory Service","DNS Server","DFS Replication"]}
        """));

    [Fact]
    public void Revoking_dc_restores_owned_settings_only_without_exposing_or_reapplying_the_profile()
    {
        var control = Profile("dns", "powershell", "directory_changes") with {
            AuditEventChannels = true, DcAuditManagedEventChannels = [DcAuditPlan.DnsServer],
            AuditPowershellScriptBlock = true, AuditPowershellModules = true,
            AuditGpoChildrenSacl = true, AuditReplicationRightsSacl = true
        };
        _api.Settings[DcAuditPlan.ModuleLogging] = 1;
        _api.Settings[DcAuditPlan.GpoChildren] = 2;
        _api.Settings[DcAuditPlan.ReplicationRights] = 1;
        Run(control);
        Assert.Equal(5, _api.Writes.Count);
        var owned = _api.Writes.Order().ToArray();
        _api.Reads.Clear();
        _api.Writes.Clear();
        var manager = new WindowsAuditManager(_directory, new PhysicalDurableFiles(), _api);
        var revoked = new AgentPolicy(4, control, [], null, null, null);
        var report = manager.Reconcile(revoked, Helpers.Now)["windows_audit"]!.AsObject();
        Assert.False(report.ContainsKey("dc_settings"));
        Assert.False(report.ContainsKey("dc_audit_support"));
        Assert.False(report["families"]!.AsObject().ContainsKey("domain_controller"));
        Assert.Equal(owned, _api.Reads.Distinct().Order());
        Assert.Equal(owned, _api.Writes.Order());
        Assert.Equal(0, _api.Settings[DcAuditPlan.DnsServer]);
        Assert.Null(_api.Settings[DcAuditPlan.ScriptBlock]);
        Assert.Equal(1, _api.Settings[DcAuditPlan.ModuleLogging]);
        Assert.Equal(2, _api.Settings[DcAuditPlan.GpoChildren]);
        Assert.Equal(1, _api.Settings[DcAuditPlan.ReplicationRights]);
        _api.Reads.Clear();
        _api.Writes.Clear();
        manager.Reconcile(revoked, Helpers.Now.AddMinutes(1));
        Assert.Empty(_api.Reads);
        Assert.Empty(_api.Writes);
    }

    [Fact]
    public void Only_approved_disabled_channels_are_enabled_and_restored_across_restarts()
    {
        var control = ChannelProfile();
        Assert.Equal(DcCursor.DfsChannels.Count(DcAuditPlan.CanEnableWindowsChannel), control.DcAuditManagedEventChannels.Length);
        Assert.Equal(DcAuditPlan.MaxManagedChannels, DcCursor.AllChannels.Count(DcAuditPlan.CanEnableWindowsChannel));
        _api.Settings[DcAuditPlan.DirectoryService] = 1;
        Run(Profile("replication", "dns", "dfsr"));
        Assert.Empty(_api.Writes);
        var report = Run(control);
        var changed = control.DcAuditManagedEventChannels.Except([DcAuditPlan.DirectoryService]).Order().ToArray();
        Assert.Equal(changed, _api.Writes.Order());
        Assert.All(control.DcAuditManagedEventChannels, name => Assert.True(Row(report, name)["enabled"]!.GetValue<bool>()));
        Run(control);
        Assert.Equal(changed.Length, _api.Writes.Count);
        _api.Writes.Clear();
        var restored = Run(control with { ManageWindowsAudit = false });
        Assert.Equal(changed, _api.Writes.Order());
        Assert.All(changed, name => {
            Assert.Equal(0, _api.Settings[name]);
            Assert.Equal("restored", Row(restored, name)["state"]!.ToString());
        });
        Assert.Equal(1, _api.Settings[DcAuditPlan.DirectoryService]);
    }

    [Theory]
    [InlineData("replication", "Directory Service")]
    [InlineData("dns", "DNS Server")]
    [InlineData("dfsr", "DFS Replication")]
    public void Missing_role_or_external_policy_blocks_activation_and_restore(string group, string channel)
    {
        var control = Profile(group) with { AuditEventChannels = true, DcAuditManagedEventChannels = [channel] };
        _api.Absent = channel;
        var absent = Run(control);
        Assert.Equal("unavailable", Row(absent, channel)["state"]!.ToString());
        Assert.Equal("blocked", absent["management_state"]!.ToString());
        _api.Absent = null;
        _api.Owner = "managed_by_gpo";
        Assert.Equal("managed_by_gpo", Row(Run(control), channel)["state"]!.ToString());
        Assert.Empty(_api.Writes);
        _api.Owner = "ok";
        Assert.Equal("ok", Row(Run(control), channel)["state"]!.ToString());
        _api.Owner = "managed_by_gpo";
        Assert.Equal("managed_by_gpo", Row(Run(control with { ManageWindowsAudit = false }), channel)["state"]!.ToString());
        Assert.Equal([channel], _api.Writes);
        Assert.Equal(1, _api.Settings[channel]);
    }

    [Theory]
    [InlineData("managed_by_gpo",true,"managed_by_gpo")]
    [InlineData("unknown",true,"unknown")]
    [InlineData("ok",false,"access_denied")]
    public void Unknown_ownership_and_missing_rights_block_changes(string owner, bool system, string expected)
    {
        _api.IsSystem = system;
        _api.Owner = owner;
        _api.Absent = DcCursor.DfsReplication;
        var report = Run(Profile("powershell") with { AuditPowershellScriptBlock = true });
        Assert.Equal(expected, Row(report,DcAuditPlan.ScriptBlock)["state"]!.ToString());
        Assert.Equal("unavailable", Row(report,DcCursor.DfsReplication)["state"]!.ToString());
        Assert.Empty(_api.Writes);
    }

    [Fact]
    public void Ignored_setting_write_retries_after_restart_until_verified()
    {
        var control = Profile("powershell") with { AuditPowershellScriptBlock = true };
        var policy = new AgentPolicy(3, control, [], new JsonObject(), null, null) { WindowsAuditV2 = true };
        for (int pass = 1; pass <= 4; pass++)
        {
            _api.IgnoreWrites = pass < 4;
            var now = Helpers.Now.AddMinutes(pass);
            var report = new WindowsAuditManager(_directory, new PhysicalDurableFiles(), _api)
                .Reconcile(policy, now)["windows_audit"]!.AsObject();
            var row = Row(report, DcAuditPlan.ScriptBlock);
            Assert.Equal(pass, _api.Writes.Count);
            Assert.Equal(pass < 4 ? "blocked" : "applied", report["management_state"]!.ToString());
            if (pass == 4)
            {
                Assert.Equal("ok", row["state"]!.ToString());
                Assert.Null(row["failure"]);
                continue;
            }
            Assert.Equal("conflict", row["state"]!.ToString());
            var failure = Assert.IsType<JsonObject>(row["failure"]);
            Assert.Equal("write", failure["reason"]!.ToString());
            Assert.Equal(now, DateTimeOffset.Parse(failure["observed_at"]!.ToString()));
            Assert.False(failure.ContainsKey("native_code"));
        }
    }

    [Fact]
    public void External_drift_does_not_trigger_forced_reapplication()
    {
        var control = Profile("powershell") with { AuditPowershellScriptBlock = true };
        Run(control, v2: true);
        _api.Settings[DcAuditPlan.ScriptBlock] = 0;
        var report = Run(control);
        Assert.Equal("conflict", Row(report,DcAuditPlan.ScriptBlock)["state"]!.ToString());
        Assert.Equal("blocked", report["management_state"]!.ToString());
        Run(control with { ManageWindowsAudit = false });
        Assert.Single(_api.Writes);
    }

    [Theory]
    [InlineData("""{"dc_audit_groups":["powershell","powershell"]}""")]
    [InlineData("""{"dc_audit_groups":["other"]}""")]
    [InlineData("""{"dc_audit_groups":["processes"],"audit_powershell_script_block":true}""")]
    [InlineData("""{"dc_audit_groups":["powershell"],"audit_event_channels":true}""")]
    [InlineData("""{"dc_audit_groups":["dns"],"audit_event_channels":true,"dc_audit_managed_event_channels":["DNS Server/Analytical"]}""")]
    [InlineData("""{"dc_audit_groups":["dns"],"audit_event_channels":true,"dc_audit_managed_event_channels":["DNS Server","DNS Server"]}""")]
    [InlineData("""{"dc_audit_groups":["replication"],"audit_event_channels":true,"dc_audit_managed_event_channels":["DNS Server"]}""")]
    [InlineData("""{"dc_audit_groups":["replication"],"audit_event_channels":true,"dc_audit_managed_event_channels":["Security"]}""")]
    [InlineData("""{"dc_audit_groups":["processes"],"audit_event_channels":true,"dc_audit_managed_event_channels":["System"]}""")]
    [InlineData("""{"dc_audit_groups":["processes"],"audit_event_channels":true,"dc_audit_managed_event_channels":["Microsoft-Windows-PowerShell/Operational"]}""")]
    [InlineData("""{"dc_audit_groups":["powershell"],"audit_event_channels":true,"dc_audit_managed_event_channels":["unknown"]}""")]
    public void Rejects_unknown_or_unapproved_settings(string json) =>
        Assert.Throws<AgentException>(() => CollectionControl.Parse(JsonNode.Parse(json)));
}
