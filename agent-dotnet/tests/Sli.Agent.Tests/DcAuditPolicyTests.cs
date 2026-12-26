using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Tests.Support;
using Sli.Agent.Windows;
using Xunit;
using static Sli.Agent.Tests.DcAuditPolicyCommandTests;

namespace Sli.Agent.Tests;

public sealed class DcAuditPolicyTests : IDisposable
{
    private readonly string _root = Helpers.TempDirectory();
    private readonly Guid _agent = Guid.NewGuid();
    private readonly ECDsa _key = Helpers.NewKey();
    private readonly DcWindowsAuditTests.AuditApi _api = new();
    private readonly DirectoryFixture _ad;
    private DcAuditGroupPolicy _policy;
    private DcAuditContribution? _last;
    private static readonly DcAuditSelection Process = new("processes", "process_creation");
    private static readonly DcAuditSelection Logon = new("logons", "logon");

    public DcAuditPolicyTests()
    {
        _ad = new DirectoryFixture(_root);
        _api.Policies[DcAuditPolicy.Settings["logon"].Guid] = "LAB-Audit; SLI LAB-DC01 Audit";
        _policy = Restart();
    }

    public void Dispose()
    {
        _key.Dispose();
        Directory.Delete(_root, true);
    }

    private DcAuditGroupPolicy Restart() => new(_root, new PhysicalDurableFiles(), _ad, _api);
    private DcAuditPolicyReport Run(JsonObject? command = null) => DcAuditPolicyCommand.Read<DcAuditPolicyReport>(
        _policy.Reconcile(Assignment(command), _key, _agent, 1, Helpers.Now)!);

    private DcAuditPolicyCommand Preview(params DcAuditSelection[] selections)
    {
        var report = Run();
        var names = selections.Select(s => s.Setting).Union(_last?.Written.Keys ?? Enumerable.Empty<string>());
        var masks = _api.Query(DcAuditPolicy.Settings.Values.Select(s => s.Guid).ToArray());
        var values = names.Select(name =>
        {
            int mask = masks[DcAuditPolicy.Settings[name].Guid];
            return new DcAuditObservation(name, (mask & 1) != 0, (mask & 2) != 0);
        }).ToArray();
        var command = new DcAuditPolicyCommand(Guid.NewGuid(), report.SessionId, report.Challenge, _agent, report.DomainId,
            1, selections.Length == 0 ? "remove" : report.Owner == null ? "create" : "update", report.Owner,
            selections, [new(report.ControllerId, values)], "", true);
        _last = DcAuditPolicy.Plan(command, _last, _ad.Domain.Controllers, report.ControllerId, masks);
        return command with { PreviewDigest = _last.Digest(command) };
    }

    private DcAuditPolicyReport Execute(params DcAuditSelection[] selections) => Run(Preview(selections).Sign(Helpers.Signer(_key)));

    [Fact]
    public void Old_server_local_commands_and_missing_proof_cannot_write()
    {
        var packet = Preview(Process).Sign(Helpers.Signer(_key));
        Assert.Null(_policy.Reconcile(new() { [DcAuditPolicyCommand.Request] = packet }, _key, _agent, 1, Helpers.Now));
        Run(new JsonObject { ["path"] = "password-sentinel" });
        var forged = packet.DeepClone().AsObject();
        forged["command"]!["reauthenticated"] = false;
        Run(forged);
        Assert.Empty(_ad.Steps);
        Assert.Empty(Directory.GetFiles(_root));
        Assert.Equal("written", Run(packet.DeepClone().AsObject()).Result!.Outcome);
        Assert.DoesNotContain("password-sentinel", File.ReadAllText(Path.Combine(_root, "dc-policy.json")));
        _policy = Restart();
        Run(packet.DeepClone().AsObject());
        Assert.Equal(["create", "version", "link"], _ad.Steps);
    }

    [Fact]
    public void A_local_conflict_does_not_block_domain_enable_or_turn_a_receipt_into_effective_success()
    {
        var guid = DcAuditPolicy.Settings[Process.Setting].Guid;
        var state = new JsonObject { ["command_line"] = null, ["subcategories"] = new JsonObject
        {
            [guid] = new JsonObject { ["phase"] = "conflict", ["applied"] = 1, ["previous"] = 0 }
        } };
        string path = Path.Combine(_root, "state.json");
        File.WriteAllText(path, state.ToJsonString());
        var manager = new WindowsAuditManager(_root, new PhysicalDurableFiles(), _api);
        var control = CollectionControl.Parse(new JsonObject
        {
            ["manage_windows_audit"] = true, ["dc_audit_groups"] = new JsonArray("processes")
        });
        var policy = new AgentPolicy(1, control, [], new JsonObject(), null, null) { WindowsAuditV2 = true };
        JsonNode Read(int minutes)
        {
            manager.RefreshPolicyReadback();
            var body = manager.Reconcile(policy, Helpers.Now.AddMinutes(minutes));
            return body["windows_audit"]!["families"]!["domain_controller"]!["required"]!.AsArray()
                .Single(row => row!["guid"]!.ToString() == guid)!;
        }
        var before = Read(0);
        Assert.Equal("managed_by_gpo", before["state"]!.ToString());
        Assert.Null(before["policy_name"]);
        Assert.Equal("written", Execute(Process).Result!.Outcome);
        _api.Policies[guid] = "Baseline";
        var enforced = Read(1);
        Assert.Equal("Baseline", enforced["policy_name"]!.ToString());
        Assert.False(enforced["actual_success"]!.GetValue<bool>());
        _api.Policies[guid] = "SLI Audit";
        _api.Masks[guid] = 1;
        var applied = Read(2);
        Assert.True(applied["actual_success"]!.GetValue<bool>());
        Assert.Equal("SLI Audit", applied["policy_name"]!.ToString());
        Assert.Equal(state.ToJsonString(), File.ReadAllText(path));
        Assert.Empty(_api.WrittenMasks);
    }

    [Fact]
    public void Only_missing_bits_are_published_and_effective_state_stays_independent()
    {
        _api.Masks[DcAuditPolicy.Settings[Process.Setting].Guid] = 2;
        _api.Masks[DcAuditPolicy.Settings[Logon.Setting].Guid] = 3;
        var result = Execute(Process, Logon);
        Assert.Equal("written", result.Result!.Outcome);
        var entries = DcAuditPolicyFiles.Read(_ad.PathToGpo).Parse(1);
        Assert.Equal(3, entries[Process.Setting]);
        Assert.False(entries.ContainsKey(Logon.Setting));
        Assert.Equal(2, _api.Masks[DcAuditPolicy.Settings[Process.Setting].Guid]);
        Assert.Empty(_api.WrittenMasks);
        Assert.Equal("LAB-Audit; SLI LAB-DC01 Audit", _api.Policies[DcAuditPolicy.Settings[Logon.Setting].Guid]);
        Assert.Equal("removed", Execute().Result!.Outcome);
        Assert.Null(_ad.Gpo);
        Assert.Empty(_api.WrittenMasks);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Shared_and_unnamed_settings_survive_dropping_one_group(bool reverse)
    {
        var directory = new DcAuditSelection("directory_changes", "directory_service_changes");
        var group = new DcAuditSelection("group_policy", directory.Setting);
        var first = Execute(reverse ? group : directory, reverse ? directory : group);
        Assert.Equal("written", first.Result!.Outcome);
        _api.Masks[DcAuditPolicy.Settings[directory.Setting].Guid] = 1;
        var second = Execute(reverse ? directory : group, Process);
        Assert.Equal(first.Owner!.PolicyId, second.Owner!.PolicyId);
        Assert.Equal(1, DcAuditPolicyFiles.Read(_ad.PathToGpo).Parse(2)[directory.Setting]);
        Assert.Equal("first", _ad.Gpo!.Link);
    }

    [Fact]
    public void All_controllers_contribute_to_the_floor_and_an_enforced_winner_blocks_reapplication()
    {
        var command = Preview(Process);
        var other = Guid.NewGuid();
        command = command with { Controllers = [.. command.Controllers, new(other, [new(Process.Setting, false, true)])] };
        var local = _ad.Domain.ControllerId;
        var masks = new Dictionary<string, int> { [DcAuditPolicy.Settings[Process.Setting].Guid] = 0 };
        var plan = DcAuditPolicy.Plan(command, null, [other, local], local, masks);
        Assert.Equal(3, plan.Written[Process.Setting]);
        Assert.Throws<InvalidDataException>(() => DcAuditPolicy.Plan(command, null, [local], local, masks));
        command = command with { Action = "update", Expected = new(Guid.NewGuid(), 1) };
        Assert.Throws<InvalidDataException>(() => DcAuditPolicy.Plan(command, plan, [other, local], local, masks));
    }

    [Fact]
    public void Failed_publish_compensates_in_the_same_cycle()
    {
        Execute(Process);
        var previous = _ad.Gpo;
        var files = DcAuditPolicyFiles.Read(_ad.PathToGpo);
        _ad.FailEnable = true;
        var result = Execute(Logon);
        Assert.Equal("compensated", result.Result!.Outcome);
        Assert.Equal("link", result.Result.Phase);
        Assert.Equal(previous, _ad.Gpo);
        Assert.True(files.Matches(DcAuditPolicyFiles.Read(_ad.PathToGpo)));
    }

    [Fact]
    public void Missing_controller_unknown_mask_and_changed_preview_fail_closed()
    {
        var command = Preview(Process);
        var domain = _ad.Domain;
        Assert.Throws<InvalidDataException>(() => DcAuditPolicy.Plan(command, null, domain.Controllers, domain.ControllerId,
            new Dictionary<string, int>()));
        Assert.Throws<InvalidDataException>(() => DcAuditPolicy.Plan(command, null, [domain.ControllerId, Guid.NewGuid()],
            domain.ControllerId, _api.Masks));
        var result = Run((command with { PreviewDigest = new string('0', 64) }).Sign(Helpers.Signer(_key)));
        Assert.Equal("refused", result.Result!.Outcome);
        Assert.Empty(_ad.Steps);
    }

    [Theory]
    [InlineData("collision")]
    [InlineData("files")]
    [InlineData("marker")]
    [InlineData("version")]
    public void Same_name_or_external_edits_block_destructive_changes(string drift)
    {
        var create = Preview(Process);
        if (drift == "collision")
        {
            _ad.Gpo = new(Guid.NewGuid(), "foreign", 0, "", "none", "");
            Assert.Equal("refused", Run(create.Sign(Helpers.Signer(_key))).Result!.Outcome);
            Assert.Empty(_ad.Steps);
            return;
        }
        Run(create.Sign(Helpers.Signer(_key)));
        var remove = Preview();
        if (drift == "files") File.AppendAllText(Path.Combine(_ad.PathToGpo, "GPT.INI"), "changed");
        else _ad.Gpo = drift == "version" ? _ad.Gpo! with { Version = 3 } : _ad.Gpo! with { Marker = "foreign" };
        Assert.Null(Run(remove.Sign(Helpers.Signer(_key))).Owner);
        Assert.DoesNotContain("unlink", _ad.Steps);
        Assert.DoesNotContain("delete", _ad.Steps);
    }

    [Theory]
    [InlineData("create", "create")]
    [InlineData("create", "files")]
    [InlineData("create", "version")]
    [InlineData("create", "link")]
    [InlineData("update", "disable")]
    [InlineData("update", "files")]
    [InlineData("update", "version")]
    [InlineData("update", "enable")]
    [InlineData("remove", "unlink")]
    [InlineData("remove", "delete")]
    public void Restart_restores_exact_prior_state_or_confirms_completed_deletion(string action, string step)
    {
        if (action != "create")
        {
            Execute(Process);
            _api.Masks[DcAuditPolicy.Settings[Process.Setting].Guid] = 1;
        }
        var previous = _ad.Gpo;
        var original = previous != null ? DcAuditPolicyFiles.Read(_ad.PathToGpo) : null;
        var command = action == "remove" ? Preview() : Preview(Logon);
        _ad.Interrupt = step;
        Assert.Throws<OperationCanceledException>(() => Run(command.Sign(Helpers.Signer(_key))));
        _policy = Restart();
        var result = Run();
        Assert.Equal(step == "delete" ? "removed" : "compensated", result.Result!.Outcome);
        Assert.Equal(step == "delete" ? null : previous, _ad.Gpo);
        if (_ad.Gpo != null) Assert.True(DcAuditPolicyFiles.Read(_ad.PathToGpo).Matches(original!));
    }

    private sealed class DirectoryFixture(string root) : IDcAuditDirectory
    {
        private static DcAuditDomain Local(string root)
        {
            var id = Guid.NewGuid();
            return new(Guid.NewGuid(), id, [id], root);
        }

        public DcAuditDomain Domain { get; } = Local(root);
        public DcAuditDomain Identify() => Domain;
        public DcAuditObject? Gpo { get; set; }
        public string PathToGpo => Path.Combine(Domain.Root, Gpo!.Id.ToString("B").ToUpperInvariant());
        public List<string> Steps { get; } = [];
        public string? Interrupt { get; set; }
        public bool FailEnable { get; set; }
        public DcAuditObject? Read(DcAuditDomain domain) => Gpo;
        public void Change(DcAuditDomain domain, string step, DcAuditObject? expected, string marker, uint version, string extensions, DcAuditPolicyFiles? files = null)
        {
            Assert.Equal(Gpo, expected);
            if (expected != null) Assert.True(DcAuditPolicyFiles.Read(PathToGpo).Matches(files!));
            Steps.Add(step);
            switch (step)
            {
                case "create":
                    Gpo = new(Guid.NewGuid(), marker, 0, "", "none", "unchanged");
                    Directory.CreateDirectory(PathToGpo);
                    File.WriteAllBytes(Path.Combine(PathToGpo, "GPT.INI"), DcAuditPolicyFilesTests.Ini(0));
                    break;
                case "disable": Gpo = Gpo! with { Link = "disabled" }; break;
                case "version":
                    Assert.NotEqual("first", Gpo!.Link);
                    DcAuditPolicyFiles.Read(PathToGpo).Parse(version);
                    if (Interrupt == "files")
                    {
                        Interrupt = null;
                        throw new OperationCanceledException();
                    }
                    Gpo = Gpo with { Version = version, Extensions = extensions };
                    break;
                case "link":
                case "enable":
                    if (FailEnable)
                    {
                        FailEnable = false;
                        throw new IOException();
                    }
                    DcAuditPolicyFiles.Read(PathToGpo).Parse(Gpo!.Version);
                    Gpo = Gpo with { Link = "first" };
                    break;
                case "unlink": Gpo = Gpo! with { Link = "none" }; break;
                case "delete":
                    Assert.Equal("none", Gpo!.Link);
                    Directory.Delete(PathToGpo, true);
                    Gpo = null;
                    break;
                default: throw new InvalidDataException();
            }
            if (step == Interrupt)
            {
                Interrupt = null;
                throw new OperationCanceledException();
            }
        }
    }
}
