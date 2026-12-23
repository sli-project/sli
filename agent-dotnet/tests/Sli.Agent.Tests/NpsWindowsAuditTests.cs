using Sli.Agent.Core;
using Sli.Agent.Tests.Support;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class NpsWindowsAuditTests : IDisposable
{
    private readonly string _directory = Helpers.TempDirectory();
    private readonly Guid _registration = Guid.NewGuid();
    private readonly AuditApi _native = new();
    public void Dispose() => Directory.Delete(_directory, true);

    [Fact]
    public void Domain_policy_blocks_unlisted_nps_mask()
    {
        _native.DomainPolicy = true;
        Assert.Equal("managed_by_gpo", Run(true, true)!["state"]!.ToString());
        Assert.Empty(_native.Writes);
    }

    [Theory]
    [InlineData(true, "managed_by_gpo")]
    [InlineData(null, "unknown")]
    public void Policy_change_before_write_allows_a_later_retry(bool? domain, string expected)
    {
        _native.FirstReadClear = true;
        _native.DomainPolicy = domain;
        var blocked = Run(true, true)!;
        Assert.Equal(expected, blocked["state"]!.ToString());
        Assert.Null(blocked["original_mask"]);
        Assert.Empty(Directory.EnumerateFiles(_directory));
        Assert.Empty(_native.Writes);
        _native.DomainPolicy = false;
        Assert.Equal("ok", Run(true, true)!["state"]!.ToString());
        Assert.Equal(3, Assert.Single(_native.Writes));
    }

    [Theory]
    [InlineData(true, "mask", "missing")]
    [InlineData(false, "mask", "missing")]
    [InlineData(true, "domain", "managed_by_gpo")]
    [InlineData(false, "domain", "ok")]
    [InlineData(true, "owner", "unknown")]
    [InlineData(false, "owner", "unknown")]
    [InlineData(true, "service", "missing")]
    [InlineData(false, "service", "ok")]
    public void Change_during_journal_save_cancels_write_and_preserves_retry(bool manage, string change, string expected)
    {
        _native.Mask = 1;
        if (!manage) Run(true, true);
        _native.Writes.Clear();
        var path = Path.Combine(_directory, $"nps-audit-{_registration:D}.json");
        var files = new FaultyFiles(new PhysicalDurableFiles());
        var before = files.ReadAll(path);
        string service = "running";
        files.FailWrite = _ =>
        {
            files.FailWrite = null;
            switch (change)
            {
                case "mask": _native.Mask = 2; break;
                case "domain": _native.DomainPolicy = true; break;
                case "owner": _native.Owner = "unknown"; break;
                case "service": service = "stopped"; break;
            }
            return false;
        };
        var report = new NpsWindowsAudit(_directory, files, _native, () => service)
            .Reconcile(_registration, true, manage, Helpers.Now)!;
        Assert.Empty(_native.Writes);
        Assert.Equal(before, files.ReadAll(path));
        Assert.Equal(expected, report["state"]!.ToString());
        Assert.Equal(service, report["service"]!.ToString());
        Assert.Equal(_native.Mask, report["actual_mask"]!.GetValue<int>());

        _native.DomainPolicy = false;
        _native.Owner = "ok";
        if (!manage) _native.Mask = 3;
        var retry = Run(true, manage)!;
        Assert.Equal(manage ? "ok" : "restored", retry["state"]!.ToString());
        Assert.Equal(manage ? 3 : 1, Assert.Single(_native.Writes));
        Assert.Equal(manage && change == "mask" ? 2 : 1, retry["original_mask"]!.GetValue<int>());
    }

    [Fact]
    public void Unlisted_enabled_mask_retains_its_timestamp_under_domain_policy()
    {
        var initial = Run(true, true)!;
        _native.DomainPolicy = true;
        var observed = Run(true, false)!;
        Assert.Equal("ok", observed["state"]!.ToString());
        Assert.Equal(initial["enabled_at"]!.ToString(), observed["enabled_at"]!.ToString());
        Assert.Single(_native.Writes);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void Applies_only_nps_and_keeps_original_mask_across_restart_and_revocation(int original)
    {
        _native.Mask = original;
        Assert.Equal("missing", Run(observe: true, manage: false)!["state"]!.ToString());
        Assert.Empty(_native.Writes);
        var applied = Run(observe: true, manage: true)!;
        Assert.Equal(3, _native.Mask);
        Assert.Equal(original, applied["original_mask"]!.GetValue<int>());
        Assert.NotNull(applied["enabled_at"]);
        Assert.Equal(applied.ToJsonString(), Run(observe: true, manage: true)!.ToJsonString());
        Assert.Equal("restored", Run(observe: true, manage: false)!["state"]!.ToString());
        Assert.Equal("restored", Run(observe: true, manage: false)!["state"]!.ToString());
        Assert.Equal(new[] { 3, original }, _native.Writes);
    }

    [Fact]
    public void Refuses_gpo_and_does_not_restore_over_external_drift()
    {
        _native.Owner = "managed_by_gpo";
        Assert.Equal("managed_by_gpo", Run(observe: true, manage: true)!["state"]!.ToString());
        Assert.Empty(_native.Writes);
        _native.Owner = "ok";
        Run(observe: true, manage: true);
        _native.Mask = 2;
        Assert.Equal("conflict", Run(observe: true, manage: false)!["state"]!.ToString());
        Assert.Equal(2, _native.Mask);
        Assert.Single(_native.Writes);
    }

    [Fact]
    public void Preserves_preexisting_mask_and_guards_replacement_registrations()
    {
        _native.Mask = 3;
        Run(observe: true, manage: true);
        Run(observe: true, manage: false);
        Assert.Empty(_native.Writes);
        _native.Mask = 1;
        Run(observe: true, manage: true);
        Assert.Null(Run(observe: false, manage: false, Guid.NewGuid()));
        Assert.Single(_native.Writes);
        Assert.Null(Run(observe: false, manage: false));
        Assert.Equal(new[] { 3, 1 }, _native.Writes);
    }

    [Theory]
    [InlineData("stopped")]
    [InlineData("missing")]
    [InlineData("unknown")]
    public void Does_not_enable_audit_without_running_service(string service)
    {
        Assert.Equal(service, Run(observe: true, manage: true, service: service)!["service"]!.ToString());
        Assert.Empty(_native.Writes);
    }

    [Fact]
    public void Refuses_local_changes_when_agent_lacks_the_system_token()
    {
        _native.IsSystem = false;
        Assert.Equal("access_denied", Run(observe: true, manage: true)!["state"]!.ToString());
        Assert.Empty(_native.Writes);
    }

    private System.Text.Json.Nodes.JsonObject? Run(bool observe, bool manage, Guid? registration = null, string service = "running") =>
        new NpsWindowsAudit(_directory, new PhysicalDurableFiles(), _native, () => service)
            .Reconcile(registration ?? _registration, observe, manage, Helpers.Now);

    private sealed class AuditApi : IWindowsAuditApi
    {
        public int Mask { get; set; }
        public string Owner { get; set; } = "ok";
        public List<int> Writes { get; } = [];
        public bool IsSystem { get; set; } = true;
        public int? CommandLine { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public string CommandLineOwnership() => throw new NotSupportedException();
        public bool? DomainPolicy { get; set; } = false;
        public bool FirstReadClear { get; set; }
        public bool? DomainAuditPolicy()
        {
            if (!FirstReadClear) return DomainPolicy;
            FirstReadClear = false;
            return false;
        }
        public string Ownership() => throw new NotSupportedException();
        public string Ownership(IReadOnlyCollection<string> guids)
        {
            Assert.Equal(NpsWindowsAudit.Subcategory, Assert.Single(guids));
            return Owner;
        }
        public Dictionary<string, int> Query(IReadOnlyCollection<string> guids) => new() { [Assert.Single(guids)] = Mask };
        public void Set(IReadOnlyDictionary<string, int> changes)
        {
            var item = Assert.Single(changes);
            Assert.Equal(NpsWindowsAudit.Subcategory, item.Key);
            Mask = item.Value;
            Writes.Add(Mask);
        }
    }
}
