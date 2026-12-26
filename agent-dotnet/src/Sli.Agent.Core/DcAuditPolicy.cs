using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

public sealed record DcAuditContribution(DcAuditSelection[] Selections, Dictionary<string, int> Original,
    Dictionary<string, int> Written)
{
    public string Digest(DcAuditPolicyCommand command) => Packets.Digest(DcAuditPolicyCommand.Json(new
    {
        command.AgentId, command.DomainId, command.Revision, command.Action, command.Expected,
        command.Controllers, Selections, Original, Written,
        OverrideLegacyAudit = command.Action != "remove"
    }));
}

public static class DcAuditPolicy
{
    // Explicit groups only. New catalogue entries, optional connection auditing,
    // registry settings and directory SACLs must never opt themselves in.
    private static readonly string[] Groups =
    [
        "logons", "accounts", "directory_changes", "replication", "policy_changes", "scheduled_tasks",
        "processes", "group_policy", DcAuditPlan.Shares, DcDpapiAudit.Group, HostIntegrityAudit.Integrity,
        HostIntegrityAudit.Devices, DcFirewallAudit.Policy
    ];

    private static readonly Dictionary<DcAuditSelection, AuditRequirement> Allowed = Groups
        .SelectMany(group => DcAuditPlan.Groups[group].Requirements.Select(spec =>
            KeyValuePair.Create(new DcAuditSelection(group, spec.Name), spec))).ToDictionary();

    public static readonly IReadOnlyDictionary<string, AuditRequirement> Settings =
        DcAuditPlan.MergeRequirements(Allowed.Values).ToDictionary(spec => spec.Name);

    public static bool ValidSelections(DcAuditPolicyCommand command) =>
        command.Selections is { Length: <= 64 } ids && ids.All(id => id != null && Allowed.ContainsKey(id))
        && ids.Distinct().Count() == ids.Length && command.Expected?.PolicyId != Guid.Empty
        && command.Action switch
        {
            "create" => ids.Length > 0 && command.Expected is null,
            "update" => ids.Length > 0 && command.Expected is not null,
            "remove" => ids.Length == 0 && command.Expected is not null,
            _ => false
        };

    // The signed preview supplies observations, never output values. Independently
    // derive the minimum missing bits and keep contributions per group.
    public static DcAuditContribution Plan(DcAuditPolicyCommand command, DcAuditContribution? previous,
        IReadOnlyCollection<Guid> controllers, Guid local, IReadOnlyDictionary<string, int> actual)
    {
        if (!ValidSelections(command) || (previous is null) != (command.Expected is null)
            || !controllers.Contains(local) || controllers.Contains(Guid.Empty)
            || command.Controllers is not { Length: > 0 } reports || reports.Any(r => r is null)
            || reports.Length != controllers.Count || !reports.Select(r => r.ControllerId).ToHashSet().SetEquals(controllers))
            throw new InvalidDataException();

        var required = DcAuditPlan.MergeRequirements(command.Selections.Select(id => Allowed[id]));
        var names = required.Select(item => item.Name).Union(previous?.Written.Keys ?? Enumerable.Empty<string>()).ToArray();
        var observations = new Dictionary<Guid, Dictionary<string, int>>();
        foreach (var report in reports)
        {
            if (report.Observations is null || report.Observations.Length != names.Length
                || report.Observations.Any(o => o == null || !names.Contains(o.Setting))) throw new InvalidDataException();
            observations.Add(report.ControllerId, report.Observations.ToDictionary(o => o.Setting,
                o => (o.Success ? 1 : 0) | (o.Failure ? 2 : 0)));
        }
        foreach (var name in names)
            if (!actual.TryGetValue(Settings[name].Guid, out var mask) || mask != observations[local][name])
                throw new InvalidDataException();

        var original = new Dictionary<string, int>();
        var written = new Dictionary<string, int>();
        foreach (var spec in required)
        {
            var values = observations.Values.Select(dc => dc[spec.Name]).ToArray();
            int baseline;
            if (previous != null && previous.Written.TryGetValue(spec.Name, out var old))
            {
                // Do not repeatedly push against an enforced policy or absorb foreign drift.
                if (values.Any(value => value != old)) throw new InvalidDataException();
                baseline = previous.Original[spec.Name];
            }
            else
            {
                if (values.All(value => (value & spec.Mask) == spec.Mask)) continue;
                baseline = values.Aggregate(0, (bits, value) => bits | value);
            }
            original.Add(spec.Name, baseline);
            written.Add(spec.Name, baseline | spec.Mask);
        }
        if (command.Action != "remove" && written.Count == 0) throw new InvalidDataException();
        return new(command.Selections, original, written);
    }
}

public sealed class DcAuditPolicySession
{
    private readonly object _gate = new();
    private readonly HashSet<Guid> _consumed = [];
    private string _challenge = RandomNumberGenerator.GetHexString(64, lowercase: true);
    public Guid SessionId { get; } = Guid.NewGuid();
    public string Challenge { get { lock (_gate) return _challenge; } }

    public DcAuditPolicyCommand? Consume(JsonObject assignment, AsymmetricAlgorithm? serverKey, Guid agent,
        Guid domain, long revision)
    {
        if (assignment[DcAuditPolicyCommand.Capability]?.GetValueKind() != JsonValueKind.True
            || assignment[DcAuditPolicyCommand.Request] is not JsonObject packet || serverKey is null) return null;
        try
        {
            var command = DcAuditPolicyCommand.Verify(packet, serverKey);
            if (!command.Reauthenticated || agent == Guid.Empty || domain == Guid.Empty
                || command.OperationId == Guid.Empty || command.AgentId != agent || command.DomainId != domain
                || command.SessionId != SessionId || command.Revision != revision || revision < 1
                || !DcAuditPolicyCommand.IsDigest(command.PreviewDigest) || !DcAuditPolicy.ValidSelections(command)) return null;
            lock (_gate)
            {
                if (command.Challenge != _challenge || !_consumed.Add(command.OperationId)) return null;
                _challenge = RandomNumberGenerator.GetHexString(64, lowercase: true);
                return command;
            }
        }
        catch (Exception error) when (error is JsonException or CryptographicException or FormatException
            or ArgumentException or ProtocolException or InvalidOperationException) { return null; }
    }
}
