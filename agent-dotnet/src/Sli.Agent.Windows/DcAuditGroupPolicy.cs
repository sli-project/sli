using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;

namespace Sli.Agent.Windows;

internal sealed record DcAuditDomain(Guid DomainId, Guid ControllerId, Guid[] Controllers, string Root);
internal sealed record DcAuditObject(Guid Id, string Marker, uint Version, string Extensions, string Link, string Security);
internal interface IDcAuditDirectory
{
    DcAuditDomain Identify();
    DcAuditObject? Read(DcAuditDomain domain);
    void Change(DcAuditDomain domain, string step, DcAuditObject? expected, string marker, uint version, string extensions, DcAuditPolicyFiles? files = null);
}

public sealed class DcAuditGroupPolicy
{
    private sealed record Owned(DcAuditObject Gpo, DcAuditPolicyFiles Files, DcAuditContribution Contribution)
    {
        public DcAuditOwner Identity => new(Gpo.Id, Gpo.Version);
    }

    private sealed record Pending(Guid OperationId, string Action, string Phase, string Marker,
        DcAuditObject? Initial, DcAuditPolicyFiles? Empty, Owned? Target);
    private sealed record Journal(Guid Agent, Guid Domain, Guid Controller, Owned? Owner,
        Pending? Pending, DcAuditPolicyResult? Result);

    private readonly IDcAuditDirectory _directory;
    private readonly IWindowsAuditApi _api;
    private readonly IDurableFiles _files;
    private readonly string _path;
    private readonly DcAuditPolicySession _session = new();
    private readonly object _gate = new();

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public DcAuditGroupPolicy(string directory, IDurableFiles files)
        : this(directory, files, new WindowsDcAuditDirectory(), new WindowsAuditApi()) { }

    internal DcAuditGroupPolicy(string directory, IDurableFiles files, IDcAuditDirectory native, IWindowsAuditApi api)
    {
        _directory = native;
        _api = api;
        _files = files;
        _path = Path.Combine(directory, "dc-policy.json");
    }

    private void Save(Journal state) => _files.WriteAtomic(_path, JsonSerializer.SerializeToUtf8Bytes(state));
    private Journal? Load() => _files.ReadAll(_path) is { } bytes
        ? JsonSerializer.Deserialize<Journal>(bytes) ?? throw new InvalidDataException() : null;

    private static string Root(DcAuditDomain domain, Guid id) => Path.Combine(domain.Root, id.ToString("B").ToUpperInvariant());

    private static void Require(bool valid)
    {
        if (!valid) throw new InvalidDataException();
    }

    private void Verify(DcAuditDomain domain, Owned? owner)
    {
        var current = _directory.Read(domain);
        Require(current == owner?.Gpo);
        if (owner is null) return;
        var files = DcAuditPolicyFiles.Read(Root(domain, owner.Gpo.Id));
        Require(files.Matches(owner.Files));
        var actual = files.Parse(owner.Gpo.Version);
        Require(actual.Count == owner.Contribution.Written.Count
            && actual.All(pair => owner.Contribution.Written.TryGetValue(pair.Key, out int value) && pair.Value == value));
    }

    // No general-purpose policy or configuration object is executable. Recovery can only
    // undo an interrupted transaction, or confirm an already completed deletion.
    public JsonObject? Reconcile(JsonObject assignment, AsymmetricAlgorithm? key, Guid agent, long revision, DateTimeOffset now)
    {
        lock (_gate)
        {
            var saved = Load();
            bool negotiated = assignment[DcAuditPolicyCommand.Capability]?.GetValueKind() == JsonValueKind.True;
            if (!negotiated && saved?.Pending == null) return null;
            var domain = _directory.Identify();
            var state = saved ?? new Journal(agent, domain.DomainId, domain.ControllerId, null, null, null);
            Require(_api.IsSystem && state.Agent == agent && state.Domain == domain.DomainId && state.Controller == domain.ControllerId);
            if (state.Pending != null)
                state = Recover(domain, state, now);
            else if (negotiated && _session.Consume(assignment, key, agent, domain.DomainId, revision) is { } command)
            {
                try
                {
                    Require(state.Owner?.Identity == command.Expected);
                    Verify(domain, state.Owner);
                    // Introducing advanced policy on a locally managed DC can clear unrelated
                    // local settings. Only contribute where domain refresh already owns audit.
                    Require(command.Action == "remove" || _api.DomainAuditPolicy() == true);
                    var masks = _api.Query(DcAuditPolicy.Settings.Values.Select(s => s.Guid).ToArray());
                    var plan = DcAuditPolicy.Plan(command, state.Owner?.Contribution, domain.Controllers, domain.ControllerId, masks);
                    Require(plan.Digest(command) == command.PreviewDigest);
                    var pending = new Pending(command.OperationId, command.Action, "create",
                        state.Owner?.Gpo.Marker ?? "SLI Audit " + Guid.NewGuid().ToString("N"), state.Owner?.Gpo, null, null);
                    state = Apply(domain, state with { Pending = pending }, plan, now);
                }
                catch (Exception error) when (error is not OperationCanceledException)
                {
                    state = Load() ?? state;
                    if (state.Pending != null) state = Recover(domain, state, now);
                    else if (state.Result?.OperationId != command.OperationId)
                    {
                        state = state with { Result = new(command.OperationId, "refused", "preflight",
                            state.Owner?.Identity, Iso8601.Format(now)) };
                        Save(state);
                    }
                }
            }
            if (!negotiated) return null;
            var owner = state.Owner?.Identity;
            var result = state.Result;
            try { Verify(domain, state.Owner); }
            catch (Exception error) when (error is not OperationCanceledException)
            {
                owner = null;
                if (result is { Outcome: "written" or "removed" or "compensated" })
                    result = result with { Outcome = "failed", Phase = "verify" };
            }
            return DcAuditPolicyCommand.Json(new DcAuditPolicyReport(_session.SessionId, _session.Challenge,
                domain.DomainId, domain.ControllerId, owner, result));
        }
    }

    private Journal Apply(DcAuditDomain domain, Journal state, DcAuditContribution plan, DateTimeOffset now)
    {
        var tx = state.Pending!;
        void Phase(string phase)
        {
            tx = tx with { Phase = phase };
            state = state with { Pending = tx };
            Save(state);
        }

        if (tx.Action == "remove")
        {
            var owner = state.Owner!;
            Phase("unlink");
            Verify(domain, owner);
            Change(domain, "unlink", owner.Gpo, files: owner.Files);
            var unlinked = owner with { Gpo = owner.Gpo with { Link = "none" } };
            Verify(domain, unlinked);
            Phase("delete");
            Change(domain, "delete", unlinked.Gpo, files: owner.Files);
            Verify(domain, null);
            Require(Absent(domain, owner.Gpo.Id));
            return Finish(state, null, "removed", now);
        }

        if (state.Owner is null)
        {
            Phase("create");
            _directory.Change(domain, "create", null, tx.Marker, 0, "");
            var created = _directory.Read(domain) ?? throw new InvalidDataException();
            Require(created.Marker == tx.Marker && created is { Version: 0, Link: "none", Extensions: "" });
            tx = tx with { Initial = created };
            Phase("create");
            var empty = DcAuditPolicyFiles.Read(Root(domain, created.Id));
            Require(empty is { Audit: null, Template: null });
            tx = tx with { Empty = empty };
        }
        var initial = tx.Initial!;
        var before = state.Owner?.Files ?? tx.Empty!;
        var staged = initial with { Link = state.Owner == null ? "none" : "disabled" };
        var target = new Owned(staged with { Version = DcAuditPolicyFiles.Next(initial.Version),
            Extensions = DcAuditPolicyFiles.Extensions }, before.Build(initial.Version, plan.Written), plan);
        tx = tx with { Target = target };
        Phase("stage");
        if (state.Owner != null)
        {
            Verify(domain, state.Owner);
            Change(domain, "disable", initial, files: before);
        }
        Require(_directory.Read(domain) == staged);
        Phase("files");
        target.Files.Write(Root(domain, initial.Id), before, tx.OperationId);
        Phase("version");
        Change(domain, "version", staged, target.Gpo, target.Files);
        Verify(domain, target);
        Phase("link");
        Change(domain, staged.Link == "none" ? "link" : "enable", target.Gpo, files: target.Files);
        target = target with { Gpo = target.Gpo with { Link = "first" } };
        Phase("verify");
        Verify(domain, target);
        return Finish(state, target, "written", now);
    }

    private void Change(DcAuditDomain domain, string step, DcAuditObject expected, DcAuditObject? to = null, DcAuditPolicyFiles? files = null) =>
        _directory.Change(domain, step, expected, expected.Marker, to?.Version ?? expected.Version, to?.Extensions ?? expected.Extensions, files ?? throw new InvalidDataException());

    private static bool Absent(DcAuditDomain domain, Guid id)
    {
        try { File.GetAttributes(Root(domain, id)); return false; }
        catch (Exception e) when (e is DirectoryNotFoundException or FileNotFoundException) { return true; }
    }

    private Journal Finish(Journal state, Owned? owner, string outcome, DateTimeOffset now)
    {
        var tx = state.Pending!;
        var done = state with { Owner = owner, Pending = null, Result = new(tx.OperationId, outcome, tx.Phase,
            owner?.Identity ?? state.Owner?.Identity, Iso8601.Format(now)) };
        Save(done);
        return done;
    }

    private Journal Recover(DcAuditDomain domain, Journal state, DateTimeOffset now)
    {
        var tx = state.Pending!;
        try
        {
            var current = _directory.Read(domain);
            if (current is null)
            {
                if (tx.Initial != null) Require(Absent(domain, tx.Initial.Id));
                if (tx is { Action: "remove", Phase: "delete" }) return Finish(state, null, "removed", now);
                Require(state.Owner == null);
                return Finish(state, null, "compensated", now);
            }
            Require(current.Marker == tx.Marker);
            if (tx.Initial == null)
            {
                // New-GPO chose the GUID just before interruption. Bind the
                // journaled single-use provenance to it before any cleanup.
                Require(tx is { Action: "create", Phase: "create" } && current is { Version: 0, Link: "none", Extensions: "" });
                tx = tx with { Initial = current };
                state = state with { Pending = tx };
                Save(state);
            }
            var initial = tx.Initial ?? current;
            var destination = tx.Target?.Gpo ?? initial;
            Require(current.Id == initial.Id && current.Security == initial.Security
                && (current.Version == initial.Version && current.Extensions == initial.Extensions
                    || current.Version == destination.Version && current.Extensions == destination.Extensions));
            var root = Root(domain, current.Id);
            var original = state.Owner?.Files ?? tx.Empty;
            if (original != null && tx.Target != null)
                DcAuditPolicyFiles.RecoverTemporary(root, tx.OperationId, original, tx.Target.Files);
            var disk = DcAuditPolicyFiles.Read(root);
            if (original is null)
                Require(tx.Phase == "create" && current is { Version: 0, Link: "none", Extensions: "" }
                    && disk is { Audit: null, Template: null });
            else Require(disk.Transitional(original, tx.Target?.Files ?? original));

            if (state.Owner == null)
            {
                if (current.Link != "none")
                {
                    Change(domain, "unlink", current, files: disk);
                    current = current with { Link = "none" };
                }
                Require(_directory.Read(domain) == current && DcAuditPolicyFiles.Read(root).Matches(disk));
                Change(domain, "delete", current, files: disk);
                Require(Absent(domain, current.Id));
            }
            else
            {
                if (!disk.Matches(original!) || current.Version != initial.Version)
                {
                    if (current.Link == "first")
                    {
                        Change(domain, "disable", current, files: disk);
                        current = current with { Link = "disabled" };
                    }
                    Require(current.Link == "disabled" && _directory.Read(domain) == current);
                    original!.Write(root, disk, tx.OperationId);
                    if (current.Version != initial.Version) Change(domain, "version", current, initial, original);
                    current = initial with { Link = "disabled" };
                }
                Verify(domain, state.Owner with { Gpo = current });
                if (current.Link != "first") Change(domain, current.Link == "none" ? "link" : "enable", current, files: state.Owner.Files);
            }
            Verify(domain, state.Owner);
            return Finish(state, state.Owner, "compensated", now);
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            // Preserve the original intent until reconciliation can prove ownership again.
            return state with { Result = new(tx.OperationId, "failed", "recover", null, Iso8601.Format(now)) };
        }
    }
}
