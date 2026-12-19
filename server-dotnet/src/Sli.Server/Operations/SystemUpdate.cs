using System.Text.Json;
using System.Text.RegularExpressions;
using Sli.Server.Auth;
using Sli.Server.Auth.Lifecycle;
using Sli.Server.Domains;

namespace Sli.Server.Operations;

internal sealed record UpdateAttempt(string? Who, DateTimeOffset When, string Previous, string Target,
    string Result, string Step, int Duration);

internal sealed record UpdateEvent(string Event, DateTimeOffset At);

internal sealed record UpdateStatus(string? Installed = null, string? Candidate = null, string? Available = null,
    DateTimeOffset? Checked = null, string[]? Notes = null, bool Checking = false, string? CheckError = null,
    bool Running = false, string? Requested = null, Dictionary<string, DateTimeOffset>? Steps = null,
    string? Step = null, string? Result = null, int? Duration = null, string? Reason = null,
    UpdateAttempt[]? History = null, UpdateEvent[]? Log = null, bool Pending = false);

internal static class SystemUpdate
{
    internal const string Route = "/api/v1/operations/system-update";
    private const string StatusFile = "/var/lib/sli-upgrade/status.json";
    private const string RequestFile = "/run/sli/api/upgrade.json";
    private static readonly string[] Steps = ["download", "signature", "backup", "stop", "install", "database", "start", "verify"];
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly object Gate = new();

    private static bool Version(string? value) => value is { Length: > 0 and <= 128 }
        && Regex.IsMatch(value, @"\A[a-zA-Z0-9][a-zA-Z0-9.+~-]*\z", RegexOptions.CultureInvariant);

    internal static UpdateStatus Read(string path)
    {
        try
        {
            using var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            if (file.Length > 512 * 1024) throw new JsonException();
            var state = JsonSerializer.Deserialize<UpdateStatus>(file, Json) ?? throw new JsonException();
            if (!Version(state.Installed) || state.Candidate is not null && (!Version(state.Candidate) || !Version(state.Available))
                || state.Notes is { Length: > 100 } || state.Notes?.Any(x => x is null or { Length: > 240 }) == true
                || state.Steps?.Keys.Any(key => !Steps.Contains(key)) == true
                || state.Log is { Length: > 32 } || state.Log?.Any(entry => entry is null || entry.At == default
                    || !Steps.Contains(entry.Event) && entry.Event is not ("recovering" or "success" or "rollback" or "failed")) == true
                || state.Result is not (null or "success" or "rollback" or "failed")
                || (state.Running || state.Result != null) && (!Version(state.Requested) || state.Step is null
                    || state.Steps?.ContainsKey(state.Step) != true)
                || state.Result != null && state.Duration is null or < 0
                || state.History is { Length: > 100 } || state.History?.Any(row => row is null || row.When == default
                    || row.Who?.Length > 128 || !Version(row.Previous) || !Version(row.Target) || !Steps.Contains(row.Step)
                    || row.Duration < 0 || row.Result is not ("success" or "rollback" or "failed")) == true)
                throw new JsonException();
            return state;
        }
        catch (FileNotFoundException) { return new(); }
        catch (DirectoryNotFoundException) { return new(); }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
        { throw new OperationsInputException("update_status_unavailable", 503); }
    }

    internal static void Enqueue(string status, string request, string who, string? expected)
    {
        lock (Gate)
        {
            var state = Read(status);
            if (state.Running || state.Checking || File.Exists(request))
                throw new OperationsInputException("update_busy", 409);
            if (expected != null && (state.Candidate != expected || !Version(expected)))
                throw new OperationsInputException("update_candidate_changed", 409);
            string temp = request + "." + Guid.NewGuid().ToString("N");
            try
            {
                using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    JsonSerializer.Serialize(stream, new { who, when = DateTimeOffset.UtcNow, expected });
                File.Move(temp, request, overwrite: false);
            }
            catch (IOException) when (File.Exists(request)) { throw new OperationsInputException("update_busy", 409); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            { throw new OperationsInputException("update_unavailable", 503); }
            finally { if (File.Exists(temp)) File.Delete(temp); }
        }
    }

    internal static async Task HandleAsync(HttpContext context, Principal principal, CancellationToken ct)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (HttpMethods.IsPost(context.Request.Method))
        {
            using var body = await AuthJsonBody.ReadAsync(context, ct, 512);
            if (body.RootElement.ValueKind != JsonValueKind.Object || body.RootElement.EnumerateObject().Count() != 1
                || !body.RootElement.TryGetProperty("expected", out var expected)
                || expected.ValueKind is not (JsonValueKind.Null or JsonValueKind.String))
                throw new OperationsInputException("invalid_update_request");
            string who = principal.Username is { Length: > 0 and <= 128 } name && !name.Any(char.IsControl)
                ? name : principal.Id.ToString(System.Globalization.CultureInfo.InvariantCulture);
            Enqueue(StatusFile, RequestFile, who, expected.GetString());
            await DomainHttp.WriteAsync(context, new { pending = true }, 202, ct);
            return;
        }
        var state = Read(StatusFile) with { Pending = File.Exists(RequestFile) };
        await DomainHttp.WriteAsync(context, JsonSerializer.SerializeToNode(state, Json)!, 200, ct);
    }
}
