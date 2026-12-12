using System.Globalization;
using System.Net.Sockets;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sli.Server.Operations;

internal sealed record BackupSettingsValues(bool Enabled, string? Path, string? Revision, string? Time = null, int? Copies = null);
internal sealed record BackupSettingsState(BackupSettingsValues Values, string StorageStatus);
internal sealed record BackupSettingsReply(BackupSettingsState? State, string? Error);
internal sealed record BackupMessage([property: JsonPropertyName("code")] string Code)
{
    [JsonPropertyName("params")]
    public object Params { get; } = new { };
}
internal sealed record BackupRun([property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("started_at_utc")] DateTimeOffset? StartedAtUtc = null,
    [property: JsonPropertyName("reason_code")] string? ReasonCode = null,
    [property: JsonPropertyName("backup_id"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? BackupId = null)
{
    [JsonPropertyName("message"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public BackupMessage? Message => ReasonCode is null ? null : BackupSettingsClient.MessageFor(ReasonCode);
}
internal sealed record BackupSet(
    [property: JsonPropertyName("backup_id")] string Id,
    [property: JsonPropertyName("finished_at_utc")] DateTimeOffset FinishedAtUtc,
    [property: JsonPropertyName("size_bytes")] long? SizeBytes,
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("verified_at_utc")] DateTimeOffset? VerifiedAtUtc,
    [property: JsonPropertyName("message"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] BackupMessage? Message = null);
internal sealed record BackupList([property: JsonPropertyName("run")] BackupRun Run,
    [property: JsonPropertyName("items")] IReadOnlyList<BackupSet> Items);
internal sealed record BackupReply<T>(T? Data, string? Error) where T : class;

internal sealed class BackupSettingsClient
{
    internal const string Invalid = "backup_settings_invalid";
    internal const string Unavailable = "backup_settings_unavailable";
    private const int FrameLimit = 8192;
    private static readonly JsonSerializerOptions RequestOptions = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    private static readonly JsonDocumentOptions ResponseOptions = new() { MaxDepth = 4 };
    private static readonly BackupSettingsReply Failed = new(null, Unavailable);

    private readonly Func<CancellationToken, ValueTask<Stream>> connect;

    public BackupSettingsClient() : this(ConnectAsync) { }

    internal BackupSettingsClient(Func<CancellationToken, ValueTask<Stream>> connect) => this.connect = connect;

    internal Task<BackupSettingsReply> GetAsync(CancellationToken ct) =>
        RequestAsync(new { action = "get" }, ParseResponse, Failed, new(null, Invalid), ct);

    internal Task<BackupSettingsReply> SetAsync(BackupSettingsValues values, CancellationToken ct) =>
        RequestAsync(values.Time is null
                ? (object)new { action = "set", enabled = values.Enabled, path = values.Path, revision = values.Revision }
                : new { action = "set", enabled = values.Enabled, path = values.Path, revision = values.Revision, time = values.Time, copies = values.Copies },
            ParseResponse, Failed, new(null, Invalid), ct);

    internal Task<BackupReply<BackupRun>> RunAsync(CancellationToken ct) => BackupRequestAsync("run", json =>
        HasFields(json, "ok", "run") && ReadRun(json.GetProperty("run")) is { Status: "running" } run ? run : null, ct);

    internal Task<BackupReply<BackupList>> ListAsync(CancellationToken ct) => BackupRequestAsync("list", ReadList, ct);

    private Task<BackupReply<T>> BackupRequestAsync<T>(string action, Func<JsonElement, T?> read, CancellationToken ct)
        where T : class
    {
        BackupReply<T> failed = new(null, Unavailable);
        return RequestAsync(new { action }, json =>
        {
            if (ReadError(json) is { } error && BackupErrorStatus(error) is not null) return new(null, error);
            return json.ValueKind == JsonValueKind.Object && json.TryGetProperty("ok", out var ok) &&
                ok.ValueKind == JsonValueKind.True && read(json) is { } data ? new(data, null) : failed;
        }, failed, new(null, Invalid), ct);
    }

    internal static int? BackupErrorStatus(string? error) => error switch
    {
        "native_backup_running" or "native_transaction_pending" or "native_host_busy" => 409,
        "native_backup_storage_unconfigured" => 409,
        "native_backup_start_failed" => 503,
        _ => error == "backup_settings_revision_conflict" ? null : ErrorStatus(error),
    };

    internal static BackupMessage MessageFor(string error) => new(error switch
    {
        "native_backup_running" => "backupRuns.alreadyRunning",
        "native_transaction_pending" => "backupRuns.upgrade",
        "native_host_busy" => "backupRuns.busy",
        Unavailable or "native_backup_start_failed" => "backupRuns.unavailable",
        "native_backup_storage_unconfigured" => "backupRuns.unconfigured",
        "native_backup_root_invalid" or "native_backup_root_mount_mismatch" => "backupRuns.volumeUnavailable",
        "native_backup_root_untrusted" => "backupRuns.volumeUntrusted",
        "native_backup_root_same_device" => "backupRuns.sameDisk",
        "native_backup_root_insufficient_space" => "backupRuns.lowSpace",
        "insufficient_data_disk_space" => "backupRuns.dataLowSpace",
        "native_backup_hash_mismatch" or "native_backup_data_mismatch" => "backupRuns.integrity",
        "operation_stalled" => "backupRuns.stalled",
        "operation_deadline_exceeded" => "backupRuns.deadline",
        _ => "backupRuns.generic",
    });

    internal static int? ErrorStatus(string? error) => error switch
    {
        "backup_settings_revision_conflict" => 409,
        Unavailable => 503,
        Invalid or "native_backup_root_invalid" or "native_backup_root_untrusted" or
            "native_backup_root_same_device" or "native_backup_root_insufficient_space" or
            "native_backup_root_mount_mismatch" => 400,
        _ => null,
    };

    internal static BackupSettingsValues? ReadUpdate(JsonElement json) =>
        HasFields(json, "enabled", "path", "revision") || HasFields(json, "enabled", "path", "revision", "time", "copies")
            ? ReadValues(json) : null;

    private static bool HasFields(JsonElement json, params string[] names) =>
        json.ValueKind == JsonValueKind.Object && json.EnumerateObject().Count() == names.Length
        && names.All(name => json.TryGetProperty(name, out _));

    private static BackupSettingsValues? ReadValues(JsonElement json)
    {
        try
        {
            var enabled = json.GetProperty("enabled");
            var path = json.GetProperty("path");
            var revision = json.GetProperty("revision");
            if (enabled.ValueKind is not (JsonValueKind.True or JsonValueKind.False)
                || path.ValueKind is not (JsonValueKind.String or JsonValueKind.Null)
                || revision.ValueKind != JsonValueKind.String) return null;
            bool isEnabled = enabled.GetBoolean();
            string? selectedPath = path.GetString();
            string token = revision.GetString()!;
            if (selectedPath is null ? isEnabled :
                !selectedPath.StartsWith('/') || Encoding.UTF8.GetByteCount(selectedPath) > 4096
                || selectedPath.Any(char.IsControl)) return null;
            if (token.Length is < 1 or > 128
                || token.Any(character => !char.IsAsciiLetterOrDigit(character) && character is not ('.' or '_' or '-')))
                return null;
            if (!json.TryGetProperty("time", out var time)) return new(isEnabled, selectedPath, token);
            var copies = json.GetProperty("copies");
            if (time.ValueKind != JsonValueKind.String || time.GetString() is not { Length: 5 } clock
                || !TimeOnly.TryParseExact(clock, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out _)
                || copies.ValueKind != JsonValueKind.Number || !copies.TryGetInt32(out int count) || count is < 1 or > 365)
                return null;
            return new(isEnabled, selectedPath, token, clock, count);
        }
        catch (InvalidOperationException)
        {
            // JSON escaped text may contain an invalid UTF-16 scalar.
            return null;
        }
    }

    private static string? ReadError(JsonElement json) =>
        HasFields(json, "ok", "error") && json.GetProperty("ok").ValueKind == JsonValueKind.False
        && json.GetProperty("error").ValueKind == JsonValueKind.String ? json.GetProperty("error").GetString() : null;

    private static BackupSettingsReply ParseResponse(JsonElement json)
    {
        if (ReadError(json) is { } error) return ErrorStatus(error) is null ? Failed : new(null, error);
        if (!(HasFields(json, "ok", "enabled", "path", "revision", "storage_status")
            || HasFields(json, "ok", "enabled", "path", "revision", "storage_status", "time", "copies"))
            || json.GetProperty("ok").ValueKind != JsonValueKind.True
            || json.GetProperty("storage_status").ValueKind != JsonValueKind.String
            || ReadValues(json) is not { } values) return Failed;
        string status = json.GetProperty("storage_status").GetString()!;
        return status is "ready" or "unconfigured" or "unavailable" ? new(new(values, status), null) : Failed;
    }

    private static DateTimeOffset? UtcDate(JsonElement value) =>
        value.ValueKind == JsonValueKind.String && value.TryGetDateTimeOffset(out var date)
        && date.Offset == TimeSpan.Zero && (value.GetString()!.EndsWith('Z') ||
            value.GetString()!.EndsWith("+00:00", StringComparison.Ordinal)) ? date : null;

    private static string? ReadBackupId(JsonElement value) =>
        value.ValueKind == JsonValueKind.String && value.GetString() is { } id &&
        DateTime.TryParseExact(id, "yyyyMMdd'T'HHmmss'.'ffffff'Z'", CultureInfo.InvariantCulture,
            DateTimeStyles.None, out _) ? id : null;

    private static string FailureReason(string? code) => code switch
    {
        "native_backup_hash_mismatch" or "native_backup_data_mismatch" or "native_backup_root_insufficient_space" or
        "native_backup_root_invalid" or "native_backup_root_untrusted" or "native_backup_root_mount_mismatch" or
        "native_backup_root_same_device" or "native_backup_storage_unconfigured" or "native_transaction_pending" or
        "native_host_busy" or "insufficient_data_disk_space" or "operation_stalled" or "operation_deadline_exceeded" => code,
        _ => "native_backup_failed",
    };

    private static BackupRun? ReadRun(JsonElement run)
    {
        if (run.ValueKind != JsonValueKind.Object || !run.TryGetProperty("status", out var status)) return null;
        return status.GetString() switch
        {
            "idle" when HasFields(run, "status") => new("idle"),
            "running" when HasFields(run, "status", "started_at_utc") &&
                UtcDate(run.GetProperty("started_at_utc")) is { } started => new("running", StartedAtUtc: started),
            "failed" when HasFields(run, "status", "reason_code") =>
                new("failed", ReasonCode: FailureReason(run.GetProperty("reason_code").GetString())),
            "failed" when HasFields(run, "status", "reason_code", "backup_id") &&
                ReadBackupId(run.GetProperty("backup_id")) is { } id =>
                new("failed", ReasonCode: FailureReason(run.GetProperty("reason_code").GetString()), BackupId: id),
            _ => null,
        };
    }

    private static BackupList? ReadList(JsonElement json)
    {
        if (!HasFields(json, "ok", "run", "items") || ReadRun(json.GetProperty("run")) is not { } run) return null;
        var items = json.GetProperty("items");
        if (items.ValueKind != JsonValueKind.Array || items.GetArrayLength() > 40) return null;
        var sets = new List<BackupSet>(items.GetArrayLength());
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in items.EnumerateArray())
        {
            bool hasReason = HasFields(item, "backup_id", "finished_at_utc", "size_bytes", "status", "verified_at_utc", "reason_code");
            if (!(hasReason || HasFields(item, "backup_id", "finished_at_utc", "size_bytes", "status", "verified_at_utc")) ||
                ReadBackupId(item.GetProperty("backup_id")) is not { } id || !ids.Add(id) ||
                UtcDate(item.GetProperty("finished_at_utc")) is not { } finished)
                return null;
            var size = item.GetProperty("size_bytes");
            var verified = item.GetProperty("verified_at_utc");
            var status = item.GetProperty("status").GetString();
            if (status == "failed" && size.ValueKind == JsonValueKind.Null && verified.ValueKind == JsonValueKind.Null)
                sets.Add(new(id, finished, null, status, null,
                    MessageFor(FailureReason(hasReason ? item.GetProperty("reason_code").GetString() : null))));
            else if (!hasReason && status == "created" && size.ValueKind == JsonValueKind.Number && size.TryGetInt64(out long bytes)
                && bytes >= 0 && (verified.ValueKind == JsonValueKind.Null || UtcDate(verified) is not null))
                sets.Add(new(id, finished, bytes, status, UtcDate(verified)));
            else return null;
        }
        return new(run, sets);
    }

    private async Task<T> RequestAsync<T>(object request, Func<JsonElement, T> parse, T failed, T invalid, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        try
        {
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(request, RequestOptions);
            if (bytes.Length >= FrameLimit) return invalid;
            using var stream = await connect(deadline.Token);
            await stream.WriteAsync(bytes, deadline.Token);
            await stream.WriteAsync("\n"u8.ToArray(), deadline.Token);

            byte[] buffer = new byte[FrameLimit];
            int used = 0;
            while (used < buffer.Length)
            {
                int size = await stream.ReadAsync(buffer.AsMemory(used), deadline.Token);
                if (size == 0) return failed;
                int lineEnd = Array.IndexOf(buffer, (byte)'\n', used, size);
                used += size;
                if (lineEnd >= 0)
                {
                    if (lineEnd != used - 1) return failed;
                    using var document = JsonDocument.Parse(buffer.AsMemory(0, lineEnd), ResponseOptions);
                    return parse(document.RootElement);
                }
            }
            return failed;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception error) when (error is SocketException or IOException or JsonException
            or NotSupportedException or OperationCanceledException or InvalidOperationException or UnauthorizedAccessException)
        {
            return failed;
        }
    }

    private static async ValueTask<Stream> ConnectAsync(CancellationToken ct)
    {
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            await socket.ConnectAsync(new UnixDomainSocketEndPoint("/run/sli/backup-settings/control.sock"), ct);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
