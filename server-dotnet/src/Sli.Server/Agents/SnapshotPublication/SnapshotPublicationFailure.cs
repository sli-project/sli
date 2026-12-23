using System.Text.Json;
using Npgsql;
using Sli.Server.Storage.Lifecycle;

namespace Sli.Server.Agents.SnapshotPublication;

internal sealed record SnapshotPublicationFailure(string Domain, string Stage, DateTimeOffset ObservedAt)
{
    internal static void Log(string module, string stage, Exception error, Guid? manifestId = null, string? family = null)
    {
        string? sqlState = (error as PostgresException)?.SqlState;
        string? code = null;
        if (manifestId.HasValue)
            for (Exception? cause = error; cause != null; cause = cause.InnerException)
            {
                if (cause is PostgresException pg) sqlState = pg.SqlState;
                if (cause is LifecycleBlocked) code = "lifecycle_blocked";
            }
        if (sqlState is not { Length: 5 } || !sqlState.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'Z'))
            sqlState = null;
        var entry = JsonSerializer.SerializeToNode(new {
            component = "agent_snapshot_publication", module, stage,
            exception_type = error.GetType().Name, sql_state = sqlState
        })!;
        if (manifestId is Guid id)
        {
            entry["manifest_id"] = id;
            if (family != null) entry["family"] = family;
            if (code != null) entry["code"] = code;
        }
        Console.Error.WriteLine(entry.ToJsonString());
    }
}
