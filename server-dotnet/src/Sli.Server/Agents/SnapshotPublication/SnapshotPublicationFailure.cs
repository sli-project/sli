using System.Text.Json;
using Npgsql;

namespace Sli.Server.Agents.SnapshotPublication;

internal sealed record SnapshotPublicationFailure(string Domain, string Stage, DateTimeOffset ObservedAt)
{
    internal static void Log(string module, string stage, Exception error)
    {
        string? sqlState = (error as PostgresException)?.SqlState;
        if (sqlState is not { Length: 5 } || !sqlState.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'Z'))
            sqlState = null;
        Console.Error.WriteLine(JsonSerializer.Serialize(new {
            component = "agent_snapshot_publication", module, stage,
            exception_type = error.GetType().Name, sql_state = sqlState
        }));
    }
}
