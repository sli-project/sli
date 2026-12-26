using Npgsql;

namespace Sli.Server.Ad;

internal static class AdLastAccountLogon
{
    internal const string Sql = """
        select a.domain_id,a.sid,max(l.last_seen_utc)
        from unnest($1::bigint[],$2::text[]) a(domain_id,sid)
        join public.last_account_logon762 l on l.domain_id=a.domain_id and l.sid=a.sid
        join public.servers s on s.id=l.recorder_id and s.domain_id=l.domain_id
            and s.role='domain_controller'
        where l.recorder_id=any($3::bigint[])
        group by a.domain_id,a.sid
        """;

    // Supply authorized snapshot objects before deduplication. A second
    // object with the same domain/SID makes the identity ambiguous.
    internal static async Task<Dictionary<(long Domain, string Sid), DateTimeOffset>> ReadAsync(
        NpgsqlConnection db, IEnumerable<(long Domain, string? Sid, bool IsUser)> accounts,
        long[] recorders, CancellationToken ct)
    {
        Dictionary<(long Domain, string Sid), DateTimeOffset> result = [];
        if (recorders.Length == 0) return result;
        var pairs = accounts.Where(a => !string.IsNullOrWhiteSpace(a.Sid))
            .GroupBy(a => (a.Domain, Sid: a.Sid!.Trim().ToLowerInvariant()))
            .Where(g => g.Count() == 1 && g.First().IsUser)
            .Select(g => g.Key).ToArray();
        if (pairs.Length == 0) return result;

        await using var cmd = new NpgsqlCommand(Sql, db);
        cmd.Parameters.AddWithValue(pairs.Select(p => p.Domain).ToArray());
        cmd.Parameters.AddWithValue(pairs.Select(p => p.Sid).ToArray());
        cmd.Parameters.AddWithValue(recorders);
        await using var rows = await cmd.ExecuteReaderAsync(ct);
        while (await rows.ReadAsync(ct))
            result.Add((rows.GetInt64(0), rows.GetString(1)), rows.GetFieldValue<DateTimeOffset>(2));
        return result;
    }
}
