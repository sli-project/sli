using System.Buffers;
using System.Diagnostics;
using System.IO.MemoryMappedFiles;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
namespace Sli.Server.Agents.Updates;

public sealed class AgentUpdateService(IAgentControlAudit audit)
{
    internal static async Task RecordOfferAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid agent, string package,
        DateTimeOffset? agentClock, CancellationToken ct)
    {
        await using var offer = new NpgsqlCommand("""
            insert into public.sli_agent_update_offers(agent_id,package_sha256,agent_offered_at)
                values(@agent,@package,@agent_clock)
            on conflict(agent_id,package_sha256) where reported_at is null do nothing
            """, db, tx);
        offer.Parameters.AddWithValue("agent", agent);
        offer.Parameters.AddWithValue("package", package);
        offer.Parameters.AddWithValue("agent_clock", NpgsqlDbType.TimestampTz, (object?)agentClock ?? DBNull.Value);
        await offer.ExecuteNonQueryAsync(ct);
    }

    public async Task<FileStream> DownloadAsync(NpgsqlConnection db,NpgsqlTransaction tx,AgentIdentity agent,string value,CancellationToken ct)
        => (await DownloadPackageAsync(db,tx,agent,value,ct)).Content;

    internal async Task<(FileStream Content, string ContentType)> DownloadPackageAsync(NpgsqlConnection db,NpgsqlTransaction tx,AgentIdentity agent,string value,CancellationToken ct)
    {
        string package=AgentUpdateInput.Digest(JsonValue.Create(value));
        await AssignedContentTypeAsync(db, tx, agent, package, ct);
        var file = await ReadArchiveAsync(db, tx, package, null, ct);
        try
        {
            await AgentClientControlService.LockUpdateWavesAsync(db, tx, ct);
            string contentType = await AssignedContentTypeAsync(db, tx, agent, package, ct);
            await RecordIssueAsync(db, tx, agent, package, contentType, ct);
            return (file, contentType);
        }
        catch { await file.DisposeAsync(); throw; }
    }

    internal static async Task<string> AssignedContentTypeAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        AgentIdentity agent, string package, CancellationToken ct)
    {
        await using var command=new NpgsqlCommand("""
            select coalesce(p.manifest->>'format'='msi',false) from sli_agent_update_packages p where p.sha256=@package and p.archive is not null and (
                exists(select 1 from sli_agent_update_policy a where a.agent_id=@agent and a.package_sha256=p.sha256)
                or (
                    exists(select 1 from sli_agent_update_wave_members m
                        join sli_agent_update_waves w on w.id=m.wave_id
                        where m.agent_id=@agent and w.package_sha256=p.sha256 and m.state in ('pending','failed')
                            and w.status='running' and w.created_by=@shipped
                            and w.package_sha256=(select value from platform_settings where key='agents.shipped_update'))
                    and exists(select 1 from platform_settings where key='agents.automatic_update' and value='automatic')
                    and not exists(select 1 from sli_agent_update_policy a where a.agent_id=@agent)
                    and not exists(select 1 from sli_agent_update_wave_members m where m.agent_id=@agent and m.reserved)
                ))
            """,db,tx);
        command.Parameters.AddWithValue("agent",agent.Id);command.Parameters.AddWithValue("package",package);
        command.Parameters.AddWithValue("shipped",ShippedAgentUpdate.Actor);
        return await command.ExecuteScalarAsync(ct) switch
        {
            true => "application/octet-stream",
            false => "application/zip",
            _ => throw new AgentControlException("agent_package_not_assigned", 404)
        };
    }

    internal static async Task<FileStream> ReadArchiveAsync(NpgsqlConnection db, NpgsqlTransaction? tx,
        string package, ILogger? logger, CancellationToken ct)
    {
        var read = Stopwatch.StartNew();
        await using var command = new NpgsqlCommand(
            "select archive from sli_agent_update_packages where sha256=@package and archive is not null", db, tx);
        command.Parameters.AddWithValue("package", package);
        await using var reader=await command.ExecuteReaderAsync(System.Data.CommandBehavior.SequentialAccess,ct);
        if(!await reader.ReadAsync(ct))throw new AgentControlException("agent_package_not_assigned",404);
        await using var content = reader.GetStream(0);
        read.Stop();
        var prepare = Stopwatch.StartNew();
        var options=new FileStreamOptions { Mode=FileMode.CreateNew,Access=FileAccess.ReadWrite,Share=FileShare.None,
            Options=FileOptions.Asynchronous|FileOptions.SequentialScan|FileOptions.DeleteOnClose };
        if(!OperatingSystem.IsWindows())options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
        var file=new FileStream(Path.Combine(Path.GetTempPath(),"sli-agent-package-"+Guid.NewGuid().ToString("N")+".tmp"),options);
        try
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            // Overlap the next database read with the previous file write. Wait
            // for both operations even on cancellation before returning buffers.
            const int chunk = 1024 * 1024;
            byte[] buffer = ArrayPool<byte>.Shared.Rent(2 * chunk);
            var current = buffer.AsMemory(0, chunk);
            var next = buffer.AsMemory(chunk, chunk);
            prepare.Stop();
            try
            {
                int count = await ReadAsync(current);
                while (count != 0)
                {
                    var pending = ReadAsync(next);
                    await Task.WhenAll(pending, WriteAsync(current[..count]));
                    count = await pending;
                    (current, next) = (next, current);
                }
            }
            finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
            prepare.Start();
            await file.FlushAsync(ct);
            if (!CryptographicOperations.FixedTimeEquals(hash.GetHashAndReset(), Convert.FromHexString(package)))
                throw new InvalidDataException("Agent package digest mismatch");
            file.Position = 0;
            logger?.LogInformation("Agent archive read {ReadMs:F2} ms, file preparation {FileMs:F2} ms",
                read.Elapsed.TotalMilliseconds, prepare.Elapsed.TotalMilliseconds);
            return file;

            async Task<int> ReadAsync(Memory<byte> target)
            {
                read.Start();
                int length = await content.ReadAtLeastAsync(target, target.Length, throwOnEndOfStream: false, ct);
                read.Stop();
                return length;
            }

            async Task WriteAsync(ReadOnlyMemory<byte> bytes)
            {
                prepare.Start();
                hash.AppendData(bytes.Span);
                await file.WriteAsync(bytes, ct);
                prepare.Stop();
            }
        }
        catch {await file.DisposeAsync();throw;}
    }

    internal static async Task RecordIssueAsync(NpgsqlConnection db, NpgsqlTransaction tx, AgentIdentity agent,
        string package, string contentType, CancellationToken ct)
    {
        if (contentType != "application/octet-stream") return;
        await using var retry = new NpgsqlCommand("""
            update sli_agent_update_wave_members m set state='pending',reason=null,reported_at=null,issued_at=clock_timestamp()
            from sli_agent_update_waves w where w.id=m.wave_id and w.created_by=@shipped
                and w.status='running' and m.agent_id=@agent and m.package_sha256=@package and m.state='failed'
            """, db, tx);
        retry.Parameters.AddWithValue("shipped", ShippedAgentUpdate.Actor);
        retry.Parameters.AddWithValue("agent", agent.Id);
        retry.Parameters.AddWithValue("package", package);
        await retry.ExecuteNonQueryAsync(ct);
    }

    public async Task<JsonObject> ReportAsync(NpgsqlConnection db,NpgsqlTransaction tx,AgentIdentity agent,JsonObject body,CancellationToken ct,
        DateTimeOffset? agentClock = null)
    {
        var result=AgentUpdateInput.Parse(body);
        await AgentClientControlService.LockUpdateWavesAsync(db,tx,ct);
        string? msiVersion;
        await using(var command=new NpgsqlCommand("""
            select case when p.manifest->>'format'='msi' then p.version else '' end
            from sli_agent_update_packages p where p.sha256=@package and
            (exists(select 1 from sli_agent_update_policy a where a.agent_id=@agent and a.package_sha256=p.sha256)
             or exists(select 1 from sli_agent_audit a where a.action='update_assign' and a.target=@target and a.details->>'sha256'=p.sha256))
            """,db,tx)) {
            command.Parameters.AddWithValue("package",result.Sha256);command.Parameters.AddWithValue("agent",agent.Id);command.Parameters.AddWithValue("target",agent.Id.ToString("D"));
            msiVersion=(string?)await command.ExecuteScalarAsync(ct);
            if(msiVersion is null)throw new AgentControlException("agent_package_not_assigned",404);
        }
        bool inserted;
        await using(var command=new NpgsqlCommand("insert into sli_agent_update_results(agent_id,package_sha256,status,reason,version) values(@agent,@package,@status,@reason,@version) on conflict(agent_id,package_sha256,status,reason_key) do nothing returning agent_id",db,tx)) {
            command.Parameters.AddWithValue("agent",agent.Id);command.Parameters.AddWithValue("package",result.Sha256);command.Parameters.AddWithValue("status",result.Status);
            command.Parameters.AddWithValue("reason",NpgsqlDbType.Text,(object?)result.Reason??DBNull.Value);command.Parameters.AddWithValue("version",result.Version);inserted=await command.ExecuteScalarAsync(ct) is not null;
        }
        if(inserted)await audit.AppendAsync(db,tx,"update_result","agent:"+agent.Id.ToString("D"),result.Sha256,new { status=result.Status,reason=result.Reason },ct);
        if (msiVersion.Length > 0)
        {
            await using var offer = new NpgsqlCommand("""
                update public.sli_agent_update_offers set reported_at=clock_timestamp(),installed=@installed,agent_reported_at=@agent_clock
                where agent_id=@agent and package_sha256=@package and reported_at is null
                """, db, tx);
            offer.Parameters.AddWithValue("agent", agent.Id);
            offer.Parameters.AddWithValue("package", result.Sha256);
            offer.Parameters.AddWithValue("installed", result.Status == "updated" && result.Version == msiVersion);
            offer.Parameters.AddWithValue("agent_clock", NpgsqlDbType.TimestampTz, (object?)agentClock ?? DBNull.Value);
            await offer.ExecuteNonQueryAsync(ct);
        }
        await AgentUpdateWaves.RecordAsync(db,tx,agent,result,audit,ct);
        return new JsonObject { ["status"]="recorded" };
    }
}

// Only verified bytes are shared within a server. A view has its own position and
// remains valid after eviction. The private file is never reopened by name.
internal sealed class AgentPackageCache(ILogger<AgentPackageCache> logger) : IDisposable
{
    private const int Capacity = 4;
    private readonly Lock sync = new();
    private readonly OrderedDictionary<string, MemoryMappedFile> files = [];
    private readonly Dictionary<string, TaskCompletionSource> preparing = [];
    private bool disposed;

    internal async Task<Stream> OpenAsync(NpgsqlConnection db, string digest, CancellationToken ct)
    {
        TaskCompletionSource? ready;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            lock (sync)
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                if (files.TryGetValue(digest, out var cached))
                    return cached.CreateViewStream(0, 0, MemoryMappedFileAccess.Read);
                if (!preparing.TryGetValue(digest, out ready))
                {
                    preparing.Add(digest, ready = new(TaskCreationOptions.RunContinuationsAsynchronously));
                    break;
                }
            }
            // A cancelled producer must not cancel another agent's request.
            await ready.Task.WaitAsync(ct);
        }

        try
        {
            var file = await AgentUpdateService.ReadArchiveAsync(db, null, digest, logger, ct);
            try
            {
                lock (sync)
                {
                    ObjectDisposedException.ThrowIf(disposed, this);
                    if (files.Count == Capacity)
                    {
                        files.GetAt(0).Value.Dispose();
                        files.RemoveAt(0);
                    }
                    var mapping = MemoryMappedFile.CreateFromFile(file, null, 0, MemoryMappedFileAccess.Read,
                        HandleInheritability.None, leaveOpen: false);
                    files.Add(digest, mapping);
                    return mapping.CreateViewStream(0, 0, MemoryMappedFileAccess.Read);
                }
            }
            catch { await file.DisposeAsync(); throw; }
        }
        finally
        {
            lock (sync) preparing.Remove(digest);
            ready.SetResult();
        }
    }

    public void Dispose()
    {
        lock (sync)
        {
            disposed = true;
            foreach (var file in files.Values) file.Dispose();
            files.Clear();
        }
    }
}
