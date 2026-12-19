using Npgsql;

namespace Sli.Server.Notifications;

internal static class NotificationDigest
{
    // Claim a bounded page under one subscription revision. Each member still
    // needs its own lease for the permission-checked finding projection.
    internal static async Task<NotificationJob> ClaimAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        NotificationJob job, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            with candidates as (
                select j.id from notification_outbox j join notification_outbox leader on leader.id=@id
                where j.subscription_id=leader.subscription_id and j.subscription_revision=leader.subscription_revision
                  and j.channel=leader.channel and j.recipient_user_id=leader.recipient_user_id
                  and j.object_kind=leader.object_kind and j.rule_stage='digest'
                  and j.state in ('pending','retry') and j.available_at=leader.available_at
                  and j.attempts=leader.attempts-1 and leader.lease_token=@token
                order by j.created_at,j.id limit 5 for update of j skip locked
            )
            update notification_outbox j set state='sending',attempts=attempts+1,lease_token=@token,
                lease_until=clock_timestamp()+interval '60 seconds',updated_at=clock_timestamp()
            from candidates where candidates.id=j.id
            returning j.id,j.object_id,j.created_at,j.object_severity,j.delivery_reason,j.delay_minutes
            """, db, tx);
        command.Parameters.AddWithValue("id", job.Id);
        command.Parameters.AddWithValue("token", job.Lease);
        var members = new List<NotificationJob>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
            members.Add(job with { Id = reader.GetGuid(0), ObjectId = reader.GetGuid(1), Created = reader.GetDateTime(2),
                Severity = reader.GetString(3), Reason = reader.GetString(4), Delay = reader.GetInt32(5) });
        return job with { Digest = members.ToArray() };
    }

    internal static async Task FinishAsync(NpgsqlConnection db, NpgsqlTransaction tx, NotificationJob job,
        CancellationToken ct, bool rateLimited = false)
    {
        if (job.Digest.Length == 0) return;
        await using var command = new NpgsqlCommand("""
            with finished as (
                update notification_outbox j set state=leader.state,result_code=leader.result_code,attempts=leader.attempts,
                    lease_token=null,lease_until=null,available_at=leader.available_at,updated_at=leader.updated_at
                from notification_outbox leader where leader.id=@id and j.id=any(@members)
                  and j.state='sending' and j.lease_token=@token
                returning j.id,j.attempts,j.state,j.result_code
            )
            insert into notification_attempts(job_id,attempt,state,result_code)
            select id,attempts,state,result_code from finished where not @limited
            """, db, tx);
        command.Parameters.AddWithValue("id", job.Id);
        command.Parameters.AddWithValue("token", job.Lease);
        command.Parameters.AddWithValue("members", job.Digest.Select(j => j.Id).ToArray());
        command.Parameters.AddWithValue("limited", rateLimited);
        await command.ExecuteNonQueryAsync(ct);
    }
}
