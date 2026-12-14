using Npgsql;
using Sli.Server.Access;
using Sli.Server.Auth.InitialOwner;
using Sli.Server.Auth.Lifecycle.Security;
using Sli.Server.Infrastructure;

namespace Sli.Server.Auth.Lifecycle;

public sealed class PasswordChange(IPostgresConnectionFactory connections, IPasswordCodec passwords,
    ICredentialTokens tokens, IAccountThrottle throttle, IAuthAudit audit, ISessionLifecycle sessions,
    SessionAccessFactsCache? accessCache = null)
{
    internal async Task ChangeAsync(Principal principal, string sessionToken, string? current, string? next,
        string? repeat, string address, CancellationToken ct)
    {
        await using var connection = await connections.OpenAsync(ct);
        await using var transaction = await connection.BeginTransactionAsync(ct);
        await using var attempt = await throttle.BeginAsync(transaction, principal.Username!, ct);

        // Recheck the session and lock both rows against concurrent credential and session changes.
        await using var select = new NpgsqlCommand("""
            select u.password_hash from auth_users u
            join auth_sessions s on s.user_id=u.id
            where u.id=@id and u.is_active and s.token_hash=@session
                and s.revoked_at is null and s.expires_at>clock_timestamp()
            for update of u,s
            """, connection, transaction);
        select.Parameters.AddWithValue("id", principal.Id);
        select.Parameters.AddWithValue("session", InitialAdminPassword.SessionDigest(tokens, sessionToken));
        if (await select.ExecuteScalarAsync(ct) is not string oldHash || InitialAdminPassword.IsPending(oldHash))
            throw new AuthInputException("authentication_required", 401);

        if (current is null || !passwords.Verify(oldHash, current).Valid)
        {
            await attempt.FailAsync(ct);
            await audit.AppendAsync(transaction, new("session", principal.Id, "password_changed", "failed", address), ct);
            await transaction.CommitAsync(CancellationToken.None);
            throw new AuthInputException("invalid_current_password", 401);
        }
        if (next != repeat) throw new AuthInputException("password_mismatch");
        string hash = InitialAdminPassword.HashReplacement(passwords, oldHash, next);

        await using var update = new NpgsqlCommand("""
            update auth_users set password_hash=@hash, updated_at=now() where id=@id
            """, connection, transaction);
        update.Parameters.AddWithValue("hash", hash);
        update.Parameters.AddWithValue("id", principal.Id);
        await update.ExecuteNonQueryAsync(ct);
        await sessions.RevokeOthersAsync(transaction, principal.Id, sessionToken, ct);
        await audit.AppendAsync(transaction, new("session", principal.Id, "password_changed", RemoteAddress: address), ct);
        await attempt.SucceedAsync(ct);
        await transaction.CommitAsync(CancellationToken.None);
        accessCache?.Invalidate(userId: principal.Id);
    }
}
