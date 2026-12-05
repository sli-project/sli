using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;

namespace Sli.Agent.Service;

internal sealed record ServerCaChange(ServerCaPin Ca, bool Promote)
{
    internal static ServerCaChange? FromIdentity(JsonObject identity, string current, ServerCaPin? next,
        bool usedNextPin, DateTimeOffset now)
    {
        if (next is not null && (usedNextPin || next.Fingerprint.Equals(current, StringComparison.OrdinalIgnoreCase))
            && JsonRead.TryString(identity["current_ca_sha256"], out var reportedCurrent)
            && next.Fingerprint.Equals(reportedCurrent, StringComparison.OrdinalIgnoreCase))
            return new(next, Promote: true);

        if (usedNextPin || identity["server_trust"] is not JsonObject offer
            || !JsonRead.TryString(offer["next_ca_sha256"], out var fingerprint)
            || !JsonRead.TryString(offer["next_ca_certificate"], out var certificate)
            || fingerprint.Equals(current, StringComparison.OrdinalIgnoreCase)
            || fingerprint.Equals(next?.Fingerprint, StringComparison.OrdinalIgnoreCase))
            return null;

        return ServerCaPin.Validate(fingerprint, certificate, now) is { } ca ? new(ca, Promote: false) : null;
    }
}
