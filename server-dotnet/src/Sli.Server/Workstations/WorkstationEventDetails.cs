using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Server.Reporting.V2;
using static Sli.Server.Reporting.ReportJson;

namespace Sli.Server.Workstations;

internal static class WorkstationEventDetails
{
    internal static JsonObject Present(JsonObject stored, bool english)
    {
        var result = new JsonObject();
        if (Text(stored.Text("account")) is { } account) result["account"] = account;
        var (source, local) = Source(stored.Text("address"), stored.Text("workstation"), stored.Text("recorder"));
        if (local) result["source_local"] = true;
        else if (source is not null) result["source"] = source;
        if (Text(stored.Text("logon_type")) is { } type) result["logon_type"] = type;
        if (FailureCode(stored.Text("status"), stored.Text("substatus")) is { } code)
        {
            if (FailureReason(code, english) is { } reason) result["failure_reason"] = reason;
            else result["failure_status"] = $"0x{code:X8}";
        }
        return result;
    }

    internal static (string? Source, bool Local) Source(string? address, string? workstation, string? recorder)
    {
        address = Text(address);
        workstation = Text(workstation);
        if ((address is null or "127.0.0.1" or "::1") && workstation is not null && Text(recorder) is { } host
            && (workstation.Equals(host, StringComparison.OrdinalIgnoreCase)
                || workstation.Equals(host.Split('.', 2)[0], StringComparison.OrdinalIgnoreCase)))
            return (null, true);
        return (address ?? workstation, false);
    }

    internal static uint? FailureCode(string? status, string? subStatus)
    {
        static uint? Parse(string? text)
        {
            text = text?.Trim();
            if (text?.StartsWith("0x", StringComparison.OrdinalIgnoreCase) == true) text = text[2..];
            return uint.TryParse(text, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out uint value)
                && value != 0 ? value : null;
        }
        return Parse(subStatus) ?? Parse(status);
    }

    internal static string? FailureReason(uint? code, bool english)
    {
        string? key = code switch
        {
            0xc000006a => "incorrect_password",
            0xc0000064 => "unknown_account",
            0xc0000072 => "account_disabled",
            0xc0000234 => "account_locked",
            0xc0000071 => "password_expired",
            0xc0000224 => "password_change_required",
            0xc000006f => "outside_logon_hours",
            0xc0000070 => "workstation_restricted",
            0xc000015b => "logon_type_not_granted",
            0xc0000193 => "account_expired",
            _ => null
        };
        return key is null ? null : ReportResult.Message("workstations.event.failure." + key, english).Text("text");
    }

    private static string? Text(string? value)
    {
        value = value?.Trim();
        return value is { Length: > 0 } && value is not ("-" or "—")
            && !value.Equals("S-1-0-0", StringComparison.OrdinalIgnoreCase)
            ? value[..Math.Min(value.Length, 256)] : null;
    }
}
