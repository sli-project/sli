using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Server.Reporting.V2;
using static Sli.Server.Reporting.ReportJson;

namespace Sli.Server.Workstations;

internal static class WorkstationEventDetails
{
    private static string? FileAction(long kind, JsonObject fields)
    {
        if (kind == 4660) return "delete";
        string raw = fields.Text("AccessMask")?.Trim() ?? "";
        bool hex = raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
        uint.TryParse(hex ? raw.AsSpan(2) : raw.AsSpan(), hex ? NumberStyles.HexNumber : NumberStyles.Integer,
            CultureInfo.InvariantCulture, out uint mask);
        foreach (var token in (fields.Text("AccessList") ?? "").Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
            mask |= token.Trim(',', ';').ToUpperInvariant() switch
            {
                "%%1537" or "DELETE" or "%%4422" or "DELETECHILD" => 0x10000u,
                "%%1539" or "WRITE_DAC" => 0x40000u,
                "%%1540" or "WRITE_OWNER" => 0x80000u,
                "%%4417" or "%%4418" or "%%4420" or "%%4424" or "WRITEDATA" or "APPENDDATA"
                    or "WRITEEA" or "WRITEATTRIBUTES" => 2u,
                "%%4416" or "%%4419" or "%%4423" or "%%1538" or "READDATA" or "LISTDIRECTORY"
                    or "READEA" or "READATTRIBUTES" or "READ_CONTROL" => 1u,
                _ => 0u
            };
        if ((mask & 0x80000) != 0) return "owner";
        if (kind == 4670 || (mask & 0x40000) != 0) return "permissions";
        if ((mask & 0x10040) != 0) return "delete";
        if ((mask & 0x40000116) != 0) return "write";
        return (mask & 0x80020089) != 0 ? "read" : null;
    }

    internal static void SetFileAccount(JsonObject row, string? account)
    {
        row["journal_account"] = account;
        row["participant"] = account;
        row.Remove("target_user_name");
        row.Remove("target_domain_name");
        row.Remove("journal_reported_account");
        row.Remove("on_behalf");
    }

    internal static void PresentFile(JsonObject row, JsonObject fields, bool english)
    {
        long kind = Ws.Number(row, "event_id");
        string? action = FileAction(kind, fields);
        string Label(string key, bool en) => ReportResult.Message("workstations.event.file." + key, en).Text("text")!;
        string Title(bool en) => kind switch
        {
            4660 => Label("deleted", en),
            4670 => Label("permissions_changed", en),
            _ => Label("access", en) + (action is null ? "" : " · " + Label(action, en))
        };
        string? user = Text(fields.Text("SubjectUserName"));
        string? domain = Text(fields.Text("SubjectDomainName"));
        string? account = user is null || user.Contains(':') || user.Contains('/') || user.Contains('\\')
            ? null : domain is null || domain.IndexOfAny([':', '/', '\\']) >= 0 ? user : domain + "\\" + user;
        string? path = fields.Text("ObjectName")?.Trim();
        if (path?.StartsWith(@"\??\", StringComparison.Ordinal) == true) path = path[4..];
        if (path is "" or "-" or "—" or { Length: > 4096 }) path = null;
        string? operation = action is null ? null : Label(action, english);
        row["station_event"] = new JsonObject
        {
            ["path"] = path, ["action"] = operation, ["account"] = account, ["handle"] = Text(fields.Text("HandleId"))
        };
        SetFileAccount(row, account);
        row["target"] = path;
        row["journal_action"] = operation;
        var title = ReportResult.Message("events.catalog_title", english);
        title["params"] = new JsonObject { ["en"] = Title(true), ["ru"] = Title(false) };
        title["text"] = title["params"]![english ? "en" : "ru"]!.DeepClone();
        row["title_text"] = title["text"]!.DeepClone();
        row["presentation_messages"] = new JsonObject { ["title_text"] = title };
    }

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
