using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using Microsoft.Win32.SafeHandles;

namespace Sli.Server.Notifications;

internal static class TelegramWeeklyBinding
{
    internal const string FileName = "telegram-weekly-bindings.json";
    internal const string FenceName = "telegram-weekly.lock";
    [DllImport("libc", EntryPoint = "open", SetLastError = true)] private static extern int Open(string path, int flags);
    [DllImport("libc", EntryPoint = "flock", SetLastError = true)] private static extern int Flock(SafeFileHandle handle, int operation);

    internal static IDisposable Lock(string directory, bool exclusive)
    {
        if (!OperatingSystem.IsLinux() || !Path.IsPathFullyQualified(directory)) throw new IOException("weekly_binding_fence_unavailable");
        const int noFollow = 0x20000, closeOnExec = 0x80000, nonblock = 4;
        int fd = Open(Path.Combine(directory, FenceName), noFollow | closeOnExec);
        if (fd < 0) throw new IOException("weekly_binding_fence_unavailable");
        var handle = new SafeFileHandle(fd, ownsHandle: true);
        if (Flock(handle, (exclusive ? 2 : 1) | nonblock) == 0) return handle;
        handle.Dispose();
        throw new IOException("weekly_binding_fence_busy");
    }

    internal static Guid? Match(JsonObject bindings, long user, string chat, string botGeneration)
    {
        string key = user.ToString(CultureInfo.InvariantCulture);
        if (!long.TryParse(chat, NumberStyles.None, CultureInfo.InvariantCulture, out long chatId) || chatId <= 0
            || bindings[key] is not JsonObject entry || entry.Count != 3 || entry["chat"]?.ToString() != chat
            || entry["bot_generation"]?.ToString() != botGeneration || !Guid.TryParseExact(entry["revision"]?.ToString(), "D", out var revision)
            || revision == Guid.Empty) return null;
        return revision;
    }

    internal static Guid Confirm(JsonObject bindings, long user, string chat, string botGeneration)
    {
        var revision = Guid.NewGuid();
        bindings[user.ToString(CultureInfo.InvariantCulture)] = new JsonObject { ["chat"] = chat, ["bot_generation"] = botGeneration,
            ["revision"] = revision.ToString("D") };
        return revision;
    }
}
