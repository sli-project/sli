using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Sli.Agent.Core;

namespace Sli.Agent.Windows;

internal static class WindowsSmbAuditSettings
{
    internal static string? Property(string name) => name switch
    {
        DcAuthSmbSettings.Smb1 => "AuditSmb1Access",
        DcAuthSmbSettings.Signing => "AuditClientDoesNotSupportSigning",
        DcAuthSmbSettings.Spn => "AuditClientSpnSupport",
        _ => null
    };

    private const string ConfigurationClass = "MSFT_SmbServerConfiguration";

    // Ask WMI directly. Loading the SmbShare module writes hundreds of script-block
    // events (4104) into the PowerShell log that SLI collects from this controller.
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static int Read(string name)
    {
        var property = Property(name) ?? throw new NotSupportedException();
        var held = new List<object>();
        dynamic Hold(object? item)
        {
            if (item is null) throw new NotSupportedException();
            held.Add(item);
            return item;
        }
        try
        {
            var locator = Hold(Activator.CreateInstance(Type.GetTypeFromProgID("WbemScripting.SWbemLocator")!));
            var service = Hold(locator.ConnectServer(".", @"root\Microsoft\Windows\SMB"));
            // EPA has a documented audit policy but no supported writer in SLI.
            if (name != DcAuthSmbSettings.Spn)
            {
                var definition = Hold(service.Get(ConfigurationClass));
                var method = Hold(Hold(definition.Methods_).Item("SetConfiguration"));
                Hold(Hold(Hold(method.InParameters).Properties_).Item(property));
            }
            var result = Hold(service.ExecMethod(ConfigurationClass, "GetConfiguration"));
            var output = Hold(Hold(Hold(result.Properties_).Item("Output")).Value);
            object? value = Hold(Hold(output.Properties_).Item(property)).Value;
            return value is bool enabled ? enabled ? 1 : 0 : throw new NotSupportedException();
        }
        catch (COMException error) when (error.HResult is unchecked((int)0x80041003) or unchecked((int)0x80070005))
        {
            throw new UnauthorizedAccessException();
        }
        catch (COMException error)
        {
            throw new NotSupportedException("agent_smb_setting_unavailable", error);
        }
        finally
        {
            for (int index = held.Count - 1; index >= 0; index--)
                if (Marshal.IsComObject(held[index])) Marshal.ReleaseComObject(held[index]);
        }
    }

    internal static void Write(string name, int expected, int value)
    {
        if (RunAsync(Script(name, expected, value)).GetAwaiter().GetResult() != value)
            throw new InvalidDataException("agent_audit_setting_changed");
    }

    // The only substitutions are a locally selected property and two boolean literals.
    internal static string Script(string name, int expected, int target)
    {
        var property = Property(name) ?? throw new NotSupportedException();
        const string setup = "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; ";
        string read = $"$cfg=SmbShare\\Get-SmbServerConfiguration; $p=$cfg.PSObject.Properties['{property}']; "
            + "if ($null -eq $p -or $p.Value -isnot [bool]) { 'unavailable'; exit }; ";
        if (name == DcAuthSmbSettings.Spn || expected is not (0 or 1) || target is not (0 or 1))
            throw new NotSupportedException();
        static string Boolean(int value) => value == 1 ? "$true" : "$false";
        return setup + "try { " + read + $"if ($p.Value -ne {Boolean(expected)}) {{ 'conflict'; exit }}; "
            + $"SmbShare\\Set-SmbServerConfiguration -{property} {Boolean(target)} -Confirm:$false; "
            + read + "if ($p.Value) { '1' } else { '0' } }" + ErrorStatus;
    }

    private const string ErrorStatus = " catch { if ($_.CategoryInfo.Category -in 'PermissionDenied','SecurityError') { 'access_denied' } else { 'unavailable' } }";

    private static async Task<int> RunAsync(string script)
    {
        var systemPowerShell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0");
        using var process = new Process { StartInfo = new ProcessStartInfo(Path.Combine(systemPowerShell, "powershell.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
        } };
        process.StartInfo.Environment["PSModulePath"] = Path.Combine(systemPowerShell, "Modules");
        foreach (var argument in new[] { "-NoProfile", "-NonInteractive", "-Command", script })
            process.StartInfo.ArgumentList.Add(argument);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var started = false;
        try
        {
            started = process.Start();
            if (!started) throw new NotSupportedException();
            var output = ReadBounded(process.StandardOutput, timeout.Token);
            var errors = ReadBounded(process.StandardError, timeout.Token);
            await Task.WhenAll(output, errors, process.WaitForExitAsync(timeout.Token)).WaitAsync(timeout.Token).ConfigureAwait(false);
            if (process.ExitCode != 0) throw new NotSupportedException();
            return (await output.ConfigureAwait(false)).Trim() switch
            {
                "0" => 0,
                "1" => 1,
                "conflict" => throw new InvalidDataException("agent_audit_setting_changed"),
                "access_denied" => throw new UnauthorizedAccessException(),
                _ => throw new NotSupportedException(),
            };
        }
        catch (Win32Exception error) when (error.NativeErrorCode == 5) { throw new UnauthorizedAccessException(); }
        catch (Win32Exception) { throw new NotSupportedException(); }
        catch (OperationCanceledException) { throw new IOException("agent_audit_setting_timeout"); }
        finally
        {
            timeout.Cancel();
            if (started)
            {
                try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
                catch (Exception error) when (error is Win32Exception or InvalidOperationException or NotSupportedException) { }
            }
        }
    }

    private static async Task<string> ReadBounded(StreamReader reader, CancellationToken ct)
    {
        var text = new StringBuilder();
        var buffer = new char[128];
        while (true)
        {
            int count = await reader.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (count == 0) return text.ToString();
            if (text.Length + count > 1024) throw new IOException("agent_audit_output_limit");
            text.Append(buffer, 0, count);
        }
    }
}
