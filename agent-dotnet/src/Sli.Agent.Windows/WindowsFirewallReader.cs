using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Sli.Agent.Core;

namespace Sli.Agent.Windows;

public static class WindowsFirewallReader
{
    internal static WorkstationDefender.Firewall Measure(Func<IEnumerable<(string Name, int Enabled)>> profiles,
        Func<int> active, Func<string> service, Func<bool> replacement)
    {
        static T? Try<T>(Func<T> read) where T : struct
        {
            try { return read(); }
            catch (Exception e) when (e is not OperationCanceledException) { return null; }
        }

        var states = new Dictionary<string, bool?>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var (name, enabled) in profiles())
                if (!states.TryAdd(name, enabled switch { 0 => false, 1 => true, _ => null }))
                    states[name] = null;
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // Keep completed readings when enumeration fails on a later profile.
        }
        var mask = Try(active);
        return new(states.GetValueOrDefault("Domain"), states.GetValueOrDefault("Private"), states.GetValueOrDefault("Public"),
            Try(() => service() switch { "running" => true, "stopped" => false, _ => throw new InvalidOperationException() }),
            Try(replacement), mask is >= 0 and <= 7 ? mask : null);
    }

    internal static bool ActiveReplacement(int productState, string? productGuid) => productState switch
    {
        // Windows 10 lists the built-in firewall with the text "NULL" instead of a GUID.
        0 when string.IsNullOrWhiteSpace(productGuid) ||
            string.Equals(productGuid, "NULL", StringComparison.OrdinalIgnoreCase) => false,
        0 when Guid.TryParse(productGuid, out _) => true,
        1 or 2 or 3 => false, // Off, snoozed, expired
        _ => throw new InvalidOperationException(),
    };

    [SupportedOSPlatform("windows")]
    public static WorkstationDefender.Firewall Read()
    {
        var held = new List<object>();
        dynamic Hold(object item)
        {
            ArgumentNullException.ThrowIfNull(item);
            held.Add(item);
            return item;
        }

        IEnumerable<(string, int)> Profiles()
        {
            var locator = Hold(Activator.CreateInstance(Type.GetTypeFromProgID("WbemScripting.SWbemLocator")!)!);
            var service = Hold(locator.ConnectServer(".", @"root\StandardCimv2"));
            var context = Hold(Activator.CreateInstance(Type.GetTypeFromProgID("WbemScripting.SWbemNamedValueSet")!)!);
            Hold(context.Add("PolicyStore", "ActiveStore"));
            var rows = Hold(service.InstancesOf("MSFT_NetFirewallProfile", 0, context));
            foreach (object row in rows)
            {
                var properties = Hold(Hold(row).Properties_);
                string name = Hold(properties.Item("Name")).Value;
                object? enabled = Hold(properties.Item("Enabled")).Value;
                yield return (name, enabled switch { int i => i, ushort u => u, short s => s, byte b => b, _ => -1 });
            }
        }

        bool Replacement()
        {
            var products = (IWscProductList)Hold(Activator.CreateInstance(Type.GetTypeFromCLSID(
                new Guid("17072F7B-9ABE-4A74-A261-1EB76B55107A"))!)!);
            products.Initialize(1); // WSC_SECURITY_PROVIDER_FIREWALL
            int count = products.Count;
            if (count < 0) throw new InvalidOperationException();
            for (int i = 0; i < count; i++)
            {
                var product = (IWscProduct)Hold(products.Item(i));
                int state = product.ProductState;
                if (ActiveReplacement(state, state == 0 ? product.ProductGuid : null)) return true;
            }
            return false;
        }

        try
        {
            return Measure(Profiles, () => (int)Hold(Activator.CreateInstance(
                Type.GetTypeFromProgID("HNetCfg.FwPolicy2")!)!).CurrentProfileTypes,
                () => NativeServiceState.Query("MpsSvc", distinguishPending: true), Replacement);
        }
        finally
        {
            for (int i = held.Count - 1; i >= 0; i--)
                if (Marshal.IsComObject(held[i])) Marshal.ReleaseComObject(held[i]);
        }
    }

    // Keep the dual-interface slots in iwscapi.h order. No display names leave WSC.
    [ComImport, Guid("722A338C-6E8E-4E72-AC27-1417FB0C81C2"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface IWscProductList
    {
        void Initialize(int provider);
        int Count { get; }
        IWscProduct Item(int index);
    }

    [ComImport, Guid("8C38232E-3A45-4A27-92B0-1A16A975F669"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface IWscProduct
    {
        string ProductName { get; }
        int ProductState { get; }
        int SignatureStatus { get; }
        string RemediationPath { get; }
        string ProductStateTimestamp { get; }
        string ProductGuid { get; }
        bool ProductIsDefault { [return: MarshalAs(UnmanagedType.Bool)] get; }
    }
}
