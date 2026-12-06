using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Tests.Support;
using Sli.Agent.Windows;
using Xunit;
using Xunit.Abstractions;

namespace Sli.Agent.Tests;

public sealed class WorkstationSoftwareReaderTests(ITestOutputHelper output)
{
    [Fact]
    public void ReadsDistinctRegistryViewsAndLoadedUsersAndFiltersAppx()
    {
        const string loaded = WorkstationSoftwareTests.Sid;
        const string unloaded = "S-1-5-21-100000001-200000002-300000003-502";
        var registryCalls = new List<(string?, bool)>();
        var observations = WorkstationSoftwareReader.Read(
            () => [loaded, unloaded, "S-1-5-18", "S-1-5-80-1234"],
            () => [loaded, loaded + "_Classes", "S-1-5-19", "S-1-5-20"],
            (sid, is64BitView) =>
            {
                registryCalls.Add((sid, is64BitView));
                if (sid is not null) return [new("product", "Example Tool", "1.0")];
                if (!is64BitView) return [new("product", "Example Tool", "1.0")];
                return
                [
                    new("product", "Example Tool", "1.0", "Example", @"C:\Example", "source date", Msi: true),
                    new("product-v2", "Example Tool", "2.0"),
                    new("system", "Example System", SystemComponent: true),
                    new("child", "Example Update", HasParent: true),
                    new("missing-name", null),
                    new("empty-after-cleaning", "\u200B"),
                ];
            },
            sid => sid == unloaded ? throw new COMException("synthetic Appx failure") :
            [
                new("example.app_family", "Example.App", null, new Version(1, 0, 0, 0), "Example", @"C:\Example.App"),
                new("framework_family", "Example.Framework", "Example Framework", new Version(1, 0), Framework: true),
                new("resource_family", "Example.Resource", "Example Resource", new Version(1, 0), Resource: true),
                new("system_family", "Example.System", "Example System", new Version(1, 0), SystemSigned: true),
            ],
            is64Bit: true, CancellationToken.None);

        var snapshot = Assert.Single(WorkstationSoftware.Build(observations, Helpers.Now));
        Assert.True(WorkstationSoftware.IsValid(snapshot));
        var scopes = snapshot["scopes"]!.AsArray().ToDictionary(s => s!["scope"]!.ToString(), s => s!);
        var machine = scopes["machine"]["entries"]!.AsArray();
        Assert.Equal(3, machine.Count);
        Assert.Equal(new[] { "32", "64", "64" }, machine.Select(r => r!["view"]!.ToString()).Order(StringComparer.Ordinal));
        Assert.Equal(3, machine.Select(row => row!["id"]!.ToString()).Distinct().Count());
        var msi = Assert.Single(machine, row => row!["msi"]!.GetValue<bool>());
        Assert.Equal("source date", msi!["source_date"]!.ToString());
        Assert.All(machine, row => Assert.Equal("Example Tool", row!["name"]!.ToString()));
        Assert.Equal("Example Tool", Assert.Single(scopes["user:" + loaded]["entries"]!.AsArray())!["name"]!.ToString());
        Assert.Equal("not_collected", scopes["user:" + unloaded]["status"]!.ToString());
        Assert.Empty(scopes["user:" + unloaded]["entries"]!.AsArray());
        Assert.Equal("failed", scopes["appx:" + unloaded]["status"]!.ToString());
        Assert.Empty(scopes["appx:" + unloaded]["entries"]!.AsArray());
        var app = Assert.Single(scopes["appx:" + loaded]["entries"]!.AsArray())!;
        Assert.Equal("Example.App", app["name"]!.ToString());
        Assert.Null(app["view"]);
        Assert.Null(app["msi"]);
        Assert.Equal(new (string?, bool)[] { (null, true), (null, false), (loaded, true) }, registryCalls);
    }

    [Fact]
    public async Task RealWindowsReaderProducesAValidInventoryWithoutLoggingItsContents()
    {
        if (!OperatingSystem.IsWindows()) return;
        var watch = Stopwatch.StartNew();
        var observations = await WorkstationSoftwareReader.ReadAsync(CancellationToken.None);
        watch.Stop();
        var inventory = WorkstationSoftware.Build(observations, Helpers.Now);
        Assert.NotEmpty(inventory);
        Assert.All(inventory, snapshot => Assert.True(WorkstationSoftware.IsValid(snapshot)));
        // Report elapsed time and aggregate source status only. The names and SIDs are private.
        var scopes = observations.OfType<JsonObject>().ToArray();
        var appx = scopes.Where(scope => scope["scope"]!.ToString().StartsWith("appx:", StringComparison.Ordinal)).ToArray();
        output.WriteLine($"Windows software inventory read in {watch.Elapsed.TotalMilliseconds:F0} ms. Machine: "
            + $"{Assert.Single(scopes, scope => scope["scope"]!.ToString() == "machine")["status"]}. "
            + $"Appx scopes complete: {appx.Count(scope => scope["status"]!.ToString() == "complete")}/{appx.Length}.");
    }
}
