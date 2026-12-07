using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Tests.Support;
using Sli.Agent.Windows;
using Xunit;
using Xunit.Abstractions;

namespace Sli.Agent.Tests;

public sealed class WorkstationSoftwareReaderTests(ITestOutputHelper output)
{
    [Theory]
    [InlineData(" ws-profile.example.test\\sample-user ", @"C:\Users\example-profile\", @"ws-profile.example.test\sample-user", false)]
    [InlineData(null, @"C:\Users\example-profile\", "example-profile", true)]
    [InlineData(null, null, null, true)]
    public void ReportsTheAccountOrProfileFolderForBothUserScopes(string? translated, string? path, string? expected, bool readsFolder)
    {
        const string sid = WorkstationSoftwareTests.Sid;
        var warnings = new List<string>();
        int folderReads = 0;
        var observations = WorkstationSoftwareReader.Read(() => [sid], () => [], (_, _) => [],
            _ => new([], 0, null), is64Bit: false, CancellationToken.None, warnings.Add,
            translateProfile: value => { Assert.Equal(sid, value); return translated; },
            profileImagePath: value => { Assert.Equal(sid, value); folderReads++; return path; });

        Assert.Equal(readsFolder ? 1 : 0, folderReads);
        Assert.Empty(warnings);
        var scopes = observations.OfType<JsonObject>().Where(scope => scope["scope"]!.GetValue<string>() != "machine").ToArray();
        Assert.Equal(2, scopes.Length);
        Assert.All(scopes, scope =>
        {
            Assert.True(scope.ContainsKey("profile_name"));
            Assert.Equal(expected, scope["profile_name"]?.GetValue<string>());
        });
    }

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
            sid => sid == unloaded ? new([], 0, new("find", nameof(COMException), Denied)) : new(
            [
                new("example.app_family", "Example.App", null, new Version(1, 0, 0, 0), "Example", @"C:\Example.App"),
                new("framework_family", "Example.Framework", "Example Framework", new Version(1, 0), Framework: true),
                new("resource_family", "Example.Resource", "Example Resource", new Version(1, 0), Resource: true),
                new("system_family", "Example.System", "Example System", new Version(1, 0), SystemSigned: true),
            ], 0, null),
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

    private const int Denied = unchecked((int)0x80070005);
    private const string OtherSid = "S-1-5-21-100000001-200000002-300000003-503";

    [Theory]
    [InlineData("location")]
    [InlineData("display")]
    [InlineData("publisher")]
    [InlineData("signature")]
    public void KeepsPackageWhenOptionalPropertyFails(string property)
    {
        var result = ReadAppx([1], _ => WorkstationAppxReader.ReadPackage(
            () => ("example.app_family", new Version(1, 0)), () => "Example.App",
            () => Value("display", "Example App"), () => Value("publisher", "Example"),
            () => Value("location", @"C:\Example.App"), () => Value("signature", false), () => false));
        var warnings = new List<string>();
        var scope = ReadAppxScope(_ => result, warnings);

        Assert.Equal("complete", scope["status"]!.ToString());
        var entry = Assert.Single(scope["entries"]!.AsArray())!;
        Assert.Equal("example.app_family", entry["id"]!.ToString());
        Assert.Equal(property == "location" ? null : @"C:\Example.App", entry["location"]?.ToString());
        Assert.Equal(property == "display" ? null : "Example App", entry["name"]?.ToString());
        Assert.Equal(property == "publisher" ? null : "Example", entry["publisher"]?.ToString());
        Assert.Empty(warnings);

        T Value<T>(string name, T value) => name == property ? throw Error() : value;
    }

    [Fact]
    public void SkipsOnlyUnreadableIdentitiesAndWarnsOnceForTheRead()
    {
        var result = ReadAppx([1, 2, 3], number => WorkstationAppxReader.ReadPackage(
            () => number == 3 ? ("example.app_family", new Version(1, 0)) : throw Error(),
            () => "Example.App", () => null, () => null, () => null, () => false, () => false));
        var warnings = new List<string>();
        var scope = ReadAppxScope(_ => result, warnings, OtherSid);

        Assert.Equal("complete", scope["status"]!.ToString());
        Assert.Equal("example.app_family", Assert.Single(scope["entries"]!.AsArray())!["id"]!.ToString());
        var warning = Assert.Single(warnings);
        Assert.Contains($"{WorkstationSoftwareTests.Sid} step=package exception=COMException hresult=0x80070005 skipped=2", warning);
        Assert.Contains($"{OtherSid} step=package exception=COMException hresult=0x80070005 skipped=2", warning);
        Assert.DoesNotContain(@"C:\Private", warning);
        Assert.DoesNotContain("Example.App", warning);
    }

    [Theory]
    [InlineData("activate", 0)]
    [InlineData("find", 0)]
    [InlineData("iterate", 1)]
    public void FailedEnumerationDiscardsPartialResultsAndWarnsOnce(string step, int skipped)
    {
        var result = WorkstationAppxReader.ReadPackages(
            () => step == "activate" ? throw Error() : new MemoryStream(),
            _ => step == "find" ? throw Error() : new MemoryStream(),
            _ => Packages(),
            number => number == 2 ? throw Error() : new AppxSoftware("example.app_family", "Example.App", null, new Version(1, 0)),
            CancellationToken.None);
        var warnings = new List<string>();
        var scope = ReadAppxScope(_ => result, warnings);

        Assert.Equal("failed", scope["status"]!.ToString());
        Assert.Empty(scope["entries"]!.AsArray());
        var warning = Assert.Single(warnings);
        Assert.Contains($"{WorkstationSoftwareTests.Sid} step={step} exception=COMException hresult=0x80070005 skipped={skipped}", warning);
        Assert.DoesNotContain(@"C:\Private", warning);

        IEnumerable<int> Packages()
        {
            yield return 1;
            yield return 2;
            throw Error();
        }
    }

    [Fact]
    public void EnumerationCancellationPropagates()
    {
        Assert.Throws<OperationCanceledException>(() =>
            ReadAppx([1], _ => throw new OperationCanceledException()));
    }

    [Theory]
    [InlineData(0)] // S_OK
    [InlineData(1)] // S_FALSE
    [SupportedOSPlatform("windows")]
    public void BalancesSuccessfulWinRtInitializationWhenReadThrows(int result)
    {
        if (!OperatingSystem.IsWindows()) return;
        var uninitializes = 0;
        Assert.Throws<COMException>(() => WorkstationAppxReader.ReadInMta<int>(
            () => throw Error(), () => result, () => uninitializes++));
        Assert.Equal(1, uninitializes);
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public void FailedWinRtInitializationLeavesApartmentUntouched()
    {
        var read = false;
        var uninitialized = false;
        var error = Assert.Throws<UnauthorizedAccessException>(() => WorkstationAppxReader.ReadInMta(
            () => read = true, () => Denied, () => uninitialized = true));
        Assert.Equal(Denied, error.HResult);
        Assert.False(read);
        Assert.False(uninitialized);
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public async Task StaCallerReadsOnDedicatedMtaThread()
    {
        var outcome = new TaskCompletionSource<ApartmentState>(TaskCreationOptions.RunContinuationsAsynchronously);
        var sta = new Thread(() =>
        {
            try { outcome.SetResult(WorkstationAppxReader.ReadInMta(() => Thread.CurrentThread.GetApartmentState())); }
            catch (Exception error) { outcome.SetException(error); }
        }) { IsBackground = true };
        sta.SetApartmentState(ApartmentState.STA);
        sta.Start();

        Assert.Equal(ApartmentState.MTA, await outcome.Task);
    }

    private static COMException Error() => new(@"Example.App at C:\Private", Denied);

    private static AppxReadResult ReadAppx(IEnumerable<int> packages, Func<int, AppxSoftware?> readPackage) =>
        WorkstationAppxReader.ReadPackages(() => new MemoryStream(), _ => new MemoryStream(), _ => packages,
            readPackage, CancellationToken.None);

    private static JsonObject ReadAppxScope(Func<string, AppxReadResult> appx, List<string> warnings, string? otherSid = null)
    {
        const string sid = WorkstationSoftwareTests.Sid;
        return Assert.Single(WorkstationSoftwareReader.Read(() => otherSid is null ? [sid] : [sid, otherSid],
            () => [], (_, _) => [], appx, is64Bit: false, CancellationToken.None, warnings.Add),
            scope => scope?["scope"]?.ToString() == "appx:" + sid)!.AsObject();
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
